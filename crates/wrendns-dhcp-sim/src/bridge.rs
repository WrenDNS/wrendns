// SPDX-License-Identifier: AGPL-3.0-or-later
//! Type bridge between the simulator harness (`model.rs`) and the real product pure rule functions
//! (`wrendns_dhcp::rules::*`).
//!
//! REQ: CLU-903 (T51.7) — every rule transition in `model::Node` executes `wrendns_dhcp::rules`
//! directly; hot paths borrow the product types stored inside `Node`/`Disk`/`Store` with zero
//! per-call heap allocations.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use wrendns_dhcp::rules::checked::CheckedState;
use wrendns_dhcp::rules::contact::ElectSnapshot;
use wrendns_dhcp::rules::r#gen::GenState;
use wrendns_dhcp::rules::lease::RequestKind;
use wrendns_dhcp::rules::pull::WireWrite;
use wrendns_dhcp::rules::record::{PendingVersion, RecordChange, RecordState};
use wrendns_dhcp::types::{
    BootMs, ChainEntry as ProdChainEntry, ClientKey, Gen as ProdGen, HeadPair, LeaseRow,
    LeaseState, NodeHeads, NodeId as ProdNodeId, NodeRecord, RecordHeads, Stamp, WriteOrder,
};

use crate::model::{
    Addr, ChainEntry, Change, ClientId, Disk, Elect, Gen, Heads, Ms, Node, NodeId, Ordr, Peer,
    Pend, Record, ReqKind, Row, State, Wire, WriteRec,
};

#[inline]
pub(crate) fn node_to_prod(n: NodeId) -> ProdNodeId {
    u32::from(n)
}

#[inline]
pub(crate) fn prod_to_node(n: ProdNodeId) -> NodeId {
    n as NodeId
}

#[inline]
pub(crate) fn addr_to_ip(a: Addr) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, a)
}

#[inline]
pub(crate) fn ip_to_addr(ip: Ipv4Addr) -> Addr {
    ip.octets()[3]
}

#[inline]
pub(crate) fn client_to_key(c: ClientId) -> ClientKey {
    ClientKey::Mac([2, 0, 0, 0, 0, c])
}

#[inline]
pub(crate) fn key_to_client(k: &ClientKey) -> ClientId {
    match k {
        ClientKey::Mac(m) => m[5],
        ClientKey::Id(v) => v.first().copied().unwrap_or(0),
    }
}

#[inline]
pub(crate) fn gen_to_prod(g: Gen) -> ProdGen {
    ProdGen {
        owner: node_to_prod(g.owner),
        id: g.id,
    }
}

#[inline]
pub(crate) fn prod_to_gen(g: ProdGen) -> Gen {
    Gen {
        owner: prod_to_node(g.owner),
        id: g.id,
    }
}

#[inline]
pub(crate) fn ord_to_prod(o: Ordr) -> WriteOrder {
    WriteOrder {
        epoch: o.epoch,
        owner: node_to_prod(o.owner),
        seq: o.seq,
        n: o.n,
    }
}

#[inline]
pub(crate) fn prod_to_ord(o: WriteOrder) -> Ordr {
    Ordr {
        epoch: o.epoch,
        owner: prod_to_node(o.owner),
        seq: o.seq,
        n: o.n,
    }
}

#[inline]
pub(crate) fn state_to_prod(s: State) -> LeaseState {
    match s {
        State::Free => LeaseState::Free,
        State::Active => LeaseState::Active,
        State::Expired => LeaseState::Expired,
        State::Released => LeaseState::Released,
        State::Reset => LeaseState::Reset,
        State::Abandoned => LeaseState::Abandoned,
    }
}

#[inline]
pub(crate) fn prod_to_state(s: LeaseState) -> State {
    match s {
        LeaseState::Free | LeaseState::Offered => State::Free,
        LeaseState::Active => State::Active,
        LeaseState::Expired => State::Expired,
        LeaseState::Released => State::Released,
        LeaseState::Reset => State::Reset,
        LeaseState::Abandoned => State::Abandoned,
    }
}

#[inline]
pub(crate) fn req_kind_to_prod(k: ReqKind) -> RequestKind {
    match k {
        ReqKind::Selecting => RequestKind::Selecting,
        ReqKind::InitReboot => RequestKind::InitReboot,
        ReqKind::Renewing => RequestKind::Renewing,
        ReqKind::Rebinding => RequestKind::Rebinding,
    }
}

pub(crate) fn voters_to_set(mask: u32) -> BTreeSet<ProdNodeId> {
    let mut s = BTreeSet::new();
    let mut m = mask;
    let mut bit = 0u32;
    while m != 0 {
        if (m & 1) != 0 {
            s.insert(bit);
        }
        m >>= 1;
        bit += 1;
    }
    s
}

pub(crate) fn set_to_voters(set: &BTreeSet<ProdNodeId>) -> u32 {
    let mut m = 0u32;
    for &b in set {
        if b < 32 {
            m |= 1u32 << b;
        }
    }
    m
}

pub(crate) fn heads_to_prod(h: &Heads) -> NodeHeads {
    h.iter()
        .map(|(&g, &(a, held))| (gen_to_prod(g), HeadPair { announced: a, held }))
        .collect()
}

pub(crate) fn prod_to_heads(h: &NodeHeads) -> Heads {
    h.iter()
        .map(|(&g, hp)| (prod_to_gen(g), (hp.announced, hp.held)))
        .collect()
}

pub(crate) fn record_heads_to_prod(h: &BTreeMap<Gen, u64>) -> RecordHeads {
    h.iter().map(|(&g, &n)| (gen_to_prod(g), n)).collect()
}

pub(crate) fn prod_to_record_heads(h: &RecordHeads) -> BTreeMap<Gen, u64> {
    h.iter().map(|(&g, &n)| (prod_to_gen(g), n)).collect()
}

pub(crate) fn rec_to_prod(r: &Record) -> NodeRecord {
    NodeRecord {
        e: r.e,
        v: r.v,
        writer: node_to_prod(r.writer),
        active: node_to_prod(r.active),
        set: r.set.iter().map(|&n| node_to_prod(n)).collect(),
        nonserving: r.nonserving.iter().map(|&n| node_to_prod(n)).collect(),
        removed: r.removed.iter().map(|&n| node_to_prod(n)).collect(),
        automatic: r.automatic,
        voters: voters_to_set(r.voters),
        mclt: r.mclt,
        lease: r.lease,
        added: r
            .added
            .iter()
            .map(|(&n, h)| (node_to_prod(n), record_heads_to_prod(h)))
            .collect(),
        removed_wait: r
            .removed_wait
            .iter()
            .map(|(&n, &d)| (node_to_prod(n), d))
            .collect(),
        mclt_win: r.mclt_win.clone(),
        l_win: r.l_win.clone(),
        heads: record_heads_to_prod(&r.heads),
    }
}

pub(crate) fn prod_to_rec(r: &NodeRecord) -> Record {
    Record {
        e: r.e,
        v: r.v,
        writer: prod_to_node(r.writer),
        active: prod_to_node(r.active),
        set: r.set.iter().map(|&n| prod_to_node(n)).collect(),
        nonserving: r.nonserving.iter().map(|&n| prod_to_node(n)).collect(),
        removed: r.removed.iter().map(|&n| prod_to_node(n)).collect(),
        automatic: r.automatic,
        voters: set_to_voters(&r.voters),
        mclt: r.mclt,
        lease: r.lease,
        added: r
            .added
            .iter()
            .map(|(&n, h)| (prod_to_node(n), prod_to_record_heads(h)))
            .collect(),
        removed_wait: r
            .removed_wait
            .iter()
            .map(|(&n, &d)| (prod_to_node(n), d))
            .collect(),
        mclt_win: r.mclt_win.clone(),
        l_win: r.l_win.clone(),
        heads: prod_to_record_heads(&r.heads),
    }
}

pub(crate) fn elect_to_prod(e: &Elect) -> ElectSnapshot {
    ElectSnapshot {
        clock: e.clock,
        epoch: e.epoch,
        voters: voters_to_set(e.voters),
        lease_until: BootMs::new(e.lease_until),
    }
}

pub(crate) fn peer_settle_to_prod(peers: &BTreeMap<NodeId, Peer>) -> BTreeMap<ProdNodeId, Ms> {
    peers
        .iter()
        .map(|(&n, p)| (node_to_prod(n), p.settle_left))
        .collect()
}

pub(crate) fn write_to_prod(g: Gen, n: u64, w: &WriteRec) -> LeaseRow {
    LeaseRow {
        addr: addr_to_ip(w.addr),
        client: w.client.map(client_to_key),
        state: state_to_prod(w.state),
        e: BootMs::new(w.e),
        p: BootMs::new(w.p),
        mclt: w.mclt,
        lease: 0,
        conflict: None,
        h: w.h,
        stamp: Stamp {
            g: gen_to_prod(g),
            n,
        },
        ord: ord_to_prod(w.ord),
    }
}

pub(crate) fn row_to_prod(addr: Addr, r: &Row) -> LeaseRow {
    LeaseRow {
        addr: addr_to_ip(addr),
        client: r.client.map(client_to_key),
        state: state_to_prod(r.state),
        e: BootMs::new(r.e),
        p: BootMs::new(r.p),
        mclt: r.mclt,
        lease: 0,
        conflict: r.conflict.map(client_to_key),
        h: 0,
        stamp: Stamp {
            g: ProdGen {
                owner: node_to_prod(r.ord.owner),
                id: 0,
            },
            n: r.ord.n,
        },
        ord: ord_to_prod(r.ord),
    }
}

pub(crate) fn prod_to_row(r: &LeaseRow) -> Row {
    Row {
        client: r.client.as_ref().map(key_to_client),
        state: prod_to_state(r.state),
        e: r.e.get(),
        p: r.p.get(),
        mclt: r.mclt,
        conflict: r.conflict.as_ref().map(key_to_client),
        ord: prod_to_ord(r.ord),
    }
}

pub(crate) fn wire_to_prod(w: &Wire) -> WireWrite {
    WireWrite {
        g: gen_to_prod(w.g),
        n: w.n,
        addr: addr_to_ip(w.addr),
        client: w.client.map(client_to_key),
        state: state_to_prod(w.state),
        e_in: w.e_in,
        p_in: w.p_in,
        mclt: w.mclt,
        lease: 0,
        h: w.h,
        ord: ord_to_prod(w.ord),
        hostname: None,
    }
}

pub(crate) fn prod_to_wire(w: &WireWrite) -> Wire {
    Wire {
        g: prod_to_gen(w.g),
        n: w.n,
        addr: ip_to_addr(w.addr),
        client: w.client.as_ref().map(key_to_client),
        state: prod_to_state(w.state),
        e_in: w.e_in,
        p_in: w.p_in,
        mclt: w.mclt,
        h: w.h,
        ord: prod_to_ord(w.ord),
    }
}

pub(crate) fn prod_to_write(r: &LeaseRow) -> WriteRec {
    WriteRec {
        addr: ip_to_addr(r.addr),
        client: r.client.as_ref().map(key_to_client),
        state: prod_to_state(r.state),
        e: r.e.get(),
        p: r.p.get(),
        mclt: r.mclt,
        h: r.h,
        ord: prod_to_ord(r.ord),
    }
}

pub(crate) fn gens_to_prod(n: &Node) -> GenState {
    GenState {
        cur: gen_to_prod(n.disk.store.cur_g),
        cur_n: n.disk.store.cur_n,
        chain: n
            .disk
            .store
            .chain
            .iter()
            .map(|c| ProdChainEntry {
                g: gen_to_prod(c.g),
                end_n: c.end_n,
                superseded: c.superseded,
                placeholder: c.placeholder,
            })
            .collect(),
        starts: n.disk.store.seq,
    }
}

pub(crate) fn apply_prod_gens(n: &mut Node, gs: &GenState) {
    n.disk.store.cur_g = prod_to_gen(gs.cur);
    n.disk.store.cur_n = gs.cur_n;
    n.disk.store.seq = gs.starts;
    n.disk.store.chain = gs
        .chain
        .iter()
        .map(|c| ChainEntry {
            g: prod_to_gen(c.g),
            end_n: c.end_n,
            superseded: c.superseded,
            placeholder: c.placeholder,
        })
        .collect();
}

pub(crate) fn checked_to_prod(n: &Node) -> CheckedState {
    CheckedState {
        confirmed: n.prod_confirmed.clone(),
        checked: n.checked,
        counted: n.prod_counted.clone(),
    }
}

pub(crate) fn apply_prod_checked(n: &mut Node, cs: &CheckedState) {
    n.prod_confirmed.clone_from(&cs.confirmed);
    n.checked = cs.checked;
    n.prod_counted.clone_from(&cs.counted);
}

pub(crate) fn record_state_from_node(n: &Node) -> RecordState {
    record_state_from_disk(&n.disk, n.rival)
}

pub(crate) fn record_state_from_disk(d: &Disk, rival: bool) -> RecordState {
    RecordState {
        effective: d.prod_rec.clone(),
        pending: d
            .pending
            .iter()
            .map(|p| PendingVersion {
                rec: rec_to_prod(&p.rec),
                needs: p.needs.iter().map(|&x| node_to_prod(x)).collect(),
            })
            .collect(),
        removed_until: d
            .removed_until
            .iter()
            .map(|(&k, &v)| (node_to_prod(k), BootMs::new(v)))
            .collect(),
        mclt_windows: d
            .mclt_hist
            .iter()
            .map(|&(v, u)| (v, BootMs::new(u)))
            .collect(),
        lease_windows: d.l_hist.iter().map(|&(v, u)| (v, BootMs::new(u))).collect(),
        prev_lease: d.prev_lease,
        prev_mclt: d.prev_mclt,
        rival,
    }
}

pub(crate) fn apply_record_state_to_node(n: &mut Node, rs: &RecordState) {
    n.disk.prod_rec.clone_from(&rs.effective);
    n.disk.record = rs.effective.as_ref().map(prod_to_rec);
    n.disk.pending = rs
        .pending
        .iter()
        .map(|p| Pend {
            rec: prod_to_rec(&p.rec),
            needs: p.needs.iter().map(|&x| prod_to_node(x)).collect(),
        })
        .collect();
    n.disk.removed_until = rs
        .removed_until
        .iter()
        .map(|(&k, &v)| (prod_to_node(k), v.get()))
        .collect();
    n.disk.mclt_hist = rs.mclt_windows.iter().map(|&(v, u)| (v, u.get())).collect();
    n.disk.l_hist = rs
        .lease_windows
        .iter()
        .map(|&(v, u)| (v, u.get()))
        .collect();
    n.disk.prev_lease = rs.prev_lease;
    n.disk.prev_mclt = rs.prev_mclt;
    n.rival = rs.rival;
}

pub(crate) fn change_to_prod(ch: Change) -> RecordChange {
    match ch {
        Change::Add(n) => RecordChange::Add(node_to_prod(n)),
        Change::Remove(n) => RecordChange::Remove(node_to_prod(n)),
        Change::Mclt(x) => RecordChange::Mclt(x),
        Change::Lease(x) => RecordChange::Lease(x),
        Change::Mode(automatic, voters) => RecordChange::Mode {
            automatic,
            voters: voters_to_set(voters),
        },
    }
}

pub(crate) fn windows_to_boot(v: &[(Ms, Ms)]) -> Vec<(Ms, BootMs)> {
    v.iter().map(|&(val, u)| (val, BootMs::new(u))).collect()
}

pub(crate) fn removed_until_to_boot(m: &BTreeMap<NodeId, Ms>) -> BTreeMap<ProdNodeId, BootMs> {
    m.iter()
        .map(|(&k, &v)| (node_to_prod(k), BootMs::new(v)))
        .collect()
}
