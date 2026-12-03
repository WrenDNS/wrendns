// SPDX-License-Identifier: AGPL-3.0-or-later
//! The checker: property P on the ground truth (what each client believes it holds, on real time,
//! against every other client) and P1 to P6 and I1 to I5 as section 11 and section 4.5 state them.
//!
//! - **P1 = P**: no address is held by two clients at overlapping times, each from its ACK to the end
//!   it was given, counted on its own clock ([`on_hold`]).
//! - **P2 / I2** no grant ends later than rule 4 allows ([`audit_extension`], [`audit_first_grant`]).
//! - **P3 / I3** no address goes to another client before rule 5's wait ([`audit_first_grant`]).
//! - **P4 / I4** only the active answers, nothing new without the right, and renewals from a store
//!   that is not checked and current only under rule 4 ([`audit_first_grant`], [`audit_extension`]).
//! - **P5** a merge never shortens an end, and an older write that is not an ACTIVE grant never
//!   replaces a later ACTIVE grant ([`audit_merge`], called by `model::Node::merge`).
//! - **P6 / I1** outside a new active's W at most one node holds the right ([`after_event`]).
//! - **I5** no wall clock in any decision holds by construction: the model has no wall clock, and
//!   every stored time is rewritten by one offset at start (rule 7).
//!
//! The audits run the rules again on a copy of the model WITHOUT the mutations, so a mutation that
//! lets the node break a rule is named by the property it breaks even when no duplicate follows.

use crate::model::{Addr, ClientId, Cx, D_MS, Ms, Mutations, Node, RELAY, RHO, Violation};
use crate::world::World;

fn clean<'a, 'b>(cx: &'b mut Cx<'a>, mu: &'b Mutations) -> Cx<'b> {
    Cx {
        real: cx.real,
        out: Vec::new(),
        tr: &mut *cx.tr,
        prm: cx.prm,
        mu,
        rng: &mut *cx.rng,
        viol: &mut *cx.viol,
        cfg: cx.cfg,
        reply_delay: &mut *cx.reply_delay,
    }
}

fn push(cx: &mut Cx, code: &'static str, text: String) {
    let real = cx.real;
    if cx.viol.len() < 40 {
        cx.viol.push(Violation {
            code,
            real,
            text,
            by: None,
            why: String::new(),
            addr: 0,
            first_client: 0,
            first_real: 0,
            first_by: None,
        });
    }
}

/// P4 and P3 (I4, I3) and the first-grant side of P2 (I2) at a first grant to client `c`.
pub fn audit_first_grant(n: &Node, cx: &mut Cx, c: ClientId, a: Addr, e: Ms) {
    let none = Mutations::none();
    let now = n.now(cx);
    let (right, answering, checked, current, wait, contact) = {
        let c2 = clean(cx, &none);
        (
            n.right(&c2),
            n.answering(&c2),
            n.is_checked(&c2),
            n.is_current(&c2),
            n.in_wait(&c2),
            n.has_contact(&c2),
        )
    };
    if !right {
        push(
            cx,
            "P4/I4",
            format!(
                "n{} gives client {c} address {a} as a first grant without the right (answering {answering}, contact {contact}, checked {checked}, current {current}, in a wait {wait})",
                n.id
            ),
        );
    }
    // P3 / I3: every other client's write of this address, E or P plus its MCLT, has passed.
    let mut worst: Option<(Ms, ClientId)> = None;
    for log in n.disk.store.held.values() {
        for w in log.values() {
            if w.addr == a && w.client.is_some() && w.client != Some(c) {
                let t = w.e.max(w.p) + w.mclt;
                if worst.is_none_or(|(x, _)| t > x) {
                    worst = Some((t, w.client.unwrap_or(0)));
                }
            }
        }
    }
    // Rule 5: "The same client gets its own address back without the wait", so a row that names
    // this client (a later write than the other clients' writes) is not a reuse.
    let own_back = n
        .disk
        .store
        .rows
        .get(&a)
        .is_some_and(|r| r.client == Some(c));
    if let Some((t, other)) = worst {
        if now < t && !own_back {
            push(
                cx,
                "P3/I3",
                format!(
                    "n{} gives address {a} to client {c} {:.0}s before client {other}'s bound (max(E,P) + MCLT) has passed on its clock",
                    n.id,
                    (t - now) as f64 / 1000.0
                ),
            );
        }
    }
    let (mclt, l) = n
        .disk
        .record
        .as_ref()
        .map_or((cx.prm.mclt, cx.prm.lease), |r| (r.mclt, r.lease));
    if e > now + mclt.min(l) {
        push(
            cx,
            "P2/I2",
            format!(
                "n{} first grant of {a} ends {:.0}s from now, past min(MCLT, L)",
                n.id,
                (e - now) as f64 / 1000.0
            ),
        );
    }
}

/// P2 (I2) and P4 (I4) at an extension of a lease the client holds.
pub fn audit_extension(n: &Node, cx: &mut Cx, a: Addr, e: Ms, restricted: bool) {
    let none = Mutations::none();
    let now = n.now(cx);
    let (contact, full, all_acked, answering, mw, l) = {
        let c2 = clean(cx, &none);
        (
            n.has_contact(&c2),
            n.is_checked(&c2) && n.is_current(&c2) && !n.in_wl(&c2),
            n.contact_a(&c2),
            n.answering(&c2),
            n.mclt_w(&c2),
            n.disk.record.as_ref().map_or(c2.prm.lease, |r| r.lease),
        )
    };
    if !answering {
        push(
            cx,
            "P4/I4",
            format!(
                "n{} extends address {a} while it is not the answering node",
                n.id
            ),
        );
    }
    if !contact {
        push(
            cx,
            "P2/I2",
            format!(
                "n{} moves the end of address {a} later without contact (fact 3 of the bound)",
                n.id
            ),
        );
    }
    if e > now + l {
        push(
            cx,
            "P2/I2",
            format!("n{} extends address {a} past now + L", n.id),
        );
    }
    if e > now + mw && (restricted || !full || !all_acked) {
        push(
            cx,
            "P2/I2",
            format!(
                "n{} extends address {a} {:.0}s ahead, past MCLT, without a checked and current store and every acknowledgement of the last I (restricted {restricted}, full {full}, acknowledged {all_acked})",
                n.id,
                (e - now) as f64 / 1000.0
            ),
        );
    }
}

/// Property P (P1) on the ground truth: hold `idx` begins or is extended now; no other client may
/// hold the same address at the same time.
pub fn on_hold(w: &mut World, idx: usize) {
    let h = w.holds[idx].clone();
    let now = w.now;
    for (j, o) in w.holds.iter().enumerate() {
        if j == idx || o.addr != h.addr || o.client == h.client {
            continue;
        }
        let overlap_from = o.from.max(h.from);
        let overlap_to = o.until.min(h.until);
        if overlap_to > overlap_from && o.until > now {
            let text = format!(
                "address {} is held by client {} (given by n{}, until {:.1}s) and client {} (given by n{} now, until {:.1}s) at overlapping times; the second grant: {}; the first grant: {}",
                h.addr,
                o.client,
                o.by,
                o.until as f64 / 1000.0,
                h.client,
                h.by,
                h.until as f64 / 1000.0,
                h.why,
                o.why
            );
            if w.viol.len() < 40 && !w.viol.iter().any(|v| v.code == "P1" && v.text == text) {
                w.viol.push(Violation {
                    code: "P1",
                    real: now,
                    text,
                    by: Some(h.by),
                    why: h.why.clone(),
                    addr: h.addr,
                    first_client: o.client,
                    first_real: o.from,
                    first_by: Some(o.by),
                });
            }
        }
    }
}

/// P6 (I1): outside a new active's W at most one node holds the right.
pub fn after_event(w: &mut World) {
    if w.nodes.len() < 2 || w.viol.len() >= 40 {
        return;
    }
    let holders = w.nodes_with_right();
    if holders.len() > 1 {
        let text =
            format!("nodes {holders:?} hold the right to grant at the same moment outside a wait");
        if !w.viol.iter().any(|v| v.code == "P6/I1" && v.text == text) {
            let real = w.now;
            w.viol.push(Violation {
                code: "P6/I1",
                real,
                text,
                by: None,
                why: String::new(),
                addr: 0,
                first_client: 0,
                first_real: 0,
                first_by: None,
            });
        }
    }
}

/// Constants the audits share with the model (kept in one place for the reader).
pub const MARGINS: (f64, f64, Ms) = (RHO, RELAY, D_MS);

/// P5 (rule 8): "the same client gets the latest *E* and *P*"; "EXPIRED, RELEASED or RESET never
/// replaces a later ACTIVE grant". `r` is the row held, `w` the incoming write, `out` the result.
pub fn audit_merge(
    n: &Node,
    cx: &mut Cx,
    r: &crate::model::Row,
    w: &crate::model::Row,
    out: &crate::model::Row,
) {
    use crate::model::State;
    use std::cmp::Ordering;
    let active = |x: &crate::model::Row| x.state == State::Active;
    if active(r) && active(w) && r.client == w.client && out.e < r.e.max(w.e) {
        push(
            cx,
            "P5",
            format!(
                "n{}: the merge of two grants of client {:?} shortens the end ({} < {})",
                n.id,
                r.client,
                out.e,
                r.e.max(w.e)
            ),
        );
    }
    if active(r)
        && !active(w)
        && w.ord.cmp_to(&r.ord) == Some(Ordering::Less)
        && !(active(out) && out.client == r.client && out.e >= r.e)
    {
        push(
            cx,
            "P5",
            format!(
                "n{}: an older {:?} replaced a later ACTIVE grant of client {:?}",
                n.id, w.state, r.client
            ),
        );
    }
}
