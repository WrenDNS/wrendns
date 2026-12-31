// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917, CLU-002, CLU-003, CLU-010 (ADR-1237 points 3 and 7) - name grants between the members. A
//! companion calls any node. One that doesn't decide passes the call on over the members' mutual-TLS
//! channel, unread, with the address that the call came from and the key of the certificate that the
//! companion was shown; the primary checks all of it itself. Nothing is kept on the way.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use wrendns_api::name_grants::model::{
    CompanionCall, CompanionOp, CompanionReply, NameGrantList, NameGrantMember,
};
use wrendns_api::name_grants::proof;
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::gate::{self, Feature};
use wrendns_cluster::net::Cluster;
use wrendns_config::Config;

use super::calls::TakenBy;
use super::rules::OnInterface;
use super::{admin, calls, store};
use crate::http::Sources;

/// A companion's call, passed on to the primary: it changes state there.
pub(crate) const KIND_CALL: &str = "names.call";
/// What a companion is told of a member. Everything in it is public.
pub(crate) const KIND_MEMBER: &str = "names.member";
/// The list of the grants, for an administrator on another node.
pub(crate) const KIND_VIEW: &str = "names.view";

/// Calls of one address, and of all, that a node passes on in a minute. A companion needs about 12
/// while it waits for its approval.
const PER_ADDRESS: u32 = 30;
const PER_NODE: u32 = 200;
/// Beside [`PER_NODE`], for the addresses that a grant has registered: nobody else can use it up. 16
/// companions with a set over both families, a few reads and a second try stay below it.
const FOR_REGISTERED: u32 = 200;
const CALL: Duration = Duration::from_secs(15);

/// The calls of one kind of caller in this minute.
#[derive(Debug, Default)]
struct Calls {
    all: u32,
    by: HashMap<IpAddr, u32>,
}

/// REQ: API-917 (ADR-1237 point 22) - the calls that this node took in this minute, before anything of them is
/// checked. Addresses that a grant has registered are counted apart, each by itself; the others by
/// IPv4 address or IPv6 /64, because one host can have a whole /64.
#[derive(Debug, Default)]
pub(crate) struct Door(Mutex<(u64, Calls, Calls)>);

impl Door {
    fn let_in(&self, source: IpAddr, registered: bool, now: u64) -> Result<(), Problem> {
        let mut d = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if d.0 != now / 60 {
            *d = (now / 60, Calls::default(), Calls::default());
        }
        let (calls, most, key) = if registered {
            (&mut d.1, FOR_REGISTERED, source.to_canonical())
        } else {
            (&mut d.2, PER_NODE, super::desk::counted_by(source))
        };
        let mine = calls.by.get(&key).copied().unwrap_or(0);
        if calls.all >= most || mine >= PER_ADDRESS {
            return Err(
                Problem::new(Code::RateLimited, "too many calls: try again shortly")
                    .retry_after(60 - now % 60),
            );
        }
        calls.all += 1;
        calls.by.insert(key, mine + 1);
        Ok(())
    }
}

/// SHA-256 of the SPKI of the certificate that this node's API shows.
pub(crate) fn own_spki(cfg: &Config) -> Option<[u8; 32]> {
    hash_of(&crate::api_pins::served_pin(cfg)?)
}

/// The hash in a pin of a linked computer's form (`sha256/<base64>`).
fn hash_of(pin: &str) -> Option<[u8; 32]> {
    STANDARD
        .decode(pin.strip_prefix("sha256/")?)
        .ok()?
        .try_into()
        .ok()
}

fn pin(hash: &[u8; 32]) -> String {
    format!("spki_sha256:{}", proof::text(hash))
}

/// This node as a companion is told of it: its addresses, the key in use and one that is announced
/// (ADR-1224).
pub(crate) fn own_member(src: &Sources) -> NameGrantMember {
    let cfg = src.config.load();
    let node = crate::companion_keys::node_name_of(src);
    let (api, by_authority, _) =
        crate::companion_keys::local_launch_origins(&cfg, &node, src.cluster.is_none());
    let mut pins: Vec<String> = own_spki(&cfg).iter().map(pin).collect();
    for p in crate::api_pins::told(&cfg)
        .iter()
        .filter_map(|p| hash_of(p))
    {
        let p = pin(&p);
        if !pins.contains(&p) {
            pins.push(p);
        }
    }
    if by_authority.iter().any(|p| p == "webpki") && cfg.api.tls.is_some() {
        pins.push("webpki".to_owned());
    }
    NameGrantMember {
        node,
        api: api
            .into_iter()
            .filter(|a| a.starts_with("https://"))
            .take(4)
            .collect(),
        pins,
    }
}

/// The full members but this node, by ID.
fn others(c: &Cluster) -> Vec<String> {
    let me = c.identity.meta.node_id.as_str();
    c.identity
        .registry()
        .into_iter()
        .filter(|n| n.node_id != me && !n.witness && !n.ephemeral)
        .map(|n| n.node_id)
        .collect()
}

async fn ask_member(c: &Cluster, id: &str) -> Option<NameGrantMember> {
    let b = c
        .call(id, KIND_MEMBER, Vec::new(), Duration::from_secs(2))
        .await
        .ok()?;
    serde_json::from_slice(&b).ok()
}

/// Asks every member where it is, for the companions' lists. One that doesn't answer keeps what it said
/// last, while it is a member.
pub(crate) async fn refresh_members(src: &Arc<Sources>, now: u64) {
    let me = src
        .cluster
        .as_deref()
        .map_or_else(String::new, |c| c.identity.meta.node_id.clone());
    let mut list = vec![(me, own_member(src))];
    if let Some(c) = &src.cluster {
        let mut asks = tokio::task::JoinSet::new();
        for id in others(c) {
            let c = Arc::clone(c);
            asks.spawn(async move { (ask_member(&c, &id).await, id) });
        }
        let before = src.name_grants.members().1;
        while let Some(done) = asks.join_next().await {
            let Ok((said, id)) = done else { continue };
            let known = || {
                before
                    .iter()
                    .find(|(i, _)| *i == id)
                    .map(|(_, m)| m.clone())
            };
            if let Some(m) = said.or_else(known) {
                list.push((id, m));
            }
        }
    }
    list.sort_by(|a, b| (&a.1.node, &a.0).cmp(&(&b.1.node, &b.0)));
    src.name_grants.set_members(now, list);
}

/// A call as a member passes it on.
#[derive(Debug, Serialize, Deserialize)]
struct Passed {
    call: CompanionCall,
    /// SHA-256 of the SPKI that the companion was shown, base64url.
    spki: String,
    /// The addresses on the interfaces of the node that took the call.
    interfaces: Vec<OnInterface>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Reply {
    #[serde(default)]
    reply: Option<CompanionReply>,
    #[serde(default)]
    refused: Option<crate::forward::WireProblem>,
}

fn no_answer(why: &str) -> Problem {
    Problem::unavailable(format!(
        "the primary, which keeps the names that companions set, didn't answer: {why}"
    ))
    .hint("The last records are still answered. Try again.")
    .retry_after(5)
}

/// REQ: API-917, CLU-004 (section 4) - a companion's call, wherever it came in. A node never accepts an address
/// for itself alone: without a primary nothing changes.
pub(crate) async fn call(
    src: &Arc<Sources>,
    call: CompanionCall,
) -> Result<CompanionReply, Problem> {
    let now = wrendns_verdict::unix_now();
    let source = call.source.to_canonical();
    let registered = src
        .config
        .load()
        .name_grant
        .iter()
        .any(|g| g.calls_from == Some(source) || g.addresses().any(|a| a == source));
    src.name_door.let_in(source, registered, now)?;
    let me = admin::this_node(src)?;
    let Some(c) = src.cluster.as_deref().filter(|c| !c.is_primary()) else {
        return calls::run(src, me, call).await;
    };
    let Some(primary) = c.reachable_primary() else {
        return Err(super::no_primary());
    };
    // REQ: CLU-010 - a primary without name grants: the companion goes on without names, as it does
    // with a node that has never heard of them.
    let knows = c
        .members()
        .iter()
        .any(|m| m.node_id == primary && gate::knows(&m.features, Feature::CompanionNames));
    if !knows {
        return Err(super::desk::closed());
    }
    // REQ: API-918, CLU-010 - a primary without certificates for companions: 503, and the companion
    // keeps what it has.
    if call.op.is_certificate()
        && !c.members().iter().any(|m| {
            m.node_id == primary && gate::knows(&m.features, Feature::CompanionCertificates)
        })
    {
        return Err(Problem::unavailable(
            "the primary runs a version that doesn't know certificates for companions",
        )
        .hint("Upgrade the primary. The certificate in use stays.")
        .retry_after(60));
    }
    // REQ: CLU-010, API-917 (ADR-1243) - an older primary would take such a request for the calling address,
    // and the code that the companion shows would match nothing.
    let separate = matches!(&call.op, CompanionOp::Ask { ask } if ask.separate_address);
    if separate
        && !c.members().iter().any(|m| {
            m.node_id == primary && gate::knows(&m.features, Feature::CompanionSeparateAddress)
        })
    {
        return Err(Problem::new(
            Code::UpgradeRequired,
            "the primary doesn't know a companion that is reached at another address yet",
        ));
    }
    let body = serde_json::to_vec(&Passed {
        call,
        spki: proof::text(&me.spki),
        interfaces: me.interfaces,
    })
    .map_err(|e| Problem::internal(e.to_string()))?;
    let bytes = c
        .call(&primary, KIND_CALL, body, CALL)
        .await
        .map_err(|e| no_answer(&e))?;
    let r: Reply = serde_json::from_slice(&bytes)
        .map_err(|e| Problem::internal(format!("the primary's answer doesn't read: {e}")))?;
    match (r.reply, r.refused) {
        (Some(r), _) => Ok(r),
        (None, Some(p)) => Err(p.into()),
        (None, None) => Err(Problem::internal("the primary gave no answer")),
    }
}

/// REQ: API-917 (section 2) - the certificate that a member says it showed must be one that it has. The list is
/// asked for again when it doesn't know the key: the certificate may be new.
async fn shows(src: &Arc<Sources>, c: &Cluster, peer: &str, spki: &[u8; 32]) -> Option<String> {
    let wanted = pin(spki);
    let has = |m: &NameGrantMember| m.pins.contains(&wanted);
    if let Some((_, m)) = src
        .name_grants
        .members()
        .1
        .iter()
        .find(|(id, m)| id == peer && has(m))
    {
        return Some(m.node.clone());
    }
    ask_member(c, peer).await.filter(has).map(|m| m.node)
}

fn is_full_member(c: &Cluster, peer: &str) -> bool {
    c.identity
        .registry()
        .iter()
        .any(|n| n.node_id == peer && !n.ephemeral && !n.witness)
}

/// The primary's side of [`KIND_CALL`].
pub(crate) async fn answer_call(
    src: Arc<Sources>,
    c: Arc<Cluster>,
    peer: String,
    body: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !is_full_member(&c, &peer) {
        return Err("only a full member passes a companion's call on".to_owned());
    }
    let p: Passed =
        serde_json::from_slice(&body).map_err(|e| format!("a companion's call: {e}"))?;
    let spki = proof::octets::<32>(&p.spki).ok_or("a companion's call without a key")?;
    let done = match shows(&src, &c, &peer, &spki).await {
        Some(node) => {
            let by = TakenBy {
                node,
                spki,
                interfaces: p.interfaces,
            };
            calls::run(&src, by, p.call).await
        }
        None => Err(Problem::unavailable(
            "the certificate of the node that took this call isn't the one that the primary knows",
        )
        .retry_after(5)),
    };
    let r = match done {
        Ok(reply) => Reply {
            reply: Some(reply),
            refused: None,
        },
        Err(p) => Reply {
            reply: None,
            refused: Some(p.into()),
        },
    };
    serde_json::to_vec(&r).map_err(|e| e.to_string())
}

/// The answer to [`KIND_MEMBER`].
pub(crate) fn answer_member(src: &Sources) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&own_member(src)).map_err(|e| e.to_string())
}

/// The primary's answer to [`KIND_VIEW`].
pub(crate) async fn answer_view(
    src: Arc<Sources>,
    c: Arc<Cluster>,
    peer: String,
) -> Result<Vec<u8>, String> {
    if !is_full_member(&c, &peer) {
        return Err("only a full member shows the names that companions set".to_owned());
    }
    super::decides_here(&src).map_err(|p| p.detail)?;
    let list = admin::list(&src).await.map_err(|p| p.detail)?;
    serde_json::to_vec(&list).map_err(|e| e.to_string())
}

/// REQ: API-917 - the list for an administrator on any node: the primary's, or without it the grants that this
/// node answers from.
pub(crate) async fn view(src: &Arc<Sources>) -> Result<NameGrantList, Problem> {
    let Some(c) = src.cluster.as_deref().filter(|c| !c.is_primary()) else {
        return admin::list(src).await;
    };
    let asked = match c.reachable_primary() {
        Some(p) => c
            .call(&p, KIND_VIEW, Vec::new(), Duration::from_secs(5))
            .await
            .ok()
            .and_then(|b| serde_json::from_slice::<NameGrantList>(&b).ok()),
        None => None,
    };
    let mut list = if let Some(l) = asked {
        l
    } else {
        let s = Arc::clone(src);
        tokio::task::spawn_blocking(move || {
            let cfg = s.config.load_full();
            let held = store::rows_of_entries(&crate::node_managed::applied_entries(&cfg));
            let now = wrendns_verdict::unix_now();
            admin::shown_list(&s, &cfg, &held, &HashMap::new(), now)
        })
        .await
        .map_err(|e| Problem::internal(format!("request worker failed: {e}")))?
    };
    list.password_needed = true;
    list.discovery = Some(super::beacon::shown(src));
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: API-917 (ADR-1237 point 22) - calls that nobody has checked don't use up those of an approved
    /// companion, and a host with a whole /64 counts as one.
    #[test]
    fn api_917_strangers_leave_the_companions_their_calls() {
        let d = Door::default();
        let now = 1_800_000_000;
        let v6 = |net: u16, host: u16| -> IpAddr {
            format!("2001:db8:0:{net:x}::{host:x}").parse().unwrap()
        };
        for host in 0..30 {
            d.let_in(v6(1, host), false, now).unwrap();
        }
        assert!(d.let_in(v6(1, 99), false, now).is_err(), "the same /64");
        for net in 2..8 {
            for host in 0..30 {
                let _ = d.let_in(v6(net, host), false, now);
            }
        }
        assert!(d.let_in(v6(50, 1), false, now).is_err(), "all are used");
        // A companion in the very /64 of the flood.
        for _ in 0..PER_ADDRESS {
            d.let_in(v6(1, 0x80), true, now).unwrap();
        }
        assert!(d.let_in(v6(1, 0x80), true, now).is_err());
        d.let_in(v6(1, 0x81), true, now).unwrap();
        d.let_in(v6(1, 1), false, now + 60).unwrap();
    }
}
