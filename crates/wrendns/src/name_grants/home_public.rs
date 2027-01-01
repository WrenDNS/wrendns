// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-911 (ADR-1245) - what the upstreams answer for the home's domain. While they give an address
//! that is not one of WrenDNS's own, public or private, or while nothing is known, the automatic setting
//! adds no address, so that a site that works today is left alone: a public web site, or a server at home
//! that a resolver at home names (split DNS).
//!
//! The upstreams are asked (every group that a client can be sent to for the domain), past the cache
//! and past every name of this node's own, by a task that only
//! [`super::beacon::run`] starts: nothing that works the names out waits for them. What the last lookup
//! with an answer said is kept, also in the data directory for the next start, so that a home that is
//! offline goes on as it was. A lookup that gets no answer changes nothing.

use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, info};
use wrendns_proto::{NameBuf, Section, build_query, rcode, records, rtype, summarize};

use crate::http::Sources;
use crate::pipeline::Pipeline;

/// How long an answer is good for, and how soon to ask again when there was none.
const EVERY: Duration = Duration::from_secs(600);
const RETRY: Duration = Duration::from_secs(30);
/// For each of the two questions.
const TIMEOUT: Duration = Duration::from_secs(3);
/// How soon a change of the domain or the upstreams is seen.
const POLL: Duration = Duration::from_secs(2);
const MAX_ADDRESSES: usize = 8;
/// In the data directory.
const FILE: &str = "home_domain.json";

/// What the last lookup with an answer said.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Known {
    /// Empty: nothing is known.
    domain: String,
    /// The addresses of servers that the upstreams gave, WrenDNS's own too; empty: none.
    addresses: Vec<IpAddr>,
}

impl Known {
    pub(crate) fn new(domain: &str, addresses: Vec<IpAddr>) -> Self {
        Self {
            domain: domain.to_owned(),
            addresses,
        }
    }

    /// The addresses that the upstreams gave for `domain` (none: an empty list), or `None` when nothing is
    /// known of it.
    pub(crate) fn of(&self, domain: &str) -> Option<&[IpAddr]> {
        (self.domain == domain).then_some(&self.addresses[..])
    }
}

/// Whether `ip` in an answer is where a server can be: not loopback, not link-local, and not an address
/// that says "blocked" or "nowhere" (unspecified, and all of `0.0.0.0/8`).
fn of_a_server(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !(a.octets()[0] == 0 || a.is_loopback() || a.is_link_local()),
        IpAddr::V6(a) => {
            !(a == Ipv6Addr::UNSPECIFIED || a.is_loopback() || (a.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// The addresses of servers in `answer`. `None` when it says nothing: a failure, a refusal or a cut answer.
/// "No such name" and "no data" say that there is none.
fn servers_in(answer: &[u8]) -> Option<Vec<IpAddr>> {
    let s = summarize(answer).ok()?;
    if s.header.flags.tc() || !matches!(s.rcode, rcode::NOERROR | rcode::NXDOMAIN) {
        return None;
    }
    let mut out = Vec::new();
    for r in records(answer).ok()?.flatten() {
        if r.section != Section::Answer {
            continue;
        }
        let data = r.rdata(answer);
        let ip = match r.rtype {
            rtype::A => <[u8; 4]>::try_from(data).map(IpAddr::from),
            rtype::AAAA => <[u8; 16]>::try_from(data).map(IpAddr::from),
            _ => continue,
        };
        out.extend(
            ip.ok()
                .map(|ip| ip.to_canonical())
                .filter(|ip| of_a_server(*ip)),
        );
    }
    Some(out)
}

/// Whether `addresses` has one that is not of WrenDNS's `own`.
fn another(addresses: &[IpAddr], own: &[IpAddr]) -> bool {
    addresses.iter().any(|ip| !own.contains(ip))
}

/// What the upstream groups said to one question: every address that one of them gave. `None`: nothing to
/// go by, because one gave no answer and no other gave an address of another server.
fn of_all(said: Vec<Option<Vec<IpAddr>>>, own: &[IpAddr]) -> Option<Vec<IpAddr>> {
    let silent = said.is_empty() || said.iter().any(Option::is_none);
    let all: Vec<IpAddr> = said.into_iter().flatten().flatten().collect();
    (!silent || another(&all, own)).then_some(all)
}

/// One question to every upstream group that a client can be sent to for it, all at once. Dropping
/// this drops the questions.
async fn ask(
    pipeline: &Arc<Pipeline>,
    name: &NameBuf,
    qtype: u16,
    own: &[IpAddr],
) -> Option<Vec<IpAddr>> {
    let mut req = [0u8; 512];
    let len = build_query(&mut req, 1, name, qtype, 1, true, None).ok()?;
    let req: Arc<[u8]> = Arc::from(&req[..len]);
    let mut asked = JoinSet::new();
    for view in pipeline.upstream_views(&req) {
        let (pipeline, req) = (Arc::clone(pipeline), Arc::clone(&req));
        asked.spawn(async move {
            let answer = Box::pin(pipeline.lookup_upstream(&req, view));
            let answer = tokio::time::timeout(TIMEOUT, answer).await.ok()??;
            servers_in(&answer)
        });
    }
    let mut said = Vec::new();
    while let Some(one) = asked.join_next().await {
        said.push(one.ok().flatten());
    }
    of_all(said, own)
}

/// What to keep of the two answers for a domain that had `last`; `None`: they say nothing, so nothing
/// changes. An address of another server than WrenDNS's `own` in one is enough; only both together say
/// that there is none.
fn judge(
    a: Option<Vec<IpAddr>>,
    aaaa: Option<Vec<IpAddr>>,
    last: &[IpAddr],
    own: &[IpAddr],
) -> Option<Vec<IpAddr>> {
    let mut out = match (a, aaaa) {
        (Some(mut a), Some(aaaa)) => {
            a.extend(aaaa);
            a
        }
        // The one without an answer keeps what was last known of its kind.
        (Some(mut a), None) if another(&a, own) => {
            a.extend(last.iter().filter(|ip| ip.is_ipv6()));
            a
        }
        (None, Some(mut aaaa)) if another(&aaaa, own) => {
            aaaa.extend(last.iter().filter(|ip| ip.is_ipv4()));
            aaaa
        }
        _ => return None,
    };
    // Those of other servers first: they are not the ones to cut off.
    out.sort_unstable_by_key(|ip| (own.contains(ip), *ip));
    out.dedup();
    out.truncate(MAX_ADDRESSES);
    Some(out)
}

fn file(src: &Sources) -> PathBuf {
    PathBuf::from(src.config.load().node.data_dir.as_str()).join(FILE)
}

/// What was known before the restart. A file that isn't there or doesn't read says nothing.
pub(crate) async fn load(src: &Arc<Sources>) {
    let path = file(src);
    let read = tokio::task::spawn_blocking(move || std::fs::read(path)).await;
    if let Ok(Ok(bytes)) = read
        && let Ok(known) = serde_json::from_slice::<Known>(&bytes)
    {
        src.pipeline.home_domain_public.store(Arc::new(known));
    }
}

/// Keeps `known`, in memory and for the next start.
async fn keep(src: &Arc<Sources>, known: Known) {
    if **src.pipeline.home_domain_public.load() == known {
        return;
    }
    info!(
        addresses = known.addresses.len(),
        known = !known.domain.is_empty(),
        "what the upstreams answer for the home's domain: updated"
    );
    let path = file(src);
    let body = serde_json::to_vec(&known).unwrap_or_default();
    let forget = known.domain.is_empty();
    src.pipeline.home_domain_public.store(Arc::new(known));
    let written = tokio::task::spawn_blocking(move || {
        if forget {
            std::fs::remove_file(&path)
        } else {
            crate::cloud::identity::write_atomic(&path, &body)
        }
    })
    .await;
    if let Ok(Err(e)) = written {
        debug!("what is known of the home's domain isn't kept for the next start: {e}");
    }
}

/// Looks up the domain that the names in force wait for, and keeps what is said. `false`: no answer,
/// and then nothing changed.
pub(crate) async fn check(src: &Arc<Sources>) -> bool {
    let found = src.pipeline.companion_discovery.load_full();
    let Some(domain) = found.asks() else {
        // Nobody asks: what was known would be old when somebody does again.
        if found.is_worked_out() {
            keep(src, Known::default()).await;
        }
        return true;
    };
    let Ok(name) = NameBuf::from_presentation(domain) else {
        return true;
    };
    let own = found.own();
    let (a, aaaa) = tokio::join!(
        ask(&src.pipeline, &name, rtype::A, own),
        ask(&src.pipeline, &name, rtype::AAAA, own)
    );
    let held = src.pipeline.home_domain_public.load_full();
    let Some(addresses) = judge(a, aaaa, held.of(domain).unwrap_or_default(), own) else {
        return false;
    };
    keep(src, Known::new(domain, addresses)).await;
    true
}

/// Asks every [`EVERY`], and at once when the domain or the upstreams change; `said` is told when what
/// is known changed.
pub(crate) async fn watch(src: Arc<Sources>, said: Arc<Notify>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(POLL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // What was asked last and with which upstreams, and when to ask again.
    let mut asked: Option<(Option<String>, Arc<wrendns_upstream::Router>, Instant)> = None;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        let found = src.pipeline.companion_discovery.load_full();
        if !found.is_worked_out() {
            continue;
        }
        let domain = found.asks().map(str::to_owned);
        let router = Arc::clone(&src.pipeline.current().router);
        if let Some((d, r, again)) = &asked
            && *d == domain
            && Arc::ptr_eq(r, &router)
            && Instant::now() < *again
        {
            continue;
        }
        let before = src.pipeline.home_domain_public.load_full();
        let answered = tokio::select! {
            _ = stop.changed() => return,
            answered = check(&src) => answered,
        };
        let again = Instant::now() + if answered { EVERY } else { RETRY };
        asked = Some((domain, router, again));
        if *src.pipeline.home_domain_public.load_full() != *before {
            said.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    /// REQ: DNS-911 - an address of another server in one answer is enough; only both say that there is
    /// none; nothing else changes what is known.
    #[test]
    fn dns_911_what_two_answers_say() {
        let last = ips(&["192.0.2.7", "2001:db8::7"]);
        let none = Some(Vec::new());
        let own = ips(&["10.20.0.53"]);
        assert_eq!(judge(None, None, &last, &own), None);
        assert_eq!(judge(none.clone(), None, &last, &own), None);
        assert_eq!(judge(None, none.clone(), &[], &own), None);
        assert_eq!(
            judge(none.clone(), none.clone(), &last, &own),
            Some(Vec::new())
        );
        assert_eq!(
            judge(Some(ips(&["192.0.2.8"])), None, &last, &own),
            Some(ips(&["192.0.2.8", "2001:db8::7"]))
        );
        assert_eq!(
            judge(None, Some(ips(&["fd00::8"])), &last, &own),
            Some(ips(&["192.0.2.7", "fd00::8"]))
        );
        assert_eq!(
            judge(Some(ips(&["192.168.1.8"])), none.clone(), &last, &own),
            Some(ips(&["192.168.1.8"]))
        );
        // WrenDNS's own address in one answer says nothing of the other kind.
        let ours = Some(own.clone());
        assert_eq!(judge(ours.clone(), None, &last, &own), None);
        assert_eq!(judge(ours.clone(), none, &last, &own), Some(own.clone()));
        // Another server's address comes first, so that the cut at the most that is kept leaves it.
        let mut many: Vec<IpAddr> = (1..=20).map(|n| IpAddr::from([10, 20, 1, n])).collect();
        let ours = many.clone();
        many.push("192.168.1.80".parse().unwrap());
        let kept = judge(Some(many), Some(Vec::new()), &[], &ours).unwrap();
        assert_eq!(kept[0], "192.168.1.80".parse::<IpAddr>().unwrap());
        assert_eq!(kept.len(), MAX_ADDRESSES);
    }

    /// REQ: DNS-911 - an address of another server from one upstream group is enough; only all of them say
    /// that there is none.
    #[test]
    fn dns_911_what_the_groups_say() {
        let theirs = Some(ips(&["192.168.1.80"]));
        let ours = Some(ips(&["10.20.0.53"]));
        let none = Some(Vec::new());
        let own = ips(&["10.20.0.53"]);
        assert_eq!(of_all(Vec::new(), &own), None, "nobody to ask");
        assert_eq!(of_all(vec![none.clone(), None], &own), None);
        assert_eq!(of_all(vec![none.clone(), none.clone()], &own), none);
        assert_eq!(of_all(vec![none.clone(), theirs.clone()], &own), theirs);
        assert_eq!(of_all(vec![None, theirs.clone()], &own), theirs);
        assert_eq!(of_all(vec![None, ours.clone()], &own), None);
        assert_eq!(of_all(vec![none, ours.clone()], &own), ours);
    }

    /// REQ: DNS-911 - private and public addresses count; loopback, link-local and the answers that block
    /// don't; a failure says nothing.
    #[test]
    fn dns_911_what_one_answer_says() {
        let name = NameBuf::from_presentation("home.example.net").unwrap();
        let answer = |rc: u16, qtype: u16, addresses: &[&str]| {
            let mut req = [0u8; 512];
            let len = build_query(&mut req, 1, &name, qtype, 1, true, None).unwrap();
            let q = wrendns_proto::parse_query(&req[..len]).unwrap();
            let mut out = [0u8; 1500];
            let mut b = wrendns_proto::ResponseBuilder::new(&q, &mut out, rc).unwrap();
            for ip in ips(addresses) {
                match ip {
                    IpAddr::V4(a) => b.answer_a(60, a).unwrap(),
                    IpAddr::V6(a) => b.answer_aaaa(60, a).unwrap(),
                };
            }
            let len = b.finish(None).unwrap();
            servers_in(&out[..len])
        };
        let nowhere = [
            "127.0.0.1",
            "127.255.255.254",
            "169.254.1.1",
            "0.0.0.0",
            "0.1.2.3",
        ];
        assert_eq!(answer(rcode::NOERROR, rtype::A, &nowhere), Some(Vec::new()));
        let nowhere = ["::", "::1", "fe80::1", "febf::1", "::ffff:127.0.0.1"];
        assert_eq!(
            answer(rcode::NOERROR, rtype::AAAA, &nowhere),
            Some(Vec::new())
        );
        let home = [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "192.0.2.7",
        ];
        assert_eq!(answer(rcode::NOERROR, rtype::A, &home), Some(ips(&home)));
        let home = ["fd00::1", "2001:db8::7"];
        assert_eq!(answer(rcode::NOERROR, rtype::AAAA, &home), Some(ips(&home)));
        assert_eq!(
            answer(rcode::NOERROR, rtype::AAAA, &["::ffff:192.168.1.1"]),
            Some(ips(&["192.168.1.1"]))
        );
        assert_eq!(
            answer(rcode::NOERROR, rtype::A, &["127.0.0.1", "192.0.2.7"]),
            Some(ips(&["192.0.2.7"]))
        );
        assert_eq!(answer(rcode::NOERROR, rtype::A, &[]), Some(Vec::new()));
        assert_eq!(answer(rcode::NXDOMAIN, rtype::A, &[]), Some(Vec::new()));
        for failed in [rcode::SERVFAIL, rcode::REFUSED] {
            assert_eq!(answer(failed, rtype::A, &[]), None);
        }
        assert_eq!(servers_in(b"no answer"), None);
    }
}
