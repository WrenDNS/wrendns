// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DNS-006, UPS-007, DNS-009 (ADR-1209) — the answers of one upstream group are never given to the
//! clients of another, whatever a reload or a restart does to the order of the groups.

use std::sync::Arc;
use std::time::Instant;

use wrendns_config::Config;
use wrendns_proto::{NameBuf, ResponseBuilder, build_query, parse_query, rcode, rtype};
use wrendns_upstream::Question;

use crate::pipeline::Pipeline;
use crate::pipeline::tests_support::{answer_bytes, pipeline_from};

const NAME: &str = "portal.example.com";
const BASE: &str = "[[upstream]]\nname = \"plain\"\nurl = \"udp://127.0.0.1:9\"\n\
    [[upstream]]\nname = \"safe\"\nurl = \"udp://127.0.0.1:10\"\n";
const DEFAULT: &str = "[[upstream_group]]\nname = \"default\"\nmembers = [\"plain\"]\n";
const FAMILY: &str = "[[upstream_group]]\nname = \"family\"\nmembers = [\"safe\"]\n";
const LAB: &str = "[[upstream_group]]\nname = \"lab\"\nmembers = [\"plain\"]\n";
const KIDS: &str =
    "[[group]]\nname = \"kids\"\nnetworks = [\"10.0.1.0/24\"]\nupstreams = \"family\"\n";
const KIDS_IN_LAB: &str =
    "[[group]]\nname = \"kids\"\nnetworks = [\"10.0.1.0/24\"]\nupstreams = \"lab\"\n";

const FROM_PLAIN: [u8; 4] = [192, 0, 2, 1];
const FROM_SAFE: [u8; 4] = [192, 0, 2, 2];
const KID: &str = "10.0.1.9";
const ADULT: &str = "10.0.2.9";

fn parse(parts: &[&str]) -> Config {
    toml::from_str(&format!("{BASE}{}", parts.concat())).unwrap()
}

/// A node with the answer that each of the two upstream groups gave for the name in its cache.
fn warm(parts: &[&str]) -> Arc<Pipeline> {
    let p = pipeline_from(&parse(parts));
    put(&p, &["default"], FROM_PLAIN);
    put(&p, &["kids", "default"], FROM_SAFE);
    assert_eq!(
        (cached(&p, KID), cached(&p, ADULT)),
        (Some(FROM_SAFE), Some(FROM_PLAIN))
    );
    p
}

fn put(p: &Pipeline, groups: &[&str], ip: [u8; 4]) {
    let n = NameBuf::from_presentation(NAME).unwrap();
    let mut buf = [0u8; 512];
    let len = build_query(&mut buf, 7, &n, rtype::A, 1, true, None).unwrap();
    let q = parse_query(&buf[..len]).unwrap();
    let mut out = [0u8; 512];
    let mut b = ResponseBuilder::new(&q, &mut out, rcode::NOERROR).unwrap();
    b.answer_a(300, ip.into()).unwrap();
    let len = b.finish(None).unwrap();
    let st = p.current();
    let sel = st.router.select(&Question::from_query(&q), groups).unwrap();
    let key = p.key(&q, sel.view);
    p.cache
        .insert(&key, &q, &out[..len], Instant::now())
        .unwrap();
}

/// The address the cache gives `client`; `None` when an upstream has to be asked.
fn cached(p: &Arc<Pipeline>, client: &str) -> Option<[u8; 4]> {
    let m = answer_bytes(p, NAME, client)?;
    let has = |ip: &[u8; 4]| m.windows(4).any(|w| w == ip);
    [FROM_PLAIN, FROM_SAFE].into_iter().find(has)
}

fn reload(p: &Arc<Pipeline>, parts: &[&str]) {
    let (router, policy) = crate::server::build_dynamic(&parse(parts), None).unwrap();
    p.reload(router, policy);
}

#[test]
fn dns_006_a_reload_that_moves_upstream_groups_mixes_no_answers() {
    // Swapped, in both orders, and with a group added before them: each keeps its own answers.
    for (old, new) in [
        (
            [DEFAULT, FAMILY, KIDS].as_slice(),
            [FAMILY, DEFAULT, KIDS].as_slice(),
        ),
        (&[FAMILY, DEFAULT, KIDS], &[DEFAULT, FAMILY, KIDS]),
        (&[DEFAULT, FAMILY, KIDS], &[LAB, DEFAULT, FAMILY, KIDS]),
    ] {
        let p = warm(old);
        reload(&p, new);
        assert_eq!(
            (cached(&p, KID), cached(&p, ADULT)),
            (Some(FROM_SAFE), Some(FROM_PLAIN))
        );
    }
    // Another group in the place of one that is gone starts with nothing, and so does the first one
    // when it comes back.
    let p = warm(&[DEFAULT, FAMILY, KIDS]);
    reload(&p, &[DEFAULT, LAB, KIDS_IN_LAB]);
    assert_eq!(
        (cached(&p, KID), cached(&p, ADULT)),
        (None, Some(FROM_PLAIN))
    );
    reload(&p, &[DEFAULT, FAMILY, KIDS]);
    assert_eq!(
        (cached(&p, KID), cached(&p, ADULT)),
        (None, Some(FROM_PLAIN))
    );
}

/// REQ: DNS-009 — the dump of a node that was reloaded gives each group its own answers after the
/// restart, and leaves out those of a group that is gone.
#[test]
fn dns_009_a_dump_after_a_reload_mixes_no_answers() {
    let dir = tempfile::tempdir().unwrap();
    let restarted = |p: &Arc<Pipeline>, parts: &[&str]| {
        let mut cfg = parse(parts);
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        crate::server::save_cache(&cfg, &p.cache, &p.current().router);
        let next = pipeline_from(&cfg);
        let warm = crate::server::load_cache(&cfg, &next.cache, &next);
        ((cached(&next, KID), cached(&next, ADULT)), warm.loaded)
    };
    let p = warm(&[DEFAULT, FAMILY, KIDS]);
    let moved = [LAB, FAMILY, DEFAULT, KIDS];
    reload(&p, &moved);
    assert_eq!(
        restarted(&p, &moved),
        ((Some(FROM_SAFE), Some(FROM_PLAIN)), Some(2))
    );
    let gone = [DEFAULT, LAB, KIDS_IN_LAB];
    reload(&p, &gone);
    assert_eq!(restarted(&p, &gone), ((None, Some(FROM_PLAIN)), Some(1)));
}
