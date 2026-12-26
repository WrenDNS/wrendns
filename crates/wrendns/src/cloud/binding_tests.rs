// SPDX-License-Identifier: AGPL-3.0-or-later
// REQ: CLD-902 (T36.5; ADR-1120 points 3 and 5; spec/14 §4.4 "Storing, and what follows") — the
// member's copy of the cluster's cloud state: what it holds, that only a caller's state is written,
// and that an older (epoch, seq) never replaces a newer one.

use super::binding::{
    BUILTIN_PORTAL_BASE, BindingFile, BindingStore, CloudState, LinkBinding, NameEntryResult,
    NamesCode, NamesResult, Removal, RemovalAnswer, UnlinkMarker, UnlinkReason, portal_base_ok,
};
use super::identity::{Identity, IdentityError, NodeKind, layout};

fn ident(dir: &std::path::Path) -> Identity {
    Identity::open(
        dir,
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .unwrap()
}

fn state() -> CloudState {
    CloudState {
        binding: LinkBinding {
            tenant_id: "101112131415161718191a1b1c1d1e1f".into(),
            slug: "example".into(),
            suffix: "wrendns.net".into(),
            tunnel_host: "tunnel.wrendns.net".into(),
            issuer_url: "https://issuer.example/".into(),
        },
        portal_base: None,
        linked_at: 1_800_000_000,
        linked_by: "fedcba9876543210".into(),
        needs_new_key: vec![],
        removals: vec![],
        names_seq: 0,
        names_result: None,
        unlink: None,
        key_statements: Vec::new(),
        cluster_key: None,
        device_keys: None,
        view: None,
    }
}

fn file(epoch: u64, seq: u64, slug: &str) -> BindingFile {
    let mut s = state();
    s.binding.slug = slug.into();
    BindingFile::new(epoch, seq, s)
}

#[test]
fn cld_902_the_file_holds_the_specs_fields_and_no_pins() {
    let tmp = tempfile::tempdir().unwrap();
    let id = ident(tmp.path());
    let mut st = state();
    st.portal_base = Some("https://staging.example.test/link/v1/".into());
    st.needs_new_key = vec!["1122334455667788".into()];
    st.removals = vec![
        Removal {
            node_id: "1122334455667788".into(),
            latest_answer: Some(RemovalAnswer::RemovalHeld),
        },
        Removal {
            node_id: "99aabbccddeeff00".into(),
            latest_answer: None,
        },
    ];
    st.unlink = Some(UnlinkMarker {
        reason: UnlinkReason::SlugMoved,
    });
    st.names_seq = 4;
    st.names_result = Some(NamesResult {
        code: NamesCode::NamesStale,
        entries: vec![],
    });
    let bf = BindingFile::new(3, 7, st);
    assert_eq!(id.save_binding(&bf).unwrap(), BindingStore::Stored);
    assert_eq!(id.load_binding().unwrap().unwrap(), bf);

    let js: serde_json::Value =
        serde_json::from_slice(&std::fs::read(id.dir().join(layout::BINDING)).unwrap()).unwrap();
    // ADR-1120 point 3: `{"format": 1, "epoch", "seq", "state": {...}}`.
    let top: Vec<&str> = js.as_object().unwrap().keys().map(String::as_str).collect();
    let mut top = top;
    top.sort_unstable();
    assert_eq!(top, ["epoch", "format", "seq", "state"]);
    assert_eq!(
        (js["format"].clone(), js["epoch"].clone(), js["seq"].clone()),
        (1.into(), 3.into(), 7.into())
    );
    // Point 5's list, and nothing else: no pins, no tunnel CA keys, no certificate.
    let mut keys: Vec<&str> = js["state"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "issuer_url",
            "linked_at",
            "linked_by",
            "names_result",
            "names_seq",
            "needs_new_key",
            "portal_base",
            "removals",
            "slug",
            "suffix",
            "tenant_id",
            "tunnel_host",
            "unlink"
        ]
    );
    assert_eq!(js["state"]["unlink"]["reason"], "slug_moved");
    assert_eq!(js["state"]["removals"][0]["latest_answer"], "removal_held");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = std::fs::metadata(id.dir().join(layout::BINDING)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn cld_902_nothing_in_the_module_makes_a_binding() {
    // Every other operation of the identity leaves binding.json absent: it exists only after a
    // caller hands one in.
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    i.generate_key().unwrap();
    i.save_requests(&super::requests::Requests::default())
        .unwrap();
    i.replace_key().unwrap();
    assert!(!i.dir().join(layout::BINDING).exists());
    assert!(i.load_binding().unwrap().is_none());
}

#[test]
fn cld_902_an_older_epoch_or_sequence_never_replaces_a_newer_one() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    let slug = |i: &Identity| i.load_binding().unwrap().unwrap().state.binding.slug;
    assert_eq!(
        i.save_binding(&file(2, 5, "first-one")).unwrap(),
        BindingStore::Stored
    );
    let before = std::fs::read(i.dir().join(layout::BINDING)).unwrap();

    // The same epoch with a lower or equal seq: stale.
    for seq in [4, 5, 0] {
        assert_eq!(
            i.save_binding(&file(2, seq, "stale-one")).unwrap(),
            BindingStore::Stale,
            "seq {seq}"
        );
    }
    // An older epoch loses whatever its seq.
    for (e, s) in [(1, 9), (1, 1_000_000), (0, u64::MAX)] {
        assert_eq!(
            i.save_binding(&file(e, s, "older-ep")).unwrap(),
            BindingStore::Stale,
            "epoch {e} seq {s}"
        );
    }
    assert_eq!(slug(&i), "first-one");
    assert_eq!(
        std::fs::read(i.dir().join(layout::BINDING)).unwrap(),
        before,
        "a stale copy writes nothing"
    );

    // A higher seq in the same epoch replaces; so does a higher epoch with a lower seq.
    assert_eq!(
        i.save_binding(&file(2, 6, "second-one")).unwrap(),
        BindingStore::Stored
    );
    assert_eq!(slug(&i), "second-one");
    assert_eq!(
        i.save_binding(&file(3, 0, "third-one")).unwrap(),
        BindingStore::Stored
    );
    assert_eq!(slug(&i), "third-one");
    let b = i.load_binding().unwrap().unwrap();
    assert_eq!((b.epoch, b.seq), (3, 0));
    // The rule itself.
    assert!(file(3, 1, "aaaaaa").is_newer_than(&file(3, 0, "aaaaaa")));
    assert!(!file(3, 0, "aaaaaa").is_newer_than(&file(3, 0, "aaaaaa")));
    assert!(!file(2, 99, "aaaaaa").is_newer_than(&file(3, 0, "aaaaaa")));
}

#[test]
fn cld_902_two_racing_copies_leave_the_highest() {
    for _ in 0..10 {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let hs: Vec<_> = (1..=8u64)
            .map(|n| {
                let d = dir.clone();
                std::thread::spawn(move || ident(&d).save_binding(&file(1, n, "racing")).unwrap())
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(ident(&dir).load_binding().unwrap().unwrap().seq, 8);
    }
}

#[test]
fn cld_902_binding_refuses_what_the_node_refuses_at_linking() {
    let tmp = tempfile::tempdir().unwrap();
    let i = ident(tmp.path());
    let bad = |f: &dyn Fn(&mut CloudState)| {
        let mut s = state();
        f(&mut s);
        let b = BindingFile::new(1, 1, s);
        assert!(
            matches!(i.save_binding(&b), Err(IdentityError::Invalid(_))),
            "{b:?}"
        );
    };
    bad(&|s| s.binding.tenant_id = "abc".into());
    bad(&|s| s.binding.tenant_id = "0".repeat(32));
    bad(&|s| s.binding.tenant_id = "0123456789ABCDEF0123456789abcdef".into());
    // The slug rules of ADR-1050 point 3 and ADR-1064 point 2, as spec/14 §4.4 reads them.
    for slug in [
        "examp",
        "example-dev",
        "example-dns",
        "xn--example",
        "abxn--cd",
        "Example",
        "exam_ple",
    ] {
        bad(&|s| s.binding.slug = slug.into());
    }
    // ADR-1120 point 13 (b): a slug is a DNS label, so a hyphen first or last is refused.
    for slug in [
        "-example", "example-", "-examp-", "abxn--cd", "exam-dns", "exam-dev",
    ] {
        bad(&|s| s.binding.slug = slug.into());
    }
    bad(&|s| s.binding.slug = "x".repeat(33));
    bad(&|s| s.binding.suffix = "bad_suffix".into());
    bad(&|s| s.binding.suffix = "a".repeat(254));
    bad(&|s| s.binding.tunnel_host = "tunnel.example.net".into());
    bad(&|s| s.binding.tunnel_host = String::new());
    bad(&|s| s.binding.issuer_url = "http://issuer.example/".into());
    bad(&|s| s.binding.issuer_url = "https://".into());
    bad(&|s| s.binding.issuer_url = format!("https://{}/", "a".repeat(520)));
    bad(&|s| s.linked_by = "abc".into());
    bad(&|s| s.needs_new_key = vec!["abc".into()]);
    bad(&|s| s.needs_new_key = vec!["1122334455667788".into(); 17]);
    bad(&|s| {
        s.removals = vec![Removal {
            node_id: "zz".into(),
            latest_answer: None,
        }];
    });
    // The portal's base address: absolute https, a host, no user information, query or fragment,
    // at most 256 bytes, a path ending in `/`.
    for p in [
        "http://portal.example.test/link/v1/",
        "https://portal.example.test/link/v1",
        "https://user@portal.example.test/link/v1/",
        "https://portal.example.test/link/v1/?x=1",
        "https://portal.example.test/link/v1/#f",
        "https:///link/v1/",
        // ADR-1120 point 13 (f): a host name only, never an IP literal.
        "https://192.0.2.7/link/v1/",
        "https://192.0.2.7:8443/link/v1/",
        "https://[2001:db8::1]/link/v1/",
        "https://[2001:db8::1]:8443/link/v1/",
        // The WHATWG parser reads these as IPv4 addresses too.
        "https://0x7f000001/link/v1/",
        "https://1.2.3.0x4/link/v1/",
        "https://0X7F000001:8443/link/v1/",
        // Present only when it is not the built-in address.
        BUILTIN_PORTAL_BASE,
        &format!("https://portal.example.test/{}/", "a".repeat(250)),
    ] {
        bad(&|s| s.portal_base = Some(p.into()));
    }
    assert!(!i.dir().exists(), "a refused binding writes nothing");
    // TLS names compare ASCII case-insensitively.
    let mut ok = state();
    ok.binding.tunnel_host = "TUNNEL.WrenDNS.net".into();
    ok.portal_base = Some("https://portal.example.test:8443/link/v1/".into());
    i.save_binding(&BindingFile::new(1, 1, ok)).unwrap();
    // A file edited by hand into something invalid, or into another format, is refused on load and
    // left in place for the admin.
    for bytes in [
        &b"{\"format\":1,\"epoch\":1,\"seq\":1,\"state\":{\"tenant_id\":\"x\"}}"[..],
        b"{\"format\":2,\"epoch\":1,\"seq\":1}",
        b"not json",
    ] {
        std::fs::write(i.dir().join(layout::BINDING), bytes).unwrap();
        assert!(i.load_binding().is_err());
        assert_eq!(std::fs::read(i.dir().join(layout::BINDING)).unwrap(), bytes);
    }
}

/// ADR-1120 point 13 (a): the portal's base address is stored only when it is not the built-in one,
/// and absent means the built-in one.
#[test]
fn cld_902_portal_base_defaults_to_the_built_in_address() {
    let mut s = state();
    assert_eq!(s.portal_base(), BUILTIN_PORTAL_BASE);
    assert!(portal_base_ok(BUILTIN_PORTAL_BASE));
    s.portal_base = Some("https://staging.example.test/link/v1/".into());
    assert_eq!(s.portal_base(), "https://staging.example.test/link/v1/");
    assert!(s.validate().is_ok());
}

/// ADR-1120 point 13 (a): the names' sequence and latest result, the removals as
/// `{node_id, latest_answer}`, and one unlink marker with its reason survive a round trip, and the
/// cluster ID is not in the state.
#[test]
fn cld_902_state_keeps_names_removals_and_the_unlink_marker() {
    let mut s = state();
    s.names_seq = 7;
    s.names_result = Some(NamesResult {
        code: NamesCode::NamesRecorded,
        entries: vec![("1122334455667788".into(), NameEntryResult::Taken)],
    });
    s.removals = vec![Removal {
        node_id: "1122334455667788".into(),
        latest_answer: Some(RemovalAnswer::RemovalApplied),
    }];
    s.unlink = Some(UnlinkMarker {
        reason: UnlinkReason::SlugMoved,
    });
    let f = BindingFile::new(2, 9, s);
    let text = serde_json::to_string(&f).unwrap();
    assert!(
        text.contains("\"latest_answer\":\"removal_applied\""),
        "{text}"
    );
    assert!(
        text.contains("\"slug_moved\"") && !text.contains("cluster_id"),
        "{text}"
    );
    let back: BindingFile = serde_json::from_str(&text).unwrap();
    assert_eq!(back, f);
    assert!(back.validate().is_ok());
    let mut bad = f.clone();
    bad.state.names_result = Some(NamesResult {
        code: NamesCode::NamesRecorded,
        entries: vec![("1122334455667788".into(), NameEntryResult::Applied); 65],
    });
    assert!(bad.validate().is_err());
}

/// spec/14 Appendix A `NodeNameResult` and ADR-1117 p70: `name_removed` is one of the six results,
/// and a code this build does not know survives a round trip and is shown as "unknown (<code>)".
#[test]
fn cld_902_name_results_keep_name_removed_and_unknown_codes() {
    let mut s = state();
    s.names_result = Some(NamesResult {
        code: NamesCode::NamesRecorded,
        entries: vec![
            ("1122334455667788".into(), NameEntryResult::Removed),
            (
                "99aabbccddeeff00".into(),
                NameEntryResult::Other("name_odd".into()),
            ),
        ],
    });
    let f = BindingFile::new(1, 1, s);
    let text = serde_json::to_string(&f).unwrap();
    assert!(
        text.contains("\"name_removed\"") && text.contains("\"name_odd\""),
        "{text}"
    );
    let back: BindingFile = serde_json::from_str(&text).unwrap();
    assert_eq!(back, f);
    assert!(back.validate().is_ok());
    assert_eq!(NameEntryResult::Removed.to_string(), "name_removed");
    assert_eq!(
        NameEntryResult::Other("name_odd".into()).to_string(),
        "unknown (name_odd)"
    );
    for c in [
        "name_applied",
        "name_invalid",
        "name_reserved",
        "name_taken",
        "name_unknown",
        "name_removed",
    ] {
        let r = NameEntryResult::from(c.to_owned());
        assert!(!matches!(r, NameEntryResult::Other(_)), "{c}");
        assert_eq!(String::from(r), c);
    }
}
