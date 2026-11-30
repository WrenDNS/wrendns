// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903, OPS-904 (ADR-1125 point 17) — the fixes after the closure checks of T43.2 and
//! T43.3, and the fetch child's resolver after main's node resolver (T26.8) was merged.

/// REQ: OPS-903, UPS-009 (ADR-1125 point 17a) — the fetch child resolves through a resolver
/// that no node state configured: its state is the fixed one (no bootstrap servers, no
/// upstreams, no listeners, no block-list explainer, `/etc/resolv.conf`), the child's code never
/// configures the node resolver or reads the node's configuration, and `get_blocks` builds its
/// client on that resolver, not on the process-wide one.
#[test]
fn ops_903_fetch_child_resolver_is_never_configured_from_node_state() {
    assert!(
        crate::updatehelper::fetch::child_resolver().reads_no_node_state(),
        "the fetch child's resolver carries node state"
    );
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/updatehelper");
    let read = |f: &str| std::fs::read_to_string(src.join(f)).unwrap();
    let fetch = read("fetch.rs");
    let blocks = fetch
        .split("pub(crate) fn get_blocks(")
        .nth(1)
        .expect("get_blocks is in fetch.rs");
    assert!(blocks.contains("Client::new(Arc::new(child_resolver())"));
    let child = read("child.rs");
    for forbidden in [
        "node_resolver::configure",
        "node_resolver::shared",
        "wrendns_config::",
        "Config::load",
    ] {
        assert!(
            !child.contains(forbidden) && !blocks.contains(forbidden),
            "the fetch child's code names {forbidden}"
        );
    }
}
