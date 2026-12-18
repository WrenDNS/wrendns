// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918 (T31.9c, T31.11b; design section 2.4) - the cross-parser test: the golden export
//! the node's own export code writes (`tests/fixtures/cmdb-export-v1/`, made by the node's test
//! `dsc_918_the_golden_export_fixture_is_what_the_node_writes`; `UPDATE_FIXTURES=1` rewrites it)
//! is read here by the companion's reader and applied.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use crate::node_import::{self, Export};
use crate::tests_11b::{count, db};

fn fixture_pages() -> Vec<String> {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cmdb-export-v1");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "ndjson"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap().replace("\r\n", "\n"))
        .collect()
}

/// REQ: DSC-918 (T31.9c) - the reader takes every page of the node's export, each page names the
/// next one's token (the last none), and the whole import maps the lines as the format says.
#[test]
fn dsc_918_the_companion_imports_the_nodes_golden_export() {
    let pages = fixture_pages();
    assert!(pages.len() >= 3, "{} pages", pages.len());
    let mut ex = Export::default();
    for (i, p) in pages.iter().enumerate() {
        let next = ex.add_page(p).unwrap();
        assert_eq!(next.is_some(), i + 1 < pages.len(), "page {}", i + 1);
    }
    let (_d, db) = db();
    let r = node_import::apply(&db, &ex, 5_000).unwrap();
    assert_eq!((r.pages, r.lines), (4, 24));
    assert_eq!(r.cis, 8);
    assert_eq!(
        r.idents, 5,
        "two MACs, a serial, a device key and a record key"
    );
    assert_eq!(r.crosswalk_rows, 3);
    assert_eq!(r.aliases, 2);
    assert_eq!((r.conflicts, r.skipped, r.unchanged), (0, 0, 0));
    // 8 CIs, 3 records, 4 pins, 2 aliases, 2 port aliases.
    assert_eq!(r.decisions, 19);

    // A name with control characters arrives as the node wrote it (U+FFFD for each).
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM ci WHERE name = 'tab\u{fffd}here\u{fffd}newline\u{fffd}unit'"
        ),
        1
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci WHERE name IS NULL"), 1);
    // The `recdev` key is an identity value of its CI, written with U+241F and no control character.
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM ci_ident WHERE kind = 'recdev'
               AND uid = 'ci_00000000000000000000000000000007'
               AND value = 'unifi\u{241f}cluster-a1/router#devices\u{241f}client:keyless'"
        ),
        1
    );
    // The records are crosswalk rows, `migrated`, with the feed's identities.
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM xwalk WHERE method = 'migrated'
               AND source_system = 'unifi' AND source_instance = 'cluster-a1/router#devices'
               AND source_record_id = 'client:keyless'
               AND uid = 'ci_00000000000000000000000000000007'"
        ),
        1
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM xwalk"), 3);
    // The pins: a link for the record pin, an unlink to a CI, an unlink to no CI at all (`*`),
    // and a plain pin.
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'link'
               AND uid = 'ci_00000000000000000000000000000001'
               AND source_record_id = 'client:kitchen'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'unlink'
               AND uid = 'ci_00000000000000000000000000000003'
               AND source_record_id = 'client:other'"
        ),
        1
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'unlink' AND uid IS NULL
               AND source_record_id = 'client:never-anywhere' AND detail LIKE '%\"b\":\"*\"%'"
        ),
        1
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) FROM decision WHERE kind = 'pin'"),
        1
    );
    // The aliases are permanent, and the port aliases are decisions.
    assert_eq!(count(&db, "SELECT COUNT(*) FROM ci_alias"), 2);
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) FROM decision WHERE kind = 'port_alias'"
        ),
        2
    );

    // A second run of the same export changes nothing.
    let again = node_import::apply(&db, &ex, 6_000).unwrap();
    assert_eq!(
        (
            again.cis,
            again.idents,
            again.crosswalk_rows,
            again.decisions,
            again.aliases
        ),
        (0, 0, 0, 0, 0),
        "{again:?}"
    );
}

/// REQ: DSC-918 (T31.9c) - the reader's rules for the wildcard pin: `*` is a `rec_never` pin's
/// `b` only; a `rec_device` pin to `*`, and a raw U+001F in a key or a pin, are refused.
#[test]
fn dsc_918_the_reader_refuses_a_wildcard_link_and_a_control_character() {
    let pages = fixture_pages();
    let page = pages.last().unwrap();
    let mut ok = Export::default();
    ok.add_page(page).unwrap();
    let bad = |from: &str, to: &str| {
        let text = page.replace(from, to);
        assert_ne!(&text, page, "{from}");
        Export::default().add_page(&text).unwrap_err().to_string()
    };
    let link = bad(
        "\"kind\":\"rec_never\",\"reason\":\"\"",
        "\"kind\":\"rec_device\",\"reason\":\"\"",
    );
    assert!(link.contains("record pin"), "{link}");
    let ctl = bad(
        "client:never-anywhere\",\"at\"",
        "client:never\\u001fanywhere\",\"at\"",
    );
    assert!(ctl.contains("pin line"), "{ctl}");
}
