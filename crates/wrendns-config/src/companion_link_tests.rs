// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (issue #555; ADR-1236) — a `[[companion]]` entry that is only a link.

use serde_json::{Value, json};

use crate::companion::{CompanionConfig, companion_widened, problems};
use crate::{Config, SafeString};

const LINK: &str = r#"
id = "films"
label = "Films"
icon = "film"
section = "Monitor"
upstream = "https://films.home.example.net"
address = ["192.0.2.50"]
link = true
"#;

fn read(toml: &str) -> CompanionConfig {
    toml::from_str(toml).expect("an entry")
}

fn found(c: CompanionConfig) -> Vec<(String, String)> {
    let mut cfg = Config::default();
    cfg.companion.push(c);
    problems(&cfg)
}

/// The entry as the files write it: no scope and no claim comes from a default, and it reads back as it
/// was written.
#[test]
fn api_906_a_link_needs_no_more_than_its_address() {
    let link = read(LINK);
    assert!(link.link && link.scopes.is_empty() && link.claims.is_empty());
    assert_eq!(found(link.clone()), Vec::new());
    let v = serde_json::to_value(&link).unwrap();
    assert_eq!(v["link"], json!(true));
    assert_eq!(v["scopes"], json!([]));
    assert_eq!(serde_json::from_value::<CompanionConfig>(v).unwrap(), link);
    // Plain HTTP is for a tab only, which a link is.
    let http = read(&LINK.replace("https:", "http:"));
    assert_eq!(found(http), Vec::new());
}

/// A full companion is written as before, without the field: an older member reads it.
#[test]
fn api_906_a_full_companion_is_written_without_the_link_field() {
    let full = read(&LINK.replace("link = true", ""));
    assert!(!full.link);
    assert_eq!(full.scopes, [SafeString::new("companion:self").unwrap()]);
    assert_eq!(full.claims, [SafeString::new("name").unwrap()]);
    let v = serde_json::to_value(&full).unwrap();
    assert!(v.get("link").is_none(), "{v}");
    let off = read(&LINK.replace("link = true", "link = false"));
    assert_eq!(off, full);
}

/// Everything that belongs to a pairing, a frame or the proxy is refused, each by its name; the
/// address rules and the pins stay.
#[test]
fn api_906_a_link_refuses_what_only_a_full_companion_has() {
    for (field, line) in [
        ("scopes", r#"scopes = ["companion:self", "block:write"]"#),
        ("scopes", r#"scopes = ["dns:queries:read"]"#),
        ("claims", r#"claims = ["name", "email"]"#),
        (
            "pages",
            r#"pages = [{ id = "home", label = "Home", path = "/" }]"#,
        ),
        ("request_headers", r#"request_headers = ["x-film"]"#),
        ("product", r#"product = "films.pro""#),
        ("allow_relay", "allow_relay = true"),
        ("blocked_paths", r#"blocked_paths = ["/admin"]"#),
        ("header_timeout_s", "header_timeout_s = 60"),
    ] {
        let errs = found(read(&format!("{LINK}{line}\n")));
        assert_eq!(errs.len(), 1, "{line}: {errs:?}");
        assert_eq!(errs[0].0, format!("companion[0].{field}"));
        assert!(errs[0].1.contains("link = true"), "{errs:?}");
    }
    let bad = |c: CompanionConfig, path: &str| {
        let errs = found(c);
        assert!(errs.iter().any(|(p, _)| p == path), "{path}: {errs:?}");
    };
    bad(
        read(&LINK.replace("192.0.2.50", "127.0.0.1")),
        "companion[0].address[0]",
    );
    bad(
        read(&format!("{LINK}tls_pin = [\"leaf\"]\n")),
        "companion[0].tls_pin[0]",
    );
    bad(
        read(&LINK.replace("films.home.example.net", "192.0.2.50")),
        "companion[0].upstream",
    );
}

/// The change between a link and a full companion asks for the red mark in both directions.
#[test]
fn api_906_a_change_between_link_and_companion_is_guarded_as_a_weakening() {
    let link = serde_json::to_value(read(LINK)).unwrap();
    let full = serde_json::to_value(read(&LINK.replace("link = true", ""))).unwrap();
    let list = |v: &Value| json!({ "companion": [v] });
    assert!(companion_widened(&list(&link), &list(&full)));
    assert!(companion_widened(&list(&full), &list(&link)));
    assert!(companion_widened(&json!({ "companion": [] }), &list(&link)));
    assert!(!companion_widened(&list(&link), &list(&link)));
    let mut renamed = link.clone();
    renamed["label"] = json!("Movies");
    assert!(!companion_widened(&list(&link), &list(&renamed)));
}

/// The fixed icon set is the same for the node, the manifest's schema, the contract and the form, and
/// the web UI can draw each of them.
#[test]
fn api_906_every_place_knows_the_same_icons() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = |p: &str| std::fs::read_to_string(root.join(p)).expect(p);
    let schema: Value =
        serde_json::from_str(&text("docs/companions/schemas/manifest.schema.json")).unwrap();
    let hints = &schema["properties"]["icon_hint"]["enum"];
    let contract = text("docs/companions/contract-v1.md");
    let form = text("ui/src/lib/components/CompanionsCard.svelte");
    let offered: Vec<&str> = form
        .split("const ICONS =\n    '")
        .nth(1)
        .and_then(|s| s.split('\'').next())
        .expect("the form's icons")
        .split(' ')
        .collect();
    let mut known = crate::companion::ALLOWED_ICONS.to_vec();
    known.sort_unstable();
    assert_eq!(offered, known);
    let drawn = text("ui/src/lib/components/Icon.svelte");
    for icon in known {
        assert!(hints.as_array().unwrap().contains(&json!(icon)), "{icon}");
        assert!(contract.contains(&format!("`{icon}`")), "{icon}");
        assert!(drawn.contains(&format!("    {icon}: '")), "{icon}");
    }
}
