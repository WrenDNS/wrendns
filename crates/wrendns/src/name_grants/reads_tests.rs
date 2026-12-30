// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-917 (ADR-1237 point 17) - what the two reads take and tell.

use super::*;

/// Nothing of a URL but where it leads, and nothing at all when that isn't clear.
#[test]
fn api_917_an_address_of_home_assistant_is_only_where_it_leads() {
    for (url, want) in [
        ("http://ha.example.net:8123", "http://ha.example.net:8123"),
        ("https://ha.example.net/", "https://ha.example.net"),
        ("http://192.0.2.9:8123/x?y=1#z", "http://192.0.2.9:8123"),
        ("http://[2001:db8::9]:8123/", "http://[2001:db8::9]:8123"),
        ("https://someone@ha.example.net", "https://ha.example.net"),
        ("https://a@b@ha.example.net", "https://ha.example.net"),
    ] {
        assert_eq!(origin(url).as_deref(), Some(want), "{url}");
    }
    for url in [
        // Where the user info ends isn't clear: the first part could be of it.
        "https://ha.example.net/x@other.example.net",
        "https://ha.example.net?x@other.example.net",
        "https://ha.example.net\\x@other.example.net",
        "https://ha.example.net:word",
        "https://ha.example.net:99999",
        "https://[word]:1",
        "https://",
        "ftp://ha.example.net",
        "ha.example.net",
    ] {
        assert_eq!(origin(url), None, "{url}");
    }
}

#[test]
fn api_917_a_lookup_names_single_addresses() {
    let body = |a: &[&str]| serde_json::json!({ "addresses": a }).to_string();
    let got = parse(&body(&["192.0.2.1", "::ffff:192.0.2.1", "2001:DB8::1"])).unwrap();
    assert_eq!(got.len(), 2, "one address in two forms is one");
    let many: Vec<String> = (0..33).map(|i| format!("192.0.2.{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(parse(&body(&many[..32])).is_ok());
    for bad in [
        &many[..],
        &[],
        &["*"],
        &["192.0.2.0/24"],
        &["192.0.2.1-192.0.2.9"],
        &["tv"],
    ] {
        assert!(parse(&body(bad)).is_err(), "{bad:?}");
    }
    assert!(parse(r#"{"addresses":["192.0.2.1"],"all":true}"#).is_err());
}
