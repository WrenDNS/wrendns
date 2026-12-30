// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of `admin_power.rs`.

use super::*;

fn auth() -> Auth {
    let state = std::sync::Arc::new(wrendns_store::state::State::in_memory().unwrap());
    let a = Auth::new(state, super::super::Settings::default());
    for (name, role) in [
        ("root", Role::Admin),
        ("vera", Role::Viewer),
        ("off", Role::Admin),
    ] {
        a.create_user(name, "correct horse battery", role, false, 1)
            .unwrap();
    }
    let off = a.state.user_by_name("off").unwrap().unwrap().id;
    a.state.update_user(off, None, Some(true), None).unwrap();
    for (sub, role) in [
        ("boss", "admin"),
        ("a b", "admin"),
        ("a+b", "admin"),
        ("%+f", "admin"),
        ("guest", "viewer"),
        ("g+1", "viewer"),
    ] {
        a.state
            .upsert_hosted_subject(sub, "https://i.example", role, None, false, "root", 1)
            .unwrap();
    }
    a
}

fn check(a: &Auth, method: &str, path: &str, body: &str, want: bool) {
    let path = format!("/api/v1/{path}");
    let got = a.takes_admin_power(&method.parse().unwrap(), &path, body.as_bytes());
    assert_eq!(got, want, "{method} {path} {body}");
}

/// REQ: CLU-003 (owner decision 2026-12-29) — users: what asks for the password and what
/// doesn't.
#[test]
fn clu_003_the_user_changes_that_give_admin_power() {
    let a = auth();
    let id = |n: &str| a.state.user_by_name(n).unwrap().unwrap().id;
    for (role, want) in [("admin", true), ("ADMIN ", true), ("operator", false)] {
        let body =
            format!(r#"{{"username":"x","password":"another long password","role":"{role}"}}"#);
        check(&a, "POST", "users", &body, want);
    }
    check(&a, "POST", "users", "not json", true);
    for (who, body, want) in [
        ("vera", r#"{"role":"admin"}"#, true),
        ("vera", r#"{"role":"operator"}"#, false),
        ("vera", r#"{"password":"another long password"}"#, false),
        ("vera", r#"{"resetTotp":true}"#, false),
        ("root", r#"{"password":"another long password"}"#, true),
        (
            "root",
            r#"{"password":"another long password","role":"viewer"}"#,
            true,
        ),
        ("root", r#"{"resetTotp":true}"#, true),
        ("root", r#"{"allowBasicApi":true}"#, true),
        ("root", r#"{"role":"viewer"}"#, false),
        ("root", r#"{"disabled":true}"#, false),
        ("off", r#"{"disabled":false}"#, true),
    ] {
        check(&a, "PATCH", &format!("users/{}", id(who)), body, want);
    }
    // A user that isn't found, or an ID that can't be read, asks.
    for path in ["users/999", "users/x", "users/%ff"] {
        check(&a, "PATCH", path, r#"{"role":"viewer"}"#, true);
    }
}

/// REQ: CLU-003 (owner decision 2026-12-29) — tokens, roles and hosted sign-ins.
#[test]
fn clu_003_the_other_changes_that_give_admin_power() {
    let a = auth();
    for (method, path, body, want) in [
        ("POST", "tokens", r#"{"name":"t","scope":"admin"}"#, true),
        ("POST", "tokens", r#"{"name":"t","backupRead":true}"#, true),
        (
            "POST",
            "tokens",
            r#"{"name":"t","kind":"agent","scopes":["cluster:admin"]}"#,
            true,
        ),
        (
            "POST",
            "tokens",
            r#"{"name":"t","kind":"agent","scopes":["companion:cmdb:admin"]}"#,
            true,
        ),
        ("POST", "tokens", r#"{"name":"t","scope":"write"}"#, false),
        ("POST", "tokens", r#"{"name":"t"}"#, false),
        (
            "POST",
            "roles",
            r#"{"name":"r","permissions":["records:read"]}"#,
            false,
        ),
        (
            "POST",
            "roles",
            r#"{"name":"r","permissions":["what:ever"]}"#,
            true,
        ),
        ("PATCH", "roles/r", r#"{"description":"d"}"#, false),
        (
            "PUT",
            "cloud/hosted/subjects/n",
            r#"{"role":"admin"}"#,
            true,
        ),
        (
            "PUT",
            "cloud/hosted/subjects/boss",
            r#"{"role":"admin","disabled":true}"#,
            false,
        ),
        (
            "PUT",
            "cloud/hosted/subjects/n",
            r#"{"role":"viewer"}"#,
            false,
        ),
        ("POST", "cloud/hosted/subjects/boss/totp/setup", "", true),
        ("DELETE", "cloud/hosted/subjects/a%20b/totp", "", true),
        (
            "POST",
            "cloud/hosted/subjects/boss/passkeys/finish",
            "{}",
            true,
        ),
        ("DELETE", "cloud/hosted/subjects/boss/passkeys/k", "", true),
        ("POST", "cloud/hosted/subjects/guest/totp/setup", "", false),
        ("POST", "something/new", "{}", true),
    ] {
        check(&a, method, path, body, want);
    }
    // By hand: the kinds that only an admin has, and some that an operator has too.
    let admin_only = [
        "guarded",
        "secrets",
        "routers",
        "dns_providers",
        "dhcp",
        "companions",
        "cloud",
        "dnstap",
        "telemetry",
        "oidc_providers",
        "discovery",
        "cluster",
        "updates",
        "access",
        "users",
        "audit",
        "pihole",
        "backup",
    ];
    let shared = ["records", "rules", "lists", "groups"];
    for (kinds, want) in [(&admin_only[..], true), (&shared[..], false)] {
        for kind in kinds {
            let list = format!(r#""permissions":["{kind}:read","{kind}:update"]"#);
            let parsed = PermissionSet::parse_list(&[format!("{kind}:update")]);
            assert!(parsed.is_ok(), "{kind} is a kind of permission");
            check(
                &a,
                "POST",
                "roles",
                &format!(r#"{{"name":"r",{list}}}"#),
                want,
            );
            check(&a, "PATCH", "roles/r", &format!("{{{list}}}"), want);
        }
    }
}

/// REQ: CLU-003 — a hosted subject is looked up under the very name that the handler gets, and
/// one that isn't found asks.
#[test]
fn clu_003_a_subject_is_read_from_the_path_as_the_handler_reads_it() {
    let a = auth();
    for (part, want) in [
        ("a+b", true),
        ("a%2Bb", true),
        ("a%2bb", true),
        ("a%20b", true),
        ("%+f", true),
        ("%25+f", true),
        ("nobody", true),
        ("%ff", true),
        ("guest", false),
        ("g+1", false),
        ("g%2B1", false),
        ("g%201", true),
    ] {
        let path = format!("cloud/hosted/subjects/{part}/totp/setup");
        check(&a, "POST", &path, "", want);
    }
}

/// REQ: API-016 (ADR-1235, owner decision 2026-12-30) — adding or changing a sign-in provider asks,
/// whatever its roles or its body.
#[test]
fn api_016_a_sign_in_provider_always_asks() {
    let a = auth();
    for body in [r#"{"default_role":"viewer"}"#, r#"{"issuer":"x"}"#, ""] {
        check(&a, "PUT", "oidc-providers/home", body, true);
    }
}

/// REQ: API-917 (ADR-1237 point 4) — what lets a companion ask, or gives it something, needs the password on
/// another node; what takes away doesn't.
#[test]
fn api_917_an_approval_needs_the_password_and_a_removal_does_not() {
    let a = auth();
    for path in ["window", "match", "approve", "confirm", "films/address"] {
        check(&a, "POST", &format!("name-grants/{path}"), "{}", true);
    }
    check(&a, "PATCH", "name-grants/films", "{}", true);
    for path in ["refuse", "window/clear"] {
        check(&a, "POST", &format!("name-grants/{path}"), "{}", false);
    }
    check(&a, "DELETE", "name-grants/window", "", false);
    check(&a, "DELETE", "name-grants/films", "", false);
}
