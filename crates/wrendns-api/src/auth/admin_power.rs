// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003, API-003 (ADR-045 amended; owner decision 2026-12-29) — which identity changes from
//! another node also need the caller's password, checked by the primary.
//!
//! The primary has to take a replica's word for who is signed in there. So a change that hands out
//! or takes over admin power asks for something that a replica does not have: the password of the
//! caller's own account. The primary decides here, from the request and its own records; nothing the
//! replica says about it counts. Whatever this module can't read or doesn't know is asked for.

use axum::http::Method;

use super::roles::PermissionSet;
use super::{Auth, Role};

/// How an identity route is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// It gives nobody admin power, for the reason given.
    Free(&'static str),
    CreateUser,
    ChangeUser,
    CreateToken,
    CreateRole,
    ChangeRole,
    HostedSubject,
    HostedFactor,
}

/// The rule of a forwarded route. A test checks that every one has a rule; one without (`None`)
/// always asks.
pub(crate) fn rule(method: &Method, path: &str) -> Option<Rule> {
    let p: Vec<&str> = path
        .strip_prefix("/api/v1/")?
        .trim_end_matches('/')
        .split('/')
        .collect();
    Some(match (method.as_str(), p.as_slice()) {
        ("POST", ["users"]) => Rule::CreateUser,
        ("PATCH", ["users", _]) => Rule::ChangeUser,
        ("POST", ["tokens"]) => Rule::CreateToken,
        ("POST", ["roles"]) => Rule::CreateRole,
        ("PATCH", ["roles", _]) => Rule::ChangeRole,
        ("PUT", ["cloud", "hosted", "subjects", _]) => Rule::HostedSubject,
        ("POST", ["cloud", "hosted", "subjects", _, "passkeys", "begin"]) => {
            Rule::Free("only a challenge; nothing is stored")
        }
        (_, ["cloud", "hosted", "subjects", _, "totp" | "passkeys", ..]) => Rule::HostedFactor,
        ("POST", ["auth", "password"] | ["auth", "totp", "disable"]) => {
            Rule::Free("the handler checks the caller's password itself")
        }
        ("POST", ["auth", "totp", "setup" | "enable"]) => {
            Rule::Free("the caller's own second factor, only while there is none")
        }
        ("POST", ["displays"]) => Rule::Free("a wall display only reads"),
        (
            "DELETE",
            ["users" | "roles" | "tokens" | "displays", _]
            | ["users", _, "tokens", _]
            | ["cloud", "hosted", "subjects", _],
        ) => Rule::Free("it takes access away"),
        _ => return None,
    })
}

/// Whether permissions reach beyond the built-in operator role.
fn beyond_operator(p: &PermissionSet) -> bool {
    !PermissionSet::preset(Role::Operator).is_superset(p)
}

fn listed_beyond(list: &[String]) -> bool {
    PermissionSet::parse_list(list).map_or(true, |p| beyond_operator(&p))
}

/// The `n`th part of `path`, decoded exactly as axum's `Path` gives it to the handler: `+` stays, a
/// broken `%` escape stays, and bytes that aren't UTF-8 are no value (`None`).
fn path_part(path: &str, n: usize) -> Option<String> {
    let raw = path.split('/').nth(n)?;
    let text = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .ok()?;
    Some(text.into_owned())
}

impl Auth {
    fn admin_level(&self, role: &str) -> bool {
        self.resolve_role(role).map_or(true, |r| {
            r.preset == Some(Role::Admin) || beyond_operator(&r.permissions)
        })
    }

    /// Whether this request, with this node's user IDs in `path`, hands out or takes over admin
    /// power. A body that can't be read counts as one that does. Blocking.
    pub(crate) fn takes_admin_power(&self, method: &Method, path: &str, body: &[u8]) -> bool {
        match rule(method, path) {
            Some(Rule::Free(_)) => false,
            Some(r) => self.judge(r, path, body).unwrap_or(true),
            None => true,
        }
    }

    /// `None`: it can't be told. That includes a user or a subject that the path names and that isn't
    /// found: were the handler to find it all the same, it would act without the password.
    fn judge(&self, rule: Rule, path: &str, body: &[u8]) -> Option<bool> {
        Some(match rule {
            Rule::Free(_) => false,
            Rule::CreateUser => {
                let r: super::routes::CreateUser = serde_json::from_slice(body).ok()?;
                self.admin_level(&r.role)
            }
            Rule::ChangeUser => {
                let r: super::routes::UpdateUser = serde_json::from_slice(body).ok()?;
                let id = path_part(path, 4)?.parse().ok()?;
                let u = self.state.user(id).ok()??;
                let was = self.admin_level(&u.role);
                let raised = r.role.as_deref().is_some_and(|to| {
                    self.admin_level(to) && !to.trim().eq_ignore_ascii_case(&u.role)
                });
                // An admin's way in: the password, the second factor, a sign-in that skips it, or
                // the account itself switched on again.
                let way_in = r.password.is_some()
                    || r.reset_totp == Some(true)
                    || (r.allow_basic_api == Some(true) && !u.allow_basic_api)
                    || (r.disabled == Some(false) && u.disabled);
                raised || (was && way_in)
            }
            Rule::CreateToken => {
                let r: super::routes::CreateToken = serde_json::from_slice(body).ok()?;
                matches!(r.scope, Some(super::Scope::Admin))
                    || r.backup_read == Some(true)
                    || r.scopes
                        .iter()
                        .any(|s| super::agent::is_admin_only_scope(s.trim()))
            }
            Rule::CreateRole => {
                let r: super::roles_api::CreateRoleRequest = serde_json::from_slice(body).ok()?;
                listed_beyond(&r.permissions)
            }
            Rule::ChangeRole => {
                let r: super::roles_api::UpdateRoleRequest = serde_json::from_slice(body).ok()?;
                r.permissions.is_some_and(|p| listed_beyond(&p))
            }
            Rule::HostedSubject => {
                let r: super::hosted::UpsertHostedSubjectRequest =
                    serde_json::from_slice(body).ok()?;
                self.admin_level(&r.role) && r.disabled != Some(true)
            }
            Rule::HostedFactor => {
                let subject = path_part(path, 6)?;
                let s = self.state.hosted_subject(&subject).ok()??;
                self.admin_level(&s.role)
            }
        })
    }
}

#[cfg(test)]
mod tests {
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
}
