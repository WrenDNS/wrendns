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
    /// Every one: a provider says who signs in, and with which role.
    SignInProvider,
    /// REQ: API-917 (ADR-1237 point 4) — every change that lets a companion ask, or gives it something: the
    /// request for it comes from outside, and a node that was taken over could approve its own.
    NameGrant,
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
        ("PUT", ["oidc-providers", _]) => Rule::SignInProvider,
        ("POST", ["displays"]) => Rule::Free("a wall display only reads"),
        // REQ: API-906 (ADR-1234) — what such a token may call is fixed by `companion_allows`.
        ("POST", ["companions", _, "token"]) => Rule::Free(
            "a companion token never has more than the operator role, on the few routes and scopes that an administrator gave the companion when registering it",
        ),
        (
            "POST",
            ["companions", "self", "token", "rotated"] | ["companions", "self", "name-key"],
        ) => Rule::Free("the companion's own token, which the primary checks by its value"),
        ("POST", ["name-grants", "refuse"] | ["name-grants", "window", "clear"]) => {
            Rule::Free("it ends requests and gives nothing")
        }
        // REQ: API-918 — revoking a companion's certificates has the rules of a change of a grant.
        ("POST" | "PATCH", ["name-grants", ..])
        | ("POST", ["certificates", "_companions", "revoke"]) => Rule::NameGrant,
        ("DELETE", ["name-grants", _]) => Rule::Free("it takes a companion's names away"),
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
            Rule::SignInProvider | Rule::NameGrant => true,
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
#[path = "admin_power_tests.rs"]
mod tests;
