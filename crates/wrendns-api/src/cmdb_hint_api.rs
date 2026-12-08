// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-919, DSC-901 (T31.10a; ADR-1118 point 2 and note (b)) - the CMDB companion's display
//! hint: `PUT /api/v1/clients/{id}/cmdb-hint`. The companion's only write to the node is a hint for
//! one registry device (its `uid`, a confirmed name and a confirmed class), shown beside the
//! configured name with "from the CMDB" and never used for a DNS name, a matcher, a group or a
//! policy. Operators may write one; an agent token needs the `cmdb:writeback` scope, which is in no
//! default or wildcard grant, and a token restricted to a group cannot write one at all. Audited as
//! `client.cmdb_hint`.

use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::Shared;
use crate::auth::routes::{body, principal, reason, remote};
use crate::auth::{Auth, Role};
use crate::problem::{Code, Problem};

/// The longest hint name, in bytes after the DSC-015 cleaning (DSC-919).
pub const NAME_MAX: usize = 64;
/// A hint older than this is shown as stale (7 days); it is never removed by time.
pub const STALE_AFTER_SECS: u64 = 7 * 86_400;
/// The closed list of classes a hint may carry: the device classes of the companion's class
/// compatibility table (`docs/design/cmdb-companion.md` section 5.6).
pub const CLASSES: &[&str] = &[
    "computer",
    "phone",
    "tablet",
    "tv",
    "iot",
    "camera",
    "printer",
    "server",
    "hypervisor_host",
    "virtual_machine",
    "workload",
    "network",
    "unknown",
];

/// The hint a companion sends (`PUT /api/v1/clients/{id}/cmdb-hint`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CmdbHintInput {
    /// The companion's uid of the configuration item: `ci_` and 32 lowercase hexadecimal
    /// characters. It is the companion's key, kept apart from the device's registry ID.
    #[schema(example = "ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0")]
    pub uid: String,
    /// The confirmed name: at most 64 bytes once control and hidden format characters are taken
    /// out (DSC-015), and not empty.
    #[schema(example = "Office printer")]
    pub name: String,
    /// The confirmed class, one of `computer`, `phone`, `tablet`, `tv`, `iot`, `camera`,
    /// `printer`, `server`, `hypervisor_host`, `virtual_machine`, `workload`, `network` and
    /// `unknown`. Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "printer")]
    pub class: Option<String>,
}

/// A device's CMDB hint as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CmdbHintInfo {
    /// The companion's uid of the configuration item.
    #[schema(example = "ci_0f1e2d3c4b5a69788796a5b4c3d2e1f0")]
    pub uid: String,
    /// The confirmed name; a hashed label at privacy level 1 and above (`nameHidden`).
    #[schema(example = "Office printer")]
    pub name: String,
    /// The confirmed class, when the companion gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(example = "printer")]
    pub class: Option<String>,
    /// When the companion last wrote it (Unix seconds).
    #[schema(example = 1_764_547_200)]
    pub at: u64,
    /// Older than 7 days: shown marked stale (it is never removed by time).
    #[serde(default)]
    pub stale: bool,
    /// `name` is hashed (privacy level 1 and above): it cannot be read or copied.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub name_hidden: bool,
}

/// What a hint write did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CmdbHintChange {
    /// The device's registry ID.
    #[schema(example = "dev_6f1c2a9e0b7d4c3f8a5e1d2c3b4a5f60")]
    pub id: String,
    /// The configuration version after the write (the hint travels to every node with it).
    pub config_version: u64,
    /// The hint it replaced, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<CmdbHintInfo>,
    /// The hint now.
    pub after: CmdbHintInfo,
}

/// A checked hint write, as the backend (and a forwarded write to the primary) takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdbHintWrite {
    /// The registry ID the path named (only an ID: a caller never chooses one, and a hint is for a
    /// registry entry, not a name).
    pub id: String,
    pub uid: String,
    /// Cleaned (DSC-015) and at most [`NAME_MAX`] bytes.
    pub name: String,
    pub class: Option<String>,
    /// Who wrote it (stored with the entry).
    pub by: String,
    /// REQ: DSC-919, API-014 (review of T31.10a) - the caller's role (a token's scope applied), as
    /// the entry node vouches for it: the node that stores the hint checks it again ([`recheck`]).
    /// `None` is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// The agent token's grant when an agent asks (its scopes and group), checked again where the
    /// hint is stored. `None` for a person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<CmdbHintAgent>,
}

/// What a hint write carries of an agent token's grant (REQ: DSC-919, AGT-004).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CmdbHintAgent {
    pub scopes: std::collections::BTreeSet<String>,
    /// Restricted to this client group (such a token cannot write a hint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// The longest writer (`by`) a hint write takes, in bytes: the caller's actor name.
const BY_MAX: usize = 256;

/// The most bytes of the entry node's name the primary adds to a forwarded hint's writer.
const VIA_MAX: usize = 64;

/// The longest writer a stored hint takes: the actor name and ` via <entry node>`.
const STORED_BY_MAX: usize = BY_MAX + " via ".len() + VIA_MAX;

/// REQ: DSC-919, API-014 (review of T31.10a) - a hint write checked again by the node that stores
/// it, whichever node it came through: the caller is an operator, or an agent with
/// `cmdb:writeback` and no group; the path names a registry ID; the uid, name and class pass
/// [`check`] with the name already in its cleaned form; and `by` is a short actor name without
/// control characters.
/// A forwarded write is stored only if the entry node's own checks would have let it through.
/// This is the check of a write as the caller (or a member) sent it; the store checks it again
/// with [`recheck_stored`], once the primary has added the entry node ([`by_via`]).
pub fn recheck(w: &CmdbHintWrite) -> Result<(), Problem> {
    recheck_by(w, BY_MAX)
}

/// REQ: DSC-919, API-014 (review 2 of T31.10a) - [`recheck`] where the hint is stored: the same
/// checks, with room in `by` for the ` via <entry node>` the primary adds to a forwarded write
/// (checked as it came by [`recheck`] first), so a writer taken directly is taken through a
/// member too.
pub fn recheck_stored(w: &CmdbHintWrite) -> Result<(), Problem> {
    recheck_by(w, STORED_BY_MAX)
}

/// REQ: DSC-919, CLU-002 (review 2 of T31.10a) - a forwarded hint's writer with the entry node it
/// came through: the node's name without control characters and cut to [`VIA_MAX`] bytes (at a
/// character boundary), so the result fits [`recheck_stored`] whenever `by` fits [`recheck`]. The
/// audit record names the node in full.
pub fn by_via(by: &str, via: &str) -> String {
    let mut node = String::new();
    for c in via.chars().filter(|c| !c.is_control()) {
        if node.len() + c.len_utf8() > VIA_MAX {
            break;
        }
        node.push(c);
    }
    format!("{by} via {node}")
}

fn recheck_by(w: &CmdbHintWrite, by_max: usize) -> Result<(), Problem> {
    let forbidden = |why: &str| Err(Problem::new(Code::Forbidden, why.to_owned()));
    match w.role {
        Some(r) if r >= Role::Operator => {}
        Some(_) => return forbidden("writing a CMDB hint needs the operator role"),
        None => return forbidden("a CMDB hint write must say the caller's role"),
    }
    if let Some(a) = &w.agent {
        if !a.scopes.contains("cmdb:writeback") {
            return forbidden("this needs the `cmdb:writeback` scope");
        }
        if a.group.is_some() {
            return forbidden("a token restricted to a group can't write a CMDB hint");
        }
    }
    if !wrendns_config::is_device_id(&w.id) {
        return Err(Problem::not_found(format!(
            "no device has the registry ID `{}`",
            w.id
        )));
    }
    let clean = check(&CmdbHintInput {
        uid: w.uid.clone(),
        name: w.name.clone(),
        class: w.class.clone(),
    })?;
    if clean != w.name {
        return Err(Problem::invalid(
            "`name`: must be sent in its cleaned form (no control or hidden characters, trimmed)",
        ));
    }
    if w.by.trim().is_empty() || w.by.len() > by_max || w.by.chars().any(char::is_control) {
        return Err(Problem::invalid(
            "the writer's name must be short and hold no control characters",
        ));
    }
    Ok(())
}

/// Whether `s` is a companion uid: `ci_` and exactly 32 lowercase hexadecimal characters.
pub fn is_uid(s: &str) -> bool {
    s.strip_prefix("ci_").is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Checks a hint: the uid's form, the cleaned name's length, the class against the closed list.
/// Returns the cleaned name.
pub fn check(input: &CmdbHintInput) -> Result<String, Problem> {
    if !is_uid(&input.uid) {
        return Err(Problem::invalid(
            "`uid`: must be `ci_` followed by 32 lowercase hexadecimal characters",
        ));
    }
    // REQ: DSC-015 - cleaned first (nothing is cut here: the cut is at the input's own length),
    // then measured.
    let name = wrendns_observation::clean_text(&input.name, input.name.len());
    if name.is_empty() {
        return Err(Problem::invalid(
            "`name`: must not be empty once control and hidden characters are taken out",
        ));
    }
    if name.len() > NAME_MAX {
        return Err(Problem::invalid(format!(
            "`name`: at most {NAME_MAX} bytes once control and hidden characters are taken out"
        )));
    }
    if let Some(c) = &input.class
        && !CLASSES.contains(&c.as_str())
    {
        return Err(Problem::invalid(format!(
            "`class`: one of {}",
            CLASSES.join(", ")
        )));
    }
    Ok(name)
}

/// The route (operator; agents: `cmdb:writeback`).
pub(crate) fn routes(backend: Shared, auth: Arc<Auth>) -> Router {
    Router::new()
        .route("/api/v1/clients/{id}/cmdb-hint", put(put_cmdb_hint))
        .with_state((backend, auth))
}

/// Set a device's CMDB hint (DSC-919).
///
/// The CMDB companion's only write to the node: for the registry device `id`, the
/// configuration item's `uid`, the confirmed `name` and, optionally, the confirmed `class`. The
/// node keeps one hint per device, replacing the last; the web UI shows it beside the configured
/// name with "from the CMDB", marked stale after 7 days, and a person may copy the name into the
/// configuration. The hint never names the device in DNS, matches a client, chooses a group or
/// applies a policy, and the configured name always comes first. `id` must be a registry ID the
/// node holds (a configured name is not taken here). Needs the operator role; an agent token
/// needs the `cmdb:writeback` scope (in no default or wildcard grant) and cannot be restricted to
/// a group. Audited as `client.cmdb_hint`.
#[utoipa::path(put, path = "/api/v1/clients/{id}/cmdb-hint", tag = "config",
    params(("id" = String, Path, description = "The device's registry ID (`ci_…` or `dev_…`).")),
    request_body = CmdbHintInput,
    responses(
        (status = 200, body = CmdbHintChange, description = "Stored; every node shows it with the next configuration version."),
        (status = 400, body = Problem, description = "A uid of the wrong form, an empty or too long name, or a class not on the list."),
        (status = 403, body = Problem, description = "An agent token without `cmdb:writeback`, or one restricted to a group."),
        (status = 404, body = Problem, description = "No configured device has this registry ID."),
        (status = 409, body = Problem, description = "The cluster is pinned to a version, or this node is a read-only replica."),
    ))]
pub(crate) async fn put_cmdb_hint(
    State((backend, auth)): State<(Shared, Arc<Auth>)>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    b: Result<Json<CmdbHintInput>, JsonRejection>,
) -> Response {
    let input = match body(b) {
        Ok(i) => i,
        Err(p) => return p.into_response(),
    };
    let p = match principal(&ext) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    // REQ: DSC-919 - a hint is for a registry entry: anything that is not an ID names none.
    if !wrendns_config::is_device_id(&id) {
        return Problem::not_found(format!("no device has the registry ID `{id}`"))
            .hint("GET /api/v1/clients lists the configured devices with their IDs.")
            .into_response();
    }
    let name = match check(&input) {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let actor = auth.actor(&p, remote(&auth, &ext, &headers), reason(&headers));
    let effective_role = if p.is_custom_role
        && p.permissions
            .contains(crate::auth::ObjectKind::Clients, crate::auth::Verb::Update)
    {
        Role::Operator
    } else {
        p.role
    };
    let w = CmdbHintWrite {
        id: id.clone(),
        uid: input.uid,
        name,
        class: input.class,
        by: actor.name.clone(),
        role: Some(effective_role),
        agent: p.agent.as_ref().map(|a| CmdbHintAgent {
            scopes: a.scopes.clone(),
            group: a.group.clone(),
        }),
    };
    // REQ: DSC-919 (review 2 of T31.10a) - the entry node's own check, with the writer as the
    // caller is named (the store allows for the entry node the primary adds to a forwarded one).
    if let Err(e) = recheck(&w) {
        return e.into_response();
    }
    match backend.write_cmdb_hint(w).await {
        Ok(c) => {
            auth.record(
                &actor,
                "client.cmdb_hint",
                &id,
                &serde_json::json!({ "before": c.before, "after": c.after, "configVersion": c.config_version }),
            );
            Json(c).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(uid: &str, name: &str, class: Option<&str>) -> CmdbHintInput {
        CmdbHintInput {
            uid: uid.to_owned(),
            name: name.to_owned(),
            class: class.map(str::to_owned),
        }
    }

    const UID: &str = "ci_0123456789abcdef0123456789abcdef";

    // REQ: DSC-919 (T31.10a) - the uid's form, the cleaned name's length and the closed class list.
    #[test]
    fn dsc_919_a_hint_is_checked() {
        assert_eq!(
            check(&input(UID, "  Office\u{200b} printer ", Some("printer"))).unwrap(),
            "Office printer"
        );
        assert!(check(&input(UID, "p", None)).is_ok());
        for bad in [
            "dev_0123456789abcdef0123456789abcdef",
            "ci_0123456789ABCDEF0123456789ABCDEF",
            "ci_0123",
            "",
        ] {
            let e = check(&input(bad, "p", None)).unwrap_err();
            assert!(e.detail.starts_with("`uid`"), "{bad}: {e:?}");
        }
        let at = "n".repeat(NAME_MAX);
        assert_eq!(check(&input(UID, &at, None)).unwrap(), at);
        // 64 bytes once the hidden characters are out is still 64.
        assert!(check(&input(UID, &format!("{at}\u{200e}\u{0007}"), None)).is_ok());
        for bad in [
            format!("{at}n"),
            String::new(),
            "\u{200b}\u{0001} ".to_owned(),
        ] {
            let e = check(&input(UID, &bad, None)).unwrap_err();
            assert!(e.detail.starts_with("`name`"), "{bad:?}: {e:?}");
        }
        // Multi-byte: 32 two-byte characters fit, 33 do not.
        assert!(check(&input(UID, &"é".repeat(32), None)).is_ok());
        assert!(check(&input(UID, &"é".repeat(33), None)).is_err());
        for c in CLASSES {
            assert!(check(&input(UID, "p", Some(c))).is_ok(), "{c}");
        }
        for bad in ["laptop", "Printer", "router", ""] {
            let e = check(&input(UID, "p", Some(bad))).unwrap_err();
            assert!(e.detail.starts_with("`class`"), "{bad}: {e:?}");
        }
    }

    // REQ: DSC-919, API-014 (review of T31.10a) - the node that stores a hint checks the write
    // again: a forwarded write is stored only if the entry node's checks would have passed it.
    #[test]
    #[allow(clippy::too_many_lines)] // one table of refused writes
    fn dsc_919_a_stored_hint_is_checked_again() {
        let ok = CmdbHintWrite {
            id: "dev_0123456789abcdef0123456789abcdef".to_owned(),
            uid: UID.to_owned(),
            name: "Office printer".to_owned(),
            class: Some("printer".to_owned()),
            by: "agent:cmdb (owner: root)".to_owned(),
            role: Some(Role::Operator),
            agent: Some(CmdbHintAgent {
                scopes: ["cmdb:writeback".to_owned()].into(),
                group: None,
            }),
        };
        assert!(recheck(&ok).is_ok());
        let person = CmdbHintWrite {
            agent: None,
            role: Some(Role::Admin),
            ..ok.clone()
        };
        assert!(recheck(&person).is_ok());
        let bad: Vec<(&str, CmdbHintWrite)> = vec![
            (
                "no role",
                CmdbHintWrite {
                    role: None,
                    ..ok.clone()
                },
            ),
            (
                "a viewer",
                CmdbHintWrite {
                    role: Some(Role::Viewer),
                    ..ok.clone()
                },
            ),
            (
                "no scope",
                CmdbHintWrite {
                    agent: Some(CmdbHintAgent {
                        scopes: ["config:write:clients".to_owned()].into(),
                        group: None,
                    }),
                    ..ok.clone()
                },
            ),
            (
                "a group",
                CmdbHintWrite {
                    agent: Some(CmdbHintAgent {
                        scopes: ["cmdb:writeback".to_owned()].into(),
                        group: Some("kids".to_owned()),
                    }),
                    ..ok.clone()
                },
            ),
            (
                "a name for an ID",
                CmdbHintWrite {
                    id: "printer".to_owned(),
                    ..ok.clone()
                },
            ),
            (
                "a bad uid",
                CmdbHintWrite {
                    uid: "ci_x".to_owned(),
                    ..ok.clone()
                },
            ),
            (
                "a long name",
                CmdbHintWrite {
                    name: "n".repeat(NAME_MAX + 1),
                    ..ok.clone()
                },
            ),
            (
                "an unclean name",
                CmdbHintWrite {
                    name: "Office\u{202e}printer".to_owned(),
                    ..ok.clone()
                },
            ),
            (
                "an untrimmed name",
                CmdbHintWrite {
                    name: " Office printer".to_owned(),
                    ..ok.clone()
                },
            ),
            (
                "a bad class",
                CmdbHintWrite {
                    class: Some("laptop".to_owned()),
                    ..ok.clone()
                },
            ),
            (
                "an empty by",
                CmdbHintWrite {
                    by: String::new(),
                    ..ok.clone()
                },
            ),
            (
                "a long by",
                CmdbHintWrite {
                    by: "b".repeat(257),
                    ..ok.clone()
                },
            ),
            (
                "a by with a newline",
                CmdbHintWrite {
                    by: "root\nadmin".to_owned(),
                    ..ok.clone()
                },
            ),
        ];
        for (why, w) in bad {
            assert!(recheck(&w).is_err(), "{why}");
        }
    }

    // REQ: DSC-919, API-014 (review 2 of T31.10a) - the store takes a writer the entry check takes
    // once the entry node is added, and the node's name is cut at a character and cleaned.
    #[test]
    fn dsc_919_a_stored_writer_has_room_for_the_entry_node() {
        let w = |by: String| CmdbHintWrite {
            id: "dev_0123456789abcdef0123456789abcdef".to_owned(),
            uid: UID.to_owned(),
            name: "Office printer".to_owned(),
            class: None,
            by,
            role: Some(Role::Operator),
            agent: None,
        };
        let full = "a".repeat(BY_MAX);
        assert!(recheck(&w(full.clone())).is_ok());
        for via in ["pi".to_owned(), "é".repeat(100), "pi\u{0007}\nb".repeat(40)] {
            let by = by_via(&full, &via);
            assert!(recheck_stored(&w(by.clone())).is_ok(), "{by:?}");
            assert!(
                recheck(&w(by.clone())).is_err(),
                "the entry check stays strict"
            );
            assert!(by.starts_with(&format!("{full} via ")));
            assert!(by.len() <= STORED_BY_MAX);
        }
        assert_eq!(by_via("bob", "pi"), "bob via pi");
        assert_eq!(
            by_via("bob", &"é".repeat(100)),
            format!("bob via {}", "é".repeat(32))
        );
        assert!(recheck_stored(&w("b".repeat(STORED_BY_MAX + 1))).is_err());
    }

    // REQ: DSC-919 - the body refuses fields it does not know (the companion's view of a device
    // never reaches the node beyond the three values).
    #[test]
    fn dsc_919_a_hint_body_has_three_fields() {
        let ok: CmdbHintInput =
            serde_json::from_value(serde_json::json!({ "uid": UID, "name": "p" })).unwrap();
        assert_eq!(ok.class, None);
        assert!(
            serde_json::from_value::<CmdbHintInput>(
                serde_json::json!({ "uid": UID, "name": "p", "groups": ["kids"] })
            )
            .is_err()
        );
    }
}
