//! Identity replication (REQ: CLU-003, API-003; ADR-045; T9.1): the primary's users, recovery
//! codes, and API tokens as one document, and how a replica takes it in.
//!
//! Only hashes travel (Argon2id password hashes, token and recovery-code hashes) plus TOTP
//! secrets, over the cluster's mTLS channel, as ADR-045 decided. Sessions never travel: each
//! node keeps its own.
//!
//! A replica's rows are marked by `origin`: `cluster` (from the primary) or `local` (made on
//! this node before it joined, or an SSO user it signed in itself). Importing:
//! - upserts every primary user by name, keeping the local row ID (so this node's sessions
//!   stay valid); a `local` user of the same name becomes the primary's (the primary wins);
//! - deletes `cluster` users the primary no longer has (their sessions and tokens go too);
//! - keeps `local` users the primary doesn't have, so nobody is locked out of a node;
//! - upserts the primary's tokens by ID (keeping when this node last saw each used) and
//!   deletes `cluster` tokens it dropped;
//! - replaces the primary users' recovery codes, keeping the ones used on this node used;
//! - never moves a TOTP replay window backwards.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{Result, State, i, u};

/// A user as replicated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdUser {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    /// Hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub totp_last_step: u64,
    pub allow_basic_api: bool,
    pub disabled: bool,
    pub created: u64,
    pub password_changed: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_subject: Option<String>,
    /// REQ: API-016 — the issuer the link was made at (an older primary sends none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
    /// REQ: API-910 (T43.6, ADR-1124 point 18) — when the TOTP secret was stored (Unix seconds),
    /// so the primary that reads it after a failover applies the same 24-hour rule. An older
    /// primary sends none: see `import_identities`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_enrolled_at: Option<u64>,
    /// REQ: CLU-003 (ADR-045 amended 2026-12-19) — changes when the primary ends all sign-ins of
    /// this user. An older primary sends none: the row keeps its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions_epoch: Option<i64>,
}

/// A recovery code as replicated (its owner by the primary's user ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdRecovery {
    pub user_id: i64,
    /// Hex.
    pub code_hash: String,
    pub used: bool,
}

/// An API token as replicated (its owner by the primary's user ID).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdToken {
    pub id: String,
    pub user_id: i64,
    pub name: String,
    /// Hex.
    pub secret_hash: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    pub created: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_scopes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_rate_per_minute: Option<u32>,
    /// REQ: OBS-035 (T14.13) — a display token's networks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_networks: Option<String>,
}

/// REQ: API-004, CLU-003 (T36.6) — a mapped hosted OIDC subject and its node-held TOTP factor,
/// replicated from primary to replicas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdHostedSubject {
    pub subject: String,
    pub issuer: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub disabled: bool,
    pub approved_by: String,
    pub approved_at: u64,
    pub updated_at: u64,
    /// Hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub totp_last_step: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_enrolled_at: Option<u64>,
}

/// REQ: API-004, CLU-003 (T36.6) — a node-held passkey registered for a mapped hosted subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdHostedPasskey {
    pub credential_id: String,
    pub subject: String,
    pub label: String,
    pub rp_id: String,
    pub alg: String,
    /// Hex.
    pub public_key: String,
    pub sign_count: u32,
    pub created_at: u64,
}

/// REQ: API-004, CLU-003 (T36.3; ADR-1049 point 6) — a custom RBAC role, replicated from
/// primary to replicas ahead of users and hosted subjects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdRole {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub permissions: Vec<String>,
    pub created: u64,
    pub updated: u64,
}

/// Every identity on the primary, in a stable order (so equal content hashes equally).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identities {
    pub users: Vec<IdUser>,
    pub recovery: Vec<IdRecovery>,
    pub tokens: Vec<IdToken>,
    /// REQ: API-004, CLU-003 (T36.3; ADR-1049 point 6) — custom RBAC roles, replicated ahead of
    /// users and hosted subjects so every assigned role name resolves on the replica.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<IdRole>,
    /// REQ: API-004, CLU-003 (T36.6) — hosted OIDC subject-to-role mappings and TOTP factors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosted_subjects: Vec<IdHostedSubject>,
    /// REQ: API-004, CLU-003 (T36.6) — node-held passkeys for hosted subjects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosted_passkeys: Vec<IdHostedPasskey>,
    /// REQ: API-906, CLU-003 (T31.21, T31.25) — companion token hashes and 30-day tombstones
    /// (`meta["companion.tokens"]`), replicated from primary to replicas over mTLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_tokens: Option<String>,
    /// REQ: API-906, CLU-003 (T31.21, T31.25) — cluster-wide companion `registry_id`
    /// (`meta["companion.registry_id"]`), so every member signs tickets under the same issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub companion_registry_id: Option<String>,
}

/// What an import changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub users_added: usize,
    pub users_updated: usize,
    pub users_removed: usize,
    /// Users only on this node, kept.
    pub local_kept: Vec<String>,
    /// Local users the primary also has: the primary's record replaced them.
    pub replaced_local: Vec<String>,
    pub tokens: usize,
    /// REQ: CLU-003, API-003 (T10.7) — this node's IDs of users whose password changed, who
    /// were disabled, or whose local account the primary's replaced: their sign-in sessions
    /// here were ended, as the primary ends them, and cached Basic results must be dropped.
    pub signed_out: Vec<i64>,
    /// REQ: API-004, CLU-003 (T36.3) — true when any custom role was added, updated, or removed
    /// or any user's assigned role changed, so cached Basic results must be cleared.
    pub roles_changed: bool,
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|k| u8::from_str_radix(s.get(k..k + 2)?, 16).ok())
        .collect()
}

fn bad(what: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidParameterName(format!("identities: bad {what}"))
}

impl State {
    /// This node's identities, to publish (the primary).
    #[allow(clippy::too_many_lines)] // users, codes, tokens, hosted subjects and passkeys in one snapshot
    pub fn export_identities(&self) -> Result<Identities> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, username, password_hash, role, totp_secret, totp_enabled, totp_last_step,
                        allow_basic_api, disabled, created, password_changed, oidc_provider, oidc_subject, oidc_issuer,
                        totp_enrolled_at, sessions_epoch
                 FROM users ORDER BY id",
            )?;
            let users = st
                .query_map([], |r| {
                    Ok(IdUser {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        password_hash: r.get(2)?,
                        role: r.get(3)?,
                        totp_secret: r.get::<_, Option<Vec<u8>>>(4)?.map(|b| hex(&b)),
                        totp_enabled: r.get(5)?,
                        totp_last_step: u(r.get(6)?),
                        allow_basic_api: r.get(7)?,
                        disabled: r.get(8)?,
                        created: u(r.get(9)?),
                        password_changed: u(r.get(10)?),
                        oidc_provider: r.get(11)?,
                        oidc_subject: r.get(12)?,
                        oidc_issuer: r.get(13)?,
                        totp_enrolled_at: r.get::<_, Option<i64>>(14)?.map(u),
                        sessions_epoch: Some(r.get(15)?),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT user_id, code_hash, used FROM recovery_codes ORDER BY user_id, code_hash",
            )?;
            let recovery = st
                .query_map([], |r| {
                    Ok(IdRecovery {
                        user_id: r.get(0)?,
                        code_hash: hex(&r.get::<_, Vec<u8>>(1)?),
                        used: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT id, user_id, name, secret_hash, scope, expires, created,
                        agent_scopes, agent_group, agent_rate_per_minute, display_networks
                 FROM tokens ORDER BY id",
            )?;
            let tokens = st
                .query_map([], |r| {
                    Ok(IdToken {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        name: r.get(2)?,
                        secret_hash: hex(&r.get::<_, Vec<u8>>(3)?),
                        scope: r.get(4)?,
                        expires: r.get::<_, Option<i64>>(5)?.map(u),
                        created: u(r.get(6)?),
                        agent_scopes: r.get(7)?,
                        agent_group: r.get(8)?,
                        agent_rate_per_minute: r
                            .get::<_, Option<i64>>(9)?
                            .and_then(|n| u32::try_from(n).ok()),
                        display_networks: r.get(10)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT subject, issuer, role, email, disabled, approved_by, approved_at,
                        updated_at, totp_secret, totp_enabled, totp_last_step, totp_enrolled_at
                 FROM hosted_subjects ORDER BY subject",
            )?;
            let hosted_subjects = st
                .query_map([], |r| {
                    Ok(IdHostedSubject {
                        subject: r.get(0)?,
                        issuer: r.get(1)?,
                        role: r.get(2)?,
                        email: r.get(3)?,
                        disabled: r.get::<_, i64>(4)? != 0,
                        approved_by: r.get(5)?,
                        approved_at: u(r.get(6)?),
                        updated_at: u(r.get(7)?),
                        totp_secret: r.get::<_, Option<Vec<u8>>>(8)?.map(|b| hex(&b)),
                        totp_enabled: r.get::<_, i64>(9)? != 0,
                        totp_last_step: u(r.get(10)?),
                        totp_enrolled_at: r.get::<_, Option<i64>>(11)?.map(u),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT credential_id, subject, label, rp_id, alg, public_key, sign_count,
                        created_at
                 FROM hosted_passkeys ORDER BY credential_id",
            )?;
            let hosted_passkeys = st
                .query_map([], |r| {
                    Ok(IdHostedPasskey {
                        credential_id: r.get(0)?,
                        subject: r.get(1)?,
                        label: r.get(2)?,
                        rp_id: r.get(3)?,
                        alg: r.get(4)?,
                        public_key: hex(&r.get::<_, Vec<u8>>(5)?),
                        sign_count: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
                        created_at: u(r.get(7)?),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut st = c.prepare(
                "SELECT name, description, permissions, created, updated
                 FROM custom_roles ORDER BY name",
            )?;
            let roles = st
                .query_map([], |r| {
                    let raw: String = r.get(2)?;
                    Ok(IdRole {
                        name: r.get(0)?,
                        description: r.get(1)?,
                        permissions: super::roles::decode_permissions(&raw),
                        created: u(r.get(3)?),
                        updated: u(r.get(4)?),
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let companion_tokens: Option<String> = c
                .query_row(
                    "SELECT value FROM meta WHERE key = 'companion.tokens'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let companion_registry_id: Option<String> = c
                .query_row(
                    "SELECT value FROM meta WHERE key = 'companion.registry_id'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(Identities {
                users,
                recovery,
                tokens,
                roles,
                hosted_subjects,
                hosted_passkeys,
                companion_tokens,
                companion_registry_id,
            })
        })
    }

    /// Takes in the primary's identities (a replica); see the module docs. One transaction:
    /// a bad document changes nothing.
    #[allow(clippy::too_many_lines)] // users, then codes, then tokens, in one transaction
    pub fn import_identities(&self, ids: &Identities) -> Result<ImportReport> {
        let conn = self.lock();
        let held = self.held_sessions();
        let tx = super::write_tx(&conn)?;
        let mut rep = ImportReport::default();
        // REQ: API-004, CLU-003 (T36.3; ADR-1049 point 6) — import custom roles FIRST, before
        // users and hosted subjects, so every replicated role name resolves immediately.
        let mut roles_seen = Vec::with_capacity(ids.roles.len());
        for r in &ids.roles {
            let slug =
                super::roles::normalize_role_slug(&r.name).map_err(|_| bad("custom role name"))?;
            if super::roles::is_builtin_role(&slug) {
                return Err(bad("built-in role in custom_roles").into());
            }
            let mut perms: Vec<&str> = r.permissions.iter().map(String::as_str).collect();
            perms.sort_unstable();
            perms.dedup();
            let perms_json =
                serde_json::to_string(&perms).map_err(|_| bad("custom role permissions"))?;
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT description, permissions FROM custom_roles WHERE name = ?1",
                    [&slug],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if existing
                .as_ref()
                .is_none_or(|(d, p)| d != &r.description || p != &perms_json)
            {
                rep.roles_changed = true;
            }
            tx.execute(
                "INSERT INTO custom_roles (name, description, permissions, created, updated, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'cluster')
                 ON CONFLICT(name) DO UPDATE SET
                    description = excluded.description,
                    permissions = excluded.permissions,
                    created = excluded.created,
                    updated = excluded.updated,
                    origin = 'cluster'",
                params![slug, r.description, perms_json, i(r.created), i(r.updated)],
            )?;
            roles_seen.push(slug);
        }
        let stale_roles: Vec<String> = {
            let mut st = tx.prepare("SELECT name FROM custom_roles WHERE origin = 'cluster'")?;
            st.query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter(|name| {
                    !roles_seen
                        .iter()
                        .any(|seen| seen.eq_ignore_ascii_case(name))
                })
                .collect()
        };
        for name in &stale_roles {
            tx.execute("DELETE FROM custom_roles WHERE name = ?1", [name])?;
            rep.roles_changed = true;
        }
        // The primary's user ID → this node's.
        let mut map = std::collections::HashMap::new();
        for p in &ids.users {
            let secret = match &p.totp_secret {
                Some(h) => Some(unhex(h).ok_or_else(|| bad("TOTP secret"))?),
                None => None,
            };
            let existing: Option<(i64, String, i64, String, bool, String, i64)> = tx
                .query_row(
                    "SELECT id, origin, totp_last_step, password_hash, disabled, role, sessions_epoch
                     FROM users WHERE username = ?1",
                    [&p.username],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()?;
            let local_id = if let Some((id, origin, step, hash, disabled, old_role, epoch)) =
                existing
            {
                if origin == "local" {
                    rep.replaced_local.push(p.username.clone());
                }
                if !old_role.eq_ignore_ascii_case(&p.role) {
                    rep.roles_changed = true;
                }
                let all = origin == "local" || (p.disabled && !disabled);
                if all || hash != p.password_hash || p.sessions_epoch.is_some_and(|e| e != epoch) {
                    // REQ: CLU-003 — a session whose own password change is on its way stays
                    // until the answer says what became of it (`password_forward`).
                    super::password_forward::end_sign_ins(&tx, id, if all { &[] } else { &held })?;
                    rep.signed_out.push(id);
                }
                tx.execute(
                    // REQ: API-910 (T43.6, ADR-1125 point 27) — the primary's enrolment time; an
                    // older primary sends none: the row keeps its own while the secret is the same
                    // (the right-hand sides read the row as it was), and a changed secret counts
                    // as enrolled now.
                    "UPDATE users SET password_hash = ?2, role = ?3, totp_secret = ?4, totp_enabled = ?5,
                         totp_last_step = ?6, allow_basic_api = ?7, disabled = ?8, created = ?9,
                         password_changed = ?10, oidc_provider = ?11, oidc_subject = ?12, oidc_issuer = ?13,
                         sessions_epoch = COALESCE(?15, sessions_epoch),
                         totp_enrolled_at = CASE WHEN ?14 IS NOT NULL THEN ?14 WHEN ?4 IS NULL THEN NULL
                             WHEN totp_secret IS ?4 THEN totp_enrolled_at
                             ELSE CAST(strftime('%s', 'now') AS INTEGER) END,
                         origin = 'cluster'
                     WHERE id = ?1",
                    params![
                        id,
                        p.password_hash,
                        p.role,
                        secret,
                        p.totp_enabled,
                        i(p.totp_last_step).max(step),
                        p.allow_basic_api,
                        p.disabled,
                        i(p.created),
                        i(p.password_changed),
                        p.oidc_provider,
                        p.oidc_subject,
                        p.oidc_issuer,
                        p.totp_enrolled_at.map(i),
                        p.sessions_epoch
                    ],
                )?;
                rep.users_updated += 1;
                id
            } else {
                // A local SSO user may hold the same provider identity under another name.
                tx.execute(
                    "DELETE FROM users WHERE origin = 'local' AND oidc_subject IS NOT NULL
                       AND oidc_provider = ?1 AND oidc_subject = ?2",
                    params![p.oidc_provider, p.oidc_subject],
                )?;
                tx.execute(
                    "INSERT INTO users (username, password_hash, role, totp_secret, totp_enabled,
                         totp_last_step, allow_basic_api, disabled, created, password_changed,
                         oidc_provider, oidc_subject, oidc_issuer, totp_enrolled_at, origin, sessions_epoch)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                         CASE WHEN ?14 IS NOT NULL THEN ?14 WHEN ?4 IS NULL THEN NULL
                             ELSE CAST(strftime('%s', 'now') AS INTEGER) END,
                         'cluster', COALESCE(?15, 0))",
                    params![
                        p.username,
                        p.password_hash,
                        p.role,
                        secret,
                        p.totp_enabled,
                        i(p.totp_last_step),
                        p.allow_basic_api,
                        p.disabled,
                        i(p.created),
                        i(p.password_changed),
                        p.oidc_provider,
                        p.oidc_subject,
                        p.oidc_issuer,
                        p.totp_enrolled_at.map(i),
                        p.sessions_epoch
                    ],
                )?;
                rep.users_added += 1;
                tx.last_insert_rowid()
            };
            map.insert(p.id, local_id);
        }
        // Cluster users the primary dropped (their sessions, tokens, and codes cascade).
        let keep: Vec<i64> = map.values().copied().collect();
        let gone: Vec<i64> = {
            let mut st = tx.prepare("SELECT id FROM users WHERE origin = 'cluster'")?;
            st.query_map([], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter(|id| !keep.contains(id))
                .collect()
        };
        for id in &gone {
            tx.execute("DELETE FROM users WHERE id = ?1", [id])?;
        }
        rep.users_removed = gone.len();
        {
            let mut st =
                tx.prepare("SELECT username FROM users WHERE origin = 'local' ORDER BY username")?;
            rep.local_kept = st
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
        }
        // Recovery codes: the primary's, with any used here staying used.
        for local_id in map.values() {
            let used_here: Vec<Vec<u8>> = {
                let mut st = tx.prepare(
                    "SELECT code_hash FROM recovery_codes WHERE user_id = ?1 AND used = 1",
                )?;
                st.query_map([local_id], |r| r.get::<_, Vec<u8>>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
            };
            tx.execute("DELETE FROM recovery_codes WHERE user_id = ?1", [local_id])?;
            for rc in ids
                .recovery
                .iter()
                .filter(|rc| map.get(&rc.user_id) == Some(local_id))
            {
                let h = unhex(&rc.code_hash).ok_or_else(|| bad("recovery code"))?;
                let used = rc.used || used_here.contains(&h);
                tx.execute(
                    "INSERT INTO recovery_codes (user_id, code_hash, used) VALUES (?1, ?2, ?3)",
                    params![local_id, h, used],
                )?;
            }
        }
        // Tokens: the primary's by ID (when this node last saw each used is its own).
        let mut ids_seen = Vec::new();
        for t in &ids.tokens {
            let Some(owner) = map.get(&t.user_id) else {
                continue; // a token of a user the document doesn't have: skip it
            };
            let h = unhex(&t.secret_hash).ok_or_else(|| bad("token hash"))?;
            tx.execute(
                "INSERT INTO tokens (id, user_id, name, secret_hash, scope, expires, created,
                     agent_scopes, agent_group, agent_rate_per_minute, display_networks, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'cluster')
                 ON CONFLICT(id) DO UPDATE SET user_id = excluded.user_id, name = excluded.name,
                     secret_hash = excluded.secret_hash, scope = excluded.scope,
                     expires = excluded.expires, created = excluded.created,
                     agent_scopes = excluded.agent_scopes, agent_group = excluded.agent_group,
                     agent_rate_per_minute = excluded.agent_rate_per_minute,
                     display_networks = excluded.display_networks, origin = 'cluster'",
                params![
                    t.id,
                    owner,
                    t.name,
                    h,
                    t.scope,
                    t.expires.map(i),
                    i(t.created),
                    t.agent_scopes,
                    t.agent_group,
                    t.agent_rate_per_minute.map(i64::from),
                    t.display_networks
                ],
            )?;
            ids_seen.push(t.id.clone());
        }
        let stale: Vec<String> = {
            let mut st = tx.prepare("SELECT id FROM tokens WHERE origin = 'cluster'")?;
            st.query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter(|id| !ids_seen.contains(id))
                .collect()
        };
        for id in &stale {
            tx.execute("DELETE FROM tokens WHERE id = ?1", [id])?;
        }
        rep.tokens = ids_seen.len();
        // REQ: API-004, CLU-003 (T36.6) — hosted OIDC subject mappings and node-held passkeys.
        let mut hosted_seen = Vec::with_capacity(ids.hosted_subjects.len());
        for hs in &ids.hosted_subjects {
            let secret = match &hs.totp_secret {
                Some(h) => Some(unhex(h).ok_or_else(|| bad("hosted TOTP secret"))?),
                None => None,
            };
            let existing: Option<(i64, bool)> = tx
                .query_row(
                    "SELECT totp_last_step, disabled FROM hosted_subjects WHERE subject = ?1",
                    [&hs.subject],
                    |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
                )
                .optional()?;
            let prev_step = existing.map_or(0, |(step, _)| step);
            if hs.disabled && existing.is_some_and(|(_, d)| !d) {
                tx.execute(
                    "DELETE FROM sessions WHERE hosted_subject = ?1",
                    [&hs.subject],
                )?;
            }
            tx.execute(
                "INSERT INTO hosted_subjects
                    (subject, issuer, role, email, disabled, approved_by, approved_at, updated_at,
                     totp_secret, totp_enabled, totp_last_step, totp_enrolled_at, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'cluster')
                 ON CONFLICT(subject) DO UPDATE SET
                    issuer = excluded.issuer,
                    role = excluded.role,
                    email = excluded.email,
                    disabled = excluded.disabled,
                    approved_by = excluded.approved_by,
                    approved_at = excluded.approved_at,
                    updated_at = excluded.updated_at,
                    totp_secret = excluded.totp_secret,
                    totp_enabled = excluded.totp_enabled,
                    totp_last_step = MAX(hosted_subjects.totp_last_step, excluded.totp_last_step),
                    totp_enrolled_at = excluded.totp_enrolled_at,
                    origin = 'cluster'",
                params![
                    hs.subject,
                    hs.issuer,
                    hs.role,
                    hs.email,
                    i64::from(hs.disabled),
                    hs.approved_by,
                    i(hs.approved_at),
                    i(hs.updated_at),
                    secret,
                    i64::from(hs.totp_enabled),
                    i(hs.totp_last_step).max(prev_step),
                    hs.totp_enrolled_at.map(i)
                ],
            )?;
            hosted_seen.push(hs.subject.clone());
        }
        let stale_hosted: Vec<String> = {
            let mut st =
                tx.prepare("SELECT subject FROM hosted_subjects WHERE origin = 'cluster'")?;
            st.query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
                .into_iter()
                .filter(|s| !hosted_seen.contains(s))
                .collect()
        };
        for subject in &stale_hosted {
            tx.execute("DELETE FROM sessions WHERE hosted_subject = ?1", [subject])?;
            tx.execute("DELETE FROM hosted_subjects WHERE subject = ?1", [subject])?;
        }
        // Passkeys for replicated hosted subjects: upsert primary's (keeping higher sign_count)
        // and remove stale ones belonging to replicated subjects.
        for subject in &hosted_seen {
            let mut pk_seen = Vec::new();
            for pk in ids.hosted_passkeys.iter().filter(|p| &p.subject == subject) {
                let pubkey = unhex(&pk.public_key).ok_or_else(|| bad("hosted passkey key"))?;
                tx.execute(
                    "INSERT INTO hosted_passkeys
                        (credential_id, subject, label, rp_id, alg, public_key, sign_count, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(credential_id) DO UPDATE SET
                        subject = excluded.subject,
                        label = excluded.label,
                        rp_id = excluded.rp_id,
                        alg = excluded.alg,
                        public_key = excluded.public_key,
                        sign_count = MAX(hosted_passkeys.sign_count, excluded.sign_count)",
                    params![
                        pk.credential_id,
                        pk.subject,
                        pk.label,
                        pk.rp_id,
                        pk.alg,
                        pubkey,
                        i64::from(pk.sign_count),
                        i(pk.created_at)
                    ],
                )?;
                pk_seen.push(pk.credential_id.clone());
            }
            let stale_pks: Vec<String> = {
                let mut st =
                    tx.prepare("SELECT credential_id FROM hosted_passkeys WHERE subject = ?1")?;
                st.query_map([subject], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?
                    .into_iter()
                    .filter(|cid| !pk_seen.contains(cid))
                    .collect()
            };
            for cid in &stale_pks {
                tx.execute(
                    "DELETE FROM hosted_passkeys WHERE credential_id = ?1",
                    [cid],
                )?;
            }
        }
        // REQ: API-906, CLU-003 (T31.21, T31.25) — companion tokens & cluster registry ID.
        // An older (N-1) primary sends `None`: leave any local values untouched.
        if let Some(ref raw) = ids.companion_tokens {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('companion.tokens', ?1)",
                [raw],
            )?;
        }
        if let Some(ref rid) = ids.companion_registry_id {
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('companion.registry_id', ?1)",
                [rid],
            )?;
        }
        tx.commit()?;
        Ok(rep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primary() -> State {
        let s = State::in_memory().unwrap();
        let a = s
            .create_user("admin", "$argon2id$a", "admin", false, 10)
            .unwrap()
            .id;
        let b = s
            .create_user("alice", "$argon2id$b", "viewer", false, 11)
            .unwrap()
            .id;
        s.set_totp(b, Some(&[1, 2, 3, 250]), true, 12).unwrap();
        s.set_recovery_codes(b, &[vec![9, 9], vec![8, 8]]).unwrap();
        s.create_token("tok1", a, "ci", &[7; 32], "read", None, 20)
            .unwrap();
        s.create_token("tok2", b, "agent", &[6; 32], "read", Some(99), 21)
            .unwrap();
        s.set_token_agent("tok2", "analytics:read", Some("kids"), Some(30))
            .unwrap();
        s
    }

    /// REQ: CLU-003, API-003 (T9.1) — a replica takes the primary's users, codes, and
    /// tokens; its own users stay; the primary wins a name both have.
    #[test]
    fn clu_003_identities_replicate() {
        let p = primary();
        let doc = p.export_identities().unwrap();
        assert_eq!(doc.users.len(), 2);
        assert_eq!(doc.tokens.len(), 2);

        let r = State::in_memory().unwrap();
        let own = r
            .create_user("pi-admin", "$argon2id$pi", "admin", false, 5)
            .unwrap()
            .id;
        r.create_user("alice", "$argon2id$other", "admin", false, 6)
            .unwrap();
        r.create_session(&[1; 32], own, "csrf", 5, 1000, None)
            .unwrap();
        let rep = r.import_identities(&doc).unwrap();
        assert_eq!((rep.users_added, rep.users_updated), (1, 1));
        assert_eq!(rep.local_kept, vec!["pi-admin".to_owned()]);
        assert_eq!(rep.replaced_local, vec!["alice".to_owned()]);
        let alice = r.user_by_name("alice").unwrap().unwrap();
        assert_eq!(
            (alice.password_hash.as_str(), alice.role.as_str()),
            ("$argon2id$b", "viewer")
        );
        assert_eq!(alice.totp_secret.as_deref(), Some(&[1, 2, 3, 250][..]));
        assert_eq!(r.recovery_codes_left(alice.id).unwrap(), 2);
        let t = r.token("tok2").unwrap().unwrap();
        assert_eq!(
            (t.user_id, t.agent_group.as_deref(), t.expires),
            (alice.id, Some("kids"), Some(99))
        );
        assert!(
            r.session(&[1; 32]).unwrap().is_some(),
            "this node's sessions stay"
        );

        // Idempotent; a code used here stays used; when a token was used here is kept.
        assert!(r.use_recovery_code(alice.id, &[9, 9]).unwrap());
        r.touch_token("tok1", 500).unwrap();
        r.import_identities(&doc).unwrap();
        assert_eq!(r.recovery_codes_left(alice.id).unwrap(), 1);
        assert_eq!(r.token("tok1").unwrap().unwrap().last_used, Some(500));

        // The primary drops alice and tok1: gone here too, with her tokens.
        let admin = p.user_by_name("admin").unwrap().unwrap().id;
        assert!(p.delete_token("tok1", admin).unwrap());
        let a = p.user_by_name("alice").unwrap().unwrap();
        p.delete_user(a.id).unwrap();
        let rep = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert_eq!(rep.users_removed, 1);
        assert!(r.user_by_name("alice").unwrap().is_none());
        assert!(r.token("tok1").unwrap().is_none() && r.token("tok2").unwrap().is_none());
        assert!(r.user_by_name("pi-admin").unwrap().is_some());
    }

    /// REQ: CLU-003, API-003 (T10.7) — a password changed or an account disabled on the
    /// primary ends that user's sign-in sessions on the replica (not a wall's display
    /// session); an unchanged import leaves them.
    #[test]
    fn clu_003_a_password_change_ends_replica_sessions() {
        let p = primary();
        let r = State::in_memory().unwrap();
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        let admin = r.user_by_name("admin").unwrap().unwrap().id;
        let alice = r.user_by_name("alice").unwrap().unwrap().id;
        r.create_session(&[1; 32], admin, "c1", 5, 1000, None)
            .unwrap();
        r.create_session(&[2; 32], alice, "c2", 5, 1000, None)
            .unwrap();
        let rep = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(rep.signed_out.is_empty(), "{:?}", rep.signed_out);
        assert!(r.session(&[1; 32]).unwrap().is_some());

        let pa = p.user_by_name("admin").unwrap().unwrap().id;
        p.set_password(pa, "$argon2id$new", 50).unwrap();
        let pb = p.user_by_name("alice").unwrap().unwrap().id;
        p.update_user(pb, None, Some(true), None).unwrap();
        let rep = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        let mut out = rep.signed_out.clone();
        out.sort_unstable();
        assert_eq!(out, vec![admin, alice]);
        assert!(r.session(&[1; 32]).unwrap().is_none(), "password changed");
        assert!(r.session(&[2; 32]).unwrap().is_none(), "disabled");
    }

    /// REQ: CLU-003 (T9.1) — a damaged document changes nothing.
    #[test]
    fn clu_003_bad_identities_change_nothing() {
        let p = primary();
        let mut doc = p.export_identities().unwrap();
        doc.tokens[0].secret_hash = "zz".into();
        let r = State::in_memory().unwrap();
        assert!(r.import_identities(&doc).is_err());
        assert_eq!(r.user_count().unwrap(), 0);
    }

    /// REQ: API-910, CLU-003 (T43.6 AC 4, ADR-1124 point 18) — `totp_enrolled_at` travels with the
    /// identities, so a primary after a failover applies the same 24-hour rule; a re-enrolment on
    /// the primary moves it on the replica.
    #[test]
    fn api_910_totp_enrolled_at_replicates() {
        let p = primary();
        let doc = p.export_identities().unwrap();
        let alice = doc.users.iter().find(|u| u.username == "alice").unwrap();
        assert_eq!(alice.totp_enrolled_at, Some(12));
        let r = State::in_memory().unwrap();
        r.import_identities(&doc).unwrap();
        let got = r.user_by_name("alice").unwrap().unwrap();
        assert_eq!(got.totp_enrolled_at, Some(12));
        let pa = p.user_by_name("alice").unwrap().unwrap().id;
        p.set_totp(pa, Some(&[7, 7]), true, 99).unwrap();
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert_eq!(
            r.user_by_name("alice").unwrap().unwrap().totp_enrolled_at,
            Some(99)
        );
        assert_eq!(
            r.user_by_name("admin").unwrap().unwrap().totp_enrolled_at,
            None,
            "no authenticator, no time"
        );
    }

    /// REQ: API-910, CLU-003 (T43.6, ADR-1125 point 27) — N-1: a document from a primary of the
    /// build before (no `totp_enrolled_at`) decodes, and a document from this build decodes on a
    /// node of the build before (it ignores the field). Imported from an older primary, a row keeps
    /// its own time while the secret is the same; a new or changed secret counts as enrolled at the
    /// import, never as old.
    #[test]
    fn api_910_identities_n_minus_1() {
        // The build before's user, as it decodes a document (no `deny_unknown_fields`).
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct OldIdUser {
            id: i64,
            username: String,
            totp_enabled: bool,
            #[serde(default)]
            oidc_issuer: Option<String>,
        }
        let p = primary();
        let doc = p.export_identities().unwrap();
        let json = serde_json::to_value(&doc).unwrap();
        assert!(json.to_string().contains("totp_enrolled_at"));
        let old: Vec<OldIdUser> = serde_json::from_value(json["users"].clone()).unwrap();
        assert_eq!(old.len(), 2);
        // An older primary's document: no field anywhere.
        let mut older = json.clone();
        for u in older["users"].as_array_mut().unwrap() {
            u.as_object_mut().unwrap().remove("totp_enrolled_at");
        }
        let older: Identities = serde_json::from_value(older).unwrap();
        assert!(older.users.iter().all(|u| u.totp_enrolled_at.is_none()));
        let r = State::in_memory().unwrap();
        r.import_identities(&doc).unwrap();
        r.import_identities(&older).unwrap();
        assert_eq!(
            r.user_by_name("alice").unwrap().unwrap().totp_enrolled_at,
            Some(12),
            "the same secret keeps this node's time"
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut changed = older.clone();
        for u in &mut changed.users {
            if u.username == "alice" {
                u.totp_secret = Some("0909".into());
            }
        }
        r.import_identities(&changed).unwrap();
        let t = r
            .user_by_name("alice")
            .unwrap()
            .unwrap()
            .totp_enrolled_at
            .unwrap();
        assert!(
            t + 5 >= now,
            "a changed secret counts as enrolled at the import: {t}"
        );
        let fresh = State::in_memory().unwrap();
        fresh.import_identities(&older).unwrap();
        let t = fresh
            .user_by_name("alice")
            .unwrap()
            .unwrap()
            .totp_enrolled_at
            .unwrap();
        assert!(
            t + 5 >= now,
            "a new row counts as enrolled at the import: {t}"
        );
    }

    /// REQ: API-004, CLU-003 (T36.6) — hosted subject mappings and node-held passkeys replicate
    /// from primary to replicas while keeping local-only hosted mappings intact.
    #[test]
    fn api_004_t36_6_hosted_subjects_and_passkeys_replicate() {
        let p = primary();
        p.upsert_hosted_subject(
            "portal-sub-1",
            "https://cloud.wrendns.com",
            "operator",
            Some("op@example.test"),
            false,
            "admin",
            100,
        )
        .unwrap();
        p.set_hosted_totp("portal-sub-1", Some(&[4, 5, 6]), true, 101)
            .unwrap();
        p.add_hosted_passkey(
            "cred-1",
            "portal-sub-1",
            "YubiKey",
            "home.wrendns.cloud",
            "EdDSA",
            &[9u8; 32],
            3,
            102,
        )
        .unwrap();

        let r = State::in_memory().unwrap();
        r.upsert_hosted_subject(
            "local-only-sub",
            "https://cloud.wrendns.com",
            "viewer",
            None,
            false,
            "local-admin",
            50,
        )
        .unwrap();
        let doc = p.export_identities().unwrap();
        r.import_identities(&doc).unwrap();

        let got = r.hosted_subject("portal-sub-1").unwrap().unwrap();
        assert_eq!(got.role, "operator");
        assert!(got.totp_enabled);
        assert_eq!(got.totp_secret.as_deref(), Some(&[4, 5, 6][..]));
        assert_eq!(got.origin, "cluster");
        let pks = r.list_hosted_passkeys("portal-sub-1").unwrap();
        assert_eq!(pks.len(), 1);
        assert_eq!(pks[0].credential_id, "cred-1");
        assert_eq!(pks[0].sign_count, 3);
        assert!(
            r.hosted_subject("local-only-sub").unwrap().is_some(),
            "local hosted mapping survives replication"
        );

        // Removing the hosted subject on the primary removes it and its passkeys on the replica.
        p.delete_hosted_subject("portal-sub-1").unwrap();
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(r.hosted_subject("portal-sub-1").unwrap().is_none());
        assert_eq!(r.list_hosted_passkeys("portal-sub-1").unwrap().len(), 0);
    }

    #[test]
    fn api_906_companion_tokens_and_registry_id_replicate() {
        let p = primary();
        p.meta_set(
            "companion.tokens",
            Some(r#"{"entries":{"c3":{"token_id":"t1"}}}"#),
        )
        .unwrap();
        p.meta_set("companion.registry_id", Some("reg12345678901234567890"))
            .unwrap();

        let r = State::in_memory().unwrap();
        let doc = p.export_identities().unwrap();
        assert!(doc.companion_tokens.is_some());
        assert_eq!(
            doc.companion_registry_id.as_deref(),
            Some("reg12345678901234567890")
        );

        r.import_identities(&doc).unwrap();
        assert_eq!(
            r.meta_get("companion.tokens").unwrap().as_deref(),
            Some(r#"{"entries":{"c3":{"token_id":"t1"}}}"#)
        );
        assert_eq!(
            r.meta_get("companion.registry_id").unwrap().as_deref(),
            Some("reg12345678901234567890")
        );

        // N-1 compatibility: an older primary sending `None` leaves local metadata untouched.
        let mut legacy = doc.clone();
        legacy.companion_tokens = None;
        legacy.companion_registry_id = None;
        r.import_identities(&legacy).unwrap();
        assert_eq!(
            r.meta_get("companion.registry_id").unwrap().as_deref(),
            Some("reg12345678901234567890")
        );
    }

    // REQ: API-004, CLU-003 (T36.3; ADR-1049 point 6) — custom roles replicate ahead of users
    // and hosted subjects, preserve local-only roles, remove stale cluster roles, and signal
    // `roles_changed` whenever a role or a user's assigned role changes.
    #[test]
    fn api_004_custom_roles_replicate_with_identities() {
        let p = primary();
        p.create_role(
            "dns-editor",
            "Local records editor",
            &["records:read".into(), "records:update".into()],
            1_000,
        )
        .unwrap();
        p.create_role("log-reader", "Reads logs", &["querylog:read".into()], 1_001)
            .unwrap();
        p.create_user("carol", "h_carol", "dns-editor", true, 1_002)
            .unwrap();
        p.upsert_hosted_subject(
            "hosted-sub-1",
            "https://issuer.test",
            "dns-editor",
            Some("c@example.com"),
            false,
            "alice",
            1_003,
        )
        .unwrap();

        let r = State::in_memory().unwrap();
        r.create_role(
            "local-only",
            "Kept on replica",
            &["analytics:read".into()],
            900,
        )
        .unwrap();

        let doc = p.export_identities().unwrap();
        assert_eq!(
            doc.roles
                .iter()
                .map(|role| role.name.as_str())
                .collect::<Vec<_>>(),
            vec!["dns-editor", "log-reader"],
            "exported roles are sorted by name"
        );

        let rep = r.import_identities(&doc).unwrap();
        assert!(rep.roles_changed);
        let got = r.role("dns-editor").unwrap().unwrap();
        assert_eq!(got.origin, "cluster");
        assert_eq!(got.permissions, vec!["records:read", "records:update"]);
        assert_eq!(r.user_by_name("carol").unwrap().unwrap().role, "dns-editor");
        assert_eq!(
            r.hosted_subject("hosted-sub-1").unwrap().unwrap().role,
            "dns-editor"
        );
        assert!(
            r.role("local-only").unwrap().is_some(),
            "local role survives replication"
        );

        // Re-importing the exact same snapshot does not report roles_changed.
        let rep_same = r.import_identities(&doc).unwrap();
        assert!(!rep_same.roles_changed);

        // Updating permissions on primary updates replica and sets roles_changed.
        p.update_role(
            "dns-editor",
            None,
            Some(&["records:create".into(), "records:read".into()]),
            2_000,
        )
        .unwrap();
        let rep_upd = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(rep_upd.roles_changed);
        assert_eq!(
            r.role("dns-editor").unwrap().unwrap().permissions,
            vec!["records:create", "records:read"]
        );

        // Deleting an unused role on primary removes it on replica and keeps local roles.
        p.delete_role("log-reader").unwrap();
        let rep_del = r
            .import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(rep_del.roles_changed);
        assert!(r.role("log-reader").unwrap().is_none());
        assert!(r.role("local-only").unwrap().is_some());
    }
}
