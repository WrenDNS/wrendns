// SPDX-License-Identifier: AGPL-3.0-or-later
//! Hosted OIDC sign-in state in `state.db` (REQ: API-004, API-016, CLD-902; T36.6, ADR-1049,
//! ADR-1065, ADR-1067):
//! - `hosted_subjects`: portal-minted `sub` -> local role mapping + node-held TOTP factor.
//! - `hosted_pending`: unmapped subjects waiting for a LAN administrator to approve them (7-day
//!   expiry).
//! - `hosted_passkeys`: node-held WebAuthn/passkey credentials bound to a mapped subject.
//! - `hosted_settings`: node-local `max_role` cap (default `operator`), CT-alert block state,
//!   verified custom hostnames, and synced-kind allowlist.

use rusqlite::{OptionalExtension, params};

use super::{Result, State, i, u};

/// Default synced configuration kinds whose direct writes over a hosted name are refused until
/// signed at the node's signing page (REQ: API-004, CLD-902; ADR-1049, ADR-1063).
pub const DEFAULT_SYNC_ALLOWLIST: &[&str] =
    &["rule", "group", "list", "schedule", "alert_rule", "special"];

/// Provenance recorded on a session when it is created (REQ: API-004, API-016; T36.6, ADR-1049).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMeta<'a> {
    /// `"lan"` or `"relayed"`.
    pub origin: &'a str,
    /// `"password"`, `"oidc"`, `"hosted_oidc"`, or `"display"`.
    pub auth_kind: &'a str,
    /// `"direct"`, `"hosted"`, or `"custom_verified"`.
    pub host_class: &'a str,
    /// Whether a node-held second factor was verified when opening the session.
    pub node_factor_verified: bool,
    /// True only when created directly on the LAN (not relayed, not public listener, not
    /// `proxy_protocol`, client IP in `allowed_admin_networks`).
    pub made_on_lan: bool,
    /// Hosted OIDC subject (`sub`), when `auth_kind == "hosted_oidc"`.
    pub hosted_subject: Option<&'a str>,
}

impl Default for SessionMeta<'_> {
    fn default() -> Self {
        Self {
            origin: "lan",
            auth_kind: "password",
            host_class: "direct",
            node_factor_verified: false,
            made_on_lan: true,
            hosted_subject: None,
        }
    }
}

/// An approved portal subject mapped to a local role, with optional node-held TOTP factor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedSubject {
    pub subject: String,
    pub issuer: String,
    pub role: String,
    /// Unverified email reported by the hosted issuer, shown for recognition only.
    pub email: Option<String>,
    pub disabled: bool,
    pub approved_by: String,
    pub approved_at: u64,
    pub updated_at: u64,
    pub totp_secret: Option<Vec<u8>>,
    pub totp_enabled: bool,
    pub totp_last_step: u64,
    pub totp_enrolled_at: Option<u64>,
    pub origin: String,
}

/// An unmapped subject that completed hosted sign-in and awaits LAN admin approval (7-day TTL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPending {
    pub subject: String,
    pub issuer: String,
    /// Unverified email reported by the hosted issuer.
    pub email: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub expires_at: u64,
    pub remote: Option<String>,
}

/// A node-held WebAuthn/passkey credential registered for a mapped hosted subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPasskey {
    pub credential_id: String,
    pub subject: String,
    pub label: String,
    pub rp_id: String,
    /// `"ES256"` (65-byte uncompressed P-256 point) or `"EdDSA"` (32-byte Ed25519 public key).
    pub alg: String,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub created_at: u64,
    pub last_used_at: Option<u64>,
}

/// Node-local hosted sign-in guardrails and CT-alert state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedSettings {
    /// Ceiling applied to mapped hosted subjects (`"viewer"`, `"operator"`, or `"admin"`).
    /// Defaults to `"operator"` (ADR-1049 point 4).
    pub max_role: String,
    /// True while an unacknowledged CT alert blocks relayed sign-in (ADR-1049, T36.6 AC 8).
    pub ct_alert_active: bool,
    pub ct_alert_reason: Option<String>,
    pub ct_alert_since: Option<u64>,
    pub ct_alert_acked_by: Option<String>,
    pub ct_alert_acked_at: Option<u64>,
    /// Verified custom hostnames (lowercase, without port) treated as `custom_verified`.
    pub verified_custom_hosts: Vec<String>,
    /// Synced configuration kinds whose direct writes over hosted names require signing.
    pub sync_allowlist: Vec<String>,
}

impl Default for HostedSettings {
    fn default() -> Self {
        Self {
            max_role: "operator".into(),
            ct_alert_active: false,
            ct_alert_reason: None,
            ct_alert_since: None,
            ct_alert_acked_by: None,
            ct_alert_acked_at: None,
            verified_custom_hosts: Vec::new(),
            sync_allowlist: DEFAULT_SYNC_ALLOWLIST
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

fn decode_json_strings(raw: &str, fallback: &[&str]) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw)
        .unwrap_or_else(|_| fallback.iter().map(|s| (*s).to_owned()).collect())
}

fn encode_json_strings(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".into())
}

impl State {
    const HOSTED_SUBJECT_COLS: &'static str = "subject, issuer, role, email, disabled, \
        approved_by, approved_at, updated_at, totp_secret, totp_enabled, totp_last_step, \
        totp_enrolled_at, origin";

    fn row_hosted_subject(r: &rusqlite::Row<'_>) -> rusqlite::Result<HostedSubject> {
        Ok(HostedSubject {
            subject: r.get(0)?,
            issuer: r.get(1)?,
            role: r.get(2)?,
            email: r.get(3)?,
            disabled: r.get::<_, i64>(4)? != 0,
            approved_by: r.get(5)?,
            approved_at: u(r.get(6)?),
            updated_at: u(r.get(7)?),
            totp_secret: r.get(8)?,
            totp_enabled: r.get::<_, i64>(9)? != 0,
            totp_last_step: u(r.get(10)?),
            totp_enrolled_at: r.get::<_, Option<i64>>(11)?.map(u),
            origin: r.get(12)?,
        })
    }

    fn row_hosted_pending(r: &rusqlite::Row<'_>) -> rusqlite::Result<HostedPending> {
        Ok(HostedPending {
            subject: r.get(0)?,
            issuer: r.get(1)?,
            email: r.get(2)?,
            first_seen: u(r.get(3)?),
            last_seen: u(r.get(4)?),
            expires_at: u(r.get(5)?),
            remote: r.get(6)?,
        })
    }

    fn row_hosted_passkey(r: &rusqlite::Row<'_>) -> rusqlite::Result<HostedPasskey> {
        Ok(HostedPasskey {
            credential_id: r.get(0)?,
            subject: r.get(1)?,
            label: r.get(2)?,
            rp_id: r.get(3)?,
            alg: r.get(4)?,
            public_key: r.get(5)?,
            sign_count: u32::try_from(r.get::<_, i64>(6)?).unwrap_or(0),
            created_at: u(r.get(7)?),
            last_used_at: r.get::<_, Option<i64>>(8)?.map(u),
        })
    }

    // ---- hosted_subjects

    /// Looks up an approved hosted subject.
    pub fn hosted_subject(&self, subject: &str) -> Result<Option<HostedSubject>> {
        self.with(|c| {
            c.query_row(
                &format!(
                    "SELECT {} FROM hosted_subjects WHERE subject = ?1",
                    Self::HOSTED_SUBJECT_COLS
                ),
                [subject],
                Self::row_hosted_subject,
            )
            .optional()
        })
    }

    /// Lists all approved hosted subjects, ordered by subject.
    pub fn list_hosted_subjects(&self) -> Result<Vec<HostedSubject>> {
        self.with(|c| {
            let mut st = c.prepare(&format!(
                "SELECT {} FROM hosted_subjects ORDER BY subject",
                Self::HOSTED_SUBJECT_COLS
            ))?;
            st.query_map([], Self::row_hosted_subject)?.collect()
        })
    }

    /// Approves or updates a hosted subject's role and disabled state. Preserves any enrolled TOTP
    /// factor when updating an existing row, and clears any matching pending entry.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_hosted_subject(
        &self,
        subject: &str,
        issuer: &str,
        role: &str,
        email: Option<&str>,
        disabled: bool,
        approved_by: &str,
        now: u64,
    ) -> Result<HostedSubject> {
        self.with(|c| {
            c.execute(
                "INSERT INTO hosted_subjects
                    (subject, issuer, role, email, disabled, approved_by, approved_at, updated_at, origin)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 'local')
                 ON CONFLICT(subject) DO UPDATE SET
                    issuer = excluded.issuer,
                    role = excluded.role,
                    email = COALESCE(excluded.email, hosted_subjects.email),
                    disabled = excluded.disabled,
                    updated_at = excluded.updated_at,
                    origin = 'local'",
                params![
                    subject,
                    issuer,
                    role,
                    email,
                    i64::from(disabled),
                    approved_by,
                    i(now)
                ],
            )?;
            c.execute("DELETE FROM hosted_pending WHERE subject = ?1", [subject])?;
            c.query_row(
                &format!(
                    "SELECT {} FROM hosted_subjects WHERE subject = ?1",
                    Self::HOSTED_SUBJECT_COLS
                ),
                [subject],
                Self::row_hosted_subject,
            )
        })
    }

    /// Removes a hosted subject mapping, its passkeys (cascade), and its active sessions.
    pub fn delete_hosted_subject(&self, subject: &str) -> Result<bool> {
        self.with(|c| {
            c.execute("DELETE FROM sessions WHERE hosted_subject = ?1", [subject])?;
            c.execute("DELETE FROM hosted_subjects WHERE subject = ?1", [subject])
                .map(|n| n == 1)
        })
    }

    /// Ends all active sessions for a hosted subject.
    pub fn delete_hosted_subject_sessions(&self, subject: &str) -> Result<u64> {
        self.with(|c| c.execute("DELETE FROM sessions WHERE hosted_subject = ?1", [subject]))
            .map(|n| n as u64)
    }

    /// Sets or clears a hosted subject's node-held TOTP secret.
    pub fn set_hosted_totp(
        &self,
        subject: &str,
        secret: Option<&[u8]>,
        enabled: bool,
        now: u64,
    ) -> Result<bool> {
        self.with(|c| {
            c.execute(
                "UPDATE hosted_subjects
                 SET totp_secret = ?2, totp_enabled = ?3, totp_last_step = 0,
                     totp_enrolled_at = ?4, updated_at = ?5, origin = 'local'
                 WHERE subject = ?1",
                params![
                    subject,
                    secret,
                    i64::from(enabled),
                    secret.map(|_| i(now)),
                    i(now)
                ],
            )
            .map(|n| n == 1)
        })
    }

    /// Records an accepted TOTP time step for a hosted subject; returns `false` on replay.
    pub fn advance_hosted_totp_step(&self, subject: &str, step: u64) -> Result<bool> {
        self.with(|c| {
            c.execute(
                "UPDATE hosted_subjects SET totp_last_step = ?2
                 WHERE subject = ?1 AND totp_last_step < ?2",
                params![subject, i(step)],
            )
            .map(|n| n == 1)
        })
    }

    // ---- hosted_pending

    /// Records or refreshes an unmapped subject awaiting LAN admin approval.
    pub fn upsert_hosted_pending(
        &self,
        subject: &str,
        issuer: &str,
        email: Option<&str>,
        remote: Option<&str>,
        now: u64,
        expires_at: u64,
    ) -> Result<HostedPending> {
        self.with(|c| {
            c.execute(
                "INSERT INTO hosted_pending
                    (subject, issuer, email, first_seen, last_seen, expires_at, remote)
                 VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6)
                 ON CONFLICT(subject) DO UPDATE SET
                    issuer = excluded.issuer,
                    email = COALESCE(excluded.email, hosted_pending.email),
                    last_seen = excluded.last_seen,
                    expires_at = excluded.expires_at,
                    remote = COALESCE(excluded.remote, hosted_pending.remote)",
                params![subject, issuer, email, i(now), i(expires_at), remote],
            )?;
            c.query_row(
                "SELECT subject, issuer, email, first_seen, last_seen, expires_at, remote
                 FROM hosted_pending WHERE subject = ?1",
                [subject],
                Self::row_hosted_pending,
            )
        })
    }

    /// Returns a pending entry if present and unexpired at `now`.
    pub fn hosted_pending(&self, subject: &str, now: u64) -> Result<Option<HostedPending>> {
        self.with(|c| {
            c.query_row(
                "SELECT subject, issuer, email, first_seen, last_seen, expires_at, remote
                 FROM hosted_pending WHERE subject = ?1 AND expires_at > ?2",
                params![subject, i(now)],
                Self::row_hosted_pending,
            )
            .optional()
        })
    }

    /// Purges expired pending entries and lists those still pending at `now`.
    pub fn list_hosted_pending(&self, now: u64) -> Result<Vec<HostedPending>> {
        self.with(|c| {
            c.execute(
                "DELETE FROM hosted_pending WHERE expires_at <= ?1",
                [i(now)],
            )?;
            let mut st = c.prepare(
                "SELECT subject, issuer, email, first_seen, last_seen, expires_at, remote
                 FROM hosted_pending ORDER BY last_seen DESC, subject ASC",
            )?;
            st.query_map([], Self::row_hosted_pending)?.collect()
        })
    }

    /// Deletes a pending entry (on approval or rejection).
    pub fn delete_hosted_pending(&self, subject: &str) -> Result<bool> {
        self.with(|c| {
            c.execute("DELETE FROM hosted_pending WHERE subject = ?1", [subject])
                .map(|n| n == 1)
        })
    }

    // ---- hosted_passkeys

    /// Registers a node-held passkey for an existing mapped hosted subject.
    #[allow(clippy::too_many_arguments)]
    pub fn add_hosted_passkey(
        &self,
        credential_id: &str,
        subject: &str,
        label: &str,
        rp_id: &str,
        alg: &str,
        public_key: &[u8],
        sign_count: u32,
        now: u64,
    ) -> Result<HostedPasskey> {
        self.with(|c| {
            c.execute(
                "INSERT INTO hosted_passkeys
                    (credential_id, subject, label, rp_id, alg, public_key, sign_count, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    credential_id,
                    subject,
                    label,
                    rp_id,
                    alg,
                    public_key,
                    i64::from(sign_count),
                    i(now)
                ],
            )?;
            c.query_row(
                "SELECT credential_id, subject, label, rp_id, alg, public_key, sign_count,
                        created_at, last_used_at
                 FROM hosted_passkeys WHERE credential_id = ?1",
                [credential_id],
                Self::row_hosted_passkey,
            )
        })
    }

    /// Looks up a registered passkey by credential ID.
    pub fn hosted_passkey(&self, credential_id: &str) -> Result<Option<HostedPasskey>> {
        self.with(|c| {
            c.query_row(
                "SELECT credential_id, subject, label, rp_id, alg, public_key, sign_count,
                        created_at, last_used_at
                 FROM hosted_passkeys WHERE credential_id = ?1",
                [credential_id],
                Self::row_hosted_passkey,
            )
            .optional()
        })
    }

    /// Lists registered passkeys for `subject`, newest first.
    pub fn list_hosted_passkeys(&self, subject: &str) -> Result<Vec<HostedPasskey>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT credential_id, subject, label, rp_id, alg, public_key, sign_count,
                        created_at, last_used_at
                 FROM hosted_passkeys WHERE subject = ?1 ORDER BY created_at DESC, credential_id ASC",
            )?;
            st.query_map([subject], Self::row_hosted_passkey)?.collect()
        })
    }

    /// Updates a passkey's `sign_count` and `last_used_at` after a verified assertion.
    pub fn update_hosted_passkey_use(
        &self,
        credential_id: &str,
        sign_count: u32,
        now: u64,
    ) -> Result<bool> {
        self.with(|c| {
            c.execute(
                "UPDATE hosted_passkeys SET sign_count = ?2, last_used_at = ?3
                 WHERE credential_id = ?1",
                params![credential_id, i64::from(sign_count), i(now)],
            )
            .map(|n| n == 1)
        })
    }

    /// Deletes a registered passkey for `subject`.
    pub fn delete_hosted_passkey(&self, subject: &str, credential_id: &str) -> Result<bool> {
        self.with(|c| {
            c.execute(
                "DELETE FROM hosted_passkeys WHERE subject = ?1 AND credential_id = ?2",
                params![subject, credential_id],
            )
            .map(|n| n == 1)
        })
    }

    /// Whether `subject` currently has at least one enabled node-held second factor (TOTP or
    /// registered passkey).
    pub fn hosted_subject_has_factor(&self, subject: &str) -> Result<bool> {
        self.with(|c| {
            let totp: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM hosted_subjects
                     WHERE subject = ?1 AND totp_enabled = 1 AND totp_secret IS NOT NULL",
                    [subject],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            if totp > 0 {
                return Ok(true);
            }
            let passkeys: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM hosted_passkeys WHERE subject = ?1",
                    [subject],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            Ok(passkeys > 0)
        })
    }

    // ---- hosted_settings

    /// Reads the singleton node-local hosted settings row.
    pub fn hosted_settings(&self) -> Result<HostedSettings> {
        self.with(|c| {
            c.query_row(
                "SELECT max_role, ct_alert_active, ct_alert_reason, ct_alert_since,
                        ct_alert_acked_by, ct_alert_acked_at, verified_custom_hosts, sync_allowlist
                 FROM hosted_settings WHERE id = 1",
                [],
                |r| {
                    let hosts_raw: String = r.get(6)?;
                    let sync_raw: String = r.get(7)?;
                    Ok(HostedSettings {
                        max_role: r.get(0)?,
                        ct_alert_active: r.get::<_, i64>(1)? != 0,
                        ct_alert_reason: r.get(2)?,
                        ct_alert_since: r.get::<_, Option<i64>>(3)?.map(u),
                        ct_alert_acked_by: r.get(4)?,
                        ct_alert_acked_at: r.get::<_, Option<i64>>(5)?.map(u),
                        verified_custom_hosts: decode_json_strings(&hosts_raw, &[]),
                        sync_allowlist: decode_json_strings(&sync_raw, DEFAULT_SYNC_ALLOWLIST),
                    })
                },
            )
        })
    }

    /// Updates `max_role`, `verified_custom_hosts`, and/or `sync_allowlist`.
    pub fn update_hosted_settings(
        &self,
        max_role: Option<&str>,
        verified_custom_hosts: Option<&[String]>,
        sync_allowlist: Option<&[String]>,
    ) -> Result<HostedSettings> {
        let hosts_json = verified_custom_hosts.map(encode_json_strings);
        let sync_json = sync_allowlist.map(encode_json_strings);
        self.with(|c| {
            c.execute(
                "UPDATE hosted_settings SET
                    max_role = COALESCE(?1, max_role),
                    verified_custom_hosts = COALESCE(?2, verified_custom_hosts),
                    sync_allowlist = COALESCE(?3, sync_allowlist)
                 WHERE id = 1",
                params![max_role, hosts_json, sync_json],
            )
        })?;
        self.hosted_settings()
    }

    /// Activates an unacknowledged CT alert, blocking relayed sign-in and ending active relayed
    /// sessions until acknowledged on the LAN (REQ: API-004, CLD-902; T36.6 AC 8).
    pub fn set_ct_alert(&self, reason: &str, now: u64) -> Result<HostedSettings> {
        self.with(|c| {
            c.execute(
                "UPDATE hosted_settings SET
                    ct_alert_active = 1,
                    ct_alert_reason = ?1,
                    ct_alert_since = ?2,
                    ct_alert_acked_by = NULL,
                    ct_alert_acked_at = NULL
                 WHERE id = 1",
                params![reason, i(now)],
            )?;
            c.execute("DELETE FROM sessions WHERE session_origin = 'relayed'", [])?;
            Ok(())
        })?;
        self.hosted_settings()
    }

    /// Acknowledges an active CT alert on the LAN, clearing the relayed sign-in block.
    pub fn ack_ct_alert(&self, acked_by: &str, now: u64) -> Result<HostedSettings> {
        self.with(|c| {
            c.execute(
                "UPDATE hosted_settings SET
                    ct_alert_active = 0,
                    ct_alert_acked_by = ?1,
                    ct_alert_acked_at = ?2
                 WHERE id = 1",
                params![acked_by, i(now)],
            )
        })?;
        self.hosted_settings()
    }
}
