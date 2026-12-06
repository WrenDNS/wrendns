// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-906 (T31.27; ADR-1121 point 18, §8.3) — In-memory browser pass table for Stage 2
//! pass-through frames (`/c/<id>/p/<pass>/`).
//!
//! Each pass is `<6-char node tag>.<43-char base64url of 32 random bytes>`, kept in memory only,
//! compared in constant time, and never logged. Passes are bound to the session, companion, node,
//! cloud tenant (when linked), relayed flag, theme, and the session's client addresses.

use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::{SecureRandom as _, SystemRandom};
use wrendns_api::auth::crypto::ct_eq;
use wrendns_api::companions_api::{CompanionPassAnswer, CompanionPassInput};
use wrendns_api::problem::{Code, Problem};

/// Maximum concurrent browser passes per node (§8.3); beyond this the longest-idle pass is evicted.
pub(crate) const MAX_PASSES: usize = 1024;
/// Idle timeout for a pass without any forwarded request (§8.3: 15 minutes).
pub(crate) const PASS_IDLE_SECS: u64 = 15 * 60;
/// Rolling window extended in place as requests flow (§8.3: 1 hour).
pub(crate) const PASS_WINDOW_SECS: u64 = 3600;
/// Absolute maximum lifetime of one pass even with steady traffic (§8.3: 8 hours).
pub(crate) const PASS_MAX_SECS: u64 = 8 * 3600;
/// Grace period kept for a superseded pass of the same `(session, companion)` (§8.3: 60 s).
pub(crate) const PASS_SUPERSEDED_GRACE_SECS: u64 = 60;

/// Failure reason returned when looking up a presented pass token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassLookupError {
    /// Pass carries another cluster member's 6-character node tag (§8.3, §8.14).
    OtherNode,
    /// Unknown, malformed, idle, expired, superseded, or mismatched on companion/relayed/tenant.
    Expired,
}

/// Verified, immutable snapshot of an active browser pass returned on each request.
#[derive(Debug, Clone)]
pub(crate) struct ActivePass {
    /// Opaque local handle ID (never the secret) used as the key for per-pass concurrency caps.
    pub(crate) pass_id: u64,
    pub(crate) session_hash: Vec<u8>,
    pub(crate) theme: String,
}

#[derive(Clone)]
struct StoredPass {
    pass_id: u64,
    secret: [u8; 32],
    companion_id: String,
    session_hash: Vec<u8>,
    session_exp: u64,
    tenant: Option<String>,
    relayed: bool,
    theme: String,
    last_used_at: u64,
    window_expires_at: u64,
    max_expires_at: u64,
    superseded_until: Option<u64>,
}

impl std::fmt::Debug for StoredPass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredPass")
            .field("pass_id", &self.pass_id)
            .field("companion_id", &self.companion_id)
            .field("relayed", &self.relayed)
            .finish_non_exhaustive()
    }
}

impl StoredPass {
    fn is_expired(&self, now: u64) -> bool {
        if now >= self.window_expires_at || now >= self.max_expires_at || now >= self.session_exp {
            return true;
        }
        if now.saturating_sub(self.last_used_at) > PASS_IDLE_SECS {
            return true;
        }
        if let Some(until) = self.superseded_until
            && now >= until
        {
            return true;
        }
        false
    }
}

#[derive(Debug, Default)]
struct PassTable {
    next_id: u64,
    entries: Vec<StoredPass>,
}

/// REQ: API-906 (T31.27, §8.3) — Per-node in-memory pass table.
#[derive(Debug)]
pub(crate) struct PassStore {
    /// 6 base64url chars (4 random bytes) created once at startup; not secret.
    node_tag: String,
    table: Mutex<PassTable>,
}

impl Default for PassStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PassStore {
    pub(crate) fn new() -> Self {
        let mut tag_bytes = [0u8; 4];
        let _ = SystemRandom::new().fill(&mut tag_bytes);
        Self {
            node_tag: URL_SAFE_NO_PAD.encode(tag_bytes),
            table: Mutex::new(PassTable::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_node_tag(tag: &str) -> Self {
        Self {
            node_tag: tag.to_owned(),
            table: Mutex::new(PassTable::default()),
        }
    }

    /// Mints a new pass bound to `input` and `tenant`. Existing passes for the same
    /// `(session_id_hash, companion_id)` enter a 60-second grace window so in-flight requests finish.
    pub(crate) fn create(
        &self,
        input: CompanionPassInput,
        tenant: Option<String>,
    ) -> Result<CompanionPassAnswer, Problem> {
        let mut secret = [0u8; 32];
        SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| Problem::internal("CSPRNG failed"))?;
        let secret_b64 = URL_SAFE_NO_PAD.encode(secret);
        let token = format!("{}.{secret_b64}", self.node_tag);

        let now = input.now;
        let max_expires_at = now.saturating_add(PASS_MAX_SECS).min(input.session_exp);
        let window_expires_at = now.saturating_add(PASS_WINDOW_SECS).min(max_expires_at);
        if window_expires_at <= now {
            return Err(Problem::new(
                Code::PassExpired,
                "session has already expired",
            ));
        }

        let prefix = format!("/c/{}/p/{token}/", input.companion_id);
        let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        tbl.entries.retain(|e| !e.is_expired(now));

        let grace_until = now.saturating_add(PASS_SUPERSEDED_GRACE_SECS);
        for existing in &mut tbl.entries {
            if existing.companion_id == input.companion_id
                && existing.session_hash == input.session_id_hash
                && existing.superseded_until.is_none()
            {
                existing.superseded_until = Some(grace_until);
            }
        }

        while tbl.entries.len() >= MAX_PASSES {
            if let Some((idx, _)) = tbl
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used_at)
            {
                tbl.entries.remove(idx);
            } else {
                break;
            }
        }

        tbl.next_id = tbl.next_id.saturating_add(1);
        let pass_id = tbl.next_id;
        tbl.entries.push(StoredPass {
            pass_id,
            secret,
            companion_id: input.companion_id,
            session_hash: input.session_id_hash,
            session_exp: input.session_exp,
            tenant,
            relayed: input.relayed,
            theme: input.theme,
            last_used_at: now,
            window_expires_at,
            max_expires_at,
            superseded_until: None,
        });

        Ok(CompanionPassAnswer {
            prefix,
            expires: window_expires_at,
            max_expires: max_expires_at,
        })
    }

    /// Validates a presented `<tag>.<secret>` pass string for `(companion_id, relayed, tenant)`
    /// in constant time, extending its 1-hour rolling window in place up to its 8-hour maximum.
    pub(crate) fn verify_and_touch(
        &self,
        raw_pass: &str,
        companion_id: &str,
        relayed: bool,
        current_tenant: Option<&str>,
        now: u64,
    ) -> Result<ActivePass, PassLookupError> {
        let Some((tag, secret_b64)) = raw_pass.split_once('.') else {
            return Err(PassLookupError::Expired);
        };
        if tag.len() != 6
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(PassLookupError::Expired);
        }
        if tag != self.node_tag {
            return Err(PassLookupError::OtherNode);
        }
        if secret_b64.len() != 43 {
            return Err(PassLookupError::Expired);
        }
        let Ok(decoded) = URL_SAFE_NO_PAD.decode(secret_b64) else {
            return Err(PassLookupError::Expired);
        };
        if decoded.len() != 32 {
            return Err(PassLookupError::Expired);
        }

        let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        tbl.entries.retain(|e| !e.is_expired(now));

        // Constant-time scan over every active pass so timing reveals no match position.
        let mut matched_idx: Option<usize> = None;
        for (i, entry) in tbl.entries.iter().enumerate() {
            if ct_eq(&entry.secret, &decoded) {
                matched_idx = Some(i);
            }
        }
        let Some(idx) = matched_idx else {
            return Err(PassLookupError::Expired);
        };
        let entry = &mut tbl.entries[idx];
        if entry.companion_id != companion_id
            || entry.relayed != relayed
            || entry.tenant.as_deref() != current_tenant
        {
            return Err(PassLookupError::Expired);
        }

        // Extend rolling window in place by 1 hour up to the 8-hour/session ceiling (§8.3).
        entry.last_used_at = now;
        entry.window_expires_at = now
            .saturating_add(PASS_WINDOW_SECS)
            .min(entry.max_expires_at);

        Ok(ActivePass {
            pass_id: entry.pass_id,
            session_hash: entry.session_hash.clone(),
            theme: entry.theme.clone(),
        })
    }

    /// Immediately ends the pass matching `raw_pass` (used when a pass URL is opened at top level,
    /// §8.3 `Sec-Fetch-Dest: document`).
    pub(crate) fn revoke_token(&self, raw_pass: &str) {
        let Some((tag, secret_b64)) = raw_pass.split_once('.') else {
            return;
        };
        if tag != self.node_tag {
            return;
        }
        let Ok(decoded) = URL_SAFE_NO_PAD.decode(secret_b64) else {
            return;
        };
        if decoded.len() != 32 {
            return;
        }
        let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        tbl.entries.retain(|e| !ct_eq(&e.secret, &decoded));
    }

    /// Ends all active passes for `(session_hash, companion_id)` (`DELETE /api/v1/companions/{id}/pass`).
    pub(crate) fn revoke_for_session_companion(&self, companion_id: &str, session_hash: &[u8]) {
        let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        tbl.entries
            .retain(|e| !(e.companion_id == companion_id && e.session_hash == session_hash));
    }

    /// Ends all active passes for `companion_id` (when disabled or removed).
    pub(crate) fn revoke_for_companion(&self, companion_id: &str) {
        let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        tbl.entries.retain(|e| e.companion_id != companion_id);
    }

    /// Ends all active passes for `session_hash` (when the backing session ends).
    pub(crate) fn revoke_for_session(&self, session_hash: &[u8]) {
        let mut tbl = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        tbl.entries.retain(|e| e.session_hash != session_hash);
    }
}
