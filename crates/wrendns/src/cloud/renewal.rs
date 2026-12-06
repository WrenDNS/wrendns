// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5 Step B7; `spec/14` §4, §4.1, §4.3, §4.5, §8.2; ADR-1048 p1, ADR-1117 p7,
//! p24, p59, p66, p67) — certificate renewal scheduler, renew-only dial coordination, self-bootstrap
//! countersigning, and 180-day expired grace enforcement.
//!
//! * **Before expiry (`Due`)**: schedules proactive full-tunnel `CloudCertRenew` at 2/3 of the
//!   certificate's lifetime plus bounded jitter (never pushing renewal past `notAfter`). Handles
//!   `store_unavailable` (60 s), `countersign_refused` (1 h), `csr_refused` (rebuild once after
//!   10 min, then wait for admin "Retry now"), `cert_refused` (10 min), and the 1-cert-per-day
//!   same-certificate answer (1 h backoff without tight-looping).
//! * **Expired within 180-day grace (`ExpiredInGrace`)** or broker `renew_only` disagreement:
//!   - On a non-primary cluster member: first tries primary-countersigned renewal (`purpose: renew`)
//!     over the cluster channel; falls back to self-bootstrap renew-only dial (`purpose:
//!     self_bootstrap`) when the primary is unreachable or reports `NotNow` (`lease_status != ok`).
//!   - On a primary or sole member: arms a self-bootstrap renew-only dial immediately with a fresh
//!     10-minute `Countersign` (`purpose: self_bootstrap`, `countersigner_node_id == node_id`),
//!     quietly refreshing the countersignature before expiry during `renew_pending` / `overloaded`
//!     backoff.
//! * **Past 180-day grace (`PastGrace`)**: disarms renew-only dialling, raises
//!   `cloud_certificate_expired`, and directs the admin to link again.

use ring::rand::{SecureRandom as _, SystemRandom};
use ring::signature::Ed25519KeyPair;
use wrendns_tunnel::proto::{CloudCertRenew, CountersignPurpose, CountersignSigned};

use super::cluster_ops::{
    RETRY_CERT_REFUSED_SECS, RETRY_COUNTERSIGN_REFUSED_SECS, RETRY_CSR_REFUSED_SECS,
    RETRY_STORE_UNAVAILABLE_SECS,
};
use super::identity::{Identity, IdentityError, RenewalPhase, Validity};
use super::link::shown;
use super::runtime::{hex_bytes, random_16, sign_countersign};

/// Default upper bound on proactive renewal jitter after the 2/3-life mark (30 minutes).
/// Always clamped to at most 1/4 of the remaining validity so jitter never reaches `notAfter`.
pub(crate) const DEFAULT_RENEWAL_JITTER_SECS: u64 = 1800;

/// Countersignature lifetime for self-bootstrap renewals (`spec/14` §4: 10 minutes).
const SELF_BOOTSTRAP_LIFETIME_SECS: u64 = 600;

/// Refresh an armed renew-only self-bootstrap countersignature when within 60 s of its expiry.
const COUNTERSIGN_REFRESH_MARGIN_SECS: u64 = 60;

/// Retry interval when the broker returns the certificate this node already holds under the
/// "one new certificate per key a day" rule (`spec/14` §4.5, ADR-1117 p67).
pub(crate) const SAME_CERT_RETRY_SECS: u64 = 3600;

/// Action recommended by [`RenewalScheduler::evaluate`] on a periodic tick or lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenewalAction {
    /// Nothing to do right now.
    None,
    /// Send a proactive `CloudCertRenew` (no countersignature) on the live full tunnel.
    SendFullTunnelRenew,
    /// Expired within 180-day grace on a non-primary member: ask the primary to countersign and
    /// relay `CloudCertRenew` (`purpose: renew`), falling back to self-bootstrap if the primary is
    /// unavailable or its lease is not `ok`.
    TryPrimaryRelayRenew,
    /// Arm (or quietly refresh) a self-bootstrap `CloudCertRenew` (`purpose: self_bootstrap`) for
    /// a renew-only tunnel dial. When `wake` is `true`, wake the tunnel immediately; when `false`,
    /// update the request quietly for the next backoff dial without cancelling backoff.
    ArmSelfBootstrap { wake: bool },
    /// Stored certificate is past the 180-day grace window: disarm renew-only quietly, raise
    /// `cloud_certificate_expired`, and stop attempting renew-only dials.
    PastGrace,
}

/// Deterministic state machine tracking certificate renewal scheduling, jitter, refusals,
/// renew-only arming, and the 180-day grace window (`spec/14` §4, §4.1, §4.5, §8.2).
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // independent spec/14 §4.1/§4.5 renewal protocol flags
pub(crate) struct RenewalScheduler {
    max_jitter_secs: u64,
    /// Cached `(not_before, not_after, scheduled_at)` for the currently stored certificate so
    /// jitter is drawn once per certificate rather than re-rolled on every tick.
    scheduled_cert: Option<(u64, u64, u64)>,
    pub(crate) in_flight: bool,
    pub(crate) next_try_unix: u64,
    pub(crate) csr_refused_count: u8,
    pub(crate) wait_for_retry_now: bool,
    /// Broker disagreed about expiry (`BrokerHello.renew_only == true` on a full dial, §4.1).
    pub(crate) treat_as_expired: bool,
    /// Expiry timestamp of the currently armed self-bootstrap `Countersign` on `Tunnel`, if any.
    pub(crate) armed_self_bootstrap_expires: Option<u64>,
    /// True once a `RenewRefused` asked us to rebuild the CSR/request before the next dial.
    pub(crate) needs_fresh_renew_request: bool,
    /// True after receiving `Close{renew_pending}` (waiting on tenant admin approval).
    pub(crate) pending_approval: bool,
    /// True once `RenewalPhase::PastGrace` has been observed.
    pub(crate) past_grace: bool,
    /// Human-readable status/error surfaced in `cloud_status`.
    pub(crate) last_error: Option<String>,
}

impl Default for RenewalScheduler {
    fn default() -> Self {
        Self::new(DEFAULT_RENEWAL_JITTER_SECS)
    }
}

impl RenewalScheduler {
    /// Creates a new scheduler with proactive renewal jitter bounded by `max_jitter_secs`.
    #[must_use]
    pub(crate) fn new(max_jitter_secs: u64) -> Self {
        Self {
            max_jitter_secs,
            scheduled_cert: None,
            in_flight: false,
            next_try_unix: 0,
            csr_refused_count: 0,
            wait_for_retry_now: false,
            treat_as_expired: false,
            armed_self_bootstrap_expires: None,
            needs_fresh_renew_request: false,
            pending_approval: false,
            past_grace: false,
            last_error: None,
        }
    }

    /// Computes the bounded proactive renewal time for `validity` given an arbitrary random `u64`
    /// draw. Always lies in `[due_at, not_after)` whenever `due_at < not_after`.
    #[must_use]
    pub(crate) fn scheduled_time_with_draw(&self, validity: &Validity, draw: u64) -> u64 {
        let due_at = validity.renewal_due_at();
        let remaining = validity.not_after.saturating_sub(due_at);
        if remaining <= 1 || self.max_jitter_secs == 0 {
            return due_at;
        }
        // Cap jitter to at most 1/4 of remaining validity AND strictly below `remaining`, so
        // proactive renewal always fires well before `notAfter`.
        let cap = self
            .max_jitter_secs
            .min(remaining / 4)
            .min(remaining.saturating_sub(1));
        if cap == 0 {
            return due_at;
        }
        let jitter = draw % (cap.saturating_add(1));
        due_at.saturating_add(jitter)
    }

    /// Returns (and caches) the scheduled proactive renewal time for `validity`.
    pub(crate) fn scheduled_at(&mut self, validity: &Validity) -> u64 {
        if let Some((nb, na, at)) = self.scheduled_cert
            && nb == validity.not_before
            && na == validity.not_after
        {
            return at;
        }
        let at = self.scheduled_time_with_draw(validity, random_u64());
        self.scheduled_cert = Some((validity.not_before, validity.not_after, at));
        at
    }

    /// Marks that an initial self-bootstrap renew-only request was already armed at startup.
    pub(crate) fn note_initial_self_bootstrap(&mut self, expires_unix: u64) {
        self.armed_self_bootstrap_expires = Some(expires_unix);
        self.needs_fresh_renew_request = false;
    }

    /// Marks at startup that the stored certificate is already past the 180-day grace period.
    pub(crate) fn note_past_grace(&mut self) {
        self.past_grace = true;
        self.in_flight = false;
        self.armed_self_bootstrap_expires = None;
        self.pending_approval = false;
        self.last_error = Some(
            "this node's WrenDNS Cloud certificate is past the 180-day renewal grace period; link again"
                .to_owned(),
        );
    }

    /// Evaluates what renewal action (if any) should be taken right now for `validity` at `now`.
    ///
    /// * `tunnel_up`: whether a full tunnel (`renew_only == false`) is currently `State::Up`.
    /// * `can_ask_primary`: true when this node is a non-primary full member in a multi-node
    ///   cluster with a reachable primary.
    pub(crate) fn evaluate(
        &mut self,
        validity: &Validity,
        now: u64,
        tunnel_up: bool,
        can_ask_primary: bool,
    ) -> RenewalAction {
        let phase = validity.renewal_phase(now);

        // 1. Past the 180-day grace window: NEVER dial renew-only; raise `cloud_certificate_expired`.
        if matches!(phase, RenewalPhase::PastGrace { .. }) {
            let changed = !self.past_grace || self.armed_self_bootstrap_expires.is_some();
            self.note_past_grace();
            return if changed {
                RenewalAction::PastGrace
            } else {
                RenewalAction::None
            };
        }

        // 2. Live full tunnel (`spec/14` §4.1): if the broker accepted a full tunnel (even when
        //    our local clock thinks `ExpiredInGrace` due to clock skew or a tunnel outliving
        //    `notAfter`), renew over the full tunnel without a countersignature.
        if tunnel_up {
            self.past_grace = false;
            self.pending_approval = false;
            if self.in_flight || self.wait_for_retry_now {
                return RenewalAction::None;
            }
            let due = matches!(phase, RenewalPhase::ExpiredInGrace { .. })
                || now >= self.scheduled_at(validity);
            return if due && now >= self.next_try_unix {
                RenewalAction::SendFullTunnelRenew
            } else {
                RenewalAction::None
            };
        }

        // 3. No full tunnel is up and certificate is expired within the 180-day grace window (or
        //    the broker disagreed about expiry via `BrokerHello.renew_only == true`).
        if matches!(phase, RenewalPhase::ExpiredInGrace { .. }) || self.treat_as_expired {
            self.past_grace = false;
            if self.wait_for_retry_now {
                return RenewalAction::None;
            }
            // Non-primary member tries primary-countersigned renewal first when primary is
            // reachable (and retries the primary after a `renew_refused`, e.g. if the primary
            // recovered its confirmed lease while we were in self-bootstrap, `spec/14` §4).
            if can_ask_primary
                && (self.armed_self_bootstrap_expires.is_none() || self.needs_fresh_renew_request)
            {
                if !self.in_flight && now >= self.next_try_unix {
                    return RenewalAction::TryPrimaryRelayRenew;
                }
                return RenewalAction::None;
            }
            // Primary/sole member, or fallback when primary cannot countersign: arm or quietly
            // refresh self-bootstrap renew-only request.
            return match self.armed_self_bootstrap_expires {
                None => RenewalAction::ArmSelfBootstrap { wake: true },
                Some(exp)
                    if self.needs_fresh_renew_request
                        || now.saturating_add(COUNTERSIGN_REFRESH_MARGIN_SECS) >= exp =>
                {
                    RenewalAction::ArmSelfBootstrap { wake: false }
                }
                Some(_) => RenewalAction::None,
            };
        }

        // 4. Unexpired certificate while full tunnel is not yet up: wait for the full tunnel.
        self.past_grace = false;
        self.pending_approval = false;
        RenewalAction::None
    }

    /// Records that a full-tunnel `CloudCertRenew` was sent.
    pub(crate) fn mark_sent(&mut self) {
        self.in_flight = true;
    }

    /// Records that a self-bootstrap renew-only request with countersignature expiry `expires`
    /// has been installed on `Tunnel`.
    pub(crate) fn mark_self_bootstrap_armed(&mut self, expires: u64) {
        self.armed_self_bootstrap_expires = Some(expires);
        self.needs_fresh_renew_request = false;
        self.in_flight = false;
    }

    /// Records a refusal to a full-tunnel `CloudCertRenew` (`spec/14` §4.5).
    pub(crate) fn on_full_refusal(&mut self, refusal: &str, now: u64) {
        self.in_flight = false;
        match refusal {
            "store_unavailable" => {
                self.next_try_unix = now.saturating_add(RETRY_STORE_UNAVAILABLE_SECS);
                self.last_error = Some(
                    "WrenDNS Cloud could not record the certificate renewal (store_unavailable); retrying after 60 s"
                        .to_owned(),
                );
            }
            "countersign_refused" => {
                self.next_try_unix = now.saturating_add(RETRY_COUNTERSIGN_REFUSED_SECS);
                self.last_error = Some(
                    "WrenDNS Cloud refused renewal (countersign_refused); a tenant admin may need to confirm this node in the portal"
                        .to_owned(),
                );
            }
            "csr_refused" => {
                self.csr_refused_count = self.csr_refused_count.saturating_add(1);
                if self.csr_refused_count == 1 {
                    self.next_try_unix = now.saturating_add(RETRY_CSR_REFUSED_SECS);
                    self.last_error = Some(
                        "WrenDNS Cloud refused the renewal CSR (csr_refused); will rebuild the CSR once after 10 minutes"
                            .to_owned(),
                    );
                } else {
                    self.wait_for_retry_now = true;
                    self.last_error = Some(
                        "WrenDNS Cloud refused the rebuilt renewal CSR a second time (csr_refused); use Retry now"
                            .to_owned(),
                    );
                }
            }
            other => {
                self.next_try_unix = now.saturating_add(RETRY_CERT_REFUSED_SECS);
                self.last_error = Some(format!(
                    "WrenDNS Cloud refused certificate renewal: unknown ({})",
                    shown(other)
                ));
            }
        }
    }

    /// Records that a received renewed certificate failed the node's own profile checks
    /// (`spec/14` §4.4, §4.5: retry no sooner than 10 minutes).
    pub(crate) fn on_cert_refused(&mut self, reason: &str, now: u64) {
        self.in_flight = false;
        self.next_try_unix = now.saturating_add(RETRY_CERT_REFUSED_SECS);
        self.last_error = Some(format!("refused renewed certificate ({reason})"));
    }

    /// Records that the broker returned the certificate this node already holds under the
    /// "one new certificate per key a day" rule (`spec/14` §4.5, ADR-1117 p67).
    pub(crate) fn on_same_cert(&mut self, now: u64) {
        self.in_flight = false;
        self.next_try_unix = now.saturating_add(SAME_CERT_RETRY_SECS);
    }

    /// Records that a new certificate was validated, stored, and swapped into the tunnel.
    pub(crate) fn on_cert_swapped(&mut self) {
        self.scheduled_cert = None;
        self.in_flight = false;
        self.next_try_unix = 0;
        self.csr_refused_count = 0;
        self.wait_for_retry_now = false;
        self.treat_as_expired = false;
        self.armed_self_bootstrap_expires = None;
        self.needs_fresh_renew_request = false;
        self.pending_approval = false;
        self.past_grace = false;
        self.last_error = None;
    }

    /// Records `BrokerHello.renew_only == true` on a full-tunnel dial (`spec/14` §4.1):
    /// from now on treat the certificate as expired and dial renew-only with a countersignature.
    pub(crate) fn on_renew_only_disagreement(&mut self) {
        self.in_flight = false;
        self.treat_as_expired = true;
        self.armed_self_bootstrap_expires = None;
        self.needs_fresh_renew_request = true;
        self.last_error =
            Some("WrenDNS Cloud treats this certificate as expired; renewing".to_owned());
    }

    /// Records `Close{renew_pending}` on a renew-only tunnel (`spec/14` §4, §4.1).
    pub(crate) fn on_renew_pending(&mut self, message: &str) {
        self.in_flight = false;
        self.pending_approval = true;
        self.last_error = Some(if message.is_empty() {
            "waiting for a tenant admin to approve the renewal in the portal".to_owned()
        } else {
            format!(
                "waiting for a tenant admin to approve the renewal in the portal ({})",
                shown(message)
            )
        });
    }

    /// Records `Close{renew_refused}` on a renew-only tunnel (`spec/14` §4.1).
    pub(crate) fn on_renew_refused(&mut self, message: &str) {
        self.in_flight = false;
        self.pending_approval = false;
        // Rebuild CSR + countersignature before the next renew-only retry (§4.1 `csr_refused` row).
        self.needs_fresh_renew_request = true;
        self.last_error = Some(if message.is_empty() {
            "WrenDNS Cloud refused renewal of the expired certificate".to_owned()
        } else {
            format!(
                "WrenDNS Cloud refused renewal of the expired certificate: {}",
                shown(message)
            )
        });
    }

    /// Clears timed backoff and `csr_refused` pause on admin "Retry now" (`spec/14` §4.5, §8.2).
    pub(crate) fn on_retry_now(&mut self) {
        self.in_flight = false;
        self.next_try_unix = 0;
        self.wait_for_retry_now = false;
        self.csr_refused_count = 0;
        self.needs_fresh_renew_request = true;
    }

    /// Clears `treat_as_expired` and `pending_approval` once a full tunnel reaches `State::Up`
    /// (for instance if the node dialled renew-only and the broker replied `renew_only: false`,
    /// `spec/14` §4.1).
    pub(crate) fn on_full_tunnel_up(&mut self) {
        self.treat_as_expired = false;
        self.pending_approval = false;
        self.armed_self_bootstrap_expires = None;
    }
}

/// REQ: CLD-902 (`spec/14` §4 "Bootstrap", §4.1) — builds a fresh self-countersigned
/// `CloudCertRenew` (`purpose: self_bootstrap`, `countersigner_node_id == node_id`, 10-minute
/// countersignature lifetime) from this node's cloud identity and returns `(req, expires_unix)`.
pub(crate) fn build_self_bootstrap_renew(
    identity: &Identity,
    keypair: &Ed25519KeyPair,
    tenant_id: [u8; 16],
    cluster_id: [u8; 8],
    node_id: [u8; 8],
    now_unix: u64,
) -> Result<(CloudCertRenew, u64), IdentityError> {
    let member_spki = identity.spki()?;
    let csr = identity.csr(&hex_bytes(&node_id))?;
    let expires = now_unix.saturating_add(SELF_BOOTSTRAP_LIFETIME_SECS);
    let payload = CountersignSigned {
        tenant_id: tenant_id.to_vec(),
        cluster_id: cluster_id.to_vec(),
        node_id: node_id.to_vec(),
        member_spki,
        issued: now_unix,
        expires,
        countersigner_node_id: node_id.to_vec(),
        purpose: CountersignPurpose::SelfBootstrap as i32,
    };
    let countersign = sign_countersign(keypair, &payload);
    Ok((
        CloudCertRenew {
            request_id: random_16().to_vec(),
            csr,
            countersign: Some(countersign),
        },
        expires,
    ))
}

fn random_u64() -> u64 {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 8];
    if rng.fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes)
    } else {
        0
    }
}
