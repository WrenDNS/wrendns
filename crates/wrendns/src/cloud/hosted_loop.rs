// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-926, CLD-927 (T36.7a; ADR-1180; spec/14 §4.7) — when this node asks for the certificate of
//! its DNS site, or of the web UI's names (CLD-930, §4.8), with which key, what it does with each answer, and what health says.
//!
//! The runtime's background task drives it over the tunnel; nothing here is on the query path, and a
//! cloud that is away only means that the certificate in use grows older.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rcgen::KeyPair;
use tracing::{info, warn};
use wrendns_api::cloud_api::CloudHostedCertificate;
use wrendns_api::model::HealthReason;
use wrendns_tunnel::hosted::{CertChain, CertRequest, status};

use super::hosted_cert::{
    Asked, HostedFiles, Installed, Kind, Validity, own_ui_site, request, site_of,
};
use super::runtime::random_16;

const DAY: u64 = 86_400;
/// How often a node that has a certificate asks whether to renew it early.
const REPEAT: u64 = DAY / 2;
/// The wait after an answer that names none, after a chain that this node does not use, and after a
/// request that the cloud refused for its form.
const RETRY: u64 = 600;
/// The wait after `cert_names_refused` and `node_not_confirmed`.
const REFUSED: u64 = 3600;
/// A node never asks more often than this.
const SHORTEST: u64 = 15;
/// A request with no answer for this long is made anew. The queue sends it again before that, every 5
/// minutes and on each new tunnel, but drops it on a tunnel to a cloud without the group.
const UNANSWERED: u64 = 1800;
/// Health: a renewal that is this late is a warning, and this much life left is severe.
const OVERDUE: u64 = DAY;
const EXPIRING: u64 = 7 * DAY;

#[derive(Debug, Default)]
struct State {
    /// The request that has no answer yet: its ID, the key it was made with, and when.
    open: Option<([u8; 16], Asked, u64)>,
    /// Ask nothing for `.1` seconds from `.0` on.
    wait: Option<(u64, u64)>,
    /// When to renew, as the cloud said last.
    renew_at: Option<u64>,
    /// How many requests in a row the cloud refused for their form.
    refused: u32,
    last_answer: Option<String>,
    last_error: Option<String>,
}

impl State {
    fn wait(&mut self, now: u64, secs: u64) {
        self.wait = Some((now, secs.max(SHORTEST)));
    }

    /// Whether the wait goes on. A clock that was set back ends it, or the wait could last for years.
    fn waits(&self, now: u64) -> bool {
        (self.wait).is_some_and(|(from, secs)| now >= from && now - from < secs)
    }

    /// Keeps what went wrong, and logs it when it is not what went wrong the last time.
    fn failed(&mut self, of: &HostedLoop, why: String) {
        if self.last_error.as_ref() != Some(&why) {
            warn!(
                site = of.site,
                "cloud: {} is not renewed: {why}",
                of.files.kind().what()
            );
        }
        self.last_error = Some(why);
    }
}

/// One of the node's two certificates, for as long as the node is linked.
pub(crate) struct HostedLoop {
    files: HostedFiles,
    site: String,
    state: Mutex<State>,
}

impl HostedLoop {
    pub(crate) fn new(files: HostedFiles, site: String) -> Self {
        Self {
            files,
            site,
            state: Mutex::default(),
        }
    }

    pub(crate) fn files(&self) -> &HostedFiles {
        &self.files
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The dates of the certificate in use, if it is for this site: after a move to another slug the
    /// old one stays in use for its own names, and this site needs its first.
    fn dates(&self) -> Option<Validity> {
        self.files.validity_for(&self.site)
    }

    /// The request to send now, if one is due. It reads and may write the key files.
    pub(crate) fn next_request(&self, now: u64) -> Option<CertRequest> {
        let renew_at = {
            let st = self.state();
            let open = (st.open).is_some_and(|(_, _, at)| now >= at && now - at < UNANSWERED);
            if open || st.waits(now) {
                return None;
            }
            st.renew_at
        };
        let asked = match self.dates() {
            Some(v) if now < due(v, renew_at) => Asked::InUse,
            _ => Asked::Next,
        };
        let key = match asked {
            Asked::InUse => self.files.key_in_use(),
            Asked::Next => None,
        };
        let made = key
            .map_or_else(
                || self.files.next_key(&self.site).map(|k| (Asked::Next, k)),
                |k| Ok((Asked::InUse, k)),
            )
            .map_err(|e| format!("the key can't be stored: {e}"))
            .and_then(|(asked, key): (Asked, KeyPair)| {
                // REQ: CLD-929 (ADR-1183 point 8) — written down before it is asked with.
                self.files.record(&self.site, &key, None, now);
                let csr =
                    request(self.files.kind(), &key, &self.site).map_err(|e| e.to_string())?;
                Ok((asked, csr))
            });
        let mut st = self.state();
        match made {
            Ok((asked, csr)) => {
                let id = random_16();
                st.open = Some((id, asked, now));
                Some(CertRequest {
                    request_id: id.to_vec(),
                    csr,
                })
            }
            Err(why) => {
                st.failed(self, why);
                st.wait(now, RETRY);
                None
            }
        }
    }

    /// The request could not be queued: the next tick makes another.
    pub(crate) fn not_sent(&self) {
        self.state().open = None;
    }

    /// Takes the answer to the open request. `false`: it is the answer to no request of this node.
    pub(crate) fn on_answer(&self, res: &CertChain, now: u64) -> bool {
        let asked = {
            let mut st = self.state();
            match st.open {
                Some((id, asked, _)) if id.as_slice() == res.request_id => {
                    st.open = None;
                    asked
                }
                _ => return false,
            }
        };
        let said_wait = if res.retry_after_s == 0 {
            RETRY
        } else {
            u64::from(res.retry_after_s)
        };
        let installed = (res.status == status::ISSUED).then(|| {
            self.files
                .install(&res.certificate_chain, &self.site, now, asked)
        });
        let dates = self.dates();
        let mut st = self.state();
        st.last_answer = Some(res.status.clone());
        if res.status != status::CSR_REFUSED {
            st.refused = 0;
        }
        match (res.status.as_str(), installed) {
            (_, Some(Ok(done))) => {
                st.renew_at = (res.renew_at != 0).then_some(res.renew_at);
                st.last_error = None;
                // After a new certificate a whole period passes first, whatever the cloud says, so that
                // no answer makes a node renew in a loop.
                let until = dates.map_or(REPEAT, |v| due(v, st.renew_at).saturating_sub(now));
                match done {
                    Installed::New => {
                        info!(
                            site = self.site,
                            "cloud: {} is new and in use",
                            self.files.kind().what()
                        );
                        st.wait(now, REPEAT);
                    }
                    Installed::Same => st.wait(now, until.min(REPEAT)),
                }
            }
            (_, Some(Err(fault))) => {
                st.failed(
                    self,
                    format!("the certificate that came is not used: {fault}"),
                );
                st.wait(now, RETRY);
            }
            (status::PENDING, None) => {
                st.last_error = None;
                st.wait(now, said_wait);
            }
            (status::CSR_REFUSED, None) => {
                st.failed(
                    self,
                    "the cloud refused the request; a new key follows".into(),
                );
                match asked {
                    Asked::Next => {
                        if let Err(e) = self.files.drop_next_key() {
                            st.failed(self, format!("a refused key can't be deleted: {e}"));
                        }
                    }
                    // The key in use is no good any more to the cloud, so it is time for the next.
                    Asked::InUse => st.renew_at = Some(now),
                }
                st.refused = st.refused.saturating_add(1);
                let wait = if st.refused > 1 { REPEAT } else { RETRY };
                st.wait(now, wait);
            }
            (status::NAMES_REFUSED, None) => {
                st.failed(
                    self,
                    "the cloud refused the names; its slug may have moved".into(),
                );
                st.wait(now, REFUSED);
            }
            (status::NOT_CONFIRMED, None) => {
                st.failed(self, "the cloud has not confirmed this node".into());
                st.wait(now, REFUSED);
            }
            (status::LIMITED, None) => {
                st.failed(
                    self,
                    "the limit for new certificates is reached; it is tried again".into(),
                );
                st.wait(now, said_wait);
            }
            (code, None) => {
                st.failed(
                    self,
                    format!("the cloud answered {code}; it is tried again"),
                );
                st.wait(now, said_wait);
            }
        }
        true
    }

    /// The state for the API and the CLI. `offered`: whether the cloud lists the group, when known.
    pub(crate) fn report(&self, offered: Option<bool>) -> CloudHostedCertificate {
        let dates = self.dates();
        let st = self.state();
        let mut r = report_of(self.files.kind(), &self.site, dates, st.renew_at);
        if dates.is_none() && offered == Some(false) {
            "unsupported".clone_into(&mut r.state);
        }
        r.last_answer.clone_from(&st.last_answer);
        r.last_error.clone_from(&st.last_error);
        r.next_request_at = st.wait.map(|(from, secs)| from.saturating_add(secs));
        r
    }

    /// REQ: CLD-927 (ADR-1180 point 6) — the health reason, if there is one.
    pub(crate) fn health(&self, now: u64) -> Option<HealthReason> {
        let dates = self.dates()?;
        let st = self.state();
        health_of(
            self.files.kind(),
            dates,
            st.renew_at,
            st.last_error.as_deref(),
            now,
        )
    }
}

/// The state from the files alone: in the CLI, and on a node whose tunnel is not running.
pub(crate) fn report_from_disk(files: &HostedFiles, site: &str) -> CloudHostedCertificate {
    report_of(files.kind(), site, files.validity_for(site), None)
}

/// REQ: CLD-930 — [`report_from_disk`] for both certificates of the node that is linked as `slug`: the DNS
/// site's, then the web UI's. The second is `None` when the node's ID can't be read.
pub(crate) fn reports_from_disk(
    data_dir: &Path,
    slug: &str,
    suffix: &str,
) -> [Option<CloudHostedCertificate>; 2] {
    let [dns, ui] = HostedFiles::both(data_dir);
    [
        Some(report_from_disk(&dns, &site_of(slug, suffix))),
        own_ui_site(data_dir, slug, suffix).map(|s| report_from_disk(&ui, &s)),
    ]
}

/// [`HostedLoop::health`] from the files alone.
pub(crate) fn health_from_disk(files: &HostedFiles, now: u64) -> Option<HealthReason> {
    health_of(files.kind(), files.validity()?, None, None, now)
}

fn unix(at: i64) -> u64 {
    u64::try_from(at).unwrap_or(0)
}

/// When to renew: with a third of the life left, or before that when the cloud says so.
fn due(v: Validity, renew_at: Option<u64>) -> u64 {
    let (from, to) = (unix(v.not_before), unix(v.not_after));
    let by_life = to.saturating_sub(to.saturating_sub(from) / 3);
    renew_at.map_or(by_life, |at| at.min(by_life))
}

fn report_of(
    kind: Kind,
    site: &str,
    dates: Option<Validity>,
    renew_at: Option<u64>,
) -> CloudHostedCertificate {
    CloudHostedCertificate {
        site: kind.main(site).to_owned(),
        node_site: (kind == Kind::Ui).then(|| site.to_owned()),
        state: if dates.is_some() { "in_use" } else { "waiting" }.to_owned(),
        not_before: dates.map(|v| unix(v.not_before)),
        not_after: dates.map(|v| unix(v.not_after)),
        renew_at: dates.map(|v| due(v, renew_at)),
        last_answer: None,
        last_error: None,
        next_request_at: None,
    }
}

fn health_of(
    kind: Kind,
    v: Validity,
    renew_at: Option<u64>,
    why: Option<&str>,
    now: u64,
) -> Option<HealthReason> {
    let end = unix(v.not_after);
    let left = end.saturating_sub(now);
    let why = why
        .map(|w| format!(" The last attempt: {w}."))
        .unwrap_or_default();
    let (expiring, overdue, who) = match kind {
        Kind::Dns => (
            "hosted_certificate_expiring",
            "hosted_certificate_overdue",
            "phones that check it refuse this node's DoT and DoH",
        ),
        Kind::Ui => (
            "hosted_ui_certificate_expiring",
            "hosted_ui_certificate_overdue",
            "browsers warn at the web UI's names",
        ),
    };
    let (level, code, what) = if left == 0 {
        let what = format!("ran out. It is served on, but {who} until it is renewed");
        (crate::health::SEVERE, expiring, what)
    } else if left <= EXPIRING {
        let days = left.div_ceil(DAY);
        let what = format!("runs out within {days} day(s) and has not been renewed");
        (crate::health::SEVERE, expiring, what)
    } else if now.saturating_sub(due(v, renew_at)) > OVERDUE {
        let what = format!(
            "should have been renewed more than a day ago; it is good for {} more days",
            left / DAY
        );
        (crate::health::DEGRADED, overdue, what)
    } else {
        return None;
    };
    Some(HealthReason {
        level: level.to_owned(),
        code: code.to_owned(),
        summary: format!(
            "{} {what}.{why} Check the link to WrenDNS Cloud; plain DNS is not affected",
            kind.what()
        ),
        node: None,
        link: Some("#/settings?tab=cloud".to_owned()),
    })
}

#[cfg(test)]
#[path = "hosted_loop_tests.rs"]
mod tests;
