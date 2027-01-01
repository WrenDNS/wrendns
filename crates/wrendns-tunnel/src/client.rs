// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 (spec/14 §2.2, §3, §3.1, §5, §8, §9) — the tunnel client: the dial loop with its
//! backoff, one connection (TLS, then HTTP/2 with the roles reversed: the node serves), the
//! control stream's start-up sequence and heartbeats, and the close sequence.
//!
//! The client runs on its own tasks with bounded queues and shares no lock with the DNS path.

use crate::entitlement::{
    ENTITLEMENT_V1, EntitlementBudget, EntitlementRequest, EntitlementSet, Lead, MAX_SET_FRAME,
    check_entitlement_frame, check_frame_len, lead,
};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::BodyExt as _;
use http_body_util::channel::Sender;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;

use crate::backoff;
use crate::conn::{
    BlobSink, ClusterView, Config, Conn, End, IdentityEvent, NoBlobs, RelayAcceptor, Shared,
};
use crate::frame::{Decoder, encode};
use crate::proto::{
    self, BrokerHello, CloudCert, CloudCertRenew, Disconnect, Fault, Heartbeat, NodeHello,
    TunnelFrame, check_blob_done, check_blob_offer, check_broker_hello, check_close,
    check_heartbeat_ack, frame, reason,
};
use crate::relay::AddressTable;
use crate::requests::{QueueError, UpQueue};
use crate::status::{Metrics, State, Status, health};
use crate::streams;
use crate::tls::{PinSet, Rollover, TunnelVerifier, client_config, provider, suite_name};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// The protocol version this build speaks (§3). While 1 is the only version, `min_protocol` is 1.
pub const PROTOCOL: u32 = 1;
/// The previous version this build still accepts; never below 1.
pub const MIN_PROTOCOL: u32 = 1;

/// A running tunnel.
#[derive(Debug)]
pub struct Tunnel {
    pub status: Arc<Status>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    shared: Arc<Shared>,
}

impl Drop for Tunnel {
    /// A tunnel dropped without `stop()` still stops: the dial loop must never run on with no one
    /// left to stop it (and never redial in a tight loop once its stop channel is closed).
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Shared")
    }
}

impl Tunnel {
    /// Starts the tunnel: it dials, serves and reconnects until [`Tunnel::stop`].
    #[must_use]
    pub fn start(
        cfg: Config,
        pins: PinSet,
        view: Arc<dyn ClusterView>,
        acceptor: Arc<dyn RelayAcceptor>,
        blobs: Option<Arc<dyn BlobSink>>,
    ) -> Self {
        let status = Arc::new(Status::new(State::Connecting));
        let (stop_tx, stop_rx) = watch::channel(false);
        let init_identity = (cfg.chain.clone(), cfg.key.clone_key());
        let init_table = cfg.table.clone();
        let init_renew = cfg.initial_renew_only.clone();
        let sh = Arc::new(Shared {
            cfg,
            identity: std::sync::Mutex::new(init_identity),
            identity_gen: std::sync::atomic::AtomicU64::new(0),
            table: std::sync::RwLock::new(init_table),
            own_name: std::sync::RwLock::new(None),
            renew_only: std::sync::Mutex::new(init_renew),
            up_queue: std::sync::Mutex::new(UpQueue::default()),
            up_wake: tokio::sync::Notify::new(),
            redial_now: tokio::sync::Notify::new(),
            identity_tx: std::sync::Mutex::new(None),
            unasked_set: std::sync::Mutex::new(None),
            pins: std::sync::Mutex::new(pins),
            status: Arc::clone(&status),
            view,
            acceptor,
            blobs: blobs.unwrap_or_else(|| Arc::new(NoBlobs)),
            instance: instance(),
            current: std::sync::Mutex::new(None),
            stop: stop_rx,
        });
        let task = tokio::spawn(run(Arc::clone(&sh)));
        Self {
            status,
            stop: stop_tx,
            task,
            shared: sh,
        }
    }

    /// Stops dialling and closes the tunnel with `Close{shutdown}`.
    pub async fn stop(&self) {
        let _ = self.stop.send(true);
        for _ in 0..1000 {
            if self.task.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Tests: how many of the broker's offers the live connection tracks, ended ones included.
    #[cfg(test)]
    pub(crate) fn tracked_offers(&self) -> usize {
        self.shared
            .current
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .and_then(|c| c.blob.lock().ok().map(|b| b.inbound.len()))
            .unwrap_or(0)
    }

    /// The tunnel's `instance` (tests: it must differ from the cluster's and change per start).
    #[must_use]
    pub fn instance(&self) -> [u8; 8] {
        self.shared.instance
    }

    /// Offers a large object to the broker by reference (§2.5); at most 16 may be outstanding.
    pub async fn offer_blob(&self, kind: &str, bytes: Vec<u8>) -> Result<[u8; 32], ()> {
        let c = self
            .shared
            .current
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .ok_or(())?;
        streams::offer_out(&c, kind, bytes).await
    }

    /// REQ: CLD-924 (`spec/14` §6.5) — offers an open file by reference. `sha256` and `size` are of the
    /// bytes in the file, as they travel. It is read as the broker fetches it, one stream at a time, and
    /// `again` is asked before it goes a second time. `tunnel` is the number of the tunnel that it was
    /// asked for on.
    ///
    /// # Errors
    /// That tunnel is not the live one, 16 offers outstanding, the same object offered already, or a
    /// full queue.
    #[allow(clippy::result_unit_err)]
    pub fn offer_file(
        &self,
        tunnel: u64,
        kind: &str,
        file: std::fs::File,
        sha256: [u8; 32],
        size: u64,
        again: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Result<(), ()> {
        let c = self.numbered(tunnel).ok_or(())?;
        streams::offer_file(&c, kind, file, sha256, size, Arc::new(again))
    }

    /// The live connection, when it is the tunnel with this number.
    fn numbered(&self, tunnel: u64) -> Option<Arc<Conn>> {
        let c = self.shared.current.lock().ok().and_then(|g| g.clone());
        c.filter(|c| c.number.load(Ordering::Acquire) == tunnel)
    }

    /// REQ: CLD-924 (`spec/14` §6.5) — answers a `ListBlobRequest` on the tunnel with the number that asked,
    /// if it is still the live one. An answer is of no use on another one: the cloud asks again there.
    pub fn answer_list(&self, tunnel: u64, r: crate::cloud::ListBlobResult) -> bool {
        let c = self.numbered(tunnel);
        c.is_some_and(|c| c.try_queue(proto::frame(proto::Body::ListBlobResult(r))))
    }

    /// REQ: CLD-924 (`spec/14` §6.4 "Switching off", §6.5) — takes back every offer of an open file, which
    /// is what a list's text goes as: a new `GET` finds nothing, and a stream that runs is reset. The few
    /// frames that the connection holds already can still arrive.
    pub fn withdraw_files(&self) {
        let Some(c) = self.shared.current.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if let Ok(mut b) = c.blob.lock() {
            for o in b.outbound.values_mut() {
                if matches!(o.body, crate::conn::OutBody::File(..)) {
                    o.over();
                }
            }
        }
    }

    /// Whether the offer of `sha256` is still on its way: it is neither answered nor run out, or a
    /// stream of its file still runs (REQ: CLD-924; one can, for the last 30 s before the offer's slot
    /// is freed).
    #[must_use]
    pub fn offering(&self, sha256: &[u8; 32]) -> bool {
        let c = self.shared.current.lock().ok().and_then(|g| g.clone());
        c.is_some_and(|c| {
            (c.blob.lock())
                .is_ok_and(|b| (b.outbound.get(sha256)).is_some_and(|o| !o.ended || o.streaming()))
        })
    }

    /// Replaces the relayed-stream address sanity table without reconnecting (T36.5 step B1).
    pub fn set_address_table(&self, table: AddressTable) {
        if let Ok(mut g) = self.shared.table.write() {
            *g = table;
        }
    }

    /// Sets this node's own `<node>` label for `<node>.<slug>.<suffix>` classification without
    /// reconnecting (§6.1, ADR-1117 p61).
    pub fn set_own_name(&self, name: Option<String>) {
        if let Ok(mut g) = self.shared.own_name.write() {
            *g = name;
        }
    }

    /// Subscribes to `identity-v1` and lifecycle events from the tunnel (T36.5 step B1).
    #[must_use]
    pub fn identity_events(&self) -> mpsc::UnboundedReceiver<IdentityEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        if let Ok(mut g) = self.shared.identity_tx.lock() {
            *g = Some(tx);
        }
        // A set that waits from before is announced to the new subscriber.
        if self.shared.unasked_set.lock().is_ok_and(|s| s.is_some()) {
            self.shared.emit_identity(IdentityEvent::EntitlementUnasked);
        }
        rx
    }

    /// REQ: CLD-912 (§6.9) — gives this tunnel the node's count of its entitlement requests, before
    /// the first one is queued.
    pub fn set_entitlement_budget(&self, budget: EntitlementBudget) {
        if let Ok(mut q) = self.shared.up_queue.lock() {
            q.set_entitlement_budget(budget);
        }
    }

    /// REQ: CLD-912 (§6.9) — queues the request for the tenant's entitlements, in place of an
    /// older one. It goes on a tunnel whose two sides list `entitlement-v1`, within the node's
    /// limit; `after_revocation` lets it take the place that is kept for that.
    ///
    /// # Errors
    /// [`QueueError`] for a full queue or an ID that is all zero.
    pub fn send_entitlement_request(
        &self,
        request_id: [u8; 16],
        after_revocation: bool,
    ) -> Result<(), QueueError> {
        let f = frame(proto::Body::EntitlementRequest(EntitlementRequest {
            request_id: request_id.to_vec(),
        }));
        self.enqueue(|q| {
            if after_revocation {
                q.push_after_revocation(f)
            } else {
                q.push(f)
            }
        })
        .map(|_| ())
    }

    /// REQ: CLD-912 — whether this request for entitlements is still queued. The queue drops one,
    /// without an event, on a tunnel that does not offer them.
    #[must_use]
    pub fn holds_entitlement_request(&self, request_id: &[u8; 16]) -> bool {
        // A queue that can't be read says nothing.
        !(self.shared.up_queue.lock()).is_ok_and(|q| !q.holds_entitlement(request_id))
    }

    /// REQ: CLD-912 (§6.9) — gives the outstanding entitlement request up: it is not sent again.
    pub fn withdraw_entitlement_request(&self) {
        if let Ok(mut q) = self.shared.up_queue.lock()
            && q.give_up_entitlement().is_some()
        {
            self.shared.status.set_identity_queue_len(q.len());
        }
    }

    /// REQ: CLD-912 (§6.9) — takes the unasked set that waits, after
    /// [`IdentityEvent::EntitlementUnasked`]: the newest one that arrived.
    #[must_use]
    pub fn take_unasked_entitlements(&self) -> Option<EntitlementSet> {
        self.shared
            .unasked_set
            .lock()
            .ok()
            .and_then(|mut s| s.take())
    }

    /// Hot-swaps the node's cloud certificate and key (§4.1, §4.5).
    ///
    /// Returns `false` and opens no new tunnel if the leaf certificate DER equals the one already
    /// held. When changed, clears any renew-only request and immediately triggers a superseding
    /// full tunnel with the same `instance`.
    pub fn swap_cert(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> bool {
        let changed = if let Ok(mut g) = self.shared.identity.lock() {
            let same_leaf =
                g.0.first()
                    .zip(chain.first())
                    .is_some_and(|(cur, next)| cur.as_ref() == next.as_ref());
            if same_leaf {
                false
            } else {
                *g = (chain, key);
                true
            }
        } else {
            false
        };
        if changed {
            if let Ok(mut r) = self.shared.renew_only.lock() {
                *r = None;
            }
            self.shared.identity_gen.fetch_add(1, Ordering::AcqRel);
            self.shared.redial_now.notify_waiters();
        }
        changed
    }

    /// Arms or disarms renew-only dial mode (§4.1, ADR-1117 p24) and wakes a backed-off tunnel.
    pub fn set_renew_only(&self, req: Option<CloudCertRenew>) {
        if let Ok(mut g) = self.shared.renew_only.lock() {
            *g = req;
        }
        self.shared.redial_now.notify_waiters();
    }

    /// Updates the armed renew-only request for the next scheduled dial without cancelling the
    /// current backoff or `Stopped` timer (§4.1: refreshing an expiring countersignature during
    /// `renew_pending` / `overloaded` backoff, or disarming past the 180-day grace).
    pub fn update_renew_only_quietly(&self, req: Option<CloudCertRenew>) {
        if let Ok(mut g) = self.shared.renew_only.lock() {
            *g = req;
        }
    }

    /// Wakes a backed-off or stopped tunnel to attempt a fresh dial immediately (admin "Retry
    /// now", §8.2).
    pub fn retry_now(&self) {
        self.shared.redial_now.notify_waiters();
    }

    /// Enqueues an `identity-v1` up request (§4.5, §7.2: bounded at 64, rate-limited at 20/60 s,
    /// re-sent on new full tunnel and every 5 minutes with the same `request_id`).
    pub fn send_identity(&self, f: TunnelFrame) -> Result<[u8; 16], QueueError> {
        self.enqueue(|q| q.push(f))
    }

    /// REQ: CLD-930 (§4.8) — as [`Self::send_identity`], for the `CertRequest` for the web UI's names. It
    /// goes only to a broker that lists `hosted-ui-certs-v1`.
    pub fn send_hosted_ui(&self, f: TunnelFrame) -> Result<[u8; 16], QueueError> {
        self.enqueue(|q| q.push_hosted_ui(f))
    }

    fn enqueue(
        &self,
        push: impl FnOnce(&mut UpQueue) -> Result<[u8; 16], QueueError>,
    ) -> Result<[u8; 16], QueueError> {
        let (id, qlen) = {
            let mut q = self
                .shared
                .up_queue
                .lock()
                .map_err(|_| QueueError::InvalidFrame)?;
            let id = push(&mut q)?;
            (id, q.len())
        };
        self.shared.status.set_identity_queue_len(qlen);
        self.shared.up_wake.notify_one();
        Ok(id)
    }

    /// Enqueues a standing `Disconnect` request to be sent on a full tunnel until confirmed by
    /// `Close{removed}` or TLS `certificate_revoked`, after which the tunnel stops permanently.
    pub fn disconnect(&self, req: Disconnect) {
        let qlen = if let Ok(mut q) = self.shared.up_queue.lock() {
            q.set_disconnect(req);
            q.len()
        } else {
            0
        };
        self.shared.status.set_disconnect_pending(true);
        self.shared.status.set_identity_queue_len(qlen);
        self.shared.up_wake.notify_one();
    }
}

/// Eight bytes from the system CSPRNG, drawn for the tunnel alone (§0, ADR-1117 p53).
fn instance() -> [u8; 8] {
    use ring::rand::SecureRandom as _;
    let rng = ring::rand::SystemRandom::new();
    loop {
        let mut b = [0u8; 8];
        if rng.fill(&mut b).is_ok() && b.iter().any(|x| *x != 0) {
            return b;
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The dial loop: attempt, classify the end, wait, repeat.
async fn run(sh: Arc<Shared>) {
    let mut attempts: u32 = 0;
    let mut stop = sh.stop.clone();
    let mut first = true;
    // §4.1: after a successful renew-only tunnel stores a new certificate (`swap_cert`), dial full
    // once immediately without backoff and with `attempts` unchanged; a second consecutive
    // renew-only answer without a full tunnel completing hellos backs off normally.
    let mut immediate_post_renew = false;
    'main: loop {
        if *stop.borrow() {
            break;
        }
        sh.status.set_state(State::Connecting);
        let started = Instant::now();
        let dial_gen = sh.identity_gen.load(Ordering::Acquire);
        let (mut end, was_up) = connect_once(&sh).await;
        sh.status.metrics.up.store(false, Ordering::Relaxed);
        if !first {
            Metrics::bump(&sh.status.metrics.reconnects);
        }
        first = false;
        // Pending `Disconnect` is confirmed by `Close{removed}` or TLS `certificate_revoked`.
        if matches!(end, End::Removed) {
            let confirmed = sh.up_queue.lock().is_ok_and(|mut q| q.clear_disconnect());
            if confirmed {
                let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                sh.status.set_disconnect_pending(false);
                sh.status.set_identity_queue_len(qlen);
                end = End::Disconnected;
            }
        }
        if matches!(end, End::Stopped) {
            break;
        }
        if matches!(end, End::Disconnected) {
            sh.status.clear_all();
            sh.status.set_error("");
            sh.emit_identity(IdentityEvent::Disconnected);
            break;
        }
        if matches!(end, End::Superseded) {
            immediate_post_renew = false;
            continue;
        }
        if was_up.is_some() {
            immediate_post_renew = false;
        }
        if matches!(end, End::Renewed) {
            // If the caller already validated, stored, and swapped in the renewed certificate,
            // dial a full tunnel immediately once with `attempts` unchanged (§4.1).
            if sh.identity_gen.load(Ordering::Acquire) != dial_gen && !immediate_post_renew {
                immediate_post_renew = true;
                continue;
            }
        }
        if matches!(end, End::KeyReplaced) {
            sh.emit_identity(IdentityEvent::KeyReplaced);
        } else if matches!(end, End::Removed) {
            sh.emit_identity(IdentityEvent::Removed);
        }
        // The attempt count resets only after a full tunnel has stayed up with its hellos for 60 s.
        if was_up.is_some_and(|up| up.elapsed() >= sh.cfg.timeouts.reset_after) {
            attempts = 0;
        }
        let _ = started;
        // `cloud_unreachable` (§5, §13): the broker is gone when no acknowledgement has come for
        // 60 s, whatever ended the connection (a reset, a dead path, a refused or timed-out dial)
        // and during the backoff; it is cleared by the next acknowledgement.
        let mut flagged = !matches!(end, End::Failed(_) | End::Unreachable);
        let prev_attempts = attempts;
        let (wait, state) = after(&sh, &end, attempts);
        attempts = attempts.saturating_add(1);
        sh.status.set_attempts(attempts);
        sh.status.set_state(state);
        let sleep = tokio::time::sleep(wait);
        tokio::pin!(sleep);
        let mut redial = Box::pin(sh.redial_now.notified());
        loop {
            // Re-check before sleeping in case `swap_cert` fired right after `connect_once`.
            if matches!(end, End::Renewed)
                && sh.identity_gen.load(Ordering::Acquire) != dial_gen
                && !immediate_post_renew
            {
                immediate_post_renew = true;
                attempts = prev_attempts;
                sh.status.set_attempts(attempts);
                break;
            }
            let at = sh.status.last_ack() + sh.cfg.timeouts.liveness;
            tokio::select! {
                () = &mut sleep => break,
                () = &mut redial => {
                    if matches!(end, End::Renewed) {
                        if sh.identity_gen.load(Ordering::Acquire) != dial_gen
                            && !immediate_post_renew
                        {
                            // Caller stored the renewed cert: immediate dial with `attempts`
                            // unchanged (§4.1).
                            immediate_post_renew = true;
                            attempts = prev_attempts;
                            sh.status.set_attempts(attempts);
                            break;
                        }
                        // Second renew-only in a row, or non-cert wakeup: keep normal backoff.
                        redial = Box::pin(sh.redial_now.notified());
                    } else {
                        attempts = 0;
                        break;
                    }
                }
                r = stop.changed() => {
                    // A closed stop channel is a stop too, never a reason to redial at once.
                    if r.is_err() { break 'main; }
                    break;
                }
                () = tokio::time::sleep_until(at.into()), if !flagged => {
                    sh.status.raise(health::UNREACHABLE);
                    flagged = true;
                }
            }
        }
    }
    sh.status.set_state(State::Off);
}

/// What an end means for health and for the next wait (§8, §8.2, §9).
fn after(sh: &Shared, end: &End, attempts: u32) -> (Duration, State) {
    let st = &sh.status;
    let cap = |d: Duration| sh.cfg.timeouts.backoff_cap.map_or(d, |c| d.min(c));
    let normal = |retry: u32| cap(backoff::draw(attempts, retry));
    match end {
        End::Stopped | End::Disconnected | End::Superseded => (Duration::ZERO, State::Off),
        End::Untrusted(why) => {
            st.set_error(format!(
                "the cloud's tunnel is not trusted: {why}. Link the node again."
            ));
            st.raise(health::TUNNEL_UNTRUSTED);
            Metrics::bump(&st.metrics.failed_attempts);
            (normal(0), State::Backoff)
        }
        End::Removed => {
            st.set_error("the cloud removed this node. Link it again, or retry.");
            st.raise(health::NODE_REMOVED);
            (sh.cfg.timeouts.stopped_retry, State::Stopped)
        }
        End::KeyReplaced => {
            st.set_error("the node's cloud key was replaced. Waiting for a new key.");
            st.raise(health::NODE_REMOVED);
            (sh.cfg.timeouts.stopped_retry, State::Stopped)
        }
        End::CertExpired => {
            st.set_error("the node's cloud certificate has expired. Link it again.");
            st.raise(health::CERTIFICATE_EXPIRED);
            (sh.cfg.timeouts.stopped_retry, State::Stopped)
        }
        End::Renewed => (normal(0), State::Backoff),
        End::RenewRefused(msg) => {
            st.set_error(if msg.is_empty() {
                "the cloud refused renewal of the expired certificate".to_owned()
            } else {
                format!("the cloud refused renewal: {msg}")
            });
            st.raise(health::CERTIFICATE_EXPIRED);
            Metrics::bump(&st.metrics.failed_attempts);
            (normal(0), State::Backoff)
        }
        End::RenewPending => {
            st.set_error("certificate renewal is waiting for approval in the portal");
            st.raise(health::CERTIFICATE_EXPIRED);
            (normal(0), State::Backoff)
        }
        End::VersionUnsupported => {
            st.set_error("the cloud does not support this version. Update the node.");
            st.raise(health::VERSION_UNSUPPORTED);
            (cap(Duration::from_secs(backoff::CAP_SECS)), State::Backoff)
        }
        End::Closed {
            reason,
            retry_after_s,
        } => {
            st.set_error(format!("the cloud closed the tunnel: {reason}"));
            (normal(*retry_after_s), State::Backoff)
        }
        End::RenewOnlyDisagreement => {
            st.set_error("the cloud treats the certificate as expired");
            st.raise(health::CERTIFICATE_EXPIRED);
            Metrics::bump(&st.metrics.failed_attempts);
            (normal(0), State::Backoff)
        }
        End::Unreachable => {
            st.set_error("the cloud has not answered for 60 seconds");
            st.raise(health::UNREACHABLE);
            (normal(0), State::Backoff)
        }
        End::Failed(why) => {
            st.set_error(format!("could not keep the tunnel: {why}"));
            Metrics::bump(&st.metrics.failed_attempts);
            (normal(0), State::Backoff)
        }
    }
}

/// Finds a TLS alert in an error's source chain.
fn alert_in(e: &(dyn std::error::Error + 'static)) -> Option<rustls::AlertDescription> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(x) = cur {
        if let Some(rustls::Error::AlertReceived(a)) = x.downcast_ref::<rustls::Error>() {
            return Some(*a);
        }
        if let Some(io) = x.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io.get_ref() {
                if let Some(rustls::Error::AlertReceived(a)) = inner.downcast_ref::<rustls::Error>()
                {
                    return Some(*a);
                }
            }
        }
        cur = x.source();
    }
    None
}

fn end_for_alert(a: rustls::AlertDescription) -> Option<End> {
    match a {
        rustls::AlertDescription::CertificateRevoked => Some(End::Removed),
        rustls::AlertDescription::CertificateExpired => Some(End::CertExpired),
        _ => None,
    }
}

/// One attempt. Returns how it ended and when its hellos completed (if they did).
async fn connect_once(sh: &Arc<Shared>) -> (End, Option<Instant>) {
    let t = sh.cfg.timeouts.clone();
    let accepted = sh
        .pins
        .lock()
        .map(|p| p.accepted(now_unix()))
        .unwrap_or_default();
    let (verifier, outcome) = TunnelVerifier::new(accepted, provider(sh.cfg.has_aes));
    let (chain, key, dial_identity_gen) = {
        let g = sh.identity.lock().ok();
        let id_gen = sh.identity_gen.load(Ordering::Acquire);
        match g {
            Some(id) => (id.0.clone(), id.1.clone_key(), id_gen),
            None => (sh.cfg.chain.clone(), sh.cfg.key.clone_key(), id_gen),
        }
    };
    let dial_renew = sh.renew_only.lock().ok().and_then(|g| g.clone());
    let cc = match client_config(verifier, chain, key, sh.cfg.has_aes) {
        Ok(c) => c,
        Err(e) => return (End::Failed(format!("TLS configuration: {e}")), None),
    };
    let Ok(name) = ServerName::try_from(sh.cfg.server_name.clone()) else {
        return (End::Failed("bad server name".into()), None);
    };
    let tcp = match tokio::time::timeout(t.connect, dial_tcp(sh)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return (End::Failed(format!("connect: {e}")), None),
        Err(_) => return (End::Failed("connect timed out".into()), None),
    };
    let _ = tcp.set_nodelay(true);
    let tls = match tokio::time::timeout(
        t.handshake,
        TlsConnector::from(Arc::new(cc)).connect(name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if outcome.untrusted() {
                return (
                    End::Untrusted("the broker's chain matches no pinned key".into()),
                    None,
                );
            }
            if let Some(end) = alert_in(&e).and_then(end_for_alert) {
                return (end, None);
            }
            return (End::Failed(format!("TLS: {e}")), None);
        }
        Err(_) => return (End::Failed("the TLS handshake timed out".into()), None),
    };
    // Both sides check the negotiated protocol (§2.2): a peer that negotiated none is closed.
    let (alpn_ok, suite) = {
        let c = tls.get_ref().1;
        (
            c.alpn_protocol() == Some(crate::tls::ALPN),
            c.negotiated_cipher_suite()
                .map(suite_name)
                .unwrap_or_default(),
        )
    };
    if !alpn_ok {
        return (
            End::Failed("the broker did not negotiate wrendns-tunnel/1".into()),
            None,
        );
    }
    sh.status.set_suite(suite);
    let slot = outcome.matched();

    let (out_tx, out_rx) = mpsc::channel::<TunnelFrame>(16);
    let conn = Conn::new(
        Arc::clone(sh),
        out_tx,
        out_rx,
        dial_renew,
        dial_identity_gen,
    );
    if let Ok(mut g) = conn.slot.lock() {
        *g = slot;
    }
    if let Ok(mut g) = sh.current.lock() {
        *g = Some(Arc::clone(&conn));
    }

    let mut http = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    http.timer(TokioTimer::new())
        .initial_stream_window_size(16 * 1024)
        .initial_connection_window_size(1 << 20)
        .max_concurrent_streams(165)
        .max_frame_size(16_384)
        .max_header_list_size(8 * 1024)
        .keep_alive_interval(Duration::from_secs(20))
        .keep_alive_timeout(Duration::from_secs(20))
        .max_pending_accept_reset_streams(165usize)
        .max_local_error_reset_streams(1024usize);
    let svc_conn = Arc::clone(&conn);
    let service = service_fn(move |req| streams::handle(Arc::clone(&svc_conn), req));
    let serving = http.serve_connection(TokioIo::new(tls), service);
    tokio::pin!(serving);

    let mut stop = sh.stop.clone();
    let mut control_wait = Some(Box::pin(tokio::time::sleep(t.control_stream)));
    let end = loop {
        tokio::select! {
            r = &mut serving => {
                break match r {
                    Err(e) => alert_in(&e).and_then(end_for_alert)
                        .unwrap_or_else(|| End::Failed(format!("connection: {e}"))),
                    Ok(()) => End::Failed("the connection closed".into()),
                };
            }
            () = conn.control_started.notified() => {
                control_wait = None;
            }
            () = conn.end_notify.notified() => {
                // The control task (or a handler) decided: stop new streams, let the others finish,
                // then end the control stream and the connection (§9).
                if !t.goaway_delay.is_zero() {
                    tokio::time::sleep(t.goaway_delay).await;
                }
                // The node's Close goes to the stream before its GOAWAY (§9). The connection is
                // driven while the node waits, so that the Close is written to the wire and not
                // only handed to the stream (hyper's first GOAWAY would otherwise overtake it); a
                // broker that grants no window cannot hold this for more than a second.
                let mut serving_done = false;
                for _ in 0..100 {
                    if !conn.close_queued.load(Ordering::Acquire)
                        || conn.close_written.load(Ordering::Acquire)
                    {
                        break;
                    }
                    tokio::select! {
                        _ = &mut serving => { serving_done = true; break; }
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
                if !serving_done && conn.close_queued.load(Ordering::Acquire) {
                    // The Close has left the channel; let the connection write it out.
                    tokio::select! {
                        _ = &mut serving => { serving_done = true; }
                        () = tokio::time::sleep(Duration::from_millis(20)) => {}
                    }
                }
                if !serving_done {
                    serving.as_mut().graceful_shutdown();
                    let deadline = tokio::time::sleep(t.drain);
                    tokio::pin!(deadline);
                    loop {
                        tokio::select! {
                            _ = &mut serving => { serving_done = true; break; }
                            () = &mut deadline => break,
                            () = tokio::time::sleep(Duration::from_millis(20)) => {
                                if conn.active.load(Ordering::Acquire) == 0 { break; }
                            }
                        }
                    }
                }
                conn.close_control();
                if !serving_done {
                    let _ = tokio::time::timeout(Duration::from_secs(2), &mut serving).await;
                }
                break conn.end.lock().ok().and_then(|mut g| g.take()).unwrap_or(End::Failed("closed".into()));
            }
            _ = stop.changed() => {
                conn.close_with(reason::SHUTDOWN, End::Stopped).await;
            }
            () = sh.redial_now.notified() => {
                if sh.identity_gen.load(Ordering::Acquire) != conn.dial_identity_gen {
                    conn.close_with(reason::SHUTDOWN, End::Superseded).await;
                }
            }
            () = async { if let Some(w) = control_wait.as_mut() { w.await } else { std::future::pending().await } } => {
                break End::Failed("the broker opened no control stream within 10 s".into());
            }
        }
    };
    let hello_at = conn.hello_instant.lock().ok().and_then(|g| *g);
    if let Ok(mut g) = sh.current.lock() {
        *g = None;
    }
    conn.close_control();
    sh.status.metrics.up.store(false, Ordering::Relaxed);
    (end, hello_at)
}

/// Writes the pin file; a failure is counted and logged (no key material), so the pins on disk
/// cannot fall behind the pins in memory unseen.
fn persist(sh: &Shared, p: &PinSet) {
    if let Some(path) = &sh.cfg.pins_path {
        if let Err(e) = p.save(path) {
            Metrics::bump(&sh.status.metrics.pin_save_failed);
            tracing::warn!(error = %e, "could not save the tunnel CA pin file");
        }
    }
}

/// How a `Close` from the broker ends the connection (§9).
fn end_of_close(c: &proto::Close) -> End {
    match c.reason.as_str() {
        reason::REMOVED => End::Removed,
        reason::KEY_REPLACED => End::KeyReplaced,
        reason::VERSION_UNSUPPORTED => End::VersionUnsupported,
        reason::RENEW_REFUSED => End::RenewRefused(c.message.clone()),
        reason::RENEW_PENDING => End::RenewPending,
        // `suspended` is treated as `draining`.
        r => End::Closed {
            reason: if r == reason::SUSPENDED {
                reason::DRAINING.into()
            } else {
                proto::shown_reason(r)
            },
            retry_after_s: c.retry_after_s,
        },
    }
}

/// What a control-stream step decided.
enum Flow {
    Go,
    Stop,
}

struct Ctl {
    conn: Arc<Conn>,
    hello_sent: Instant,
    got_hello: bool,
    expect_unsupported: bool,
    /// When `BrokerHello{protocol: 0}` arrived: the `Close` must follow within the hello wait.
    v0_at: Option<Instant>,
    /// True when the tunnel entered renew-only mode (§4.1).
    in_renew_only: bool,
    /// REQ: CLD-912 — the node and this tunnel's broker both list `entitlement-v1`.
    entitlement_offered: bool,
    renew_deadline: Option<Instant>,
    renew_cert: Option<CloudCert>,
    seq: u64,
    next_hb: Instant,
    last_ack: Instant,
    sent: std::collections::VecDeque<(u64, Instant, bool)>,
    lease_bad: u32,
    closing: bool,
}

/// The control stream's task: the node's hello, the broker's hello, heartbeats, and everything the
/// broker sends on the stream.
pub(crate) async fn control_task(
    conn: Arc<Conn>,
    mut body: Incoming,
    mut tx: Sender<Bytes, h2::Error>,
) {
    let Some(mut out_rx) = conn.out_rx.lock().ok().and_then(|mut g| g.take()) else {
        return;
    };
    // The writer: frames in order, ending the node's half when the connection drops its sender.
    let wconn = Arc::clone(&conn);
    tokio::spawn(async move {
        while let Some(f) = out_rx.recv().await {
            let is_close = matches!(f.body, Some(proto::Body::Close(_)));
            if tx.send_data(Bytes::from(encode(&f))).await.is_err() {
                break;
            }
            if is_close {
                // The Close is with the stream: the GOAWAY may follow it (§9).
                wconn.close_written.store(true, Ordering::Release);
            }
        }
    });
    let sh = Arc::clone(&conn.sh);
    let hello = NodeHello {
        tenant_id: sh.cfg.ids.tenant_id.to_vec(),
        cluster_id: sh.cfg.ids.cluster_id.to_vec(),
        node_id: sh.cfg.ids.node_id.to_vec(),
        instance: sh.instance.to_vec(),
        protocol: PROTOCOL,
        min_protocol: MIN_PROTOCOL,
        features: sh.cfg.features.clone(),
    };
    conn.send(frame(proto::Body::NodeHello(hello))).await;
    let now = Instant::now();
    let mut c = Ctl {
        conn: Arc::clone(&conn),
        hello_sent: now,
        got_hello: false,
        expect_unsupported: false,
        v0_at: None,
        in_renew_only: false,
        entitlement_offered: false,
        renew_deadline: None,
        renew_cert: None,
        seq: 0,
        next_hb: now,
        last_ack: now,
        sent: std::collections::VecDeque::new(),
        lease_bad: 0,
        closing: false,
    };
    let mut dec = Decoder::new();
    let hello_deadline = sh.cfg.timeouts.hello;
    loop {
        let deadline = c.next_deadline(hello_deadline);
        tokio::select! {
            f = body.frame() => match f {
                None => { conn.finish(End::Failed("the control stream ended".into())); return; }
                Some(Err(e)) => {
                    conn.finish(alert_in(&e).and_then(end_for_alert).unwrap_or_else(|| End::Failed(format!("control stream: {e}"))));
                    return;
                }
                Some(Ok(fr)) => {
                    let Ok(d) = fr.into_data() else { continue };
                    dec.push(&d);
                    loop {
                        // REQ: CLD-912 (CLU-004) — a set over its bound is refused before it is
                        // decoded, also on a node that does not list the group.
                        if dec.peek().is_some_and(|(len, p)| len > MAX_SET_FRAME && lead(p) == Lead::Set) {
                            c.give_up_entitlement(true);
                            conn.protocol_error("EntitlementSet over 256 KiB").await;
                            return;
                        }
                        match dec.next_sized::<TunnelFrame>() {
                            Ok(None) => break,
                            Err(fault) => {
                                c.give_up_for_undecodable(dec.peek().map_or(Lead::Unknown, |(_, p)| lead(p)));
                                conn.protocol_error(&fault.to_string()).await;
                                return;
                            }
                            Ok(Some((f, len))) => {
                                if let Some(body) = &f.body
                                    && let Err(Fault::Protocol(w)) = check_frame_len(body, len)
                                {
                                    c.give_up_entitlement(true);
                                    conn.protocol_error(w).await;
                                    return;
                                }
                                if let Flow::Stop = c.on_frame(f).await { return; }
                            }
                        }
                    }
                }
            },
            () = sh.up_wake.notified() => {
                if conn.hello_done.load(Ordering::Acquire) && !c.in_renew_only && !c.is_closing() {
                    c.flush_up_queue().await;
                }
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                if let Flow::Stop = c.on_timer(hello_deadline).await { return; }
            }
        }
    }
}

impl Ctl {
    /// A `Close` has been sent or received: only `BlobDone` is acted on from now on (§9).
    fn is_closing(&self) -> bool {
        self.closing || self.conn.boundary.load(Ordering::Acquire) != u64::MAX
    }

    fn next_deadline(&self, hello_wait: Duration) -> Instant {
        let t = &self.conn.sh.cfg.timeouts;
        let mut d = Instant::now() + Duration::from_secs(3600);
        if self.is_closing() {
            return d;
        }
        if !self.got_hello {
            d = d.min(self.hello_sent + hello_wait);
        } else if self.in_renew_only {
            if let Some(rd) = self.renew_deadline {
                d = d.min(rd);
            }
        } else if self.conn.hello_done.load(Ordering::Acquire) {
            d = d.min(self.next_hb).min(self.last_ack + t.liveness);
            let now = Instant::now();
            if let Ok(mut q) = self.conn.sh.up_queue.lock()
                && let Some(due) = q.next_due(now, t.identity_resend)
            {
                d = d.min(due);
            }
        } else if let Some(at) = self.v0_at {
            d = d.min(at + hello_wait);
        }
        if let Ok(b) = self.conn.blob.lock() {
            for o in b.inbound.values().filter(|o| !o.ended) {
                d = d.min(o.deadline);
            }
            for o in b.outbound.values() {
                d = d.min(o.sent + t.blob_free);
            }
        }
        d
    }

    async fn on_timer(&mut self, hello_wait: Duration) -> Flow {
        let now = Instant::now();
        let t = self.conn.sh.cfg.timeouts.clone();
        if !self.got_hello && now >= self.hello_sent + hello_wait {
            self.conn
                .finish(End::Failed("no BrokerHello within 10 s".into()));
            return Flow::Stop;
        }
        if self.is_closing() {
            return Flow::Go;
        }
        if let Some(at) = self.v0_at {
            if now >= at + hello_wait && !self.conn.hello_done.load(Ordering::Acquire) {
                // Protocol 0 and no `Close`: end the attempt as an unsupported version, so the
                // backoff cap applies.
                self.conn
                    .close_with(reason::SHUTDOWN, End::VersionUnsupported)
                    .await;
                return Flow::Stop;
            }
        }
        if self.in_renew_only {
            if let Some(rd) = self.renew_deadline
                && now >= rd
            {
                self.conn
                    .close_with(
                        reason::SHUTDOWN,
                        End::Failed("renew-only tunnel timed out".into()),
                    )
                    .await;
                return Flow::Stop;
            }
            return Flow::Go;
        }
        if self.conn.hello_done.load(Ordering::Acquire) {
            if now >= self.last_ack + t.liveness {
                // Gone after three missed intervals: close and reconnect (§5).
                self.conn
                    .close_with(reason::SHUTDOWN, End::Unreachable)
                    .await;
                return Flow::Stop;
            }
            if now >= self.next_hb {
                self.heartbeat();
                self.next_hb = now + t.heartbeat;
            }
            self.flush_up_queue().await;
        }
        // Blob offers: the receiver's 5 minutes, the offerer's slot at 6.
        let expired: Vec<[u8; 32]> = self
            .conn
            .blob
            .lock()
            .map(|b| {
                b.inbound
                    .iter()
                    .filter(|(_, o)| !o.ended && now >= o.deadline)
                    .map(|(h, _)| *h)
                    .collect()
            })
            .unwrap_or_default();
        for h in expired {
            self.conn.finish_in_offer(h, false, "blob_expired").await;
        }
        if let Ok(mut b) = self.conn.blob.lock() {
            let keep = t.blob_free.saturating_sub(Duration::from_secs(30));
            for o in b.outbound.values_mut() {
                if now >= o.sent + t.blob_free {
                    o.over();
                } else if now >= o.sent + keep {
                    o.ended = true;
                }
            }
            b.outbound.retain(|_, o| now < o.sent + t.blob_free);
            b.inbound
                .retain(|_, o| !(o.ended && now >= o.deadline + t.blob_free));
        }
        Flow::Go
    }

    /// REQ: CLD-912 (§6.9) — an event for a set that answers the outstanding request and one for
    /// an unasked set; a set that matches no request is ignored and counted.
    fn on_entitlement_set(&mut self, mut set: EntitlementSet) {
        let conn = &self.conn;
        let sh = &conn.sh;
        set.drop_ignored();
        if set.request_id.is_empty() {
            sh.hold_unasked_set(set);
            return;
        }
        let (matched, qlen) = sh.up_queue.lock().map_or((false, 0), |mut q| {
            (q.ack_entitlement(&set.request_id), q.len())
        });
        if matched {
            sh.status.set_identity_queue_len(qlen);
            sh.emit_identity(IdentityEvent::EntitlementAnswer(set));
        } else {
            Metrics::bump(&conn.metrics().frames_ignored);
        }
    }

    /// REQ: CLD-912 (§6.9) — the node is about to close the tunnel for a frame: the outstanding
    /// request is not sent again, and its owner is told. `by_set`: the frame was a set, so the
    /// owner is told also when no request was open.
    fn give_up_entitlement(&mut self, by_set: bool) {
        let sh = &self.conn.sh;
        if !sh.cfg.features.iter().any(|f| f == ENTITLEMENT_V1) {
            return;
        }
        let (given_up, qlen) = sh
            .up_queue
            .lock()
            .map_or((None, 0), |mut q| (q.give_up_entitlement(), q.len()));
        if given_up.is_some() {
            sh.status.set_identity_queue_len(qlen);
        }
        if by_set || given_up.is_some() {
            sh.emit_identity(IdentityEvent::EntitlementTunnelClosed { given_up });
        }
    }

    /// REQ: CLD-912 (§6.9, §4.5) — a frame that does not decode, judged by its first field key: a
    /// set starts the wait also with no request open; another known frame leaves the request, which
    /// goes again on the next tunnel; and when it cannot be told, the request is given up.
    fn give_up_for_undecodable(&mut self, lead: Lead) {
        match lead {
            Lead::Set => self.give_up_entitlement(true),
            Lead::Other => {}
            Lead::Unknown => self.give_up_entitlement(false),
        }
    }

    async fn flush_up_queue(&mut self) {
        let now = Instant::now();
        let resend_after = self.conn.sh.cfg.timeouts.identity_resend;
        let due = self
            .conn
            .sh
            .up_queue
            .lock()
            .map(|mut q| q.take_due(now, resend_after))
            .unwrap_or_default();
        for f in due {
            self.conn.send(f).await;
        }
    }

    fn heartbeat(&mut self) {
        let sh = &self.conn.sh;
        let v = sh.view.heartbeat();
        self.seq += 1;
        let has_lease = v.lease.is_some();
        let hb = Heartbeat {
            seq: self.seq,
            node_id: sh.cfg.ids.node_id.to_vec(),
            cluster_id: sh.cfg.ids.cluster_id.to_vec(),
            role: v.role,
            epoch: v.epoch,
            ready: v.ready,
            version: v.version,
            maintenance: v.maintenance,
            lease: v.lease,
            primary_node_id: v.primary_node_id,
        };
        // When the queue is full, heartbeats are dropped and counted, never queued (§7.1).
        let queued = self
            .conn
            .sender()
            .is_some_and(|tx| tx.try_send(frame(proto::Body::Heartbeat(hb))).is_ok());
        if queued {
            self.sent.push_back((self.seq, Instant::now(), has_lease));
            while self.sent.len() > 8 {
                self.sent.pop_front();
            }
        } else {
            Metrics::bump(&sh.status.metrics.heartbeats_dropped);
        }
    }

    async fn on_frame(&mut self, f: TunnelFrame) -> Flow {
        let conn = Arc::clone(&self.conn);
        let Some(body) = f.body else {
            // A frame type from a newer peer: ignored and counted, so N and N-1 interoperate.
            Metrics::bump(&conn.metrics().frames_ignored);
            return Flow::Go;
        };
        // The wrong direction, a second hello (a broker never sends NodeHello or Heartbeat).
        if body.dir() == proto::Dir::Up {
            conn.protocol_error("a frame only a node sends").await;
            return Flow::Stop;
        }
        if self.is_closing() {
            // After a Close only BlobDone and a Close from the peer are acted on (§9): a removal or
            // an unsupported version during the node's own drain still ends the tunnel as such.
            match &body {
                proto::Body::BlobDone(d) if check_blob_done(d).is_ok() => {
                    streams::on_done(&conn, d);
                }
                proto::Body::Close(c) if check_close(c).is_ok() => {
                    let e = end_of_close(c);
                    if matches!(e, End::Removed | End::KeyReplaced | End::VersionUnsupported) {
                        conn.override_end(e);
                    }
                }
                _ => {}
            }
            return Flow::Go;
        }
        match body {
            proto::Body::BrokerHello(h) => self.on_broker_hello(h).await,
            proto::Body::HeartbeatAck(a) => {
                if !conn.hello_done.load(Ordering::Acquire) {
                    conn.protocol_error("an acknowledgement before the hellos")
                        .await;
                    return Flow::Stop;
                }
                if let Err(Fault::Protocol(w)) = check_heartbeat_ack(&a) {
                    conn.protocol_error(w).await;
                    return Flow::Stop;
                }
                self.on_ack(&a);
                Flow::Go
            }
            proto::Body::Close(c) => self.on_close(c),
            proto::Body::BlobOffer(o) => {
                if !conn.hello_done.load(Ordering::Acquire) || check_blob_offer(&o).is_err() {
                    conn.protocol_error("a bad BlobOffer").await;
                    return Flow::Stop;
                }
                streams::on_offer(&conn, o).await;
                Flow::Go
            }
            proto::Body::BlobDone(d) => {
                // The broker's first frame is its hello or a Close (§3.1).
                if !self.got_hello || check_blob_done(&d).is_err() {
                    conn.protocol_error("a bad BlobDone").await;
                    return Flow::Stop;
                }
                streams::on_done(&conn, &d);
                Flow::Go
            }
            proto::Body::NodeHello(_) | proto::Body::Heartbeat(_) => Flow::Go,
            // T36.5's frames (`identity-v1`, §4.5), and those of `device-keys-v1` and `cloud-view-v1`.
            other => {
                // The broker's first frame is its hello or a Close (§3.1).
                if !self.got_hello {
                    conn.protocol_error("a frame before the hello").await;
                    return Flow::Stop;
                }
                let ok = proto::check_identity_frame(&other)
                    .and_then(|()| crate::cloud::check_cloud_frame(&other))
                    .and_then(|()| check_entitlement_frame(&other));
                if let Err(Fault::Protocol(w)) = ok {
                    if matches!(other, proto::Body::EntitlementSet(_)) {
                        self.give_up_entitlement(true);
                    }
                    conn.protocol_error(w).await;
                    return Flow::Stop;
                }
                if self.in_renew_only {
                    // On a renew-only tunnel, only `CloudCert` carrying a certificate chain is
                    // accepted; a `CloudCert` with a refusal is a protocol error (§4.1), and
                    // other well-formed frames are ignored and counted (ADR-1117 p37).
                    match other {
                        proto::Body::CloudCert(cc) => {
                            if !cc.refusal.is_empty() || cc.certificate_chain.is_empty() {
                                conn.protocol_error("CloudCert refusal on renew-only tunnel")
                                    .await;
                                return Flow::Stop;
                            }
                            self.renew_cert = Some(cc);
                        }
                        _ => {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    return Flow::Go;
                }
                let sh = &conn.sh;
                let has_identity = sh
                    .cfg
                    .features
                    .iter()
                    .any(|feat| feat == proto::IDENTITY_V1);
                if !has_identity || !conn.hello_done.load(Ordering::Acquire) {
                    Metrics::bump(&conn.metrics().frames_ignored);
                    return Flow::Go;
                }
                match other {
                    proto::Body::CloudCert(cc) => {
                        let matched = sh.up_queue.lock().is_ok_and(|mut q| q.ack(&cc.request_id));
                        if matched {
                            let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                            sh.status.set_identity_queue_len(qlen);
                            sh.emit_identity(IdentityEvent::CloudCert(cc));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    proto::Body::MemberRemovedResult(r) => {
                        let matched = sh.up_queue.lock().is_ok_and(|mut q| q.ack(&r.request_id));
                        if matched {
                            let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                            sh.status.set_identity_queue_len(qlen);
                            sh.emit_identity(IdentityEvent::MemberRemovedResult(r));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    proto::Body::MoveSlugResult(r) => {
                        let matched = sh.up_queue.lock().is_ok_and(|mut q| q.ack(&r.request_id));
                        if matched {
                            let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                            sh.status.set_identity_queue_len(qlen);
                            sh.emit_identity(IdentityEvent::MoveSlugResult(r));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    proto::Body::NodeNamesResult(r) => {
                        let matched = sh.up_queue.lock().is_ok_and(|mut q| q.ack(&r.request_id));
                        if matched {
                            let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                            sh.status.set_identity_queue_len(qlen);
                            sh.emit_identity(IdentityEvent::NodeNamesResult(r));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    // REQ: CLD-921 (§4.6) — a second answer with the same `request_id` can follow
                    // `key_pending` when a tenant admin confirms, so an answer that settles
                    // nothing here still goes to the owner of the request, who knows its ID.
                    proto::Body::ClusterKeyResult(r)
                        if sh
                            .cfg
                            .features
                            .iter()
                            .any(|f| f == crate::cloud::CLOUD_VIEW_V1) =>
                    {
                        if let Ok(mut q) = sh.up_queue.lock() {
                            q.ack(&r.request_id);
                            sh.status.set_identity_queue_len(q.len());
                        }
                        sh.emit_identity(IdentityEvent::ClusterKeyResult(r));
                    }
                    // REQ: CLD-922 (§6.4) — the cloud sends a view's status unasked too, so there is
                    // nothing to match: its owner knows the views by their hash.
                    proto::Body::CloudViewStatus(r)
                        if sh
                            .cfg
                            .features
                            .iter()
                            .any(|f| f == crate::cloud::CLOUD_VIEW_V1) =>
                    {
                        sh.emit_identity(IdentityEvent::CloudViewStatus(r));
                    }
                    proto::Body::CloudSyncOffResult(r)
                        if sh
                            .cfg
                            .features
                            .iter()
                            .any(|f| f == crate::cloud::CLOUD_VIEW_V1) =>
                    {
                        let matched = sh.up_queue.lock().is_ok_and(|mut q| q.ack(&r.request_id));
                        if matched {
                            let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                            sh.status.set_identity_queue_len(qlen);
                            sh.emit_identity(IdentityEvent::CloudSyncOffResult(r));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    // REQ: CLD-924 (§6.5) — the text is asked for by a hash of the view.
                    proto::Body::ListBlobRequest(r)
                        if sh
                            .cfg
                            .features
                            .iter()
                            .any(|f| f == crate::cloud::CLOUD_VIEW_V1) =>
                    {
                        let tunnel = conn.number.load(Ordering::Acquire);
                        sh.emit_identity(IdentityEvent::ListBlobRequest(r, tunnel));
                    }
                    // REQ: CLD-923 (§6.6) — the answer to a set of device keys or to a revocation.
                    proto::Body::DeviceKeyResult(r)
                        if sh
                            .cfg
                            .features
                            .iter()
                            .any(|f| f == crate::cloud::DEVICE_KEYS_V1) =>
                    {
                        let matched = sh.up_queue.lock().is_ok_and(|mut q| q.ack(&r.request_id));
                        if matched {
                            let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                            sh.status.set_identity_queue_len(qlen);
                            sh.emit_identity(IdentityEvent::DeviceKeyResult(r));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    // REQ: CLD-926 (§4.7) — one answer for each request; any other is ignored.
                    proto::Body::CertChain(r)
                        if sh
                            .cfg
                            .features
                            .iter()
                            .any(|f| f == crate::hosted::HOSTED_CERTS_V1) =>
                    {
                        let matched = sh.up_queue.lock().is_ok_and(|mut q| q.ack(&r.request_id));
                        if matched {
                            let qlen = sh.up_queue.lock().map_or(0, |q| q.len());
                            sh.status.set_identity_queue_len(qlen);
                            sh.emit_identity(IdentityEvent::CertChain(r));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    // REQ: CLD-912 (§6.9) — from a broker that listed the group, to a node that
                    // lists it.
                    proto::Body::EntitlementSet(set) if self.entitlement_offered => {
                        self.on_entitlement_set(set);
                    }
                    proto::Body::MoveSlugRequest(r) => {
                        // §4.5: ignore unless it names our slug and targets another cluster.
                        if r.slug.eq_ignore_ascii_case(&sh.cfg.binding.slug)
                            && r.target_cluster_id != sh.cfg.ids.cluster_id
                        {
                            sh.emit_identity(IdentityEvent::MoveSlugRequest(r));
                        } else {
                            Metrics::bump(&conn.metrics().frames_ignored);
                        }
                    }
                    _ => {
                        Metrics::bump(&conn.metrics().frames_ignored);
                    }
                }
                Flow::Go
            }
        }
    }

    async fn on_broker_hello(&mut self, h: BrokerHello) -> Flow {
        let conn = Arc::clone(&self.conn);
        let sh = Arc::clone(&conn.sh);
        if self.got_hello {
            conn.protocol_error("a second BrokerHello").await;
            return Flow::Stop;
        }
        if check_broker_hello(&h).is_err() {
            conn.protocol_error("a malformed BrokerHello").await;
            return Flow::Stop;
        }
        self.got_hello = true;
        if h.protocol == 0 {
            // Unsupported: `Close{version_unsupported}` follows, within the hello wait.
            self.expect_unsupported = true;
            self.v0_at = Some(Instant::now());
            sh.status.raise(health::VERSION_UNSUPPORTED);
            sh.status
                .set_error("the cloud does not support this version. Update the node.");
            return Flow::Go;
        }
        if h.protocol > PROTOCOL || h.protocol < MIN_PROTOCOL {
            conn.protocol_error("a version the node did not offer")
                .await;
            return Flow::Stop;
        }
        if h.tenant_id != sh.cfg.binding.tenant_id
            || !h.slug.eq_ignore_ascii_case(&sh.cfg.binding.slug)
        {
            conn.close_with(
                reason::SHUTDOWN,
                End::Untrusted("the broker's hello names another tenant or slug".into()),
            )
            .await;
            return Flow::Stop;
        }
        // The first successful connection under a pin promotes it (§2.1.1): the broker's chain was
        // proven by the handshake and its hello names this tenant and slug. A rollover announced
        // in this very hello is judged by the key just promoted.
        let slot = conn.slot.lock().ok().and_then(|mut g| g.take());
        if let (Some(slot), Ok(mut p)) = (slot, sh.pins.lock()) {
            p.connected_under(slot);
            persist(&sh, &p);
        }
        if let Some(r) = &h.ca_rollover {
            let res = sh.pins.lock().map(|mut p| {
                let res = p.apply_rollover(r);
                if res == Ok(Rollover::Applied) {
                    persist(&sh, &p);
                }
                res
            });
            // A repeat of the accepted announcement is a no-op: not counted (§2.1.1, ADR-1117 p58).
            if !matches!(res, Ok(Ok(_))) {
                Metrics::bump(&conn.metrics().rollover_ignored);
            }
        }
        if h.renew_only {
            if let Some(req) = conn.dial_renew.clone() {
                // Renew-only tunnel (§4.1): no heartbeat; send the single `CloudCertRenew` frame
                // and wait up to `timeouts.renew_only` (30 s) for `CloudCert` + `Close{renewed}`.
                self.in_renew_only = true;
                self.renew_deadline = Some(Instant::now() + sh.cfg.timeouts.renew_only);
                sh.status.set_renew_only(true);
                sh.status.set_state(State::Connecting);
                conn.send(frame(proto::Body::CloudCertRenew(req))).await;
                return Flow::Go;
            }
            // The node dialled a full tunnel and the broker disagrees about expiry (§4.1).
            sh.emit_identity(IdentityEvent::RenewOnlyDisagreement);
            conn.close_with(reason::SHUTDOWN, End::RenewOnlyDisagreement)
                .await;
            return Flow::Stop;
        }
        conn.hello_done.store(true, Ordering::Release);
        if let Ok(mut g) = conn.hello_instant.lock() {
            *g = Some(Instant::now());
        }
        sh.status.set_renew_only(false);
        sh.status.clear_all();
        sh.status.set_error("");
        // Before the state: whoever sees it up sees its number.
        Metrics::bump(&sh.status.metrics.tunnels);
        let number = sh.status.metrics.tunnels.load(Ordering::Relaxed);
        conn.number.store(number, Ordering::Release);
        sh.status.metrics.acks.store(0, Ordering::Relaxed);
        sh.status.set_state(State::Up);
        sh.status
            .set_broker(h.features.clone(), h.served_view_revision());
        sh.status.metrics.up.store(true, Ordering::Relaxed);
        let now = Instant::now();
        self.last_ack = now;
        sh.status.touch_ack();
        // The first heartbeat goes at once, not after 20 s.
        self.heartbeat();
        self.next_hb = now + sh.cfg.timeouts.heartbeat;
        // Re-send every standing `identity-v1` up request on a newly established full tunnel (§4.5).
        if let Ok(mut q) = sh.up_queue.lock() {
            q.on_new_full_tunnel(&h.features);
            self.entitlement_offered = [&h.features, &sh.cfg.features]
                .iter()
                .all(|l| l.iter().any(|f| f == ENTITLEMENT_V1));
            q.offer_entitlement(self.entitlement_offered);
        }
        self.flush_up_queue().await;
        Flow::Go
    }

    fn on_ack(&mut self, a: &proto::HeartbeatAck) {
        let st = &self.conn.sh.status;
        let now = Instant::now();
        self.last_ack = now;
        st.touch_ack();
        Metrics::bump(&st.metrics.acks);
        st.clear(health::UNREACHABLE);
        let sent = self
            .sent
            .iter()
            .position(|(s, _, _)| *s == a.seq)
            .and_then(|i| self.sent.remove(i));
        let rtt = sent.map_or(0, |(_, at, _)| {
            u64::try_from(now.duration_since(at).as_millis()).unwrap_or(u64::MAX)
        });
        // The offset is shown and never used to sign (§5).
        let offset = i64::try_from(a.broker_time / 1000).unwrap_or(i64::MAX)
            - i64::try_from(now_unix()).unwrap_or(0);
        st.set_rtt(rtt, offset);
        st.set_lease_status(&a.lease_status);
        let carried_lease = sent.is_some_and(|(_, _, l)| l);
        if carried_lease {
            if a.lease_status == "ok" || a.lease_status == "unconfirmed" {
                self.lease_bad = 0;
                st.clear(health::LEASE_REFUSED);
            } else {
                self.lease_bad += 1;
                if self.lease_bad >= 3 {
                    st.raise(health::LEASE_REFUSED);
                }
            }
        }
    }

    fn on_close(&mut self, c: proto::Close) -> Flow {
        let conn = Arc::clone(&self.conn);
        if check_close(&c).is_err() {
            // Over-long strings are malformed, never truncated.
            let c2 = Arc::clone(&conn);
            tokio::spawn(async move { c2.protocol_error("a malformed Close").await });
            return Flow::Stop;
        }
        self.closing = true;
        let r = c.reason.as_str();
        let end = if r == reason::RENEWED {
            if let Some(cc) = self.renew_cert.take() {
                conn.sh.emit_identity(IdentityEvent::RenewCertReceived {
                    request_id: cc.request_id,
                    node_id: cc.node_id,
                    certificate_chain: cc.certificate_chain,
                });
                End::Renewed
            } else {
                End::Failed("Close{renewed} received without CloudCert".into())
            }
        } else {
            if r == reason::RENEW_REFUSED {
                conn.sh.emit_identity(IdentityEvent::RenewRefused {
                    message: c.message.clone(),
                });
            } else if r == reason::RENEW_PENDING {
                conn.sh.emit_identity(IdentityEvent::RenewPending {
                    message: c.message.clone(),
                });
            }
            end_of_close(&c)
        };
        if self.expect_unsupported && r != reason::VERSION_UNSUPPORTED {
            tracing::debug!("Close after BrokerHello with protocol 0 had another reason");
        }
        conn.finish(end);
        Flow::Go
    }
}

/// Connects to `sh.cfg.connect`, using the configured custom [`crate::conn::HostResolver`] when
/// `connect` is a hostname (REQ: UPS-009) and connecting directly for numeric `SocketAddr`s.
async fn dial_tcp(sh: &Shared) -> std::io::Result<TcpStream> {
    if let Ok(addr) = sh.cfg.connect.parse::<std::net::SocketAddr>() {
        return TcpStream::connect(addr).await;
    }
    let Some(resolver) = &sh.cfg.resolver else {
        return TcpStream::connect(&sh.cfg.connect).await;
    };
    let (host, port) = split_host_port(&sh.cfg.connect)?;
    let addrs = resolver.resolve(host, port).await?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no addresses resolved",
        )
    }))
}

fn split_host_port(s: &str) -> std::io::Result<(&str, u16)> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad host:port");
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest.split_once("]:").ok_or_else(invalid)?;
        (h, tail)
    } else {
        s.rsplit_once(':').ok_or_else(invalid)?
    };
    let port: u16 = port_str.parse().map_err(|_| invalid())?;
    if host.is_empty() {
        return Err(invalid());
    }
    Ok((host, port))
}
