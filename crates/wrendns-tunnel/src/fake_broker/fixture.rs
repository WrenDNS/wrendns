// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-901 — a node and a fake broker wired together on localhost, with test doubles for the
//! cluster (the lease), the node's acceptors (relayed streams) and the blob kinds.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use super::pki::TestCa;
use super::server::{BrokerOpts, FakeBroker};
use crate::client::Tunnel;
use crate::conn::{
    Binding, BlobSink, ClusterView, Config, HeartbeatState, Limits, RelayAcceptor, RelayedStream,
    Timeouts,
};
use crate::proto::CertIds;
use crate::relay::AddressTable;
use crate::tls::{CaKey, KeyType, PinSet};

pub const SUFFIX: &str = "wrendns.net";
pub const SLUG: &str = "example";

pub fn ids() -> CertIds {
    CertIds {
        tenant_id: [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f,
        ],
        cluster_id: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        node_id: [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10],
    }
}

/// The cluster's side, as the tests set it.
#[derive(Debug, Default)]
pub struct TestView(pub Mutex<HeartbeatState>);

impl ClusterView for TestView {
    fn heartbeat(&self) -> HeartbeatState {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

/// Collects relayed streams for the test to drive.
#[derive(Debug)]
pub struct TestAcceptor(pub mpsc::UnboundedSender<RelayedStream>);

impl RelayAcceptor for TestAcceptor {
    fn accept(&self, s: RelayedStream) {
        let _ = self.0.send(s);
    }
}

/// Echoes what a relayed stream receives (a stand-in for an acceptor).
pub fn spawn_echo(mut s: RelayedStream) {
    tokio::spawn(async move {
        let mut b = vec![0u8; 8192];
        loop {
            match s.io.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if s.io.write_all(&b[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
}

/// A blob sink with one kind, `test`, that keeps what it stores.
#[derive(Debug, Default)]
pub struct TestBlobs {
    pub cap: u64,
    pub stored: Mutex<Vec<Vec<u8>>>,
    /// Refuse the object (`blob_invalid`).
    pub invalid: std::sync::atomic::AtomicBool,
}

impl BlobSink for TestBlobs {
    fn kind_cap(&self, kind: &str) -> Option<u64> {
        (kind == "test").then_some(self.cap)
    }
    fn store(&self, _: &str, bytes: Vec<u8>) -> Result<(), ()> {
        if self.invalid.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(());
        }
        self.stored.lock().map_err(|_| ())?.push(bytes);
        Ok(())
    }
}

/// What a test may change before the tunnel starts.
pub struct Opts {
    pub tunnel_ca_kind: KeyType,
    pub timeouts: Timeouts,
    pub limits: Limits,
    pub has_aes: bool,
    pub cert_ids: CertIds,
    pub hello_ids: CertIds,
    pub table: AddressTable,
    pub broker: fn(&mut BrokerOpts),
    pub features: Vec<String>,
    /// The node's pins when they differ from the broker's CA (current, backup).
    pub pins: Option<(Vec<u8>, Option<Vec<u8>>)>,
    /// Dial this address instead of the fake broker's (a peer that never answers).
    pub connect: Option<String>,
    /// Override client certificate validity dates (for expired-grace renew-only tests, §4.1).
    pub cert_valid: Option<(time::OffsetDateTime, time::OffsetDateTime)>,
    /// Arm renew-only mode before the first dial (§4.1).
    pub initial_renew_only: Option<crate::proto::CloudCertRenew>,
}

impl Default for Opts {
    fn default() -> Self {
        let mut timeouts = Timeouts::production();
        // Short waits so the tests are quick; the protocol's values are in `Timeouts::production`.
        timeouts.control_stream = Duration::from_millis(600);
        timeouts.hello = Duration::from_millis(600);
        timeouts.backoff_cap = Some(Duration::from_millis(150));
        timeouts.blob_stall = Duration::from_millis(500);
        timeouts.unread_stall = Duration::from_millis(400);
        timeouts.put_hold = Duration::from_millis(300);
        timeouts.drain = Duration::from_secs(2);
        timeouts.heartbeat = Duration::from_millis(250);
        timeouts.liveness = Duration::from_secs(30);
        timeouts.reset_after = Duration::from_millis(400);
        Self {
            tunnel_ca_kind: KeyType::Ed25519,
            timeouts,
            limits: Limits::PRODUCTION,
            has_aes: true,
            cert_ids: ids(),
            hello_ids: ids(),
            table: AddressTable::for_tests(vec![]),
            broker: |_| {},
            features: vec![],
            pins: None,
            connect: None,
            cert_valid: None,
            initial_renew_only: None,
        }
    }
}

/// A node and a fake broker.
pub struct Fixture {
    pub broker: FakeBroker,
    pub tunnel: Tunnel,
    pub tunnel_ca: Arc<TestCa>,
    pub cloud_ca: Arc<TestCa>,
    pub view: Arc<TestView>,
    pub streams: mpsc::UnboundedReceiver<RelayedStream>,
    pub blobs: Arc<TestBlobs>,
    pub dir: tempfile::TempDir,
    /// The DER of the node's cloud private key (PKCS#8), so that a test can look for it on the
    /// wire. A test-only copy of a test-only key.
    pub node_key_der: Vec<u8>,
}

impl Fixture {
    /// Standard fixture: an Ed25519 tunnel CA, the node ready as a replica.
    pub async fn new() -> Self {
        Self::with(Opts::default()).await
    }

    /// A fixture with changed options.
    pub async fn with(o: Opts) -> Self {
        let tunnel_ca = Arc::new(TestCa::new(o.tunnel_ca_kind));
        let cloud_ca = Arc::new(TestCa::new(KeyType::Ed25519));
        let host = format!("tunnel.{SUFFIX}");
        let mut bo = BrokerOpts::new(Arc::clone(&tunnel_ca), Arc::clone(&cloud_ca), &host);
        (o.broker)(&mut bo);
        let broker = FakeBroker::start(bo).await;
        let (cert, key) = match o.cert_valid {
            Some(valid) => cloud_ca.client_cert_valid(&o.cert_ids, valid),
            None => cloud_ca.client_cert(&o.cert_ids, 30),
        };
        let node_key_der = key.secret_der().to_vec();
        let dir = tempfile::tempdir().expect("tempdir");
        let view = Arc::new(TestView(Mutex::new(HeartbeatState {
            role: "replica".into(),
            ready: true,
            version: "1.1.0".into(),
            ..HeartbeatState::default()
        })));
        let (tx, streams) = mpsc::unbounded_channel();
        let blobs = Arc::new(TestBlobs {
            cap: 1 << 20,
            ..TestBlobs::default()
        });
        let cfg = Config {
            connect: o.connect.unwrap_or_else(|| broker.addr.to_string()),
            resolver: None,
            server_name: host,
            suffix: SUFFIX.into(),
            binding: Binding {
                tenant_id: o.hello_ids.tenant_id,
                slug: SLUG.into(),
            },
            ids: o.hello_ids,
            chain: vec![cert],
            key,
            pins_path: Some(dir.path().join("tunnel-ca.json")),
            features: o.features,
            has_aes: o.has_aes,
            table: o.table,
            timeouts: o.timeouts,
            limits: o.limits,
            initial_renew_only: o.initial_renew_only,
        };
        let pins = match o.pins {
            Some((cur, bk)) => PinSet::new(
                CaKey::from_spki(&cur).expect("spki"),
                bk.map(|b| CaKey::from_spki(&b).expect("spki")),
            ),
            None => PinSet::new(CaKey::from_spki(&tunnel_ca.spki()).expect("spki"), None),
        };
        let tunnel = Tunnel::start(
            cfg,
            pins,
            Arc::clone(&view) as Arc<dyn ClusterView>,
            Arc::new(TestAcceptor(tx)),
            Some(Arc::clone(&blobs) as Arc<dyn BlobSink>),
        );
        Self {
            broker,
            tunnel,
            tunnel_ca,
            cloud_ca,
            view,
            streams,
            blobs,
            dir,
            node_key_der,
        }
    }
}
