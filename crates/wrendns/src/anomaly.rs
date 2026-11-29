//! The device anomaly engine in the server (REQ: OBS-013; `spec/06` §7.1, ADR-043): fed by the
//! aggregator thread through a telemetry [`Sink`], persisted to `<data_dir>/anomaly.json` every
//! hour and on shutdown, so a restart (or a pod reschedule with its volume) keeps each device's
//! learned baseline instead of starting the learning period over. Never on the query path;
//! a failure to load or save only costs history, never answers.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tracing::{info, warn};
use wrendns_config::{AnomalyKind, AnomalySensitivity, Cidr, Config};
use wrendns_telemetry::anomaly::{
    Engine, Finding, Kind, MuteTable, PairRhythm, RHYTHM_BINS, Sensitivity, Settings,
};
use wrendns_telemetry::event::Record;
use wrendns_telemetry::ring::Sink;

/// How often the state is written.
const SAVE_EVERY: Duration = Duration::from_secs(3600);

/// The engine, shared by the aggregator sink and the API.
#[derive(Debug)]
pub(crate) struct Anomalies {
    engine: Mutex<Engine>,
    path: PathBuf,
}

fn settings(cfg: &Config) -> Settings {
    let a = &cfg.telemetry.anomaly;
    Settings {
        learning_days: a.learning_days,
        sensitivity: match a.sensitivity {
            AnomalySensitivity::Low => Sensitivity::Low,
            AnomalySensitivity::Normal => Sensitivity::Normal,
            AnomalySensitivity::High => Sensitivity::High,
        },
        max_clients: usize::try_from(a.max_clients).unwrap_or(usize::MAX),
        ignore_domains: a
            .ignore_domains
            .iter()
            .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
            .collect(),
        nxdomain_per_minute: a.nxdomain_per_minute.max(1),
        nxdomain_percent: a.nxdomain_percent.min(100),
    }
}

/// REQ: OBS-038 (ADR-161) — a mute's kind, as the engine names it.
const fn kind(k: AnomalyKind) -> Kind {
    match k {
        AnomalyKind::RateSpike => Kind::RateSpike,
        AnomalyKind::DomainVolume => Kind::DomainVolume,
        AnomalyKind::Drift => Kind::Drift,
        AnomalyKind::Beacon => Kind::Beacon,
        AnomalyKind::NxdomainStorm => Kind::NxdomainStorm,
        AnomalyKind::Dga => Kind::Dga,
        AnomalyKind::ChattyLoop => Kind::ChattyLoop,
    }
}

/// A network as the engine matches it: the v4-mapped form, the prefix over 128 bits.
fn mapped(c: &Cidr) -> ([u8; 16], u8) {
    match c.addr {
        std::net::IpAddr::V4(a) => (a.to_ipv6_mapped().octets(), 96 + c.prefix),
        std::net::IpAddr::V6(a) => (a.octets(), c.prefix),
    }
}

/// REQ: OBS-038 — the mutes of `cfg`, with device names and groups resolved to networks.
fn mute_table(cfg: &Config) -> MuteTable {
    let mut t = MuteTable::default();
    for m in wrendns_config::mute::resolve(cfg) {
        let kinds: Vec<Kind> = m.kinds.iter().map(|k| kind(*k)).collect();
        t.add(&m.name, m.nets.iter().map(mapped), &kinds, m.expires_unix);
    }
    t
}

impl Anomalies {
    /// The engine for `cfg`, with saved state when there is some. `None` when disabled or the
    /// query-log privacy level hides names (1 and above: findings name domains and devices,
    /// and the DGA score would read hashed names as random; review 04-04, `spec/06` §7.1).
    pub(crate) fn start(cfg: &Config) -> Option<Arc<Self>> {
        if !cfg.telemetry.anomaly.enabled || cfg.telemetry.qlog.privacy_level >= 1 {
            return None;
        }
        let path = PathBuf::from(cfg.node.data_dir.as_str()).join("anomaly.json");
        let engine = match std::fs::read(&path) {
            Ok(b) => match serde_json::from_slice::<Engine>(&b) {
                Ok(mut e) => {
                    e.repair();
                    e.set_settings(settings(cfg));
                    info!(devices = e.clients(), "anomaly baselines loaded");
                    e
                }
                Err(e) => {
                    warn!("anomaly state unreadable ({e}); devices learn again");
                    Engine::new(settings(cfg))
                }
            },
            Err(_) => Engine::new(settings(cfg)),
        };
        let mut engine = engine;
        engine.set_mutes(mute_table(cfg));
        Some(Arc::new(Self {
            engine: Mutex::new(engine),
            path,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// REQ: OBS-031 — findings, newest first, each beacon with its pair's rhythm at report time.
    pub(crate) fn findings_with_rhythm(&self) -> Vec<(Finding, Option<[u16; RHYTHM_BINS]>)> {
        let e = self.lock();
        e.findings()
            .iter()
            .rev()
            .map(|f| (f.clone(), e.beacon_rhythm(f)))
            .collect()
    }

    /// REQ: OBS-031 — a device's tracked pairs with their rhythms.
    pub(crate) fn rhythm(&self, client: [u8; 16]) -> Vec<PairRhythm> {
        self.lock().rhythm(client)
    }

    /// REQ: OBS-009 (T7.14) — first-seen domains since `since` (Unix seconds), newest first,
    /// at most `limit`.
    pub(crate) fn new_domains(
        &self,
        since: u64,
        limit: usize,
    ) -> Vec<wrendns_telemetry::anomaly::NewDomain> {
        self.lock()
            .new_domains()
            .rev()
            .take_while(|d| d.ts_s >= since)
            .take(limit)
            .cloned()
            .collect()
    }

    /// REQ: OBS-010 (T9.5) — devices first seen since `since` (Unix seconds).
    pub(crate) fn new_clients(&self, since: u64) -> Vec<([u8; 16], u64)> {
        self.lock().new_clients(since)
    }

    /// Findings so far by kind, devices with state, and devices evicted (for `/metrics`).
    pub(crate) fn counters(&self) -> (Vec<(Kind, u64)>, usize, u64) {
        let e = self.lock();
        let totals = Kind::ALL
            .iter()
            .map(|k| (*k, e.total.get(k).copied().unwrap_or(0)))
            .collect();
        (totals, e.clients(), e.evicted)
    }

    /// REQ: OBS-038 — findings a mute matched when they were created, by kind (for `/metrics`).
    pub(crate) fn muted_totals(&self) -> Vec<(Kind, u64)> {
        let e = self.lock();
        Kind::ALL
            .iter()
            .map(|k| (*k, e.total_muted.get(k).copied().unwrap_or(0)))
            .collect()
    }

    /// Applies new settings and mutes (a reload); learned state is kept.
    pub(crate) fn reconfigure(&self, cfg: &Config) {
        let mut e = self.lock();
        e.set_settings(settings(cfg));
        e.set_mutes(mute_table(cfg));
    }

    /// Writes the state atomically (temp file + rename).
    pub(crate) fn save(&self) {
        let json = match serde_json::to_vec(&*self.lock()) {
            Ok(j) => j,
            Err(e) => {
                warn!("anomaly state not saved: {e}");
                return;
            }
        };
        let tmp = self.path.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &self.path))
        {
            warn!("anomaly state not saved to {}: {e}", self.path.display());
        }
    }

    /// The aggregator's sink.
    pub(crate) fn sink(self: &Arc<Self>) -> AnomalySink {
        AnomalySink {
            shared: Arc::clone(self),
            saved: Instant::now(),
        }
    }
}

/// Feeds query events to the engine on the aggregator thread.
pub(crate) struct AnomalySink {
    shared: Arc<Anomalies>,
    saved: Instant,
}

impl Sink for AnomalySink {
    fn record(&mut self, r: &Record) {
        if let Record::Query(e, name, _) = r {
            // REQ: OBS-031 — microseconds: the rhythm counts gaps in milliseconds.
            self.shared
                .lock()
                .observe_query(e.ts_us, e.client_ip, name.as_wire(), e.rcode);
        }
    }

    /// REQ: FLT-017 — baselines, findings, and rhythms per workload, not per pod: the engine
    /// takes the analytics' view (keyed, briefly held for unknown addresses), not the log's.
    fn record_log(&mut self, _r: &Record) {}

    fn record_analytics(&mut self, keyed: &Record) {
        self.record(keyed);
    }

    fn tick(&mut self, now: Instant) {
        if now.duration_since(self.saved) >= SAVE_EVERY {
            self.saved = now;
            self.shared.save();
        }
    }
}

impl Drop for AnomalySink {
    fn drop(&mut self) {
        self.shared.save();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obs_013_state_is_saved_and_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
        let a = Anomalies::start(&cfg).unwrap();
        a.lock()
            .observe(1_790_000_000, [9; 16], b"\x01a\x07example\x00");
        a.save();
        let b = Anomalies::start(&cfg).unwrap();
        assert_eq!(b.counters().1, 1, "the device's state came back");
        // Privacy levels that hide names: no engine (review 04-04).
        for level in [1, 2, 3] {
            cfg.telemetry.qlog.privacy_level = level;
            assert!(Anomalies::start(&cfg).is_none(), "level {level}");
        }
    }
}
