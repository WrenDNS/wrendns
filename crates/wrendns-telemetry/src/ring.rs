//! Hot-path capture (OBS-002): one wait-free SPSC byte ring per producing thread.
//!
//! A thread gets its ring on its first event (one allocation and one short lock per thread
//! for its lifetime). After that, emitting is a thread-local lookup, a stack encode, and one
//! `push_entire_slice`: a whole record or nothing, never blocking. A full ring drops the
//! event and counts it; counters and histograms in [`crate::Metrics`] never drop.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rtrb::{Consumer, Producer, RingBuffer};

use crate::agg::Aggregates;
use crate::event::{self, MAX_RECORD, QueryEvent, Record, UpstreamEvent};

/// Per-ring counters, written by the producing thread and read by scrapes.
#[derive(Debug, Default)]
pub struct RingStats {
    pub emitted: AtomicU64,
    pub dropped: AtomicU64,
}

/// A ring's consumer end, held by the drainer.
#[derive(Debug)]
struct RingEnd {
    consumer: Consumer<u8>,
}

/// Where events go: hands out per-thread rings and collects their consumer ends.
#[derive(Debug)]
pub struct Hub {
    id: u64,
    ring_bytes: usize,
    /// Rings registered since the drainer last looked.
    pending: Mutex<Vec<Consumer<u8>>>,
    /// Every ring's name and counters, for `/metrics`.
    stats: Mutex<Vec<(String, Arc<RingStats>)>>,
    /// Wall clock = `epoch_us` + (instant − `epoch_at`): one clock read per query, not two.
    /// `epoch_us` moves when the system clock steps (see [`Hub::resync_clock`]).
    epoch_at: Instant,
    epoch_us: AtomicU64,
    /// Clock steps followed so far, and the latest one (microseconds, signed).
    clock_steps: AtomicU64,
    clock_step_us: AtomicI64,
    /// What the aggregator thread has folded in so far.
    aggregates: Mutex<Aggregates>,
    /// The privacy level the analytics follow ([`Hub::set_privacy`]).
    privacy: AtomicU8,
    /// REQ: OBS-022 — queries left out of the analytics and every sink, and how many so far.
    exclusions: Mutex<Option<Arc<crate::exclude::Exclusions>>>,
    excluded: AtomicU64,
    /// REQ: OBS-903 — queries kept out of the query log only (the analytics still count them),
    /// and how many so far.
    log_rules: Mutex<Arc<crate::exclude::LogRules>>,
    log_excluded: AtomicU64,
    /// REQ: OBS-008 (ADR-1206) — the analytics' groups, for whoever names the group of an event.
    groups: Mutex<Arc<crate::groups::Groups>>,
    /// REQ: OBS-005 (ADR-1208) — and their upstreams.
    upstreams: Mutex<Arc<crate::groups::Groups>>,
    /// REQ: FLT-017 — pod address → workload analytics key, read once per drain.
    workload_keys: Mutex<Option<Arc<crate::workload::Keys>>>,
    /// REQ: OBS-901 (ADR-958) — the live map's sampler; `None` while the map is off. Locked by
    /// the aggregator thread for a drain and by the API for a read, never by a worker.
    map: Mutex<Option<crate::map::Sampler>>,
}

static NEXT_HUB: AtomicU64 = AtomicU64::new(1);

/// A difference between the wall clock and the epoch-derived time at least this large is a
/// step the epoch follows. NTP slewing adjusts `Instant`'s clock too, so only a step
/// (`settimeofday`: the first sync on a Pi without an RTC, a resumed VM) ever gets here.
pub const CLOCK_STEP_US: u64 = 1_000_000;

/// Microseconds since the Unix epoch, now.
fn wall_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

/// This thread's producer for one hub.
struct Local {
    hub: u64,
    producer: Producer<u8>,
    stats: Arc<RingStats>,
    /// REQ: NFR-001, OBS-902 — where this thread's records are encoded before they are copied
    /// into the ring: allocated once, and never cleared (a record writes every byte it pushes), so
    /// an event costs no zeroing of a 333-byte buffer.
    scratch: Box<[u8; MAX_RECORD]>,
}

thread_local! {
    /// Usually one entry; tests create several hubs per thread.
    static LOCAL: RefCell<Vec<Local>> = const { RefCell::new(Vec::new()) };
}

impl Hub {
    /// `ring_bytes` per producing thread (rounded up to the largest record).
    pub fn new(ring_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            id: NEXT_HUB.fetch_add(1, Ordering::Relaxed),
            ring_bytes: ring_bytes.max(MAX_RECORD * 4),
            pending: Mutex::new(Vec::new()),
            stats: Mutex::new(Vec::new()),
            epoch_at: Instant::now(),
            epoch_us: AtomicU64::new(wall_us()),
            clock_steps: AtomicU64::new(0),
            clock_step_us: AtomicI64::new(0),
            aggregates: Mutex::new(Aggregates::new()),
            privacy: AtomicU8::new(0),
            exclusions: Mutex::new(None),
            excluded: AtomicU64::new(0),
            log_rules: Mutex::default(),
            log_excluded: AtomicU64::new(0),
            groups: Mutex::default(),
            upstreams: Mutex::default(),
            workload_keys: Mutex::new(None),
            map: Mutex::new(None),
        })
    }

    /// Wall-clock microseconds for an `Instant` taken during this process.
    pub fn ts_us(&self, at: Instant) -> u64 {
        self.epoch_us
            .load(Ordering::Relaxed)
            .saturating_add(self.since_epoch(at))
    }

    fn since_epoch(&self, at: Instant) -> u64 {
        let since = at.saturating_duration_since(self.epoch_at);
        u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
    }

    /// REQ: OBS-001, OBS-004 — keeps event time on the wall clock. `Instant` doesn't follow
    /// a clock step, and a Pi has no RTC: it starts on the clock it shut down with and sets
    /// it from NTP only once DNS answers, so with a fixed epoch every later event, query-log
    /// row, and rollup minute would carry the old offset until a restart. The aggregator
    /// thread calls this every drain (one clock read); the query path still reads one
    /// atomic. Returns the step followed, if any.
    pub fn resync_clock(&self) -> Option<i64> {
        self.resync_to(wall_us(), Instant::now())
    }

    /// [`Self::resync_clock`] for a reading `wall_us` of the wall clock taken at `at`.
    pub fn resync_to(&self, wall_us: u64, at: Instant) -> Option<i64> {
        let expected = self.ts_us(at);
        let step = i64::try_from(wall_us)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(expected).unwrap_or(i64::MAX));
        if step.unsigned_abs() < CLOCK_STEP_US {
            return None;
        }
        self.epoch_us.store(
            wall_us.saturating_sub(self.since_epoch(at)),
            Ordering::Relaxed,
        );
        self.clock_steps.fetch_add(1, Ordering::Relaxed);
        self.clock_step_us.store(step, Ordering::Relaxed);
        Some(step)
    }

    /// REQ: OBS-009 (`spec/06` §4, review 04-04) — the query log's privacy level, which the
    /// in-memory analytics follow too: from the next drain on, they get names hashed (1+)
    /// and no client addresses (2+). The query log, tail, and sinks apply it themselves.
    pub fn set_privacy(&self, level: u8) {
        self.privacy.store(level, Ordering::Relaxed);
        // REQ: OBS-901 — the map's sampler follows at once (and purges client keys at 2+).
        if let Some(m) = self
            .map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            m.set_privacy(level);
        }
    }

    /// REQ: OBS-022 (T12.1) — from the next drain on, queries these match are left out of the
    /// analytics and every sink (`None` or empty: nothing is).
    pub fn set_exclusions(&self, x: Option<crate::exclude::Exclusions>) {
        *self
            .exclusions
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = x.filter(|x| !x.is_empty()).map(Arc::new);
    }

    /// REQ: OBS-903 (T24.35) — from the next drain on, queries these match stay out of the query
    /// log, the live view and the event sinks, and still count in the analytics (`None` or
    /// empty: nothing is left out). `number` is that of the configuration they belong to and
    /// `devices` its device names by place: set before a query can be answered with it.
    pub fn set_log_exclusions(
        &self,
        number: u16,
        x: Option<crate::exclude::LogExclusions>,
        devices: Vec<Box<str>>,
    ) {
        let mut g = self
            .log_rules
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *g = Arc::new(g.follow(number, x.unwrap_or_default(), devices));
    }

    /// Queries kept out of the log so far ([`Self::set_log_exclusions`]), for `/metrics`.
    pub fn log_excluded_total(&self) -> u64 {
        self.log_excluded.load(Ordering::Relaxed)
    }

    pub(crate) fn log_rules(&self) -> Arc<crate::exclude::LogRules> {
        Arc::clone(
            &self
                .log_rules
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Whether `r` stays out of the log (counting it when it does). `x` is read again for an event
    /// of another configuration: a reload may have come after it was read for this drain.
    pub(crate) fn log_left_out(&self, x: &mut Arc<crate::exclude::LogRules>, r: &Record) -> bool {
        if let Record::Query(e, _, _) = r
            && x.number() != Some(e.numbered)
        {
            *x = self.log_rules();
        }
        let out = x.excludes(r);
        if out {
            self.log_excluded.fetch_add(1, Ordering::Relaxed);
        }
        out
    }

    /// REQ: FLT-017 (ADR-150) — from the next drain on, a query from one of these pod addresses
    /// counts in the analytics under its workload's key. `Some` (even empty) means workloads
    /// are kept: the analytics then hold other addresses briefly ([`Hold`]); `None` means
    /// Kubernetes is off and nothing waits.
    pub fn set_workload_keys(&self, keys: Option<crate::workload::Keys>) {
        *self
            .workload_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = keys.map(Arc::new);
    }

    /// REQ: OBS-901 (ADR-958) — turns the map's sampler on with these settings (from the next
    /// drain; the window is kept when it was on already), or off (`None`: it is dropped and costs
    /// nothing).
    pub fn set_map(&self, settings: Option<crate::map::Settings>) {
        let mut g = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        match (settings, g.as_mut()) {
            (None, _) => *g = None,
            (Some(s), Some(m)) => m.configure(s),
            (Some(s), None) => {
                let mut m = crate::map::Sampler::new(s, self.dropped_total());
                m.set_privacy(self.privacy.load(Ordering::Relaxed));
                *g = Some(m);
            }
        }
    }

    /// REQ: OBS-901 — the last 60 seconds as the sampler holds them (`now_s`: Unix seconds);
    /// `None` while the map is off.
    pub fn map_window(&self, now_s: u64) -> Option<crate::map::Window> {
        let level = self.privacy.load(Ordering::Relaxed);
        // Copy under the lock, sum and sort outside it: the aggregator never waits on a reader.
        let frozen = {
            let mut g = self.map.lock().unwrap_or_else(PoisonError::into_inner);
            let m = g.as_mut()?;
            m.set_privacy(level);
            m.freeze(now_s)
        };
        let mut w = frozen.window();
        // REQ: OBS-901 (ADR-1206) — a reader knows the groups by their place in the configuration of
        // now; one that is gone has none.
        let (groups, upstreams) = (self.groups(), self.upstreams());
        for e in &mut w.entries {
            e.group = groups.place(e.group).unwrap_or(u16::MAX);
            e.upstream = upstreams.place(e.upstream).unwrap_or(u16::MAX);
        }
        for r in &mut w.recent {
            r.upstream = upstreams.place(r.upstream).unwrap_or(u16::MAX);
        }
        Some(w)
    }

    /// Events every ring has dropped so far (a plain sum of the rings' counters).
    pub fn dropped_total(&self) -> u64 {
        self.stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, s)| s.dropped.load(Ordering::Relaxed))
            .sum()
    }

    /// The pod address → workload key map in force (for replays from the query log).
    pub fn workload_keys(&self) -> Option<Arc<crate::workload::Keys>> {
        self.workload_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Queries left out so far ([`Self::set_exclusions`]), for `/metrics`.
    pub fn excluded_total(&self) -> u64 {
        self.excluded.load(Ordering::Relaxed)
    }

    /// The exclusions in force, read once per drain.
    fn exclusions(&self) -> Option<Arc<crate::exclude::Exclusions>> {
        self.exclusions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether `r` is left out (counting it when it is).
    fn left_out(&self, x: Option<&crate::exclude::Exclusions>, r: &Record) -> bool {
        let out = x.is_some_and(|x| x.excludes(r));
        if out {
            self.excluded.fetch_add(1, Ordering::Relaxed);
        }
        out
    }

    /// Clock steps followed so far and the latest one (microseconds), for `/metrics`.
    pub fn clock_steps(&self) -> (u64, i64) {
        (
            self.clock_steps.load(Ordering::Relaxed),
            self.clock_step_us.load(Ordering::Relaxed),
        )
    }

    /// Records a client transaction. Wait-free; drops (and counts) if this thread's ring is
    /// full. `name` is the wire-format qname.
    // REQ: OBS-001, OBS-002
    pub fn emit_query(&self, ev: &QueryEvent, name: &[u8]) {
        self.emit_query_answer(ev, name, &[]);
    }

    /// [`Self::emit_query`] with the first A or AAAA address of the answer sent (`answer`: 4 or
    /// 16 bytes, else none). REQ: OBS-902 (ADR-1122 section 1)
    pub fn emit_query_answer(&self, ev: &QueryEvent, name: &[u8], answer: &[u8]) {
        self.push_with(|buf| event::encode_query(ev, name, answer, buf));
    }

    /// Records an upstream exchange.
    pub fn emit_upstream(&self, ev: &UpstreamEvent) {
        self.push_with(|buf| event::encode_upstream(ev, buf));
    }

    /// Encodes one record into this thread's scratch buffer (`encode` returns its length) and
    /// pushes it into the thread's ring.
    fn push_with(&self, encode: impl FnOnce(&mut [u8; MAX_RECORD]) -> usize) {
        LOCAL.with(|cell| {
            // Re-entrancy is impossible here, but never panic on the query path.
            let Ok(mut locals) = cell.try_borrow_mut() else {
                return;
            };
            let i = if let Some(i) = locals.iter().position(|l| l.hub == self.id) {
                i
            } else {
                // Producers of hubs that are gone (tests) are freed on the way.
                locals.retain(|l| !l.producer.is_abandoned());
                locals.push(self.register());
                locals.len() - 1
            };
            let l = &mut locals[i];
            let len = encode(&mut l.scratch);
            if l.producer.push_entire_slice(&l.scratch[..len]).is_ok() {
                l.stats.emitted.fetch_add(1, Ordering::Relaxed);
            } else {
                l.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    /// A new ring for the calling thread.
    fn register(&self) -> Local {
        let (producer, consumer) = RingBuffer::new(self.ring_bytes);
        let stats = Arc::new(RingStats::default());
        let name = std::thread::current().name().map_or_else(
            || format!("{:?}", std::thread::current().id()),
            str::to_owned,
        );
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(consumer);
        self.stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((name, Arc::clone(&stats)));
        Local {
            hub: self.id,
            producer,
            stats,
            scratch: Box::new([0u8; MAX_RECORD]),
        }
    }

    /// Per-ring (thread name, emitted, dropped), for `telemetry_dropped_total{ring}`.
    pub fn ring_stats(&self) -> Vec<(String, u64, u64)> {
        self.stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(n, s)| {
                (
                    n.clone(),
                    s.emitted.load(Ordering::Relaxed),
                    s.dropped.load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    /// The aggregates (live windows, top-K, histograms). Hold the guard briefly: the
    /// aggregator thread needs it every drain.
    pub fn aggregates(&self) -> MutexGuard<'_, Aggregates> {
        self.aggregates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// REQ: OBS-004, OBS-008 (ADR-1206) — the groups of configuration `number`, by place. Called
    /// before the first event can carry the number.
    pub fn put_groups(&self, number: u16, groups: &[&str]) {
        let mut agg = self.aggregates();
        let given_up = agg.put_groups(number, groups);
        if let Some(m) = self
            .map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            m.give_up_groups(&given_up);
        }
        *self.groups.lock().unwrap_or_else(PoisonError::into_inner) = Arc::clone(agg.groups());
    }

    /// REQ: OBS-008 (ADR-1206) — the groups events name by their place. A sink on the aggregator
    /// thread may read it, unlike [`Self::aggregates`], which that thread holds.
    pub fn groups(&self) -> Arc<crate::groups::Groups> {
        Arc::clone(&self.groups.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// REQ: OBS-005 (ADR-1208) — the upstreams of configuration `number`, by ID (at 0 the empty name).
    /// Called before the first event can carry the number.
    pub fn put_upstreams(&self, number: u16, upstreams: &[&str]) {
        let mut agg = self.aggregates();
        let given_up = agg.put_upstreams(number, upstreams);
        if let Some(m) = self
            .map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            m.give_up_upstreams(&given_up);
        }
        *(self.upstreams.lock()).unwrap_or_else(PoisonError::into_inner) =
            Arc::clone(agg.upstreams());
    }

    /// REQ: OBS-005 (ADR-1208) — the upstreams events name by their place, as [`Self::groups`].
    pub fn upstreams(&self) -> Arc<crate::groups::Groups> {
        Arc::clone(&(self.upstreams.lock()).unwrap_or_else(PoisonError::into_inner))
    }

    /// Starts the aggregator thread (`spec/06` §2): drains every ring each `period`, folds
    /// the events into [`Hub::aggregates`], and passes each to `sink` (the query log). Stops
    /// when the handle is dropped; the sink is dropped on the thread after a final drain.
    pub fn spawn_aggregator(
        self: &Arc<Self>,
        period: Duration,
        mut sink: Option<Box<dyn Sink>>,
    ) -> std::io::Result<Aggregator> {
        let stop = Arc::new(AtomicBool::new(false));
        let (hub, flag) = (Arc::clone(self), Arc::clone(&stop));
        let thread = std::thread::Builder::new()
            .name("wrendns-telemetry".into())
            .spawn(move || {
                let mut drainer = hub.drainer();
                let mut hold = Hold::default();
                loop {
                    let done = flag.load(Ordering::Acquire);
                    let t = Instant::now();
                    hub.resync_clock();
                    {
                        let level = hub.privacy.load(Ordering::Relaxed);
                        let excluded = hub.exclusions();
                        let mut log_rules = hub.log_rules();
                        let keys = hub.workload_keys();
                        let mut agg = hub.aggregates();
                        // REQ: OBS-901 (ADR-958) — the map's sampler sits beside the analytics,
                        // after the workload keys; it applies the privacy level to what it keeps.
                        let mut map = hub.map.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(m) = map.as_mut() {
                            m.set_privacy(level);
                        }
                        let analytics = |agg: &mut Aggregates,
                                         map: &mut Option<crate::map::Sampler>,
                                         sink: &mut Option<Box<dyn Sink>>,
                                         k: &Record| {
                            agg.record_private(k, level);
                            if let Some(m) = map.as_mut() {
                                m.offer_record(k, agg.groups(), agg.upstreams());
                            }
                            if let Some(s) = sink.as_mut() {
                                s.record_analytics(k);
                            }
                        };
                        let now = Instant::now();
                        hold.release(keys.as_ref(), now, |k| {
                            analytics(&mut agg, &mut map, &mut sink, k);
                        });
                        drainer.drain(|r| {
                            // REQ: OBS-020 — the listener probes stay out of the analytics,
                            // the query log, and every export; so do excluded queries (OBS-022).
                            if r.is_probe() || hub.left_out(excluded.as_deref(), &r) {
                                return;
                            }
                            // REQ: FLT-017 — the sinks that log a query get it now, with the
                            // pod's address; the analytics count a pod's query under its
                            // workload's key, and may see an unknown address's query late.
                            // REQ: OBS-903 — kept out of the log, still in the analytics below.
                            if !hub.log_left_out(&mut log_rules, &r)
                                && let Some(s) = sink.as_mut()
                            {
                                s.record_log(&r);
                            }
                            hold.offer(keys.as_deref(), r, now, |k| {
                                analytics(&mut agg, &mut map, &mut sink, k);
                            });
                        });
                        if let Some(m) = map.as_mut() {
                            let ms = u64::try_from(hub.epoch_at.elapsed().as_millis())
                                .unwrap_or(u64::MAX);
                            if m.tick_due(ms) {
                                m.tick(ms, hub.dropped_total());
                            }
                        }
                    }
                    if let Some(s) = sink.as_mut() {
                        s.tick(Instant::now());
                    }
                    if done {
                        break;
                    }
                    std::thread::sleep(period.saturating_sub(t.elapsed()));
                }
                // Whatever is still held counts as it is.
                {
                    let level = hub.privacy.load(Ordering::Relaxed);
                    let mut agg = hub.aggregates();
                    hold.flush(hub.workload_keys().as_deref(), |k| {
                        agg.record_private(k, level);
                        if let Some(s) = sink.as_mut() {
                            s.record_analytics(k);
                        }
                    });
                }
                drop(sink);
            })?;
        Ok(Aggregator {
            stop,
            thread: Some(thread),
        })
    }

    /// One drain into the aggregates. Returns the number of records.
    pub fn drain_once(&self, drainer: &mut Drainer) -> usize {
        let level = self.privacy.load(Ordering::Relaxed);
        let excluded = self.exclusions();
        let keys = self.workload_keys();
        let mut agg = self.aggregates();
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(m) = map.as_mut() {
            m.set_privacy(level);
        }
        let n = drainer.drain(|r| {
            if !r.is_probe() && !self.left_out(excluded.as_deref(), &r) {
                let keyed = keyed(keys.as_deref(), &r);
                let r = keyed.as_ref().unwrap_or(&r);
                agg.record_private(r, level);
                if let Some(m) = map.as_mut() {
                    m.offer_record(r, agg.groups(), agg.upstreams());
                }
            }
        });
        if let Some(m) = map.as_mut() {
            let ms = u64::try_from(self.epoch_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            m.tick(ms, self.dropped_total());
        }
        n
    }

    /// The single consumer of this hub's rings.
    pub fn drainer(self: &Arc<Self>) -> Drainer {
        Drainer {
            hub: Arc::clone(self),
            rings: Vec::new(),
            scratch: Vec::new(),
        }
    }
}

/// REQ: FLT-017 (ADR-150) — `r` with a pod's address replaced by its workload's analytics key,
/// when it's a query from a known pod address. One hash lookup per query event, only while
/// some workload is known.
pub fn keyed(keys: Option<&crate::workload::Keys>, r: &Record) -> Option<Record> {
    let keys = keys?;
    match r {
        Record::Query(e, name, answer) => keys.get(&e.client_ip).map(|k| {
            let mut e = *e;
            e.client_ip = *k;
            Record::Query(e, *name, *answer)
        }),
        Record::Upstream(_) => None,
    }
}

/// How long the analytics wait for a query from an address no workload holds yet.
/// REQ: FLT-017 (ADR-150) — a new pod (a `CronJob` run) asks DNS as soon as it starts, often
/// before the watch event that gives its address arrives; the analytics would count it as a
/// new device under its bare address. The query log is never held.
pub const WORKLOAD_HOLD: Duration = Duration::from_secs(2);
/// At most this many held records (about 300 bytes each); past it the oldest go out early.
pub const WORKLOAD_HOLD_MAX: usize = 8192;

/// REQ: FLT-017 (ADR-150) — the analytics' short wait for unknown addresses while some workload
/// is known. Records for addresses the table names never wait; every other query waits up to
/// [`WORKLOAD_HOLD`] and is keyed when it goes out. A change to the table lets everything
/// out at once, keyed by the new table, so each address's records stay in order.
#[derive(Debug, Default)]
pub struct Hold {
    held: std::collections::VecDeque<(Instant, Record)>,
    /// The table the held records were last checked against.
    keys: Option<Arc<crate::workload::Keys>>,
}

impl Hold {
    /// Lets out what has waited long enough, or everything if the table changed (or there is
    /// none any more).
    pub fn release(
        &mut self,
        keys: Option<&Arc<crate::workload::Keys>>,
        now: Instant,
        mut out: impl FnMut(&Record),
    ) {
        let same = match (keys, self.keys.as_ref()) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !same {
            self.keys = keys.cloned();
            self.flush(keys.map(Arc::as_ref), out);
            return;
        }
        while let Some((at, _)) = self.held.front()
            && now.duration_since(*at) >= WORKLOAD_HOLD
        {
            if let Some((_, r)) = self.held.pop_front() {
                out(keyed(keys.map(Arc::as_ref), &r).as_ref().unwrap_or(&r));
            }
        }
        self.shrink();
    }

    /// One drained record: out now if it is keyed (or not a query, or no workload is known),
    /// held otherwise.
    pub fn offer(
        &mut self,
        keys: Option<&crate::workload::Keys>,
        r: Record,
        now: Instant,
        mut out: impl FnMut(&Record),
    ) {
        let Some(k) = keys else {
            out(&r);
            return;
        };
        if let Some(kr) = keyed(Some(k), &r) {
            out(&kr);
            return;
        }
        // The node itself (its probes, local programs) is never a pod: nothing to wait for.
        let own = match &r {
            Record::Query(e, _, _) => is_own_loopback(&e.client_ip),
            Record::Upstream(_) => true,
        };
        if own {
            out(&r);
            return;
        }
        if self.held.len() >= WORKLOAD_HOLD_MAX
            && let Some((_, old)) = self.held.pop_front()
        {
            out(keyed(Some(k), &old).as_ref().unwrap_or(&old));
        }
        self.held.push_back((now, r));
    }

    /// Lets everything out, keyed by `keys`.
    pub fn flush(&mut self, keys: Option<&crate::workload::Keys>, mut out: impl FnMut(&Record)) {
        for (_, r) in self.held.drain(..) {
            out(keyed(keys, &r).as_ref().unwrap_or(&r));
        }
        self.shrink();
    }

    /// Records waiting now.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Gives back a burst's memory once it has gone out.
    fn shrink(&mut self) {
        if self.held.is_empty() && self.held.capacity() > 1024 {
            self.held = std::collections::VecDeque::new();
        }
    }
}

/// `127.0.0.1` (v4-mapped) or `::1`.
fn is_own_loopback(ip: &[u8; 16]) -> bool {
    *ip == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]
        || *ip == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
}

/// Receives every drained record on the aggregator thread (the query log's write path).
/// Must not block for long: it runs between ring drains.
pub trait Sink: Send {
    fn record(&mut self, r: &Record);
    /// REQ: FLT-017 — the record as it happened, with a Kubernetes pod's address, as soon as
    /// it is drained. The sinks that log what happened take this (the default).
    fn record_log(&mut self, r: &Record) {
        self.record(r);
    }
    /// REQ: FLT-017 — the same record for per-device analytics (the anomaly engine): a pod's
    /// address replaced by its workload's analytics key, up to [`WORKLOAD_HOLD`] late for an
    /// address no workload holds yet. Default: nothing.
    fn record_analytics(&mut self, keyed: &Record) {
        let _ = keyed;
    }
    /// Called after every drain, for time-based work such as flushing aged blocks.
    fn tick(&mut self, _now: Instant) {}
}

/// Stops and joins the aggregator thread when dropped.
#[derive(Debug)]
pub struct Aggregator {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Aggregator {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Reads every ring (owned by the aggregator thread, or a test).
#[derive(Debug)]
pub struct Drainer {
    hub: Arc<Hub>,
    rings: Vec<RingEnd>,
    scratch: Vec<u8>,
}

impl Drainer {
    /// Decodes every complete record currently in the rings, calling `f` for each. Returns
    /// the number of records.
    pub fn drain(&mut self, mut f: impl FnMut(Record)) -> usize {
        {
            let mut pending = self
                .hub
                .pending
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            self.rings
                .extend(pending.drain(..).map(|consumer| RingEnd { consumer }));
        }
        let mut n = 0;
        for ring in &mut self.rings {
            let avail = ring.consumer.slots();
            if avail == 0 {
                continue;
            }
            let Ok(chunk) = ring.consumer.read_chunk(avail) else {
                continue;
            };
            let (a, b) = chunk.as_slices();
            self.scratch.clear();
            self.scratch.extend_from_slice(a);
            self.scratch.extend_from_slice(b);
            chunk.commit_all();
            // Producers commit whole records, so the chunk holds only complete ones.
            let mut pos = 0;
            while let Some(len) = event::record_len(&self.scratch[pos..]) {
                let Some(rec) = self.scratch.get(pos..pos + len) else {
                    break;
                };
                if let Some(r) = event::decode(rec) {
                    f(r);
                    n += 1;
                }
                pos += len;
            }
        }
        // A thread that exited leaves an empty, abandoned ring behind.
        self.rings
            .retain(|r| !(r.consumer.is_abandoned() && r.consumer.slots() == 0));
        n
    }
}
