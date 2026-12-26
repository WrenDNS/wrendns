//! DNSSEC validation of forwarded answers (REQ: DNS-011; `spec/03` §5, T6.1, ADR-060).
//!
//! The chain of trust is checked with `hickory-net`'s validating handle (the `Validator` of
//! `spec/03` §5), over a [`DnsHandle`] that sends through one of our upstream groups: the
//! question itself, and every DNSKEY and DS lookup the proof needs, go to the same upstreams
//! with DO=1 and CD=1 (we check; the upstream mustn't drop what it thinks is bogus).
//! Validated results are cached by the handle, per group, for their TTLs.
//!
//! The verdict is the weakest proof among the answer records (or, for NXDOMAIN and NODATA,
//! the authority records that prove the denial):
//! - **secure** gets AD (for clients that asked);
//! - **insecure** is served without AD;
//! - **bogus** becomes SERVFAIL with EDE 6 (or is served, in permissive mode).
//!
//! Validation runs only on cache misses: the validated answer goes into the cache with its AD
//! bit, so hits cost nothing extra.
//!
//! (T9.16) Secure negative answers also teach the per-group NSEC cache (RFC 8198,
//! [`crate::nsec`]): a later miss inside a proven range is answered from it, signed, without
//! asking upstream.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::StreamExt as _;
use futures_util::stream::{self, Stream};
use hickory_net::dnssec::DnssecDnsHandle;
use hickory_net::proto::dnssec::rdata::{DNSSECRData, NSEC, NSEC3};
use hickory_net::proto::dnssec::{Nsec3HashAlgorithm, Proof, TrustAnchors};
use hickory_net::proto::op::{
    DnsRequest, DnsRequestOptions, DnsResponse, Edns, Message, OpCode, Query, ResponseCode,
};
use hickory_net::proto::rr::{Name, RData, Record, RecordType, RecordTypeSet};
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::{DnsHandle, NetError};
use parking_lot::Mutex;
use wrendns_proto::NameBuf;

use crate::group::{Answer, Group, ResolveError};
use crate::upstream::Question;

/// What validation concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Secure,
    Insecure,
    Bogus,
    /// Couldn't decide (e.g. a DNSKEY lookup failed): served without AD.
    Indeterminate,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Insecure => "insecure",
            Self::Bogus => "bogus",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Validation counters, by verdict (for `/metrics`).
#[derive(Debug, Default)]
pub struct Stats {
    pub secure: AtomicU64,
    pub insecure: AtomicU64,
    pub bogus: AtomicU64,
    pub indeterminate: AtomicU64,
    /// REQ: DNS-011 (T9.16) — negative answers made from cached NSEC ranges (RFC 8198).
    pub synthesized: AtomicU64,
}

impl Stats {
    fn count(&self, v: Verdict) {
        match v {
            Verdict::Secure => &self.secure,
            Verdict::Insecure => &self.insecure,
            Verdict::Bogus => &self.bogus,
            Verdict::Indeterminate => &self.indeterminate,
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}

/// A validated answer: the response to cache and serve, its verdict, and who answered.
#[derive(Debug)]
pub struct Validated {
    pub bytes: Vec<u8>,
    pub verdict: Verdict,
    /// REQ: DNS-013 (T9.8) — for a bogus answer, the EDE code saying why: 7 (a signature
    /// expired), 8 (not yet valid), 10 (no signatures), else 6. REQ: DNS-902 (RFC 9276 §3.2)
    /// — 27 (unsupported NSEC3 iterations) for an answer that is insecure, or bogus, because of
    /// the iteration count; an insecure answer carrying it should reach the client with it.
    pub ede: u16,
    pub upstream_id: u16,
    pub attempts: u8,
}

/// Sends a hickory request through one of our upstream groups.
#[derive(Clone)]
struct GroupHandle {
    group: Arc<Group>,
    budget: Duration,
    /// The last upstream that answered (for telemetry).
    last: Arc<Mutex<(u16, u8)>>,
    /// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — supplied only when the group holds a
    /// `recursive://` upstream, so a proven minimised NXDOMAIN stops the walk.
    prover: Option<wrendns_recursor::NxDomainProver>,
}

impl DnsHandle for GroupHandle {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let (group, budget, last, prover) = (
            Arc::clone(&self.group),
            self.budget,
            Arc::clone(&self.last),
            self.prover.clone(),
        );
        Box::pin(stream::once(async move {
            let q = request
                .queries
                .first()
                .ok_or_else(|| NetError::from("no question".to_owned()))?;
            let name = name_buf(q.name())
                .ok_or_else(|| NetError::from(format!("unusable name {}", q.name())))?;
            let qt = q.query_type();
            let question = Question {
                name,
                qtype: u16::from(qt),
                qclass: u16::from(q.query_class()),
                dnssec_ok: true,
                checking_disabled: true,
                client_subnet: 0,
            };
            let prover = prover.filter(|_| !matches!(qt, RecordType::DNSKEY | RecordType::DS));
            let a = group
                .resolve_with_prover(&question, budget, prover)
                .await
                .map_err(upstream_failure)?;
            *last.lock() = (a.upstream_id, a.attempts);
            DnsResponse::from_buffer(a.bytes).map_err(|e| NetError::from(e.to_string()))
        }))
    }
}

type SeededResponse = Arc<Mutex<Option<(NameBuf, Vec<u8>)>>>;

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — one-shot handle that serves a captured
/// minimised NXDOMAIN wire response for `(qname, A)` and delegates supporting `DNSKEY`/`DS`
/// lookups through `group.resolve` (with no prover, preventing recursion or deadlock).
#[derive(Clone)]
struct SeededHandle {
    group: Arc<Group>,
    budget: Duration,
    seed: SeededResponse,
}

impl DnsHandle for SeededHandle {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, NetError>> + Send>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let (group, budget, seed) = (Arc::clone(&self.group), self.budget, Arc::clone(&self.seed));
        Box::pin(stream::once(async move {
            let q = request
                .queries
                .first()
                .ok_or_else(|| NetError::from("no question".to_owned()))?;
            let name = name_buf(q.name())
                .ok_or_else(|| NetError::from(format!("unusable name {}", q.name())))?;
            if q.query_type() == RecordType::A {
                let seeded = {
                    let mut guard = seed.lock();
                    if guard.as_ref().is_some_and(|(s, _)| *s == name) {
                        guard.take().map(|(_, bytes)| bytes)
                    } else {
                        None
                    }
                };
                if let Some(mut bytes) = seeded {
                    if let Some(id_bytes) = bytes.get_mut(..2) {
                        id_bytes.copy_from_slice(&request.metadata.id.to_be_bytes());
                    }
                    return DnsResponse::from_buffer(bytes)
                        .map_err(|e| NetError::from(e.to_string()));
                }
            }
            let question = Question {
                name,
                qtype: u16::from(q.query_type()),
                qclass: u16::from(q.query_class()),
                dnssec_ok: true,
                checking_disabled: true,
                client_subnet: 0,
            };
            let a = group
                .resolve(question, budget)
                .await
                .map_err(upstream_failure)?;
            DnsResponse::from_buffer(a.bytes).map_err(|e| NetError::from(e.to_string()))
        }))
    }
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — proves whether a minimised NXDOMAIN
/// response cryptographically rules out every name below `qname` (RFC 8020).
struct ValidatorNxDomainProver {
    group: Arc<Group>,
    anchors: Arc<TrustAnchors>,
    nta: Vec<NameBuf>,
    budget: Duration,
}

impl wrendns_recursor::ProveNxDomain for ValidatorNxDomainProver {
    fn prove<'a>(
        &'a self,
        qname: NameBuf,
        response_wire: Vec<u8>,
    ) -> Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            // Do not stop above, at, or below a negative trust anchor.
            if self
                .nta
                .iter()
                .any(|a| qname.is_subdomain_of(a) || a.is_subdomain_of(&qname))
            {
                return false;
            }
            let Some(hname) = hickory_name(&qname) else {
                return false;
            };
            let seeded = SeededHandle {
                group: Arc::clone(&self.group),
                budget: self.budget,
                seed: Arc::new(Mutex::new(Some((qname, response_wire)))),
            };
            let handle = DnssecDnsHandle::with_trust_anchor(seeded, Arc::clone(&self.anchors))
                .nsec3_iteration_limits(Some(NSEC3_SOFT_LIMIT), Some(NSEC3_HARD_LIMIT));
            let res = tokio::time::timeout(
                self.budget,
                handle.send(request(&hname, RecordType::A)).next(),
            )
            .await;
            matches!(res, Ok(Some(Ok(resp))) if is_proven_below_nxdomain(&hname, &resp))
        })
    }
}

/// REQ: DNS-902, DNS-011, DNS-012 (T40.12, ADR-1170) — fail-closed predicate deciding whether a
/// validated response to a minimised `A` query proves nothing exists below `qname` (RFC 8020).
fn is_proven_below_nxdomain(qname: &Name, resp: &DnsResponse) -> bool {
    if resp.metadata.response_code != ResponseCode::NXDomain
        || !resp.answers.is_empty()
        || verdict(resp) != Verdict::Secure
        || nsec3_max_iterations(resp) > NSEC3_SOFT_LIMIT
    {
        return false;
    }
    let mut has_secure_denial = false;
    let soa_owner = resp
        .authorities
        .iter()
        .find(|r| r.record_type() == RecordType::SOA)
        .map(|r| &r.name);
    for r in &resp.authorities {
        match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => {
                // RFC 5155 §6, RFC 8020 §5: an opt-out span cannot deny an unsigned delegation.
                if n.opt_out() {
                    return false;
                }
                if r.proof == Proof::Secure {
                    has_secure_denial = true;
                }
            }
            RData::DNSSEC(DNSSECRData::NSEC(n)) => {
                // Defense-in-depth (RFC 8020 §3.1): next_domain_name strictly below qname means
                // qname is an empty non-terminal, not a non-existent subtree.
                let next = n.next_domain_name();
                if Some(next) != soa_owner && qname.zone_of(next) && next != qname {
                    return false;
                }
                if r.proof == Proof::Secure {
                    has_secure_denial = true;
                }
            }
            _ => {}
        }
    }
    has_secure_denial
}

/// REQ: DNS-902 (RFC 9276 §3.2) — an NSEC3 denial that hashes with more iterations than this
/// proves nothing: the answer validates as insecure. RFC 9276 asks zones for 0 iterations and
/// validators for a low limit, because every extra iteration costs a resolver one more hash per
/// name for an attacker who sends random names (CVE-2023-50868). The value is the ADR's
/// choice (ADR-1094); hickory's own default of 100 is looser.
pub const NSEC3_SOFT_LIMIT: u16 = 50;
/// REQ: DNS-902 (RFC 9276 §3.2) — above this many iterations the answer is bogus (SERVFAIL),
/// not insecure: no honest zone signs like that. hickory's default, kept.
pub const NSEC3_HARD_LIMIT: u16 = 500;

/// A group's validating handle, and the last upstream that answered through it.
type Checked = (DnssecDnsHandle<GroupHandle>, Arc<Mutex<(u16, u8)>>);

/// Validates forwarded answers (one per pipeline state).
pub struct Validator {
    anchors: Arc<TrustAnchors>,
    /// REQ: DNS-906 (T40.5) — the trust anchors RFC 5011 keeps (shared by every validator of the
    /// process, kept across reloads). `None`: the fixed `anchors` (a file) are used.
    rollover: Option<Arc<crate::rfc5011::Rollover>>,
    /// The generation of the rollover's set the cached handles were built on.
    handles_gen: AtomicU64,
    /// The anchors came from `trust_anchors_file`.
    from_file: bool,
    /// Negative trust anchors, as wire names (compared label by label).
    nta: Vec<NameBuf>,
    /// One validating handle (and validation cache) per upstream group, by its address.
    handles: Mutex<HashMap<usize, Checked>>,
    /// REQ: DNS-011 (T9.16) — validated NSEC ranges per upstream group, by its address.
    nsec: Mutex<HashMap<usize, crate::nsec::Ranges>>,
    /// Use them (RFC 8198; `[dnssec] aggressive_nsec`).
    aggressive: bool,
    /// REQ: DNS-011 (T10.9, ADR-098) — zones proven unsigned (a validated denial of their DS
    /// at the parent), as wire names, until when the proof is trusted. REQ: DNS-011 (fork #362
    /// review) — wire names, not text: a label may hold a dot (`x\.evil.com` is two labels), and
    /// a text key split on every dot named zones that are not ancestors of the question.
    insecure: Mutex<HashMap<NameBuf, std::time::Instant>>,
    /// REQ: DNS-011, NFR-004 (review 03-05) — bounds on the unsigned-zone proof.
    proofs: ProofGate,
    pub stats: Arc<Stats>,
}

impl std::fmt::Debug for Validator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validator")
            .field("nta", &self.nta)
            .finish_non_exhaustive()
    }
}

impl Validator {
    /// `nta`: domains never validated. `stats` survive configuration reloads.
    pub fn new(nta: &[String], stats: Arc<Stats>) -> Self {
        Self {
            anchors: Arc::new(TrustAnchors::default()),
            rollover: None,
            from_file: false,
            handles_gen: AtomicU64::new(0),
            nta: nta
                .iter()
                .filter_map(|s| match NameBuf::from_presentation(s.trim()) {
                    Ok(n) => Some(n),
                    Err(e) => {
                        // An anchor that isn't a name exempts nothing: names stay validated.
                        tracing::warn!(nta = %s, error = ?e, "DNSSEC: negative trust anchor ignored: not a domain name");
                        None
                    }
                })
                .filter(|n| !n.is_root())
                .collect(),
            handles: Mutex::new(HashMap::new()),
            nsec: Mutex::new(HashMap::new()),
            aggressive: true,
            insecure: Mutex::new(HashMap::new()),
            proofs: ProofGate::default(),
            stats,
        }
    }

    /// REQ: DNS-011 (T9.16) — RFC 8198 on (the default) or off.
    #[must_use]
    pub fn with_aggressive_nsec(mut self, on: bool) -> Self {
        self.aggressive = on;
        self
    }

    /// REQ: DNS-905 (T40.4) — forgets the validated NSEC ranges (RFC 8198), so a flush of
    /// negative answers also stops a denial being synthesized from them; the next miss asks
    /// the upstream again.
    pub fn flush_ranges(&self) {
        self.nsec.lock().clear();
    }

    /// Test support: how many NSEC3 ranges the cache holds (to show that a denial was learned).
    #[doc(hidden)]
    #[must_use]
    pub fn nsec3_range_count(&self) -> usize {
        self.nsec
            .lock()
            .values()
            .map(crate::nsec::Ranges::nsec3_len)
            .sum()
    }

    /// Test support: whether `zone` (presentation form) is remembered as proven unsigned (to
    /// show that the unsigned-zone proof ran, and which zone it proved).
    #[doc(hidden)]
    #[must_use]
    pub fn proven_unsigned(&self, zone: &str) -> bool {
        let Ok(z) = NameBuf::from_presentation(zone) else {
            return false;
        };
        let now = std::time::Instant::now();
        self.insecure
            .lock()
            .get(&z)
            .is_some_and(|until| *until > now)
    }

    /// Test support: how many zones are remembered as proven unsigned.
    #[doc(hidden)]
    #[must_use]
    pub fn proven_unsigned_count(&self) -> usize {
        self.insecure.lock().len()
    }

    /// REQ: DNS-011 (T9.8) — root trust anchors from `path` (DNSKEY records in zone-file
    /// form) instead of the built-in ones. A file that can't be read or holds no key keeps the
    /// built-in anchors (and says so).
    #[must_use]
    pub fn with_anchors_file(mut self, path: Option<&str>) -> Self {
        let Some(path) = path else {
            return self;
        };
        match TrustAnchors::from_file(std::path::Path::new(path)) {
            Ok(a) if !a.is_empty() => {
                tracing::info!(path, keys = a.len(), "DNSSEC: trust anchors from file");
                self.anchors = Arc::new(a);
                self.from_file = true;
            }
            Ok(_) => {
                tracing::warn!(
                    path,
                    "DNSSEC: no keys in the trust anchors file; using the built-in anchors"
                );
            }
            Err(e) => {
                tracing::warn!(path, error = %e, "DNSSEC: can't read the trust anchors file; using the built-in anchors");
            }
        }
        self
    }

    /// REQ: DNS-906 (T40.5) — follows the root's key changes (RFC 5011) with `rollover`, unless
    /// a trust anchors file is in use (the file's keys are then the anchors and rollover is off).
    #[must_use]
    pub fn with_rollover(mut self, rollover: &Arc<crate::rfc5011::Rollover>) -> Self {
        use crate::rfc5011::Mode;
        if self.from_file {
            rollover.set_mode(Mode::File);
        } else {
            rollover.set_mode(Mode::Following);
            self.rollover = Some(Arc::clone(rollover));
        }
        self
    }

    /// Root trust anchors in use (tests, metrics).
    pub fn anchor_count(&self) -> usize {
        self.rollover
            .as_ref()
            .map_or_else(|| self.anchors.len(), |r| r.current().1.len())
    }

    /// The trusted keys now, and the generation they belong to (0 for a fixed set).
    fn current_anchors(&self) -> (u64, Arc<TrustAnchors>) {
        self.rollover
            .as_ref()
            .map_or_else(|| (0, Arc::clone(&self.anchors)), |r| r.current())
    }

    /// Whether `name` (presentation form) is validated: not under a negative trust anchor. A
    /// name that can't be parsed is validated (fail closed).
    pub fn covers(&self, name: &str) -> bool {
        NameBuf::from_presentation(name).map_or(true, |n| self.covers_name(&n))
    }

    /// Whether `name` is validated: not at or below a negative trust anchor, compared label by
    /// label on the wire (REQ: DNS-011, fork #362 review: a label holding a dot, `x\.corp.example`,
    /// is not under `corp.example`).
    pub fn covers_name(&self, name: &NameBuf) -> bool {
        !self.nta.iter().any(|a| name.is_subdomain_of(a))
    }

    fn handle(
        &self,
        group: &Arc<Group>,
        budget: Duration,
    ) -> (DnssecDnsHandle<GroupHandle>, Arc<Mutex<(u16, u8)>>) {
        let key = Arc::as_ptr(group) as usize;
        let (generation, anchors) = self.current_anchors();
        let mut h = self.handles.lock();
        if h.len() > 64 {
            h.clear(); // groups of past configurations
        }
        // REQ: DNS-906 — the trusted set changed (a key added or revoked): the handles, and the
        // validated keys they cache, were built on the old one.
        if self.handles_gen.swap(generation, Ordering::Relaxed) != generation {
            h.clear();
        }
        h.entry(key)
            .or_insert_with(|| {
                let last = Arc::new(Mutex::new((0, 0)));
                let prover = group.has_recursive().then(|| {
                    Arc::new(ValidatorNxDomainProver {
                        group: Arc::clone(group),
                        anchors: Arc::clone(&anchors),
                        nta: self.nta.clone(),
                        budget,
                    }) as wrendns_recursor::NxDomainProver
                });
                let inner = GroupHandle {
                    group: Arc::clone(group),
                    budget,
                    last: Arc::clone(&last),
                    prover,
                };
                (
                    DnssecDnsHandle::with_trust_anchor(inner, Arc::clone(&anchors))
                        .nsec3_iteration_limits(Some(NSEC3_SOFT_LIMIT), Some(NSEC3_HARD_LIMIT)),
                    last,
                )
            })
            .clone()
    }

    /// Resolves `q` through `group` and validates it. `client_do`/`client_ad`: what the
    /// client asked for (DNSSEC records kept, AD reported).
    #[allow(clippy::too_many_lines)] // one flow: lookup, the verdicts it can end in, the reply
    pub async fn resolve(
        &self,
        group: &Arc<Group>,
        q: Question,
        budget: Duration,
        client_do: bool,
        client_ad: bool,
    ) -> Result<Validated, ResolveError> {
        // REQ: DNS-011, NFR-004 (review 03-05) — the whole validation (the lookup and any proof
        // that the zone is unsigned) ends within two query budgets: it holds one of the
        // pipeline's in-flight permits, and a name that can't be validated must not hold it
        // for tens of seconds.
        let deadline = std::time::Instant::now() + budget * VALIDATION_BUDGETS;
        let (handle, last) = self.handle(group, budget);
        // Fully qualified: the validator compares the question with the records' owner names.
        // REQ: DNS-011 (fork #362) — built from the wire labels, not parsed from text: hickory's
        // text parser applies hostname rules (no leading hyphen, no bytes outside letters,
        // digits, `-`, `_`), and a legal DNS name it refused failed at once as "no upstream
        // answered".
        let name = hickory_name(&q.name).ok_or(ResolveError::Empty)?;
        let group_key = Arc::as_ptr(group) as usize;
        if let Some(v) = self.nsec_answer(group_key, &name, &q, client_do, client_ad) {
            return Ok(v);
        }
        // REQ: DNS-011 (T10.9) — a name in a zone already proven unsigned isn't validated again
        // (hickory can loop on some of them); the pipeline fetches it unvalidated. The key is the
        // wire name itself (fork #362 review): zones are its label suffixes, never text pieces.
        let qkey = q.name;
        if self.known_insecure(&qkey) {
            self.stats.count(Verdict::Insecure);
            return Ok(insecure_unfetched());
        }
        let mut query = Query::query(name, RecordType::from(q.qtype));
        query.set_query_class(q.qclass.into());
        let mut opts = DnsRequestOptions::default();
        opts.use_edns = true;
        let request = DnsRequest::from_query(query, opts);
        let mut stream = handle.send(request);
        // A cold chain (root, TLD, zone keys) takes several sequential lookups: allow more than
        // one query budget, but leave the rest of the deadline to the proof that rescues a
        // lookup that loops. If the client gives up first, the result still lands in the cache.
        let result =
            tokio::time::timeout(budget * LOOKUP_SHARE.0 / LOOKUP_SHARE.1, stream.next()).await;
        let (upstream_id, attempts) = *last.lock();
        // REQ: DNS-902 — the answer is a denial the validator would not accept (too many
        // NSEC3 iterations), served unvalidated.
        let mut over_limit = false;
        // REQ: DNS-011 (#400) — whether we already verified the denial proof at a CNAME target.
        let mut cname_denial_verified = false;
        let response = match result {
            Ok(Some(Ok(r))) => r,
            // REQ: DNS-902 (RFC 9276 §3.2) — hickory reports a denial it can't rely on as an
            // error carrying the proof. When the reason is that its NSEC3 records hash with
            // more iterations than `NSEC3_SOFT_LIMIT`, the zone is treated as unsigned for this
            // answer: served as it came, without AD, and not taught to the NSEC cache.
            Ok(Some(Err(NetError::Dns(hickory_net::DnsError::Nsec {
                proof: Proof::Insecure,
                response,
                ..
            }))))
                if nsec3_over_soft_limit(&response) =>
            {
                over_limit = true;
                *response
            }
            // REQ: DNS-011 (#400) — hickory-net 0.26.4 validates NSEC/NSEC3 proofs against the
            // original qname and rejects non-empty answer sections, even after cryptographically
            // verifying every RRset in a CNAME chain + target NODATA/NXDOMAIN answer. When the
            // answer is a verified CNAME chain whose canonical target lacks `qtype`, verify the
            // target's NSEC/NSEC3 denial proof directly from the verified records.
            Ok(Some(Err(NetError::Dns(hickory_net::DnsError::Nsec {
                ref query,
                ref response,
                proof: Proof::Bogus,
                ..
            }))))
                if let Some(outcome) = rescue_cname_denial(query, response) =>
            {
                match outcome {
                    DenialOutcome::Secure => {
                        cname_denial_verified = true;
                        (**response).clone()
                    }
                    DenialOutcome::InsecureOverLimit => {
                        over_limit = true;
                        (**response).clone()
                    }
                    DenialOutcome::Bogus => {
                        let ede = if nsec3_max_iterations(response) > NSEC3_HARD_LIMIT {
                            wrendns_proto::ede::UNSUPPORTED_NSEC3_ITERATIONS
                        } else {
                            wrendns_proto::ede::DNSSEC_BOGUS
                        };
                        let mut verdict = Verdict::Bogus;
                        tracing::debug!(
                            name = %q.name.display().to_string(),
                            ?verdict,
                            "DNSSEC: CNAME target denial proof failed"
                        );
                        if self
                            .all_unsigned(group, &handle, response, &qkey, budget, deadline)
                            .await
                        {
                            verdict = Verdict::Insecure;
                        }
                        self.stats.count(verdict);
                        return Ok(Validated {
                            bytes: Vec::new(),
                            verdict,
                            ede,
                            upstream_id,
                            attempts,
                        });
                    }
                }
            }
            // An upstream failure is an upstream failure (stale or SERVFAIL as usual).
            Ok(Some(Err(e))) if is_transport(&e) => return Err(ResolveError::Empty),
            Ok(Some(Err(e))) => {
                let mut verdict = error_verdict(&e);
                // REQ: DNS-902 (RFC 9276 §3.2) — SERVFAIL because the NSEC3 iteration count is
                // past the hard limit says so (EDE 27) rather than "DNSSEC bogus".
                let ede = match &e {
                    NetError::Dns(hickory_net::DnsError::Nsec { response, .. })
                        if verdict == Verdict::Bogus
                            && nsec3_max_iterations(response) > NSEC3_HARD_LIMIT =>
                    {
                        wrendns_proto::ede::UNSUPPORTED_NSEC3_ITERATIONS
                    }
                    _ => wrendns_proto::ede::DNSSEC_BOGUS,
                };
                tracing::debug!(name = %q.name.display().to_string(), ?verdict, "DNSSEC: {e}");
                if self
                    .proven_insecure(group, &handle, &qkey, budget, deadline)
                    .await
                {
                    verdict = Verdict::Insecure;
                }
                self.stats.count(verdict);
                return Ok(Validated {
                    bytes: Vec::new(),
                    verdict,
                    ede,
                    upstream_id,
                    attempts,
                });
            }
            // Validation took too long (hickory can loop): unsigned after all?
            Err(_)
                if self
                    .proven_insecure(group, &handle, &qkey, budget, deadline)
                    .await =>
            {
                self.stats.count(Verdict::Insecure);
                return Ok(insecure_unfetched());
            }
            Ok(None) | Err(_) => return Err(ResolveError::Empty),
        };
        let mut verdict = if over_limit {
            Verdict::Insecure
        } else {
            verdict(&response)
        };
        // REQ: DNS-011 (#400) — on hickory's Ok path, a CNAME-only answer with no final qtype
        // record and no secure NSEC/NSEC3 proof in authorities must never be marked Secure (that
        // would accept a stripped-authority downgrade or an unsigned target with AD=1).
        if !over_limit
            && !cname_denial_verified
            && let Some(rq) = response.queries.first()
        {
            match follow_cname_chain(rq, &response.answers, false) {
                CnameChain::Followed {
                    target,
                    has_qtype_at_target: false,
                } => {
                    let has_bogus_auth = response
                        .authorities
                        .iter()
                        .any(|r| r.record_type() != RecordType::RRSIG && r.proof == Proof::Bogus);
                    let has_secure_denial = response.authorities.iter().any(|r| {
                        r.proof == Proof::Secure
                            && matches!(
                                r.data,
                                RData::DNSSEC(DNSSECRData::NSEC(_) | DNSSECRData::NSEC3(_))
                            )
                    });
                    if has_bogus_auth {
                        verdict = Verdict::Bogus;
                    } else if verdict == Verdict::Secure && !has_secure_denial {
                        let target_ok = name_buf(&target);
                        if let Some(tkey) = target_ok
                            && self
                                .proven_insecure(group, &handle, &tkey, budget, deadline)
                                .await
                        {
                            verdict = Verdict::Insecure;
                        } else {
                            verdict = Verdict::Bogus;
                        }
                    }
                }
                CnameChain::Invalid => {
                    if verdict == Verdict::Secure {
                        verdict = Verdict::Bogus;
                    }
                }
                CnameChain::NotCname
                | CnameChain::Followed {
                    has_qtype_at_target: true,
                    ..
                } => {}
            }
        }
        if verdict == Verdict::Bogus
            && self
                .all_unsigned(group, &handle, &response, &qkey, budget, deadline)
                .await
        {
            tracing::debug!(name = %qkey.display(), "DNSSEC: bogus verdict corrected: the zone is unsigned");
            verdict = Verdict::Insecure;
        }
        self.stats.count(verdict);
        let iterations = nsec3_max_iterations(&response);
        let mut message = response.into_message();
        // REQ: DNS-011 (T9.16) — a secure denial's NSEC ranges, for later questions.
        if self.aggressive && verdict == Verdict::Secure {
            let mut all = self.nsec.lock();
            if all.len() > 64 {
                all.clear(); // groups of past configurations
            }
            all.entry(group_key)
                .or_default()
                .learn(&message, std::time::Instant::now());
        }
        // Before DNSSEC records are stripped: why a bogus answer failed.
        let ede = if over_limit {
            // REQ: DNS-902 (RFC 9276 §3.2) — insecure because of the iteration count: EDE 27.
            wrendns_proto::ede::UNSUPPORTED_NSEC3_ITERATIONS
        } else if verdict == Verdict::Bogus && iterations > NSEC3_HARD_LIMIT {
            wrendns_proto::ede::UNSUPPORTED_NSEC3_ITERATIONS
        } else if verdict == Verdict::Bogus {
            message
                .to_vec()
                .map_or(wrendns_proto::ede::DNSSEC_BOGUS, |b| {
                    bogus_reason(&b, unix_now_u32())
                })
        } else {
            0
        };
        if !client_do {
            strip_dnssec(&mut message, q.qtype);
        }
        message.metadata.authentic_data = verdict == Verdict::Secure && (client_do || client_ad);
        message.metadata.checking_disabled = false;
        let bytes = message.to_vec().map_err(|_| ResolveError::Empty)?;
        Ok(Validated {
            bytes,
            verdict,
            ede,
            upstream_id,
            attempts,
        })
    }
}

fn unix_now_u32() -> u32 {
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // RRSIG times are 32-bit serial numbers (RFC 4034 §3.1.5): the low 32 bits.
    #[allow(clippy::cast_possible_truncation)]
    let t = s as u32;
    t
}

/// REQ: DNS-013 (T9.8) — RFC 8914's code for why a bogus response failed, from its RRSIGs:
/// none for the records that answer (10), all expired (7), all not yet valid (8), else 6.
/// Times compare as serial numbers (RFC 1982), so they work across the 2106 wrap.
pub fn bogus_reason(msg: &[u8], now: u32) -> u16 {
    use wrendns_proto::{Section, ede, records, rtype};
    let Ok(it) = records(msg) else {
        return ede::DNSSEC_BOGUS;
    };
    let all: Vec<_> = it.flatten().collect();
    let has_answer = all.iter().any(|r| r.section == Section::Answer);
    let has_qtype_answer = all.iter().any(|r| {
        r.section == Section::Answer && r.rtype != rtype::RRSIG && r.rtype != rtype::CNAME
    });
    let qtype_is_cname = wrendns_proto::Header::parse(msg)
        .filter(|h| h.qdcount > 0)
        .and_then(|_| wrendns_proto::skip_name(msg, wrendns_proto::HEADER_LEN).ok())
        .and_then(|p| msg.get(p..p + 2))
        .is_some_and(|b| {
            let qt = u16::from_be_bytes([b[0], b[1]]);
            qt == rtype::CNAME || qt == rtype::ANY
        });
    let cname_only = has_answer && !has_qtype_answer && !qtype_is_cname;
    let sigs: Vec<(u32, u32)> = all
        .iter()
        .filter(|r| {
            let in_scope = if !has_answer {
                r.section == Section::Authority
            } else if cname_only {
                matches!(r.section, Section::Answer | Section::Authority)
            } else {
                r.section == Section::Answer
            };
            in_scope && r.rtype == rtype::RRSIG && r.rdlen >= 16
        })
        .map(|r| {
            let d = r.rdata(msg);
            let expiration = u32::from_be_bytes([d[8], d[9], d[10], d[11]]);
            let inception = u32::from_be_bytes([d[12], d[13], d[14], d[15]]);
            (expiration, inception)
        })
        .collect();
    // `a` is before `b` in serial-number order.
    let before = |a: u32, b: u32| a != b && b.wrapping_sub(a) < 0x8000_0000;
    if sigs.is_empty() {
        ede::RRSIGS_MISSING
    } else if sigs.iter().all(|&(exp, _)| before(exp, now)) {
        ede::SIGNATURE_EXPIRED
    } else if sigs.iter().all(|&(_, inc)| before(now, inc)) {
        ede::SIGNATURE_NOT_YET_VALID
    } else {
        ede::DNSSEC_BOGUS
    }
}

/// How many zone levels the unsigned-zone check looks at below the top-level domain.
const MAX_ZONE_LEVELS: usize = 6;
/// How long a proof that a zone is unsigned is trusted.
const INSECURE_FOR: Duration = Duration::from_mins(15);
/// Zones remembered as unsigned (the map is cleared beyond this).
const MAX_INSECURE_ZONES: usize = 4096;

/// The whole validation (lookup and proof) may take this many query budgets.
const VALIDATION_BUDGETS: u32 = 2;
/// The share of that the lookup itself may use (3/4): a lookup that loops (hickory repeating
/// NS and DS queries) is cut off in time for the proof to rescue it.
const LOOKUP_SHARE: (u32, u32) = (3 * VALIDATION_BUDGETS, 4);
/// Unsigned-zone proofs running at once; a burst of names that can't be validated must not
/// take every in-flight permit (`spec/02` §8.4). A proof that finds no slot is "not proven".
const MAX_PROOFS: usize = 8;
/// How long a name whose zone couldn't be proven unsigned isn't walked again.
const UNPROVEN_FOR: Duration = Duration::from_mins(1);
/// Names remembered as unproven (the map is cleared beyond this).
const MAX_UNPROVEN: usize = 4096;

/// Limits for the unsigned-zone proof: how many run at once, and which names recently failed
/// to be proven (the failure cost is per name: names that can't be proven aren't cached as
/// zones). Both only ever make the answer more conservative (bogus stays bogus).
#[derive(Debug)]
struct ProofGate {
    slots: tokio::sync::Semaphore,
    unproven: Mutex<HashMap<NameBuf, std::time::Instant>>,
}

impl Default for ProofGate {
    fn default() -> Self {
        Self {
            slots: tokio::sync::Semaphore::new(MAX_PROOFS),
            unproven: Mutex::new(HashMap::new()),
        }
    }
}

impl ProofGate {
    /// A slot to run a proof for `name`, or `None` when it failed within the last minute or
    /// every slot is busy.
    fn enter(&self, name: &NameBuf) -> Option<tokio::sync::SemaphorePermit<'_>> {
        let now = std::time::Instant::now();
        if self
            .unproven
            .lock()
            .get(name)
            .is_some_and(|until| *until > now)
        {
            return None;
        }
        self.slots.try_acquire().ok()
    }

    /// `name` couldn't be proven unsigned.
    fn failed(&self, name: &NameBuf) {
        let mut m = self.unproven.lock();
        if m.len() >= MAX_UNPROVEN {
            m.clear();
        }
        m.insert(*name, std::time::Instant::now() + UNPROVEN_FOR);
    }
}

/// What is left of `deadline`.
fn left(deadline: std::time::Instant) -> Duration {
    deadline.saturating_duration_since(std::time::Instant::now())
}

/// REQ: DNS-011 (fork #362) — the hickory name for a wire name, its labels taken byte for
/// byte (any octets are legal in a DNS label, RFC 2181 section 11). Fully qualified.
fn hickory_name(name: &NameBuf) -> Option<Name> {
    Name::from_labels(name.labels()).ok()
}

/// REQ: DNS-011 (fork #362) — the wire name for a hickory name (lowercased), byte for byte:
/// hickory's text form escapes with octal triples, which presentation format reads as decimal.
fn name_buf(name: &Name) -> Option<NameBuf> {
    let mut wire = Vec::with_capacity(name.len());
    for label in name {
        wire.push(u8::try_from(label.len()).ok()?);
        wire.extend_from_slice(label);
    }
    wire.push(0);
    let mut out = NameBuf::default();
    wrendns_proto::read_name_uncompressed(&wire, 0, &mut out).ok()?;
    Some(out)
}

/// The ancestors of `name` with at least two labels, shortest first, ending with `name`.
///
/// REQ: DNS-011 (fork #362 review) — the label suffixes of the wire name, so every candidate is
/// an ancestor: a label that holds a dot (`x\.evil.com`, two labels) stays one label, where
/// splitting its text on every dot named `evil.com`, a zone the name is not in.
fn zone_candidates(name: &NameBuf) -> Vec<NameBuf> {
    let wire = name.as_wire();
    // Where each label starts; the suffix from there is a complete wire name.
    let mut starts = Vec::new();
    let mut pos = 0;
    while let Some(&len) = wire.get(pos) {
        if len == 0 {
            break;
        }
        starts.push(pos);
        pos += 1 + usize::from(len);
    }
    let mut out: Vec<NameBuf> = starts
        .iter()
        .rev()
        .skip(1)
        .filter_map(|&at| {
            let mut n = NameBuf::default();
            wrendns_proto::read_name_uncompressed(wire, at, &mut n)
                .ok()
                .map(|_| n)
        })
        .collect();
    // A suffix that didn't read back (it can't happen for a valid name) would leave a gap: no
    // candidates at all rather than a partial walk.
    if out.len() + 1 != starts.len().max(1) {
        out.clear();
    }
    out
}

/// A verdict without bytes: the caller fetches the answer unvalidated.
fn insecure_unfetched() -> Validated {
    Validated {
        bytes: Vec::new(),
        verdict: Verdict::Insecure,
        ede: 0,
        upstream_id: 0,
        attempts: 0,
    }
}

impl Validator {
    /// REQ: DNS-011 (T9.16) — a denial the cached NSEC ranges already prove (RFC 8198).
    fn nsec_answer(
        &self,
        group_key: usize,
        name: &Name,
        q: &Question,
        client_do: bool,
        client_ad: bool,
    ) -> Option<Validated> {
        if !self.aggressive || q.qclass != 1 {
            return None;
        }
        let synth = self.nsec.lock().get(&group_key).and_then(|r| {
            r.synthesize(name, RecordType::from(q.qtype), std::time::Instant::now())
        })?;
        let bytes = synthesized(name, q.qtype, synth, client_do, client_ad)?;
        self.stats.synthesized.fetch_add(1, Ordering::Relaxed);
        Some(Validated {
            bytes,
            verdict: Verdict::Secure,
            ede: 0,
            upstream_id: 0,
            attempts: 0,
        })
    }

    /// REQ: DNS-011 (T10.9, ADR-098) — hickory judges some answers in unsigned zones bogus
    /// (CNAME chains such as www.netflix.com): whether every owner in the answer, and the
    /// question, is in a zone proven unsigned.
    async fn all_unsigned(
        &self,
        group: &Arc<Group>,
        handle: &DnssecDnsHandle<GroupHandle>,
        response: &Message,
        qkey: &NameBuf,
        budget: Duration,
        deadline: std::time::Instant,
    ) -> bool {
        let mut owners: Vec<NameBuf> = vec![*qkey];
        for r in &response.answers {
            if r.record_type() == RecordType::RRSIG {
                continue;
            }
            // An owner that has no wire form can't be proven unsigned: the answer stays bogus.
            let Some(o) = name_buf(&r.name) else {
                return false;
            };
            if !owners.contains(&o) {
                owners.push(o);
            }
            if let RData::CNAME(target) = &r.data {
                let Some(t) = name_buf(&target.0) else {
                    return false;
                };
                if !owners.contains(&t) {
                    owners.push(t);
                }
            }
        }
        for o in &owners {
            if !self
                .proven_insecure(group, handle, o, budget, deadline)
                .await
            {
                return false;
            }
        }
        true
    }

    /// REQ: DNS-011 (T10.9) — `name` is in a zone already proven unsigned.
    fn known_insecure(&self, name: &NameBuf) -> bool {
        let now = std::time::Instant::now();
        let zones = self.insecure.lock();
        zone_candidates(name)
            .iter()
            .any(|z| zones.get(z).is_some_and(|until| *until > now))
    }

    /// REQ: DNS-011 (T10.9, ADR-098) — whether `name` is in an unsigned zone, proven the way a
    /// resolver proves it: walking down from the top, the first zone apex whose DS the parent
    /// validly denies (secure NSEC, or NSEC3 opt-out, which validates as insecure) is unsigned,
    /// and so is everything below it. Whether a name is an apex (it has its own SOA) comes from
    /// an ordinary query; that's safe because the DS denial is what's trusted, and a signed
    /// zone's DS can't be denied validly. Anything that can't be proven: `false`.
    ///
    /// REQ: NFR-004 (review 03-05) — bounded by `deadline` (what is left of the validation's
    /// two query budgets, not a fresh budget per step), by a handful of concurrent proofs,
    /// and by a minute's memory of names that couldn't be proven.
    async fn proven_insecure(
        &self,
        group: &Arc<Group>,
        handle: &DnssecDnsHandle<GroupHandle>,
        name: &NameBuf,
        budget: Duration,
        deadline: std::time::Instant,
    ) -> bool {
        if self.known_insecure(name) {
            return true;
        }
        let Some(_slot) = self.proofs.enter(name) else {
            tracing::debug!(name = %name.display(), "DNSSEC: unsigned-zone proof skipped: recently failed, or too many running");
            return false;
        };
        let proven = tokio::time::timeout(
            left(deadline),
            self.walk_zones(group, handle, name, budget, deadline),
        )
        .await
        .unwrap_or(false);
        if !proven {
            self.proofs.failed(name);
        }
        proven
    }

    /// The proof itself: the zone candidates from the top, each step limited to what the
    /// deadline leaves.
    async fn walk_zones(
        &self,
        group: &Arc<Group>,
        handle: &DnssecDnsHandle<GroupHandle>,
        name: &NameBuf,
        budget: Duration,
        deadline: std::time::Instant,
    ) -> bool {
        let plain = GroupHandle {
            group: Arc::clone(group),
            budget,
            last: Arc::new(Mutex::new((0, 0))),
            prover: None,
        };
        for zone in zone_candidates(name).into_iter().take(MAX_ZONE_LEVELS) {
            // REQ: DNS-011 (fork #362) — label by label, never parsed from text.
            let Some(apex) = hickory_name(&zone) else {
                return false;
            };
            let step = budget.min(left(deadline));
            if step.is_zero() {
                return false;
            }
            if !is_apex(&plain, &apex, step).await {
                tracing::debug!(zone = %zone.display(), "DNSSEC: unsigned-zone proof: not an apex");
                continue;
            }
            let ds = ds_signed(handle, &apex, budget.min(left(deadline))).await;
            tracing::debug!(zone = %zone.display(), ?ds, "DNSSEC: unsigned-zone proof: DS");
            match ds {
                Some(true) => {}
                Some(false) => {
                    let mut zones = self.insecure.lock();
                    if zones.len() >= MAX_INSECURE_ZONES {
                        zones.clear();
                    }
                    zones.insert(zone, std::time::Instant::now() + INSECURE_FOR);
                    return true;
                }
                None => return false,
            }
        }
        false
    }
}

fn request(name: &Name, rtype: RecordType) -> DnsRequest {
    let mut opts = DnsRequestOptions::default();
    opts.use_edns = true;
    DnsRequest::from_query(Query::query(name.clone(), rtype), opts)
}

/// `apex` has its own SOA (an unvalidated query).
async fn is_apex(plain: &GroupHandle, apex: &Name, budget: Duration) -> bool {
    let mut s = plain.send(request(apex, RecordType::SOA));
    match tokio::time::timeout(budget, s.next()).await {
        Ok(Some(Ok(r))) => {
            tracing::debug!(%apex, answers = ?r.answers.iter().map(|a| (a.name.to_ascii(), a.record_type())).collect::<Vec<_>>(), rcode = ?r.metadata.response_code, "DNSSEC: unsigned-zone proof: SOA response");
            r.answers
                .iter()
                .any(|a| a.record_type() == RecordType::SOA && a.name == *apex)
        }
        other => {
            tracing::debug!(%apex, ?other, "DNSSEC: unsigned-zone proof: no SOA answer");
            false
        }
    }
}

/// The validated DS answer for `apex`: `Some(true)` signed, `Some(false)` validly denied
/// (unsigned), `None` unknown.
async fn ds_signed(
    handle: &DnssecDnsHandle<GroupHandle>,
    apex: &Name,
    budget: Duration,
) -> Option<bool> {
    let mut s = handle.send(request(apex, RecordType::DS));
    let r = match tokio::time::timeout(budget, s.next()).await {
        Ok(Some(Ok(r))) => r,
        // REQ: DNS-011 (fork #346 review) — hickory returns a negative answer whose proof isn't
        // secure as an error carrying the proof, and never one that is (`!is_secure()` is the
        // condition). In hickory 0.26.4 an `Insecure` proof here comes from one place only:
        // NSEC3 records hashed with more iterations than the soft limit (`verify_nsec3`; an
        // opt-out DS denial is a secure NODATA, judged below). RFC 9276 §3.2 lets a validator
        // answer *that response* insecure; it doesn't prove the delegation unsigned (§6: a
        // denial nobody checked proves nothing). Taken as a proof, a signed zone hashing with
        // 51 to 500 iterations would let a forged SOA probe plus its genuine DS NODATA make
        // the whole zone unsigned for `INSECURE_FOR`. So no denial in an error proves anything.
        Ok(Some(Err(NetError::Dns(hickory_net::DnsError::Nsec {
            proof, response, ..
        })))) => {
            tracing::debug!(%apex, ?proof, iterations = nsec3_max_iterations(&response), "DNSSEC: unsigned-zone proof: DS denial not secure, no proof");
            return None;
        }
        other => {
            tracing::debug!(%apex, ?other, "DNSSEC: unsigned-zone proof: no DS answer");
            return None;
        }
    };
    tracing::debug!(%apex, verdict = ?verdict(&r), answers = r.answers.len(), "DNSSEC: unsigned-zone proof: DS response");
    let has_ds = r.answers.iter().any(|a| a.record_type() == RecordType::DS);
    let other = r
        .answers
        .iter()
        .any(|a| !matches!(a.record_type(), RecordType::DS | RecordType::RRSIG));
    // REQ: DNS-011 (ADR-098) — a secure denial of DS proves an unsigned delegation only when
    // the record that denies it also shows a zone cut: NS present, SOA and DS absent (RFC 4035
    // §5.2, RFC 5155 §8.9; what hickory's own insecure-delegation check asks for). Every name
    // inside a signed zone has a secure DS denial too, and whether `apex` has an SOA came from
    // an unvalidated answer, so the denial alone let a spoofed answer pass as insecure.
    let cut = r
        .authorities
        .iter()
        .any(|a| a.proof == Proof::Secure && denies_ds_at_cut(a, apex));
    // REQ: DNS-011 (fork #346) — or the parent denies it with NSEC3 opt-out (hickory 0.26.4
    // returns that as a secure NODATA): an unsigned delegation too, RFC 5155 §8.9.
    let opt_out = !cut && opt_out_denies_ds(&r.authorities, apex);
    match (has_ds, other, verdict(&r)) {
        (true, _, Verdict::Secure) => Some(true),
        (false, false, Verdict::Secure) if cut || opt_out => Some(false),
        (false, false, Verdict::Insecure) => Some(false),
        _ => None,
    }
}

/// REQ: DNS-011 (ADR-098) — `rec` is an NSEC or NSEC3 that denies a DS at `apex` and shows it
/// as a zone cut (NS, no SOA, no DS). An NSEC3 is matched by hashing `apex` the way its owner
/// was hashed.
fn denies_ds_at_cut(rec: &Record, apex: &Name) -> bool {
    let cut = |types: &RecordTypeSet| {
        types.contains(RecordType::NS)
            && !types.contains(RecordType::SOA)
            && !types.contains(RecordType::DS)
    };
    match &rec.data {
        RData::DNSSEC(DNSSECRData::NSEC(n)) => rec.name == *apex && cut(n.type_set()),
        RData::DNSSEC(DNSSECRData::NSEC3(n)) => {
            cut(n.type_set())
                && n.hash_algorithm()
                    .hash(n.salt(), apex, n.iterations())
                    .is_ok_and(|h| {
                        rec.name.iter().next().is_some_and(|label| {
                            label.eq_ignore_ascii_case(base32hex(h.as_ref()).as_bytes())
                        })
                    })
        }
        _ => false,
    }
}

/// REQ: DNS-011 (fork #346) — the parent zone denies a DS at `apex` with NSEC3 opt-out (RFC 5155
/// §8.9 and §6, RFC 6840 §4.4): no NSEC3 record matches `apex`, one matches its closest encloser
/// (RFC 5155 §8.3), and the one that covers the next closer name has the opt-out flag. Opt-out
/// spans only ever hold unsigned delegations (a delegation with a DS has its own NSEC3 record, so
/// no span can cover it), so this proves `apex`, if it is a zone at all, unsigned.
///
/// Fail closed, every condition required:
/// - every NSEC3 record in `authorities` is validated (`Proof::Secure`), signed by one zone and
///   owned in it, and that zone is a proper ancestor of `apex` (the parent side of the cut);
/// - all of them share one hash algorithm, salt and iteration count, at most
///   [`NSEC3_SOFT_LIMIT`] iterations (RFC 9276 §3.2: above it a denial proves nothing);
/// - no record matches `apex` (a matching record is judged by [`denies_ds_at_cut`]: with the DS
///   bit set it is a signed delegation, never opt-out);
/// - the closest encloser's record has no DNAME, and no NS without SOA (it is not itself a
///   delegation above `apex`, RFC 5155 §8.3);
/// - the covering record's span holds the next closer name's hash and has the opt-out flag.
///
/// The caller also requires that the response holds no DS record.
fn opt_out_denies_ds(authorities: &[Record], apex: &Name) -> bool {
    let nsec3s: Vec<(&Record, &hickory_net::proto::dnssec::rdata::NSEC3)> = authorities
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => Some((r, n)),
            _ => None,
        })
        .collect();
    let Some(&(first, params)) = nsec3s.first() else {
        return false;
    };
    let zone = first.name.base_name();
    // The parent side: a proper ancestor of `apex`.
    if !zone.zone_of(apex) || zone == *apex {
        return false;
    }
    let signed_by_zone = |owner: &Name| {
        let sigs: Vec<&Name> = authorities
            .iter()
            .filter(|r| r.name == *owner)
            .filter_map(|r| match &r.data {
                RData::DNSSEC(DNSSECRData::RRSIG(sig))
                    if sig.input().type_covered == RecordType::NSEC3 =>
                {
                    Some(&sig.input().signer_name)
                }
                _ => None,
            })
            .collect();
        !sigs.is_empty() && sigs.iter().all(|s| **s == zone)
    };
    let same_params = |n: &hickory_net::proto::dnssec::rdata::NSEC3| {
        n.hash_algorithm() == params.hash_algorithm()
            && n.salt() == params.salt()
            && n.iterations() == params.iterations()
    };
    if params.iterations() > NSEC3_SOFT_LIMIT
        || !nsec3s.iter().all(|(r, n)| {
            r.proof == Proof::Secure
                && r.name.base_name() == zone
                && signed_by_zone(&r.name)
                && same_params(n)
        })
    {
        return false;
    }
    // Owner labels, next hashed owners and hashes, in base32hex: one length for one algorithm,
    // and the alphabet sorts like the bytes it encodes, so they compare as strings.
    let records: Vec<(String, String, &hickory_net::proto::dnssec::rdata::NSEC3)> = nsec3s
        .iter()
        .filter_map(|(r, n)| {
            let owner = r.name.iter().next()?;
            let owner = std::str::from_utf8(owner).ok()?.to_ascii_lowercase();
            Some((owner, base32hex(n.next_hashed_owner_name()), *n))
        })
        .collect();
    if records.len() != nsec3s.len() {
        return false;
    }
    let hash = |name: &Name| {
        params
            .hash_algorithm()
            .hash(params.salt(), name, params.iterations())
            .ok()
            .map(|h| base32hex(h.as_ref()))
    };
    let matching = |name: &Name| -> Option<Option<&hickory_net::proto::dnssec::rdata::NSEC3>> {
        let h = hash(name)?;
        Some(records.iter().find(|(o, _, _)| *o == h).map(|(_, _, n)| *n))
    };
    // No record for `apex` itself.
    match matching(apex) {
        Some(None) => {}
        _ => return false,
    }
    // The closest encloser: the nearest ancestor of `apex`, in the zone, with a matching record.
    let mut ce = apex.base_name();
    let ce_record = loop {
        if !zone.zone_of(&ce) {
            return false;
        }
        match matching(&ce) {
            Some(Some(n)) => break n,
            Some(None) if ce != zone => ce = ce.base_name(),
            _ => return false,
        }
    };
    let types = ce_record.type_set();
    if types.contains(RecordType::DNAME)
        || (types.contains(RecordType::NS) && !types.contains(RecordType::SOA))
    {
        return false;
    }
    // The next closer name: one label below the closest encloser, toward `apex`.
    let next_closer = apex.trim_to(usize::from(ce.num_labels()) + 1);
    let Some(h) = hash(&next_closer) else {
        return false;
    };
    records
        .iter()
        .any(|(owner, next, n)| n.opt_out() && span_covers(owner, next, &h))
}

/// The NSEC3 span from `owner` to `next` (base32hex, one length) holds `h`, strictly.
fn span_covers(owner: &str, next: &str, h: &str) -> bool {
    if owner.len() != h.len() || next.len() != h.len() {
        return false;
    }
    match owner.cmp(next) {
        std::cmp::Ordering::Less => owner < h && h < next,
        // The last record of the chain: its span wraps around to the first.
        std::cmp::Ordering::Greater => h > owner || h < next,
        // A chain of one record covers every other hash.
        std::cmp::Ordering::Equal => h != owner,
    }
}

/// Base32 with the extended hex alphabet, no padding (RFC 4648 §7): NSEC3 owner labels.
fn base32hex(data: &[u8]) -> String {
    const T: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut block = [0u8; 8];
        block[3..3 + chunk.len()].copy_from_slice(chunk);
        let v = u64::from_be_bytes(block);
        for i in 0..(chunk.len() * 8).div_ceil(5) {
            let idx = usize::try_from((v >> (35 - 5 * i)) & 31).unwrap_or(0);
            out.push(char::from(T[idx]));
        }
    }
    out
}

/// REQ: DNS-902 (RFC 9276 §3.2) — a negative answer whose NSEC3 records hash with more
/// iterations than [`NSEC3_SOFT_LIMIT`] (and not more than the hard limit, which is bogus).
fn nsec3_over_soft_limit(response: &DnsResponse) -> bool {
    (NSEC3_SOFT_LIMIT + 1..=NSEC3_HARD_LIMIT).contains(&nsec3_max_iterations(response))
}

/// REQ: DNS-902 — the most iterations any NSEC3 record in the authority section hashes with
/// (0 when there is none).
fn nsec3_max_iterations(response: &DnsResponse) -> u16 {
    response
        .authorities
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => Some(n.iterations()),
            _ => None,
        })
        .max()
        .unwrap_or(0)
}

/// REQ: DNS-011 (ADR-098) — what a validation error says about the answer. Hitting the
/// validator's depth limit (hickory's default 26; raising it overflowed a runtime thread's
/// stack in testing) means the proof couldn't be finished, not that a signature failed:
/// indeterminate, served without AD in both modes. Seen with `prod.ftl.netflix.com`, where
/// hickory 0.26 repeats NS and DS lookups for the same name until the limit. Anything else
/// is bogus.
pub(crate) fn error_verdict(e: &NetError) -> Verdict {
    match e {
        NetError::Message(m) if m.contains("max validation depth") => Verdict::Indeterminate,
        _ => Verdict::Bogus,
    }
}

/// REQ: DNS-011, DNS-013 (review 03-06) — the upstream group gave no answer (as opposed to
/// something the validator found wrong with the answers it got). Carried inside an I/O error so
/// the validator's `NetError` can be told apart by type, not by what its message happens to
/// start with.
#[derive(Debug)]
struct UpstreamFailure(String);

impl std::fmt::Display for UpstreamFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "upstream: {}", self.0)
    }
}

impl std::error::Error for UpstreamFailure {}

fn upstream_failure(e: impl std::fmt::Display) -> NetError {
    NetError::Io(Arc::new(std::io::Error::other(UpstreamFailure(
        e.to_string(),
    ))))
}

fn is_transport(e: &NetError) -> bool {
    match e {
        NetError::Timeout => true,
        NetError::Io(io) => matches!(io.get_ref(), Some(inner) if inner.is::<UpstreamFailure>()),
        _ => false,
    }
}

/// The weakest proof among the records that answer the question.
fn verdict(m: &Message) -> Verdict {
    fn data_only(rs: &[Record]) -> Vec<&Record> {
        let non_sig: Vec<&Record> = rs
            .iter()
            .filter(|r| r.record_type() != RecordType::RRSIG)
            .collect();
        if non_sig.is_empty() {
            rs.iter().collect()
        } else {
            non_sig
        }
    }
    let cname_only = !m.answers.is_empty()
        && m.queries.first().is_some_and(|q| {
            matches!(
                follow_cname_chain(q, &m.answers, false),
                CnameChain::Followed {
                    has_qtype_at_target: false,
                    ..
                }
            )
        });
    let records: Vec<&Record> = if m.answers.is_empty() {
        data_only(&m.authorities)
    } else if cname_only {
        // REQ: DNS-011 (#400) — a CNAME-only answer also depends on the authority section's
        // negative proof (or lack of one) for the canonical target.
        let mut both = data_only(&m.answers);
        both.extend(data_only(&m.authorities));
        both
    } else {
        data_only(&m.answers)
    };
    if records.is_empty() {
        // An empty NOERROR/NXDOMAIN with nothing to prove anything: can't be secure.
        return if m.metadata.response_code == ResponseCode::ServFail {
            Verdict::Indeterminate
        } else {
            Verdict::Insecure
        };
    }
    let mut worst = Verdict::Secure;
    for r in records {
        let v = match r.proof {
            Proof::Secure => Verdict::Secure,
            Proof::Insecure => Verdict::Insecure,
            Proof::Bogus => Verdict::Bogus,
            Proof::Indeterminate => Verdict::Indeterminate,
        };
        worst = match (worst, v) {
            (Verdict::Bogus, _) | (_, Verdict::Bogus) => Verdict::Bogus,
            (Verdict::Indeterminate, _) | (_, Verdict::Indeterminate) => Verdict::Indeterminate,
            (Verdict::Insecure, _) | (_, Verdict::Insecure) => Verdict::Insecure,
            _ => Verdict::Secure,
        };
    }
    worst
}

/// REQ: DNS-011 (#400) — maximum CNAME chain length followed when validating a target denial.
const MAX_CNAME_HOPS: usize = 16;

/// Outcome of walking a CNAME chain in an answer section.
enum CnameChain {
    /// The query asked for CNAME/ANY, or no CNAME matches the question name.
    NotCname,
    /// Loop, too many hops, conflicting targets, wildcard-expanded CNAME, or invalid proof.
    Invalid,
    /// Valid CNAME chain ending at `target` (always distinct from the question name).
    Followed {
        target: Name,
        has_qtype_at_target: bool,
    },
}

/// Follows a CNAME chain from `query.name()` in `answers`. When `require_valid_proof` is set,
/// fails closed on `Bogus`/`Indeterminate` CNAME records and wildcard-expanded CNAMEs.
fn follow_cname_chain(query: &Query, answers: &[Record], require_valid_proof: bool) -> CnameChain {
    let qtype = query.query_type();
    if matches!(qtype, RecordType::CNAME | RecordType::ANY) {
        return CnameChain::NotCname;
    }
    let mut cur = query.name().clone();
    let mut visited = vec![cur.clone()];
    let mut hops = 0usize;
    loop {
        let cnames: Vec<&Record> = answers
            .iter()
            .filter(|r| r.record_type() == RecordType::CNAME && r.name == cur)
            .collect();
        if cnames.is_empty() {
            break;
        }
        if hops >= MAX_CNAME_HOPS {
            return CnameChain::Invalid;
        }
        let mut next: Option<Name> = None;
        for r in cnames {
            if require_valid_proof && !matches!(r.proof, Proof::Secure | Proof::Insecure) {
                return CnameChain::Invalid;
            }
            if require_valid_proof
                && r.proof == Proof::Secure
                && is_wildcard_signed(answers, &cur, RecordType::CNAME)
            {
                return CnameChain::Invalid;
            }
            let RData::CNAME(c) = &r.data else {
                return CnameChain::Invalid;
            };
            match &next {
                None => next = Some(c.0.clone()),
                Some(prev) if *prev == c.0 => {}
                Some(_) => return CnameChain::Invalid,
            }
        }
        let Some(next) = next else {
            break;
        };
        if visited.contains(&next) {
            return CnameChain::Invalid;
        }
        visited.push(next.clone());
        cur = next;
        hops += 1;
    }
    if hops == 0 {
        return CnameChain::NotCname;
    }
    let has_qtype_at_target = answers
        .iter()
        .any(|r| r.name == cur && r.record_type() == qtype);
    CnameChain::Followed {
        target: cur,
        has_qtype_at_target,
    }
}

/// Whether a verified RRSIG in `section` covering `rrtype` at `owner` came from a wildcard.
fn is_wildcard_signed(section: &[Record], owner: &Name, rrtype: RecordType) -> bool {
    section.iter().any(|r| {
        r.name == *owner
            && r.proof == Proof::Secure
            && matches!(
                &r.data,
                RData::DNSSEC(DNSSECRData::RRSIG(sig))
                    if sig.input().type_covered == rrtype
                        && sig.input().num_labels < owner.num_labels()
            )
    })
}

/// Outcome of verifying a negative proof at a CNAME target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DenialOutcome {
    Secure,
    InsecureOverLimit,
    Bogus,
}

/// REQ: DNS-011 (#400) — attempts to verify the authority proof for a CNAME chain's target
/// after `hickory-net` 0.26.4 rejected it by checking the original qname.
fn rescue_cname_denial(query: &Query, response: &DnsResponse) -> Option<DenialOutcome> {
    match follow_cname_chain(query, &response.answers, true) {
        CnameChain::Followed {
            target,
            has_qtype_at_target: false,
        } => Some(verify_cname_target_denial(
            &target,
            query.query_type(),
            response.metadata.response_code,
            &response.authorities,
        )),
        _ => None,
    }
}

/// Verifies an authenticated NSEC or NSEC3 denial proof for `(target, qtype, rcode)` from
/// cryptographically verified authority records (RFC 4035 §3.1.3/§5.4, RFC 5155 §8.4–§8.7,
/// RFC 6840 §4.1, RFC 9276 §3.2).
fn verify_cname_target_denial(
    target: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    authorities: &[Record],
) -> DenialOutcome {
    if !matches!(rcode, ResponseCode::NoError | ResponseCode::NXDomain) {
        return DenialOutcome::Bogus;
    }
    let mut soa_name: Option<Name> = None;
    for r in authorities {
        if r.record_type() == RecordType::SOA {
            if r.proof != Proof::Secure || !r.name.zone_of(target) {
                return DenialOutcome::Bogus;
            }
            match &soa_name {
                None => soa_name = Some(r.name.clone()),
                Some(prev) if *prev == r.name => {}
                Some(_) => return DenialOutcome::Bogus,
            }
        }
    }
    let Some(zone) = soa_name else {
        return DenialOutcome::Bogus;
    };
    let mut nsecs: Vec<(&Name, &NSEC)> = Vec::new();
    let mut hashed_denials: Vec<(&Record, &NSEC3)> = Vec::new();
    for r in authorities {
        match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC(n)) => {
                if r.proof != Proof::Secure {
                    return DenialOutcome::Bogus;
                }
                nsecs.push((&r.name, n));
            }
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => {
                if r.proof != Proof::Secure {
                    return DenialOutcome::Bogus;
                }
                hashed_denials.push((r, n));
            }
            _ => {}
        }
    }
    match (!nsecs.is_empty(), !hashed_denials.is_empty()) {
        (true, false) => {
            if verify_nsec_target(target, qtype, rcode, &zone, authorities, &nsecs) {
                DenialOutcome::Secure
            } else {
                DenialOutcome::Bogus
            }
        }
        (false, true) => {
            verify_nsec3_target(target, qtype, rcode, &zone, authorities, &hashed_denials)
        }
        _ => DenialOutcome::Bogus,
    }
}

/// Checks that `owner` has at least one `Proof::Secure` RRSIG for `covered` signed by `zone`
/// (and no `Proof::Secure` RRSIG for `covered` from a different signer).
fn has_secure_zone_sig(
    authorities: &[Record],
    owner: &Name,
    covered: RecordType,
    zone: &Name,
) -> bool {
    let mut found = false;
    for r in authorities {
        if r.name != *owner || r.proof != Proof::Secure {
            continue;
        }
        if let RData::DNSSEC(DNSSECRData::RRSIG(sig)) = &r.data
            && sig.input().type_covered == covered
        {
            if sig.input().signer_name != *zone {
                return false;
            }
            found = true;
        }
    }
    found
}

fn nsec_is_delegation(n: &NSEC) -> bool {
    let types = n.type_set();
    types.contains(RecordType::NS) && !types.contains(RecordType::SOA)
}

fn nsec_denies_type(n: &NSEC, qtype: RecordType) -> bool {
    let types = n.type_set();
    if types.contains(qtype) || types.contains(RecordType::CNAME) {
        return false;
    }
    if qtype == RecordType::DS {
        !types.contains(RecordType::SOA)
    } else {
        !nsec_is_delegation(n)
    }
}

fn nsec_covers(owner: &Name, n: &NSEC, zone: &Name, q: &Name) -> bool {
    if !zone.zone_of(owner) || !zone.zone_of(q) {
        return false;
    }
    // A delegation NSEC must not cover names below the zone cut.
    if nsec_is_delegation(n) && owner != zone && owner.zone_of(q) && owner != q {
        return false;
    }
    let owner_l = owner.to_lowercase();
    let next_l = n.next_domain_name().to_lowercase();
    let q_l = q.to_lowercase();
    let zone_l = zone.to_lowercase();
    match owner_l.cmp(&next_l) {
        std::cmp::Ordering::Equal => owner_l == zone_l && q_l != zone_l,
        std::cmp::Ordering::Less => q_l > owner_l && q_l < next_l,
        std::cmp::Ordering::Greater => next_l == zone_l && (q_l > owner_l || q_l < next_l),
    }
}

fn nsec_proves_ent(n: &NSEC, zone: &Name, q: &Name) -> bool {
    let next = n.next_domain_name();
    next != zone && q.zone_of(next)
}

fn common_ancestor(a: &Name, b: &Name) -> Name {
    let mut n = usize::from(a.num_labels().min(b.num_labels()));
    while n > 0 && a.trim_to(n) != b.trim_to(n) {
        n -= 1;
    }
    a.trim_to(n)
}

fn verify_nsec_target(
    target: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    zone: &Name,
    authorities: &[Record],
    nsecs: &[(&Name, &NSEC)],
) -> bool {
    if !nsecs.iter().all(|(owner, _)| {
        zone.zone_of(owner) && has_secure_zone_sig(authorities, owner, RecordType::NSEC, zone)
    }) {
        return false;
    }
    if let Some((_, n)) = nsecs.iter().find(|(owner, _)| **owner == *target) {
        return rcode == ResponseCode::NoError && nsec_denies_type(n, qtype);
    }
    let Some((cover_owner, cover_n)) = nsecs
        .iter()
        .copied()
        .find(|(owner, n)| nsec_covers(owner, n, zone, target))
    else {
        return false;
    };
    let is_ent = nsec_proves_ent(cover_n, zone, target);
    if rcode == ResponseCode::NoError {
        if is_ent {
            return true;
        }
        // Wildcard NODATA: find the closest encloser with a matching `*.ce` NSEC.
        let mut ce = target.base_name();
        while zone.zone_of(&ce) {
            if let Ok(wild) = ce.prepend_label("*")
                && let Some((_, wn)) = nsecs.iter().find(|(owner, _)| **owner == wild)
            {
                let ce_nonexistent = nsecs
                    .iter()
                    .any(|(o, n)| nsec_covers(o, n, zone, &ce) && !nsec_proves_ent(n, zone, &ce));
                return !ce_nonexistent && nsec_denies_type(wn, qtype);
            }
            if ce == *zone {
                break;
            }
            ce = ce.base_name();
        }
        return false;
    }
    // NXDOMAIN: target must not be an ENT, and `*.ce` must be covered.
    if is_ent {
        return false;
    }
    let c1 = common_ancestor(target, cover_owner);
    let c2 = common_ancestor(target, cover_n.next_domain_name());
    let mut ce = if c1.num_labels() >= c2.num_labels() {
        c1
    } else {
        c2
    };
    if !zone.zone_of(&ce) {
        ce = zone.clone();
    }
    let Ok(wild) = ce.prepend_label("*") else {
        return false;
    };
    nsecs
        .iter()
        .any(|(owner, n)| nsec_covers(owner, n, zone, &wild) && !nsec_proves_ent(n, zone, &wild))
}

fn verify_nsec3_target(
    target: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    zone: &Name,
    authorities: &[Record],
    nsec3s: &[(&Record, &NSEC3)],
) -> DenialOutcome {
    let Some(&(_, params)) = nsec3s.first() else {
        return DenialOutcome::Bogus;
    };
    if params.iterations() > NSEC3_HARD_LIMIT {
        return DenialOutcome::Bogus;
    }
    if params.hash_algorithm() != Nsec3HashAlgorithm::SHA1 || !zone.zone_of(target) {
        return DenialOutcome::Bogus;
    }
    let same_params = |n: &NSEC3| {
        n.hash_algorithm() == params.hash_algorithm()
            && n.salt() == params.salt()
            && n.iterations() == params.iterations()
    };
    if !nsec3s.iter().all(|(r, n)| {
        r.name.base_name() == *zone
            && has_secure_zone_sig(authorities, &r.name, RecordType::NSEC3, zone)
            && same_params(n)
    }) {
        return DenialOutcome::Bogus;
    }
    if params.iterations() > NSEC3_SOFT_LIMIT {
        return DenialOutcome::InsecureOverLimit;
    }
    let records: Vec<(String, String, &NSEC3)> = nsec3s
        .iter()
        .filter_map(|(r, n)| {
            let owner = r.name.iter().next()?;
            let owner = std::str::from_utf8(owner).ok()?.to_ascii_lowercase();
            Some((owner, base32hex(n.next_hashed_owner_name()), *n))
        })
        .collect();
    if records.len() != nsec3s.len() {
        return DenialOutcome::Bogus;
    }
    let hash = |name: &Name| {
        params
            .hash_algorithm()
            .hash(params.salt(), name, params.iterations())
            .ok()
            .map(|h| base32hex(h.as_ref()))
    };
    let matching = |name: &Name| -> Option<Option<&NSEC3>> {
        let h = hash(name)?;
        Some(records.iter().find(|(o, _, _)| *o == h).map(|(_, _, n)| *n))
    };
    let covering = |name: &Name| -> Option<&NSEC3> {
        let h = hash(name)?;
        records
            .iter()
            .find(|(owner, next, _)| span_covers(owner, next, &h))
            .map(|(_, _, n)| *n)
    };
    let denies_type = |n: &NSEC3| {
        let types = n.type_set();
        if types.contains(qtype) || types.contains(RecordType::CNAME) {
            return false;
        }
        if qtype == RecordType::DS {
            !types.contains(RecordType::SOA)
        } else {
            !types.contains(RecordType::NS) || types.contains(RecordType::SOA)
        }
    };
    let ok = match matching(target) {
        Some(Some(n)) => rcode == ResponseCode::NoError && denies_type(n),
        Some(None) => verify_nsec3_closest_encloser(
            target,
            qtype,
            rcode,
            zone,
            matching,
            covering,
            denies_type,
        ),
        None => false,
    };
    if ok {
        DenialOutcome::Secure
    } else {
        DenialOutcome::Bogus
    }
}

fn verify_nsec3_closest_encloser<'a>(
    target: &Name,
    qtype: RecordType,
    rcode: ResponseCode,
    zone: &Name,
    matching: impl Fn(&Name) -> Option<Option<&'a NSEC3>>,
    covering: impl Fn(&Name) -> Option<&'a NSEC3>,
    denies_type: impl Fn(&NSEC3) -> bool,
) -> bool {
    let mut ce = target.base_name();
    let ce_record = loop {
        if !zone.zone_of(&ce) {
            return false;
        }
        match matching(&ce) {
            Some(Some(n)) => break n,
            Some(None) if ce != *zone => ce = ce.base_name(),
            _ => return false,
        }
    };
    let types = ce_record.type_set();
    if types.contains(RecordType::DNAME)
        || (types.contains(RecordType::NS) && !types.contains(RecordType::SOA))
    {
        return false;
    }
    let next_closer = target.trim_to(usize::from(ce.num_labels()) + 1);
    let Some(nc_cover) = covering(&next_closer) else {
        return false;
    };
    let Ok(wildcard) = ce.prepend_label("*") else {
        return false;
    };
    if rcode == ResponseCode::NoError {
        if qtype == RecordType::DS && nc_cover.opt_out() {
            return true;
        }
        matches!(matching(&wildcard), Some(Some(wn)) if denies_type(wn))
    } else {
        covering(&wildcard).is_some()
    }
}

/// REQ: DNS-011 (T9.16) — the response for a denial proven by cached ranges: NXDOMAIN or
/// NODATA, the SOA and NSEC records (with signatures for DO clients), AD as for any secure
/// answer.
fn synthesized(
    name: &Name,
    qtype: u16,
    s: crate::nsec::Synth,
    client_do: bool,
    client_ad: bool,
) -> Option<Vec<u8>> {
    let mut m = Message::response(0, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.metadata.recursion_available = true;
    m.metadata.response_code = match s.denial {
        crate::nsec::Denial::NxDomain => ResponseCode::NXDomain,
        crate::nsec::Denial::NoData => ResponseCode::NoError,
    };
    m.add_query(Query::query(name.clone(), RecordType::from(qtype)));
    m.add_authorities(s.authorities);
    if !client_do {
        strip_dnssec(&mut m, qtype);
    }
    m.metadata.authentic_data = client_do || client_ad;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    edns.set_dnssec_ok(client_do);
    m.set_edns(edns);
    m.to_vec().ok()
}

/// Removes RRSIG, NSEC, and NSEC3 records a client didn't ask for (it sent no DO bit).
fn strip_dnssec(m: &mut Message, qtype: u16) {
    let dnssec = |t: RecordType| {
        matches!(t, RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3)
            && u16::from(t) != qtype
    };
    m.answers.retain(|r| !dnssec(r.record_type()));
    m.authorities.retain(|r| !dnssec(r.record_type()));
    m.additionals.retain(|r| !dnssec(r.record_type()));
}

/// The answer an upstream group gave, before validation existed (for callers that need the
/// unvalidated path's shape).
pub fn unvalidated(a: Answer) -> Validated {
    Validated {
        bytes: a.bytes,
        verdict: Verdict::Indeterminate,
        ede: 0,
        upstream_id: a.upstream_id,
        attempts: a.attempts,
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    /// REQ: DNS-011, DNS-013 (review 03-06) — an error is an upstream failure by its type: the
    /// marker the handle puts on it (also through a clone), a timeout; not a validation error
    /// whose message begins `upstream:`, and not some other I/O error.
    #[test]
    fn dns_011_transport_errors_are_told_apart_by_type() {
        let marked = upstream_failure("all upstreams failed");
        assert!(is_transport(&marked));
        assert!(is_transport(&marked.clone()), "clones keep the marker");
        assert!(is_transport(&NetError::Timeout));
        assert!(
            marked
                .to_string()
                .contains("upstream: all upstreams failed")
        );
        let lookalike = NetError::from("upstream: but this is a validation message".to_owned());
        assert!(!is_transport(&lookalike), "a message is not a marker");
        let other_io = NetError::Io(Arc::new(std::io::Error::other("connection reset")));
        assert!(!is_transport(&other_io));
    }

    fn nb(text: &str) -> NameBuf {
        NameBuf::from_presentation(text).unwrap()
    }

    /// The zone candidates of `text`, in presentation form.
    fn candidates(text: &str) -> Vec<String> {
        zone_candidates(&nb(text))
            .iter()
            .map(|z| z.display().to_string())
            .collect()
    }

    /// REQ: DNS-011 (fork #362) — names go to and from hickory by their label bytes: a leading
    /// hyphen, a byte outside hostname syntax or a label holding a dot survives both ways, label
    /// for label.
    #[test]
    fn dns_011_names_convert_byte_for_byte() {
        for text in [
            "-abc123.multi.uribl.com",
            "-x.dwl.dnswl.org",
            "x\\032y.example",
            "x\\.evil.com",
            "a\\.b\\.c.d",
            "\\..com",
            ".",
        ] {
            let wire = nb(text);
            let name = hickory_name(&wire).unwrap_or_else(|| panic!("{text}"));
            assert!(name.is_fqdn(), "{text}");
            assert_eq!(name.num_labels() as usize, wire.label_count(), "{text}");
            assert_eq!(name_buf(&name).as_ref(), Some(&wire), "{text}");
            // The presentation form reads back as the same wire name.
            assert_eq!(nb(&wire.display().to_string()), wire, "{text}");
        }
        assert_eq!(nb("x\\.evil.com").label_count(), 2);
        // hickory's own text parser refuses the first label (why fork #362 failed).
        assert!(Name::from_ascii("-abc123.multi.uribl.com.").is_err());
        assert_eq!(
            candidates("-x.dwl.dnswl.org"),
            vec!["dnswl.org", "dwl.dnswl.org", "-x.dwl.dnswl.org"]
        );
    }

    /// REQ: DNS-011 (T10.9) — the zones an unsigned-zone proof walks, top down.
    #[test]
    fn dns_011_zone_candidates() {
        assert_eq!(
            candidates("www.netflix.com"),
            vec!["netflix.com", "www.netflix.com"]
        );
        assert_eq!(candidates("com"), Vec::<String>::new());
        assert_eq!(candidates("."), Vec::<String>::new());
        assert_eq!(candidates("a.b.c.d"), vec!["c.d", "b.c.d", "a.b.c.d"]);
        // A trailing dot or upper case changes nothing (the wire name is lowercase).
        assert_eq!(
            candidates("WWW.Netflix.com."),
            candidates("www.netflix.com")
        );
    }

    /// REQ: DNS-011 (fork #362 review) — a label that holds a dot is one label: the candidates
    /// of `x\.evil.com` (two labels under `com`) are only itself, never `evil.com`, which is not
    /// an ancestor; every candidate is a label suffix of the name.
    #[test]
    fn dns_011_zone_candidates_keep_escaped_dots_in_their_label() {
        assert_eq!(candidates("x\\.evil.com"), vec!["x\\.evil.com"]);
        assert_eq!(
            candidates("a.x\\.evil.com"),
            vec!["x\\.evil.com", "a.x\\.evil.com"]
        );
        assert_eq!(candidates("\\.."), Vec::<String>::new(), "one label: a dot");
        assert_eq!(candidates("w.\\.."), vec!["w.\\."]);
        for text in [
            "x\\.evil.com",
            "a.x\\.evil.com",
            "p\\.q.r\\.s.t",
            "-x.d.sp1-brevo.net",
        ] {
            let name = nb(text);
            for z in zone_candidates(&name) {
                assert!(name.is_subdomain_of(&z), "{text}: {}", z.display());
                assert!(z.label_count() >= 2, "{text}: {}", z.display());
            }
        }
    }

    /// REQ: DNS-011 (fork #362 review) — a zone proven unsigned covers the names below it, label
    /// by label: `evil.com` proven unsigned says nothing about `x\.evil.com` (a name in `com`).
    #[test]
    fn dns_011_known_insecure_is_by_label() {
        let v = Validator::new(&[], Arc::default());
        v.insecure
            .lock()
            .insert(nb("evil.com"), std::time::Instant::now() + INSECURE_FOR);
        assert!(v.known_insecure(&nb("evil.com")));
        assert!(v.known_insecure(&nb("a.evil.com")));
        assert!(v.known_insecure(&nb("a\\.b.evil.com")));
        assert!(!v.known_insecure(&nb("x\\.evil.com")), "not under evil.com");
        assert!(
            !v.known_insecure(&nb("a.x\\.evil.com")),
            "not under evil.com"
        );
        assert!(!v.known_insecure(&nb("notevil.com")));
        // An expired proof covers nothing.
        v.insecure
            .lock()
            .insert(nb("old.com"), std::time::Instant::now());
        assert!(!v.known_insecure(&nb("a.old.com")));
    }

    /// REQ: DNS-011, NFR-004 (review 03-05) — only `MAX_PROOFS` unsigned-zone proofs run at
    /// once (the next finds no slot), and a name that failed isn't walked again for a minute
    /// (other names are).
    #[test]
    fn dns_011_proofs_are_limited_and_failures_remembered() {
        let gate = ProofGate::default();
        let slots: Vec<_> = (0..MAX_PROOFS)
            .map(|i| {
                gate.enter(&nb(&format!("n{i}.example")))
                    .expect("a free slot")
            })
            .collect();
        assert!(
            gate.enter(&nb("late.example")).is_none(),
            "every slot is busy"
        );
        drop(slots);
        assert!(gate.enter(&nb("late.example")).is_some(), "slots come back");
        gate.failed(&nb("broken.example"));
        assert!(gate.enter(&nb("broken.example")).is_none(), "remembered");
        assert!(
            gate.enter(&nb("fine.example")).is_some(),
            "other names are not"
        );
        // Past its minute it may be tried again.
        gate.unproven
            .lock()
            .insert(nb("broken.example"), std::time::Instant::now());
        assert!(gate.enter(&nb("broken.example")).is_some());
    }

    /// REQ: DNS-011 (fork #346) — an NSEC3 span holds a hash strictly between its ends, wrapping
    /// for the chain's last record; a one-record chain holds every other hash.
    #[test]
    fn dns_011_nsec3_span_covers() {
        assert!(span_covers("b", "d", "c"));
        assert!(!span_covers("b", "d", "b"), "the owner itself exists");
        assert!(!span_covers("b", "d", "d"));
        assert!(!span_covers("b", "d", "e"));
        assert!(span_covers("t", "c", "u"), "wraps past the end");
        assert!(span_covers("t", "c", "a"), "wraps to the start");
        assert!(!span_covers("t", "c", "m"));
        assert!(span_covers("k", "k", "a"));
        assert!(!span_covers("k", "k", "k"));
        assert!(!span_covers("bb", "dd", "c"), "lengths differ");
    }

    /// REQ: DNS-011 (ADR-098) — base32hex (RFC 4648 §10 vectors, lowercase, unpadded).
    #[test]
    fn dns_011_base32hex() {
        assert_eq!(base32hex(b""), "");
        assert_eq!(base32hex(b"f"), "co");
        assert_eq!(base32hex(b"fo"), "cpng");
        assert_eq!(base32hex(b"foo"), "cpnmu");
        assert_eq!(base32hex(b"foob"), "cpnmuog");
        assert_eq!(base32hex(b"fooba"), "cpnmuoj1");
        assert_eq!(base32hex(b"foobar"), "cpnmuoj1e8");
    }

    /// REQ: DNS-011 (ADR-098) — only a delegation's NSEC or NSEC3 (NS without SOA or DS)
    /// proves a zone unsigned: not the NSEC of an ordinary name inside a signed zone, nor
    /// another name's.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn dns_011_ds_denial_must_show_a_cut() {
        use RecordType::{A, DS, NS, NSEC as T_NSEC, NSEC3 as T_NSEC3, RRSIG, SOA};
        use hickory_net::proto::dnssec::Nsec3HashAlgorithm;
        use hickory_net::proto::dnssec::rdata::{NSEC, NSEC3};
        let apex = Name::from_ascii("child.example.").unwrap();
        let nsec = |owner: &str, types: &[RecordType]| {
            let next = Name::from_ascii("z.example.").unwrap();
            let data = RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, types.iter().copied())));
            let mut r = Record::from_rdata(Name::from_ascii(owner).unwrap(), 300, data);
            r.proof = Proof::Secure;
            r
        };
        assert!(denies_ds_at_cut(
            &nsec("child.example.", &[NS, RRSIG, T_NSEC]),
            &apex
        ));
        assert!(
            !denies_ds_at_cut(&nsec("child.example.", &[A, RRSIG, T_NSEC]), &apex),
            "a name inside the zone, not a cut"
        );
        assert!(
            !denies_ds_at_cut(&nsec("child.example.", &[NS, SOA, T_NSEC]), &apex),
            "the child's own NSEC"
        );
        assert!(
            !denies_ds_at_cut(&nsec("child.example.", &[NS, DS, T_NSEC]), &apex),
            "a signed delegation"
        );
        assert!(
            !denies_ds_at_cut(&nsec("other.example.", &[NS, T_NSEC]), &apex),
            "another owner"
        );
        // NSEC3: the owner is the hash of the apex.
        let salt = b"\xab\xcd";
        let hash = Nsec3HashAlgorithm::SHA1.hash(salt, &apex, 5).unwrap();
        let owner = Name::from_ascii(format!("{}.example.", base32hex(hash.as_ref()))).unwrap();
        let nsec3 = |owner: &Name, types: &[RecordType]| {
            let n = NSEC3::try_new(
                Nsec3HashAlgorithm::SHA1,
                false,
                5,
                salt.to_vec(),
                vec![0; 20],
                types.iter().copied(),
            )
            .unwrap();
            let mut r =
                Record::from_rdata(owner.clone(), 300, RData::DNSSEC(DNSSECRData::NSEC3(n)));
            r.proof = Proof::Secure;
            r
        };
        assert!(denies_ds_at_cut(
            &nsec3(&owner, &[NS, RRSIG, T_NSEC3]),
            &apex
        ));
        assert!(!denies_ds_at_cut(
            &nsec3(&owner, &[A, RRSIG, T_NSEC3]),
            &apex
        ));
        let wrong = Name::from_ascii("0123456789abcdefghijklmnopqrstuv.example.").unwrap();
        assert!(
            !denies_ds_at_cut(&nsec3(&wrong, &[NS, T_NSEC3]), &apex),
            "another name's hash"
        );
    }

    /// REQ: DNS-011 (fork #346) — what an NSEC3 opt-out denial of a DS must show before it
    /// proves an unsigned delegation (RFC 5155 §8.9, §8.3, §6; RFC 6840 §4.4), each condition
    /// failing closed on its own.
    #[test]
    #[allow(clippy::unwrap_used, clippy::too_many_lines)]
    fn dns_011_opt_out_ds_denial_conditions() {
        use RecordType::{DNSKEY, DS, NS, NSEC3 as T_NSEC3, RRSIG, SOA};
        use hickory_net::proto::dnssec::rdata::{NSEC3, RRSIG as Rrsig, SigInput};
        use hickory_net::proto::dnssec::{Algorithm, Nsec3HashAlgorithm};
        use hickory_net::proto::rr::SerialNumber;
        struct Spec<'a> {
            owner: Vec<u8>,
            next: Vec<u8>,
            zone: &'a str,
            signer: Option<&'a str>,
            opt_out: bool,
            iterations: u16,
            salt: Vec<u8>,
            types: Vec<RecordType>,
            proof: Proof,
        }
        let parent = Name::from_ascii("example.").unwrap();
        let apex = Name::from_ascii("child.example.").unwrap();
        let salt = b"\x12\x34".to_vec();
        let hash = |name: &Name, iterations: u16| {
            Nsec3HashAlgorithm::SHA1
                .hash(&salt, name, iterations)
                .unwrap()
                .as_ref()
                .to_vec()
        };
        let records = |specs: &[Spec<'_>]| {
            let mut out = Vec::new();
            for sp in specs {
                let owner =
                    Name::from_ascii(format!("{}.{}", base32hex(&sp.owner), sp.zone)).unwrap();
                let n = NSEC3::try_new(
                    Nsec3HashAlgorithm::SHA1,
                    sp.opt_out,
                    sp.iterations,
                    sp.salt.clone(),
                    sp.next.clone(),
                    sp.types.iter().copied(),
                )
                .unwrap();
                let mut r =
                    Record::from_rdata(owner.clone(), 300, RData::DNSSEC(DNSSECRData::NSEC3(n)));
                r.proof = sp.proof;
                out.push(r);
                if let Some(signer) = sp.signer {
                    let input = SigInput {
                        type_covered: T_NSEC3,
                        algorithm: Algorithm::ED25519,
                        num_labels: owner.num_labels(),
                        original_ttl: 300,
                        sig_expiration: SerialNumber::new(2),
                        sig_inception: SerialNumber::new(1),
                        key_tag: 1,
                        signer_name: Name::from_ascii(signer).unwrap(),
                    };
                    let mut sig = Record::from_rdata(
                        owner,
                        300,
                        RData::DNSSEC(DNSSECRData::RRSIG(Rrsig::from_sig(input, vec![0; 64]))),
                    );
                    sig.proof = sp.proof;
                    out.push(sig);
                }
            }
            out
        };
        // The closest encloser (the parent's apex) and a span around the child's hash.
        // Its own span is one hash wide and not opt-out: only `covering` can prove anything.
        let encloser = || Spec {
            owner: hash(&parent, 1),
            next: {
                let mut n = hash(&parent, 1);
                *n.last_mut().unwrap() = n.last().unwrap().wrapping_add(1);
                n
            },
            zone: "example.",
            signer: Some("example."),
            opt_out: false,
            iterations: 1,
            salt: salt.clone(),
            types: vec![NS, SOA, RRSIG, DNSKEY, T_NSEC3],
            proof: Proof::Secure,
        };
        let h = hash(&apex, 1);
        let (below, above) = {
            let (mut b, mut a) = (h.clone(), h.clone());
            // The neighbours of the child's hash (it is neither all zeros nor all ones).
            *b.last_mut().unwrap() = b.last().unwrap().wrapping_sub(1);
            *a.last_mut().unwrap() = a.last().unwrap().wrapping_add(1);
            (b, a)
        };
        let covering = || Spec {
            owner: below.clone(),
            next: above.clone(),
            opt_out: true,
            types: vec![NS],
            ..encloser()
        };
        let proves = |specs: Vec<Spec<'_>>| opt_out_denies_ds(&records(&specs), &apex);
        assert!(proves(vec![encloser(), covering()]), "the opt-out denial");
        assert!(proves(vec![covering(), encloser()]), "in any order");
        assert!(
            !proves(vec![
                encloser(),
                Spec {
                    opt_out: false,
                    ..covering()
                }
            ]),
            "a span without opt-out proves the name doesn't exist, not an unsigned delegation"
        );
        for proof in [Proof::Insecure, Proof::Bogus, Proof::Indeterminate] {
            assert!(
                !proves(vec![
                    encloser(),
                    Spec {
                        proof,
                        ..covering()
                    }
                ]),
                "a covering record that isn't validated ({proof:?})"
            );
            assert!(
                !proves(vec![
                    Spec {
                        proof,
                        ..encloser()
                    },
                    covering()
                ]),
                "an encloser record that isn't validated ({proof:?})"
            );
        }
        assert!(
            !proves(vec![
                encloser(),
                Spec {
                    signer: None,
                    ..covering()
                }
            ]),
            "no signature from the zone"
        );
        assert!(
            !proves(vec![
                encloser(),
                Spec {
                    signer: Some("."),
                    ..covering()
                }
            ]),
            "signed by another zone"
        );
        assert!(
            !proves(vec![
                Spec {
                    zone: "other.",
                    signer: Some("other."),
                    ..encloser()
                },
                Spec {
                    zone: "other.",
                    signer: Some("other."),
                    ..covering()
                },
            ]),
            "records of a zone that isn't the parent"
        );
        assert!(
            !proves(vec![
                encloser(),
                Spec {
                    zone: "child.example.",
                    signer: Some("child.example."),
                    ..covering()
                }
            ]),
            "records of two zones"
        );
        assert!(
            !proves(vec![
                Spec {
                    iterations: 51,
                    owner: hash(&parent, 51),
                    ..encloser()
                },
                Spec {
                    iterations: 51,
                    ..covering()
                },
            ]),
            "more iterations than the soft limit prove nothing"
        );
        assert!(
            !proves(vec![
                encloser(),
                Spec {
                    salt: vec![9],
                    ..covering()
                }
            ]),
            "mixed hash parameters"
        );
        assert!(
            !proves(vec![
                encloser(),
                covering(),
                Spec {
                    owner: h.clone(),
                    types: vec![NS, DS, RRSIG],
                    ..encloser()
                },
            ]),
            "a record matching the child (a signed delegation) wins over any span"
        );
        assert!(
            !proves(vec![
                encloser(),
                covering(),
                Spec {
                    owner: h.clone(),
                    types: vec![NS],
                    ..encloser()
                }
            ]),
            "a matching record is judged by the cut check, not as opt-out"
        );
        assert!(!proves(vec![covering()]), "no closest encloser");
        assert!(
            !proves(vec![
                Spec {
                    types: vec![NS, RRSIG],
                    ..encloser()
                },
                covering()
            ]),
            "a closest encloser that is itself a delegation"
        );
        assert!(
            !proves(vec![
                Spec {
                    types: vec![RecordType::DNAME, RRSIG],
                    ..encloser()
                },
                covering()
            ]),
            "a closest encloser with a DNAME"
        );
        assert!(
            !proves(vec![
                encloser(),
                Spec {
                    owner: above.clone(),
                    next: vec![0xff; 20],
                    ..covering()
                }
            ]),
            "a span that doesn't hold the child's hash"
        );
        assert!(!opt_out_denies_ds(&[], &apex), "no records");
        assert!(
            !opt_out_denies_ds(&records(&[encloser(), covering()]), &parent),
            "the zone's own apex is not below its parent"
        );
        // RFC 5155 §8.6: the next closer name may be an empty non-terminal above the child.
        let deep = Name::from_ascii("child.ent.example.").unwrap();
        let he = hash(&Name::from_ascii("ent.example.").unwrap(), 1);
        let (mut b, mut a) = (he.clone(), he);
        *b.last_mut().unwrap() = b.last().unwrap().wrapping_sub(1);
        *a.last_mut().unwrap() = a.last().unwrap().wrapping_add(1);
        let span = Spec {
            owner: b,
            next: a,
            ..covering()
        };
        assert!(opt_out_denies_ds(&records(&[encloser(), span]), &deep));
    }

    /// REQ: DNS-011 (ADR-098) — the depth limit is indeterminate; other errors stay bogus.
    #[test]
    fn dns_011_depth_limit_is_indeterminate() {
        assert_eq!(
            error_verdict(&NetError::from("exceeded max validation depth")),
            Verdict::Indeterminate
        );
        assert_eq!(
            error_verdict(&NetError::from("rrsig validation failed")),
            Verdict::Bogus
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REQ: DNS-011 (T9.8) — both root KSKs are trusted: KSK-2017 (20326) and KSK-2024
    /// (38696), so the root's key rollover doesn't break validation.
    #[test]
    fn dns_011_root_trust_anchors() {
        use hickory_net::proto::dnssec::PublicKey as _;
        let anchors = TrustAnchors::default();
        let mut tags = Vec::new();
        for i in 0..anchors.len() {
            let key = anchors.get(i).unwrap();
            // DNSKEY RDATA: flags 257 (KSK), protocol 3, algorithm 8, the key.
            let mut rdata = vec![1, 1, 3, 8];
            rdata.extend_from_slice(key.public_bytes());
            // RFC 4034 Appendix B.
            let mut ac: u32 = 0;
            for (i, b) in rdata.iter().enumerate() {
                ac += if i % 2 == 0 {
                    u32::from(*b) << 8
                } else {
                    u32::from(*b)
                };
            }
            ac += (ac >> 16) & 0xFFFF;
            tags.push(ac & 0xFFFF);
        }
        tags.sort_unstable();
        assert_eq!(tags, vec![20326, 38696]);
    }

    /// REQ: DNS-011 (T9.8) — anchors from a file replace the built-in ones; a bad file
    /// doesn't.
    #[test]
    fn dns_011_trust_anchors_file() {
        use hickory_net::proto::dnssec::PublicKey as _;
        fn b64(data: &[u8]) -> String {
            const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut s = String::new();
            for c in data.chunks(3) {
                let n = (u32::from(c[0]) << 16)
                    | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                    | u32::from(*c.get(2).unwrap_or(&0));
                for i in 0..4 {
                    if i <= c.len() {
                        s.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                    } else {
                        s.push('=');
                    }
                }
            }
            s
        }
        let ksk2024 = TrustAnchors::default()
            .get(1)
            .unwrap()
            .public_bytes()
            .to_vec();
        let dir = std::env::temp_dir().join(format!("tt-anchors-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("root.key");
        std::fs::write(
            &good,
            format!(". 172800 IN DNSKEY 257 3 8 {}\n", b64(&ksk2024)),
        )
        .unwrap();
        let stats = Arc::new(Stats::default());
        let v = Validator::new(&[], Arc::clone(&stats)).with_anchors_file(good.to_str());
        assert_eq!(v.anchor_count(), 1);
        let bad = dir.join("bad.key");
        std::fs::write(&bad, "not a zone file").unwrap();
        let v = Validator::new(&[], Arc::clone(&stats)).with_anchors_file(bad.to_str());
        assert_eq!(v.anchor_count(), 2, "the built-in anchors stay");
        let v = Validator::new(&[], stats).with_anchors_file(Some("/nonexistent/root.key"));
        assert_eq!(v.anchor_count(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// REQ: DNS-013 (T9.8) — why a bogus answer failed, from its signatures.
    #[test]
    fn dns_013_bogus_reasons() {
        // A response for example.com A: one A record and, optionally, an RRSIG with the given
        // expiration and inception.
        let msg = |sig: Option<(u32, u32)>| {
            let mut m = vec![
                0,
                1,
                0x81,
                0x80,
                0,
                1,
                0,
                if sig.is_some() { 2 } else { 1 },
                0,
                0,
                0,
                0,
            ];
            let name = [
                7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
            ];
            m.extend(name);
            m.extend([0, 1, 0, 1]);
            m.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 10, 0, 0, 1]);
            if let Some((exp, inc)) = sig {
                let mut rd = vec![0, 1, 8, 2, 0, 0, 1, 0];
                rd.extend(exp.to_be_bytes());
                rd.extend(inc.to_be_bytes());
                rd.extend([0x12, 0x34]);
                rd.extend(name);
                rd.extend([0xAA; 8]);
                m.extend([0xC0, 12, 0, 46, 0, 1, 0, 0, 1, 0]);
                m.extend(u16::try_from(rd.len()).unwrap().to_be_bytes());
                m.extend(rd);
            }
            m
        };
        let now = 1_791_300_000u32;
        assert_eq!(
            bogus_reason(&msg(None), now),
            wrendns_proto::ede::RRSIGS_MISSING
        );
        assert_eq!(
            bogus_reason(&msg(Some((now - 10, now - 1000))), now),
            wrendns_proto::ede::SIGNATURE_EXPIRED
        );
        assert_eq!(
            bogus_reason(&msg(Some((now + 1000, now + 10))), now),
            wrendns_proto::ede::SIGNATURE_NOT_YET_VALID
        );
        assert_eq!(
            bogus_reason(&msg(Some((now + 1000, now - 1000))), now),
            wrendns_proto::ede::DNSSEC_BOGUS
        );
        // Serial arithmetic: an expiration just past the 32-bit wrap is still in the future.
        assert_eq!(
            bogus_reason(&msg(Some((5, u32::MAX - 100))), u32::MAX - 10),
            wrendns_proto::ede::DNSSEC_BOGUS
        );
        assert_eq!(bogus_reason(b"junk", now), wrendns_proto::ede::DNSSEC_BOGUS);
    }
    use hickory_net::proto::rr::{RData, Record, rdata};

    fn rec(name: &str, data: RData, proof: Proof) -> Record {
        let mut r = Record::from_rdata(Name::from_ascii(name).unwrap(), 300, data);
        r.proof = proof;
        r
    }

    fn a(proof: Proof) -> Record {
        rec("example.com.", RData::A(rdata::A::new(192, 0, 2, 1)), proof)
    }

    // REQ: DNS-011 — the verdict is the weakest proof among the answers.
    #[test]
    fn dns_011_the_weakest_answer_decides() {
        let mut m = Message::response(1, hickory_net::proto::op::OpCode::Query);
        m.answers = vec![a(Proof::Secure), a(Proof::Secure)];
        assert_eq!(verdict(&m), Verdict::Secure);
        m.answers.push(a(Proof::Insecure));
        assert_eq!(verdict(&m), Verdict::Insecure);
        m.answers.push(a(Proof::Bogus));
        assert_eq!(verdict(&m), Verdict::Bogus);
        // Negative answers are judged by their proofs in the authority section.
        let mut n = Message::response(2, hickory_net::proto::op::OpCode::Query);
        n.authorities = vec![a(Proof::Secure)];
        assert_eq!(verdict(&n), Verdict::Secure);
        let empty = Message::response(3, hickory_net::proto::op::OpCode::Query);
        assert_eq!(
            verdict(&empty),
            Verdict::Insecure,
            "nothing to prove anything with"
        );
    }

    #[test]
    fn dns_011_negative_trust_anchors_cover_their_subtree() {
        let v = Validator::new(
            &["corp.example.".into(), "Home.Arpa".into()],
            Arc::default(),
        );
        assert!(!v.covers("corp.example"));
        assert!(!v.covers("nas.corp.example."));
        assert!(!v.covers("printer.home.arpa"));
        assert!(v.covers("notcorp.example"), "a suffix match is by label");
        assert!(v.covers("example.com"));
        // REQ: DNS-011 (fork #362 review) — by wire label: a label holding a dot is not under
        // the anchor its text ends with.
        assert!(v.covers("x\\.corp.example"), "two labels under example");
        assert!(v.covers("a.x\\.corp.example"));
        assert!(!v.covers("a\\.b.corp.example"), "under corp.example");
        assert!(!v.covers_name(&NameBuf::from_presentation("NAS.Corp.Example.").unwrap()));
        assert!(
            v.covers("bad..name"),
            "a name that can't be parsed is validated"
        );
        // An anchor that isn't a name exempts nothing.
        let v = Validator::new(
            &["bad..anchor".into(), String::new(), ".".into()],
            Arc::default(),
        );
        assert!(v.covers("anchor"));
        assert!(v.covers("x.bad..anchor"));
        assert!(v.covers("example.com"), "the root is never an anchor");
    }

    #[test]
    fn dns_011_dnssec_records_are_stripped_for_clients_without_do() {
        let sig = rec(
            "example.com.",
            RData::Unknown {
                code: RecordType::RRSIG,
                rdata: hickory_net::proto::rr::rdata::NULL::with(vec![0; 4]),
            },
            Proof::Secure,
        );
        let mut m = Message::response(1, hickory_net::proto::op::OpCode::Query);
        m.answers = vec![a(Proof::Secure), sig];
        strip_dnssec(&mut m, u16::from(RecordType::A));
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].record_type(), RecordType::A);
    }

    fn rr_with_proof(name: &str, data: RData, proof: Proof) -> Record {
        rec(name, data, proof)
    }

    fn rrsig_stub(
        name: &str,
        covered: RecordType,
        signer: &str,
        num_labels: u8,
        proof: Proof,
    ) -> Record {
        let sig = hickory_net::proto::dnssec::rdata::RRSIG::from_sig(
            hickory_net::proto::dnssec::rdata::sig::SigInput {
                type_covered: covered,
                algorithm: hickory_net::proto::dnssec::Algorithm::ED25519,
                num_labels,
                original_ttl: 300,
                sig_expiration: hickory_net::proto::rr::SerialNumber::new(u32::MAX),
                sig_inception: hickory_net::proto::rr::SerialNumber::new(0),
                key_tag: 1,
                signer_name: Name::from_ascii(signer).unwrap(),
            },
            vec![0u8; 64],
        );
        rr_with_proof(name, RData::DNSSEC(DNSSECRData::RRSIG(sig)), proof)
    }

    #[test]
    fn dns_011_cname_only_verdict_checks_authority_and_ignores_unused_rrsig() {
        let mut m = Message::response(10, hickory_net::proto::op::OpCode::Query);
        m.add_query(Query::query(
            Name::from_ascii("alias.example.").unwrap(),
            RecordType::AAAA,
        ));
        m.answers = vec![
            rr_with_proof(
                "alias.example.",
                RData::CNAME(hickory_net::proto::rr::rdata::CNAME(
                    Name::from_ascii("target.other.").unwrap(),
                )),
                Proof::Secure,
            ),
            // Unused rollover signature left Indeterminate by hickory.
            rrsig_stub(
                "alias.example.",
                RecordType::CNAME,
                "example.",
                2,
                Proof::Indeterminate,
            ),
        ];
        m.authorities = vec![rr_with_proof(
            "other.",
            RData::SOA(hickory_net::proto::rr::rdata::SOA::new(
                Name::from_ascii("ns.other.").unwrap(),
                Name::from_ascii("admin.other.").unwrap(),
                1,
                1800,
                900,
                604_800,
                300,
            )),
            Proof::Secure,
        )];
        assert_eq!(verdict(&m), Verdict::Secure);
        m.authorities[0].proof = Proof::Insecure;
        assert_eq!(verdict(&m), Verdict::Insecure);
        m.authorities[0].proof = Proof::Bogus;
        assert_eq!(verdict(&m), Verdict::Bogus);
    }

    #[test]
    fn dns_011_follow_cname_chain_rejects_loops_conflicts_and_wildcards() {
        let q = Query::query(Name::from_ascii("a.example.").unwrap(), RecordType::AAAA);
        let cname = |from: &str, to: &str, p: Proof| {
            rr_with_proof(
                from,
                RData::CNAME(hickory_net::proto::rr::rdata::CNAME(
                    Name::from_ascii(to).unwrap(),
                )),
                p,
            )
        };
        assert!(matches!(
            follow_cname_chain(
                &q,
                &[
                    cname("a.example.", "b.example.", Proof::Secure),
                    cname("b.example.", "a.example.", Proof::Secure)
                ],
                true
            ),
            CnameChain::Invalid
        ));
        assert!(matches!(
            follow_cname_chain(
                &q,
                &[
                    cname("a.example.", "b.example.", Proof::Secure),
                    cname("a.example.", "c.example.", Proof::Secure)
                ],
                true
            ),
            CnameChain::Invalid
        ));
        assert!(matches!(
            follow_cname_chain(
                &q,
                &[
                    cname("a.example.", "b.example.", Proof::Secure),
                    rrsig_stub(
                        "a.example.",
                        RecordType::CNAME,
                        "example.",
                        1,
                        Proof::Secure
                    ),
                ],
                true
            ),
            CnameChain::Invalid
        ));
    }

    #[test]
    fn dns_011_verify_cname_target_denial_mixed_and_ent_and_wildcard() {
        let soa = rr_with_proof(
            "other.",
            RData::SOA(hickory_net::proto::rr::rdata::SOA::new(
                Name::from_ascii("ns.other.").unwrap(),
                Name::from_ascii("admin.other.").unwrap(),
                1,
                1800,
                900,
                604_800,
                300,
            )),
            Proof::Secure,
        );
        let nsec_ent = rr_with_proof(
            "other.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("a.mid.other.").unwrap(),
                [
                    RecordType::NS,
                    RecordType::SOA,
                    RecordType::RRSIG,
                    RecordType::NSEC,
                ],
            ))),
            Proof::Secure,
        );
        let sig_ent = rrsig_stub("other.", RecordType::NSEC, "other.", 1, Proof::Secure);
        assert_eq!(
            verify_cname_target_denial(
                &Name::from_ascii("mid.other.").unwrap(),
                RecordType::AAAA,
                ResponseCode::NoError,
                &[soa.clone(), nsec_ent.clone(), sig_ent.clone()],
            ),
            DenialOutcome::Secure,
            "ENT NODATA"
        );
        assert_eq!(
            verify_cname_target_denial(
                &Name::from_ascii("mid.other.").unwrap(),
                RecordType::AAAA,
                ResponseCode::NXDomain,
                &[soa.clone(), nsec_ent.clone(), sig_ent.clone()],
            ),
            DenialOutcome::Bogus,
            "ENT cannot prove NXDOMAIN"
        );
        // Wildcard NODATA: `other.` -> `z.other.` covers `x.other.`, `*.other.` denies AAAA.
        let nsec_wild = rr_with_proof(
            "*.other.",
            RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                Name::from_ascii("z.other.").unwrap(),
                [RecordType::A, RecordType::RRSIG, RecordType::NSEC],
            ))),
            Proof::Secure,
        );
        let sig_wild = rrsig_stub("*.other.", RecordType::NSEC, "other.", 2, Proof::Secure);
        assert_eq!(
            verify_cname_target_denial(
                &Name::from_ascii("x.other.").unwrap(),
                RecordType::AAAA,
                ResponseCode::NoError,
                &[soa.clone(), nsec_wild, sig_wild],
            ),
            DenialOutcome::Secure,
            "wildcard NODATA"
        );
        // Mixed NSEC + NSEC3 must fail closed.
        let nsec3 = rr_with_proof(
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.other.",
            RData::DNSSEC(DNSSECRData::NSEC3(
                NSEC3::try_new(
                    Nsec3HashAlgorithm::SHA1,
                    false,
                    0,
                    vec![],
                    vec![1u8; 20],
                    [RecordType::A],
                )
                .unwrap(),
            )),
            Proof::Secure,
        );
        assert_eq!(
            verify_cname_target_denial(
                &Name::from_ascii("mid.other.").unwrap(),
                RecordType::AAAA,
                ResponseCode::NoError,
                &[soa, nsec_ent, sig_ent, nsec3],
            ),
            DenialOutcome::Bogus,
            "mixed NSEC and NSEC3"
        );
    }
}
