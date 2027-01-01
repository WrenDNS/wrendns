//! List compiler (`spec/05` §3.4 steps 2–6).
//!
//! REQ: FLT-002, FLT-003 — parse lists in parallel → external sort → k-way merge → one FST
//! per scope (subtree / exact / subdomains) whose values index an interned list-set table;
//! regex rules and modifier rules go to their own tables; `$badfilter` removes its target
//! rule from every list. The output directory appears atomically (written as `<out>.partial`,
//! then renamed). Compilation runs on its own threads and shares nothing with the query path.

pub(crate) mod listset;
mod shard;
mod sort;

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fst::MapBuilder;

use self::listset::{Class, ListSetBuilder};
use self::sort::{Record, Sorter, merge};
use crate::matcher::{IndexBuilder, Matcher};
use crate::parse::{Action, ListOptions, Modifiers, ParseStats, Pattern, Rule, Scope, parse_list};
use crate::snapshot::{
    self, Blob, CompileStats, ListCompileStats, Manifest, ManifestList, ModRule, ModRules,
    NegValue, RegexRule, Regexes, Snapshot,
};

/// One list to compile. Its ID is its position in the input.
#[derive(Debug, Clone)]
pub struct ListInput {
    pub name: String,
    pub options: ListOptions,
    pub data: ListData,
    /// BLAKE3 of the source (recorded in the manifest).
    pub source_hash: String,
    /// Source size in bytes, for spreading lists over parser threads.
    pub size: u64,
}

/// Where a list's text comes from. `Stored` sources are read (and decompressed) only when
/// their parser thread gets to them, and dropped right after, so peak memory holds one
/// list's text per thread rather than all of them.
#[derive(Debug, Clone)]
pub enum ListData {
    Bytes(Vec<u8>),
    Stored(crate::fetch::Store),
}

impl ListInput {
    fn load(self) -> io::Result<(Vec<u8>, ListOptions)> {
        let data = match self.data {
            ListData::Bytes(b) => b,
            ListData::Stored(store) => store.read_source(&self.name)?,
        };
        Ok((data, self.options))
    }
}

#[derive(Debug, Clone)]
pub struct CompileOptions {
    /// Threads for parsing (large lists are split into line-aligned chunks) and for building
    /// FST shards. 1 = everything on the calling thread.
    pub threads: usize,
    /// In-memory budget for sort records before spilling to disk (`05` §3.4: 128 MiB).
    pub memory_budget: usize,
    /// Snapshot version recorded in the manifest.
    pub version: u64,
    /// Sync every blob and the snapshot's parent directory to disk before the snapshot counts
    /// as published (`[filter] fsync`). Off, a crash can leave a published snapshot whose
    /// files are short; the cold-start fallback then skips it.
    pub sync: bool,
    /// Most regex rules a snapshot keeps (`[filter] max_regexes`); 0 = no limit.
    pub max_regexes: usize,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            threads: 1,
            memory_budget: 128 << 20,
            version: 1,
            sync: true,
            max_regexes: 1000,
        }
    }
}

/// A snapshot directory being written: whether its files are synced to disk (`sync_all`), and
/// how many regex rules it may hold.
#[derive(Clone, Copy)]
struct OutDir<'a> {
    path: &'a Path,
    sync: bool,
    max_regexes: usize,
}

impl OutDir<'_> {
    fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.path.join(name)
    }

    fn sync(&self, f: &File) -> io::Result<()> {
        if self.sync { f.sync_all() } else { Ok(()) }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("building an FST: {0}")]
    Fst(#[from] fst::Error),
    #[error("{0} lists given; at most {max} fit in one snapshot", max = wrendns_config::MAX_LISTS)]
    TooManyLists(usize),
    #[error("{0} already exists")]
    Exists(PathBuf),
}

/// Wall time per phase.
#[derive(Debug, Clone, Default)]
pub struct Timings {
    pub parse: Duration,
    pub merge: Duration,
    pub tables: Duration,
    pub total: Duration,
    /// REQ: FLT-003 (T10.3, ADR-145) — from the start until the recompiled filter could
    /// answer ([`compile_live`]'s callback), before the FSTs were written; `None` without one.
    pub ready: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct CompileReport {
    pub manifest: Manifest,
    /// Parse statistics per list (same order as the input).
    pub parse: Vec<ParseStats>,
    /// Regexes the engine refused: (list, line, reason).
    pub regex_errors: Vec<(String, u32, String)>,
    /// Sort runs spilled to disk (0 when everything fit in the memory budget).
    pub spilled_runs: usize,
    pub timings: Timings,
}

/// Domain FST key: labels reversed, each followed by `.` (`ads.example.com` →
/// `com.example.ads.`), so a byte walk sees label boundaries (`05` §3.1).
pub fn reversed_key(name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(name.len() + 1);
    push_reversed(name, &mut key);
    key
}

fn push_reversed(name: &str, key: &mut Vec<u8>) {
    for label in name.rsplit('.') {
        key.extend_from_slice(label.as_bytes());
        key.push(b'.');
    }
}

fn scope_byte(s: Scope) -> u8 {
    match s {
        Scope::Subtree => 0,
        Scope::Exact => 1,
        Scope::Subdomains => 2,
    }
}

fn class_of(rule: &Rule) -> Class {
    Class::new(rule.action == Action::Allow, rule.modifiers.important)
}

/// Rules whose only modifier is `$important` go to the domain FSTs; anything with a predicate
/// or rewrite becomes a [`ModRule`].
pub(crate) fn is_plain(m: &Modifiers) -> bool {
    m.client.is_empty() && m.dnstype.is_empty() && m.denyallow.is_empty() && m.dnsrewrite.is_none()
}

fn neg_values<T: Clone>(v: &[crate::parse::Negatable<T>]) -> Vec<NegValue<T>> {
    v.iter()
        .map(|n| NegValue {
            value: n.value.clone(),
            negated: n.negated,
        })
        .collect()
}

fn mod_rule(list: u16, line: u32, scope: Scope, rule: &Rule) -> ModRule {
    let m = &rule.modifiers;
    ModRule {
        list,
        line,
        scope: scope.into(),
        allow: rule.action == Action::Allow,
        important: m.important,
        client: neg_values(&m.client),
        dnstype: neg_values(&m.dnstype),
        denyallow: m.denyallow.clone(),
        dnsrewrite: m.dnsrewrite.clone(),
    }
}

/// REQ: FLT-906 - the plain action of a zone record whose only modifier is its answer.
fn rpz_action(m: &Modifiers) -> Option<snapshot::RpzAction> {
    if !m.client.is_empty() || !m.dnstype.is_empty() || !m.denyallow.is_empty() || m.important {
        return None;
    }
    snapshot::RpzAction::of_rewrite(m.dnsrewrite.as_deref()?)
}

/// REQ: FLT-906 - zone records waiting to be written: the keys in one buffer, a small entry each.
#[derive(Default)]
struct RpzTable {
    keys: Vec<u8>,
    entries: Vec<RpzEntry>,
}

struct RpzEntry {
    at: u32,
    len: u8,
    scope: Scope,
    action: snapshot::RpzAction,
    list: u16,
    line: u32,
}

impl RpzTable {
    fn push(
        &mut self,
        key: &[u8],
        list: u16,
        scope: Scope,
        action: snapshot::RpzAction,
        line: u32,
    ) {
        let (Ok(at), Ok(len)) = (u32::try_from(self.keys.len()), u8::try_from(key.len())) else {
            return;
        };
        self.keys.extend_from_slice(key);
        self.entries.push(RpzEntry {
            at,
            len,
            scope,
            action,
            list,
            line,
        });
    }

    fn append(&mut self, other: Self) {
        let base = u32::try_from(self.keys.len()).unwrap_or(u32::MAX);
        self.keys.extend_from_slice(&other.keys);
        self.entries.extend(other.entries.into_iter().map(|mut e| {
            e.at = e.at.saturating_add(base);
            e
        }));
    }

    fn key(&self, e: &RpzEntry) -> &[u8] {
        let at = e.at as usize;
        self.keys.get(at..at + usize::from(e.len)).unwrap_or(&[])
    }
}

/// REQ: FLT-906 - writes `rpz.fst` and `rpz.bin`: records sorted by key, list and line; the FST
/// maps each key to `start << 32 | count` into the records.
fn write_rpz(
    mut rpz: RpzTable,
    dir: OutDir<'_>,
    per_list: &mut [ListCompileStats],
    stats: &mut CompileStats,
) -> Result<(), CompileError> {
    let mut entries = std::mem::take(&mut rpz.entries);
    entries.sort_by(|a, b| {
        rpz.key(a)
            .cmp(rpz.key(b))
            .then(a.list.cmp(&b.list))
            .then(a.line.cmp(&b.line))
    });
    let mut idx = MapBuilder::new(BufWriter::new(File::create(dir.join(snapshot::RPZ_FST))?))?;
    let mut bin = BufWriter::new(File::create(dir.join(snapshot::RPZ_BIN))?);
    let mut i = 0;
    while i < entries.len() {
        let key = rpz.key(&entries[i]);
        let mut j = i;
        while j < entries.len() && rpz.key(&entries[j]) == key {
            j += 1;
        }
        idx.insert(key, ((i as u64) << 32) | (j - i) as u64)?;
        i = j;
    }
    for e in &entries {
        let rec = snapshot::RpzRecord {
            list: e.list,
            scope: e.scope.into(),
            action: e.action,
            line: e.line,
        };
        bin.write_all(&rec.encode())?;
        per_list[usize::from(e.list)].entries += 1;
        per_list[usize::from(e.list)].rules += 1;
    }
    stats.modrules += entries.len() as u64;
    let mut idx = idx.into_inner()?;
    idx.flush()?;
    dir.sync(idx.get_ref())?;
    bin.flush()?;
    dir.sync(bin.get_ref())?;
    Ok(())
}

fn regex_rule(list: u16, line: u32, pattern: &str, invert: bool, rule: &Rule) -> RegexRule {
    RegexRule {
        pattern: pattern.to_owned(),
        list,
        line,
        allow: rule.action == Action::Allow,
        important: rule.modifiers.important,
        invert,
        dnstype: neg_values(&rule.modifiers.dnstype),
    }
}

/// What one parser thread produced.
struct Parsed {
    sorter_sources: Vec<sort::Source>,
    runs: usize,
    /// Records per scope (ADR-145: the lookup index's size).
    scope_records: [u64; 3],
    mods: Vec<(Vec<u8>, ModRule, Rule)>,
    /// REQ: FLT-906 - plain response policy zone records, kept compact.
    rpz: RpzTable,
    regexes: Vec<(RegexRule, Rule)>,
    /// `$badfilter` targets among plain domain rules: key → bitmask of classes.
    bad_domains: HashMap<Vec<u8>, u8>,
    bad_rules: HashSet<Rule>,
    stats: Vec<(usize, ParseStats)>,
}

/// A piece of work for one parser thread: a whole list (read lazily) or a line-aligned chunk.
struct Unit {
    id: usize,
    options: ListOptions,
    size: u64,
    source: UnitSource,
}

enum UnitSource {
    Whole(ListInput),
    Chunk {
        data: Arc<Vec<u8>>,
        start: usize,
        end: usize,
        /// Lines before `start`, added to the chunk's line numbers.
        base_line: u32,
    },
}

/// Splits lists into units and spreads them over `threads` buckets (largest first onto the
/// least-loaded bucket). With one thread, every list stays whole and is read lazily. With
/// more, lists larger than an even share are read up front and cut at line boundaries.
fn plan(inputs: Vec<ListInput>, threads: usize) -> io::Result<Vec<Vec<Unit>>> {
    let threads = threads.max(1);
    let total: u64 = inputs.iter().map(|l| l.size).sum();
    let share = (total / threads as u64).max(1 << 20);
    let mut units = Vec::new();
    for (id, input) in inputs.into_iter().enumerate() {
        let options = input.options;
        // REQ: FLT-906 - a response policy zone is never cut: its records depend on the lines
        // before them (`$ORIGIN`, an owner left out, a record spread over lines).
        if threads == 1 || input.size <= share || options.format == wrendns_config::ListFormat::Rpz
        {
            units.push(Unit {
                id,
                options,
                size: input.size,
                source: UnitSource::Whole(input),
            });
            continue;
        }
        let (data, _) = input.load()?;
        let data = Arc::new(data);
        let pieces = usize::try_from(data.len() as u64 / share + 1)
            .unwrap_or(threads)
            .min(threads);
        let step = data.len() / pieces;
        let mut start = 0;
        let mut line = 0u32;
        for p in 0..pieces {
            let end = if p + 1 == pieces {
                data.len()
            } else {
                // Cut after the next newline at or past the nominal boundary.
                let nominal = (start + step).max(start);
                data[nominal..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(data.len(), |i| nominal + i + 1)
            };
            if end > start {
                units.push(Unit {
                    id,
                    options,
                    size: (end - start) as u64,
                    source: UnitSource::Chunk {
                        data: Arc::clone(&data),
                        start,
                        end,
                        base_line: line,
                    },
                });
                #[allow(clippy::naive_bytecount)] // once per chunk
                let newlines = data[start..end].iter().filter(|&&b| b == b'\n').count();
                line = line.saturating_add(u32::try_from(newlines).unwrap_or(u32::MAX));
            }
            start = end;
        }
    }
    units.sort_by_key(|u| std::cmp::Reverse(u.size));
    let mut buckets: Vec<(u64, Vec<Unit>)> = (0..threads).map(|_| (0, Vec::new())).collect();
    for u in units {
        if let Some(b) = buckets.iter_mut().min_by_key(|b| b.0) {
            b.0 += u.size;
            b.1.push(u);
        }
    }
    Ok(buckets
        .into_iter()
        .map(|b| b.1)
        .filter(|b| !b.is_empty())
        .collect())
}

/// Adds one chunk's statistics into a list's totals.
fn add_stats(into: &mut ParseStats, from: ParseStats) {
    into.lines += from.lines;
    into.blank += from.blank;
    into.comments += from.comments;
    into.ignored += from.ignored;
    into.rules += from.rules;
    into.invalid += from.invalid;
    into.unsupported += from.unsupported;
    into.samples.extend(from.samples);
    into.samples.sort_by_key(|s| s.line);
    // Keep the first 10 of each kind, as a single-threaded parse would.
    let (mut inv, mut uns) = (0, 0);
    into.samples.retain(|s| {
        let n = if s.unsupported { &mut uns } else { &mut inv };
        *n += 1;
        *n <= 10
    });
}

fn parse_bucket(bucket: Vec<Unit>, budget: usize, tmp: &Path, tag: &str) -> io::Result<Parsed> {
    let mut sorter = Sorter::new(budget, tmp, tag);
    let mut out = Parsed {
        sorter_sources: Vec::new(),
        runs: 0,
        scope_records: [0; 3],
        mods: Vec::new(),
        rpz: RpzTable::default(),
        regexes: Vec::new(),
        bad_domains: HashMap::new(),
        bad_rules: HashSet::new(),
        stats: Vec::new(),
    };
    let mut key = Vec::with_capacity(256);
    let mut err: Option<io::Error> = None;
    for unit in bucket {
        let id = unit.id;
        let options = unit.options;
        let list = u16::try_from(id).map_err(io::Error::other)?;
        let (owned, chunk) = match unit.source {
            UnitSource::Whole(input) => (Some(input.load()?.0), None),
            UnitSource::Chunk {
                data,
                start,
                end,
                base_line,
            } => (None, Some((data, start, end, base_line))),
        };
        let (text, base_line): (&[u8], u32) = match (&owned, &chunk) {
            (Some(d), _) => (d, 0),
            (None, Some((d, s, e, b))) => (&d[*s..*e], *b),
            (None, None) => (&[], 0),
        };
        let mut stats = parse_list(text, options, |line, mut rule| {
            if err.is_some() {
                return;
            }
            let line = line.saturating_add(base_line);
            let badfilter = std::mem::take(&mut rule.modifiers.badfilter);
            match &rule.pattern {
                Pattern::Domain { name, scope } if is_plain(&rule.modifiers) => {
                    key.clear();
                    key.push(scope_byte(*scope));
                    push_reversed(name, &mut key);
                    let class = class_of(&rule) as u8;
                    if badfilter {
                        *out.bad_domains.entry(key.clone()).or_default() |= 1 << class;
                    } else if let Err(e) = sorter.push(&key, list, class) {
                        err = Some(e);
                    }
                }
                _ if badfilter => {
                    out.bad_rules.insert(rule);
                }
                Pattern::Domain { name, scope }
                    if options.format == wrendns_config::ListFormat::Rpz
                        && let Some(action) = rpz_action(&rule.modifiers) =>
                {
                    // REQ: FLT-906 (AC4) - a plain zone record is 16 bytes here and 8 on disk,
                    // not a modifier rule.
                    out.rpz
                        .push(&reversed_key(name), list, *scope, action, line);
                }
                Pattern::Domain { name, scope } => {
                    let modrule = mod_rule(list, line, *scope, &rule);
                    out.mods.push((reversed_key(name), modrule, rule));
                }
                Pattern::Regex { pattern, invert } => {
                    let r = regex_rule(list, line, pattern, *invert, &rule);
                    out.regexes.push((r, rule));
                }
            }
        });
        drop(owned);
        drop(chunk);
        if let Some(e) = err.take() {
            return Err(e);
        }
        for s in &mut stats.samples {
            s.line = s.line.saturating_add(base_line);
        }
        out.stats.push((id, stats));
    }
    out.runs = sorter.runs();
    out.scope_records = sorter.scope_records();
    out.sorter_sources = sorter.finish()?;
    Ok(out)
}

/// What the manifest and reports need after the inputs are consumed.
struct ListMeta {
    name: String,
    source_hash: String,
    source: Option<snapshot::ManifestSource>,
    options: ListOptions,
}

/// One domain FST shard per compile thread (each worker builds one shard of every scope).
fn fst_shards(threads: usize) -> usize {
    threads.clamp(1, snapshot::MAX_FST_SHARDS)
}

/// Hard rule (`spec/05` §3.4): compiling never competes with queries for CPU.
fn lower_priority() {
    // Best effort: background scheduling, else a lower priority (ADR-023).
    wrendns_net::background_thread();
}

/// Compiles `inputs` into a new snapshot directory `out` (which must not exist).
/// The calling thread does the merge; run it on a background thread.
pub fn compile(
    inputs: Vec<ListInput>,
    out: &Path,
    opts: &CompileOptions,
) -> Result<CompileReport, CompileError> {
    compile_live(inputs, out, opts, None::<fn(Matcher)>)
}

/// REQ: FLT-003 (T10.3, ADR-145) — like [`compile`], calling `ready` with a matcher for the
/// new rules as soon as the merge has filled its lookup index, before the domain FSTs are
/// written (the slow part on a Pi). The snapshot directory is finished as with [`compile`];
/// [`Matcher::reuse_index`] then shares the index. `ready` isn't called when the snapshot
/// can't be indexed (too many list sets): it then goes live from the directory, as before.
pub fn compile_live(
    inputs: Vec<ListInput>,
    out: &Path,
    opts: &CompileOptions,
    ready: Option<impl FnOnce(Matcher)>,
) -> Result<CompileReport, CompileError> {
    let started = Instant::now();
    lower_priority();
    if inputs.len() > wrendns_config::MAX_LISTS {
        return Err(CompileError::TooManyLists(inputs.len()));
    }
    if out.exists() {
        return Err(CompileError::Exists(out.to_owned()));
    }
    let mut partial = out.as_os_str().to_owned();
    partial.push(".partial");
    let tmp = PathBuf::from(partial);
    if tmp.exists() {
        fs::remove_dir_all(&tmp)?;
    }
    fs::create_dir_all(&tmp)?;
    let result = build(inputs, &tmp, opts, started, ready);
    match result {
        Ok(report) => {
            fs::rename(&tmp, out)?;
            // The rename must reach the disk too (the blobs were synced as they were written).
            if opts.sync
                && let Some(parent) = out.parent()
            {
                File::open(parent)?.sync_all()?;
            }
            Ok(report)
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp);
            Err(e)
        }
    }
}

fn build(
    inputs: Vec<ListInput>,
    dir: &Path,
    opts: &CompileOptions,
    started: Instant,
    ready: Option<impl FnOnce(Matcher)>,
) -> Result<CompileReport, CompileError> {
    let mut timings = Timings::default();
    let meta: Vec<ListMeta> = inputs
        .iter()
        .map(|l| ListMeta {
            name: l.name.clone(),
            source_hash: l.source_hash.clone(),
            source: match &l.data {
                ListData::Stored(s) => {
                    // Where this very text came from: nothing when the metadata is of another one.
                    let meta = s.load_meta(&l.name);
                    let of_it = meta.content_hash.as_deref() == Some(l.source_hash.as_str());
                    meta.content_source.filter(|_| of_it).and_then(|from| {
                        let info = s.source_info(&l.name, &l.source_hash)?;
                        Some(snapshot::ManifestSource {
                            info,
                            bytes: l.size,
                            from: crate::fetch::content_hash(from.as_bytes()),
                        })
                    })
                }
                // Not from the store, so nobody can ask for it.
                ListData::Bytes(_) => None,
            },
            options: l.options,
        })
        .collect();
    let count = meta.len();

    // Steps 1–2: parse lists in parallel into sort runs.
    let mut parsed = parse_all(plan(inputs, opts.threads)?, count, dir, opts)?;
    timings.parse = started.elapsed();

    let mut stats = CompileStats::default();
    let mut per_list: Vec<ListCompileStats> = (0..count)
        .map(|i| ListCompileStats {
            id: u16::try_from(i).unwrap_or(u16::MAX),
            invalid: parsed.parse_stats[i].invalid,
            unsupported: parsed.parse_stats[i].unsupported,
            ..ListCompileStats::default()
        })
        .collect();
    let out = OutDir {
        path: dir,
        sync: opts.sync,
        max_regexes: opts.max_regexes,
    };

    // Steps 5–6 (first, so a live matcher has them): modifier rules and regexes.
    let t = Instant::now();
    let regex_errors = write_tables(
        std::mem::take(&mut parsed.mods),
        std::mem::take(&mut parsed.regexes),
        &parsed.bad_rules,
        out,
        &meta,
        &mut per_list,
        &mut stats,
    )?;
    write_rpz(
        std::mem::take(&mut parsed.rpz),
        out,
        &mut per_list,
        &mut stats,
    )?;
    timings.tables = t.elapsed();

    // REQ: FLT-003 (T10.3, ADR-145) — a first merge pass fills the lookup index, and the new
    // rules answer from it while the FSTs are written.
    if let Some(ready) = ready
        && let Some(m) = live_matcher(&mut parsed, dir, &meta, opts, count)?
    {
        timings.ready = Some(started.elapsed());
        ready(m);
    }

    // Steps 3–4: merge into the scope FSTs and the list-set table.
    let t = Instant::now();
    let names = merge_domains(
        &mut parsed.sources,
        &parsed.bad_domains,
        out,
        count,
        fst_shards(opts.threads),
        &mut per_list,
        &mut stats,
    )?;
    timings.merge = t.elapsed();

    stats.per_list = per_list;
    let manifest = write_manifest(
        dir,
        &meta,
        opts.version,
        fst_shards(opts.threads),
        names,
        stats,
    )?;
    timings.total = started.elapsed();
    Ok(CompileReport {
        manifest,
        parse: parsed.parse_stats,
        regex_errors,
        spilled_runs: parsed.spilled_runs,
        timings,
    })
}

/// Everything the parser threads produced, combined.
struct Combined {
    sources: Vec<sort::Source>,
    scope_records: [u64; 3],
    mods: Vec<(Vec<u8>, ModRule, Rule)>,
    rpz: RpzTable,
    regexes: Vec<(RegexRule, Rule)>,
    bad_domains: HashMap<Vec<u8>, u8>,
    bad_rules: HashSet<Rule>,
    parse_stats: Vec<ParseStats>,
    spilled_runs: usize,
}

fn parse_all(
    groups: Vec<Vec<Unit>>,
    count: usize,
    dir: &Path,
    opts: &CompileOptions,
) -> io::Result<Combined> {
    let budget = opts.memory_budget / groups.len().max(1);
    let parsed: Vec<io::Result<Parsed>> = std::thread::scope(|s| {
        let handles: Vec<_> = groups
            .into_iter()
            .enumerate()
            .map(|(i, bucket)| {
                let tag = format!("t{i}");
                std::thread::Builder::new()
                    .name(format!("wrendns-compile-{i}"))
                    .spawn_scoped(s, move || {
                        lower_priority();
                        parse_bucket(bucket, budget, dir, &tag)
                    })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| match h {
                Ok(h) => h
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("compile thread panicked"))),
                Err(e) => Err(e),
            })
            .collect()
    });
    let mut c = Combined {
        sources: Vec::new(),
        scope_records: [0; 3],
        mods: Vec::new(),
        rpz: RpzTable::default(),
        regexes: Vec::new(),
        bad_domains: HashMap::new(),
        bad_rules: HashSet::new(),
        parse_stats: vec![ParseStats::default(); count],
        spilled_runs: 0,
    };
    for p in parsed {
        let p = p?;
        c.sources.extend(p.sorter_sources);
        for (total, n) in c.scope_records.iter_mut().zip(p.scope_records) {
            *total += n;
        }
        c.spilled_runs += p.runs;
        c.mods.extend(p.mods);
        c.rpz.append(p.rpz);
        c.regexes.extend(p.regexes);
        for (k, mask) in p.bad_domains {
            *c.bad_domains.entry(k).or_default() |= mask;
        }
        c.bad_rules.extend(p.bad_rules);
        for (id, st) in p.stats {
            add_stats(&mut c.parse_stats[id], st);
        }
    }
    Ok(c)
}

/// REQ: FLT-003 (T10.3, ADR-145) — the first merge pass: each distinct name's list set (the
/// same IDs the FST pass will compute: same records, same order) into a lookup index, then
/// a matcher over a pending snapshot. `None` when the snapshot can't be indexed (too many
/// list sets). The sources are rewound for the FST pass.
fn live_matcher(
    parsed: &mut Combined,
    dir: &Path,
    meta: &[ListMeta],
    opts: &CompileOptions,
    lists: usize,
) -> Result<Option<Matcher>, CompileError> {
    let mut sets = ListSetBuilder::new(lists);
    let mut index = IndexBuilder::new(parsed.scope_records);
    let mut unindexable = false;
    let mut current: Vec<u8> = Vec::with_capacity(256);
    let mut flush = |key: &[u8], sets: &mut ListSetBuilder| {
        if sets.union_count().0 == 0 || unindexable {
            return;
        }
        let id = sets.intern();
        if index.insert(usize::from(key[0]), &key[1..], id).is_err() {
            unindexable = true;
        }
    };
    let bad = &parsed.bad_domains;
    merge(&mut parsed.sources, |rec: &Record| {
        if current != rec.key {
            if !current.is_empty() {
                flush(&current, &mut sets);
            }
            sets.clear();
            current.clear();
            current.extend_from_slice(&rec.key);
        }
        let badfiltered = !bad.is_empty()
            && bad
                .get(rec.key.as_slice())
                .is_some_and(|mask| mask & (1 << rec.class) != 0);
        if !badfiltered && let Some(class) = Class::from_u8(rec.class) {
            sets.set(class, rec.list);
        }
        Ok(())
    })?;
    if !current.is_empty() {
        flush(&current, &mut sets);
    }
    for s in &mut parsed.sources {
        s.rewind()?;
    }
    if unindexable {
        return Ok(None);
    }
    let manifest = Manifest {
        format: snapshot::FORMAT,
        version: opts.version,
        fst_shards: u32::try_from(fst_shards(opts.threads)).unwrap_or(1),
        created: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        lists: manifest_lists(meta),
        blobs: Vec::new(),
        stats: CompileStats::default(),
    };
    let snap = Snapshot::pending(dir, manifest, sets.finish())?;
    Ok(Matcher::with_index(Arc::new(snap), index).ok())
}

/// The manifest's list entries (list ID = position).
fn manifest_lists(inputs: &[ListMeta]) -> Vec<ManifestList> {
    inputs
        .iter()
        .enumerate()
        .map(|(i, l)| ManifestList {
            id: u16::try_from(i).unwrap_or(u16::MAX),
            name: l.name.clone(),
            source_hash: l.source_hash.clone(),
            source: l.source.clone(),
            kind: l.options.kind,
            match_mode: l.options.match_mode,
            format: l.options.format,
        })
        .collect()
}

/// REQ: FLT-004 (T24.28, ADR-992) - how many names each pair of lists shares. Up to
/// [`PairCounts::DENSE_LISTS`] lists a triangle of `n(n-1)/2` counters (no hashing per name
/// pair, the cost that matters with 40 lists and millions of shared names); more lists fall back
/// to a map. At most 64 KiB in the dense form, about 6 KiB with 40 lists; the map holds one
/// entry per pair that shares a name, so at most `n(n-1)/2` entries.
struct PairCounts {
    lists: usize,
    dense: Vec<u64>,
    sparse: HashMap<(u16, u16), u64>,
}

impl PairCounts {
    const DENSE_LISTS: usize = 128;

    fn new(lists: usize) -> Self {
        let dense = if lists <= Self::DENSE_LISTS {
            vec![0; lists * lists.saturating_sub(1) / 2]
        } else {
            Vec::new()
        };
        Self {
            lists,
            dense,
            sparse: HashMap::new(),
        }
    }

    /// Position of the pair `lo < hi` in the triangle (row `lo` starts after the shorter rows).
    fn slot(&self, lo: usize, hi: usize) -> usize {
        lo * self.lists - lo * (lo + 1) / 2 + (hi - lo - 1)
    }

    /// Counts the name once for each pair of `members` (list IDs, ascending).
    fn record(&mut self, members: &[u16]) {
        for (i, &a) in members.iter().enumerate() {
            for &b in &members[i + 1..] {
                let (lo, hi) = (a.min(b), a.max(b));
                if self.dense.is_empty() {
                    *self.sparse.entry((lo, hi)).or_insert(0) += 1;
                } else {
                    let at = self.slot(usize::from(lo), usize::from(hi));
                    if let Some(c) = self.dense.get_mut(at) {
                        *c += 1;
                    }
                }
            }
        }
    }

    /// The pairs that share any name, ordered by list IDs.
    fn finish(self) -> Vec<snapshot::ListOverlap> {
        let mut out: Vec<snapshot::ListOverlap> = if self.dense.is_empty() {
            self.sparse
                .into_iter()
                .map(|((a, b), names)| snapshot::ListOverlap { a, b, names })
                .collect()
        } else {
            let mut v = Vec::new();
            for a in 0..self.lists {
                for b in a + 1..self.lists {
                    let names = self.dense.get(self.slot(a, b)).copied().unwrap_or(0);
                    if names > 0 {
                        v.push(snapshot::ListOverlap {
                            a: u16::try_from(a).unwrap_or(u16::MAX),
                            b: u16::try_from(b).unwrap_or(u16::MAX),
                            names,
                        });
                    }
                }
            }
            v
        };
        out.sort_unstable_by_key(|o| (o.a, o.b));
        out
    }
}

/// Merges sorted records into the sharded scope FSTs and `listsets.bin`, applying
/// `$badfilter`. Returns the distinct names per scope.
fn merge_domains(
    sources: &mut [sort::Source],
    bad_domains: &HashMap<Vec<u8>, u8>,
    dir: OutDir<'_>,
    lists: usize,
    shards: usize,
    per_list: &mut [ListCompileStats],
    stats: &mut CompileStats,
) -> Result<[u64; 3], CompileError> {
    let mut sets = ListSetBuilder::new(lists);
    let mut names = [0u64; 3];
    let mut builders = shard::FstSink::new(dir.path, shards, dir.sync)?;
    // REQ: OBS-009 (T7.14), FLT-004 (T24.28, ADR-992) — pairwise overlap, from names on more than
    // one list of the same side (block or allow).
    let mut pairs = PairCounts::new(lists);
    let mut blockers: Vec<u16> = Vec::with_capacity(lists);
    let mut allowers: Vec<u16> = Vec::with_capacity(lists);
    let mut flush = |key: &[u8],
                     sets: &mut ListSetBuilder,
                     builders: &mut shard::FstSink|
     -> Result<(), CompileError> {
        let (count, _) = sets.union_count();
        if count == 0 {
            return Ok(()); // every rule on this name was badfiltered
        }
        let id = sets.intern();
        sets.for_each_list(|l| per_list[usize::from(l)].entries += 1);
        sets.side_members(false, &mut blockers);
        sets.side_members(true, &mut allowers);
        let sole_blocker = (blockers.len() == 1).then(|| blockers[0]);
        let sole_allower = (allowers.len() == 1).then(|| allowers[0]);
        if let Some(l) = sole_blocker {
            per_list[usize::from(l)].unique += 1;
        }
        if let Some(l) = sole_allower
            && sole_blocker != Some(l)
        {
            per_list[usize::from(l)].unique += 1;
        }
        pairs.record(&blockers);
        pairs.record(&allowers);
        let scope = usize::from(key[0]);
        names[scope] += 1;
        builders.insert(scope, &key[1..], id)
    };
    let has_bad = !bad_domains.is_empty();
    let mut current: Vec<u8> = Vec::with_capacity(256);
    let mut badfiltered = 0u64;
    let mut merge_err: Option<CompileError> = None;
    let merged = merge(sources, |rec: &Record| {
        if current != rec.key {
            if !current.is_empty()
                && let Err(e) = flush(&current, &mut sets, &mut builders)
            {
                merge_err = Some(e);
                return Err(io::Error::other("merge aborted"));
            }
            sets.clear();
            current.clear();
            current.extend_from_slice(&rec.key);
        }
        if has_bad
            && bad_domains
                .get(rec.key.as_slice())
                .is_some_and(|mask| mask & (1 << rec.class) != 0)
        {
            badfiltered += 1;
        } else if let Some(class) = Class::from_u8(rec.class) {
            sets.set(class, rec.list);
        }
        Ok(())
    });
    if let Err(e) = merged {
        return Err(merge_err.take().unwrap_or(CompileError::Io(e)));
    }
    if !current.is_empty() {
        flush(&current, &mut sets, &mut builders)?;
    }
    builders.finish()?;
    let overlap = pairs.finish();
    stats.overlap = overlap;
    stats.badfiltered += badfiltered;
    [
        stats.subtree_names,
        stats.exact_names,
        stats.subdomains_names,
    ] = names;
    stats.listsets = sets.len() as u64;
    let mut w = BufWriter::new(File::create(dir.join(snapshot::LISTSETS))?);
    sets.finish().write(&mut w)?;
    w.flush()?;
    dir.sync(w.get_ref())?;
    Ok(names)
}

/// Writes `modrules.fst` + `modrules.json` and `regex.json`. Returns rejected regexes.
fn write_tables(
    mut mods: Vec<(Vec<u8>, ModRule, Rule)>,
    mut regexes: Vec<(RegexRule, Rule)>,
    bad_rules: &HashSet<Rule>,
    dir: OutDir<'_>,
    inputs: &[ListMeta],
    per_list: &mut [ListCompileStats],
    stats: &mut CompileStats,
) -> Result<Vec<(String, u32, String)>, CompileError> {
    let before = mods.len() + regexes.len();
    mods.retain(|(_, _, rule)| !bad_rules.contains(rule));
    regexes.retain(|(_, rule)| !bad_rules.contains(rule));
    stats.badfiltered += (before - mods.len() - regexes.len()) as u64;

    mods.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(a.1.list.cmp(&b.1.list))
            .then(a.1.line.cmp(&b.1.line))
    });
    let mut idx = MapBuilder::new(BufWriter::new(File::create(
        dir.join(snapshot::MODRULES_FST),
    )?))?;
    let mut i = 0;
    while i < mods.len() {
        let mut j = i;
        while j < mods.len() && mods[j].0 == mods[i].0 {
            j += 1;
        }
        idx.insert(&mods[i].0, ((i as u64) << 32) | (j - i) as u64)?;
        i = j;
    }
    let mut idx = idx.into_inner()?;
    idx.flush()?;
    dir.sync(idx.get_ref())?;
    for (_, m, _) in &mods {
        per_list[usize::from(m.list)].entries += 1;
        per_list[usize::from(m.list)].rules += 1;
    }
    let modrules = ModRules {
        rules: mods.into_iter().map(|(_, m, _)| m).collect(),
    };
    stats.modrules = modrules.rules.len() as u64;
    write_json(&dir.join(snapshot::MODRULES), &modrules)?;

    let (kept, regex_errors) = check_regexes(
        regexes.into_iter().map(|(r, _)| r).collect(),
        inputs,
        dir.max_regexes,
    );
    for r in &kept {
        per_list[usize::from(r.list)].entries += 1;
        per_list[usize::from(r.list)].rules += 1;
    }
    for (list, _, _) in &regex_errors {
        if let Some(i) = inputs.iter().position(|m| m.name == *list) {
            per_list[i].regex_skipped += 1;
        }
    }
    stats.regexes = kept.len() as u64;
    stats.regex_rejected = regex_errors.len() as u64;
    write_json(&dir.join(snapshot::REGEX), &Regexes { rules: kept })?;
    Ok(regex_errors)
}

/// Hashes every blob and writes `manifest.json`.
fn write_manifest(
    dir: &Path,
    inputs: &[ListMeta],
    version: u64,
    shards: usize,
    names: [u64; 3],
    mut stats: CompileStats,
) -> Result<Manifest, CompileError> {
    let mut blobs = Vec::new();
    for name in snapshot::blob_names(shards) {
        let data = fs::read(dir.join(&name))?;
        blobs.push(Blob {
            name,
            blake3: blake3::hash(&data).to_hex().to_string(),
            bytes: data.len() as u64,
        });
    }
    let filter_bytes: u64 = blobs
        .iter()
        .filter(|b| {
            b.name == snapshot::LISTSETS
                || snapshot::SCOPE_NAMES
                    .iter()
                    .any(|s| b.name.starts_with(&format!("{s}-")))
        })
        .map(|b| b.bytes)
        .sum();
    let total_names = names.iter().sum::<u64>();
    #[allow(clippy::cast_precision_loss)] // sizes and counts far below 2^52
    {
        stats.bytes_per_name = if total_names == 0 {
            0.0
        } else {
            (filter_bytes as f64 / total_names as f64 * 100.0).round() / 100.0
        };
    }
    let manifest = Manifest {
        format: snapshot::FORMAT,
        version,
        fst_shards: u32::try_from(shards).unwrap_or(1),
        created: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        lists: manifest_lists(inputs),
        blobs,
        stats,
    };
    write_json(&dir.join(snapshot::MANIFEST), &manifest)?;
    Ok(manifest)
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    serde_json::to_writer(&mut w, value).map_err(io::Error::other)?;
    w.flush()?;
    w.into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()
}

/// The regex engine settings shared with the matcher: case-insensitive, linear time, and without
/// capture positions, for only *which* rules match is asked, never where.
pub fn regex_builder() -> regex_automata::meta::Builder {
    let mut b = regex_automata::meta::Regex::builder();
    b.syntax(regex_automata::util::syntax::Config::new().case_insensitive(true))
        .configure(
            regex_automata::meta::Config::new()
                // Report every matching pattern, not just the leftmost-first one.
                .match_kind(regex_automata::MatchKind::All)
                .nfa_size_limit(Some(64 << 20))
                .hybrid_cache_capacity(2 << 20)
                .which_captures(regex_automata::nfa::thompson::WhichCaptures::None),
        );
    b
}

/// Drops regexes the engine won't build (e.g. size limits), reporting each one. The kept
/// rules are guaranteed to build *as one set*, which is how the matcher uses them: the size
/// limit applies to the combined automaton, so patterns that each fit can still exceed it
/// together, and a snapshot whose regex set doesn't build can't be activated at all.
///
/// REQ: FLT-003 (review 02-08) — no more than `max` regexes are kept (0 = no limit): every
/// query that misses the exact and suffix tables pays for them, about a microsecond per
/// thousand, and a set of a few thousand patterns that share a prefix overwhelms the lazy DFA.
/// The ones past the limit, in list order, are reported like any other rejected regex.
fn check_regexes(
    mut rules: Vec<RegexRule>,
    inputs: &[ListMeta],
    max: usize,
) -> (Vec<RegexRule>, Vec<(String, u32, String)>) {
    let mut errors = Vec::new();
    // List order, then line order: which rules fall past the limit must not depend on how the
    // lists happened to be parsed.
    rules.sort_by_key(|r| (r.list, r.line));
    if max > 0 && rules.len() > max {
        for r in rules.drain(max..) {
            errors.push((
                inputs[usize::from(r.list)].name.clone(),
                r.line,
                format!(
                    "over the limit of {max} regex rules in a snapshot (`[filter] max_regexes`)"
                ),
            ));
        }
    }
    let patterns: Vec<&str> = rules.iter().map(|r| r.pattern.as_str()).collect();
    if patterns.is_empty() || regex_builder().build_many(&patterns).is_ok() {
        return (rules, errors);
    }
    let mut kept = Vec::new();
    let mut memory = Vec::new();
    for r in rules {
        match regex_builder().build(&r.pattern) {
            Ok(re) => {
                memory.push(re.memory_usage());
                kept.push(r);
            }
            Err(e) => errors.push((
                inputs[usize::from(r.list)].name.clone(),
                r.line,
                e.to_string(),
            )),
        }
    }
    // Until the set builds, drop the pattern that costs the most on its own.
    loop {
        let patterns: Vec<&str> = kept.iter().map(|r| r.pattern.as_str()).collect();
        if patterns.is_empty() || regex_builder().build_many(&patterns).is_ok() {
            break;
        }
        let Some(i) = (0..memory.len()).max_by_key(|&i| memory[i]) else {
            break;
        };
        let r = kept.remove(i);
        memory.remove(i);
        errors.push((
            inputs[usize::from(r.list)].name.clone(),
            r.line,
            "too large together with the other regexes (the set exceeds the engine's size \
             limit)"
                .to_owned(),
        ));
    }
    (kept, errors)
}

#[cfg(test)]
mod tests;
