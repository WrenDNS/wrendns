// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-929 (T36.7; ADR-1183; ADR-1051 point 6) — the watch over the certificates that exist for this
//! home's names: once an hour the primary asks a public search of the Certificate Transparency logs and
//! compares what it finds with the home's own record ([`super::own_certs`]).
//!
//! It runs only with an API key that an admin entered, and contacts nobody without one. Its result is
//! kept in one file, which every member copies from the primary: an alarm blocks remote sign-in on all of
//! them, and a promoted primary goes on with it. Nothing here is on the path of a query (CLU-004).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::warn;
use wrendns_api::cloud_api::{
    CT_WATCH_ALARM as ALARM, CloudCertificate, CloudCtCertificate, CloudCtWatch, CtWatchAck,
};
use wrendns_api::model::HealthReason;
use wrendns_api::problem::{Code, Problem};
use wrendns_cluster::net::Cluster;
use wrendns_filter::fetch::Client;
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

use super::binding::CloudState;
use super::hosted_cert::site_of;
use super::own_certs::{self, sha256};
use crate::http::Sources;
use crate::pipeline::unix_now;

/// The search, and the one place that knows its address.
const SEARCH: &str = "https://api.certspotter.com/v1/issuances";
const FILE: &str = "ct-watch.json";
const HOUR: u64 = 3600;
const DAY: u64 = 86_400;
/// The most pages read of one name in one round: with two names 8 questions an hour, below the 10 that a
/// free account has. What is left is read in the next round.
const PAGES: usize = 4;
/// The least time between two questions: a free account has 5 a second.
const APART: Duration = Duration::from_millis(250);
const MAX_ANSWER: u64 = 8 << 20;
const ANSWER_IN: Duration = Duration::from_secs(30);
/// Certificates kept; the ones that ended first go first, and those that need somebody last.
const MAX: usize = 1024;
/// How long after the link a certificate from before it is still an ordinary find.
const BEFORE_LINK: u64 = 2 * DAY;
/// How long to wait after the key was refused: somebody may be entering another one.
const KEY_REFUSED: u64 = 600;
/// How long a member that can't be asked holds a judgement up.
const MEMBER_AWAY: u64 = DAY;
/// How long the search may be silent before health says so.
const SILENT: u64 = DAY;

/// What is stored on each node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Kept {
    /// The home's name that this is about, `<slug>.<suffix>`.
    home: String,
    watch: CloudCtWatch,
    /// Where the reading of each name goes on.
    after: BTreeMap<String, String>,
    /// No question before this, Unix seconds; 0 while there is no key, so that a new one is used at once.
    not_before: u64,
}

/// The names of this home, and what a certificate for them is judged by.
pub(crate) struct Home<'a> {
    pub slug: &'a str,
    pub suffix: &'a str,
    pub linked_at: u64,
    /// The home's own record, with who was removed.
    pub own: &'a [CloudCertificate],
    /// When that record began, Unix seconds.
    pub recorded_since: u64,
    /// Members whose newest keys are not known now.
    pub away: &'a [String],
    /// Whether the cloud resolver answers for this home, so that it has a certificate of its own.
    pub resolver: bool,
}

/// REQ: CLD-922, CLD-929 — whether the cloud has this home's policy, so that its resolver can answer for the
/// home and hold a certificate for the DNS site.
fn policy_sync_on(state: &CloudState) -> bool {
    super::view_sync::in_the_cloud(state.view.as_ref())
}

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(super::identity::layout::DIR).join(FILE)
}

/// What is stored. An error means that nobody knows what it is, and never that there is nothing: the caller
/// then changes nothing. Contents that make no sense are put aside, and the watch begins anew; until it has
/// a full answer again it ends no alarm ([`apply`]).
fn load(data_dir: &Path) -> io::Result<Kept> {
    let file = path(data_dir);
    let text = match std::fs::read(&file) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Kept::default()),
        Err(e) => return Err(e),
    };
    serde_json::from_slice(&text).or_else(|e| {
        warn!("the certificate watch begins anew, what it stored makes no sense: {e}");
        std::fs::rename(&file, file.with_extension("unreadable.json"))?;
        Ok(Kept::default())
    })
}

/// `false`: it is not stored, and the log says why.
fn store(data_dir: &Path, k: &Kept) -> bool {
    let file = path(data_dir);
    let done = serde_json::to_vec(k)
        .map_err(io::Error::other)
        .and_then(|t| super::identity::write_atomic(&file, &t));
    if let Err(e) = &done {
        warn!("the certificate watch can't store what it found: {e}");
    }
    done.is_ok()
}

/// Takes the hour before the first question of a round, so that a node that stops in the middle of it asks
/// no second time in that hour. `false`: it can't be stored, and then nobody is asked.
fn take_the_hour(data_dir: &Path, home: &str, now: u64) -> bool {
    let _one = changing();
    let mut kept = match load(data_dir) {
        Ok(k) => k,
        Err(e) => {
            unread("what it stored", &e.to_string());
            return false;
        }
    };
    if kept.home != home {
        kept = Kept {
            home: home.to_owned(),
            ..Kept::default()
        };
    }
    kept.not_before = now + HOUR;
    // The members copy this one, and wait as long after a failover.
    kept.watch.last_try = Some(now);
    store(data_dir, &kept)
}

/// One at a time in this process: a round, an acknowledgement and a copy all change the file.
fn changing() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- What the search says -------------------------------------------------------------------

#[derive(Deserialize)]
struct Issuance {
    id: String,
    #[serde(default)]
    cert_der: Option<String>,
    #[serde(default)]
    cert: Option<IssuanceCert>,
}

#[derive(Deserialize)]
struct IssuanceCert {
    #[serde(default)]
    data: Option<String>,
}

/// The certificates of one page, and the ID of its last entry. The names, the key and the dates are read
/// from the certificate itself and never from the fields beside it. An entry with no certificate makes
/// the page unusable: the watch then says that it fails, and passes nothing over.
fn page(body: &[u8]) -> Result<(Vec<CloudCtCertificate>, Option<String>), String> {
    let all: Vec<Issuance> =
        serde_json::from_slice(body).map_err(|e| format!("the answer can't be read: {e}"))?;
    let last = all.last().map(|i| i.id.clone());
    let found = all.into_iter().map(|i| {
        let der = (i.cert_der.or(i.cert.and_then(|c| c.data)))
            .ok_or("an answer without the certificate itself")?;
        let der = base64::engine::general_purpose::STANDARD
            .decode(der.trim())
            .map_err(|_| "a certificate that can't be decoded")?;
        read(&der).ok_or("a certificate that can't be read")
    });
    let found = found.collect::<Result<Vec<_>, &str>>()?;
    Ok((found, last))
}

/// What a certificate says of itself. `id` is its issuer and serial number, which a certificate and the
/// pre-certificate that a log shows before it have in common.
fn read(der: &[u8]) -> Option<CloudCtCertificate> {
    let (_, c) = X509Certificate::from_der(der).ok()?;
    let mut who = c.issuer().as_raw().to_vec();
    who.extend_from_slice(c.raw_serial());
    let names = (c.subject_alternative_name().ok()).flatten();
    let mut names: Vec<String> = names
        .map(|n| {
            (n.value.general_names.iter())
                .map(|n| match n {
                    GeneralName::DNSName(n) => n.trim_end_matches('.').to_ascii_lowercase(),
                    other => format!("{other:?}").chars().take(100).collect(),
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names.dedup();
    let unix = |t: i64| u64::try_from(t).unwrap_or(0);
    Some(CloudCtCertificate {
        id: sha256(&who),
        certificate_sha256: sha256(der),
        key_sha256: sha256(c.public_key().raw),
        names,
        issuer: c.issuer().to_string().chars().take(200).collect(),
        not_before: unix(c.validity().not_before.timestamp()),
        not_after: unix(c.validity().not_after.timestamp()),
        ..CloudCtCertificate::default()
    })
}

/// Why a question got no good answer, and how long the search asks to be left alone.
#[derive(Debug, PartialEq, Eq)]
struct Refused {
    why: String,
    wait: u64,
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Self { why, wait: HOUR }
    }
}

/// Reads what is new for `name` from `after` on, and moves `after`. `true`: up to the newest.
async fn ask(
    client: &Client,
    base: &str,
    key: &str,
    name: &str,
    after: &mut String,
    found: &mut Vec<CloudCtCertificate>,
) -> Result<bool, Refused> {
    for _ in 0..PAGES {
        tokio::time::sleep(APART).await;
        let go_on = if after.is_empty() {
            String::new()
        } else {
            format!("&after={after}")
        };
        // The names below it, and the wildcards that cover it.
        let url = format!(
            "{base}?domain={name}&include_subdomains=true&match_wildcards=true&expand=cert_der&expand=cert{go_on}"
        );
        let mut token = http::HeaderValue::from_str(&format!("Bearer {key}"))
            .map_err(|_| "the API key has characters that no key has".to_owned())?;
        token.set_sensitive(true);
        let req = http::Request::get(url)
            .header(http::header::AUTHORIZATION, token)
            .header(http::header::ACCEPT, "application/json")
            .body(Vec::new())
            .map_err(|e| e.to_string())?;
        let resp = tokio::time::timeout(ANSWER_IN, client.request(req, MAX_ANSWER))
            .await
            .map_err(|_| "no answer in 30 seconds".to_owned())?
            .map_err(|e| e.message)?;
        let status = resp.status();
        if !status.is_success() {
            let wait = (resp.headers().get(http::header::RETRY_AFTER))
                .and_then(|v| v.to_str().ok()?.trim().parse().ok())
                .unwrap_or(HOUR)
                .clamp(HOUR, DAY);
            // The body is not quoted: it may repeat what was sent.
            let why = match status.as_u16() {
                401 | 403 => {
                    return Err(Refused {
                        why: "it refuses the API key".into(),
                        wait: KEY_REFUSED,
                    });
                }
                429 => "its limit for this key is reached".to_owned(),
                n => format!("it answered HTTP {n}"),
            };
            return Err(Refused { why, wait });
        }
        let (new, last) = page(resp.body())?;
        found.extend(new);
        match last {
            None => return Ok(true),
            // It goes into the next address.
            Some(id) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()) => {
                *after = id;
            }
            Some(_) => return Err("an answer whose place can't be read".to_owned().into()),
        }
    }
    Ok(false)
}

/// What came of one round's questions.
struct Asked {
    /// When the last one was over. The hour counts from here, so that no 60 minutes hold two rounds.
    at: u64,
    wait: u64,
    /// Everything up to the newest was read.
    whole: bool,
    failed: Option<String>,
}

impl Kept {
    /// Writes down what came of a round that began at `now`.
    fn heard(&mut self, a: Asked, now: u64) {
        self.not_before = a.at + a.wait;
        self.watch.last_try = Some(a.at);
        self.watch.since = self.watch.since.or(Some(now));
        if a.failed.is_none() && a.whole {
            self.watch.last_answer = Some(now);
        }
        self.watch.last_error = a.failed;
    }
}

/// Asks for each of `names`, up to the first question that fails.
async fn ask_all(
    client: &Client,
    base: &str,
    key: &str,
    names: [&str; 2],
    after: &mut BTreeMap<String, String>,
    found: &mut Vec<CloudCtCertificate>,
) -> Asked {
    let (mut wait, mut whole, mut failed) = (HOUR, true, None);
    for name in names {
        let after = after.entry(name.to_owned()).or_default();
        match ask(client, base, key, name, after, found).await {
            Ok(done) => whole &= done,
            Err(e) => {
                (wait, failed) = (e.wait, Some(e.why));
                break;
            }
        }
    }
    Asked {
        at: unix_now(),
        wait,
        whole,
        failed,
    }
}

// ---- The judgement (ADR-1183 point 6) -------------------------------------------------------

/// How much somebody is needed; an acknowledgement holds up to the level that it was given at.
fn rank(level: &str) -> u8 {
    match level {
        "" | "known" => 0,
        "waiting" => 1,
        "warning" => 2,
        "severe" => 3,
        _ => 4,
    }
}

/// `(level, reason, node)` for a certificate that was first seen at `c.first_seen`.
fn judge(
    c: &CloudCtCertificate,
    h: &Home<'_>,
    now: u64,
) -> (&'static str, &'static str, Option<String>) {
    let ui = format!("{}.{}", h.slug, h.suffix).to_ascii_lowercase();
    let dns = site_of(h.slug, h.suffix);
    let in_site = |n: &str, site: &str| {
        n.strip_suffix(site)
            .is_some_and(|below| below.is_empty() || below.ends_with('.'))
    };
    let (mut names_ui, mut names_other) = (false, c.names.is_empty());
    for n in &c.names {
        if in_site(n, &ui) {
            names_ui = true;
        } else if !in_site(n, &dns) {
            names_other = true;
        }
    }
    if names_other {
        return ("alarm", "other_names", None);
    }
    if let Some(own) = h.own.iter().find(|o| o.key_sha256 == c.key_sha256) {
        let node = own.node.clone().or_else(|| Some(own.node_id.clone()));
        let what = if own.removed {
            "removed_node"
        } else {
            "member"
        };
        return ("known", what, node);
    }
    if c.not_before < h.linked_at && c.first_seen <= h.linked_at.saturating_add(BEFORE_LINK) {
        return ("warning", "before_link", None);
    }
    if !h.away.is_empty() && now < c.first_seen.saturating_add(MEMBER_AWAY) {
        return ("waiting", "member_away", Some(h.away.join(", ")));
    }
    if names_ui {
        return ("alarm", "ui_name", None);
    }
    // Until the cloud's signed log says which one is the resolver's (CLD-928), nothing more is known.
    if h.resolver {
        ("warning", "resolver_expected", None)
    } else {
        ("severe", "unexplained", None)
    }
}

/// Judges all that is kept anew, drops what ended a week ago, and returns what needs somebody and did not
/// before.
fn judge_all(all: &mut Vec<CloudCtCertificate>, h: &Home<'_>, now: u64) -> Vec<CloudCtCertificate> {
    all.retain(|c| c.not_after.saturating_add(7 * DAY) >= now);
    let mut new = Vec::new();
    for c in all.iter_mut() {
        let was = rank(&c.level);
        let (level, reason, node) = judge(c, h, now);
        (c.level, c.reason, c.node) = (level.to_owned(), reason.to_owned(), node);
        // Every certificate that a home got before it kept a record was for its DNS site.
        c.before_record = reason == "unexplained" && c.not_before < h.recorded_since;
        if c.acknowledged_level
            .as_deref()
            .is_some_and(|a| rank(a) < rank(level))
        {
            (c.acknowledged_at, c.acknowledged_by, c.acknowledged_level) = (None, None, None);
        }
        // A new one has no level yet.
        if rank(level) >= 2 && was < rank(level) && c.acknowledged_at.is_none() {
            new.push(c.clone());
        }
    }
    all.sort_by(|a, b| {
        (needs(b), rank(&b.level), b.not_after, &b.id).cmp(&(
            needs(a),
            rank(&a.level),
            a.not_after,
            &a.id,
        ))
    });
    all.truncate(MAX);
    new
}

/// Whether somebody still has to look at it.
fn needs(c: &CloudCtCertificate) -> bool {
    rank(&c.level) >= 2 && c.acknowledged_at.is_none()
}

/// Takes `found` in; one that is known keeps when it was seen and who acknowledged it.
fn take(all: &mut Vec<CloudCtCertificate>, found: Vec<CloudCtCertificate>, now: u64) {
    for mut c in found {
        if c.not_after < now || all.iter().any(|o| o.id == c.id) {
            continue;
        }
        c.first_seen = now;
        all.push(c);
    }
}

fn days(c: &CloudCtCertificate) -> String {
    let day = |t: u64| wrendns_api::time::format_us(t.saturating_mul(1_000_000));
    let day = |t: u64| day(t).chars().take(10).collect::<String>();
    format!("{} to {}", day(c.not_before), day(c.not_after))
}

/// One line that names the certificate: its names, its dates and its hash.
fn line(c: &CloudCtCertificate) -> String {
    let mut names = c
        .names
        .iter()
        .take(4)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if c.names.len() > 4 {
        names.push_str(" and more");
    }
    format!("{names}; {}; SHA-256 {}", days(c), c.certificate_sha256)
}

// ---- What the node does with it -------------------------------------------------------------

/// The cluster's link; `None` when there is none, or it is being ended. An error means that nobody knows, and
/// never that there is none: whoever took it so would end an alarm. Reads the disk.
fn link(src: &Sources, cluster: &Cluster) -> Result<Option<CloudState>, String> {
    // These have no link of their own.
    if cluster.identity.meta.witness || cluster.is_ephemeral() {
        return Ok(None);
    }
    let bound = super::sync::identity_of(src, cluster)?
        .load_binding()
        .map_err(|e| e.to_string())?;
    Ok(bound.map(|b| b.state).filter(|s| s.unlink.is_none()))
}

fn home_of(s: &CloudState) -> String {
    format!("{}.{}", s.binding.slug, s.binding.suffix).to_ascii_lowercase()
}

/// Says once an hour that a pass changed nothing because something can't be read.
fn unread(what: &str, why: &str) {
    static SAID: Mutex<u64> = Mutex::new(0);
    let mut said = SAID.lock().unwrap_or_else(PoisonError::into_inner);
    let now = unix_now();
    if now.abs_diff(*said) >= HOUR {
        *said = now;
        warn!("the certificate watch changes nothing for now, {what} can't be read: {why}");
    }
}

fn data_dir(src: &Sources) -> PathBuf {
    PathBuf::from(src.config.load().node.data_dir.as_str())
}

/// The answer while nobody knows. It names no home, so no member takes it over.
fn unreadable() -> CloudCtWatch {
    CloudCtWatch {
        state: "unreadable".into(),
        ..CloudCtWatch::default()
    }
}

/// The watch as this node knows it, for the API and for the members that copy it from the primary.
pub(crate) fn view(src: &Sources) -> CloudCtWatch {
    let linked = match src.cluster.as_ref().map_or(Ok(None), |c| link(src, c)) {
        Ok(Some(state)) => home_of(&state),
        Ok(None) => return CloudCtWatch::default(),
        Err(_) => return unreadable(),
    };
    let Ok(kept) = load(&data_dir(src)) else {
        return unreadable();
    };
    let mut w = if kept.home == linked {
        kept.watch
    } else {
        CloudCtWatch::default()
    };
    w.home = linked;
    let state = if !src.secrets.exists(wrendns_api::secrets_api::CT_SEARCH_KEY) {
        "off"
    } else if w.last_error.is_some() {
        "failing"
    } else if w.last_answer.is_none() {
        "waiting"
    } else {
        "on"
    };
    state.clone_into(&mut w.state);
    w
}

/// Blocks remote sign-in on this node while an alarm waits for an admin, and frees it when none does.
/// An alarm that something else raised is left alone. A watch that has had no full answer yet ends nothing,
/// for it may have lost what it knew; `gone`: the home of the alarm is this node's no more, and it ends.
fn apply(src: &Sources, w: &CloudCtWatch, gone: bool, now: u64) {
    let Some(auth) = src.auth.get() else { return };
    let Ok(is) = auth.hosted_settings() else {
        return;
    };
    let mine = is
        .ct_alert_reason
        .as_deref()
        .is_some_and(|r| r.starts_with(ALARM));
    let alarm = w
        .certificates
        .iter()
        .find(|c| c.level == "alarm" && needs(c));
    let done = match alarm {
        Some(c) if !is.ct_alert_active => auth.raise_ct_alert(&format!("{ALARM}{}", line(c)), now),
        None if is.ct_alert_active && mine && (gone || w.last_answer.is_some()) => {
            let by = (w.certificates.iter())
                .filter(|c| c.level == "alarm")
                .max_by_key(|c| c.acknowledged_at)
                .and_then(|c| c.acknowledged_by.clone());
            auth.state()
                .ack_ct_alert(by.as_deref().unwrap_or("cloud-ct"), now)
                .map_err(|e| Problem::internal(e.to_string()))
        }
        _ => return,
    };
    if let Err(e) = done {
        warn!("the certificate alarm can't be stored: {}", e.detail);
    }
}

/// Says what is new in the log and as a marker.
fn tell(new: &[CloudCtCertificate]) {
    for c in new {
        warn!(
            level = c.level,
            reason = c.reason,
            "certificate watch: {}",
            line(c)
        );
        let text = format!("{}: {}", headline(&c.reason), line(c));
        crate::annotations::record(wrendns_api::annotations_api::marker(
            "cloud.certificate",
            crate::annotations::now_ms(),
            text.chars().take(400).collect::<String>(),
        ));
    }
}

fn headline(reason: &str) -> &'static str {
    match reason {
        "other_names" => "A certificate for this home's names that covers others too",
        "ui_name" => "A certificate for the web UI's name that this home did not ask for",
        "before_link" => "A certificate from before this home was linked",
        "resolver_expected" => "A certificate for the DNS site, probably the cloud resolver's",
        _ => "A certificate for the DNS site that this home did not ask for",
    }
}

/// The admin's API key.
enum Key {
    Is(crate::secrets::value::SecretValue),
    /// There is one, and it can't be read now: nobody is asked, and it is not a new one later.
    Unread,
    NotSet,
}

/// What a round begins with: the link, the API key if there is one, and what is stored. `None` when any of
/// it can't be read, and then nothing is asked either. Reads the disk.
fn known(src: &Sources, cluster: &Cluster) -> Option<(CloudState, Key, Kept)> {
    // Read a moment ago by `pass`; if either can't be now, the next pass tries again.
    let state = link(src, cluster).ok()??;
    // Without the home's own record its own certificates would look like somebody else's.
    if let Err(e) = own_certs::readable(&data_dir(src)) {
        unread("the home's own record", &e.to_string());
        return None;
    }
    let kept = load(&data_dir(src)).map_err(|e| unread("what it stored", &e.to_string()));
    let key = match src.secrets.get_ct_search_key() {
        Ok(k) => Key::Is(k),
        Err(_) if src.secrets.exists(wrendns_api::secrets_api::CT_SEARCH_KEY) => Key::Unread,
        Err(_) => Key::NotSet,
    };
    Some((state, key, kept.ok()?))
}

/// One round on the primary: the search if it is due, and the judgement of all that is known.
async fn round(src: &Arc<Sources>, cluster: &Arc<Cluster>, client: &Client, base: &str) {
    let (s, c) = (Arc::clone(src), Arc::clone(cluster));
    let begin = tokio::task::spawn_blocking(move || known(&s, &c));
    let Ok(Some((state, key, mut kept))) = begin.await else {
        return;
    };
    let (slug, suffix) = (&state.binding.slug, &state.binding.suffix);
    let (home, site) = (home_of(&state), site_of(slug, suffix));
    let moved = !kept.home.is_empty() && kept.home != home;
    if kept.home != home {
        kept = Kept {
            home: home.clone(),
            ..Kept::default()
        };
    }
    let now = unix_now();
    let mut found = Vec::new();
    let mut asked = None;
    // A clock that was set back must not silence it for long.
    let due = now >= kept.not_before || kept.not_before > now + DAY;
    let off = matches!(key, Key::NotSet);
    if let (Key::Is(key), true) = (key, due) {
        let (dir, name) = (data_dir(src), home.clone());
        let taken = tokio::task::spawn_blocking(move || take_the_hour(&dir, &name, now));
        if !taken.await.unwrap_or(false) {
            return;
        }
        let names = [home.as_str(), site.as_str()];
        asked = Some(
            ask_all(
                client,
                base,
                key.expose(),
                names,
                &mut kept.after,
                &mut found,
            )
            .await,
        );
    }
    let unknown = |all: &[CloudCtCertificate]| {
        (all.iter()).any(|c| c.level != "known" && now < c.first_seen + MEMBER_AWAY + HOUR)
    };
    // The members' newest keys, before anything is called unknown.
    let away = if !found.is_empty() || unknown(&kept.watch.certificates) {
        own_certs::gather(src, cluster).await
    } else {
        Vec::new()
    };
    let (s, c) = (Arc::clone(src), Arc::clone(cluster));
    let done = tokio::task::spawn_blocking(move || {
        let _one = changing();
        let dir = data_dir(&s);
        // An acknowledgement may have come while the search was asked.
        let stored = match load(&dir) {
            Ok(s) => s,
            Err(e) => return unread("what it stored", &e.to_string()),
        };
        if stored.home == kept.home {
            kept.watch = stored.watch;
        }
        let before = kept.clone();
        if let Some(asked) = asked {
            kept.heard(asked, now);
        }
        if off {
            kept.not_before = 0;
            (kept.watch.since, kept.watch.last_error) = (None, None);
        }
        take(&mut kept.watch.certificates, found, now);
        let own = own_certs::list(
            &dir,
            &c.identity.meta.node_id,
            None,
            &own_certs::present(&c),
            now,
        );
        let new = judge_all(
            &mut kept.watch.certificates,
            &Home {
                slug: &state.binding.slug,
                suffix: &state.binding.suffix,
                linked_at: state.linked_at,
                own: &own,
                recorded_since: own_certs::since(&dir).unwrap_or(0),
                away: &away,
                resolver: policy_sync_on(&state),
            },
            now,
        );
        if kept != before {
            store(&dir, &kept);
        }
        tell(&new);
        apply(&s, &kept.watch, moved, now);
    });
    let _ = done.await;
}

/// One pass: the primary's round, or a member's copy of what the primary has. Without a link nothing is
/// kept and nothing is asked.
pub(crate) async fn pass(src: &Arc<Sources>, cluster: &Arc<Cluster>, client: &Client, base: &str) {
    let (s, c) = (Arc::clone(src), Arc::clone(cluster));
    let linked = tokio::task::spawn_blocking(move || {
        let linked = match link(&s, &c) {
            Ok(l) => l.map(|l| home_of(&l)),
            Err(e) => {
                unread("this home's link", &e);
                return None;
            }
        };
        let _one = changing();
        if linked.is_none() && path(&data_dir(&s)).exists() {
            let _ = std::fs::remove_file(path(&data_dir(&s)));
            apply(&s, &CloudCtWatch::default(), true, unix_now());
        }
        linked
    });
    let Ok(Some(home)) = linked.await else {
        return;
    };
    if cluster.is_primary() {
        if cluster.may_publish() {
            round(src, cluster, client, base).await;
        }
        return;
    }
    let Some(primary) = cluster.reachable_primary() else {
        return;
    };
    let Some(theirs) = crate::federated::ct_watch_of(cluster, &primary).await else {
        return;
    };
    // An answer about another home, or about none, says nothing of this one.
    if theirs.home != home {
        return;
    }
    let s = Arc::clone(src);
    let _ = tokio::task::spawn_blocking(move || {
        let _one = changing();
        let dir = data_dir(&s);
        let was = load(&dir).ok();
        let moved = (was.as_ref()).is_some_and(|w| !w.home.is_empty() && w.home != home);
        // The place in the search is not copied: a promoted node reads it once from the start, and what
        // it knows already keeps its acknowledgement. The hour goes on, since the key is the same.
        let now_kept = Kept {
            home,
            not_before: theirs.last_try.map_or(0, |t| t.saturating_add(HOUR)),
            watch: theirs,
            ..Kept::default()
        };
        if was.as_ref() != Some(&now_kept) {
            store(&dir, &now_kept);
        }
        apply(&s, &now_kept.watch, moved, unix_now());
    })
    .await;
}

/// Acknowledges exactly the certificates that `w` names, on the primary. The caller has checked who asks.
pub(crate) fn acknowledge(src: &Sources, w: &CtWatchAck) -> Result<CloudCtWatch, Problem> {
    let primary = src.cluster.as_ref().is_some_and(|c| c.is_primary());
    if !primary {
        return Err(Problem::new(
            Code::Conflict,
            "only the cluster's primary keeps the certificate watch",
        )
        .hint("Try again when the primary can be reached."));
    }
    let dir = data_dir(src);
    let now = unix_now();
    {
        let _one = changing();
        let mut kept = load(&dir).map_err(|e| {
            Problem::internal(format!(
                "what the certificate watch stored can't be read: {e}"
            ))
        })?;
        let all = &mut kept.watch.certificates;
        if let Some(id) = w.ids.iter().find(|id| !all.iter().any(|c| c.id == **id)) {
            return Err(Problem::invalid(format!(
                "`ids`: the watch has no certificate `{}`",
                id.chars().take(64).collect::<String>()
            )));
        }
        for c in all.iter_mut().filter(|c| w.ids.contains(&c.id) && needs(c)) {
            c.acknowledged_at = Some(now);
            c.acknowledged_by = Some(w.by.clone());
            c.acknowledged_level = Some(c.level.clone());
        }
        store(&dir, &kept);
        apply(src, &kept.watch, false, now);
    }
    Ok(view(src))
}

/// What health says of the watch. An alarm has its own reason, which also blocks remote sign-in.
pub(crate) fn health(w: &CloudCtWatch, now: u64) -> Vec<HealthReason> {
    let one = |level: &str, code: &str, summary: String| {
        crate::health::reason(level, code, summary, "#/settings?tab=cloud")
    };
    let mut out = Vec::new();
    match w.state.as_str() {
        "" | "unreadable" => return out,
        "off" => out.push(one(
            crate::health::INFO,
            "ct_watch_off",
            "The certificate watch is off: nobody would notice a certificate for this home's cloud names that it did not ask for. It needs an API key of your own.".into(),
        )),
        "failing" if w.last_answer.max(w.since).is_none_or(|t| now.saturating_sub(t) >= SILENT) => {
            out.push(one(
                crate::health::DEGRADED,
                "ct_watch_failing",
                format!(
                    "The certificate watch has had no good answer for a day: {}. DNS is unaffected.",
                    w.last_error.as_deref().unwrap_or("no answer")
                ),
            ));
        }
        _ => {}
    }
    for c in w.certificates.iter().filter(|c| needs(c)).take(8) {
        let (level, text) = match c.level.as_str() {
            "severe" => (
                crate::health::SEVERE,
                "This home did not ask for it, and nobody else should have: whoever has its key can pose as this home's DNS site until it ends.",
            ),
            "warning" if c.reason == "resolver_expected" => (
                crate::health::DEGRADED,
                "The cloud resolver answers for this home and has a certificate of its own, so one like it is to be expected.",
            ),
            "warning" => (
                crate::health::DEGRADED,
                "Whoever had this name before, or this home before it was built anew, has its key and can pose as this home until it ends.",
            ),
            _ => continue,
        };
        let own = if c.before_record {
            " It may be this home's own, from before WrenDNS kept a record."
        } else {
            ""
        };
        out.push(one(
            level,
            "cloud_certificate_unknown",
            format!("{}. {text}{own} ({})", headline(&c.reason), line(c)),
        ));
    }
    out
}

/// A pass every minute until `stop`. The search itself is asked once an hour at most.
pub(crate) async fn run(src: Arc<Sources>, mut stop: watch::Receiver<bool>) {
    static CLIENT: LazyLock<Option<Client>> = LazyLock::new(|| {
        Client::new(crate::node_resolver::shared(), &[])
            .map_err(|e| warn!("the certificate watch can't run: {e}"))
            .ok()
    });
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        if let (Some(cluster), Some(client)) = (&src.cluster, CLIENT.as_ref()) {
            pass(&src, cluster, client, SEARCH).await;
        }
    }
}

#[cfg(test)]
#[path = "ct_watch_tests.rs"]
mod tests;
