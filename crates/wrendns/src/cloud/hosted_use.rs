// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903 (T36.7; ADR-1186; ADR-1051 point 4; ADR-102) — which devices used the names of this
//! node's DNS site in the last 30 days, for the list that an admin moves them by before an unlink.
//!
//! The listeners note a connection under such a name once, when it is opened ([`HostedCert`]); nothing
//! here is on the path of a query. Every minute, and when the list is read, the notes become devices by
//! the rules that a query on the same connection follows. At privacy level 1 and above nothing is kept.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::warn;
use wrendns_api::cloud_api::{CloudHostedDevice, HostedUse};
use wrendns_config::Config;
use wrendns_net::{HostedCert, HostedUser, RequestMeta};
use wrendns_store::state::State;

use super::hosted_cert::{self, HostedFiles};
use crate::http::Sources;
use crate::pipeline::{Pipeline, unix_now};

/// How far the list goes back.
const KEEP: u64 = 30 * 86_400;
/// Devices kept; past that the one that was seen longest ago goes.
const MAX: usize = 4096;
const EVERY: Duration = Duration::from_secs(60);
/// The least time between two writes, except at the end.
const FLUSH: u64 = 900;
/// Where `state.db` holds it; it is this node's own and changes no configuration version.
const META: &str = "hosted_use";

#[derive(Debug, Default, Serialize, Deserialize)]
struct Kept {
    since: u64,
    devices: BTreeMap<String, CloudHostedDevice>,
}

#[derive(Debug, Default)]
struct Inner {
    kept: Kept,
    loaded: bool,
    dirty: bool,
    flushed: u64,
}

/// The devices as this node knows them.
#[derive(Debug, Default)]
pub(crate) struct Users(Mutex<Inner>);

fn last(d: &CloudHostedDevice) -> u64 {
    d.last_at_home.max(d.last_away).unwrap_or(0)
}

/// Puts what `new` knows into `old`: the later times, and the name and address that came with them.
fn join(old: &mut CloudHostedDevice, new: CloudHostedDevice) {
    let newer = last(&new) >= last(old);
    if new.last_at_home >= old.last_at_home && new.address.is_some() {
        old.address = new.address;
    }
    if new.name.is_some() && (newer || old.name.is_none()) {
        old.name = new.name;
    }
    old.last_at_home = old.last_at_home.max(new.last_at_home);
    old.last_away = old.last_away.max(new.last_away);
}

fn add(all: &mut BTreeMap<String, CloudHostedDevice>, d: CloudHostedDevice) {
    match all.get_mut(&d.key) {
        Some(old) => join(old, d),
        None => {
            all.insert(d.key.clone(), d);
        }
    }
}

fn newest_first(all: BTreeMap<String, CloudHostedDevice>) -> Vec<CloudHostedDevice> {
    let mut v: Vec<_> = all.into_values().collect();
    v.sort_by_key(|d| std::cmp::Reverse(last(d)));
    v
}

/// The cluster's list from its members' own. Nobody knows when one of them keeps nothing, and it goes
/// back only as far as every member's does.
pub(crate) fn merge(parts: impl IntoIterator<Item = HostedUse>) -> HostedUse {
    let mut all = BTreeMap::new();
    let (mut known, mut since) = (true, None);
    for part in parts {
        known &= part.known;
        since = since.max(Some(part.since));
        for d in part.devices {
            add(&mut all, d);
        }
    }
    HostedUse {
        known: known && since.is_some(),
        since: since.unwrap_or(0),
        devices: if known { newest_first(all) } else { Vec::new() },
    }
}

/// The site of the certificate below `data_dir` and when it ends.
pub(crate) fn site(data_dir: &Path) -> Option<(String, u64)> {
    let files = HostedFiles::new(data_dir, Arc::default());
    let ends = files.validity()?.not_after;
    Some((files.site_in_use()?, u64::try_from(ends).unwrap_or(0)))
}

/// The name that a router or a DHCP lease has for `ip`.
fn lease_name(p: &Pipeline, ip: IpAddr) -> Option<String> {
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    [&p.router_leases, &p.dhcp_leases]
        .into_iter()
        .find_map(|l| l.load().get(&v4).and_then(|l| l.hostname.clone()))
}

/// The device of a connection. `None`: a relayed one with no key that this node knows, which is
/// refused every query, or this node itself.
fn device(p: &Pipeline, cfg: &Config, u: &HostedUser, at: u64) -> Option<CloudHostedDevice> {
    if !u.relayed && u.peer.is_loopback() {
        return None;
    }
    let meta = RequestMeta {
        peer: (u.peer, 0).into(),
        local: None,
        transport: u.transport,
        client_id: u.client_id,
        gated: u.gated,
    };
    let client = p
        .client_of(&meta, u.relayed)
        .and_then(|i| cfg.client.get(i));
    let key = match client {
        Some(c) => crate::device_last_seen::device_key(c),
        None if u.relayed => return None,
        None => p.neighbors.get(u.peer).map_or_else(
            || format!("ip:{}", u.peer),
            |m| {
                let hex: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
                format!("mac:{}", hex.join(":"))
            },
        ),
    };
    let home = (!u.relayed).then_some(at);
    Some(CloudHostedDevice {
        key,
        name: client
            .map(|c| c.name.as_str().to_owned())
            .or_else(|| home.and_then(|_| lease_name(p, u.peer))),
        address: home.map(|_| u.peer.to_string()),
        last_at_home: home,
        last_away: u.relayed.then_some(at),
    })
}

impl Users {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the notes of `cert`, and forgets what is older than 30 days. At privacy level 1 and above
    /// it forgets everything, in the state too.
    pub(crate) fn collect(
        &self,
        cert: &HostedCert,
        p: &Pipeline,
        cfg: &Config,
        state: Option<&State>,
        now: u64,
    ) {
        let seen = cert.take_users();
        let mut inner = self.inner();
        if !inner.loaded
            && let Some(st) = state
        {
            inner.load(st);
        }
        if cfg.telemetry.qlog.privacy_level >= 1 {
            let had = !inner.kept.devices.is_empty() || inner.kept.since != 0;
            inner.kept = Kept::default();
            inner.dirty = false;
            if had
                && let Some(st) = state
                && let Err(e) = st.meta_set(META, None)
            {
                warn!("the devices of the DNS site can't be deleted: {e}");
            }
            return;
        }
        // A clock that was set back starts the list anew rather than claiming a future time.
        if inner.kept.since == 0 || inner.kept.since > now {
            inner.kept.since = now;
            inner.dirty = true;
        }
        for (u, at) in &seen {
            if let Some(d) = device(p, cfg, u, *at) {
                add(&mut inner.kept.devices, d);
                inner.dirty = true;
            }
        }
        let from = now.saturating_sub(KEEP);
        inner.kept.devices.retain(|_, d| last(d) >= from);
        while inner.kept.devices.len() > MAX {
            let oldest = inner.kept.devices.values().min_by_key(|d| last(d));
            let Some(key) = oldest.map(|d| d.key.clone()) else {
                break;
            };
            inner.kept.devices.remove(&key);
        }
        if let Some(st) = state
            && now.saturating_sub(inner.flushed) >= FLUSH
        {
            inner.flush(st, now);
        }
    }

    /// [`Self::collect`] with this node's own parts, by the configuration `cfg`.
    pub(crate) fn take(&self, src: &Sources, cfg: &Config) {
        let state = src.auth.get().map(|a| a.state().as_ref());
        let cert = hosted_cert::shared();
        self.collect(&cert, &src.pipeline, cfg, state, unix_now());
    }

    /// Takes what is new and stores the list, at the end of the program.
    pub(crate) fn store(&self, src: &Sources) {
        self.take(src, &src.config.load());
        if let Some(a) = src.auth.get() {
            self.inner().flush(a.state(), unix_now());
        }
    }

    /// This node's list, with the names that the devices have now.
    pub(crate) fn read(&self, src: &Sources) -> HostedUse {
        let cfg = src.config.load();
        self.take(src, &cfg);
        self.list(&cfg, unix_now())
    }

    fn list(&self, cfg: &Config, now: u64) -> HostedUse {
        if cfg.telemetry.qlog.privacy_level >= 1 {
            return HostedUse::default();
        }
        let inner = self.inner();
        let mut all = inner.kept.devices.clone();
        for c in &cfg.client {
            if let Some(d) = all.get_mut(&crate::device_last_seen::device_key(c)) {
                d.name = Some(c.name.as_str().to_owned());
            }
        }
        HostedUse {
            known: true,
            since: inner.kept.since.max(now.saturating_sub(KEEP)),
            devices: newest_first(all),
        }
    }
}

impl Inner {
    fn load(&mut self, st: &State) {
        self.loaded = true;
        let stored = match st.meta_get(META) {
            Ok(s) => s.unwrap_or_default(),
            Err(e) => {
                warn!("the devices of the DNS site can't be read: {e}");
                return;
            }
        };
        if stored.is_empty() {
            return;
        }
        match serde_json::from_str::<Kept>(&stored) {
            Ok(old) => {
                self.kept.since = old.since;
                for (_, d) in old.devices {
                    add(&mut self.kept.devices, d);
                }
            }
            Err(e) => warn!("the stored devices of the DNS site are not used: {e}"),
        }
    }

    fn flush(&mut self, st: &State, now: u64) {
        if !self.dirty {
            return;
        }
        let stored = serde_json::to_string(&self.kept)
            .map_err(|e| e.to_string())
            .and_then(|s| st.meta_set(META, Some(&s)).map_err(|e| e.to_string()));
        match stored {
            Ok(()) => (self.dirty, self.flushed) = (false, now),
            Err(e) => warn!("the devices of the DNS site can't be stored: {e}"),
        }
    }
}

/// Collects every minute until `stop`.
pub(crate) async fn run(src: Arc<Sources>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        let s = Arc::clone(&src);
        let _ = tokio::task::spawn_blocking(move || {
            s.cloud.hosted_use.take(&s, &s.config.load());
        })
        .await;
    }
}

#[cfg(test)]
#[path = "hosted_use_tests.rs"]
mod tests;
