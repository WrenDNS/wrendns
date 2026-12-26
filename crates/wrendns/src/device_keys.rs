// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-923, FLT-006, DNS-901 (T36.8a; spec/14 §6.6; ADR-1177) - the keys of roaming devices: made,
//! rotated and revoked by the node that takes the writes (a standalone node or the primary).
//!
//! A key is a DoH key or a DoT label: 26 random characters of `a-z` and `2-7`, with a random key ID
//! that means nothing else and is never used again. It belongs to the device's registry ID
//! (`[[client]] id`), so a rename keeps it. The value is returned once, by the call that makes it.
//! What is stored is a row of the node-managed kind `device_key`, by key ID: the SHA-256 of a DoH
//! key, or the label. The rows travel to the members in the manifest's node-managed blob, which an
//! older member skips (it would refuse the key), so the first key waits for every member
//! (`Feature::DeviceKeys`); a revocation never waits.
//!
//! **A revoked key leaves a row** with its key ID and the time, and no value: a promoted primary
//! inherits it, and nothing makes the key valid again. The oldest of these rows are dropped past
//! [`MAX_REVOKED`].
//!
//! Nothing here is on the DNS path (CLU-004): the lookup is [`crate::key_gate`]'s, on the table that
//! the configuration in force was built into.

use std::collections::HashSet;
use std::path::Path;

use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use tracing::warn;
use wrendns_config::Config;
use wrendns_config::device_key::{
    DeviceKey, KEY_CHARS, KeySecret, MAX_KEYS, MAX_KEYS_PER_DEVICE, is_key,
};
use wrendns_store::state::{ManagedError, State};

/// The node-managed kind (by key ID, in hexadecimal).
pub(crate) const KIND: &str = "device_key";
/// Who the version history names when the node ends keys itself (a grace that is over, a device
/// that is gone).
const BY: &str = "wrendns (device keys)";
/// The most rows kept of revoked keys.
pub(crate) const MAX_REVOKED: usize = 1024;
/// The longest grace of a rotation (30 days), so that an old value always ends.
pub(crate) const MAX_GRACE_SECS: u64 = 30 * 86_400;

/// Which of the two values a key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Transport {
    /// The DNS label before the server's name.
    Dot,
    /// The last part of the DoH path.
    Doh,
}

/// A stored row's body. `value` is the DoT label or the DoH key's SHA-256 in hexadecimal, and is
/// empty once the key is revoked.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Row {
    device: String,
    transport: Transport,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    value: String,
    created: u64,
    /// After a rotation: when the old value ends. 0: no end.
    #[serde(default, skip_serializing_if = "is_zero")]
    until: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    revoked: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
const fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Row {
    /// In force at `now`.
    const fn live(&self, now: u64) -> bool {
        self.revoked == 0 && (self.until == 0 || now < self.until)
    }

    /// The row a revoked key leaves.
    fn ended(&self, now: u64) -> Self {
        Self {
            value: String::new(),
            until: 0,
            revoked: now.max(1),
            ..self.clone()
        }
    }

    fn body(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// A key as a person or an agent may see it: never its value or its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyInfo {
    pub(crate) key_id: String,
    pub(crate) device: String,
    pub(crate) transport: Transport,
    pub(crate) created: u64,
    pub(crate) until: u64,
}

/// A key just made. `value` is shown once; it is in no log (`Debug` leaves it out).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Made {
    pub(crate) info: KeyInfo,
    pub(crate) value: String,
    pub(crate) version: u64,
}

impl std::fmt::Debug for Made {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Made")
            .field("info", &self.info)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Why nothing was made or changed.
#[derive(Debug)]
pub(crate) enum KeyError {
    /// No configured device holds the registry ID.
    NoDevice,
    /// No key in force has the key ID.
    NoKey,
    /// The device has [`MAX_KEYS_PER_DEVICE`] keys.
    DeviceFull,
    /// The cluster has [`MAX_KEYS`] keys.
    ClusterFull,
    /// The key was rotated already and ends at the end of its grace.
    Rotated,
    /// The system gave no random bytes.
    Random,
    Store(ManagedError),
}

impl From<ManagedError> for KeyError {
    fn from(e: ManagedError) -> Self {
        Self::Store(e)
    }
}

/// 26 characters of 5 random bits each, and a key ID.
fn random() -> Result<(String, [u8; 16]), KeyError> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut b = [0u8; KEY_CHARS + 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| KeyError::Random)?;
    let (key, id) = b.split_at(KEY_CHARS);
    let value = key
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
        .collect();
    let mut key_id = [0; 16];
    key_id.copy_from_slice(id);
    Ok((value, key_id))
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// `N` bytes from exactly `2 * N` lowercase hexadecimal characters.
fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let ok = s.len() == 2 * N && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    if !ok {
        return None;
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The rows of `state`, by key ID (a row that does not read is skipped).
fn rows(state: &State) -> Result<Vec<(String, Row)>, KeyError> {
    Ok(state
        .managed(KIND)
        .map_err(|e| KeyError::Store(e.into()))?
        .into_iter()
        .filter_map(|m| Some((m.name, serde_json::from_str(&m.body).ok()?)))
        .collect())
}

fn info(key_id: &str, r: &Row) -> KeyInfo {
    KeyInfo {
        key_id: key_id.to_owned(),
        device: r.device.clone(),
        transport: r.transport,
        created: r.created,
        until: r.until,
    }
}

fn registry(cfg: &Config) -> HashSet<&str> {
    cfg.client
        .iter()
        .filter_map(|c| c.id.as_ref().map(wrendns_config::SafeString::as_str))
        .collect()
}

/// A new row for `device`, with its key ID and its value.
fn fresh(device: &str, transport: Transport, now: u64) -> Result<(String, Row, String), KeyError> {
    let (value, key_id) = random()?;
    let stored = match transport {
        Transport::Dot => value.clone(),
        Transport::Doh => hex(&crate::key_gate::doh_sha256(&value)),
    };
    let row = Row {
        device: device.to_owned(),
        transport,
        value: stored,
        created: now,
        until: 0,
        revoked: 0,
    };
    Ok((hex(&key_id), row, value))
}

/// Refuses one key more than a device or the cluster may have.
fn room(rows: &[(String, Row)], device: &str, now: u64) -> Result<(), KeyError> {
    let live = || rows.iter().filter(|(_, r)| r.live(now));
    if live().filter(|(_, r)| r.device == device).count() >= MAX_KEYS_PER_DEVICE {
        return Err(KeyError::DeviceFull);
    }
    if live().count() >= MAX_KEYS {
        return Err(KeyError::ClusterFull);
    }
    Ok(())
}

/// Refuses what [`create`] would refuse (a dry run asks this alone).
pub(crate) fn may_create(
    state: &State,
    cfg: &Config,
    device: &str,
    now: u64,
) -> Result<(), KeyError> {
    if !registry(cfg).contains(device) {
        return Err(KeyError::NoDevice);
    }
    room(&rows(state)?, device, now)
}

/// Refuses what [`rotate`] would refuse (a dry run asks this alone).
pub(crate) fn may_rotate(
    state: &State,
    cfg: &Config,
    key_id: &str,
    grace: u64,
    now: u64,
) -> Result<(), KeyError> {
    rotatable(state, cfg, key_id, grace, now).map(|_| ())
}

/// The row to rotate. With a grace, both values count for a while.
fn rotatable(
    state: &State,
    cfg: &Config,
    key_id: &str,
    grace: u64,
    now: u64,
) -> Result<Row, KeyError> {
    let all = rows(state)?;
    let (_, old) = all
        .iter()
        .find(|(id, r)| id == key_id && r.live(now))
        .ok_or(KeyError::NoKey)?;
    if old.until != 0 {
        return Err(KeyError::Rotated);
    }
    if !registry(cfg).contains(old.device.as_str()) {
        return Err(KeyError::NoDevice);
    }
    if grace != 0 {
        room(&all, &old.device, now)?;
    }
    Ok(old.clone())
}

/// REQ: CLD-923 - makes a key for the registry device `device` of `cfg`.
pub(crate) fn create(
    state: &State,
    cfg: &Config,
    device: &str,
    transport: Transport,
    now: u64,
    by: &str,
) -> Result<Made, KeyError> {
    may_create(state, cfg, device, now)?;
    let (key_id, row, value) = fresh(device, transport, now)?;
    let version = state.put_managed(KIND, &key_id, &row.body(), None, None, now, by)?;
    Ok(Made {
        info: info(&key_id, &row),
        value,
        version,
    })
}

/// REQ: CLD-923 (ADR-1177 point 4) - makes a new value for the device of `key_id` and lets the old one
/// work for `grace` seconds more (at most [`MAX_GRACE_SECS`]; 0 ends it at once), in one write.
pub(crate) fn rotate(
    state: &State,
    cfg: &Config,
    key_id: &str,
    grace: u64,
    now: u64,
    by: &str,
) -> Result<Made, KeyError> {
    let old = rotatable(state, cfg, key_id, grace, now)?;
    let replaced = if grace == 0 {
        old.ended(now)
    } else {
        Row {
            until: now.saturating_add(grace.min(MAX_GRACE_SECS)),
            ..old.clone()
        }
    };
    let (new_id, row, value) = fresh(&old.device, old.transport, now)?;
    let version = state.put_managed_batch(
        &[
            (KIND, &new_id, &row.body()),
            (KIND, key_id, &replaced.body()),
        ],
        None,
        now,
        by,
    )?;
    Ok(Made {
        info: info(&new_id, &row),
        value,
        version,
    })
}

/// REQ: CLD-923 - ends `key_id` now. Returns what it was and the configuration version.
pub(crate) fn revoke(
    state: &State,
    key_id: &str,
    now: u64,
    by: &str,
) -> Result<(KeyInfo, u64), KeyError> {
    let all = rows(state)?;
    let (_, old) = all
        .iter()
        .find(|(id, r)| id == key_id && r.revoked == 0)
        .ok_or(KeyError::NoKey)?;
    let version = state.put_managed(KIND, key_id, &old.ended(now).body(), None, None, now, by)?;
    Ok((info(key_id, old), version))
}

/// The keys of `state` in force at `now`.
pub(crate) fn list(state: &State, now: u64) -> Result<Vec<KeyInfo>, KeyError> {
    Ok(rows(state)?
        .iter()
        .filter(|(_, r)| r.live(now))
        .map(|(id, r)| info(id, r))
        .collect())
}

/// One row as the policy reads it, unless it is revoked or damaged.
fn of_row(key_id: &str, r: &Row) -> Option<DeviceKey> {
    if r.revoked != 0 {
        return None;
    }
    let secret = match r.transport {
        Transport::Dot => KeySecret::Label(is_key(&r.value).then(|| r.value.as_str().into())?),
        Transport::Doh => KeySecret::DohSha256(unhex(&r.value)?),
    };
    Some(DeviceKey {
        key_id: unhex(key_id)?,
        device: r.device.as_str().into(),
        secret,
        created: r.created,
        until: r.until,
    })
}

/// The keys this node keeps, for the configuration it builds.
pub(crate) fn keys_of(state: &State) -> Vec<DeviceKey> {
    match rows(state) {
        Ok(rows) => rows.iter().filter_map(|(id, r)| of_row(id, r)).collect(),
        Err(e) => {
            warn!("the device keys are unavailable: {e:?}");
            Vec::new()
        }
    }
}

/// The keys of a blob's entries, for a member's configuration.
pub(crate) fn keys_of_entries(entries: &[crate::node_managed::Entry]) -> Vec<DeviceKey> {
    entries
        .iter()
        .filter(|e| e.kind == KIND)
        .filter_map(|e| of_row(&e.name, &serde_json::from_value(e.body.clone()).ok()?))
        .collect()
}

/// REQ: CLD-923 (spec/14 §6.6) - what the broker is told, each in the order of the key IDs: the labels in
/// force of configured devices, and the revoked keys that were labels. While the policy sync is on, also
/// the IDs of the DoH keys, with an empty label, so that a revocation reaches the cloud at once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Told {
    pub(crate) labels: Vec<([u8; 16], String)>,
    pub(crate) revoked: Vec<[u8; 16]>,
}

/// [`Told`] of `state` at `now`, for the devices of `cfg`.
pub(crate) fn told(state: &State, cfg: &Config, now: u64) -> Result<Told, String> {
    let ids = registry(cfg);
    let doh = cfg.cloud.sync.enabled;
    let mut out = Told::default();
    for (key_id, r) in rows(state).map_err(|e| format!("{e:?}"))? {
        let Some(id) = unhex::<16>(&key_id).filter(|_| doh || r.transport == Transport::Dot) else {
            continue;
        };
        if r.revoked != 0 {
            out.revoked.push(id);
        } else if r.live(now) && ids.contains(r.device.as_str()) {
            match r.transport {
                Transport::Dot if is_key(&r.value) => out.labels.push((id, r.value)),
                Transport::Doh => out.labels.push((id, String::new())),
                Transport::Dot => {}
            }
        }
    }
    out.labels.sort_unstable();
    out.revoked.sort_unstable();
    Ok(out)
}

/// REQ: CLD-923, CLU-013 - the keys in the `state.db` of `cfg`'s node; `None` when it has none to read.
pub(crate) fn keys_at(cfg: &Config) -> Option<Vec<DeviceKey>> {
    let path = Path::new(cfg.node.data_dir.as_str()).join("state.db");
    path.is_file()
        .then(|| State::open(&path).ok())
        .flatten()
        .map(|s| keys_of(&s))
}

/// REQ: CLD-923, CLU-013 - the blob `pinned` of an older version with the device keys of `now`: a pin
/// changes the configuration, and must not make a revoked key valid again.
/// Without a key in either, `pinned` as it is. A version from before the blob gets one for the keys.
pub(crate) fn with_keys_of(pinned: Option<Vec<u8>>, now: &[u8]) -> Option<Vec<u8>> {
    let has =
        |b: &[u8]| crate::node_managed::parse(b).is_ok_and(|e| e.iter().any(|e| e.kind == KIND));
    if !has(now) && !pinned.as_deref().is_some_and(has) {
        return pinned;
    }
    let base = pinned.unwrap_or_else(|| crate::node_managed::encode(&[]));
    Some(crate::node_managed::with_kind_of(&base, now, KIND))
}

/// REQ: CLD-923 (ADR-1179) - the registry IDs that a stored row still holds although `cfg` may not
/// show them: every device made through the API, also one whose row does not read, and the kept ID
/// of a device that a file still names. `None` when the store cannot tell.
pub(crate) fn still_stored(state: &State, cfg: &Config) -> Option<Vec<String>> {
    let mut bodies: Vec<String> = state
        .managed(crate::managed::CLIENT)
        .ok()?
        .into_iter()
        .map(|m| m.body)
        .collect();
    let kept = state.managed(crate::client_ids::KIND).ok()?;
    let named = |n: &str| cfg.client.iter().any(|c| c.name.as_str() == n);
    bodies.extend(kept.into_iter().filter(|m| named(&m.name)).map(|m| m.body));
    Some(bodies)
}

/// REQ: CLD-923 (ADR-1179) - on the node that takes the writes: ends the keys whose grace is over and
/// those of removed devices, and drops the oldest rows of revoked keys past [`MAX_REVOKED`]. The
/// lookup refuses such keys already, so nothing waits for this. Returns whether it wrote.
///
/// Ending a key cannot be undone, and its value was shown only once. So a device is removed only
/// when `cfg` is the `whole` configuration, not a fallback, and no stored row holds its ID.
pub(crate) fn tidy(state: &State, cfg: &Config, whole: bool, now: u64) -> bool {
    let Ok(all) = rows(state) else {
        return false;
    };
    let ids = registry(cfg);
    let stored = if whole {
        still_stored(state, cfg)
    } else {
        None
    };
    let gone = |device: &str| {
        !ids.contains(device)
            && stored
                .as_ref()
                .is_some_and(|b| !b.iter().any(|b| b.contains(device)))
    };
    let ended: Vec<(&str, String)> = all
        .iter()
        .filter(|(_, r)| r.revoked == 0 && (!r.live(now) || gone(&r.device)))
        .map(|(id, r)| (id.as_str(), r.ended(now).body()))
        .collect();
    let mut revoked: Vec<(u64, &str)> = all
        .iter()
        .filter(|(_, r)| r.revoked != 0)
        .map(|(id, r)| (r.revoked, id.as_str()))
        .collect();
    revoked.sort_unstable();
    let over = (revoked.len() + ended.len()).saturating_sub(MAX_REVOKED);
    let removes: Vec<(&str, &str)> = revoked
        .iter()
        .take(over)
        .map(|(_, id)| (KIND, *id))
        .collect();
    if ended.is_empty() && removes.is_empty() {
        return false;
    }
    let puts: Vec<(&str, &str, &str)> = ended
        .iter()
        .map(|(id, b)| (KIND, *id, b.as_str()))
        .collect();
    match state.put_and_remove_managed(&puts, &removes, None, now, BY, None) {
        Ok(_) => true,
        Err(e) => {
            warn!("ended device keys can't be recorded now: {e}");
            false
        }
    }
}

/// [`tidy`] on the `state.db` of `cfg`'s node, if it has one.
pub(crate) fn tidy_at(cfg: &Config, whole: bool) -> bool {
    let path = Path::new(cfg.node.data_dir.as_str()).join("state.db");
    if !path.is_file() {
        return false;
    }
    match State::open(&path) {
        Ok(state) => tidy(&state, cfg, whole, wrendns_verdict::unix_now()),
        Err(e) => {
            warn!("ended device keys can't be recorded now: {e}");
            false
        }
    }
}

#[cfg(test)]
#[path = "device_keys_tests.rs"]
mod tests;
