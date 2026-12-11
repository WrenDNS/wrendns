// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-920 (T31.11a; design `docs/design/cmdb-companion.md` sections 4.1 to 4.3 and 5.1 step 1)
//! - uid minting, the crosswalk, the location crosswalk and permanent aliases.
//!
//! A uid is `ci_<32 hex>`, 128 random bits, minted only here, once per resolved CI, and stored in
//! the crosswalk at once, so ingesting the same records again is a crosswalk hit and adds
//! nothing, and a rebuild never mints a second uid for a record that had one (the decision log
//! holds each mint). Matching beyond the crosswalk hit (steps 2 to 5 of section 5.1) is T31.12's:
//! until then a record that no crosswalk row holds and that carries a MAC, a serial or a stable
//! key mints a CI of its own, and a record with none stays unlinked (the review queue is T31.12's).

use rusqlite::{OptionalExtension, params};
use wrendns_observation::{Kind, Observation, SerialRank};

use crate::store::{Result, Tx};

/// The most alias hops [`resolve`] follows (chains are flattened, so one is the norm).
const MAX_HOPS: usize = 8;

/// A fresh uid: `ci_` and 32 lower hex digits.
pub fn mint_uid() -> String {
    let bytes: [u8; 16] = rand::random();
    let mut s = String::with_capacity(35);
    s.push_str("ci_");
    for b in bytes {
        s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    s
}

/// Whether `s` is a uid as [`mint_uid`] writes it.
pub fn is_uid(s: &str) -> bool {
    s.strip_prefix("ci_").is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Whether the source is authoritative for the CI's identity by default (design section 4.2): the
/// registry and a person's own entries always; a router's, Home Assistant's or an SNMP agent's own
/// device record when it carries a stable key; nothing else (leases, neighbours, mDNS, queries,
/// imports, `wren_app`, and every external source unless its import mapping says so, which is
/// T31.12's source table).
pub fn default_authoritative(obs: &Observation) -> bool {
    match obs.source_system.as_str() {
        "wrendns_registry" | "manual" => true,
        "unifi" | "opnsense" | "home_assistant" | "snmp" => !obs.stable_keys.is_empty(),
        _ => false,
    }
}

/// The CI a crosswalk row names, with the row's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub uid: String,
    pub state: String,
}

/// Step 1: the crosswalk row of a source record.
pub fn lookup(tx: &Tx<'_>, system: &str, instance: &str, record: &str) -> Result<Option<Hit>> {
    Ok(tx
        .c
        .query_row(
            "SELECT uid, state FROM xwalk
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3",
            params![system, instance, record],
            |r| {
                Ok(Hit {
                    uid: r.get(0)?,
                    state: r.get(1)?,
                })
            },
        )
        .optional()?)
}

/// Follows alias rows to the CI that stands (a uid with no alias answers itself).
pub fn resolve(tx: &Tx<'_>, uid: &str) -> Result<String> {
    let mut cur = uid.to_owned();
    for _ in 0..MAX_HOPS {
        let next: Option<String> =
            tx.c.query_row(
                "SELECT uid FROM ci_alias WHERE alias = ?1 AND reverted = 0",
                [&cur],
                |r| r.get(0),
            )
            .optional()?;
        match next {
            Some(n) if n != cur => cur = n,
            _ => break,
        }
    }
    Ok(cur)
}

/// A row of the decision log.
#[allow(clippy::too_many_arguments)]
pub fn decide(
    tx: &Tx<'_>,
    now_ms: i64,
    kind: &str,
    uid: Option<&str>,
    record: Option<(&str, &str, &str)>,
    method: Option<&str>,
    by: &str,
    detail: Option<&str>,
) -> Result<i64> {
    let (s, i, r) = record.map_or((None, None, None), |(s, i, r)| (Some(s), Some(i), Some(r)));
    tx.c.execute(
        "INSERT INTO decision (at_ms, kind, uid, source_system, source_instance, source_record_id,
                               method, by_who, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![now_ms, kind, uid, s, i, r, method, by, detail],
    )?;
    Ok(tx.c.last_insert_rowid())
}

/// The uid the decision log gave a source record the first time (a rebuild's source of uids).
fn decided_uid(tx: &Tx<'_>, system: &str, instance: &str, record: &str) -> Result<Option<String>> {
    Ok(tx
        .c
        .query_row(
            "SELECT uid FROM decision
             WHERE kind IN ('mint', 'link') AND source_system = ?1 AND source_instance = ?2
               AND source_record_id = ?3 AND uid IS NOT NULL
             ORDER BY id LIMIT 1",
            params![system, instance, record],
            |r| r.get(0),
        )
        .optional()?)
}

/// Whether a record carries something to identify a CI by (a MAC, a serial, a stack id or a stable
/// key); one that carries none is never minted into a CI (design section 5.1, last row).
pub fn has_key(obs: &Observation) -> bool {
    !obs.macs.is_empty()
        || !obs.serials.is_empty()
        || obs.stack_id.is_some()
        || !obs.stable_keys.is_empty()
}

/// What linking a record did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Linked {
    /// A crosswalk hit.
    Hit(String),
    /// A new CI was minted (or its uid taken back from the decision log on a rebuild).
    Minted(String),
    /// A person's "never match": the row stays unlinked.
    Unlinked,
    /// No row, and nothing to mint a CI from (a `seen` or `gone` of an unknown record, a record
    /// with no key, a `wren_app` report, which T31.12 links through its registry device ID).
    None,
}

/// Step 1 of section 5.1 and the mint: finds the CI of `obs`' source record, or mints one.
///
/// `room` is how many more CIs the caps allow; at 0 a record that would mint is left unlinked.
pub fn link(tx: &Tx<'_>, obs: &Observation, now_ms: i64, room: &mut i64) -> Result<Linked> {
    let (s, i, r) = (
        obs.source_system.as_str(),
        obs.source_instance.as_str(),
        obs.source_record_id.as_str(),
    );
    if let Some(hit) = lookup(tx, s, i, r)? {
        if hit.state == "unlinked" {
            return Ok(Linked::Unlinked);
        }
        let state = if obs.kind == Kind::Gone {
            "gone"
        } else {
            "active"
        };
        tx.c.execute(
            "UPDATE xwalk SET last_seen = ?4, state = ?5
             WHERE source_system = ?1 AND source_instance = ?2 AND source_record_id = ?3
               AND last_seen <= ?4",
            params![s, i, r, obs.observed_at, state],
        )?;
        return Ok(Linked::Hit(hit.uid));
    }
    // A wren_app report takes no part in matching and never mints a CI (section 3.1); a seen or
    // a gone has no body to mint from.
    if obs.source_system.is_wren_app() || obs.kind != Kind::Full || !has_key(obs) {
        return Ok(Linked::None);
    }
    let uid = if let Some(u) = decided_uid(tx, s, i, r)? {
        u
    } else {
        if *room <= 0 {
            return Ok(Linked::None);
        }
        *room -= 1;
        mint_uid()
    };
    tx.c.execute(
        "INSERT OR IGNORE INTO ci (uid, category, class, name, state, created)
         VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
        params![
            uid,
            obs.ci_category.map(category_str),
            obs.ci_class,
            obs.name,
            now_ms
        ],
    )?;
    let authoritative = default_authoritative(obs);
    tx.c.execute(
        "INSERT INTO xwalk (uid, source_system, source_instance, source_record_id, authoritative,
                            method, first_seen, last_seen, state)
         VALUES (?1, ?2, ?3, ?4, ?5, 'minted', ?6, ?6, 'active')",
        params![uid, s, i, r, authoritative, obs.observed_at],
    )?;
    if decided_uid(tx, s, i, r)?.is_none() {
        decide(
            tx,
            now_ms,
            "mint",
            Some(&uid),
            Some((s, i, r)),
            Some("minted"),
            "system",
            Some(if authoritative {
                "{\"authoritative\":true}"
            } else {
                "{\"authoritative\":false}"
            }),
        )?;
    }
    Ok(Linked::Minted(uid))
}

fn category_str(c: wrendns_observation::CiCategory) -> &'static str {
    use wrendns_observation::CiCategory as C;
    match c {
        C::Device => "device",
        C::Interface => "interface",
        C::Network => "network",
        C::Node => "node",
        C::Service => "service",
        C::Upstream => "upstream",
    }
}

/// Adds the identity evidence of a full record to its CI's index: MACs, identity-bearing serials,
/// the stack id and the FQDN (an asset serial is never identity, section 5.2). The index is
/// derived: [`crate::rebuild`] builds it again from the bodies.
pub fn index(tx: &Tx<'_>, uid: &str, obs: &Observation) -> Result<()> {
    let put = |kind: &str, value: &str| -> Result<()> {
        tx.c.execute(
            "INSERT OR IGNORE INTO ci_ident (uid, kind, value) VALUES (?1, ?2, ?3)",
            params![uid, kind, value],
        )?;
        Ok(())
    };
    for m in &obs.macs {
        put("mac", &m.to_string())?;
    }
    for s in obs
        .serials
        .iter()
        .filter(|s| s.rank == SerialRank::Identity)
    {
        put("serial", &s.value)?;
    }
    if let Some(s) = &obs.stack_id {
        put("stack", s)?;
    }
    if let Some(f) = &obs.fqdn {
        put("fqdn", f)?;
    }
    Ok(())
}

// -- permanent aliases ----------------------------------------------------------------------------

/// Why a merge was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MergeError {
    #[error("no CI `{0}`")]
    Unknown(String),
    #[error("a CI is not merged into itself")]
    Same,
}

/// Merges `from` into `into` (design section 4.1): `into` stays; `from` becomes a **permanent**
/// alias of it, every read of `from` answers `into`, its crosswalk and identity rows move, and
/// alias chains are flattened (B into A, then A into C: B points at C). One decision row.
/// Returns the uid that stands.
pub fn merge(
    tx: &Tx<'_>,
    into: &str,
    from: &str,
    by: &str,
    now_ms: i64,
) -> Result<std::result::Result<String, MergeError>> {
    let a = resolve(tx, into)?;
    let b = resolve(tx, from)?;
    for u in [&a, &b] {
        let known: bool =
            tx.c.query_row("SELECT 1 FROM ci WHERE uid = ?1", [u], |_| Ok(true))
                .optional()?
                .unwrap_or(false);
        if !known {
            return Ok(Err(MergeError::Unknown(u.clone())));
        }
    }
    if a == b {
        return Ok(Err(MergeError::Same));
    }
    let detail = format!("{{\"from\":\"{b}\"}}");
    let id = decide(tx, now_ms, "merge", Some(&a), None, None, by, Some(&detail))?;
    tx.c.execute(
        "INSERT INTO ci_alias (alias, uid, at_ms, by_who, decision) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![b, a, now_ms, by, id],
    )?;
    tx.c.execute(
        "UPDATE ci_alias SET uid = ?1 WHERE uid = ?2 AND reverted = 0",
        params![a, b],
    )?;
    move_rows(tx, &a, &b)?;
    Ok(Ok(a))
}

/// What a merge does to the CIs' rows: B's crosswalk and identity rows move to A and B is
/// retired. A rebuild applies it again from the decision log.
pub(crate) fn move_rows(tx: &Tx<'_>, a: &str, b: &str) -> Result<()> {
    tx.c.execute("UPDATE xwalk SET uid = ?1 WHERE uid = ?2", params![a, b])?;
    tx.c.execute(
        "INSERT OR IGNORE INTO ci_ident (uid, kind, value)
         SELECT ?1, kind, value FROM ci_ident WHERE uid = ?2",
        params![a, b],
    )?;
    tx.c.execute("DELETE FROM ci_ident WHERE uid = ?1", [b])?;
    tx.c.execute("UPDATE ci SET state = 'retired' WHERE uid = ?1", [b])?;
    Ok(())
}

// -- the location crosswalk (section 4.3) -----------------------------------------------------------

/// A location row's method and its confidence (design section 4.3): `manual` and `stamped` 100,
/// `crosswalk` 90, `address` 70.
pub fn site_confidence(method: &str) -> i64 {
    match method {
        "manual" | "stamped" => 100,
        "crosswalk" => 90,
        "address" => 70,
        _ => 0,
    }
}

/// Records that a source's site is a location. A `stamped` row (the node put the slug on the
/// record) never replaces a row a person made (`manual`, `crosswalk`).
pub fn note_site(
    tx: &Tx<'_>,
    location: &str,
    system: &str,
    instance: &str,
    site_id: &str,
    method: &str,
    now_ms: i64,
) -> Result<()> {
    let existing: Option<(String, String)> =
        tx.c.query_row(
            "SELECT location, method FROM site_xwalk
             WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
            params![system, instance, site_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match existing {
        None => {
            tx.c.execute(
                "INSERT INTO site_xwalk (location, source_system, source_instance, source_site_id,
                                         method, confidence, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![
                    location,
                    system,
                    instance,
                    site_id,
                    method,
                    site_confidence(method),
                    now_ms
                ],
            )?;
            decide(
                tx,
                now_ms,
                "site",
                None,
                Some((system, instance, site_id)),
                Some(method),
                "system",
                Some(location),
            )?;
        }
        Some((loc, m)) => {
            let person = |m: &str| m == "manual" || m == "crosswalk";
            if person(&m) && !person(method) {
                tx.c.execute(
                    "UPDATE site_xwalk SET last_seen = ?4
                     WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
                    params![system, instance, site_id, now_ms],
                )?;
            } else {
                tx.c.execute(
                    "UPDATE site_xwalk SET location = ?4, method = ?5, confidence = ?6, last_seen = ?7
                     WHERE source_system = ?1 AND source_instance = ?2 AND source_site_id = ?3",
                    params![system, instance, site_id, location, method, site_confidence(method), now_ms],
                )?;
                if loc != location {
                    decide(
                        tx,
                        now_ms,
                        "site",
                        None,
                        Some((system, instance, site_id)),
                        Some(method),
                        "system",
                        Some(location),
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// The `attrs.site` of a record: the source's own name for its site (a UniFi site, an import's
/// site column), or empty when it names none.
pub fn site_of(obs: &Observation) -> String {
    obs.attrs
        .get("site")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned()
}
