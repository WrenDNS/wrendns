//! REQ: DSC-902, DSC-903 (T31.2, ADR-1005 section 8) - the API's view of the store: a page of CIs, one
//! CI with its records side by side, the open proposals. Reads only. At privacy level 1 the names
//! are hashed as the inventory's are (ADR-102, ADR-1005 section 12); at level 2 and above the CMDB
//! cannot be on (a validation error), so there is no level-2 view. A merged-away id answers with
//! the CI it became (the alias redirect), and everything a device said is cut text.

use std::collections::BTreeSet;

use wrendns_api::cmdb_api::{
    CmdbAlias, CmdbCi, CmdbCiDetail, CmdbCiPage, CmdbPin, CmdbProposal, CmdbQuery, CmdbRecord,
};
use wrendns_api::problem::Problem;
use wrendns_store::cmdb::{
    CiRow, CmdbDb, CmdbError, FLAG_UNCONFIRMED, FLAG_UNMAPPED_PORT, Ops, Pin, Proposal, RecordRow,
};

use super::model::{SourceId, kind_of};
use super::privacy::Sources;

fn db_problem(e: &CmdbError) -> Problem {
    Problem::internal(e.to_string())
}

/// A name as shown: at privacy level 1 and above, one hashed label (keyed like the query log's
/// names), so the same name still groups but cannot be read.
pub(crate) fn shown(name: &str, level: u8) -> String {
    if level == 0 {
        return name.to_owned();
    }
    let w = wrendns_telemetry::event::hidden_name(name.as_bytes());
    let inner = w.get(1..w.len().saturating_sub(1)).unwrap_or(&[]);
    String::from_utf8_lossy(inner).into_owned()
}

/// REQ: DSC-918 (T31.9b eighth review; ADR-1118 note (m)) - which labels sources and keys are shown
/// with: `0` at level 0; else the level and a fixed text hashed with the key in use, so it changes
/// when the node takes a new hash key (a member adopting the primary's) and is the same on every
/// node that holds the same key. A manual change sends it back; when it no longer matches, the
/// page's labels name nothing and it is told to reload (409 `labels_changed`). The check value is a
/// keyed hash of a constant: it shows nothing of the key or of any name.
pub(crate) fn labels(level: u8) -> String {
    if level == 0 {
        return "0".to_owned();
    }
    format!("{level}.{}", shown("wrendns inventory labels", level))
}

fn ci_of(ops: &Ops<'_>, row: &CiRow, level: u8) -> Result<CmdbCi, CmdbError> {
    let seen = ops.seen_get(&row.id)?;
    let recs = ops.records_of_ci(&row.id)?;
    let mut sources: BTreeSet<String> = BTreeSet::new();
    for r in &recs {
        sources.insert(kind_of(&r.source).to_owned());
    }
    let proposals = ops.proposals(Some("open"), Some(&row.id))?.len();
    Ok(CmdbCi {
        id: row.id.clone(),
        ty: row.ty.clone(),
        kind: row.kind.clone(),
        name: row.name.as_deref().map(|n| shown(n, level)),
        parent: row.parent.clone(),
        unconfirmed: row.flags & FLAG_UNCONFIRMED != 0,
        unmapped_port: row.flags & FLAG_UNMAPPED_PORT != 0,
        first_seen: row.first_seen,
        last_seen: seen.map(|s| s.last_seen),
        days_seen: seen.map(|s| s.days_seen),
        records: u64::try_from(recs.len()).unwrap_or(u64::MAX),
        sources: sources.into_iter().collect(),
        proposals: u64::try_from(proposals).unwrap_or(u64::MAX),
    })
}

/// A page of CIs. A device is listed with its interfaces on its own page, so by default only the
/// top-level types are listed; `type=interface` lists those.
pub(crate) fn list(db: &CmdbDb, q: &CmdbQuery, level: u8) -> Result<CmdbCiPage, Problem> {
    let limit = i64::from(q.limit.unwrap_or(100).clamp(1, 500));
    db.read(|ops| {
        let mut rows = ops.ci_list_in(
            q.ty.as_deref(),
            q.ty.is_none(),
            level == 0,
            q.q.as_deref(),
            q.after.as_deref(),
            limit + 1,
        )?;
        let more = i64::try_from(rows.len()).unwrap_or(0) > limit;
        rows.truncate(usize::try_from(limit).unwrap_or(100));
        let next = more.then(|| rows.last().map(|r| r.id.clone())).flatten();
        let mut items = Vec::new();
        for r in &rows {
            items.push(ci_of(ops, r, level)?);
        }
        Ok(CmdbCiPage { items, next })
    })
    .map_err(|e| db_problem(&e))
}

/// REQ: DSC-906, DSC-918 (T31.9b third review; ADR-1118 note (m)) - whether a record's `address`
/// is hashed at level 1: a configured upstream's URL (its host can be a name a person gave, as its
/// name is). A cluster member's `address` stays, as its `node:<id>` does.
pub(crate) fn hides_address(record_key: &str) -> bool {
    record_key.starts_with("upstream:")
}

/// A record key as shown: the keys built from a name are hashed at privacy level 1 (a configured
/// client's `client:<name>`, an upstream's `upstream:<name>`, the name part of a network's
/// `net:<cidr>|<name>`, which keeps its CIDR, and the workloads' `namespace/kind/name`), a key
/// scoped by a configured source (a port's `<source>|<device>|<port>`) shows the source's label
/// (`privacy::scoped_key`, owner decision 2026-12-01); a node's `node:<node>` and a listener's
/// `service:<node>|<listener>` show the node by `privacy::node_label` (a cluster member's ID clear,
/// the node's configured name hashed; owner decision 2026-12-01); the others (MACs, device ids,
/// addresses, CIDRs) stay. A record's `key`
/// attribute is shown by the same rule. The observation feed's `source_record_id` and raw `key`
/// follow it too (`feed.rs`, DSC-918, ADR-1118 note (m)).
pub(crate) fn shown_key(own: &SourceId, key: &str, level: u8) -> String {
    if level == 0 {
        return key.to_owned();
    }
    if let Some(n) = key.strip_prefix("client:") {
        return format!("client:{}", shown(n, level));
    }
    if let Some(n) = key.strip_prefix("upstream:") {
        return format!("upstream:{}", shown(n, level));
    }
    // REQ: DSC-918 (T31.9b seventh review) - the part before `|` is kept only when it is a CIDR.
    if let Some(rest) = key.strip_prefix("net:")
        && let Some((cidr, name)) = rest.split_once('|')
        && super::privacy::is_cidr(cidr)
    {
        return format!("net:{cidr}|{}", shown(name, level));
    }
    if own.kind == "k8s" && own.instance.is_none() {
        return shown(key, level);
    }
    // REQ: DSC-906, DSC-918 (owner decision 2026-12-01; T31.9b sixth review) - a key scoped by its
    // record's own source (a port's `<source>|<device>|<port>`) shows the source's label.
    super::privacy::scoped_key(own, key, level)
}

/// REQ: DSC-903, DSC-918 (T31.9b seventh review; ADR-1118 note (m)) - the stored record a manual
/// change names by what the inventory page shows: at level 1 a record's source and key are shown as
/// labels, so a change names the record by them. Each stored record's shown source and key are
/// compared whole with these (a hash is never reversed, a key never parsed); a record named by its
/// clear source or key matches only where that is what the page shows, so a caller cannot confirm
/// a name by it. `None` when no record shows so, or more than one does.
pub(crate) fn find_shown(
    db: &CmdbDb,
    source: &str,
    key: &str,
    level: u8,
    sources: &Sources,
) -> Result<Option<(String, String)>, CmdbError> {
    db.read(|ops| {
        let mut found = None;
        for (stored, _, _) in ops.record_counts_by_source()? {
            let own = sources.resolve(&stored);
            if super::privacy::source_label(&own, level) != source {
                continue;
            }
            for r in ops.records_of_source(&stored)? {
                if shown_key(&own, &r.skey, level) == key {
                    if found.is_some() {
                        return Ok(None);
                    }
                    found = Some((stored.clone(), r.skey.clone()));
                }
            }
        }
        Ok(found)
    })
}

/// The text of a `host_network` proposal, in its parts (`apply.rs` writes it).
const HOST_NETWORK: (&str, &str, &str) = (
    "the host name `",
    "` on the network `",
    "` appears on both devices",
);

/// A proposal's text with the names in it hidden at privacy level 1: a `host_network` proposal's
/// host name and network are hashed, each whole (T31.9b sixth review: the text is matched against
/// the one form `apply.rs` writes, not split at a backtick a name may hold; a text that does not
/// match it once and only once is replaced), and a text that names a record key is replaced.
fn shown_detail(kind: &str, detail: &str, level: u8) -> String {
    if level == 0 {
        return detail.to_owned();
    }
    let hidden =
        "the record points at more than one device (its details are hidden at privacy level 1)";
    if kind != "host_network" {
        return hidden.to_owned();
    }
    let (head, mid, tail) = HOST_NETWORK;
    let Some(inner) = detail.strip_prefix(head).and_then(|d| d.strip_suffix(tail)) else {
        return hidden.to_owned();
    };
    let mut parts = inner.split(mid);
    match (parts.next(), parts.next(), parts.next()) {
        (Some(host), Some(net), None) => {
            format!(
                "{head}{}{mid}{}{tail}",
                shown(host, level),
                shown(net, level)
            )
        }
        _ => hidden.to_owned(),
    }
}

fn record_of(r: &RecordRow, level: u8, sources: &Sources) -> CmdbRecord {
    let mut attrs: serde_json::Value =
        serde_json::from_str(&r.attrs).unwrap_or(serde_json::Value::Null);
    // REQ: DSC-906, DSC-918 (T31.9b sixth review) - the store holds the record's source as its
    // composed key: its parts are the configured source it is, matched whole.
    let own = sources.resolve(&r.source);
    // REQ: DSC-906, DSC-918 (ADR-1118 note (m)) - the one rule of `privacy.rs`: every name, and
    // every key in no list, hashed at level 1.
    if let Some(o) = attrs.as_object_mut() {
        super::privacy::hide(o, &own, &r.skey, level);
    }
    CmdbRecord {
        // REQ: DSC-906 (owner decision 2026-12-01) - a router's, agent's or import's configured
        // name is hashed at level 1, the same label the feed sends.
        source: super::privacy::source_label(&own, level),
        key: shown_key(&own, &r.skey, level),
        ty: r.ty.clone(),
        state: r.state.clone(),
        link: r.link.clone(),
        first_seen: r.first_seen,
        last_changed: r.last_changed,
        last_seen: r.last_seen,
        interface: r.ici.clone(),
        device: r.dci.clone(),
        attrs,
    }
}

fn proposal_of(p: &Proposal, level: u8) -> CmdbProposal {
    CmdbProposal {
        id: p.id,
        kind: p.kind.clone(),
        a: p.a.clone(),
        b: p.b.clone(),
        rule: p.rule.clone(),
        detail: shown_detail(&p.kind, &p.detail, level),
        first_seen: p.first_seen,
        last_seen: p.last_seen,
    }
}

/// REQ: DSC-906 (T31.9b sixth review; ADR-1118 note (m)) - a pin as shown: its subject with the
/// source's label (`privacy::Sources::subject`), and at level 1 the user who made it (a person's
/// name) and its reason (free text a person wrote) each hashed whole, by the rule for a key in no
/// list (a name, the same rule a record's free-text `note` follows).
fn pin_of(p: &Pin, level: u8, sources: &Sources) -> CmdbPin {
    CmdbPin {
        kind: p.kind.clone(),
        subject: sources.subject(&p.a, level),
        target: p.b.clone(),
        at: p.at,
        by: shown_text(&p.by, level),
        reason: shown_text(&p.reason, level),
    }
}

/// A person's text as shown: hashed whole at level 1 ([`shown`]); an empty text stays empty.
fn shown_text(s: &str, level: u8) -> String {
    if s.is_empty() {
        String::new()
    } else {
        shown(s, level)
    }
}

/// One CI with what reconciliation holds about it. An id that was merged away leads to the CI it
/// became while its alias lasts; after that it is 404. `sources` are the configured sources, for
/// the labels of the stored records' sources at level 1.
pub(crate) fn detail(
    db: &CmdbDb,
    id: &str,
    now: i64,
    level: u8,
    sources: &Sources,
) -> Result<CmdbCiDetail, Problem> {
    let r = db.read(|ops| {
        let Some(live) = ops.resolve_id(id, now)? else {
            return Ok(None);
        };
        let Some(row) = ops.ci_get(&live)? else {
            return Ok(None);
        };
        let ci = ci_of(ops, &row, level)?;
        let mut interfaces = Vec::new();
        for c in ops.ci_children(&row.id)? {
            interfaces.push(ci_of(ops, &c, level)?);
        }
        let mut records: Vec<RecordRow> = ops.records_of_ci(&row.id)?;
        for c in ops.ci_children(&row.id)? {
            for r in ops.records_of_ci(&c.id)? {
                if !records.iter().any(|x| x.rid == r.rid) {
                    records.push(r);
                }
            }
        }
        records.sort_by(|a, b| (&a.source, &a.skey).cmp(&(&b.source, &b.skey)));
        let proposals = ops
            .proposals(Some("open"), Some(&row.id))?
            .iter()
            .map(|p| proposal_of(p, level))
            .collect();
        let macs: BTreeSet<String> = ops
            .ci_children(&row.id)?
            .iter()
            .filter_map(|c| ops.mac_of(&c.id).ok().flatten())
            .collect();
        let pins = ops
            .pins()?
            .iter()
            .filter(|p| p.b == row.id || macs.contains(&p.a))
            .map(|p| pin_of(p, level, sources))
            .collect();
        let aliases = ops
            .aliases()?
            .into_iter()
            .filter(|(_, new, until)| *new == row.id && *until > now)
            .map(|(old, _, until)| CmdbAlias { id: old, until })
            .collect();
        Ok(Some(CmdbCiDetail {
            ci,
            interfaces,
            records: records
                .iter()
                .map(|r| record_of(r, level, sources))
                .collect(),
            proposals,
            pins,
            aliases,
            labels: labels(level),
        }))
    });
    match r {
        Ok(Some(d)) => Ok(d),
        Ok(None) => Err(Problem::not_found(format!("no CI `{id}`"))
            .hint("A merged-away id redirects for 90 days, then it is gone.")),
        Err(e) => Err(db_problem(&e)),
    }
}

/// The open proposals.
pub(crate) fn proposals(db: &CmdbDb, level: u8) -> Result<Vec<CmdbProposal>, Problem> {
    db.read(|ops| {
        Ok(ops
            .proposals(Some("open"), None)?
            .iter()
            .map(|p| proposal_of(p, level))
            .collect())
    })
    .map_err(|e| db_problem(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmdb::engine::test_support::{batch, engine, host};

    /// REQ: DSC-902 - the list shows devices (not their interfaces), pages by cursor, finds text in a
    /// MAC, and the detail shows the records side by side and follows a merge alias.
    #[test]
    fn dsc_902_list_detail_and_alias_redirect() {
        let (_d, mut e) = engine();
        let mk = |k: &str, m: &str| {
            let mut r = host("unifi:home", k, m, 1_000_000);
            r.text("name", format!("host-{k}"));
            r
        };
        e.ingest(
            batch(
                "unifi:home",
                vec![
                    mk("a", "aa:bb:cc:00:00:01"),
                    mk("b", "aa:bb:cc:00:00:02"),
                    mk("c", "aa:bb:cc:00:00:03"),
                ],
                true,
                1_000_000,
            ),
            1_000_000,
        )
        .unwrap();
        let q = CmdbQuery {
            limit: Some(2),
            ..CmdbQuery::default()
        };
        let p1 = list(e.db(), &q, 0).unwrap();
        assert_eq!(p1.items.len(), 2);
        assert!(
            p1.items.iter().all(|c| c.ty == "device"),
            "interfaces are not listed by default"
        );
        let p2 = list(
            e.db(),
            &CmdbQuery {
                after: p1.next.clone(),
                ..q.clone()
            },
            0,
        )
        .unwrap();
        assert_eq!(p2.items.len(), 1);
        assert!(p2.next.is_none());
        let found = list(
            e.db(),
            &CmdbQuery {
                q: Some("00:00:02".into()),
                ..CmdbQuery::default()
            },
            0,
        )
        .unwrap();
        assert_eq!(found.items.len(), 1, "a MAC finds its device");
        let id = found.items[0].id.clone();
        let d = detail(e.db(), &id, 1_000_001, 0, &Sources::default()).unwrap();
        assert_eq!(d.records.len(), 1);
        assert_eq!(d.records[0].attrs["name"], "host-b");
        assert_eq!(d.interfaces.len(), 1);
        // Merge it away and ask for the old id.
        let other = p1.items.iter().find(|c| c.id != id).unwrap().id.clone();
        e.manual(
            &crate::cmdb::manual::ManualOp::Merge {
                from: id.clone(),
                into: other.clone(),
            },
            "t",
            "x",
            1_000_002,
            false,
        )
        .unwrap();
        let moved = detail(e.db(), &id, 1_000_003, 0, &Sources::default()).unwrap();
        assert_eq!(moved.ci.id, other, "the alias redirects");
        assert!(moved.aliases.iter().any(|a| a.id == id));
        assert_eq!(
            detail(e.db(), &id, 1_000_003 + 91 * 86_400, 0, &Sources::default())
                .unwrap_err()
                .status,
            404
        );
    }

    /// REQ: DSC-906 (T31.9b sixth review) - a `host_network` proposal's text at level 1: the host
    /// name and the network are each hashed whole, even when they hold a backtick (the text's own
    /// separator); a text that does not have the one form `apply.rs` writes is replaced.
    #[test]
    fn dsc_906_a_proposal_text_hides_names_holding_its_separator() {
        // REQ: DSC-918 (T31.9b ninth review) - names hashed now are compared with labels
        // made later: the process-wide key must not change between.
        let _key = crate::privacy::test_key_lock();
        let text = |host: &str, net: &str| {
            format!("the host name `{host}` on the network `{net}` appears on both devices")
        };
        for (host, net) in [
            ("secret`secret-tick", "secret-net"),
            ("secret-host", "secret``secret-tick` x `secret"),
            ("secret` on the network `secret-mid", "secret-net"),
        ] {
            let shown_text = shown_detail("host_network", &text(host, net), 1);
            assert!(!shown_text.contains("secret"), "{shown_text}");
            assert_eq!(
                shown_detail("host_network", &text(host, net), 0),
                text(host, net)
            );
        }
        assert_eq!(
            shown_detail("host_network", &text("kitchen-hub", "iot"), 1),
            text(&shown("kitchen-hub", 1), &shown("iot", 1))
        );
    }

    /// REQ: DSC-906 (ADR-1005 section 12) - at privacy level 1 a name is one hashed label, the same
    /// every time, and level 0 shows it as it is.
    #[test]
    fn dsc_906_names_are_hashed_at_level_one() {
        // REQ: DSC-918 (T31.9b ninth review) - names hashed now are compared with labels
        // made later: the process-wide key must not change between.
        let _key = crate::privacy::test_key_lock();
        let a = shown("kitchen-hub", 1);
        assert_ne!(a, "kitchen-hub");
        assert_eq!(a, shown("kitchen-hub", 1));
        assert_ne!(a, shown("other", 1));
        assert_eq!(shown("kitchen-hub", 0), "kitchen-hub");
    }

    /// REQ: DSC-906 (ADR-1005 section 12) - at privacy level 1 no name leaks: not in the proposal's
    /// text, a record's key, the attributes that carry a name (access point, port, neighbours,
    /// owner, the device's network, a network's domain), a key in no list, or a search (which then
    /// matches ids and MACs only). Every record kind (device, port, network, node, service,
    /// upstream) carries the searched word `secret` (T31.9b fourth review), and so does every
    /// configured source's name (a router, an SNMP agent, an import: owner decision 2026-12-01),
    /// shown as one label in `source`, device keys, port keys and owners, and pins.
    #[test]
    #[allow(clippy::too_many_lines)] // one store, every way a name could show
    fn dsc_906_level_one_hides_names_everywhere() {
        // REQ: DSC-918 (T31.9b seventh review) - labels computed now are compared with output
        // made later: no test may change the process-wide key between.
        let _key = crate::privacy::test_key_lock();
        let (_d, mut e) = engine();
        // Every configured source is named with the searched word (owner decision 2026-12-01).
        let home = "unifi:secret-home";
        let mk = |k: &str, m: &str| {
            let mut r = host(home, k, m, 1_000_000);
            r.text("name", "secret-host");
            r.text("hostname", "secret-host");
            // The LAN or VLAN name the router reports (fourth review).
            r.text("network", "secret-lan");
            r.text("ap", "secret-ap");
            r.text("port", "secret-switch port 3");
            r.list("lldp", vec!["secret-neighbour".to_owned()]);
            // A key in no list is a name.
            r.text("note", "secret-device-note");
            r.text("device_key", format!("{home}|{k}"));
            r
        };
        // A switch port under device `a`: its name and a key in no list (its id, the owner's
        // device key and the interface id, stays clear by design but for the source's name).
        let mut port = crate::cmdb::model::Record::new(
            home,
            "unifi:secret-home|a|port3",
            crate::cmdb::model::RecKind::Port,
            1_000_000,
        );
        port.text("owner", "unifi:secret-home|a")
            .text("port_id", "port3")
            .text("name", "secret-port")
            .text("note", "secret-port-note");
        let mut client = host(
            "config",
            "client:secret-laptop",
            "aa:bb:cc:00:00:09",
            1_000_000,
        );
        client.text("name", "secret-laptop");
        // A configured client's groups and client IDs are names a person gave.
        client.list("member_of", vec!["secret-group".to_owned()]);
        client.list("client_ids", vec!["secret-id".to_owned()]);
        e.ingest(
            batch(
                home,
                vec![
                    mk("a", "aa:bb:cc:00:00:01"),
                    mk("b", "aa:bb:cc:00:00:02"),
                    port,
                ],
                true,
                1_000_000,
            ),
            1_000_000,
        )
        .unwrap();
        // An SNMP agent and an import named by a person: the agent's device is keyed by it, its
        // port's key and a client's place are scoped by it.
        let snmp = "snmp:secret-switch";
        let mut agent = host(snmp, "aa:bb:cc:00:00:21", "aa:bb:cc:00:00:21", 1_000_000);
        agent
            .text("name", "secret-switch")
            .text("device_key", format!("{snmp}|device"));
        let mut agent_port = crate::cmdb::model::Record::new(
            snmp,
            &format!("{snmp}|device|3"),
            crate::cmdb::model::RecKind::Port,
            1_000_000,
        );
        agent_port
            .text("owner", format!("{snmp}|device"))
            .text("port_id", "3");
        let mut on_port = host(snmp, "aa:bb:cc:00:00:22", "aa:bb:cc:00:00:22", 1_000_000);
        on_port
            .text("attached_owner", format!("{snmp}|device"))
            .text("attached_port", "3");
        e.ingest(
            batch(snmp, vec![agent, agent_port, on_port], true, 1_000_000),
            1_000_000,
        )
        .unwrap();
        let mut scanned = host(
            "import:secret-scan",
            "aa:bb:cc:00:00:23",
            "aa:bb:cc:00:00:23",
            1_000_000,
        );
        scanned.text("device_key", "import:secret-scan|row1");
        e.ingest(
            batch("import:secret-scan", vec![scanned], true, 1_000_000),
            1_000_000,
        )
        .unwrap();
        let mut keyless = host("config", "client:secret-keyless", "", 1_000_000);
        keyless.text("name", "secret-keyless");
        // A configured upstream and a router's network, named by a person: the record key
        // (`upstream:<name>`, `net:<cidr>|<name>`) and the upstream's `key` hold the name.
        let mut upstream = crate::cmdb::model::Record::new(
            "config",
            "upstream:secret-resolver",
            crate::cmdb::model::RecKind::Upstream,
            1_000_000,
        );
        upstream
            .text("key", "upstream:secret-resolver")
            .text("name", "secret-resolver")
            .text("address", "https://secret-dns.example/dns-query")
            .text("note", "secret-upstream-note");
        // A listener and a cluster member: their keys, the node's ID and address stay clear.
        let mut listener = crate::cmdb::model::Record::new(
            "config",
            "service:dns1|Udp:0.0.0.0:53",
            crate::cmdb::model::RecKind::Service,
            1_000_000,
        );
        listener
            .text("key", "service:dns1|Udp:0.0.0.0:53")
            .text("name", "secret-listener")
            .text("protocol", "udp")
            .text("node", "dns1")
            .text("note", "secret-service-note");
        e.ingest(
            batch(
                "config",
                vec![client, keyless, upstream, listener],
                true,
                1_000_000,
            ),
            1_000_000,
        )
        .unwrap();
        let mut member = crate::cmdb::model::Record::new(
            "cluster",
            "node:0a1b2c3d4e5f6071",
            crate::cmdb::model::RecKind::Node,
            1_000_000,
        );
        member
            .text("key", "node:0a1b2c3d4e5f6071")
            .text("name", "secret-node")
            .text("address", "192.0.2.53:8443")
            .text("note", "secret-node-note");
        e.ingest(batch("cluster", vec![member], true, 1_000_000), 1_000_000)
            .unwrap();
        let mut net = crate::cmdb::model::Record::new(
            "unifi:secret-office#networks",
            "net:192.0.2.0/24|secret-iot",
            crate::cmdb::model::RecKind::Network,
            1_000_000,
        );
        net.text("key", "network:192.0.2.0/24|0")
            .text("name", "secret-iot")
            .text("cidr", "192.0.2.0/24")
            .text("domain", "secret-house.example")
            .text("note", "secret-net-note");
        e.ingest(
            batch("unifi:secret-office#networks", vec![net], true, 1_000_000),
            1_000_000,
        )
        .unwrap();
        // The configured sources, as the node's configuration gives them (the import is left out:
        // a source the configuration does not name is labelled with all its text hashed).
        let sources = Sources::new(vec![
            SourceId::named("unifi", "secret-home"),
            SourceId::named("snmp", "secret-switch"),
            SourceId::named("unifi", "secret-office").with_feed("networks"),
        ]);
        // Every page (devices and the rest, then the interfaces) and every CI's detail.
        let everything = |level: u8| -> String {
            let mut text = String::new();
            for ty in [None, Some("interface".to_owned())] {
                let page = list(
                    e.db(),
                    &CmdbQuery {
                        limit: Some(100),
                        ty,
                        ..CmdbQuery::default()
                    },
                    level,
                )
                .unwrap();
                text += &serde_json::to_string(&page).unwrap();
                for c in &page.items {
                    text += &serde_json::to_string(
                        &detail(e.db(), &c.id, 1_000_001, level, &sources).unwrap(),
                    )
                    .unwrap();
                }
            }
            text += &serde_json::to_string(&proposals(e.db(), level).unwrap()).unwrap();
            text
        };
        let open = everything(0);
        assert!(open.contains("secret-host") && open.contains("client:secret-laptop"));
        for s in [
            "secret-group",
            "secret-id",
            "secret-dns.example",
            "secret-lan",
            "secret-house.example",
            "secret-device-note",
            "secret-port-note",
            "secret-net-note",
            "secret-upstream-note",
            "secret-service-note",
            "secret-node-note",
        ] {
            assert!(open.contains(s), "level 0 shows {s}: {open}");
        }
        assert!(
            serde_json::to_string(&proposals(e.db(), 0).unwrap())
                .unwrap()
                .contains("secret-host"),
            "level 0 keeps the proposal text"
        );
        let hidden = everything(1);
        assert!(!hidden.contains("secret"), "a name leaked: {hidden}");
        assert!(hidden.contains("client:"), "the key keeps its shape");
        assert!(
            hidden.contains("net:192.0.2.0/24|") && hidden.contains("upstream:"),
            "a network's key keeps its CIDR, an upstream's its shape: {hidden}"
        );
        // What stays clear by design: a member's ID and address, a listener's key (its node's
        // configured name hashed, owner decision 2026-12-01), a port's id (with its source's
        // label: one label for every record of the source).
        let home_label = format!("unifi:{}", shown("secret-home", 1));
        let snmp_label = format!("snmp:{}", shown("secret-switch", 1));
        assert!(
            !hidden.contains("dns1"),
            "the node's name is hashed: {hidden}"
        );
        for clear in [
            "node:0a1b2c3d4e5f6071".to_owned(),
            "192.0.2.53:8443".to_owned(),
            format!("service:{}|Udp:0.0.0.0:53", shown("dns1", 1)),
            format!("{home_label}|a|port3"),
            format!("\"source\":\"{home_label}\""),
            format!("{snmp_label}|device|3"),
            format!("\"device_key\":\"{snmp_label}|device\""),
            format!("\"owner\":\"{snmp_label}|device\""),
            format!("\"attached_owner\":\"{snmp_label}|device\""),
            format!(
                "\"source\":\"unifi:{}#networks\"",
                shown("secret-office", 1)
            ),
        ] {
            assert!(hidden.contains(&clear), "{clear} stays clear: {hidden}");
        }
        // A pin on a record names its source and key: shown with the label at level 1. Its user
        // (a person's name) and its reason (free text a person wrote) are hashed whole (T31.9b
        // sixth review).
        let pin = |a: &str| Pin {
            kind: "rec_device".into(),
            a: a.into(),
            b: "ci-1".into(),
            at: 1,
            by: "secret-anna".into(),
            reason: "the secret printer is on the secret desk".into(),
        };
        let shown_pin = pin_of(
            &pin("snmp:secret-switch\x1fsnmp:secret-switch|device|3"),
            1,
            &sources,
        );
        assert_eq!(
            shown_pin.subject,
            format!("{snmp_label}/{snmp_label}|device|3")
        );
        assert_eq!(shown_pin.by, shown("secret-anna", 1));
        assert_eq!(
            shown_pin.reason,
            shown("the secret printer is on the secret desk", 1)
        );
        let open_pin = pin_of(&pin("config\x1fclient:secret-laptop"), 0, &sources);
        assert_eq!(open_pin.subject, "config/client:secret-laptop");
        assert_eq!(
            (open_pin.by.as_str(), open_pin.reason.as_str()),
            ("secret-anna", "the secret printer is on the secret desk"),
            "level 0 shows them"
        );
        assert_eq!(
            pin_of(&pin("aa:bb:cc:00:00:01"), 1, &sources).subject,
            "aa:bb:cc:00:00:01"
        );
        // A search finds an id or a MAC, never a name.
        let by = |q: &str, level: u8| {
            list(
                e.db(),
                &CmdbQuery {
                    q: Some(q.into()),
                    ..CmdbQuery::default()
                },
                level,
            )
            .unwrap()
            .items
            .len()
        };
        assert_eq!(
            by("secret", 0),
            10,
            "four devices, the upstream, the network, the listener, the member, the SNMP agent \
             (by its name) and the imported device (by its device key)"
        );
        assert_eq!(
            by("secret-scan", 1),
            0,
            "a device key is not searched at level 1: its scope names a source"
        );
        assert_eq!(
            by("keyless", 1),
            0,
            "a key that holds a name is not searched"
        );
        assert_eq!(by("secret", 1), 0, "a search cannot confirm a name");
        assert_eq!(by("00:00:01", 1), 1, "a MAC is still found");
        odd_source_names_are_hashed_whole();
    }

    /// REQ: DSC-906 (T31.9b sixth review) - the part of `dsc_906_level_one_hides_names_everywhere`
    /// for configured names that hold a separator the labels and keys are built with (`#`, `|`,
    /// `:`, `/`, `\x1f`, `\0`) or a control, bidirectional or format character, with the searched
    /// word on both sides of it: a router's devices feed and an SNMP agent, each with a device, its
    /// port and a client on the port, configured (matched whole) and not (a router since removed:
    /// all its text hashed). No part of a name shows in a page, a CI's detail or a pin, and each
    /// source shows one label in `source`, device keys, owners and port keys.
    #[allow(clippy::too_many_lines)] // one store, every odd name, every way it could show
    fn odd_source_names_are_hashed_whole() {
        let (_d, mut e) = engine();
        let names = [
            "secret#secret-hash",
            "secret|secret-pipe",
            "secret:secret-colon",
            "secret/secret-slash",
            "secret\u{1f}secret-unit",
            "secret\0secret-nul",
            "secret\nsecret-newline",
            "secret\u{202e}secret-bidi",
            "secret\u{200b}secret-zwsp",
            "secret\u{feff}secret-bom",
            "secret#devices",
            "secret|x#devices|y",
        ];
        let mut origins = Vec::new();
        for name in names {
            origins.push(SourceId::named("unifi", name).with_feed("devices"));
            origins.push(SourceId::named("snmp", name));
        }
        let mut n = 0x40u32;
        for origin in &origins {
            let key = origin.key();
            let mac = |n: u32| format!("aa:bb:cc:00:{:02x}:{:02x}", n >> 8, n & 0xff);
            let mut d = host(&key, &mac(n), &mac(n), 1_000_000);
            d.text("name", "secret-device")
                .text("device_key", format!("{key}|dk"));
            let mut port = crate::cmdb::model::Record::new(
                &key,
                &format!("{key}|dk|3"),
                crate::cmdb::model::RecKind::Port,
                1_000_000,
            );
            port.text("owner", format!("{key}|dk")).text("port_id", "3");
            let mut on = host(&key, &mac(n + 1), &mac(n + 1), 1_000_000);
            on.text("attached_owner", format!("{key}|dk"))
                .text("attached_port", "3");
            n += 2;
            e.ingest(
                crate::cmdb::model::SourceBatch::new(
                    origin.clone(),
                    vec![d, port, on],
                    true,
                    1_000_000,
                ),
                1_000_000,
            )
            .unwrap();
        }
        for sources in [Sources::new(origins.clone()), Sources::default()] {
            let mut text = String::new();
            for ty in [None, Some("interface".to_owned())] {
                let page = list(
                    e.db(),
                    &CmdbQuery {
                        limit: Some(500),
                        ty,
                        ..CmdbQuery::default()
                    },
                    1,
                )
                .unwrap();
                text += &serde_json::to_string(&page).unwrap();
                for c in &page.items {
                    text += &serde_json::to_string(
                        &detail(e.db(), &c.id, 1_000_001, 1, &sources).unwrap(),
                    )
                    .unwrap();
                }
            }
            for origin in &origins {
                let key = origin.key();
                let p = pin_of(
                    &Pin {
                        kind: "rec_device".into(),
                        a: format!("{key}\x1f{key}|dk|3"),
                        b: "ci-1".into(),
                        at: 1,
                        by: "secret-anna".into(),
                        reason: "secret".into(),
                    },
                    1,
                    &sources,
                );
                text += &serde_json::to_string(&p).unwrap();
            }
            assert!(!text.contains("secret"), "a name leaked: {text}");
        }
        // Configured: one label per source, the kind and the feed kept.
        let sources = Sources::new(origins.clone());
        for origin in &origins {
            let name = origin.instance.as_deref().unwrap();
            let feed = origin
                .feed
                .as_ref()
                .map(|f| format!("#{f}"))
                .unwrap_or_default();
            let label = format!("{}:{}{feed}", origin.kind, shown(name, 1));
            let rec = |k: &str| RecordRow {
                rid: 1,
                source: origin.key(),
                skey: k.to_owned(),
                ty: "device".into(),
                attrs: serde_json::json!({
                    "device_key": format!("{}|dk", origin.key()),
                    "owner": format!("{}|dk", origin.key()),
                    "attached_owner": format!("{}|dk", origin.key()),
                })
                .to_string(),
                hash: 0,
                first_seen: 0,
                last_changed: 0,
                last_seen: 0,
                state: "present".into(),
                mac: None,
                serial: None,
                devkey: None,
                host: None,
                net: None,
                owner: None,
                port: None,
                ici: None,
                dci: None,
                link: String::new(),
            };
            let r = record_of(&rec(&format!("{}|dk|3", origin.key())), 1, &sources);
            assert_eq!(r.source, label, "{name:?}");
            assert_eq!(r.key, format!("{label}|dk|3"), "{name:?}");
            for k in ["device_key", "owner", "attached_owner"] {
                assert_eq!(r.attrs[k], format!("{label}|dk").as_str(), "{name:?} {k}");
            }
        }
    }

    /// REQ: DSC-903 (R5), DSC-906 (T31.9b fourth review; ADR-1118 note (m)) - hashing a device's
    /// `network` at level 1 is the view's only: the engine's network matching reads the stored
    /// attribute, so a host name and a network shared by two devices still propose a merge, the
    /// stored record keeps the network's name, and the view shows it hashed (in the record and
    /// in the proposal's text).
    #[test]
    fn dsc_906_network_matching_reads_the_stored_attribute_at_level_one() {
        // REQ: DSC-918 (T31.9b ninth review) - names hashed now are compared with labels
        // made later: the process-wide key must not change between.
        let _key = crate::privacy::test_key_lock();
        let (_d, mut e) = engine();
        let h = |src: &str, key: &str, mac: &str| {
            let mut r = host(src, key, mac, 1_000_000);
            r.text("hostname", "kitchen-hub")
                .text("network", "annas-iot");
            r
        };
        e.ingest(
            batch(
                "unifi:home",
                vec![h("unifi:home", "1", "aa:bb:cc:00:00:01")],
                true,
                1_000_000,
            ),
            1_000_000,
        )
        .unwrap();
        e.ingest(
            batch(
                "mdns",
                vec![h("mdns", "k", "aa:bb:cc:00:00:09")],
                true,
                1_000_001,
            ),
            1_000_001,
        )
        .unwrap();
        let open = proposals(e.db(), 0).unwrap();
        let hidden = proposals(e.db(), 1).unwrap();
        assert_eq!(open.len(), 1, "R5 proposes: {open:?}");
        assert_eq!(hidden.len(), 1, "the same proposal at level 1");
        assert_eq!(hidden[0].kind, "host_network");
        assert!(open[0].detail.contains("annas-iot"));
        assert!(!hidden[0].detail.contains("annas-iot"), "{hidden:?}");
        let ci = &open[0].a;
        let stored = e
            .db()
            .read(|ops| ops.records_of_ci(ci))
            .unwrap()
            .into_iter()
            .map(|r| r.attrs)
            .collect::<String>();
        assert!(stored.contains("annas-iot"), "the store keeps the name");
        let shown_rec =
            serde_json::to_string(&detail(e.db(), ci, 1_000_002, 1, &Sources::default()).unwrap())
                .unwrap();
        assert!(!shown_rec.contains("annas-iot"), "{shown_rec}");
        assert!(shown_rec.contains(&shown("annas-iot", 1)), "{shown_rec}");
    }
}
