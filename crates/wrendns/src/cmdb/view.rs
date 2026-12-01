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

use super::model::kind_of;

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
/// (`privacy::scoped_label`, owner decision 2026-12-01); the others
/// (MACs, device ids, a node's id, a listener's `service:<node>|<address>`) stay. A record's `key`
/// attribute is shown by the same rule. The observation feed's `source_record_id` and raw `key`
/// follow it too (`feed.rs`, DSC-918, ADR-1118 note (m)).
pub(crate) fn shown_key(source: &str, key: &str, level: u8) -> String {
    if level == 0 {
        return key.to_owned();
    }
    if let Some(n) = key.strip_prefix("client:") {
        return format!("client:{}", shown(n, level));
    }
    if let Some(n) = key.strip_prefix("upstream:") {
        return format!("upstream:{}", shown(n, level));
    }
    if let Some(rest) = key.strip_prefix("net:")
        && let Some((cidr, name)) = rest.split_once('|')
    {
        return format!("net:{cidr}|{}", shown(name, level));
    }
    if source == "k8s" {
        return shown(key, level);
    }
    // REQ: DSC-906, DSC-918 (owner decision 2026-12-01) - a key scoped by a configured source (a
    // port's `<source>|<device>|<port>`) shows the source's label.
    super::privacy::scoped_label(source, key, level)
}

/// A proposal's text with the names in it hidden at privacy level 1: the host names between
/// backticks are hashed, and a text that names a record key is replaced.
fn shown_detail(kind: &str, detail: &str, level: u8) -> String {
    if level == 0 {
        return detail.to_owned();
    }
    if kind != "host_network" {
        return "the record points at more than one device (its details are hidden at privacy level 1)"
            .to_owned();
    }
    detail
        .split('`')
        .enumerate()
        .map(|(i, part)| {
            if i % 2 == 1 {
                shown(part, level)
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("`")
}

fn record_of(r: &RecordRow, level: u8) -> CmdbRecord {
    let mut attrs: serde_json::Value =
        serde_json::from_str(&r.attrs).unwrap_or(serde_json::Value::Null);
    // REQ: DSC-906, DSC-918 (ADR-1118 note (m)) - the one rule of `privacy.rs`: every name, and
    // every key in no list, hashed at level 1.
    if let Some(o) = attrs.as_object_mut() {
        super::privacy::hide(o, &r.source, &r.skey, level);
    }
    CmdbRecord {
        // REQ: DSC-906 (owner decision 2026-12-01) - a router's, agent's or import's configured
        // name is hashed at level 1, the same label the feed sends.
        source: super::privacy::source_label(&r.source, level),
        key: shown_key(&r.source, &r.skey, level),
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

/// A pin's subject as shown: a record's `<source>/<key>` with the source's label and the key as
/// shown at `level`; any other subject (a MAC) as it is.
fn pin_subject(a: &str, level: u8) -> String {
    match a.split_once('\x1f') {
        Some((source, key)) => format!(
            "{}/{}",
            super::privacy::source_label(source, level),
            shown_key(source, key, level)
        ),
        None => a.to_owned(),
    }
}

fn pin_of(p: &Pin, level: u8) -> CmdbPin {
    CmdbPin {
        kind: p.kind.clone(),
        subject: pin_subject(&p.a, level),
        target: p.b.clone(),
        at: p.at,
        by: p.by.clone(),
        reason: p.reason.clone(),
    }
}

/// One CI with what reconciliation holds about it. An id that was merged away leads to the CI it
/// became while its alias lasts; after that it is 404.
pub(crate) fn detail(db: &CmdbDb, id: &str, now: i64, level: u8) -> Result<CmdbCiDetail, Problem> {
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
            .map(|p| pin_of(p, level))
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
            records: records.iter().map(|r| record_of(r, level)).collect(),
            proposals,
            pins,
            aliases,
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
        let d = detail(e.db(), &id, 1_000_001, 0).unwrap();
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
        let moved = detail(e.db(), &id, 1_000_003, 0).unwrap();
        assert_eq!(moved.ci.id, other, "the alias redirects");
        assert!(moved.aliases.iter().any(|a| a.id == id));
        assert_eq!(
            detail(e.db(), &id, 1_000_003 + 91 * 86_400, 0)
                .unwrap_err()
                .status,
            404
        );
    }

    /// REQ: DSC-906 (ADR-1005 section 12) - at privacy level 1 a name is one hashed label, the same
    /// every time, and level 0 shows it as it is.
    #[test]
    fn dsc_906_names_are_hashed_at_level_one() {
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
            "service:dns1|udp:0.0.0.0:53",
            crate::cmdb::model::RecKind::Service,
            1_000_000,
        );
        listener
            .text("key", "service:dns1|udp:0.0.0.0:53")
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
            "node:dns1",
            crate::cmdb::model::RecKind::Node,
            1_000_000,
        );
        member
            .text("key", "node:dns1")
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
                    text +=
                        &serde_json::to_string(&detail(e.db(), &c.id, 1_000_001, level).unwrap())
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
        // What stays clear by design: a member's ID and address, a listener's key, a port's id
        // (with its source's label: one label for every record of the source).
        let home_label = format!("unifi:{}", shown("secret-home", 1));
        let snmp_label = format!("snmp:{}", shown("secret-switch", 1));
        for clear in [
            "node:dns1".to_owned(),
            "192.0.2.53:8443".to_owned(),
            "service:dns1|udp:0.0.0.0:53".to_owned(),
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
        // A pin on a record names its source and key: shown with the label at level 1.
        assert_eq!(
            pin_subject("snmp:secret-switch\x1fsnmp:secret-switch|device|3", 1),
            format!("{snmp_label}/{snmp_label}|device|3")
        );
        assert_eq!(
            pin_subject("config\x1fclient:secret-laptop", 0),
            "config/client:secret-laptop"
        );
        assert_eq!(pin_subject("aa:bb:cc:00:00:01", 1), "aa:bb:cc:00:00:01");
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
    }

    /// REQ: DSC-903 (R5), DSC-906 (T31.9b fourth review; ADR-1118 note (m)) - hashing a device's
    /// `network` at level 1 is the view's only: the engine's network matching reads the stored
    /// attribute, so a host name and a network shared by two devices still propose a merge, the
    /// stored record keeps the network's name, and the view shows it hashed (in the record and
    /// in the proposal's text).
    #[test]
    fn dsc_906_network_matching_reads_the_stored_attribute_at_level_one() {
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
        let shown_rec = serde_json::to_string(&detail(e.db(), ci, 1_000_002, 1).unwrap()).unwrap();
        assert!(!shown_rec.contains("annas-iot"), "{shown_rec}");
        assert!(shown_rec.contains(&shown("annas-iot", 1)), "{shown_rec}");
    }
}
