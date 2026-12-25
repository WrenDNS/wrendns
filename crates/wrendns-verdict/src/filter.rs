// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: FLT-003, FLT-005 — the active filter: a compiled snapshot and which of its lists each client
//! and group uses.

use std::net::IpAddr;
use std::sync::Arc;

use wrendns_filter::matcher::{ClientCtx, ListMask, Matcher};
use wrendns_policy::{ClientTable, Identity, Pause};
use wrendns_proto::Query;

use crate::{ScheduleNow, unix_now};

/// The active filter (`spec/03` §3 step 6): a matcher plus, per client, which lists apply.
#[derive(Debug)]
pub struct FilterState {
    pub matcher: Arc<Matcher>,
    /// The client table the masks were computed for.
    pub clients: Arc<ClientTable>,
    /// Union of each configured client's groups' lists, by client index (FLT-005).
    pub client_masks: Vec<ListMask>,
    /// Lists for unknown clients (the `default` group).
    pub default_mask: ListMask,
    /// Lists per group, for devices that take their network's group (ADR-050).
    pub group_masks: Vec<ListMask>,
    /// EDE text per list ID, built once so blocking doesn't allocate.
    pub reasons: Vec<String>,
    /// The same for blocks found through a CNAME target (FLT-007).
    pub cname_reasons: Vec<String>,
    /// The snapshot's list names, by list ID.
    pub list_names: Vec<String>,
    /// REQ: OBS-018 (T11.5) — the `shadow` lists' IDs, and per group the lists it enforces plus
    /// the shadow lists it would use: what the telemetry thread decides with to find would-be
    /// blocks. Empty when no list is in shadow mode (nothing to do).
    pub shadow_ids: ListMask,
    pub shadow_group_masks: Vec<ListMask>,
}

impl FilterState {
    #[allow(clippy::too_many_lines)] // the masks of every group, one pass
    pub fn new(
        matcher: Arc<Matcher>,
        clients: Arc<ClientTable>,
        sched: &ScheduleNow,
        shadow: &[Box<str>],
    ) -> Self {
        let names: Vec<String> = matcher
            .snapshot()
            .map(|s| s.manifest.lists.iter().map(|l| l.name.clone()).collect())
            .unwrap_or_default();
        // REQ: OBS-018 (T11.5) — shadow lists are never in an enforcing mask.
        let mut shadow_ids = ListMask::default();
        for (i, n) in names.iter().enumerate() {
            if shadow.iter().any(|s| **s == **n)
                && let Ok(id) = u16::try_from(i)
            {
                shadow_ids.set(id);
            }
        }
        let mut shadow_group_masks = Vec::new();
        // A group's lists → list IDs in this snapshot (a group naming a list that isn't
        // compiled yet simply doesn't get it until it is). REQ: FLT-012 (T7.9) — blocked
        // services (`svc-<id>` lists) apply only to the groups that name them, also when a
        // group uses every list.
        // REQ: FLT-010 (T7.10) — lists and services a schedule turns on apply during its
        // windows only (unless the group always uses them).
        let group_masks: Vec<ListMask> = clients
            .groups()
            .iter()
            .enumerate()
            .map(|(gi, g)| {
                let extra = sched.extras.get(gi);
                let mut m = ListMask::default();
                for (i, n) in names.iter().enumerate() {
                    let now = extra.is_some_and(|e| e.iter().any(|x| x == n));
                    let explicit = g
                        .lists
                        .as_ref()
                        .is_some_and(|l| l.iter().any(|l| **l == **n));
                    // REQ: FLT-901 — category lists apply only to the groups whose categories
                    // use them, never through the "every enabled list" default.
                    let by_category = g.cat_lists.iter().any(|x| **x == **n);
                    let wanted = now
                        || by_category
                        || match wrendns_config::services::of_list(n) {
                            Some(s) => g.services.iter().any(|x| **x == *s.id),
                            None if wrendns_config::categories::is_category_list(n) => false,
                            None if sched.scheduled.iter().any(|x| x == n) => explicit,
                            None => g.lists.is_none() || explicit,
                        };
                    if wanted && let Ok(id) = u16::try_from(i) {
                        m.set(id);
                    }
                }
                // REQ: OBS-018 (T11.5) — what the group enforces plus the shadow lists it would
                // use; the shadow lists then leave the enforcing mask.
                if !shadow.is_empty() {
                    shadow_group_masks.push(m.clone());
                    let mut enforced = ListMask::default();
                    for i in 0..names.len() {
                        if let Ok(id) = u16::try_from(i)
                            && m.contains(id)
                            && !shadow_ids.contains(id)
                        {
                            enforced.set(id);
                        }
                    }
                    m = enforced;
                }
                m
            })
            .collect();
        let union = |groups: &[u16]| {
            let mut m = ListMask::default();
            for &g in groups {
                if let Some(gm) = group_masks.get(usize::from(g)) {
                    for i in 0..names.len() {
                        let Ok(id) = u16::try_from(i) else { break };
                        if gm.contains(id) {
                            m.set(id);
                        }
                    }
                }
            }
            m
        };
        // REQ: FLT-901 - the category a list stands for: a `cat-` list, or the list a file defines
        // that provides a catalog source to some group.
        let label_of = |n: &str| {
            wrendns_config::categories::label_of_list(n).or_else(|| {
                clients
                    .groups()
                    .iter()
                    .flat_map(|g| g.cat_labels.iter())
                    .find(|(l, _)| **l == *n)
                    .map(|(_, c)| c.to_string())
            })
        };
        let unknown = Identity {
            client: None,
            source: wrendns_policy::IdSource::Default,
            net: None,
        };
        Self {
            client_masks: clients.clients().iter().map(|c| union(&c.groups)).collect(),
            default_mask: union(clients.group_ids(unknown)),
            group_masks: (0..clients.groups().len())
                .map(|g| union(&[u16::try_from(g).unwrap_or(0)]))
                .collect(),
            reasons: names
                .iter()
                .map(|n| match wrendns_config::services::of_list(n) {
                    Some(s) => format!("blocked service {}", s.name),
                    // REQ: FLT-901 — a category list names the category it stands for.
                    None => match label_of(n) {
                        Some(c) => format!("blocked by category {c} (list {n})"),
                        None => format!("blocked by list {n}"),
                    },
                })
                .collect(),
            cname_reasons: names
                .iter()
                .map(|n| match wrendns_config::services::of_list(n) {
                    Some(s) => format!("CNAME target blocked: service {}", s.name),
                    None => match label_of(n) {
                        Some(c) => format!("CNAME target blocked by category {c} (list {n})"),
                        None => format!("CNAME target blocked by list {n}"),
                    },
                })
                .collect(),
            list_names: names,
            shadow_ids,
            shadow_group_masks,
            clients,
            matcher,
        }
    }

    pub fn mask(&self, id: Identity) -> &ListMask {
        if let Some(c) = id.client
            && self
                .clients
                .clients()
                .get(usize::from(c))
                .is_some_and(|c| !c.inherit)
            && let Some(m) = self.client_masks.get(usize::from(c))
        {
            return m;
        }
        id.net
            .and_then(|g| self.group_masks.get(usize::from(g)))
            .unwrap_or(&self.default_mask)
    }

    /// REQ: FLT-014 (T9.20), FLT-013 — the `$dnsrewrite` answer for this client, if a list it
    /// uses has one for the name and blocking isn't paused for its group. One shared function
    /// for the pipeline and `explain`, so they can't disagree. `identify` runs only when some
    /// list has rewrites (the common case costs one bool check): it gets the table the masks
    /// were built for.
    pub fn list_rewrite(
        &self,
        q: &Query<'_>,
        identify: impl FnOnce(&ClientTable) -> Identity,
        // `None`: a relayed stream (REQ: CLD-901), whose address no `$client` rule may match.
        ip: Option<&IpAddr>,
        client_id: Option<&str>,
        pause: &Pause,
        workloads: &wrendns_policy::Workloads,
    ) -> Option<(wrendns_filter::rewrite::ListRewrite, u16)> {
        if !self.matcher.has_rewrites() {
            return None;
        }
        let ident = identify(&self.clients);
        if pause.is_paused(&self.clients.primary_group(ident).name, unix_now) {
            return None;
        }
        let wl = workload_table(ident, workloads);
        let client = ClientCtx {
            ip: ip
                .copied()
                .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
            name: client_name(
                &self.clients,
                ident,
                wl.as_deref().map(Arc::as_ref),
                ip.copied()
                    .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
            ),
            client_id,
            relayed: ip.is_none(),
        };
        self.matcher
            .rewrites(q.qname.as_wire(), q.qtype, &client, self.mask(ident))
    }
}

/// REQ: FLT-017 — the workload table, loaded only for a query a workload asked.
pub fn workload_table(
    ident: Identity,
    workloads: &wrendns_policy::Workloads,
) -> Option<arc_swap::Guard<Arc<wrendns_policy::WorkloadTable>>> {
    (ident.source == wrendns_policy::IdSource::Workload).then(|| workloads.load())
}

/// The name `$client` rules see: a configured device's name, or a workload's text form
/// (`media/deploy/jellyfin`, FLT-017).
pub fn client_name<'a>(
    clients: &'a ClientTable,
    ident: Identity,
    workloads: Option<&'a wrendns_policy::WorkloadTable>,
    ip: IpAddr,
) -> Option<&'a str> {
    clients
        .client(ident)
        .map(|c| &*c.name)
        .or_else(|| workloads.and_then(|t| t.get(ip)).map(|h| &*h.workload.text))
}
