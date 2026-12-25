// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-915 (T36.10e, ADR-1230) - the state of dynamic DNS and the admin's two actions, on the
//! node that writes. The API has checked that the caller is an admin and not an agent.

use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;
use wrendns_api::model::{DynamicDnsChange, DynamicDnsRecord, DynamicDnsResult};
use wrendns_api::problem::{Code, Problem};
use wrendns_api::{DynamicDnsAction, DynamicDnsOp};
use wrendns_config::DynamicDnsConfig;

use super::wan::Wanted;
use super::{Done, Worker, families, send, unix_now, wanted_now, worker, writer};
use crate::dns_provider::engine::{EngineError, Outcome, Who, engine};
use crate::dns_provider::{RecordSet, RecordType};
use crate::http::Sources;

/// Runs one action on this node (the primary, or a standalone node).
pub(crate) async fn run(src: &Arc<Sources>, op: DynamicDnsOp) -> Result<Value, Problem> {
    run_on(worker(), src, op).await
}

pub(super) async fn run_on(
    w: &Worker,
    src: &Arc<Sources>,
    op: DynamicDnsOp,
) -> Result<Value, Problem> {
    let who = Who::User {
        name: op.by.clone(),
        kind: if op.by.contains(" via ") {
            "cluster"
        } else {
            "session"
        },
        remote: op.remote.clone(),
        reason: op.reason.clone(),
    };
    let done = match op.action {
        DynamicDnsAction::Status => {
            let mut list = super::settings::list(src);
            for e in &mut list.items {
                e.records = records(w, src, &e.location);
            }
            return serde_json::to_value(list).map_err(|e| Problem::internal(e.to_string()));
        }
        DynamicDnsAction::Update { location, dry_run } => {
            update(w, src, &who, &location, dry_run).await?
        }
        DynamicDnsAction::Withdraw { location, dry_run } => {
            withdraw(w, src, &who, &location, dry_run).await?
        }
    };
    serde_json::to_value(done).map_err(|e| Problem::internal(e.to_string()))
}

/// Where each record of the location stands.
fn records(w: &Worker, src: &Sources, location: &str) -> Vec<DynamicDnsRecord> {
    let cfg = src.config.load();
    let Some(d) = cfg
        .dynamic_dns
        .iter()
        .find(|d| d.location.as_str() == location)
    else {
        return Vec::new();
    };
    let g = w.tracks();
    families(d)
        .map(|rtype| {
            let t = g.get(&(location.to_owned(), rtype));
            let state = match t {
                _ if !d.enabled => "off",
                Some(t) => t.state,
                None => "waiting",
            };
            DynamicDnsRecord {
                record_type: rtype.as_str().to_owned(),
                state: state.to_owned(),
                reason: t.and_then(|t| t.reason.clone()),
                current_address: t.and_then(|t| t.current).map(|a| a.to_string()),
                published_address: t.and_then(|t| t.published).map(|(a, _)| a.to_string()),
                published_at: t.and_then(|t| t.published).map(|(_, at)| at),
            }
        })
        .collect()
}

fn find(src: &Sources, location: &str) -> Result<DynamicDnsConfig, Problem> {
    src.config
        .load()
        .dynamic_dns
        .iter()
        .find(|d| d.location.as_str() == location)
        .cloned()
        .ok_or_else(|| Problem::not_found(format!("location `{location}` has no dynamic DNS")))
}

fn may_write(src: &Sources) -> Result<(), Problem> {
    writer(src, &src.config.load()).map_err(|why| Problem::new(Code::Conflict, why))
}

fn values(s: Option<&RecordSet>) -> Vec<String> {
    s.map(|s| s.values.clone()).unwrap_or_default()
}

fn change(rtype: RecordType, o: &Outcome) -> DynamicDnsChange {
    let (action, old, new) = match o {
        Outcome::Unchanged => ("unchanged", Vec::new(), Vec::new()),
        Outcome::DryRun(p) | Outcome::Written { plan: p, .. } => {
            (p.action, values(p.old.as_ref()), values(p.new.as_ref()))
        }
    };
    DynamicDnsChange {
        record_type: rtype.as_str().to_owned(),
        action: action.to_owned(),
        old,
        new,
        reason: None,
    }
}

/// Publishes the address the router reported last. The debounce is skipped; nothing else is.
async fn update(
    w: &Worker,
    src: &Arc<Sources>,
    who: &Who,
    location: &str,
    preview: bool,
) -> Result<DynamicDnsResult, Problem> {
    let _one = w.writing.lock().await;
    let d = find(src, location)?;
    if !d.enabled {
        return Err(Problem::new(
            Code::Conflict,
            format!("dynamic DNS for `{location}` is off"),
        )
        .hint("Turn it on first."));
    }
    may_write(src)?;
    let cfg = src.config.load_full();
    let mut out = DynamicDnsResult {
        dry_run: preview,
        records: Vec::new(),
    };
    for rtype in families(&d) {
        let refused = |reason: String| DynamicDnsChange {
            record_type: rtype.as_str().to_owned(),
            action: "refused".to_owned(),
            old: Vec::new(),
            new: Vec::new(),
            reason: Some(reason),
        };
        let ip = match wanted_now(src, &cfg, &d, rtype, None) {
            Wanted::Address(ip) => ip,
            Wanted::Refused { why, .. } | Wanted::None(why) => {
                out.records.push(refused(why));
                continue;
            }
        };
        let r = send(src, &d, rtype, ip, who, preview).await;
        if !preview {
            let done = r.as_ref().map_err(Clone::clone).map(|o| match o {
                Outcome::Unchanged => Done::Unchanged,
                Outcome::DryRun(_) => Done::DryRun,
                Outcome::Written { .. } => Done::Written,
            });
            if let Some(t) = w.tracks().get_mut(&(location.to_owned(), rtype)) {
                t.wrote(ip, &done, Instant::now(), unix_now());
            }
        }
        match r {
            Ok(o) => {
                out.dry_run |= matches!(o, Outcome::DryRun(_));
                out.records.push(change(rtype, &o));
            }
            // One family's record may be someone else's while the other was written: say both.
            Err(EngineError::NotOwned(why)) => out.records.push(refused(why)),
            Err(e) => return Err(crate::dns_provider_ops::problem(&e)),
        }
    }
    Ok(out)
}

/// Deletes the entry's records at the DNS host: only while the entry is off, and only what the
/// engine lets the node delete. Both families are asked for, since one may have been turned off
/// after it was published; a family with no record is unchanged.
async fn withdraw(
    w: &Worker,
    src: &Arc<Sources>,
    who: &Who,
    location: &str,
    preview: bool,
) -> Result<DynamicDnsResult, Problem> {
    let _one = w.writing.lock().await;
    let d = find(src, location)?;
    if d.enabled {
        return Err(Problem::new(
            Code::Conflict,
            format!("dynamic DNS for `{location}` is on, so it would publish the record again"),
        )
        .hint("Turn it off first, then remove the record."));
    }
    may_write(src)?;
    let mut provider = crate::dns_provider_ops::find(src, d.provider.as_str())?;
    provider.dry_run |= preview;
    let h = crate::dns_provider_ops::handle(src, &provider)?;
    let auth = src
        .auth
        .get()
        .cloned()
        .ok_or_else(|| Problem::unavailable("the API isn't ready yet"))?;
    let mut out = DynamicDnsResult {
        dry_run: provider.dry_run,
        records: Vec::new(),
    };
    for rtype in [RecordType::A, RecordType::Aaaa] {
        match engine()
            .delete(&auth, &provider, &h, who, d.name.as_str(), rtype)
            .await
        {
            Ok(o) => out.records.push(change(rtype, &o)),
            Err(EngineError::NotOwned(why)) => out.records.push(DynamicDnsChange {
                record_type: rtype.as_str().to_owned(),
                action: "refused".to_owned(),
                old: Vec::new(),
                new: Vec::new(),
                reason: Some(why),
            }),
            Err(e) => return Err(crate::dns_provider_ops::problem(&e)),
        }
    }
    Ok(out)
}
