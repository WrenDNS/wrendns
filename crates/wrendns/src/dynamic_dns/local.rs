// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-917, DSC-915 (T36.10f; ADR-1231 point 8) - the public names answered at home: what the node (or
//! the cluster's primary) last wrote for a configured entry, so a client at home needs no upstream
//! for it and a name inside a location's own names resolves there too.
//!
//! The values come from the ownership ledger: this node's rows when it writes, else the
//! node-managed blob it last applied, so a member answers as the primary does and a restart forgets
//! nothing. Only the table for the query path is made here ([`crate::device_dns`] takes it up); an
//! unreadable ledger leaves the answers as they were.

use std::net::IpAddr;
use std::sync::Arc;

use wrendns_config::Config;

use super::Entry;
use crate::dns_provider::RecordType;
use crate::dns_provider::ledger::{KIND, Owned};
use crate::http::Sources;

/// A member reads the applied blob at every so many looks (it changes with the configuration).
const MEMBER_EVERY: u32 = 3;

/// A public name and an address last written for it.
pub(crate) type Published = Vec<(String, IpAddr)>;

/// The addresses of the configured entries' names among the ledger's `rows`, sorted.
pub(super) fn published(cfg: &Config, rows: &[Owned]) -> Published {
    let mut out: Published = Entry::all(cfg)
        .flat_map(|d| {
            let c = d.common();
            rows.iter()
                .filter(|r| {
                    r.provider == c.provider
                        && r.name == c.name
                        && matches!(r.rtype, RecordType::A | RecordType::Aaaa)
                })
                .flat_map(|r| &r.addresses)
                .filter_map(|a| Some((c.name.to_owned(), a.parse().ok()?)))
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The task that keeps the published names' answers.
#[derive(Debug, Default)]
pub(super) struct Answers {
    looks: u32,
}

impl Answers {
    /// Reads the ledger, off the async threads, and hands the names on when they changed.
    pub(super) async fn refresh(&mut self, src: &Arc<Sources>) {
        let cfg = src.config.load_full();
        if !super::any(&cfg) {
            if !src.pipeline.published_names.load().is_empty() {
                src.pipeline.published_names.store(Arc::default());
            }
            return;
        }
        let writes = src.cluster.as_ref().is_none_or(|c| c.is_primary());
        let look = self.looks;
        self.looks = self.looks.wrapping_add(1);
        if !writes && !look.is_multiple_of(MEMBER_EVERY) {
            return;
        }
        let auth = src.auth.get().cloned();
        let read = tokio::task::spawn_blocking(move || {
            let rows: Vec<Owned> = if writes {
                let rows = auth?.state().managed(KIND).ok()?;
                rows.iter()
                    .filter_map(|m| serde_json::from_str(&m.body).ok())
                    .collect()
            } else {
                crate::node_managed::applied_entries(&cfg)
                    .into_iter()
                    .filter(|e| e.kind == KIND)
                    .filter_map(|e| serde_json::from_value(e.body).ok())
                    .collect()
            };
            Some(published(&cfg, &rows))
        })
        .await
        .ok()
        .flatten();
        if let Some(p) = read
            && **src.pipeline.published_names.load() != p
        {
            src.pipeline.published_names.store(Arc::new(p));
        }
    }
}
