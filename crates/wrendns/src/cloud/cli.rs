// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-902 (T36.5; `spec/14` §4.4, §9; ADR-1120) — `wrendns cloud` CLI subcommands:
//! `wrendns cloud link` (device code or `--token-file`), `wrendns cloud status`, and
//! `wrendns cloud unlink`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use serde::Serialize;
use wrendns_cluster::node::{Identity as ClusterIdentity, Role};
use wrendns_config::Config;

use super::binding::{
    BUILTIN_PORTAL_BASE, BindingFile, BindingStore, UnlinkMarker, UnlinkReason, portal_base_ok,
};
use super::identity::{Clock, Fingerprint, Identity, NodeKind, Renewal, SystemClock};
use super::link::{
    DeviceAuthResponse, EnrolToken, ExchangeError, ExchangeObserver, LinkMember, LinkRequestInput,
    PortalClient, check_who_links_offline, persist_link_success_offline,
};
use super::requests::PendingDisconnect;
use super::runtime::validate_node_name;
use super::sync;

/// `wrendns cloud <subcommand>` (`spec/14` §4.4, §9).
#[derive(Debug, Subcommand)]
pub(crate) enum CloudCommand {
    /// Link this cluster's primary node to WrenDNS Cloud (RFC 8628 device code by default, or
    /// headless via `--token-file`).
    Link {
        /// Secret file containing a single-use `wren_enrol_...` enrolment token (mode 0600;
        /// never passed on the command line or logged).
        #[arg(long = "token-file")]
        token_file: Option<PathBuf>,
        /// Override the portal base HTTPS URL (for staging clouds; defaults to the built-in
        /// production portal).
        #[arg(long)]
        portal: Option<String>,
    },
    /// Show this node's WrenDNS Cloud binding, key fingerprint, certificate status, and pending
    /// actions.
    Status {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Mark this cluster as unlinking from WrenDNS Cloud and queue `Disconnect` so each node
    /// deletes its cloud key once confirmed by the broker.
    Unlink,
}

/// Executes `wrendns cloud <command>` against the loaded configuration.
pub(crate) fn run(command: CloudCommand, config_files: &[PathBuf]) -> ExitCode {
    let Some(cfg) = crate::server::load(config_files) else {
        return ExitCode::FAILURE;
    };
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    let res = match command {
        CloudCommand::Link { token_file, portal } => {
            run_link_sync(&cfg, token_file.as_deref(), portal.as_deref(), &mut out)
        }
        CloudCommand::Status { json } => run_status(&cfg, json, &mut out),
        CloudCommand::Unlink => run_unlink(&cfg, &mut out),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(err, "cloud: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_link_sync(
    cfg: &Config,
    token_file: Option<&Path>,
    portal_override: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to start async runtime: {e}"))?;
    let client = PortalClient::production().map_err(|e| e.to_string())?;
    rt.block_on(run_link(
        cfg,
        token_file,
        portal_override,
        &client,
        &SystemClock,
        out,
    ))
    .map_err(|e| e.to_string())
}

struct CliObserver<'a> {
    out: &'a mut dyn Write,
    fingerprint: String,
    signing_key: Option<String>,
}

impl ExchangeObserver for CliObserver<'_> {
    fn on_device_code(&mut self, resp: &DeviceAuthResponse) {
        let _ = writeln!(self.out, "Open:             {}", resp.verification_uri);
        let _ = writeln!(
            self.out,
            "Direct link:      {}",
            resp.verification_uri_complete
        );
        let _ = writeln!(self.out, "User code:        {}", resp.user_code);
        let _ = writeln!(self.out, "Key fingerprint:  {}", self.fingerprint);
        if let Some(k) = &self.signing_key {
            let _ = writeln!(self.out, "Cluster key:      {k}");
        }
        let _ = writeln!(
            self.out,
            "Waiting up to {} s for confirmation in the portal...",
            resp.expires_in
        );
        let _ = self.out.flush();
    }

    fn on_notice(&mut self, message: &str) {
        let _ = writeln!(self.out, "  {message}");
        let _ = self.out.flush();
    }
}

/// Core implementation of `wrendns cloud link` (injectable client + clock + writer for tests).
#[allow(clippy::too_many_lines)] // top-to-bottom CLI link flow
pub(crate) async fn run_link(
    cfg: &Config,
    token_file: Option<&Path>,
    portal_override: Option<&str>,
    client: &PortalClient,
    clock: &dyn Clock,
    out: &mut dyn Write,
) -> Result<(), ExchangeError> {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let cluster_id = ClusterIdentity::load(data_dir).map_err(ExchangeError::Refused)?;

    let kind = NodeKind {
        witness: cluster_id.as_ref().is_some_and(|c| c.meta.witness),
        ephemeral: cfg.cluster.ephemeral,
    };
    let identity = Identity::open(data_dir, kind)?;
    let existing_binding = identity.load_binding()?;
    let already_bound = existing_binding.as_ref().is_some_and(|b| {
        !matches!(
            b.state.unlink,
            Some(UnlinkMarker {
                reason: UnlinkReason::SlugMoved
            })
        )
    });

    check_who_links_offline(
        cluster_id.as_ref().map(|c| &c.meta),
        cfg.cluster.ephemeral,
        already_bound,
        token_file.is_some(),
    )?;

    let cluster = cluster_id.ok_or_else(|| {
        ExchangeError::Refused(
            "this node is standalone and has no cluster identity; run `wrendns cluster init` first, then link"
                .to_owned(),
        )
    })?;

    // Resolve portal base URL: CLI override, else stored portal_base on re-link, else built-in.
    let portal_base = portal_override
        .map(str::to_owned)
        .or_else(|| {
            existing_binding
                .as_ref()
                .and_then(|b| b.state.portal_base.clone())
        })
        .unwrap_or_else(|| BUILTIN_PORTAL_BASE.to_owned());
    if !portal_base_ok(&portal_base) {
        return Err(ExchangeError::Refused(
            "portal base URL must be an https host URL ending in / with no IP literal, query, fragment, or userinfo"
                .to_owned(),
        ));
    }

    // Validate enrolment token file BEFORE generating keys or making any network call.
    let enrol_token = match token_file {
        Some(path) => {
            let tok = EnrolToken::from_file(path)?;
            if let Some(reqs) = identity.load_requests()? {
                tok.check_unused(&reqs)?;
            }
            Some(tok)
        }
        None => None,
    };

    // Ensure node cloud Ed25519 key exists.
    if !identity.has_key() {
        let _ = identity.generate_key()?;
    }
    let fingerprint = identity.fingerprint()?;
    let own_spki = identity.spki()?;
    let csr = identity.csr(&cluster.meta.node_id)?;

    // Build full member list from the cluster registry (excluding self, witnesses, ephemeral,
    // removed).
    let removed = cluster.removed();
    let me = cluster.meta.node_id.as_str();
    let mut full_members = vec![cluster.meta.node_id.clone()];
    let mut other_members = Vec::new();
    for rec in cluster.registry() {
        if rec.node_id == me || rec.witness || rec.ephemeral || removed.contains(&rec.node_id) {
            continue;
        }
        full_members.push(rec.node_id.clone());
        other_members.push(LinkMember {
            id: rec.node_id,
            name: validate_node_name(&rec.site).unwrap_or_default(),
            spki: None,
        });
    }

    let request_input = LinkRequestInput {
        node_version: crate::build_info::VERSION.to_owned(),
        cluster_id: cluster.meta.cluster_id.clone(),
        cluster_name: cluster.meta.cluster_name.clone(),
        signing_spki: super::cluster_key::signing_spki(&cluster),
        node_id: cluster.meta.node_id.clone(),
        node_name: validate_node_name(&crate::http::node_name(cfg)).unwrap_or_default(),
        csr,
        members: other_members,
    };

    let mut observer = CliObserver {
        out,
        fingerprint: fingerprint.display_groups(),
        signing_key: request_input
            .signing_spki
            .as_deref()
            .map(|s| Fingerprint::of_spki(s).display_groups()),
    };
    let success = match &enrol_token {
        Some(tok) => {
            client
                .exchange_enrol_token(
                    &portal_base,
                    tok,
                    &request_input,
                    &own_spki,
                    &full_members,
                    clock,
                    &mut observer,
                )
                .await?
        }
        None => {
            client
                .exchange_device_code(
                    &portal_base,
                    &request_input,
                    &own_spki,
                    &full_members,
                    clock,
                    &mut observer,
                )
                .await?
        }
    };

    let used_hash = enrol_token.as_ref().map(EnrolToken::sha256_hex);
    let stored = persist_link_success_offline(
        &cluster.meta,
        &identity,
        &success,
        &portal_base,
        used_hash,
        clock,
    )?;

    let _ = writeln!(out, "Linked to WrenDNS Cloud.");
    let _ = writeln!(out, "  Tenant:      {}", stored.state.binding.tenant_id);
    let _ = writeln!(
        out,
        "  Slug:        {}.{}",
        stored.state.binding.slug, stored.state.binding.suffix
    );
    let _ = writeln!(out, "  Tunnel host: {}", stored.state.binding.tunnel_host);
    if let Some(custom) = &stored.state.portal_base {
        let _ = writeln!(out, "  Portal:      {custom} (not the production cloud)");
    }
    let _ = writeln!(out, "  Fingerprint: {}", fingerprint.display_groups());
    for m in &success.members {
        let _ = writeln!(out, "  Member {}: {}", m.id, m.state);
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct CloudStatusJson {
    linked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suffix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    portal_base: Option<String>,
    non_production_cloud: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    linked_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    linked_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_key_state: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_not_before: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_not_after: Option<u64>,
    renewal: &'static str,
    /// REQ: CLD-926 — the certificate of the DNS site, as the files say.
    #[serde(skip_serializing_if = "Option::is_none")]
    hosted_certificate: Option<wrendns_api::cloud_api::CloudHostedCertificate>,
    /// REQ: CLD-930 — that of the web UI's names.
    #[serde(skip_serializing_if = "Option::is_none")]
    hosted_ui_certificate: Option<wrendns_api::cloud_api::CloudHostedCertificate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unlink_reason: Option<String>,
    disconnect_pending: bool,
}

/// The day of `at` (Unix seconds) in UTC, `2027-03-25`.
fn utc_day(at: u64) -> String {
    let whole = crate::companions::format_rfc3339_unix(i64::try_from(at).unwrap_or(0));
    whole.chars().take(10).collect()
}

/// Core implementation of `wrendns cloud status` (never creates `<data_dir>/cloud/`).
#[allow(clippy::too_many_lines)] // JSON + plain text status output
pub(crate) fn run_status(cfg: &Config, json: bool, out: &mut dyn Write) -> Result<(), String> {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let kind = NodeKind {
        witness: false,
        ephemeral: cfg.cluster.ephemeral,
    };
    let identity = Identity::open(data_dir, kind).map_err(|e| e.to_string())?;
    let binding = if identity.has_binding() {
        identity.load_binding().map_err(|e| e.to_string())?
    } else {
        None
    };

    let Some(file) = binding else {
        if json {
            let s = CloudStatusJson {
                linked: false,
                tenant_id: None,
                slug: None,
                suffix: None,
                tunnel_host: None,
                portal_base: None,
                non_production_cloud: false,
                linked_at: None,
                linked_by: None,
                fingerprint: None,
                signing_key_fingerprint: None,
                signing_key_state: None,
                cert_not_before: None,
                cert_not_after: None,
                renewal: "no_certificate",
                hosted_certificate: None,
                hosted_ui_certificate: None,
                unlink_reason: None,
                disconnect_pending: false,
            };
            let text = serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?;
            writeln!(out, "{text}").map_err(|e| e.to_string())?;
        } else {
            writeln!(out, "Status: unlinked").map_err(|e| e.to_string())?;
        }
        return Ok(());
    };

    let fp = identity.fingerprint().ok().map(Fingerprint::display_groups);
    let validity = identity.validity().ok().flatten();
    let renewal = match identity.renewal(&SystemClock) {
        Ok(Renewal::NoCertificate) | Err(_) => "no_certificate",
        Ok(Renewal::NotYet(_)) => "valid",
        Ok(Renewal::Due) => "renewal_due",
        Ok(Renewal::Expired) => "expired",
    };
    let disconnect_pending = identity
        .load_requests()
        .ok()
        .flatten()
        .is_some_and(|r| r.disconnect.is_some());
    let unlink_reason = file.state.unlink.map(|u| match u.reason {
        UnlinkReason::Unlink => "unlink".to_owned(),
        UnlinkReason::SlugMoved => "slug_moved".to_owned(),
    });
    let non_production = file.state.portal_base.is_some();
    // REQ: CLD-921 (spec/14 §4.6) — the key that the portal asks a tenant admin to compare.
    let signer = ClusterIdentity::load(data_dir)
        .ok()
        .flatten()
        .and_then(|c| super::cluster_key::signing_spki(&c))
        .map(|s| Fingerprint::of_spki(&s));
    let signing_state = signer.map(|k| super::cluster_key::state_word(&file.state, k));

    let bound = &file.state.binding;
    let [hosted, hosted_ui] =
        super::hosted_loop::reports_from_disk(data_dir, &bound.slug, &bound.suffix);

    if json {
        let s = CloudStatusJson {
            linked: true,
            tenant_id: Some(file.state.binding.tenant_id),
            slug: Some(file.state.binding.slug),
            suffix: Some(file.state.binding.suffix),
            tunnel_host: Some(file.state.binding.tunnel_host),
            portal_base: file.state.portal_base,
            non_production_cloud: non_production,
            linked_at: Some(file.state.linked_at),
            linked_by: Some(file.state.linked_by),
            fingerprint: fp,
            signing_key_fingerprint: signer.map(Fingerprint::display_groups),
            signing_key_state: signing_state,
            cert_not_before: validity.as_ref().map(|v| v.not_before),
            cert_not_after: validity.as_ref().map(|v| v.not_after),
            renewal,
            hosted_certificate: hosted,
            hosted_ui_certificate: hosted_ui,
            unlink_reason,
            disconnect_pending,
        };
        let text = serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?;
        writeln!(out, "{text}").map_err(|e| e.to_string())?;
    } else {
        writeln!(out, "Status:      linked").map_err(|e| e.to_string())?;
        writeln!(out, "Tenant:      {}", file.state.binding.tenant_id)
            .map_err(|e| e.to_string())?;
        writeln!(
            out,
            "Slug:        {}.{}",
            file.state.binding.slug, file.state.binding.suffix
        )
        .map_err(|e| e.to_string())?;
        writeln!(out, "Tunnel host: {}", file.state.binding.tunnel_host)
            .map_err(|e| e.to_string())?;
        if let Some(custom) = &file.state.portal_base {
            writeln!(out, "Portal:      {custom} (not the production cloud)")
                .map_err(|e| e.to_string())?;
        }
        if let Some(f) = fp {
            writeln!(out, "Fingerprint: {f}").map_err(|e| e.to_string())?;
        }
        if let (Some(k), Some(word)) = (signer, signing_state) {
            writeln!(out, "Cluster key: {} ({word})", k.display_groups())
                .map_err(|e| e.to_string())?;
        }
        writeln!(out, "Certificate: {renewal}").map_err(|e| e.to_string())?;
        for (what, c) in [("DNS site:   ", hosted), ("Web UI:     ", hosted_ui)] {
            let Some(c) = c else {
                continue;
            };
            let until = c.not_after.map(utc_day);
            let until = until.map_or("no certificate yet".to_owned(), |d| {
                format!("certificate until {d}")
            });
            let own = c.node_site.map(|n| format!(", this node {n}"));
            let own = own.unwrap_or_default();
            writeln!(out, "{what} {}{own} ({until})", c.site).map_err(|e| e.to_string())?;
        }
        if let Some(u) = unlink_reason {
            writeln!(out, "Unlink:      {u}").map_err(|e| e.to_string())?;
        }
        if disconnect_pending {
            writeln!(
                out,
                "Disconnect:  pending broker confirmation (key kept until confirmed)"
            )
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Core implementation of `wrendns cloud unlink` (`spec/14` §9, ADR-1120 point 5).
pub(crate) fn run_unlink(cfg: &Config, out: &mut dyn Write) -> Result<(), String> {
    let data_dir = Path::new(cfg.node.data_dir.as_str());
    let cluster = ClusterIdentity::load(data_dir)?
        .ok_or_else(|| "this node is standalone and not linked to WrenDNS Cloud".to_owned())?;
    if cluster.meta.witness || cfg.cluster.ephemeral {
        return Err("witnesses and ephemeral resolver pods cannot unlink".to_owned());
    }
    match cluster.meta.role {
        Some(Role::Primary | Role::Emergency) => {}
        Some(Role::Replica) => {
            return Err(
                "only the cluster primary (or emergency primary) can unlink from WrenDNS Cloud"
                    .to_owned(),
            );
        }
        None => {
            return Err("cluster role is unknown; cannot unlink".to_owned());
        }
    }

    let identity = Identity::open(
        data_dir,
        NodeKind {
            witness: false,
            ephemeral: false,
        },
    )
    .map_err(|e| e.to_string())?;
    let Some(cur) = identity.load_binding().map_err(|e| e.to_string())? else {
        return Err("this node is not linked to WrenDNS Cloud".to_owned());
    };

    let epoch = cluster.meta.epoch.max(cur.epoch).max(1);
    let (new_epoch, new_seq) = sync::next_stamp(Some(&cur), epoch)?;
    let mut next_state = cur.state.clone();
    next_state.unlink = Some(UnlinkMarker {
        reason: UnlinkReason::Unlink,
    });
    let file = BindingFile::new(new_epoch, new_seq, next_state);
    match identity.save_binding(&file).map_err(|e| e.to_string())? {
        BindingStore::Stored => {}
        BindingStore::Stale => {
            return Err("cloud_binding stamp did not advance over stored copy".to_owned());
        }
    }

    // Record pending Disconnect in `requests.json`; key stays until the broker confirms with
    // `Close{removed}` or `certificate_revoked` (`spec/14` §9).
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut reqs = identity
        .load_requests()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    reqs.disconnect = Some(PendingDisconnect {
        reason: "unlink".to_owned(),
        since_unix: now,
    });
    identity.save_requests(&reqs).map_err(|e| e.to_string())?;

    writeln!(
        out,
        "Marked cluster as unlinking from {} (Disconnect queued; local cloud key will be removed once the broker confirms).",
        cur.state.binding.slug
    )
    .map_err(|e| e.to_string())?;
    // REQ: CLD-903 (T36.7, ADR-1186) — the list needs the running node, so it is named here.
    if let Some((site, until)) = super::hosted_use::site(data_dir) {
        let day = wrendns_api::time::format_us(until.saturating_mul(1_000_000));
        writeln!(
            out,
            "Phones and laptops set to {site} have no DNS away from home from now on, and none at home from {day}. The certificate is not taken back and stays good until then. GET /api/v1/cloud/hosted-devices lists them: move each to another DNS setting."
        )
        .map_err(|e| e.to_string())?;
    }
    // REQ: CLD-930 (ADR-1185 point 11).
    writeln!(
        out,
        "Bookmarks to {}.{} stop working too, and a passkey made there works under no other name.",
        cur.state.binding.slug, cur.state.binding.suffix
    )
    .map_err(|e| e.to_string())
}
