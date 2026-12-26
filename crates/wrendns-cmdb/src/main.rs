// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-920 (T31.11a; ADR-1118) - `wrendns-cmdb`: the CMDB companion.
//!
//! ```text
//! wrendns-cmdb [serve]   run the API and the pull loop
//! wrendns-cmdb rebuild   rebuild the derived tables from the retained observations
//! wrendns-cmdb import --file F [--format jsonl|csv] [--source external_x|import]
//!                     [--instance NAME] [--map field:column,...]
//! wrendns-cmdb import-node [--file F]   import the node's CMDB (GET /api/v1/cmdb/export), or a
//!                     saved export; run again, it changes nothing
//! wrendns-cmdb skip-node-import [--undo]   start pulling without the import of the node's CMDB
//!                     (a running companion sees it within 5 s); --undo forgets the choice
//! wrendns-cmdb backup --output F [--with-observations] [--force]
//! wrendns-cmdb restore --file F [--force] [--snapshot]
//!                     (passphrase: --passphrase-file F, --passphrase-stdin,
//!                     WRENDNS_CMDB_BACKUP_PASSPHRASE, or asked at the terminal; never an argument)
//! wrendns-cmdb pair --bundle F          store the node's pairing bundle (the real sign-in)
//! wrendns-cmdb accept-tenant --iss ISS (--tenant T | --none)
//! wrendns-cmdb health [--url http://127.0.0.1:8090/healthz] [--listen A] [--tls-cert F]
//!                     exit 0 when the companion answers (the image's HEALTHCHECK, the compose
//!                     healthcheck); with a certificate, over https:// pinned to it
//! ```
//!
//! Settings: `--data-dir`, `--listen`, `--node-url`, `--node-token-file`, `--node-ca`,
//! `--max-disk-mib`, `--skip-node-import`, `--tls-cert` and `--tls-key` (HTTPS only),
//! `--behind-tls-proxy` with `--trusted-proxies` (each also `WRENDNS_CMDB_*` in the environment).

use std::io::Write as _;
use std::sync::Arc;

use wrendns_cmdb::api::{self, App};
use wrendns_cmdb::client::HttpFeed;
use wrendns_cmdb::config::Config;
use wrendns_cmdb::import::{ColumnMap, Options};
use wrendns_cmdb::ingest::{self, Batch, Channel};
use wrendns_cmdb::store::{self, Db};
use wrendns_cmdb::{backup, node_import, signin};
use wrendns_cmdb::{now_ms, pull, rebuild};

fn out(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn fail(msg: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "wrendns-cmdb: {msg}");
    std::process::exit(2);
}

fn value_of(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_target(false).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, rest) = match args.split_first() {
        Some((c, r)) if !c.starts_with('-') => (c.as_str(), r),
        _ => ("serve", args.as_slice()),
    };
    // `--version` starts with `-`, so the split above reads it as an option of the default `serve`:
    // look at the first argument itself, so it prints the version and never opens the data directory.
    if matches!(cmd, "version")
        || matches!(args.first().map(String::as_str), Some("--version" | "-V"))
    {
        out(concat!("wrendns-cmdb ", env!("CARGO_PKG_VERSION")));
        return;
    }
    // REQ: DSC-918 (T31.11c) - the health check needs no data directory and no store: a
    // container's HEALTHCHECK runs it beside the serving process.
    if cmd == "health" {
        match wrendns_cmdb::health::run(
            rest,
            |k| std::env::var(k).ok(),
            std::time::Duration::from_secs(5),
        ) {
            Ok(()) => out("ok"),
            Err(e) => fail(&format!("health: {e}")),
        }
        return;
    }
    let cfg = Config::from_args(rest, |k| std::env::var(k).ok(), !cfg!(debug_assertions))
        .unwrap_or_else(|e| fail(&e));
    if let Err(e) = std::fs::create_dir_all(&cfg.data_dir) {
        fail(&format!("the data directory: {e}"));
    }
    let db =
        Db::open(&cfg.data_dir.join(store::FILE_NAME)).unwrap_or_else(|e| fail(&e.to_string()));
    match cmd {
        "rebuild" => match rebuild::rebuild(&db, now_ms()) {
            Ok(r) => out(&format!(
                "replayed {} observations: {} CIs, {} crosswalk rows ({} unreadable)",
                r.replayed, r.cis, r.crosswalk_rows, r.unreadable
            )),
            Err(e) => fail(&e.to_string()),
        },
        "import" => import(&db, rest),
        "import-node" => import_node(&db, &cfg, rest).await,
        "skip-node-import" => skip_node_import(&db, rest),
        "backup" => backup(&db, rest),
        "restore" => restore(&db, &cfg, rest).await,
        "pair" => pair(&cfg, rest),
        "accept-tenant" => accept_tenant(&db, rest),
        "serve" => serve(db, cfg).await,
        other => fail(&format!(
            "`{other}` is not a command: serve, rebuild, import, import-node, skip-node-import, backup, restore, pair, accept-tenant, health, version"
        )),
    }
}

fn import(db: &Db, args: &[String]) {
    let Some(file) = value_of(args, "--file") else {
        fail("import needs --file")
    };
    let text = std::fs::read_to_string(&file).unwrap_or_else(|e| fail(&format!("{file}: {e}")));
    let now = now_ms();
    let opts = Options {
        source_system: value_of(args, "--source").unwrap_or_else(|| "import".into()),
        source_instance: value_of(args, "--instance").unwrap_or_else(|| "file".into()),
        window_secs: 3600,
        identity_serials: args.iter().any(|a| a == "--identity-serials"),
        now_ms: now,
    };
    let records = match value_of(args, "--format").as_deref().unwrap_or("jsonl") {
        "jsonl" => wrendns_cmdb::import::jsonl_records(&text),
        "csv" => ColumnMap::parse(&value_of(args, "--map").unwrap_or_default())
            .and_then(|m| wrendns_cmdb::import::csv_records(&text, &m, &opts))
            .map(|c| {
                if !c.duplicates.is_empty() {
                    out(&format!(
                        "{} record ids appear on more than one row (only the first is stored): {}",
                        c.duplicates.len(),
                        c.duplicates
                            .iter()
                            .take(10)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                c.records
            }),
        other => Err(format!("`{other}` is not a format: jsonl or csv")),
    }
    .unwrap_or_else(|e| fail(&e));
    let r = db.write(|tx| {
        let mut batch = Batch::start(tx, "", now, 0)?;
        ingest::ingest_values(tx, &mut batch, records, Channel::Post)
    });
    match r {
        Ok((sum, refused)) => {
            out(&format!(
                "stored {} new, {} replaced, {} refused",
                sum.stored,
                sum.replaced,
                refused.len()
            ));
            for r in refused.iter().take(20) {
                out(&format!(
                    "  record {}: {} {}",
                    r.index + 1,
                    r.field,
                    r.reason
                ));
            }
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// The node's feed client from the settings, if a node is configured.
fn feed_of(cfg: &Config) -> Option<HttpFeed> {
    let (Some(url), Some(token)) = (&cfg.node_url, &cfg.node_token) else {
        return None;
    };
    let ca = cfg.node_ca.as_ref().map(|p| {
        std::fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())))
    });
    Some(HttpFeed::new(url, token, ca.as_deref()).unwrap_or_else(|e| fail(&e.to_string())))
}

/// REQ: DSC-920 (fix/cmdb-pull-with-paired-token) - the pull's feed ([`HttpFeed::choose`]) and
/// what to say when a paired companion has none.
fn pull_feed(
    cfg: &Config,
    signin: Option<&Arc<signin::Signin>>,
) -> (Option<HttpFeed>, Option<String>) {
    let ca = cfg.node_ca.as_ref().map(|p| {
        std::fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())))
    });
    HttpFeed::choose(
        signin,
        cfg.node_url.as_deref(),
        cfg.node_token.as_deref(),
        ca.as_deref(),
    )
    .unwrap_or_else(|e| fail(&e.to_string()))
}

fn print_import(r: &node_import::Imported) {
    out(&format!(
        "imported {} pages, {} lines: {} CIs, {} identity values, {} crosswalk rows, {} decisions, {} aliases; {} already present, {} conflicts, {} skipped",
        r.pages,
        r.lines,
        r.cis,
        r.idents,
        r.crosswalk_rows,
        r.decisions,
        r.aliases,
        r.unchanged,
        r.conflicts,
        r.skipped
    ));
    if r.conflicts > 0 {
        out(
            "  a conflict is a record the companion already links to another CI: it was left alone (resolve it in the review queue)",
        );
    }
}

/// REQ: DSC-920 (T31.11b) - `wrendns-cmdb import-node [--file F]`.
async fn import_node(db: &Db, cfg: &Config, args: &[String]) {
    let r = if let Some(file) = value_of(args, "--file") {
        let text = std::fs::read_to_string(&file).unwrap_or_else(|e| fail(&format!("{file}: {e}")));
        node_import::from_text(&text).and_then(|ex| node_import::apply(db, &ex, now_ms()))
    } else {
        let Some(feed) = feed_of(cfg) else {
            fail(&format!(
                "import-node needs --node-url and a node token (or --file with a saved export; a paired companion imports by itself when it starts){}",
                cfg.node_token_problem
                    .as_deref()
                    .map(|p| format!(": {p}"))
                    .unwrap_or_default()
            ))
        };
        node_import::import(db, &feed, now_ms()).await
    };
    match r {
        Ok(r) => print_import(&r),
        Err(e) => fail(&e.to_string()),
    }
}

/// REQ: DSC-920 (T31.11b review, item 1) - `wrendns-cmdb skip-node-import [--undo]`.
fn skip_node_import(db: &Db, args: &[String]) {
    if let Some(a) = args.iter().find(|a| a.as_str() != "--undo") {
        fail(&format!(
            "skip-node-import: unknown argument {a:?} (only --undo)"
        ));
    }
    let undo = args.iter().any(|a| a == "--undo");
    node_import::skip(db, undo, now_ms()).unwrap_or_else(|e| fail(&e.to_string()));
    if undo {
        out(
            "the choice is forgotten: a companion that has not imported the node's CMDB yet imports it before it pulls (restart it if it is already pulling)",
        );
    } else {
        out(
            "recorded: the companion pulls the node's records without importing the node's CMDB first (a running companion starts within 5 s); records the node's CMDB names may get new uids. `wrendns-cmdb import-node` still imports it later.",
        );
    }
}

fn passphrase(args: &[String], confirm: bool) -> zeroize::Zeroizing<String> {
    let env = |k: &str| std::env::var(k).ok();
    backup::source_of(args, env)
        .and_then(|s| backup::read_passphrase(&s, confirm, env))
        .unwrap_or_else(|e| fail(&e.to_string()))
}

/// REQ: DSC-920 (T31.11b) - `wrendns-cmdb backup --output F [--with-observations] [--force]`.
fn backup(db: &Db, args: &[String]) {
    let Some(file) = value_of(args, "--output") else {
        fail("backup needs --output FILE")
    };
    let pass = passphrase(args, true);
    let with = args.iter().any(|a| a == "--with-observations");
    let (bytes, counts) =
        backup::create(db, &pass, with, now_ms()).unwrap_or_else(|e| fail(&e.to_string()));
    backup::write_private(
        std::path::Path::new(&file),
        &bytes,
        args.iter().any(|a| a == "--force"),
    )
    .unwrap_or_else(|e| fail(&e.to_string()));
    out(&format!(
        "wrote {file} ({} bytes, encrypted{}): {}",
        bytes.len(),
        if with { ", with observations" } else { "" },
        counts
            .tables
            .iter()
            .map(|(t, n)| format!("{t} {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
}

/// REQ: DSC-920 (T31.11b) - `wrendns-cmdb restore --file F [--force] [--snapshot]`.
async fn restore(db: &Db, cfg: &Config, args: &[String]) {
    let Some(file) = value_of(args, "--file") else {
        fail("restore needs --file FILE")
    };
    let bytes = std::fs::read(&file).unwrap_or_else(|e| fail(&format!("{file}: {e}")));
    let pass = passphrase(args, false);
    let counts = backup::restore(
        db,
        &bytes,
        &pass,
        args.iter().any(|a| a == "--force"),
        now_ms(),
    )
    .unwrap_or_else(|e| fail(&e.to_string()));
    out(&format!(
        "restored {file}{}: {}",
        if counts.with_observations {
            " with its observations"
        } else {
            ""
        },
        counts
            .tables
            .iter()
            .map(|(t, n)| format!("{t} {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    // REQ: DSC-920 (design section 6.4) - restore always leaves the pull cursor empty: the next
    // pull (or `--snapshot`, now) takes a fresh snapshot from the node, with or without the
    // backup's observations.
    if args.iter().any(|a| a == "--snapshot") {
        let Some(feed) = feed_of(cfg) else {
            fail("--snapshot needs --node-url and a node token")
        };
        match pull::pull_once(db, &feed, &cfg.peer, now_ms()).await {
            Ok(p) => out(&format!(
                "took a fresh snapshot from the node: {} stored, {} pages",
                p.summary.stored, p.pages
            )),
            Err(e) => fail(&format!("the snapshot: {e}")),
        }
    } else {
        out("the next pull takes a fresh snapshot from the node");
    }
}

/// REQ: DSC-918 (T31.11b, ADR-1121) - `wrendns-cmdb pair --bundle F`.
fn pair(cfg: &Config, args: &[String]) {
    let Some(file) = value_of(args, "--bundle") else {
        fail(
            "pair needs --bundle FILE (the pairing bundle WrenDNS showed when the companion was registered)",
        )
    };
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(&file).unwrap_or_else(|e| fail(&format!("{file}: {e}"))),
    );
    match signin::pair(&cfg.data_dir, &text) {
        Ok(b) => out(&format!(
            "paired with {} ({} members); the sign-in through WrenDNS is on at {}. Delete {file}: the companion keeps its own copy.",
            b.issuer,
            b.members.len(),
            b.upstream
        )),
        Err(e) => fail(&e),
    }
}

/// REQ: DSC-918 (T31.11b, P4) - `wrendns-cmdb accept-tenant --iss ISS (--tenant T | --none)`:
/// an admin accepts that the cluster linked to another cloud account, or unlinked.
fn accept_tenant(db: &Db, args: &[String]) {
    let Some(iss) =
        value_of(args, "--iss").filter(|i| i.starts_with("wrendns:reg:") && i.len() <= 80)
    else {
        fail("accept-tenant needs --iss wrendns:reg:<id>")
    };
    let key = format!("signin.tenant.{iss}");
    let r = if args.iter().any(|a| a == "--none") {
        db.write(|tx| {
            tx.c.execute("DELETE FROM meta WHERE key = ?1", [&key])?;
            Ok(())
        })
    } else if let Some(t) = value_of(args, "--tenant").filter(|t| {
        !t.is_empty()
            && t.len() <= 64
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    }) {
        db.write(|tx| tx.set_meta(&key, &t))
    } else {
        fail("accept-tenant needs --tenant T or --none")
    };
    r.unwrap_or_else(|e| fail(&e.to_string()));
    out("accepted; restart the companion for it to take effect");
}

/// The daily upkeep: compaction, retention and the disk cap, at start and then every hour.
async fn upkeep(db: Arc<Db>, cap: u64) {
    loop {
        let d = db.clone();
        let r =
            tokio::task::spawn_blocking(move || d.write(|tx| store::maintain(tx, now_ms(), cap)))
                .await;
        match r {
            Ok(Ok(m)) if m != store::Maintained::default() => tracing::info!(?m, "upkeep"),
            Ok(Err(e)) => tracing::warn!(error = %e, "upkeep failed"),
            _ => {}
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    }
}

/// REQ: DSC-920 - the origin the pull stores the node's records under. A paired companion with no
/// node URL has no peer from its settings; an empty one would equal the origin of records posted
/// through the companion's own API or imported from a file, and the node's snapshots would then
/// sweep those away. So a paired companion pulls under a fixed name of its own.
fn pull_peer(configured: &str, paired: bool) -> String {
    if configured.is_empty() && paired {
        "paired-node".to_owned()
    } else {
        configured.to_owned()
    }
}

async fn serve(db: Db, cfg: Config) {
    let db = Arc::new(db);
    let extra_ca = cfg
        .node_ca
        .as_ref()
        .map(|p| {
            let pem = std::fs::read_to_string(p)
                .unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())));
            wrendns_cmdb::client::pem_certs(&pem).unwrap_or_else(|e| fail(&e.to_string()))
        })
        .unwrap_or_default();
    let signin =
        signin::Signin::load(&cfg.data_dir, db.clone(), extra_ca).unwrap_or_else(|e| fail(&e));
    let tls = tls_store(&cfg);
    let (feed, pull_problem) = pull_feed(&cfg, signin.as_ref());
    let mut settings = cfg.settings();
    settings.tls.clone_from(&tls);
    settings.set_pull(
        signin.is_some(),
        feed.as_ref().map(HttpFeed::credential),
        pull_problem.clone(),
    );
    let app = App {
        db: db.clone(),
        dev_token: cfg.dev_token.as_deref().map(Arc::from),
        dev_operator_token: cfg.dev_operator_token.as_deref().map(Arc::from),
        max_disk_mib: cfg.max_disk_mib,
        signin: signin.clone(),
        settings: Arc::new(settings),
        feed: feed.clone(),
    };
    // REQ: DSC-918 (T31.11c) - a missing or unreadable token file is said once, here and in the
    // status; the companion still starts (a first start comes before the token exists). A paired
    // companion does not need the file (fix/cmdb-pull-with-paired-token).
    if signin.is_none()
        && let Some(p) = &cfg.node_token_problem
    {
        tracing::warn!("{p}");
    }
    if cfg.node_token_file_open {
        tracing::warn!(
            "the node token file can be read by other users: make it mode 0400, owned by the companion's user"
        );
    }
    match &signin {
        Some(s) => {
            tracing::info!(origin = s.origin(), "the sign-in through WrenDNS is on");
            tokio::spawn(s.clone().run());
        }
        None if cfg.dev_token.is_none() => tracing::warn!(
            "the companion is not paired with WrenDNS: every API call answers 401 until `wrendns-cmdb pair --bundle <file>`"
        ),
        None => {}
    }
    if let Some(secs) = cfg.dev_learning_secs {
        db.write(|tx| tx.set_meta("macd.dev_learning_secs", &secs.to_string()))
            .unwrap_or_else(|e| fail(&format!("--dev-learning-secs: {e}")));
    }
    let alert_feed = feed.clone();
    if let Some(feed) = feed {
        tracing::info!(credential = ?feed.credential(), "the pull from the node is on");
        // REQ: DSC-920 (T31.11b; design section 2.4) - the first start against a node imports its
        // CMDB before the pull loop mints anything. A failed import is tried again (30 s, then
        // twice as long each time, at most an hour apart) and the pull waits for it; it starts
        // once the import succeeds or the node answers that it has no CMDB (404).
        //
        // A refusal (401 or 403) is shown in the status and the health answer; an operator who
        // will not grant `ops:cmdb_export` skips the import (`skip-node-import`, or the setting).
        if cfg.skip_node_import
            && node_import::import_pending(&db).unwrap_or(true)
            && let Err(e) = node_import::skip(&db, false, now_ms())
        {
            fail(&format!("--skip-node-import: {e}"));
        }
        let needs_import = node_import::import_pending(&db).unwrap_or(true);
        // REQ: DSC-920 (#361) - a wait state an earlier process stored is not this start's: when
        // no first import runs, it is dropped now rather than shown until the next import.
        if !needs_import {
            node_import::clear_wait(&db);
        }
        let (db2, peer) = (db.clone(), pull_peer(&cfg.peer, signin.is_some()));
        tokio::spawn(async move {
            if needs_import {
                node_import::first_import(
                    &db2,
                    &feed,
                    std::time::Duration::from_secs(30),
                    std::time::Duration::from_secs(3600),
                )
                .await;
            }
            pull::run(db2, feed, peer).await;
        });
    } else if let Some(p) = &pull_problem {
        tracing::warn!("the pull is off: {p}");
    } else if cfg.node_url.is_some() {
        tracing::warn!(
            "a node is configured but there is no node token: the pull is off until the token file exists and the companion restarts"
        );
    } else {
        tracing::info!("no node is configured: the companion takes records through its API only");
    }
    tokio::spawn(upkeep(db.clone(), cfg.max_disk_mib));
    tokio::spawn(wrendns_cmdb::alerts::run(db.clone(), alert_feed));
    listen(app, &cfg, tls).await;
}

/// REQ: DSC-918 (T31.24, owner decision 2026-12-18) - the served certificate, when
/// `--tls-cert` and `--tls-key` name it: loaded now (a pair that does not load stops the start)
/// and watched for a change every 30 s.
fn tls_store(cfg: &Config) -> Option<Arc<wrendns_cmdb::tls::CertStore>> {
    let (Some(cert), Some(key)) = (&cfg.tls_cert, &cfg.tls_key) else {
        return None;
    };
    let store = wrendns_cmdb::tls::CertStore::load(cert, key)
        .unwrap_or_else(|e| fail(&format!("the TLS certificate: {e}")));
    if let Some(v) = store.view(signin::now_secs()) {
        if v.expiring_soon {
            tracing::warn!(not_after = %v.not_after, days_left = v.days_left, "the TLS certificate ends soon: renew it");
        } else {
            tracing::info!(not_after = %v.not_after, "the TLS certificate");
        }
    }
    wrendns_cmdb::tls::watch(store.clone(), wrendns_cmdb::tls::RELOAD_EVERY);
    Some(store)
}

/// The listener: HTTPS only with a certificate, else plain HTTP; until Ctrl-C or SIGTERM.
async fn listen(app: App, cfg: &Config, tls: Option<Arc<wrendns_cmdb::tls::CertStore>>) {
    use wrendns_cmdb::transport::Transport;
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .unwrap_or_else(|e| fail(&format!("{}: {e}", cfg.listen)));
    match &cfg.transport {
        Transport::Tls => tracing::info!(listen = %cfg.listen, "wrendns-cmdb is up (HTTPS only)"),
        Transport::Proxy(p) => tracing::info!(
            listen = %cfg.listen,
            proxies = %p.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
            "wrendns-cmdb is up (plain HTTP behind a TLS proxy: the sign-in answers only through the listed proxies)"
        ),
        Transport::Plain => tracing::warn!(
            listen = %cfg.listen,
            "wrendns-cmdb is up on plain HTTP: the sign-in through WrenDNS is off (its routes answer 404) until --tls-cert and --tls-key are set, or --behind-tls-proxy with --trusted-proxies"
        ),
    }
    let router = api::router(app);
    let r = match tls {
        Some(store) => wrendns_cmdb::https::serve(listener, router, &store, stop()).await,
        None => axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(stop())
        .await
        .map_err(|e| e.to_string()),
    };
    if let Err(e) = r {
        fail(&e);
    }
}

/// Resolves at Ctrl-C, or at SIGTERM on Unix (a container's stop).
async fn stop() {
    #[cfg(unix)]
    {
        let term = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = term => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod pull_peer_tests {
    #[test]
    fn dsc_920_a_paired_pull_never_uses_the_empty_origin() {
        assert_eq!(super::pull_peer("", true), "paired-node");
        assert_eq!(super::pull_peer("10.0.0.5", true), "10.0.0.5");
        assert_eq!(super::pull_peer("", false), "");
    }
}
