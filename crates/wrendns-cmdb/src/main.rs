// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: DSC-918, DSC-920 (T31.11a; ADR-1118) - `wrendns-cmdb`: the CMDB companion.
//!
//! ```text
//! wrendns-cmdb [serve]   run the API and the pull loop
//! wrendns-cmdb rebuild   rebuild the derived tables from the retained observations
//! wrendns-cmdb import --file F [--format jsonl|csv] [--source external_x|import]
//!                     [--instance NAME] [--map field:column,...]
//! ```
//!
//! Settings: `--data-dir`, `--listen`, `--node-url`, `--node-token-file`, `--node-ca`,
//! `--max-disk-mib` (each also `WRENDNS_CMDB_*` in the environment).

use std::io::Write as _;
use std::sync::Arc;

use wrendns_cmdb::api::{self, App};
use wrendns_cmdb::client::HttpFeed;
use wrendns_cmdb::config::Config;
use wrendns_cmdb::import::{ColumnMap, Options};
use wrendns_cmdb::ingest::{self, Batch, Channel};
use wrendns_cmdb::store::{self, Db};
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
    if matches!(cmd, "version" | "--version") {
        out(concat!("wrendns-cmdb ", env!("CARGO_PKG_VERSION")));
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
        "serve" => serve(db, cfg).await,
        other => fail(&format!(
            "`{other}` is not a command: serve, rebuild, import, version"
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

async fn serve(db: Db, cfg: Config) {
    let db = Arc::new(db);
    let app = App {
        db: db.clone(),
        dev_token: cfg.dev_token.as_deref().map(Arc::from),
        max_disk_mib: cfg.max_disk_mib,
    };
    if cfg.dev_token.is_none() {
        tracing::warn!(
            "no sign-in is configured: every API call answers 401 (the sign-in through the node follows ADR-1121)"
        );
    }
    if let (Some(url), Some(token)) = (&cfg.node_url, &cfg.node_token) {
        let ca = cfg.node_ca.as_ref().map(|p| {
            std::fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("{}: {e}", p.display())))
        });
        match HttpFeed::new(url, token, ca.as_deref()) {
            Ok(feed) => {
                tokio::spawn(pull::run(db.clone(), feed, cfg.peer.clone()));
            }
            Err(e) => fail(&e.to_string()),
        }
    } else {
        tracing::info!("no node is configured: the companion takes records through its API only");
    }
    // The daily upkeep: compaction, retention and the disk cap, at start and then every hour.
    let upkeep = db.clone();
    let cap = cfg.max_disk_mib;
    tokio::spawn(async move {
        loop {
            let d = upkeep.clone();
            let r = tokio::task::spawn_blocking(move || {
                d.write(|tx| store::maintain(tx, now_ms(), cap))
            })
            .await;
            match r {
                Ok(Ok(m)) if m != store::Maintained::default() => tracing::info!(?m, "upkeep"),
                Ok(Err(e)) => tracing::warn!(error = %e, "upkeep failed"),
                _ => {}
            }
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .unwrap_or_else(|e| fail(&format!("{}: {e}", cfg.listen)));
    tracing::info!(listen = %cfg.listen, "wrendns-cmdb is up");
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Err(e) = axum::serve(listener, api::router(app))
        .with_graceful_shutdown(stop)
        .await
    {
        fail(&e.to_string());
    }
}
