//! Git as the cluster's config source (REQ: CLU-003, OPS-005; T5.12, ADR-049).
//!
//! On the primary, when `[cluster.git]` is set, this polls the repository (or reacts to the
//! webhook) and keeps `<data_dir>/cluster/git-shared.toml`: the shared settings at the last
//! commit that passed every check. The primary's effective configuration uses that file, and
//! replication publishes it to every node, with the commit as provenance.
//!
//! A commit is used only if:
//! - it descends from the one in use (unless `allow_rewind`);
//! - it's signed by an allowed key (with `require_signed`);
//! - its file loads and validates merged with this node's own settings.
//!
//! Otherwise the cluster stays on the last good commit, and the refusal shows on the Cluster
//! page, in the event log and metrics, and as an alert. With the repository unreachable,
//! nothing changes: every node keeps serving (CLU-004).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tracing::{info, warn};
use wrendns_cluster::net::Cluster;
use wrendns_config::{Config, GitSourceConfig, Loader};

const STATUS: &str = "git.json";
const SHARED: &str = "git-shared.toml";
const PIN: &str = "git-pin.json";
/// How long one poll may take.
const DEADLINE: Duration = Duration::from_secs(60);

fn cluster_dir(cfg: &Config) -> PathBuf {
    wrendns_cluster::node::dir_of(Path::new(cfg.node.data_dir.as_str()))
}

/// What the Git source last did, as kept on disk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Status {
    /// The commit in use (its file passed every check).
    pub(crate) commit: Option<String>,
    pub(crate) author: String,
    pub(crate) time: i64,
    pub(crate) subject: String,
    pub(crate) signed_by: Option<String>,
    /// When the ref was last checked (Unix ms).
    pub(crate) checked_ms: u64,
    /// The last poll's failure, if it failed.
    pub(crate) error: Option<String>,
    /// The repository answered, but the newest commit isn't acceptable.
    pub(crate) refused: bool,
    /// The commit that was refused.
    pub(crate) refused_commit: Option<String>,
}

pub(crate) fn status(cfg: &Config) -> Option<Status> {
    let b = std::fs::read(cluster_dir(cfg).join(STATUS)).ok()?;
    serde_json::from_slice(&b).ok()
}

fn save_status(cfg: &Config, s: &Status) {
    let path = cluster_dir(cfg).join(STATUS);
    if let Ok(b) = serde_json::to_vec_pretty(s)
        && let Err(e) = write_atomic(&path, &b)
    {
        warn!("cluster: can't store the Git source status: {e}");
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// The shared settings from the commit in use, as the JSON `with_shared` takes.
pub(crate) fn shared(cfg: &Config) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(cluster_dir(cfg).join(SHARED)).ok()?;
    parse(&text).ok()
}

/// Loads a commit's file as a WrenDNS configuration and returns its shared part.
fn parse(text: &str) -> Result<serde_json::Value, String> {
    let loaded = Loader::new().toml_str("git", text).load().map_err(|errs| {
        errs.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    Ok(wrendns_config::shared::shared_part(&loaded.config))
}

/// Checks a commit's file: it must load, and the cluster's configuration it makes (merged
/// with this node's own settings) must validate.
fn check(file: &Config, text: &str) -> Result<(), String> {
    let shared = parse(text)?;
    let merged = wrendns_config::shared::with_shared(file, &shared).map_err(|errs| {
        errs.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    wrendns_config::validate_config(&merged)
        .map(|_| ())
        .map_err(|errs| {
            errs.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        })
}

/// The source the cluster is pinned to (from the manifests this node applied or published).
pub(crate) fn pin(cfg: &Config) -> Option<(String, String, String)> {
    let b = std::fs::read(cluster_dir(cfg).join(PIN)).ok()?;
    serde_json::from_slice(&b).ok()
}

pub(crate) fn save_pin(cfg: &Config, repo: &str, git_ref: &str, path: &str) {
    let v = (repo, git_ref, path);
    if pin(cfg).is_some_and(|p| (p.0.as_str(), p.1.as_str(), p.2.as_str()) == v) {
        return;
    }
    if let Ok(b) = serde_json::to_vec(&v) {
        let _ = write_atomic(&cluster_dir(cfg).join(PIN), &b);
    }
}

/// The repository over HTTPS (smart HTTP, protocol v2).
struct Https {
    client: wrendns_filter::fetch::Client,
    repo: String,
    auth: Option<String>,
    max: u64,
}

impl Https {
    async fn send(&self, req: http::request::Builder, body: Vec<u8>) -> Result<Vec<u8>, String> {
        let mut req = req.header("Git-Protocol", "version=2");
        if let Some(a) = &self.auth {
            req = req.header("Authorization", a);
        }
        let req = req.body(body).map_err(|e| e.to_string())?;
        let resp = self
            .client
            .request(req, self.max)
            .await
            .map_err(|e| e.message)?;
        if !resp.status().is_success() {
            return Err(format!("{}: HTTP {}", self.repo, resp.status()));
        }
        Ok(resp.into_body())
    }
}

impl wrendns_git::Transport for Https {
    fn advertise(&self) -> wrendns_git::BoxFut<'_, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let url = format!("{}/info/refs?service=git-upload-pack", self.repo);
            self.send(http::Request::get(url), Vec::new()).await
        })
    }
    fn upload_pack(&self, body: Vec<u8>) -> wrendns_git::BoxFut<'_, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let url = format!("{}/git-upload-pack", self.repo);
            let req = http::Request::post(url)
                .header("Content-Type", "application/x-git-upload-pack-request")
                .header("Accept", "application/x-git-upload-pack-result");
            self.send(req, body).await
        })
    }
    // REQ: CLU-003 (ADR-253) — inflating and resolving a pack is CPU work: it runs on a thread
    // for blocking work, so a large pack never holds up the tasks on a runtime worker.
    fn read_pack(
        &self,
        pack: Vec<u8>,
        budget: wrendns_git::pack::Budget,
    ) -> wrendns_git::BoxFut<
        '_,
        Result<std::collections::HashMap<String, wrendns_git::pack::Object>, String>,
    > {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || wrendns_git::pack::read_within(&pack, budget))
                .await
                .map_err(|e| format!("reading the pack failed: {e}"))?
        })
    }
}

/// `Authorization` from a credentials file: `user:password`, or a bare token (GitHub's
/// `x-access-token` user).
/// The `Authorization` header for an access token (or `user:password`).
fn auth_header(secret: &crate::secrets::SecretValue) -> String {
    use base64::Engine as _;
    let text = secret.expose();
    let pair = zeroize::Zeroizing::new(if text.contains(':') {
        text.to_owned()
    } else {
        format!("x-access-token:{text}")
    });
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
    )
}

/// One poll: fetch, check, and keep the result. Returns whether the commit in use changed.
async fn poll(
    cfg: &Config,
    g: &GitSourceConfig,
    store: &crate::secrets::SecretStore,
) -> Result<bool, (String, bool)> {
    // A promoted node fetches only from the source the cluster is pinned to.
    if let Some((repo, git_ref, path)) = pin(cfg)
        && (repo.as_str(), git_ref.as_str(), path.as_str())
            != (g.repo.as_str(), g.git_ref.as_str(), g.path.as_str())
    {
        return Err((
            format!(
                "this node's [cluster.git] ({} {} {}) differs from the cluster's source ({repo} {git_ref} {path}): not fetching",
                g.repo, g.git_ref, g.path
            ),
            true,
        ));
    }
    // REQ: OPS-014 (ADR-903 §2) — the credentials from their file or the store, at each poll.
    let auth =
        crate::secrets::Credential::of(g.credentials_file.as_ref(), g.credentials_ref.as_ref())
            .resolve(Some(store))
            .map_err(|e| (e, false))?
            .map(|r| auth_header(&r.value));
    let signers = if g.require_signed {
        let file = g
            .allowed_signers_file
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default();
        let text = std::fs::read_to_string(&file).map_err(|e| (format!("{file}: {e}"), true))?;
        let s = wrendns_git::AllowedSigners::parse(&text);
        if s.is_empty() {
            return Err((format!("{file} has no ssh-ed25519 keys"), true));
        }
        Some(s)
    } else {
        None
    };
    let client = wrendns_filter::fetch::Client::new(crate::node_resolver::shared(), &[])
        .map_err(|e| (e, false))?;
    let max_file = usize::try_from(g.max_bytes.bytes()).unwrap_or(usize::MAX);
    let t = Https {
        client,
        repo: g.repo.as_str().trim_end_matches('/').to_owned(),
        auth,
        // Pack responses carry more than the file: commits for the history check, trees.
        max: g.max_bytes.bytes().saturating_mul(16).max(64 << 20),
    };
    let mut st = status(cfg).unwrap_or_default();
    let req = wrendns_git::Request {
        git_ref: g.git_ref.to_string(),
        path: g.path.to_string(),
        last: st.commit.clone(),
        allow_rewind: g.allow_rewind,
        signers,
        max_file,
    };
    let outcome = tokio::time::timeout(DEADLINE, wrendns_git::fetch_file(&t, &req))
        .await
        .map_err(|_| {
            (
                format!("{} didn't answer within {DEADLINE:?}", g.repo),
                false,
            )
        })?
        .map_err(|e| (e.message, e.refused))?;
    st.checked_ms = now_ms();
    let changed = match outcome {
        wrendns_git::Outcome::Unchanged(_) => false,
        wrendns_git::Outcome::Changed(f) => {
            let text = String::from_utf8(f.content)
                .map_err(|_| (format!("{} isn't UTF-8", g.path), true))?;
            check(cfg, &text).map_err(|e| (format!("commit {}: {e}", short(&f.commit)), true))?;
            write_atomic(&cluster_dir(cfg).join(SHARED), text.as_bytes())
                .map_err(|e| (e.to_string(), false))?;
            info!(commit = %short(&f.commit), author = %f.author, "cluster configuration from Git: new commit");
            st.commit = Some(f.commit);
            st.author = f.author;
            st.time = f.time;
            st.subject = f.subject;
            st.signed_by = f.signed_by;
            true
        }
    };
    st.error = None;
    st.refused = false;
    st.refused_commit = None;
    save_status(cfg, &st);
    save_pin(cfg, g.repo.as_str(), g.git_ref.as_str(), g.path.as_str());
    Ok(changed)
}

/// REQ: DSC-908 - the Git status after the compatibility gate held a commit back.
pub(crate) fn mark_gate_refusal(st: &mut Status, why: &str) {
    st.error = Some(format!(
        "commit {}: {why}",
        st.commit.as_deref().map_or("", short)
    ));
    st.refused = true;
    st.refused_commit.clone_from(&st.commit);
}

pub(crate) fn short(commit: &str) -> &str {
    commit.get(..12).unwrap_or(commit)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Applies the commit in use (a reload). Returns whether the compatibility gate refused it, so the
/// poll applies it again once the members allow it.
async fn apply_commit(sources: &crate::http::Sources, cluster: &Cluster, cfg: &Config) -> bool {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if sources.reload.send(tx).await.is_ok() && !rx.await.unwrap_or(false) {
        warn!("cluster: the new Git commit's configuration didn't apply; see the log");
        // REQ: DSC-908 (ADR-1096 point 5) - a commit the compatibility gate holds back is shown
        // as the commit's refusal; the previous configuration serves.
        if let Some(why) = crate::upgrade_gate::standing(Some(cluster)).first() {
            let mut st = status(cfg).unwrap_or_default();
            mark_gate_refusal(&mut st, why);
            save_status(cfg, &st);
            cluster.event("git_refused", &cluster.identity.meta.node_id, why.clone());
            return true;
        }
    }
    false
}

/// A poll that found no new commit: a commit the gate refused earlier is applied again once no
/// refusal stands (a member was upgraded); while one does, the refusal stays on show (the poll
/// clears the status each time).
pub(crate) async fn retry_pending(
    sources: &crate::http::Sources,
    cluster: &Cluster,
    cfg: &Config,
    retry: &mut bool,
) {
    if !*retry {
        return;
    }
    let holds = crate::upgrade_gate::standing(Some(cluster));
    if let Some(why) = holds.first() {
        let mut st = status(cfg).unwrap_or_default();
        mark_gate_refusal(&mut st, why);
        save_status(cfg, &st);
        return;
    }
    *retry = apply_commit(sources, cluster, cfg).await;
}

/// The poll loop: on the primary only; `poke` (the webhook) checks at once.
pub(crate) async fn run(
    cluster: Arc<Cluster>,
    sources: Arc<crate::http::Sources>,
    poke: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
) {
    let mut first = true;
    let mut retry = false;
    loop {
        let cfg = sources.config.load_full();
        let Some(g) = cfg.cluster.git.clone() else {
            return;
        };
        if !first {
            tokio::select! {
                _ = stop.changed() => return,
                () = poke.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(u64::from(g.poll_secs))) => {}
            }
        }
        first = false;
        if !cluster.is_primary() {
            continue;
        }
        match poll(&cfg, &g, &sources.secrets).await {
            Ok(true) => {
                cluster.event(
                    "git_commit",
                    &cluster.identity.meta.node_id,
                    status(&cfg)
                        .and_then(|s| s.commit)
                        .map(|c| format!("commit {}", short(&c)))
                        .unwrap_or_default(),
                );
                if let Some(a) = sources.auth.get()
                    && let Some(s) = status(&cfg)
                {
                    a.record(
                        &wrendns_api::auth::Actor::system("git"),
                        "config.git",
                        s.commit.as_deref().unwrap_or(""),
                        &serde_json::json!({ "author": s.author, "subject": s.subject, "signedBy": s.signed_by, "repo": wrendns_config::credentials::url_shown(g.repo.as_str()) }),
                    );
                }
                // REQ: OBS-033 — the marker says Git, and the commit's author.
                if let Some(a) = crate::annotations::get() {
                    a.set_provenance(crate::annotations::Provenance {
                        source: "gitops".into(),
                        actor: status(&cfg).map(|s| s.author).filter(|a| !a.is_empty()),
                        ..crate::annotations::Provenance::default()
                    });
                }
                // Apply: the effective configuration now uses the new commit's file.
                retry = apply_commit(&sources, &cluster, &cfg).await;
            }
            // REQ: DSC-908 (ADR-1104 point 5) - a commit the gate refused is applied again at
            // this poll once the members allow it, without a manual reload.
            Ok(false) => retry_pending(&sources, &cluster, &cfg, &mut retry).await,
            Err((e, refused)) => {
                let mut st = status(&cfg).unwrap_or_default();
                let fresh = st.error.as_deref() != Some(e.as_str());
                st.checked_ms = now_ms();
                st.error = Some(e.clone());
                st.refused = refused;
                save_status(&cfg, &st);
                if fresh {
                    warn!(refused, "cluster: Git source: {e}");
                    cluster.event(
                        if refused { "git_refused" } else { "git_failed" },
                        &cluster.identity.meta.node_id,
                        e,
                    );
                }
            }
        }
    }
}

fn git_cred(
    file: Option<&wrendns_config::SafeString>,
    reference: Option<&wrendns_config::SafeString>,
    store: Option<&crate::secrets::SecretStore>,
) -> Option<wrendns_api::model::ClusterGitCredential> {
    let c = crate::secrets::Credential::of(file, reference);
    match c.source() {
        crate::secrets::credential::Source::File => {
            let p = c.file?;
            let r = crate::secrets::credential::readable(p);
            Some(wrendns_api::model::ClusterGitCredential {
                source: "file".to_owned(),
                at: p.to_owned(),
                readable: r.is_ok(),
                reason: r.err(),
            })
        }
        crate::secrets::credential::Source::Stored => {
            let n = c.reference?;
            let r = match store {
                Some(s) => s.readable(n).map_err(|e| e.to_string()),
                None => Err("no secrets store".to_owned()),
            };
            Some(wrendns_api::model::ClusterGitCredential {
                source: "stored".to_owned(),
                at: n.to_owned(),
                readable: r.is_ok(),
                reason: r.err(),
            })
        }
        crate::secrets::credential::Source::None | crate::secrets::credential::Source::Inline => {
            None
        }
    }
}

/// The Git source as the Cluster page shows it: from this primary's polls, or from the
/// manifest a replica applied.
pub(crate) fn view(
    cfg: &Config,
    primary: bool,
    store: Option<&crate::secrets::SecretStore>,
) -> Option<wrendns_api::model::ClusterSource> {
    use wrendns_api::time::format_us;
    let at = |ms: u64| (ms > 0).then(|| format_us(ms.saturating_mul(1000)));
    let secs = |t: i64| {
        (t > 0).then(|| format_us(u64::try_from(t).unwrap_or(0).saturating_mul(1_000_000)))
    };
    let credentials = cfg.cluster.git.as_ref().and_then(|g| {
        git_cred(
            g.credentials_file.as_ref(),
            g.credentials_ref.as_ref(),
            store,
        )
    });
    let webhook_secret = cfg.cluster.git.as_ref().and_then(|g| {
        git_cred(
            g.webhook_secret_file.as_ref(),
            g.webhook_secret_ref.as_ref(),
            store,
        )
    });
    if primary && let Some(g) = &cfg.cluster.git {
        let s = status(cfg).unwrap_or_default();
        // REQ: API-014 — a password in the repository's URL never leaves (nor in an error that
        // quotes the URL).
        let repo = wrendns_config::credentials::url_shown(g.repo.as_str());
        return Some(wrendns_api::model::ClusterSource {
            error: s.error.map(|e| e.replace(g.repo.as_str(), &repo)),
            repo,
            git_ref: g.git_ref.to_string(),
            path: g.path.to_string(),
            commit: s.commit.clone(),
            author: s.commit.as_ref().map(|_| s.author.clone()),
            committed_at: secs(s.time),
            subject: s.commit.as_ref().map(|_| s.subject.clone()),
            signed_by: s.signed_by,
            checked_at: at(s.checked_ms),
            refused: s.refused,
            credentials,
            webhook_secret,
        });
    }
    let m = crate::replication::last_applied(cfg)?.source?;
    Some(wrendns_api::model::ClusterSource {
        repo: wrendns_config::credentials::url_shown(&m.repo),
        git_ref: m.git_ref,
        path: m.path,
        commit: Some(m.commit),
        author: Some(m.author),
        committed_at: secs(m.time),
        subject: Some(m.subject),
        signed_by: m.signed_by,
        checked_at: None,
        error: None,
        refused: false,
        credentials,
        webhook_secret,
    })
}

/// Checks a webhook's `X-Hub-Signature-256` (`sha256=<hex HMAC of the body>`).
pub(crate) fn webhook_ok(
    cfg: &Config,
    signature: Option<&str>,
    body: &[u8],
    store: Option<&crate::secrets::SecretStore>,
) -> Result<(), String> {
    let g = cfg
        .cluster
        .git
        .as_ref()
        .ok_or("this node has no Git source")?;
    // REQ: OPS-014 (ADR-903 §2) — the secret from its file or the store.
    let c = crate::secrets::Credential::of(
        g.webhook_secret_file.as_ref(),
        g.webhook_secret_ref.as_ref(),
    );
    let where_ = c
        .file
        .or(c.reference)
        .unwrap_or("the webhook secret")
        .to_owned();
    let secret = c
        .resolve(store)?
        .ok_or("no webhook_secret_file or webhook_secret_ref is set")?
        .value;
    // REQ: API-014 (ADR-903 §4) — an empty secret is an empty HMAC key, which anyone can sign
    // with: refused, whatever the signature.
    if secret.expose().is_empty() {
        return Err(format!("{where_} is empty: a webhook secret is needed"));
    }
    let sig = signature
        .and_then(|s| s.strip_prefix("sha256="))
        .ok_or("missing X-Hub-Signature-256")?;
    let mut want = vec![0u8; sig.len() / 2];
    for (i, b) in want.iter_mut().enumerate() {
        *b = u8::from_str_radix(sig.get(i * 2..i * 2 + 2).unwrap_or("zz"), 16)
            .map_err(|_| "bad signature")?;
    }
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.expose().as_bytes());
    ring::hmac::verify(&key, body, &want).map_err(|_| "the signature doesn't match".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: CLU-003 — a commit's file must load and validate before it's used.
    #[test]
    fn clu_003_commits_are_checked_before_use() {
        let file = Config::default();
        assert!(
            check(
                &file,
                "[[record]]\nname = \"nas.home.arpa\"\ntype = \"A\"\nvalue = \"10.0.0.5\"\n"
            )
            .is_ok()
        );
        assert!(
            check(&file, "[[record]]\nname = \"x\"\nvalue = ").is_err(),
            "not TOML"
        );
        assert!(
            check(
                &file,
                "[[upstream_group]]\nname = \"default\"\nmembers = [\"no-such-upstream\"]\n"
            )
            .is_err(),
            "invalid"
        );
        assert!(
            check(&file, "[nonsense]\nx = 1\n").is_err(),
            "unknown section"
        );
    }

    #[test]
    fn clu_003_webhooks_need_the_right_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("hook");
        std::fs::write(&secret, "s3cret\n").unwrap();
        let mut cfg = Config::default();
        cfg.cluster.git = Some(GitSourceConfig {
            repo: "https://example.com/r".into(),
            git_ref: "main".into(),
            path: "t.toml".into(),
            credentials_file: None,
            credentials_ref: None,
            poll_secs: 60,
            require_signed: false,
            allowed_signers_file: None,
            allow_rewind: false,
            max_bytes: wrendns_config::ByteSize::mib(1),
            webhook_secret_file: Some(
                wrendns_config::SafeString::new(secret.to_string_lossy().into_owned()).unwrap(),
            ),
            webhook_secret_ref: None,
        });
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"s3cret");
        let tag = ring::hmac::sign(&key, b"{}");
        let hex = tag.as_ref().iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
        assert!(webhook_ok(&cfg, Some(&format!("sha256={hex}")), b"{}", None).is_ok());
        assert!(webhook_ok(&cfg, Some(&format!("sha256={hex}")), b"{\"x\":1}", None).is_err());
        assert!(webhook_ok(&cfg, None, b"{}", None).is_err());
    }

    /// REQ: API-014 — the Cluster page's Git source never shows a password in the repository's
    /// URL.
    #[test]
    fn api_014_git_repo_password_never_shown() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.node.data_dir =
            wrendns_config::SafeString::new(tmp.path().to_string_lossy().into_owned()).unwrap();
        cfg.cluster.git = Some(GitSourceConfig {
            repo: "https://u:pl4ntedgit@git.example/r.git".into(),
            git_ref: "main".into(),
            path: "t.toml".into(),
            credentials_file: None,
            credentials_ref: None,
            poll_secs: 60,
            require_signed: false,
            allowed_signers_file: None,
            allow_rewind: false,
            max_bytes: wrendns_config::ByteSize::mib(1),
            webhook_secret_file: None,
            webhook_secret_ref: None,
        });
        let v = view(&cfg, true, None).unwrap();
        assert_eq!(v.repo, "https://u:<redacted>@git.example/r.git");
        assert!(!serde_json::to_string(&v).unwrap().contains("pl4ntedgit"));
    }

    /// REQ: API-014 (ADR-903 §4) — an empty secret file refuses every webhook, even one signed
    /// with the empty key.
    #[test]
    fn api_014_empty_webhook_secret_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let secret = tmp.path().join("hook");
        std::fs::write(&secret, "  \n").unwrap();
        let mut cfg = Config::default();
        cfg.cluster.git = Some(wrendns_config::GitSourceConfig {
            repo: "https://example.com/r".into(),
            git_ref: "main".into(),
            path: "t.toml".into(),
            credentials_file: None,
            credentials_ref: None,
            poll_secs: 60,
            require_signed: false,
            allowed_signers_file: None,
            allow_rewind: false,
            max_bytes: wrendns_config::ByteSize::mib(1),
            webhook_secret_file: Some(
                wrendns_config::SafeString::new(secret.to_string_lossy().into_owned()).unwrap(),
            ),
            webhook_secret_ref: None,
        });
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"");
        let tag = ring::hmac::sign(&key, b"{}");
        let hex = tag
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .concat();
        let e = webhook_ok(&cfg, Some(&format!("sha256={hex}")), b"{}", None).unwrap_err();
        assert!(e.contains("empty"), "{e}");
    }

    fn git_cmd(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=Ada",
                "-c",
                "user.email=ada@example.com",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn init_repo() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("r");
        std::fs::create_dir_all(dir.join("wrendns")).unwrap();
        git_cmd(&dir, &["init", "-q", "-b", "main"]);
        git_cmd(&dir, &["config", "uploadpack.allowFilter", "true"]);
        git_cmd(&dir, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        (tmp, dir)
    }

    fn commit_shared(dir: &Path, content: &str, msg: &str) -> String {
        std::fs::write(dir.join("wrendns/shared.toml"), content).unwrap();
        git_cmd(dir, &["add", "-A"]);
        git_cmd(dir, &["commit", "-q", "-m", msg]);
        git_cmd(dir, &["rev-parse", "HEAD"])
    }

    fn expected_auth_header(token: &str) -> String {
        use base64::Engine as _;
        let pair = format!("x-access-token:{token}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
        )
    }

    fn run_upload_pack(dir: &Path, advertise: bool, body: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut cmd = std::process::Command::new("git");
        cmd.arg("upload-pack").arg("--stateless-rpc");
        if advertise {
            cmd.arg("--advertise-refs");
        }
        let mut child = cmd
            .arg(dir)
            .env("GIT_PROTOCOL", "version=2")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(body).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "git upload-pack failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }

    fn check_forge_auth(
        headers: &axum::http::HeaderMap,
        expected: &std::sync::Mutex<String>,
    ) -> bool {
        let want = expected_auth_header(&expected.lock().unwrap());
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|got| got == want)
    }

    async fn spawn_fake_forge(
        dir: PathBuf,
        expected_token: Arc<std::sync::Mutex<String>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use axum::{
            Router,
            body::Bytes,
            http::{HeaderMap, StatusCode, header},
            response::IntoResponse,
            routing::{get, post},
        };

        let d1 = dir.clone();
        let t1 = Arc::clone(&expected_token);
        let d2 = dir;
        let t2 = expected_token;
        let app = Router::new()
            .route(
                "/r/info/refs",
                get(move |headers: HeaderMap| {
                    let dir = d1.clone();
                    let tok = Arc::clone(&t1);
                    async move {
                        if !check_forge_auth(&headers, &tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let body = run_upload_pack(&dir, true, &[]);
                        (
                            StatusCode::OK,
                            [(
                                header::CONTENT_TYPE,
                                "application/x-git-upload-pack-advertisement",
                            )],
                            body,
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/r/git-upload-pack",
                post(move |headers: HeaderMap, body: Bytes| {
                    let dir = d2.clone();
                    let tok = Arc::clone(&t2);
                    async move {
                        if !check_forge_auth(&headers, &tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let out = run_upload_pack(&dir, false, &body);
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/x-git-upload-pack-result")],
                            out,
                        )
                            .into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{}/r", addr.port()), task)
    }

    fn hmac_header(secret: &str, body: &[u8]) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
        let tag = ring::hmac::sign(&key, body);
        let hex = tag
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .concat();
        format!("sha256={hex}")
    }

    fn git_cfg(
        data_dir: &Path,
        repo: &str,
        cred_ref: Option<&str>,
        hook_ref: Option<&str>,
    ) -> Config {
        let mut cfg = Config::default();
        cfg.node.data_dir =
            wrendns_config::SafeString::new(data_dir.to_string_lossy().into_owned()).unwrap();
        cfg.cluster.git = Some(GitSourceConfig {
            repo: wrendns_config::SafeString::new(repo).unwrap(),
            git_ref: "main".into(),
            path: "wrendns/shared.toml".into(),
            credentials_file: None,
            credentials_ref: cred_ref.map(|r| wrendns_config::SafeString::new(r).unwrap()),
            poll_secs: 60,
            require_signed: false,
            allowed_signers_file: None,
            allow_rewind: false,
            max_bytes: wrendns_config::ByteSize::mib(1),
            webhook_secret_file: None,
            webhook_secret_ref: hook_ref.map(|r| wrendns_config::SafeString::new(r).unwrap()),
        });
        cfg
    }

    /// REQ: API-016, CLU-003 (T23.12 AC1) — polling a private Git repository resolves
    /// `credentials_ref` from the secret store at each poll, including rotation.
    #[tokio::test]
    async fn clu_003_git_poll_uses_stored_credentials() {
        let (_repo_tmp, repo_dir) = init_repo();
        let c1 = commit_shared(
            &repo_dir,
            "[[record]]\nname = \"v1.home.arpa\"\ntype = \"A\"\nvalue = \"10.0.0.1\"\n",
            "first",
        );
        let expected = Arc::new(std::sync::Mutex::new("tok-v1".to_owned()));
        let (repo_url, forge) = spawn_fake_forge(repo_dir.clone(), Arc::clone(&expected)).await;

        let data = tempfile::tempdir().unwrap();
        let cfg = git_cfg(data.path(), &repo_url, Some("git-token"), None);
        std::fs::create_dir_all(cluster_dir(&cfg)).unwrap();
        let g = cfg.cluster.git.as_ref().unwrap();
        let store = crate::secrets::SecretStore::new(&cfg);

        // Before the secret is set, polling fails.
        assert!(poll(&cfg, g, &store).await.is_err());

        // Set tok-v1: polling succeeds and view reports metadata without leaking the value.
        let tok_v1 = crate::secrets::SecretValue::new(
            crate::secrets::value::Kind::Text,
            zeroize::Zeroizing::new("tok-v1".to_owned()),
        )
        .unwrap();
        store
            .put(
                "git-token",
                crate::secrets::value::Kind::Text,
                &tok_v1,
                0,
                "admin",
                "local",
                1,
            )
            .unwrap();
        assert!(poll(&cfg, g, &store).await.unwrap());
        assert_eq!(status(&cfg).unwrap().commit.as_deref(), Some(c1.as_str()));
        assert!(
            std::fs::read_to_string(cluster_dir(&cfg).join(SHARED))
                .unwrap()
                .contains("v1.home.arpa")
        );
        let v = view(&cfg, true, Some(&store)).unwrap();
        let cred = v.credentials.as_ref().unwrap();
        assert_eq!(
            (cred.source.as_str(), cred.at.as_str(), cred.readable),
            ("stored", "git-token", true)
        );
        assert!(!serde_json::to_string(&v).unwrap().contains("tok-v1"));

        // Rotate the forge token to tok-v2 and commit v2: stale tok-v1 gets 401.
        let c2 = commit_shared(
            &repo_dir,
            "[[record]]\nname = \"v2.home.arpa\"\ntype = \"A\"\nvalue = \"10.0.0.2\"\n",
            "second",
        );
        *expected.lock().unwrap() = "tok-v2".to_owned();
        let (err, refused) = poll(&cfg, g, &store).await.unwrap_err();
        assert!(!refused, "{err}");
        assert!(err.contains("401"), "{err}");

        // Update the stored secret to tok-v2: polling fetches commit 2.
        let tok_v2 = crate::secrets::SecretValue::new(
            crate::secrets::value::Kind::Text,
            zeroize::Zeroizing::new("tok-v2".to_owned()),
        )
        .unwrap();
        store
            .put(
                "git-token",
                crate::secrets::value::Kind::Text,
                &tok_v2,
                0,
                "admin",
                "local",
                2,
            )
            .unwrap();
        assert!(poll(&cfg, g, &store).await.unwrap());
        assert_eq!(status(&cfg).unwrap().commit.as_deref(), Some(c2.as_str()));
        assert!(
            std::fs::read_to_string(cluster_dir(&cfg).join(SHARED))
                .unwrap()
                .contains("v2.home.arpa")
        );
        forge.abort();
    }

    /// REQ: API-016, CLU-003 (T23.12 AC2) — webhook HMAC verification resolves
    /// `webhook_secret_ref` from the secret store without leaking the secret.
    #[test]
    fn clu_003_webhook_hmac_with_stored_secret() {
        let data = tempfile::tempdir().unwrap();
        let cfg = git_cfg(data.path(), "https://git.example/r", None, Some("git-hook"));
        let store = crate::secrets::SecretStore::new(&cfg);

        // Missing secret refuses webhooks.
        assert!(webhook_ok(&cfg, Some("sha256=00"), b"{}", Some(&store)).is_err());

        let secret_text = "super-secret-webhook-16";
        let secret = crate::secrets::SecretValue::new(
            crate::secrets::value::Kind::Text,
            zeroize::Zeroizing::new(secret_text.to_owned()),
        )
        .unwrap();
        store
            .put(
                "git-hook",
                crate::secrets::value::Kind::Text,
                &secret,
                0,
                "admin",
                "local",
                1,
            )
            .unwrap();

        let body = b"{\"ref\":\"refs/heads/main\"}";
        let good = hmac_header(secret_text, body);
        assert!(webhook_ok(&cfg, Some(&good), body, Some(&store)).is_ok());
        assert!(webhook_ok(&cfg, Some(&good), b"{\"ref\":\"tampered\"}", Some(&store)).is_err());
        assert!(webhook_ok(&cfg, Some("sha256=deadbeef"), body, Some(&store)).is_err());
        assert!(webhook_ok(&cfg, None, body, Some(&store)).is_err());

        let v = view(&cfg, true, Some(&store)).unwrap();
        let hook = v.webhook_secret.as_ref().unwrap();
        assert_eq!(
            (hook.source.as_str(), hook.at.as_str(), hook.readable),
            ("stored", "git-hook", true)
        );
        assert!(!serde_json::to_string(&v).unwrap().contains(secret_text));
    }

    /// REQ: API-016, CLU-003 (T23.12 AC3) — replicated Git credentials and webhook secret survive
    /// a primary move and a fresh reopen from disk on the new primary.
    #[tokio::test]
    async fn clu_003_git_credentials_survive_primary_move() {
        let (_repo_tmp, repo_dir) = init_repo();
        let c1 = commit_shared(
            &repo_dir,
            "[[record]]\nname = \"moved.home.arpa\"\ntype = \"A\"\nvalue = \"10.0.0.9\"\n",
            "moved",
        );
        let tok_text = "replicated-git-tok-1";
        let hook_text = "replicated-hook-secret-22";
        let expected = Arc::new(std::sync::Mutex::new(tok_text.to_owned()));
        let (repo_url, forge) = spawn_fake_forge(repo_dir, expected).await;

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let cfg_a = git_cfg(dir_a.path(), &repo_url, Some("git-token"), Some("git-hook"));
        let cfg_b = git_cfg(dir_b.path(), &repo_url, Some("git-token"), Some("git-hook"));

        let store_a = crate::secrets::SecretStore::new(&cfg_a);
        let tok = crate::secrets::SecretValue::new(
            crate::secrets::value::Kind::Text,
            zeroize::Zeroizing::new(tok_text.to_owned()),
        )
        .unwrap();
        let hook = crate::secrets::SecretValue::new(
            crate::secrets::value::Kind::Text,
            zeroize::Zeroizing::new(hook_text.to_owned()),
        )
        .unwrap();
        store_a
            .put(
                "git-token",
                crate::secrets::value::Kind::Text,
                &tok,
                1,
                "admin",
                "cluster",
                10,
            )
            .unwrap();
        store_a
            .put(
                "git-hook",
                crate::secrets::value::Kind::Text,
                &hook,
                1,
                "admin",
                "cluster",
                11,
            )
            .unwrap();

        let page = store_a.export_page(None, 1 << 20).unwrap();
        let store_b = crate::secrets::SecretStore::new(&cfg_b);
        store_b.apply_remote(&page.items, 1, true, 100).unwrap();

        // Simulate primary A going away completely and B reopening its store fresh from disk.
        drop(store_a);
        drop(dir_a);
        drop(store_b);

        let store_b2 = crate::secrets::SecretStore::new(&cfg_b);
        std::fs::create_dir_all(cluster_dir(&cfg_b)).unwrap();
        let g = cfg_b.cluster.git.as_ref().unwrap();
        assert!(poll(&cfg_b, g, &store_b2).await.unwrap());
        assert_eq!(status(&cfg_b).unwrap().commit.as_deref(), Some(c1.as_str()));
        let body = b"{}";
        let sig = hmac_header(hook_text, body);
        assert!(webhook_ok(&cfg_b, Some(&sig), body, Some(&store_b2)).is_ok());

        let v = view(&cfg_b, true, Some(&store_b2)).unwrap();
        assert_eq!(
            v.credentials
                .as_ref()
                .map(|c| (c.source.as_str(), c.readable)),
            Some(("stored", true))
        );
        assert_eq!(
            v.webhook_secret
                .as_ref()
                .map(|c| (c.source.as_str(), c.readable)),
            Some(("stored", true))
        );
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains(tok_text) && !json.contains(hook_text));
        forge.abort();
    }
}
