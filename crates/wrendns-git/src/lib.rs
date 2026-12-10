//! Reads one file at a ref from a Git repository (REQ: CLU-003, OPS-005; ADR-049), speaking
//! Git's protocol v2 over a [`Transport`] (smart HTTP in the server; `git upload-pack` in
//! tests). No git binary and no working tree: a few small requests per change.
//!
//! 1. `ls-refs` resolves the ref (a branch, tag, or a commit ID) to a commit.
//! 2. Unless rewinds are allowed, a commits-only fetch proves the new commit descends from
//!    the last one used: history only moves forward (a force-push is refused).
//! 3. A blob-less fetch of that commit walks the tree to the file; then the file's blob alone.
//! 4. With allowed signers, the commit must carry an SSH signature by one of them.
//!
//! Everything is size-bounded by the transport and by [`Request::max_file`].

pub mod object;
pub mod pack;
pub mod pkt;
pub mod sshsig;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;

use pack::{Kind, Object};
use pkt::{DELIM, FLUSH, Pkt, line};
pub use sshsig::AllowedSigners;

/// A boxed future, for object-safe transports.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Carries protocol-v2 requests to a repository.
pub trait Transport: Send + Sync {
    /// The capability advertisement (`GET …/info/refs?service=git-upload-pack`).
    fn advertise(&self) -> BoxFut<'_, Result<Vec<u8>, String>>;
    /// One stateless request (`POST …/git-upload-pack`); returns the whole response.
    fn upload_pack(&self, body: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>, String>>;
    /// Reads a pack within `budget` (REQ: CLU-003; ADR-253). The work is CPU-bound: a transport
    /// that runs on an async runtime overrides this to do it on a thread for blocking work. The
    /// default reads it where it is called.
    fn read_pack(
        &self,
        pack: Vec<u8>,
        budget: pack::Budget,
    ) -> BoxFut<'_, Result<HashMap<String, Object>, String>> {
        Box::pin(async move { pack::read_within(&pack, budget) })
    }
}

/// What to read.
#[derive(Debug, Clone)]
pub struct Request {
    /// Branch, tag, or full commit ID.
    pub git_ref: String,
    /// The file, relative to the repository root (`wrendns/shared.toml`).
    pub path: String,
    /// The commit last used, if any.
    pub last: Option<String>,
    /// Accept a commit that doesn't descend from `last` (a force-push or a rewind).
    pub allow_rewind: bool,
    /// When set, commits must be SSH-signed by one of these.
    pub signers: Option<AllowedSigners>,
    /// Largest file and object accepted.
    pub max_file: usize,
}

/// A commit and the file in it.
#[derive(Debug, Clone)]
pub struct Fetched {
    pub commit: String,
    pub author: String,
    /// Committer time, Unix seconds.
    pub time: i64,
    pub subject: String,
    /// The allowed signer who signed it.
    pub signed_by: Option<String>,
    pub content: Vec<u8>,
}

/// The result of a poll.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// The ref still points at `last`.
    Unchanged(String),
    Changed(Fetched),
}

/// Why a poll failed. `refused` means the repository answered but the commit isn't
/// acceptable (rewound, unsigned, missing file): retrying won't help until someone pushes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    pub refused: bool,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn io(message: impl Into<String>) -> Error {
    Error {
        message: message.into(),
        refused: false,
    }
}

fn refuse(message: impl Into<String>) -> Error {
    Error {
        message: message.into(),
        refused: true,
    }
}

/// What the server can do.
#[derive(Debug, Default)]
struct Caps {
    shallow: bool,
    filter: bool,
}

async fn caps(t: &dyn Transport) -> Result<Caps, Error> {
    let raw = t.advertise().await.map_err(io)?;
    let mut c = Caps::default();
    let mut v2 = false;
    for p in pkt::parse(&raw).map_err(io)? {
        if let Pkt::Data(d) = p {
            let s = String::from_utf8_lossy(&d);
            let s = s.trim_end();
            if s == "version 2" {
                v2 = true;
            }
            if let Some(f) = s
                .strip_prefix("fetch=")
                .or(if s == "fetch" { Some("") } else { None })
            {
                c.shallow = f.split(' ').any(|x| x == "shallow");
                c.filter = f.split(' ').any(|x| x == "filter");
            }
        }
    }
    if !v2 {
        return Err(io("the server doesn't speak Git protocol v2"));
    }
    Ok(c)
}

fn is_oid(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn resolve(t: &dyn Transport, git_ref: &str) -> Result<String, Error> {
    if is_oid(git_ref) {
        return Ok(git_ref.to_ascii_lowercase());
    }
    let mut body = line(b"command=ls-refs\n");
    body.extend(line(b"agent=wrendns\n"));
    body.extend_from_slice(DELIM);
    body.extend(line(b"peel\n"));
    let names = if git_ref.starts_with("refs/") {
        vec![git_ref.to_owned()]
    } else {
        vec![
            format!("refs/heads/{git_ref}"),
            format!("refs/tags/{git_ref}"),
        ]
    };
    for n in &names {
        body.extend(line(format!("ref-prefix {n}\n").as_bytes()));
    }
    body.extend_from_slice(FLUSH);
    let raw = t.upload_pack(body).await.map_err(io)?;
    for p in pkt::parse(&raw).map_err(io)? {
        let Pkt::Data(d) = p else { continue };
        let s = String::from_utf8_lossy(&d);
        let mut it = s.trim_end().split(' ');
        let (Some(oid), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        if names.iter().any(|n| n == name) {
            // An annotated tag points at its commit through `peeled:`.
            let peeled = it.find_map(|x| x.strip_prefix("peeled:"));
            // REQ: CLU-003 (ADR-253) — an object ID is 40 hex digits, wherever it came from.
            let id = peeled.unwrap_or(oid);
            if !is_oid(id) {
                return Err(io(format!("the server sent `{id}` as the ID of `{name}`")));
            }
            return Ok(id.to_ascii_lowercase());
        }
    }
    Err(refuse(format!(
        "the repository has no branch or tag `{git_ref}`"
    )))
}

/// One fetch: returns the objects in the pack.
async fn fetch(
    t: &dyn Transport,
    want: &str,
    have: Option<&str>,
    deepen: Option<u32>,
    filter: Option<&str>,
    limit: usize,
) -> Result<HashMap<String, Object>, Error> {
    let mut body = line(b"command=fetch\n");
    body.extend(line(b"agent=wrendns\n"));
    body.extend_from_slice(DELIM);
    body.extend(line(b"no-progress\n"));
    body.extend(line(b"ofs-delta\n"));
    if let Some(d) = deepen {
        body.extend(line(format!("deepen {d}\n").as_bytes()));
    }
    if let Some(f) = filter {
        body.extend(line(format!("filter {f}\n").as_bytes()));
    }
    body.extend(line(format!("want {want}\n").as_bytes()));
    if let Some(h) = have {
        body.extend(line(format!("have {h}\n").as_bytes()));
    }
    body.extend(line(b"done\n"));
    body.extend_from_slice(FLUSH);
    let raw = t.upload_pack(body).await.map_err(io)?;
    let mut pack = Vec::new();
    let mut in_pack = false;
    for p in pkt::parse(&raw).map_err(io)? {
        let Pkt::Data(d) = p else { continue };
        if !in_pack {
            if d.starts_with(b"ERR ") {
                return Err(io(String::from_utf8_lossy(&d[4..]).trim().to_owned()));
            }
            in_pack = d == b"packfile\n";
            continue;
        }
        match d.first() {
            Some(1) => pack.extend_from_slice(&d[1..]),
            Some(3) => return Err(io(String::from_utf8_lossy(&d[1..]).trim().to_owned())),
            _ => {}
        }
    }
    // REQ: CLU-003 (ADR-253) — the response is not needed once its pack is gathered: it is let go
    // before the pack is read, so a poll does not hold the response, the pack and the objects.
    drop(raw);
    if pack.is_empty() {
        return Ok(HashMap::new());
    }
    // REQ: CLU-003 (ADR-253) — the pack is read within a budget for the whole of it, before
    // anything in it (a signature included) is looked at.
    t.read_pack(pack, pack::Budget::for_object_limit(limit))
        .await
        .map_err(io)
}

/// Whether `old` is an ancestor of `new` among the commits in `objs`.
fn descends(objs: &HashMap<String, Object>, new: &str, old: &str) -> bool {
    let mut queue = VecDeque::from([new.to_owned()]);
    let mut seen = HashSet::new();
    while let Some(id) = queue.pop_front() {
        if id == old {
            return true;
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(o) = objs.get(&id).filter(|o| o.kind == Kind::Commit)
            && let Ok(c) = object::commit(&o.data)
        {
            queue.extend(c.parents);
        }
    }
    false
}

/// Walks from `tree` to the file at `path`: its blob ID.
fn find_file(
    objs: &HashMap<String, Object>,
    tree: &str,
    path: &str,
    head: &str,
) -> Result<String, Error> {
    let mut tree_id = tree.to_owned();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        let tree = objs
            .get(&tree_id)
            .filter(|o| o.kind == Kind::Tree)
            .ok_or_else(|| io("the server didn't send a tree"))?;
        let entry = object::tree(&tree.data)
            .map_err(io)?
            .into_iter()
            .find(|e| e.name == *part)
            .ok_or_else(|| refuse(format!("{path} isn't in {head}")))?;
        if i + 1 == parts.len() {
            if entry.is_tree() {
                return Err(refuse(format!("{path} is a directory")));
            }
            // REQ: CLU-003 (ADR-253) — a file is a regular file: not a link or a submodule.
            if !matches!(entry.mode.as_str(), "100644" | "100755") {
                return Err(refuse(format!("{path} isn't a regular file in {head}")));
            }
            return Ok(entry.oid);
        }
        if !entry.is_tree() {
            return Err(refuse(format!(
                "{part} in {path} isn't a directory in {head}"
            )));
        }
        tree_id = entry.oid;
    }
    Err(refuse("no file path given"))
}

/// Polls the repository: the file at the ref's commit, if the ref moved.
pub async fn fetch_file(t: &dyn Transport, req: &Request) -> Result<Outcome, Error> {
    let caps = caps(t).await?;
    let head = resolve(t, &req.git_ref).await?;
    if req.last.as_deref() == Some(head.as_str()) {
        return Ok(Outcome::Unchanged(head));
    }
    // History only moves forward.
    if let Some(old) = req.last.as_deref()
        && !req.allow_rewind
    {
        let (deepen, filter) = if caps.filter {
            (1000, Some("tree:0"))
        } else {
            (50, None)
        };
        let objs = fetch(
            t,
            &head,
            Some(old),
            caps.shallow.then_some(deepen),
            filter,
            req.max_file.max(1 << 20),
        )
        .await?;
        if !descends(&objs, &head, old) {
            // REQ: CLU-003 (review 05-08) — a history longer than the check fetched looks the
            // same as a rewind; say which it may be when the fetch was cut at its depth.
            let commits = objs.values().filter(|o| o.kind == Kind::Commit).count();
            if caps.shallow && commits >= usize::try_from(deepen).unwrap_or(usize::MAX) {
                return Err(refuse(format!(
                    "{head} doesn't descend from {old}, the commit in use, within the {deepen} commits this check reads: a force-push or rewind, or more than {deepen} commits since it was last read (refused; set allow_rewind once to accept it)"
                )));
            }
            return Err(refuse(format!(
                "{head} doesn't descend from {old}, the commit in use: a force-push or rewind (refused; set allow_rewind to accept it)"
            )));
        }
    }
    let objs = fetch(
        t,
        &head,
        None,
        caps.shallow.then_some(1),
        caps.filter.then_some("blob:none"),
        req.max_file.max(4 << 20),
    )
    .await?;
    let commit_obj = objs
        .get(&head)
        .filter(|o| o.kind == Kind::Commit)
        .ok_or_else(|| io("the server didn't send the commit"))?;
    let commit = object::commit(&commit_obj.data).map_err(io)?;
    let signed_by = match &req.signers {
        None => None,
        Some(s) => {
            let sig = commit.signature.as_deref().ok_or_else(|| {
                refuse(format!(
                    "{head} isn't signed, and signed commits are required"
                ))
            })?;
            Some(
                s.verify(sig, &commit.signed_payload)
                    .map_err(|e| refuse(format!("{head}: {e}")))?,
            )
        }
    };
    let blob_id = find_file(&objs, &commit.tree, &req.path, &head)?;
    let content = if let Some(o) = objs.get(&blob_id).filter(|o| o.kind == Kind::Blob) {
        o.data.clone()
    } else {
        let more = fetch(t, &blob_id, None, None, None, req.max_file).await?;
        more.get(&blob_id)
            .filter(|o| o.kind == Kind::Blob)
            .map(|o| o.data.clone())
            .ok_or_else(|| io("the server didn't send the file"))?
    };
    if content.len() > req.max_file {
        return Err(refuse(format!(
            "{} is larger than {} bytes",
            req.path, req.max_file
        )));
    }
    Ok(Outcome::Changed(Fetched {
        commit: head,
        author: commit.author,
        time: commit.time,
        subject: commit.subject,
        signed_by,
        content,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A repository that answers every `fetch` with one fixed pack, and every `ls-refs` with
    /// one fixed list.
    struct Stub {
        refs: Vec<u8>,
        pack: Vec<u8>,
    }

    impl Transport for Stub {
        fn advertise(&self) -> BoxFut<'_, Result<Vec<u8>, String>> {
            let mut out = line(b"version 2\n");
            out.extend_from_slice(FLUSH);
            Box::pin(async move { Ok(out) })
        }
        fn upload_pack(&self, body: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>, String>> {
            let fetch = body.windows(13).any(|w| w == b"command=fetch");
            let out = if fetch {
                let mut o = line(b"packfile\n");
                let mut band = vec![1u8];
                band.extend_from_slice(&self.pack);
                o.extend(line(&band));
                o.extend_from_slice(FLUSH);
                o
            } else {
                self.refs.clone()
            };
            Box::pin(async move { Ok(out) })
        }
    }

    /// One pack entry: the type and size header, then the zlib stream of `data`.
    fn entry(ty: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut size = data.len();
        let mut first = (ty << 4) | u8::try_from(size & 0x0f).unwrap();
        size >>= 4;
        while size > 0 {
            out.push(first | 0x80);
            first = u8::try_from(size & 0x7f).unwrap();
            size >>= 7;
        }
        out.push(first);
        out.extend(miniz_oxide::deflate::compress_to_vec_zlib(data, 6));
        out
    }

    fn pack_of(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"PACK".to_vec();
        out.extend(2u32.to_be_bytes());
        out.extend(u32::try_from(entries.len()).unwrap().to_be_bytes());
        for e in entries {
            out.extend(e);
        }
        out.extend([0u8; 20]);
        out
    }

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    fn refs_of(id: &str) -> Vec<u8> {
        let mut out = line(format!("{id} refs/heads/main\n").as_bytes());
        out.extend_from_slice(FLUSH);
        out
    }

    /// A repository with one commit, whose tree holds `shared.toml` as `mode`, whose object is
    /// `file` (its kind and bytes). Returns the stub and the commit's ID.
    fn repo_with(mode: &str, file: (Kind, &[u8])) -> (Stub, String) {
        let file_id = pack::oid(file.0, file.1);
        let mut tree = format!("{mode} shared.toml\0").into_bytes();
        tree.extend(unhex(&file_id));
        let tree_id = pack::oid(Kind::Tree, &tree);
        let commit = format!(
            "tree {tree_id}\nauthor A <a@example.com> 1700000000 +0000\ncommitter A <a@example.com> 1700000000 +0000\n\nmsg\n"
        );
        let commit_id = pack::oid(Kind::Commit, commit.as_bytes());
        let file_ty = match file.0 {
            Kind::Commit => 1,
            Kind::Tree => 2,
            Kind::Blob => 3,
            Kind::Tag => 4,
        };
        let pack = pack_of(&[
            entry(1, commit.as_bytes()),
            entry(2, &tree),
            entry(file_ty, file.1),
        ]);
        (
            Stub {
                refs: refs_of(&commit_id),
                pack,
            },
            commit_id,
        )
    }

    fn request(git_ref: &str) -> Request {
        Request {
            git_ref: git_ref.into(),
            path: "shared.toml".into(),
            last: None,
            allow_rewind: false,
            signers: None,
            max_file: 1 << 20,
        }
    }

    /// REQ: CLU-003 (ADR-253) — an object ID the server names for a ref is 40 hex digits, and is
    /// not used as one otherwise (a short one, a long one, one with another character).
    #[tokio::test]
    async fn clu_003_an_id_from_the_server_is_forty_hex_digits() {
        let good = "ABCDEF0123456789abcdef0123456789ABCDEF01";
        let t = Stub {
            refs: refs_of(good),
            pack: Vec::new(),
        };
        assert_eq!(
            resolve(&t, "main").await.unwrap(),
            good.to_ascii_lowercase()
        );
        for bad in [
            "abc",
            "abcdef0123456789abcdef0123456789abcdef0",
            "abcdef0123456789abcdef0123456789abcdef012",
            "abcdef0123456789abcdef0123456789abcdef0g",
            // 40 bytes, but not 40 hex digits.
            "abcdef0123456789abcdef0123456789abcdef\u{e9}",
        ] {
            let t = Stub {
                refs: refs_of(bad),
                pack: Vec::new(),
            };
            let e = resolve(&t, "main").await.unwrap_err();
            assert!(
                !e.refused && e.message.contains("the server sent"),
                "{bad}: {e:?}"
            );
        }
        // A peeled ID is held to the same rule.
        let mut peeled = line(format!("{good} refs/heads/main peeled:nothex\n").as_bytes());
        peeled.extend_from_slice(FLUSH);
        let t = Stub {
            refs: peeled,
            pack: Vec::new(),
        };
        assert!(resolve(&t, "main").await.is_err());
    }

    /// REQ: CLU-003 (ADR-253) — the commit is looked up as a commit and the file as a blob: an
    /// object of another kind under the wanted ID is not taken for it.
    #[tokio::test]
    async fn clu_003_an_object_of_the_wrong_kind_is_not_taken_for_the_commit_or_the_file() {
        // A control: the same repository with a blob file is read.
        let (t, id) = repo_with("100644", (Kind::Blob, b"x = 1\n"));
        match fetch_file(&t, &request(&id)).await.unwrap() {
            Outcome::Changed(f) => assert_eq!(f.content, b"x = 1\n"),
            Outcome::Unchanged(c) => panic!("unexpectedly unchanged at {c}"),
        }
        // The wanted ID is a blob, not a commit.
        let blob_id = pack::oid(Kind::Blob, b"x = 1\n");
        let t = Stub {
            refs: refs_of(&blob_id),
            pack: pack_of(&[entry(3, b"x = 1\n")]),
        };
        let e = fetch_file(&t, &request(&blob_id)).await.unwrap_err();
        assert!(e.message.contains("didn't send the commit"), "{e:?}");
        // The file's ID names a tree, not a blob (the server sends the same pack again for the
        // fetch of that one object).
        let (t, id) = repo_with("100644", (Kind::Tree, b""));
        let e = fetch_file(&t, &request(&id)).await.unwrap_err();
        assert!(e.message.contains("didn't send the file"), "{e:?}");
    }

    /// REQ: CLU-003 (ADR-253) — the file's mode is `100644` or `100755`: a link (`120000`), a
    /// submodule (`160000`) or any other mode is refused, and the refusal is permanent.
    #[tokio::test]
    async fn clu_003_the_file_mode_is_a_regular_file_mode() {
        for ok in ["100644", "100755"] {
            let (t, id) = repo_with(ok, (Kind::Blob, b"x = 1\n"));
            assert!(fetch_file(&t, &request(&id)).await.is_ok(), "{ok}");
        }
        for bad in ["120000", "160000", "100664", "100600", "644"] {
            let (t, id) = repo_with(bad, (Kind::Blob, b"x = 1\n"));
            let e = fetch_file(&t, &request(&id)).await.unwrap_err();
            assert!(
                e.refused && e.message.contains("isn't a regular file"),
                "{bad}: {e:?}"
            );
        }
    }
}
