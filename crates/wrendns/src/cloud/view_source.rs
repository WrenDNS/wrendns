// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-922 (T36.16b; spec/14 §6.4) — what [`super::view::build`] needs from the running node: the
//! hashes of the stored list texts, where an entry comes from, and the node's zone. It reads files:
//! call it on a blocking thread, never on the query path.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use wrendns_config::{Config, categories};
use wrendns_filter::fetch::{ListSpec, Store};
use wrendns_tunnel::cloud::Owner;

use super::view::{Built, Inputs, Source, build};

/// By the store's directory and the list: the content hash that the [`Source`] was made from. A text
/// is read again only when it changed.
type Known = HashMap<(PathBuf, String), (String, Source)>;
static KNOWN: Mutex<Option<Known>> = Mutex::new(None);

/// The most text that is hashed (`spec/14` §6.5). A longer list has no source, and is left out.
const MAX_BYTES: u64 = wrendns_tunnel::cloud::MAX_LIST_BYTES;

fn source_of(text: &[u8]) -> Source {
    let sum = ring::digest::digest(&ring::digest::SHA256, text);
    let mut sha256 = [0; 32];
    sha256.copy_from_slice(sum.as_ref());
    // `$client=` and `,client=`, in a line that is no comment.
    let client_rules = text.split(|b| *b == b'\n').any(|l| {
        let l = l.trim_ascii_start();
        !l.starts_with(b"!")
            && !l.starts_with(b"#")
            && (l.windows(8)).any(|w| matches!(w[0], b'$' | b',') && &w[1..] == b"client=")
    });
    Source {
        sha256,
        size: text.len() as u64,
        client_rules,
    }
}

/// The stored text of each list that the compiler sees, by name. A list that was never fetched, or that
/// cannot be read, is not in it, nor is a text that came from somewhere else than the list does **now**:
/// a private list that got a public address still has its private text until the next download.
pub(crate) fn sources(cfg: &Config) -> HashMap<String, Source> {
    let dir = Path::new(cfg.node.data_dir.as_str());
    let Ok(store) = Store::open(dir) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for l in ListSpec::from_config(&categories::expand_lists(cfg)) {
        let name = l.name;
        let meta = store.load_meta(&name);
        let own = meta.source == l.source.key() && meta.bytes <= MAX_BYTES;
        let Some(hash) = meta.content_hash.filter(|_| own) else {
            continue;
        };
        let key = (dir.to_path_buf(), name.clone());
        let known = {
            let k = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
            k.as_ref()
                .and_then(|m| m.get(&key))
                .filter(|(h, _)| *h == hash)
                .map(|(_, s)| s.clone())
        };
        let source = if let Some(s) = known {
            s
        } else {
            let Ok(text) = store.read_source(&name) else {
                continue;
            };
            // The text and its hash are two files: between their writes they do not belong together.
            if wrendns_filter::fetch::content_hash(&text) != hash {
                continue;
            }
            let s = source_of(&text);
            KNOWN
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert_default()
                .insert(key, (hash, s.clone()));
            s
        };
        out.insert(name, source);
    }
    out
}

/// The entries of `cfg` that no file defines: they came through the API.
fn from_api(cfg: &Config, file: &Config) -> HashSet<(&'static str, String)> {
    let mut out = HashSet::new();
    let mut add = |kind, all: Vec<&str>, own: Vec<&str>| {
        out.extend(
            all.into_iter()
                .filter(|n| !own.contains(n))
                .map(|n| (kind, n.to_owned())),
        );
    };
    let groups =
        |c: &'_ Config| -> Vec<String> { c.group.iter().map(|g| g.name.to_string()).collect() };
    let rules =
        |c: &'_ Config| -> Vec<String> { c.rule.iter().map(|r| r.id.to_string()).collect() };
    let schedules =
        |c: &'_ Config| -> Vec<String> { c.schedule.iter().map(|s| s.name.to_string()).collect() };
    for (kind, all, own) in [
        ("group", groups(cfg), groups(file)),
        ("rule", rules(cfg), rules(file)),
        ("schedule", schedules(cfg), schedules(file)),
    ] {
        add(
            kind,
            all.iter().map(String::as_str).collect(),
            own.iter().map(String::as_str).collect(),
        );
    }
    // One entry of a whole section: a file's as soon as a file says anything in it.
    for section in ["filter", "special"] {
        let prefix = format!("{section}.");
        if !file.file_set.iter().any(|k| k.starts_with(&prefix)) {
            out.insert((section, section.to_owned()));
        }
    }
    out
}

/// The view of `cfg`, the configuration in force, where `file` is what the files alone say.
///
/// # Errors
/// This node's zone has no name.
pub(crate) fn view_of(
    cfg: &Config,
    file: &Config,
    owner: &Owner,
    order: (u64, u64, u64),
    now: u64,
) -> Result<Built, String> {
    let timezone = wrendns_config::schedule::own_zone_name()?;
    Ok(build(
        cfg,
        &Inputs {
            owner,
            order,
            now,
            node_version: crate::build_info::VERSION,
            timezone: &timezone,
            privacy_level: cfg.telemetry.qlog.privacy_level,
            sources: &sources(cfg),
            from_api: &from_api(cfg, file),
        },
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)] // test assertions
mod tests {
    use super::*;

    // REQ: CLD-922 (§6.4 "Lists", AC 2) — the hash and size are of the stored text, uncompressed; a new
    // text gives a new hash; a list without a text is left out; and each entry has its origin.
    #[test]
    fn cld_922_the_view_is_made_from_what_the_node_holds() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let put = |name: &str, text: &str| {
            store.save_source(name, text.as_bytes()).unwrap();
            let mut m = store.load_meta(name);
            m.content_hash = Some(wrendns_filter::fetch::content_hash(text.as_bytes()));
            m.bytes = text.len() as u64;
            m.source = format!("https://lists.example.org/{}.txt", &name[..1]);
            store.save_meta(name, &m).unwrap();
        };
        let load = |t: &str| -> Config {
            let mut c: Config = toml::from_str(t).unwrap();
            c.node.data_dir =
                wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
            c
        };
        let lists = "[[list]]\nname = \"ads\"\nurl = \"https://lists.example.org/a.txt\"\n\
                     [[list]]\nname = \"never\"\nurl = \"https://lists.example.org/b.txt\"\n";
        let file = load(lists);
        let cfg = load(&format!(
            "{lists}[[rule]]\nid = \"r\"\naction = \"block\"\ndomain = \"x.example\"\n"
        ));
        put("ads", "||a.example^\n! $client=x\n");
        let owner = Owner {
            tenant_id: vec![1; 16],
            cluster_id: vec![2; 8],
        };
        let view = || view_of(&cfg, &file, &owner, (9, 1, 1), 9).unwrap().view;
        let v = view();
        assert_eq!(v.lists.len(), 1);
        let sum = |t: &str| ring::digest::digest(&ring::digest::SHA256, t.as_bytes());
        assert_eq!(v.lists[0].size, 25);
        assert_eq!(
            v.lists[0].source_sha256,
            sum("||a.example^\n! $client=x\n").as_ref()
        );
        let codes: Vec<_> = v.omitted.iter().map(|o| o.code.as_str()).collect();
        assert_eq!(codes, ["list_unavailable"], "a comment is no rule");
        let origin = |kind: &str| v.entries.iter().find(|e| e.kind == kind).unwrap().origin;
        assert_eq!((origin("rule"), origin("filter")), (1, 1));

        put("ads", "||a.example^$client=tv\n");
        let v = view();
        assert_eq!(
            v.lists[0].source_sha256,
            sum("||a.example^$client=tv\n").as_ref()
        );
        assert!(v.omitted.iter().any(|o| o.code == "client_name_rule"));

        // A text that is not the one of the hash is not used.
        store.save_source("ads", b"other").unwrap();
        let mut m = store.load_meta("ads");
        m.content_hash = Some("0".repeat(64));
        store.save_meta("ads", &m).unwrap();
        assert_eq!(view().lists.len(), 0);
    }

    // REQ: CLD-922 (§6.4 "Lists") — a list that was typed and now has a public address goes without a tick,
    // but the text that is stored is still the typed one: neither its hash nor its size is told.
    #[test]
    fn cld_922_a_text_counts_only_for_the_source_it_came_from() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let load = |of: &str| -> Config {
            let mut c: Config =
                toml::from_str(&format!("[[list]]\nname = \"ads\"\n{of}\n")).unwrap();
            c.node.data_dir =
                wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
            c
        };
        let typed = load("rules = [\"||secret.example^\"]");
        let public = load("url = \"https://lists.example.org/a.txt\"");
        let fetched = |c: &Config, text: &[u8]| {
            store.save_source("ads", text).unwrap();
            let mut m = store.load_meta("ads");
            m.source = ListSpec::from_config(c)[0].source.key();
            m.content_hash = Some(wrendns_filter::fetch::content_hash(text));
            m.bytes = text.len() as u64;
            store.save_meta("ads", &m).unwrap();
        };
        fetched(&typed, b"||secret.example^");
        assert_eq!(sources(&typed).len(), 1);
        assert!(sources(&public).is_empty(), "not before the download");
        fetched(&public, b"||ads.example^\n");
        assert_eq!(sources(&public)["ads"].size, 15);
    }
}
