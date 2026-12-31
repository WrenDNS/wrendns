//! Content categories (REQ: FLT-901, FLT-902; ADR-994, ADR-995; T24.29): a catalog of named
//! categories (adult content, gambling, malware, ad block, ...), each backed by one or more
//! maintained open lists, shipped as data (`presets/categories/*.toml`) and compiled into the
//! binary. The binary carries only the catalog (names, URLs, licences, sizes), never a list: a
//! node downloads a source from its maintainer while a group uses it.
//!
//! A group turns categories on with `content = { level, categories, tiers, ads }`. [`expand`]
//! adds each source a group uses as a managed list named `cat-<source-id>` (fetched once however
//! many groups use it, and gone when the last user goes), the way [`crate::services::expand`]
//! adds blocked services. Category lists are never part of a group's "every enabled list" default
//! (the policy layer names the lists each group wants, see [`group_lists`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::schema::{
    AdsTier, Config, ContentLevel, FilterList, GroupConfig, GroupContent, ListKind, ListMatch,
    ListMode,
};
use crate::types::{ByteSize, SafeString};

/// List names beginning with this belong to the catalog (users' lists can't define them).
pub const PREFIX: &str = "cat-";

const FILES: &[&str] = &[
    include_str!("../../../presets/categories/catalog.toml"),
    include_str!("../../../presets/categories/adult-sensitive.toml"),
    include_str!("../../../presets/categories/ai-crypto.toml"),
    include_str!("../../../presets/categories/culture-entertainment.toml"),
    include_str!("../../../presets/categories/networking.toml"),
    include_str!("../../../presets/categories/risky-domains.toml"),
    include_str!("../../../presets/categories/security-threats.toml"),
    include_str!("../../../presets/categories/privacy-ads.toml"),
    include_str!("../../../presets/categories/not-offered.toml"),
    include_str!("../../../presets/categories/packettale.toml"),
];

/// A group of categories in the picker ("Adult and Sensitive Content").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogGroup {
    pub id: String,
    pub name: String,
    pub order: u32,
    /// A notice shown under the group's heading (an aggregate of other maintainers' lists says so
    /// here, REQ: FLT-901).
    #[serde(default)]
    pub note: Option<String>,
    /// The page the notice points to (the aggregator's table of sources and their terms).
    #[serde(default)]
    pub note_url: Option<String>,
}

/// `list` (a maintained list behind it) or `service` (an authored FLT-012 bundle, turned on with
/// the group's `blocked_services`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CategoryKind {
    #[default]
    List,
    Service,
}

/// How a category's tiers combine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierKind {
    /// Exactly one tier's sources are active (a bigger list replaces a smaller one).
    Exclusive,
    /// A chosen tier's sources are added to the category's own.
    Additive,
}

/// One tier of a category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier {
    pub id: String,
    pub name: String,
    pub sources: Vec<String>,
}

/// One category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Category {
    /// Lowercase letters, digits and `-`, used in `content.categories`.
    pub id: String,
    pub name: String,
    /// The [`CatalogGroup`] it sits in.
    pub group: String,
    /// One line for the info icon.
    pub description: String,
    #[serde(default)]
    pub kind: CategoryKind,
    /// Source IDs that are always active.
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub tier_kind: Option<TierKind>,
    #[serde(default)]
    pub default_tier: Option<String>,
    /// `ads_tier`: the tier is the `[filter]` setting of that name, not a per-group choice.
    #[serde(default)]
    pub tier_from: Option<String>,
    #[serde(default)]
    pub tier: Vec<Tier>,
    /// For `kind = "service"`: the FLT-012 services whose `category` is this.
    #[serde(default)]
    pub service_category: Option<String>,
    /// A warning the confirmation repeats (a category that blocks whole top-level domains).
    #[serde(default)]
    pub warn: Option<String>,
}

/// A list's syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Domains,
    Adblock,
    Hosts,
}

/// How often the maintainer publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cadence {
    Daily,
    Low,
}

/// Whether a source is heavy (above [`Measured::heavy_threshold`] entries).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weight {
    Light,
    Heavy,
}

/// The file name changes, so the URL is found through a small JSON file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Resolve {
    MetaJson,
}

/// REQ: CLD-924 (ADR-1192 points 9 and 10) — whether a source's text may go to WrenDNS Cloud, for a tenant that
/// the cloud takes lists from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudText {
    Yes,
    No,
}

/// What a credit says of a source that the program promised its maintainer not to pass on.
const PROMISE: &str = "never redistributed";

/// One downloadable source, with the facts checked when the catalog was built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub maintainer: String,
    pub url: String,
    pub format: Format,
    /// SPDX licence identifier.
    pub licence: String,
    pub licence_url: String,
    /// No default: a new source needs a decision.
    pub cloud_text: CloudText,
    /// Why its text stays home.
    #[serde(default)]
    pub cloud_text_reason: Option<String>,
    /// A line shown next to the checkbox (CC BY-SA sources).
    #[serde(default)]
    pub attribution: Option<String>,
    pub homepage: String,
    /// For a feed an aggregator republishes: the `owner/name` GitHub repository of the list it
    /// is built from. `scripts/check-catalog.py` reads that repository's licence, last push and
    /// archived flag, because `homepage` is the aggregator's table, not a repository.
    #[serde(default)]
    pub upstream_repo: Option<String>,
    pub cadence: Cadence,
    /// From the file's own header when the catalog was built.
    pub entries: u64,
    pub bytes: u64,
    #[serde(default)]
    pub max_bytes: Option<u64>,
    pub weight: Weight,
    #[serde(default)]
    pub resolve: Option<Resolve>,
    /// With `resolve`: a resolved URL must start with this, or it is refused.
    #[serde(default)]
    pub url_prefix: Option<String>,
    /// The day the licence, recency and archived flag were last checked (YYYY-MM-DD).
    pub checked: String,
    /// The maintainer's last push on that day.
    pub pushed: String,
    pub archived: bool,
}

/// A named selection of categories (`basic`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub categories: Vec<String>,
}

/// A category the catalog does not offer, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotOffered {
    pub name: String,
    pub group: String,
    pub reason: String,
    #[serde(default)]
    pub alternative: Option<String>,
}

/// What a Pi-class node was measured to need (design section 2.4); the budget rule reads these.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measured {
    /// Resident set of a node with no category list.
    pub baseline_rss_bytes: u64,
    /// Snapshot bytes per distinct domain.
    pub bytes_per_domain: u64,
    /// Compile peak = `min(source bytes x factor, merge budget) + compile_peak_fixed_bytes`.
    pub compile_peak_factor: f64,
    /// The compile's part that does not scale with the sources (parser buffers, the compile
    /// threads' stacks, the FST writers), added after the merge-budget cap.
    pub compile_peak_fixed_bytes: u64,
    /// A source above this many entries is heavy.
    pub heavy_threshold: u64,
    pub light_refresh_secs: u32,
    pub heavy_refresh_secs: u32,
}

impl Default for Measured {
    fn default() -> Self {
        Self {
            baseline_rss_bytes: 32 * 1024 * 1024,
            bytes_per_domain: 12,
            compile_peak_factor: 5.0,
            compile_peak_fixed_bytes: 28 * 1024 * 1024,
            heavy_threshold: 500_000,
            light_refresh_secs: 28_800,
            heavy_refresh_secs: 86_400,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct File {
    catalog_version: Option<String>,
    group: Vec<CatalogGroup>,
    category: Vec<Category>,
    source: Vec<Source>,
    preset: Vec<Preset>,
    not_offered: Vec<NotOffered>,
    measured: Option<Measured>,
}

/// The whole catalog.
#[derive(Debug, Clone, PartialEq)]
pub struct Catalog {
    pub version: String,
    pub groups: Vec<CatalogGroup>,
    pub categories: Vec<Category>,
    pub sources: Vec<Source>,
    pub presets: Vec<Preset>,
    pub not_offered: Vec<NotOffered>,
    pub measured: Measured,
}

impl Catalog {
    /// Parses catalog files (REQ: FLT-901; also the fuzz target's entry point). Groups sort by
    /// `order`; categories and sources keep file order.
    pub fn parse(files: &[&str]) -> Result<Self, String> {
        let mut out = Self {
            version: String::new(),
            groups: Vec::new(),
            categories: Vec::new(),
            sources: Vec::new(),
            presets: Vec::new(),
            not_offered: Vec::new(),
            measured: Measured::default(),
        };
        for (i, text) in files.iter().enumerate() {
            let f: File = toml::from_str(text).map_err(|e| format!("catalog file {i}: {e}"))?;
            if let Some(v) = f.catalog_version {
                out.version = v;
            }
            if let Some(m) = f.measured {
                out.measured = m;
            }
            out.groups.extend(f.group);
            out.categories.extend(f.category);
            out.sources.extend(f.source);
            out.presets.extend(f.preset);
            out.not_offered.extend(f.not_offered);
        }
        out.groups.sort_by_key(|g| g.order);
        Ok(out)
    }

    pub fn category(&self, id: &str) -> Option<&Category> {
        self.categories.iter().find(|c| c.id == id)
    }

    pub fn source(&self, id: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.id == id)
    }

    pub fn preset(&self, id: &str) -> Option<&Preset> {
        self.presets.iter().find(|p| p.id == id)
    }

    /// The source a `cat-<id>` list stands for.
    pub fn source_of_list(&self, list: &str) -> Option<&Source> {
        list.strip_prefix(PREFIX).and_then(|id| self.source(id))
    }

    /// Whether `source` is heavy by this catalog's threshold.
    pub fn is_heavy(&self, s: &Source) -> bool {
        s.entries > self.measured.heavy_threshold
    }

    /// How often `s` is refreshed: heavy sources, and ones their maintainer rarely changes, at
    /// most daily (ADR-995 item 6).
    pub fn refresh_secs(&self, s: &Source) -> u32 {
        if self.is_heavy(s) || s.cadence == Cadence::Low {
            self.measured.heavy_refresh_secs
        } else {
            self.measured.light_refresh_secs
        }
    }

    /// Every source ID a category can use (its own, and all its tiers').
    pub fn all_source_ids<'a>(&self, c: &'a Category) -> Vec<&'a str> {
        let mut out: Vec<&str> = c.sources.iter().map(String::as_str).collect();
        for t in &c.tier {
            out.extend(t.sources.iter().map(String::as_str));
        }
        out
    }

    /// The tier a category uses for `content`: the ads size for the ads category, else the group's
    /// choice, else the default. `None` for an additive category with no tier chosen.
    pub fn tier_for<'a>(
        &self,
        c: &'a Category,
        content: &GroupContent,
        ads_tier: AdsTier,
    ) -> Option<&'a Tier> {
        let want = if c.tier_from.as_deref() == Some("ads_tier") {
            Some(ads_tier.id().to_owned())
        } else {
            content
                .tiers
                .get(&c.id)
                .cloned()
                .or_else(|| c.default_tier.clone())
        }?;
        c.tier.iter().find(|t| t.id == want)
    }

    /// The sources a category adds for `content`, in order.
    pub fn category_sources<'a>(
        &'a self,
        c: &'a Category,
        content: &GroupContent,
        ads_tier: AdsTier,
    ) -> Vec<&'a Source> {
        let mut ids: Vec<&str> = c.sources.iter().map(String::as_str).collect();
        if let Some(t) = self.tier_for(c, content, ads_tier) {
            ids.extend(t.sources.iter().map(String::as_str));
        }
        ids.into_iter().filter_map(|id| self.source(id)).collect()
    }

    /// The FLT-012 services a service-kind category stands for.
    pub fn service_ids(&self, c: &Category) -> Vec<&'static str> {
        let Some(sc) = c.service_category.as_deref() else {
            return Vec::new();
        };
        crate::services::catalog()
            .iter()
            .filter(|s| s.category == sc)
            .map(|s| s.id.as_str())
            .collect()
    }

    /// Everything wrong with the catalog as written (a data mistake the tests catch).
    #[allow(clippy::too_many_lines)] // a flat list of independent checks
    pub fn problems(&self) -> Vec<String> {
        let mut p = Vec::new();
        let dup = |what: &str, ids: Vec<&str>, p: &mut Vec<String>| {
            let mut seen = BTreeSet::new();
            for id in ids {
                if !seen.insert(id) {
                    p.push(format!("{what} `{id}` is defined twice"));
                }
            }
        };
        dup(
            "group",
            self.groups.iter().map(|g| g.id.as_str()).collect(),
            &mut p,
        );
        dup(
            "category",
            self.categories.iter().map(|c| c.id.as_str()).collect(),
            &mut p,
        );
        dup(
            "source",
            self.sources.iter().map(|s| s.id.as_str()).collect(),
            &mut p,
        );
        dup(
            "preset",
            self.presets.iter().map(|s| s.id.as_str()).collect(),
            &mut p,
        );
        for c in &self.categories {
            let id = &c.id;
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                p.push(format!(
                    "category `{id}`: the ID is lowercase letters, digits and `-`"
                ));
            }
            if !self.groups.iter().any(|g| g.id == c.group) {
                p.push(format!("category `{id}`: no group `{}`", c.group));
            }
            match c.kind {
                CategoryKind::Service => {
                    if self.service_ids(c).is_empty() {
                        p.push(format!(
                            "category `{id}`: no services in its service category"
                        ));
                    }
                    if !c.sources.is_empty() || !c.tier.is_empty() {
                        p.push(format!(
                            "category `{id}`: a service category has no sources"
                        ));
                    }
                }
                CategoryKind::List => {
                    if c.sources.is_empty() && c.tier.is_empty() {
                        p.push(format!("category `{id}` is empty: no sources"));
                    }
                    for s in self.all_source_ids(c) {
                        if self.source(s).is_none() {
                            p.push(format!("category `{id}`: no source `{s}`"));
                        }
                    }
                    if !c.tier.is_empty() {
                        match c.tier_kind {
                            None => p.push(format!("category `{id}`: tiers need a tier_kind")),
                            Some(TierKind::Exclusive) => {
                                let ok = c
                                    .default_tier
                                    .as_deref()
                                    .is_some_and(|d| c.tier.iter().any(|t| t.id == d));
                                if !ok {
                                    p.push(format!(
                                        "category `{id}`: an exclusive tier set needs a default_tier that exists"
                                    ));
                                }
                            }
                            Some(TierKind::Additive) => {
                                if c.sources.is_empty() {
                                    p.push(format!(
                                        "category `{id}`: an additive tier needs a base source"
                                    ));
                                }
                                if c.default_tier.is_some() {
                                    p.push(format!(
                                        "category `{id}`: an additive tier is off by default"
                                    ));
                                }
                            }
                        }
                        let mut seen = BTreeSet::new();
                        for t in &c.tier {
                            if !seen.insert(&t.id) || t.sources.is_empty() {
                                p.push(format!(
                                    "category `{id}`: tier `{}` is empty or repeated",
                                    t.id
                                ));
                            }
                        }
                    }
                    if c.tier_from.as_deref().is_some_and(|t| t != "ads_tier") {
                        p.push(format!("category `{id}`: tier_from is only `ads_tier`"));
                    }
                }
            }
        }
        for g in &self.groups {
            if !self.categories.iter().any(|c| c.group == g.id) {
                p.push(format!("group `{}` has no categories", g.id));
            }
            if g.note_url.is_some() && g.note.as_deref().is_none_or(|n| n.trim().is_empty()) {
                p.push(format!("group `{}`: a note_url needs a note", g.id));
            }
            if g.note_url
                .as_deref()
                .is_some_and(|u| !u.starts_with("https://"))
            {
                p.push(format!("group `{}`: note_url is an https link", g.id));
            }
        }
        for s in &self.sources {
            let id = &s.id;
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                p.push(format!(
                    "source `{id}`: the ID is lowercase letters, digits and `-`"
                ));
            }
            if format!("{PREFIX}{id}").len() > 64 {
                p.push(format!(
                    "source `{id}`: its list name is over 64 characters"
                ));
            }
            if s.licence.trim().is_empty() {
                p.push(format!("source `{id}`: no SPDX licence"));
            }
            if !s.url.starts_with("https://") {
                p.push(format!("source `{id}`: the URL is not https"));
            }
            if !s.licence_url.starts_with("https://") || !s.homepage.starts_with("https://") {
                p.push(format!(
                    "source `{id}`: licence_url and homepage are https links"
                ));
            }
            if s.upstream_repo.as_deref().is_some_and(|r| {
                r.split_once('/')
                    .is_none_or(|(o, n)| o.is_empty() || n.is_empty() || n.contains('/'))
            }) {
                p.push(format!("source `{id}`: upstream_repo is `owner/name`"));
            }
            if s.entries == 0 || s.bytes == 0 {
                p.push(format!(
                    "source `{id}`: entries and bytes are read from the file header"
                ));
            }
            let heavy = self.is_heavy(s);
            if heavy != (s.weight == Weight::Heavy) {
                p.push(format!(
                    "source `{id}`: weight says {:?} but {} entries is {}",
                    s.weight,
                    s.entries,
                    if heavy { "heavy" } else { "light" }
                ));
            }
            match (s.resolve, &s.url_prefix) {
                (Some(_), None) => p.push(format!("source `{id}`: `resolve` needs a url_prefix")),
                (None, Some(_)) => p.push(format!("source `{id}`: url_prefix without `resolve`")),
                (Some(_), Some(prefix)) => {
                    if !prefix.starts_with("https://") || !prefix.ends_with('/') {
                        p.push(format!(
                            "source `{id}`: url_prefix is an https URL ending in `/`"
                        ));
                    }
                }
                (None, None) => {}
            }
            if !self
                .categories
                .iter()
                .any(|c| self.all_source_ids(c).contains(&id.as_str()))
            {
                p.push(format!("source `{id}` is used by no category"));
            }
            let promised = s
                .attribution
                .as_deref()
                .is_some_and(|a| a.contains(PROMISE));
            match s.cloud_text {
                CloudText::Yes if promised || s.licence.starts_with("LicenseRef-") => p.push(format!(
                    "source `{id}`: its own terms, or a credit that says `{PROMISE}`, keep its text home"
                )),
                CloudText::No if s.cloud_text_reason.is_none() => {
                    p.push(format!("source `{id}`: `cloud_text = \"no\"` needs a reason"));
                }
                CloudText::Yes | CloudText::No => {}
            }
            if s.attribution.is_none() && s.licence.starts_with("CC-BY") {
                p.push(format!(
                    "source `{id}`: a CC BY licence needs an attribution line"
                ));
            }
        }
        for pr in &self.presets {
            for c in &pr.categories {
                match self.category(c) {
                    None => p.push(format!("preset `{}`: no category `{c}`", pr.id)),
                    Some(c) if c.kind == CategoryKind::Service => {
                        p.push(format!(
                            "preset `{}`: `{}` is a service category",
                            pr.id, c.id
                        ));
                    }
                    Some(_) => {}
                }
            }
        }
        for n in &self.not_offered {
            if n.reason.trim().is_empty() {
                p.push(format!("not offered `{}`: no reason", n.name));
            }
            if self
                .categories
                .iter()
                .any(|c| c.name.eq_ignore_ascii_case(&n.name))
            {
                p.push(format!("`{}` is both offered and not offered", n.name));
            }
        }
        p
    }
}

/// The catalog compiled into the binary. A broken data file is a build-time mistake that the
/// tests catch, so it yields an empty catalog rather than a panic.
pub fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        Catalog::parse(FILES).unwrap_or_else(|_| Catalog {
            version: String::new(),
            groups: Vec::new(),
            categories: Vec::new(),
            sources: Vec::new(),
            presets: Vec::new(),
            not_offered: Vec::new(),
            measured: Measured::default(),
        })
    })
}

/// The list a source compiles to when this node downloads it itself.
pub fn list_name(source_id: &str) -> String {
    format!("{PREFIX}{source_id}")
}

/// True for a list name the catalog owns.
pub fn is_category_list(name: &str) -> bool {
    name.starts_with(PREFIX)
}

/// Where the files of a repository are served: the site with the code, under each of its host names,
/// and the CDN that is made for its repositories.
const REPO_HOSTS: [&str; 10] = [
    "raw.githubusercontent.com",
    "raw.github.com",
    "github.com",
    "www.github.com",
    "codeload.github.com",
    "media.githubusercontent.com/media",
    "cdn.jsdelivr.net/gh",
    "fastly.jsdelivr.net/gh",
    "gcore.jsdelivr.net/gh",
    "testingcf.jsdelivr.net/gh",
];

/// True when `url`, in one of the forms of [`address_forms`], is of the repository `repo` (`owner/name`): after
/// its name comes a folder, `.git`, or the `@` before a version on the CDN.
fn in_repo(url: &str, repo: &str) -> bool {
    REPO_HOSTS.iter().any(|host| {
        let base = same_address(&format!("https://{host}/{repo}"));
        url.strip_prefix(base.trim_end_matches('/'))
            .is_some_and(|next| ["/", ".git/", "@"].iter().any(|n| next.starts_with(n)))
    })
}

/// REQ: CLD-924 (ADR-1192 point 9) — the catalog source whose text may not be passed on and that `l` is: by its
/// name, or by an address of the source or of the repository that it is made from. Of any other list
/// this build does not know the licence.
pub fn stays_home(l: &crate::FilterList) -> Option<&'static Source> {
    let forms = l.url.as_ref().map(|u| address_forms(u));
    let at = |s: &Source| {
        forms.iter().flatten().any(|u| {
            let prefix = s.url_prefix.as_deref();
            // The repository that the source names, or that its files are under.
            let repo = s.upstream_repo.as_deref().or_else(|| {
                (prefix?.strip_prefix("https://raw.githubusercontent.com/"))?.strip_suffix('/')
            });
            *u == same_address(&s.url)
                || prefix.is_some_and(|p| u.starts_with(&same_address(p)))
                || repo.is_some_and(|r| in_repo(u, r))
        })
    };
    let named = source_of_list(l.name.as_str());
    (catalog().sources.iter())
        .filter(|s| s.cloud_text == CloudText::No)
        .find(|s| named.is_some_and(|n| n.id == s.id) || at(s))
}

/// REQ: CLD-924 — one form for the spellings of an address that a download takes, to see that two are
/// the same one: the host and the path, in lower case, with a slash at the end. The scheme, the user
/// information, the scheme's own port (also written as nothing, as no number, or with zeros before
/// it), dots after the host, a query and a fragment are left out; the path is [`plain_path`]. A host
/// with other letters than ASCII, or with `%`, needs no form: the download refuses it. Only for
/// [`stays_home`]: it takes more for the same than a server would.
fn same_address(url: &str) -> String {
    let (host, path) = host_and_path(url);
    format!("{host}{}", plain_path(path, DotDot::Resolves)).to_ascii_lowercase()
}

/// REQ: CLD-924 — the forms that the address of a list is compared in, so that a `..` never takes it out
/// of a barred folder or repository: [`same_address`], where a `..` takes away the segment before it; the
/// same where it takes away nothing; and the last one again after the `..` that the download resolves
/// before it asks. One form that matches is enough.
fn address_forms(url: &str) -> [String; 3] {
    let (host, path) = host_and_path(url);
    [
        plain_path(path, DotDot::Resolves),
        plain_path(path, DotDot::LeftOut),
        plain_path(&as_sent(path), DotDot::LeftOut),
    ]
    .map(|path| format!("{host}{path}").to_ascii_lowercase())
}

/// The host of an address, with a port of its own, and its path as written.
fn host_and_path(url: &str) -> (String, &str) {
    let url = url.trim();
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let (authority, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let own = if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        443
    };
    // The `:` of an address in brackets is no port.
    let (host, port) = match host.rsplit_once(':') {
        Some((h, port)) if !port.contains(']') => {
            (h, port.parse::<u16>().ok().filter(|p| *p != own))
        }
        _ => (host, None),
    };
    let port = port.map(|p| format!(":{p}")).unwrap_or_default();
    (format!("{}{port}", host.trim_end_matches('.')), path)
}

/// The path as the download sends it: its URL parser resolves each segment that is `.` or `..`, also with a
/// dot written as `%2e`.
fn as_sent(path: &str) -> String {
    let mut kept = Vec::new();
    for segment in path.split(['/', '\\']) {
        match segment.to_ascii_lowercase().as_str() {
            "." | "%2e" => {}
            ".." | ".%2e" | "%2e." | "%2e%2e" => {
                kept.pop();
            }
            _ => kept.push(segment),
        }
    }
    kept.join("/")
}

/// What a `..` segment does in a form of a path.
#[derive(Clone, Copy)]
enum DotDot {
    Resolves,
    LeftOut,
}

/// The path as a server can read it: each `%XX` is its character, once; `\` is `/`; empty and `.`
/// segments are left out, and a `..` as `dots` says. It begins and ends with `/`.
fn plain_path(path: &str, dots: DotDot) -> String {
    let mut rest = path.as_bytes();
    let mut plain = Vec::with_capacity(rest.len());
    while let Some((&first, tail)) = rest.split_first() {
        let encoded = (first == b'%')
            .then(|| tail.split_at_checked(2))
            .flatten()
            .filter(|(hex, _)| hex.iter().all(u8::is_ascii_hexdigit))
            .and_then(|(hex, after)| {
                let c = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
                Some((c, after))
            });
        let (byte, after) = encoded.unwrap_or((first, tail));
        plain.push(if byte == b'\\' { b'/' } else { byte });
        rest = after;
    }
    // Bytes that are no text become one mark, so two such paths can look alike: that only keeps more
    // at home.
    let plain = String::from_utf8_lossy(&plain);
    let mut kept = Vec::new();
    for segment in plain.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if matches!(dots, DotDot::Resolves) {
                    kept.pop();
                }
            }
            s => kept.push(s),
        }
    }
    let mut out = String::from("/");
    for s in kept {
        out.push_str(s);
        out.push('/');
    }
    out
}

/// The source a `cat-` list name stands for.
pub fn source_of_list(name: &str) -> Option<&'static Source> {
    catalog().source_of_list(name)
}

/// The categories that include this source (a source can back several: TIF backs malware,
/// phishing and scam), in catalog order.
pub fn categories_of_source(source_id: &str) -> Vec<&'static Category> {
    let c = catalog();
    c.categories
        .iter()
        .filter(|cat| c.all_source_ids(cat).contains(&source_id))
        .collect()
}

/// The category names a `cat-` list stands for, for a block reason ("Malware, Phishing or Scam").
pub fn label_of_list(list: &str) -> Option<String> {
    label_of_source(source_of_list(list)?)
}

/// The category names a source stands for ("Malware, Phishing or Scam"); `None` for one no
/// category uses (an ad block list).
pub fn label_of_source(src: &Source) -> Option<String> {
    let names: Vec<&str> = categories_of_source(&src.id)
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    let (tail, init) = names.split_last()?;
    Some(if init.is_empty() {
        (*tail).to_owned()
    } else {
        format!("{} or {tail}", init.join(", "))
    })
}

/// REQ: FLT-901 - the lists that provide a source to group `g` (a list a file defines with the
/// source's URL, not a `cat-` list) with the category names each stands for, so Explain and a block
/// reason name the category whichever list carries it.
pub fn provider_labels(cfg: &Config, g: &GroupConfig) -> Vec<(String, String)> {
    group_selection(g, cfg.filter.ads_tier)
        .sources
        .into_iter()
        .filter_map(|s| {
            let name = list_for(cfg, s);
            if is_category_list(&name) {
                return None;
            }
            Some((name, label_of_source(s)?))
        })
        .collect()
}

/// The category names list `name` stands for under `cfg`: a `cat-` list, or a provider list of
/// some group's categories.
pub fn label_of_list_in(cfg: &Config, name: &str) -> Option<String> {
    label_of_list(name).or_else(|| {
        cfg.group
            .iter()
            .flat_map(|g| provider_labels(cfg, g))
            .find(|(n, _)| n == name)
            .map(|(_, l)| l)
    })
}

/// `https://Host/path` with the scheme and host lowercased and a lone trailing slash dropped:
/// two spellings of one URL are one source.
pub fn normalize_url(url: &str) -> String {
    let url = url.trim();
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let (host, path) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    let path = if path == "/" { "" } else { path };
    format!(
        "{}://{}{path}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    )
}

/// What a group selects.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Selection {
    /// List-kind categories in effect (the level's, plus `ads`), catalog order, each once.
    pub categories: Vec<&'static Category>,
    /// The distinct sources they use, in catalog order.
    pub sources: Vec<&'static Source>,
    /// IDs in `content.categories` this version does not know or cannot use (a service
    /// category belongs in `blocked_services`), in the order written.
    pub unknown: Vec<String>,
}

/// What `content` selects, with `ads_tier` as the ads size. `off` selects no category (the
/// list stays in `content.categories`); `ads` is independent of the level.
pub fn selection(content: &GroupContent, ads_tier: AdsTier) -> Selection {
    let cat = catalog();
    let mut ids: Vec<String> = match content.level {
        ContentLevel::Off => Vec::new(),
        ContentLevel::Basic => cat
            .preset("basic")
            .map(|p| p.categories.clone())
            .unwrap_or_default(),
        ContentLevel::Enhanced => content.categories.iter().map(ToString::to_string).collect(),
    };
    if content.ads {
        ids.push("ads".to_owned());
    }
    let mut out = Selection::default();
    let mut chosen: BTreeSet<&str> = BTreeSet::new();
    for id in &ids {
        match cat.category(id) {
            Some(c) if c.kind == CategoryKind::List => {
                chosen.insert(c.id.as_str());
            }
            _ => {
                if !out.unknown.contains(id) {
                    out.unknown.push(id.clone());
                }
            }
        }
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for c in &cat.categories {
        if !chosen.contains(c.id.as_str()) {
            continue;
        }
        out.categories.push(c);
        for s in cat.category_sources(c, content, ads_tier) {
            if seen.insert(s.id.as_str()) {
                out.sources.push(s);
            }
        }
    }
    // Catalog order of the sources, not of the first category that names them, so the compiled
    // snapshot doesn't change with the order a person ticked boxes.
    out.sources
        .sort_by_key(|s| cat.sources.iter().position(|x| x.id == s.id));
    out
}

/// What `g` selects (`None` content selects nothing).
pub fn group_selection(g: &GroupConfig, ads_tier: AdsTier) -> Selection {
    g.content
        .as_ref()
        .map(|c| selection(c, ads_tier))
        .unwrap_or_default()
}

/// The sources any group of `cfg` uses, distinct, in catalog order.
pub fn used_sources(cfg: &Config) -> Vec<&'static Source> {
    let cat = catalog();
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    for g in &cfg.group {
        for s in group_selection(g, cfg.filter.ads_tier).sources {
            ids.insert(s.id.as_str());
        }
    }
    cat.sources
        .iter()
        .filter(|s| ids.contains(s.id.as_str()))
        .collect()
}

/// Categories any group of `cfg` selects, catalog order, each once.
pub fn used_categories(cfg: &Config) -> Vec<&'static Category> {
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    for g in &cfg.group {
        for c in group_selection(g, cfg.filter.ads_tier).categories {
            ids.insert(c.id.as_str());
        }
    }
    catalog()
        .categories
        .iter()
        .filter(|c| ids.contains(c.id.as_str()))
        .collect()
}

/// A list the files (or the store) define that has a catalog source's URL: it provides that
/// source, so the category does not download it a second time (the bundles' `hagezi-pro`).
pub fn provider<'a>(cfg: &'a Config, source: &Source) -> Option<&'a FilterList> {
    let want = normalize_url(&source.url);
    cfg.list.iter().find(|l| {
        !is_category_list(l.name.as_str())
            && l.enabled
            && l.url
                .as_ref()
                .is_some_and(|u| normalize_url(u.as_str()) == want)
    })
}

/// The name of the list that carries `source` for `cfg`: a provider list, else `cat-<id>`.
pub fn list_for(cfg: &Config, source: &Source) -> String {
    provider(cfg, source).map_or_else(|| list_name(&source.id), |l| l.name.to_string())
}

/// The lists group `g` wants because of its categories (provider names or `cat-` names).
pub fn group_lists(cfg: &Config, g: &GroupConfig) -> Vec<String> {
    group_selection(g, cfg.filter.ads_tier)
        .sources
        .into_iter()
        .map(|s| list_for(cfg, s))
        .collect()
}

/// Category IDs in a group's selection that this version does not know, as `(group, id)`.
pub fn unknown_ids(cfg: &Config) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for g in &cfg.group {
        for id in group_selection(g, cfg.filter.ads_tier).unknown {
            out.push((g.name.to_string(), id));
        }
    }
    out
}

/// The categories of `cfg` that use `source_id`, for a list's "owned by" chip.
pub fn owners(cfg: &Config, source_id: &str) -> Vec<&'static Category> {
    let cat = catalog();
    let mut out = Vec::new();
    for g in &cfg.group {
        let Some(content) = &g.content else { continue };
        for c in group_selection(g, cfg.filter.ads_tier).categories {
            if cat
                .category_sources(c, content, cfg.filter.ads_tier)
                .iter()
                .any(|s| s.id == source_id)
                && !out.iter().any(|o: &&Category| o.id == c.id)
            {
                out.push(c);
            }
        }
    }
    out
}

/// `cfg` with a managed list for every source a group uses and no list provides already (once
/// each, in catalog order so the compiled snapshot doesn't change with group order). A `cat-`
/// entry of `cfg` that only sets `mode` (the person put a category list in shadow) keeps it.
pub fn expand(cfg: &Config) -> Config {
    let mut out = cfg.clone();
    let cat = catalog();
    let used = used_sources(cfg);
    // A bare `cat-` entry (mode only) of a source nobody uses any more is dropped, so it never
    // reaches the fetcher as a list with no source.
    out.list.retain(|l| !is_category_list(l.name.as_str()));
    for s in used {
        if provider(cfg, s).is_some() {
            continue;
        }
        let name = list_name(&s.id);
        let mode = cfg
            .list
            .iter()
            .find(|l| l.name.as_str() == name)
            .map_or(ListMode::Enforce, |l| l.mode);
        let (Ok(name), Ok(url)) = (SafeString::new(&name), SafeString::new(source_url(&s.url)))
        else {
            continue;
        };
        out.list.push(FilterList {
            name,
            url: Some(url),
            path: None,
            rules: Vec::new(),
            kind: ListKind::Block,
            format: crate::schema::ListFormat::Auto,
            match_mode: ListMatch::Subtree,
            enabled: true,
            mode,
            refresh_secs: Some(cat.refresh_secs(s)),
            max_bytes: s.max_bytes.map(ByteSize::from_bytes),
            stale_after_days: Some(if s.cadence == Cadence::Low { 0 } else { 3 }),
        });
    }
    out
}

/// `cfg` with every synthetic list the filter compiles: blocked services (`svc-`) and the
/// category sources groups use (`cat-`). What the fetcher, the compiler and the Lists page read.
pub fn expand_lists(cfg: &Config) -> Config {
    expand(&crate::services::expand(cfg))
}

/// The URL a node downloads a source from: the catalog's. Only a build with the `e2e` feature
/// (never a release build) can point the two hosts the catalog uses at a fake with
/// `WRENDNS_E2E_CATALOG_BASE`, so the cluster test can count which node fetched what without the
/// internet.
#[cfg(feature = "e2e")]
fn source_url(url: &str) -> String {
    if let Ok(base) = std::env::var("WRENDNS_E2E_CATALOG_BASE") {
        for host in [
            "https://raw.githubusercontent.com/",
            "https://cdn.jsdelivr.net/gh/",
        ] {
            if let Some(rest) = url.strip_prefix(host) {
                return format!("{base}{rest}");
            }
        }
    }
    url.to_owned()
}

#[cfg(not(feature = "e2e"))]
fn source_url(url: &str) -> &str {
    url
}

/// What a selection costs and whether this node may take it (ADR-994 item 5).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Budget {
    /// Distinct sources, each counted once.
    pub sources: Vec<String>,
    pub entries: u64,
    /// Estimated snapshot size, `entries x bytes_per_domain`.
    pub snapshot_bytes: u64,
    /// Estimated compile peak, `min(source bytes x factor, merge budget)`.
    pub compile_peak_bytes: u64,
    pub baseline_rss_bytes: u64,
    /// What the node would need: baseline + snapshot + compile peak.
    pub needed_bytes: u64,
    /// The most the node may use for this (half its memory), when its limit is known.
    pub allowed_bytes: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
    /// `min(compile_memory, 25 % of the memory limit)`.
    pub merge_budget_bytes: u64,
    /// Heavy sources among them.
    pub heavy: Vec<String>,
    /// Sources that pass `entry_budget` on their own.
    pub over_budget_alone: Vec<String>,
    /// The worst-case download in a day (no conditional-GET saving).
    pub daily_download_bytes: u64,
    pub entry_budget: u64,
    /// Entries pass `entry_budget` (a warning).
    pub over_budget: bool,
    /// The node is too small: `needed_bytes` passes `allowed_bytes`.
    pub refused: bool,
    pub reasons: Vec<String>,
}

/// REQ: FLT-901 (ADR-994 item 5) — the memory the compile's sort may use: `compile_memory`, or a
/// quarter of the node's memory limit when that is less (never under the 16 MiB the setting must
/// have). A smaller sort budget makes more passes over the lists and gives the same snapshot.
pub fn merge_budget(compile_memory: u64, memory_limit: Option<u64>) -> u64 {
    const FLOOR: u64 = 16 * 1024 * 1024;
    memory_limit
        .map_or(compile_memory, |l| compile_memory.min(l / 4))
        .max(FLOOR.min(compile_memory))
}

/// The cost of `sources` on a node with `memory_limit` bytes (`None`: unknown, then nothing is
/// refused) and `compile_memory` bytes of merge budget configured, against `entry_budget`.
pub fn budget(
    sources: &[&Source],
    entry_budget: u64,
    memory_limit: Option<u64>,
    compile_memory: u64,
) -> Budget {
    let cat = catalog();
    let m = &cat.measured;
    let mut seen = BTreeSet::new();
    let mut uniq: Vec<&Source> = Vec::new();
    for s in sources {
        if seen.insert(s.id.as_str()) {
            uniq.push(s);
        }
    }
    let entries: u64 = uniq.iter().map(|s| s.entries).sum();
    let bytes: u64 = uniq.iter().map(|s| s.bytes).sum();
    let snapshot = entries.saturating_mul(m.bytes_per_domain);
    let merge_budget = merge_budget(compile_memory, memory_limit);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    let raw_peak = (bytes as f64 * m.compile_peak_factor) as u64;
    // Nothing selected, nothing compiled: no peak either.
    let peak = if uniq.is_empty() {
        0
    } else {
        raw_peak
            .min(merge_budget)
            .saturating_add(m.compile_peak_fixed_bytes)
    };
    let needed = m
        .baseline_rss_bytes
        .saturating_add(snapshot)
        .saturating_add(peak);
    let allowed = memory_limit.map(|l| l / 2);
    let heavy: Vec<String> = uniq
        .iter()
        .filter(|s| cat.is_heavy(s))
        .map(|s| s.id.clone())
        .collect();
    let over_alone: Vec<String> = uniq
        .iter()
        .filter(|s| s.entries > entry_budget)
        .map(|s| s.id.clone())
        .collect();
    let daily = uniq
        .iter()
        .map(|s| {
            let per = 86_400 / u64::from(cat.refresh_secs(s).max(1));
            s.bytes.saturating_mul(per.max(1))
        })
        .sum();
    let refused = allowed.is_some_and(|a| needed > a);
    let over_budget = entries > entry_budget;
    let mut reasons = Vec::new();
    if refused {
        reasons.push(format!(
            "this node would need about {} MiB (baseline {} + snapshot {} + compile peak {}) and may use {} MiB of its {} MiB",
            needed >> 20,
            m.baseline_rss_bytes >> 20,
            snapshot >> 20,
            peak >> 20,
            allowed.unwrap_or(0) >> 20,
            memory_limit.unwrap_or(0) >> 20
        ));
    } else if over_budget {
        reasons.push(format!(
            "{entries} entries pass the entry budget of {entry_budget} (raise `[filter] entry_budget` on a larger node)"
        ));
    }
    Budget {
        sources: uniq.iter().map(|s| s.id.clone()).collect(),
        entries,
        snapshot_bytes: snapshot,
        compile_peak_bytes: peak,
        baseline_rss_bytes: m.baseline_rss_bytes,
        needed_bytes: needed,
        allowed_bytes: allowed,
        memory_limit_bytes: memory_limit,
        merge_budget_bytes: merge_budget,
        heavy,
        over_budget_alone: over_alone,
        daily_download_bytes: daily,
        entry_budget,
        over_budget,
        refused,
        reasons,
    }
}

/// `content` checked against the catalog: every problem, naming the field. Unknown IDs are not
/// a problem when a file is loaded (a newer node may have written them: ADR-994 item 7), but the
/// API refuses them with this.
pub fn content_problems(content: &GroupContent) -> Vec<(String, String)> {
    let cat = catalog();
    let mut p = Vec::new();
    for (i, id) in content.categories.iter().enumerate() {
        match cat.category(id) {
            None => p.push((
                format!("content.categories[{i}]"),
                format!("no category `{id}` (see GET /api/v1/categories)"),
            )),
            Some(c) if c.kind == CategoryKind::Service => p.push((
                format!("content.categories[{i}]"),
                format!(
                    "`{id}` is a bundle of services: turn it on with `blocked_services` instead"
                ),
            )),
            Some(c) if c.tier_from.is_some() => p.push((
                format!("content.categories[{i}]"),
                format!("`{id}` is the Ad Block checkbox: set `content.ads`"),
            )),
            Some(_) => {}
        }
    }
    for (id, tier) in &content.tiers {
        match cat.category(id) {
            Some(c) if c.tier_from.is_none() && c.tier.iter().any(|t| t.id == *tier) => {}
            Some(c) if c.tier_from.is_some() => p.push((
                format!("content.tiers.{id}"),
                "the size of Ad Block is `[filter] ads_tier`".to_owned(),
            )),
            Some(_) => p.push((
                format!("content.tiers.{id}"),
                format!("`{id}` has no tier `{tier}`"),
            )),
            None => p.push((format!("content.tiers.{id}"), format!("no category `{id}`"))),
        }
    }
    p
}

/// A one-line summary of what a group filters ("Basic", "Enhanced (3 of 21)", "Off"), for the
/// profile list and audit lines.
pub fn summary(content: Option<&GroupContent>) -> String {
    let Some(c) = content else {
        return "Off".to_owned();
    };
    let mut parts = Vec::new();
    match c.level {
        ContentLevel::Off => {}
        ContentLevel::Basic => parts.push("Basic".to_owned()),
        ContentLevel::Enhanced => {
            let total = catalog()
                .categories
                .iter()
                .filter(|x| x.kind == CategoryKind::List && x.tier_from.is_none())
                .count();
            parts.push(format!("Enhanced ({} of {total})", c.categories.len()));
        }
    }
    if c.ads {
        parts.push("Ad block".to_owned());
    }
    if parts.is_empty() {
        "Off".to_owned()
    } else {
        parts.join(", ")
    }
}

/// Groups of `cfg` keyed by name, for the budget across all groups.
pub fn per_group_sources(cfg: &Config) -> BTreeMap<String, Vec<&'static Source>> {
    cfg.group
        .iter()
        .map(|g| {
            (
                g.name.to_string(),
                group_selection(g, cfg.filter.ads_tier).sources,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids<T>(v: &[T], f: impl Fn(&T) -> &str) -> Vec<String> {
        v.iter().map(|x| f(x).to_owned()).collect()
    }

    /// REQ: FLT-901 — the catalog parses, and has no data mistake.
    #[test]
    fn flt_901_catalog_parses() {
        let c = Catalog::parse(FILES).unwrap();
        assert_eq!(c.version, "2026-11-26");
        assert!(
            c.categories.len() >= 20,
            "{} categories",
            c.categories.len()
        );
        assert!(c.sources.len() >= 30, "{} sources", c.sources.len());
        assert_eq!(c.problems(), Vec::<String>::new());
        assert_eq!(c, *catalog());
        // The seven UniFi-style groups chosen for the catalog, plus Privacy and Ads (one of the
        // seven, Business & Professional, offers nothing and shows only under Not available).
        assert_eq!(
            ids(&c.groups, |g| g.id.as_str()),
            [
                "adult",
                "ai-crypto",
                "culture",
                "network",
                "risky",
                "security",
                "privacy",
                "packettale"
            ]
        );
    }

    /// REQ: FLT-901 — every source has an SPDX licence, an https URL, a format and a cadence.
    #[test]
    fn flt_901_catalog_has_licence_and_url_for_every_source() {
        let spdx = [
            "GPL-3.0",
            "MIT",
            "CC-BY-SA-4.0",
            // The blocklist.packettale.com feeds carry their upstream's own licence.
            "Unlicense",
            "CC-BY-4.0",
            "LicenseRef-Dandelicence-1.4",
        ];
        for s in &catalog().sources {
            assert!(
                spdx.contains(&s.licence.as_str()),
                "{}: {}",
                s.id,
                s.licence
            );
            assert!(s.url.starts_with("https://"), "{}", s.id);
            assert!(s.licence_url.starts_with("https://"), "{}", s.id);
            assert!(s.entries > 0 && s.bytes > 0, "{}", s.id);
        }
        // The CC BY-SA source carries its attribution line.
        let ba = catalog().source("bonappetit-porn").unwrap();
        assert!(
            ba.attribution
                .as_deref()
                .is_some_and(|a| a.contains("CC BY-SA 4.0") && a.contains("Bon-Appetit"))
        );
    }

    /// REQ: FLT-901 — no category is empty (the catalog never offers a checkbox that does nothing).
    #[test]
    fn flt_901_no_empty_categories() {
        let c = catalog();
        for cat in &c.categories {
            match cat.kind {
                CategoryKind::List => assert!(!c.all_source_ids(cat).is_empty(), "{}", cat.id),
                CategoryKind::Service => assert!(!c.service_ids(cat).is_empty(), "{}", cat.id),
            }
        }
    }

    /// REQ: FLT-901 — every not-offered entry has a reason.
    #[test]
    fn flt_901_not_offered_have_reasons() {
        let c = catalog();
        assert!(c.not_offered.len() >= 15);
        for n in &c.not_offered {
            assert!(n.reason.len() > 10, "{}", n.name);
            assert_ne!(n.group, "");
        }
    }

    /// REQ: FLT-901 — source IDs are unique and a `cat-` list name fits the 64-character limit.
    #[test]
    fn flt_901_source_ids_unique() {
        let c = catalog();
        let mut seen = BTreeSet::new();
        for s in &c.sources {
            assert!(seen.insert(&s.id), "{}", s.id);
            assert!(list_name(&s.id).len() <= 64);
            assert!(crate::valid_list_name(&list_name(&s.id)), "{}", s.id);
        }
    }

    /// REQ: FLT-901 — a source's recorded size stays under 90 % of the list size cap that will
    /// apply to it (the `max_bytes` it carries, else `[filter] max_list_bytes`, 64 MiB).
    #[test]
    fn flt_901_bytes_cap_covers_source_size() {
        let default_cap = crate::FilterConfig::default().max_list_bytes.bytes();
        for s in &catalog().sources {
            let cap = s.max_bytes.unwrap_or(default_cap);
            assert!(
                s.bytes.saturating_mul(10) <= cap.saturating_mul(9),
                "{}: {} bytes against a cap of {cap}",
                s.id,
                s.bytes
            );
            assert!(cap <= 256 * 1024 * 1024, "{}", s.id);
        }
    }

    fn days(date: &str) -> i64 {
        let d: jiff::civil::Date = date.parse().unwrap();
        i64::from(d.since(jiff::civil::date(1970, 1, 1)).unwrap().get_days())
    }

    /// REQ: FLT-901 — the recorded facts are fresh against the catalog's own date (never the
    /// clock, never the network): checked within 90 days, a push within 90 days of the check,
    /// and not archived. `scripts/check-catalog.py` is the live check, run weekly.
    #[test]
    fn flt_901_catalog_recorded_metadata_fresh() {
        let c = catalog();
        let version = days(&c.version);
        for s in &c.sources {
            let (checked, pushed) = (days(&s.checked), days(&s.pushed));
            assert!(
                (0..=90).contains(&(version - checked)),
                "{}: checked {} is not within 90 days of {}",
                s.id,
                s.checked,
                c.version
            );
            assert!(
                (0..=90).contains(&(checked - pushed)),
                "{}: pushed {} is over 90 days before the check",
                s.id,
                s.pushed
            );
            assert!(!s.archived, "{} is archived", s.id);
        }
    }

    /// REQ: FLT-901 (the blocklist.packettale.com review of 2026-11-26) — the aggregate's categories
    /// sit in their own group with a notice that points to the publisher's table of sources; each
    /// feed is a plain domain list on the publisher's own host, light, refreshed once a day (the
    /// publisher asks for no more than one poll every five minutes) and carries its upstream's
    /// licence and repository. Nothing the catalog already covers, no huge false-positive feed,
    /// and no IP feed or bundle is offered from it.
    #[test]
    fn flt_901_packettale_aggregate_presets() {
        let c = catalog();
        let g = c.groups.iter().find(|g| g.id == "packettale").unwrap();
        let note = g.note.as_deref().unwrap();
        assert!(
            note.contains("aggregate") && note.contains("mixed licences"),
            "{note}"
        );
        assert_eq!(
            g.note_url.as_deref(),
            Some("https://blocklist.packettale.com/sources.md")
        );
        let cats: Vec<&Category> = c
            .categories
            .iter()
            .filter(|x| x.group == "packettale")
            .collect();
        assert_eq!(
            ids(&cats, |x| x.id.as_str()),
            [
                "stalkerware",
                "typosquatting",
                "violence",
                "remote-access",
                "push-notifications"
            ]
        );
        for cat in cats {
            assert_eq!(cat.kind, CategoryKind::List, "{}", cat.id);
            assert!(cat.name.ends_with("(packettale)"), "{}", cat.name);
            assert!(cat.description.contains("blocklist.packettale.com"));
            assert!(cat.tier.is_empty() && cat.sources.len() == 1, "{}", cat.id);
            // Off by default: no preset (Basic) names it.
            assert!(
                c.presets.iter().all(|p| !p.categories.contains(&cat.id)),
                "{}",
                cat.id
            );
            let s = c.source(&cat.sources[0]).unwrap();
            assert_eq!(
                s.url,
                format!("https://blocklist.packettale.com/{}.txt", cat.id)
            );
            assert_eq!(s.format, Format::Domains);
            assert_eq!(s.weight, Weight::Light);
            assert_eq!(s.homepage, "https://blocklist.packettale.com/sources.md");
            assert!(s.upstream_repo.is_some(), "{}", s.id);
            assert!(!s.licence.contains("NC"), "{}: {}", s.id, s.licence);
            // Once a day: far above the publisher's five-minute floor.
            assert_eq!(c.refresh_secs(s), c.measured.heavy_refresh_secs);
            assert!(c.refresh_secs(s) >= 300);
            // The CC BY upstream's attribution line is shown.
            if s.licence.starts_with("CC-BY") {
                assert!(
                    s.attribution
                        .as_deref()
                        .is_some_and(|a| a.contains("AssoEchap"))
                );
            }
        }
        // The Push notifications list names its GPL-3.0 part and credits both upstreams.
        let push = c.source("packettale-push-notifications").unwrap();
        let a = push.attribution.as_deref().unwrap();
        for needle in ["GPL-3.0", "AdGuard Software Limited", "Ryan Brown"] {
            assert!(a.contains(needle), "attribution lacks {needle}");
        }
        // Left out of the aggregate's presets: what a direct source covers, NRD and DGA, the IP
        // feeds, the bundles, and cryptomining and cryptocurrency (design notes, section 3.3).
        for s in c
            .sources
            .iter()
            .filter(|s| s.url.contains("packettale.com"))
        {
            for banned in [
                "ads",
                "tracking",
                "malware",
                "phishing",
                "newly-registered",
                "dga",
                "protection",
                "optional",
                "all",
                "cryptomining",
                "cryptocurrency",
                "mixed",
            ] {
                assert!(
                    !s.url.contains(&format!("/{banned}")),
                    "{} is a feed the aggregate presets leave out",
                    s.id
                );
            }
            assert!(!s.url.contains(".ips"), "{}", s.id);
        }
        // The two rows the aggregate now fills are no longer "not available".
        assert!(
            !c.not_offered
                .iter()
                .any(|n| { n.name == "Violence and gore" || n.name == "Remote-access tools" })
        );
    }

    /// REQ: FLT-901 — the tiers are of a stated kind: gambling and the threat tiers are
    /// exclusive (one file), Adult's Extended is additive (it adds Bon-Appetit to the `HaGeZi` list).
    #[test]
    fn flt_901_tier_kinds() {
        let c = catalog();
        let k = |id: &str| c.category(id).unwrap().tier_kind;
        assert_eq!(k("gambling"), Some(TierKind::Exclusive));
        assert_eq!(k("malware"), Some(TierKind::Exclusive));
        assert_eq!(k("ads"), Some(TierKind::Exclusive));
        assert_eq!(k("adult"), Some(TierKind::Additive));
        let off = GroupContent {
            level: ContentLevel::Enhanced,
            categories: vec![SafeString::new("adult").unwrap()],
            ..GroupContent::default()
        };
        let plain: Vec<_> = selection(&off, AdsTier::Pro)
            .sources
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert_eq!(plain, ["hagezi-nsfw"]);
        let mut ext = off.clone();
        ext.tiers.insert("adult".into(), "extended".into());
        let both: Vec<_> = selection(&ext, AdsTier::Pro)
            .sources
            .iter()
            .map(|s| s.id.clone())
            .collect();
        assert_eq!(both, ["hagezi-nsfw", "bonappetit-porn"]);
        // Exclusive: the chosen size replaces the default one.
        let mut g = GroupContent {
            level: ContentLevel::Enhanced,
            categories: vec![SafeString::new("gambling").unwrap()],
            ..GroupContent::default()
        };
        let one = |g: &GroupContent| {
            selection(g, AdsTier::Pro)
                .sources
                .iter()
                .map(|s| s.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(one(&g), ["hagezi-gambling-medium"]);
        g.tiers.insert("gambling".into(), "extended".into());
        assert_eq!(one(&g), ["hagezi-gambling-full"]);
    }

    /// REQ: FLT-902 — Basic is the preset, Off selects nothing and keeps the selection,
    /// Enhanced uses the categories; ads is independent of the level.
    #[test]
    fn flt_902_levels_select_categories() {
        let named = |l: ContentLevel| GroupContent {
            level: l,
            categories: vec![SafeString::new("gambling").unwrap()],
            ..GroupContent::default()
        };
        let basic = selection(&named(ContentLevel::Basic), AdsTier::Pro);
        let b: Vec<&str> = basic.categories.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(b, ["adult", "malware", "phishing", "scam"]);
        assert!(!basic.sources.iter().any(|s| s.id.contains("gambling")));
        // The threat feed behind malware, phishing and scam is one source.
        assert_eq!(
            basic
                .sources
                .iter()
                .filter(|s| s.id == "hagezi-tif-mini")
                .count(),
            1
        );
        let off = named(ContentLevel::Off);
        assert_eq!(selection(&off, AdsTier::Pro).sources.len(), 0);
        assert_eq!(off.categories.len(), 1, "the selection is kept");
        let enh = selection(&named(ContentLevel::Enhanced), AdsTier::Pro);
        assert_eq!(enh.categories.len(), 1);
        let ads_only = GroupContent {
            ads: true,
            ..GroupContent::default()
        };
        let a = selection(&ads_only, AdsTier::Pro);
        assert_eq!(a.sources.len(), 1);
        assert_eq!(a.sources[0].id, "hagezi-ads-pro");
        assert_eq!(
            selection(&ads_only, AdsTier::Ultimate).sources[0].id,
            "hagezi-ads-ultimate"
        );
    }

    /// REQ: FLT-901 — the default Ad Block tier's URL is the one the bundles ship by hand, so
    /// it is adopted rather than downloaded twice.
    #[test]
    fn flt_901_ads_default_tier_is_the_bundles_hagezi_pro_url() {
        let s = catalog().source("hagezi-ads-pro").unwrap();
        assert_eq!(
            s.url,
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
        );
    }

    fn cfg(toml: &str) -> Config {
        crate::Loader::new()
            .toml_str("t", toml)
            .env(Vec::<(String, String)>::new())
            .load()
            .unwrap()
            .config
    }

    /// REQ: FLT-901 — a source two groups share is one list, and a group that selects nothing
    /// gets none (`expand` is empty when no group selects a category).
    #[test]
    fn flt_901_expand_makes_one_list_per_distinct_source() {
        let c = cfg(
            "[[group]]\nname = \"kids\"\ncontent = { level = \"basic\" }\n\
             [[group]]\nname = \"teens\"\ncontent = { level = \"enhanced\", categories = [\"malware\", \"social\"] }\n",
        );
        let e = expand(&c);
        let names: Vec<&str> = e.list.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(
            names
                .iter()
                .filter(|n| **n == "cat-hagezi-tif-mini")
                .count(),
            1,
            "{names:?}"
        );
        assert!(names.contains(&"cat-hagezi-nsfw"));
        assert!(names.contains(&"cat-hagezi-social"));
        let plain = cfg("[[group]]\nname = \"kids\"\n");
        assert_eq!(expand(&plain).list.len(), 0);
        let off = cfg(
            "[[group]]\nname = \"kids\"\ncontent = { level = \"off\", categories = [\"adult\"] }\n",
        );
        assert_eq!(expand(&off).list.len(), 0);
    }

    /// REQ: FLT-901 — heavy sources refresh at most daily; light ones every 8 hours.
    #[test]
    fn flt_901_heavy_refresh_not_under_24h() {
        let c = catalog();
        for s in &c.sources {
            let r = c.refresh_secs(s);
            if c.is_heavy(s) || s.cadence == Cadence::Low {
                assert!(r >= 86_400, "{}", s.id);
            } else {
                assert_eq!(r, 28_800, "{}", s.id);
            }
        }
        assert!(c.is_heavy(c.source("hagezi-nrd7").unwrap()));
        assert!(c.is_heavy(c.source("hagezi-tif-full").unwrap()));
        assert!(!c.is_heavy(c.source("hagezi-tif-mini").unwrap()));
        let e = expand(&cfg(
            "[[group]]\nname = \"g\"\ncontent = { level = \"enhanced\", categories = [\"nrd\"] }\n",
        ));
        assert_eq!(e.list[0].refresh_secs, Some(86_400));
    }

    /// REQ: FLT-901 — the budget counts distinct sources once, not the sum over categories.
    #[test]
    fn flt_901_budget_union_not_sum() {
        let c = catalog();
        let tif = c.source("hagezi-tif-mini").unwrap();
        let b = budget(&[tif, tif, tif], 1_000_000, None, 128 << 20);
        assert_eq!(b.entries, 189_474);
        assert_eq!(b.sources, ["hagezi-tif-mini"]);
        // Three categories sharing the feed select it once.
        let cfgc = cfg(
            "[[group]]\nname = \"a\"\ncontent = { level = \"enhanced\", categories = [\"malware\", \"phishing\", \"scam\"] }\n",
        );
        assert_eq!(used_sources(&cfgc).len(), 1);
    }

    const MIB: u64 = 1 << 20;

    fn sel(ids: &[&str]) -> Vec<&'static Source> {
        let content = GroupContent {
            level: ContentLevel::Enhanced,
            categories: ids.iter().map(|i| SafeString::new(*i).unwrap()).collect(),
            ..GroupContent::default()
        };
        selection(&content, AdsTier::Pro).sources
    }

    /// REQ: FLT-901 — heavy sources are marked: NRD 7 days and full TIF pass the default budget
    /// alone.
    #[test]
    fn flt_901_heavy_requires_confirm() {
        let nrd = budget(&sel(&["nrd"]), 1_000_000, None, 128 * MIB);
        assert_eq!(nrd.heavy, ["hagezi-nrd7"]);
        assert_eq!(nrd.over_budget_alone, ["hagezi-nrd7"]);
        assert!(nrd.over_budget);
        assert!(
            nrd.daily_download_bytes >= 40_000_000,
            "{}",
            nrd.daily_download_bytes
        );
        let basic = budget(&sel(&["adult", "malware"]), 1_000_000, None, 128 * MIB);
        assert!(basic.heavy.is_empty() && !basic.over_budget);
    }

    /// REQ: FLT-901 - on a 128 MiB node NRD 7 days is refused, with the reason, and so is Basic: it
    /// ran there at a peak of 71 MiB (`bench/categories_rss.py`, design 2.4), over the half of the
    /// node's memory the rule allows, and the estimate (about 85 MiB) is not below the measurement.
    /// It passes from 192 MiB. The merge budget scales to the node.
    #[test]
    fn flt_901_over_budget_refused_on_small_node() {
        let basic_sel = sel(&["adult", "malware", "phishing", "scam"]);
        let basic = budget(&basic_sel, 1_000_000, Some(128 * MIB), 128 * MIB);
        assert!(basic.refused, "{basic:?}");
        assert!(
            basic.needed_bytes >= 71 * MIB,
            "the estimate is not below the measured peak: {basic:?}"
        );
        assert_eq!(basic.merge_budget_bytes, 32 * MIB);
        let basic = budget(&basic_sel, 1_000_000, Some(192 * MIB), 128 * MIB);
        assert!(!basic.refused, "{basic:?}");
        let nrd = budget(&sel(&["nrd"]), 1_000_000, Some(128 * MIB), 128 * MIB);
        assert!(nrd.refused, "{nrd:?}");
        assert!(nrd.reasons[0].contains("128 MiB"), "{:?}", nrd.reasons);
    }

    /// REQ: FLT-901 - NRD 7 days is still refused on a 256 MiB node (measured peak 159 MiB, over the
    /// 128 MiB the rule allows) and allowed on a 512 MiB node with the entry-budget warning.
    #[test]
    fn flt_901_over_budget_allowed_with_warning_on_512_mib() {
        let nrd = budget(&sel(&["nrd"]), 1_000_000, Some(256 * MIB), 128 * MIB);
        assert!(nrd.refused, "{nrd:?}");
        assert_eq!(nrd.merge_budget_bytes, 64 * MIB);
        let nrd = budget(&sel(&["nrd"]), 1_000_000, Some(512 * MIB), 128 * MIB);
        assert!(!nrd.refused, "{nrd:?}");
        assert!(nrd.over_budget);
        assert_eq!(nrd.merge_budget_bytes, 128 * MIB);
        assert!(nrd.reasons[0].contains("entry budget"));
    }

    /// REQ: FLT-901 — the compile peak is the smaller of the source bytes times the factor and
    /// the node's merge budget.
    #[test]
    fn flt_901_compile_peak_estimate_scales_merge_budget() {
        let tif = catalog().source("hagezi-tif-mini").unwrap();
        let small = budget(&[tif], 1_000_000, None, 128 * MIB);
        let factor = catalog().measured.compile_peak_factor;
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let expect =
            (tif.bytes as f64 * factor) as u64 + catalog().measured.compile_peak_fixed_bytes;
        assert_eq!(small.compile_peak_bytes, expect);
        let tight = budget(&[tif], 1_000_000, Some(64 * MIB), 128 * MIB);
        assert_eq!(tight.merge_budget_bytes, 16 * MIB);
        assert!(tight.compile_peak_bytes <= 16 * MIB + catalog().measured.compile_peak_fixed_bytes);
        assert_eq!(
            budget(&[], 1_000_000, Some(128 * MIB), 128 * MIB).compile_peak_bytes,
            0
        );
    }

    /// REQ: FLT-901 — a list a file defines with a catalog source's URL provides that source:
    /// no second download, and the group names that list.
    #[test]
    fn flt_901_provider_list_is_not_downloaded_twice() {
        let c = cfg(
            "[[list]]\nname = \"hagezi-pro\"\nurl = \"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt\"\n\
             [[group]]\nname = \"default\"\ncontent = { ads = true }\n",
        );
        let e = expand(&c);
        assert_eq!(e.list.len(), 1, "{:?}", e.list);
        assert_eq!(e.list[0].name.as_str(), "hagezi-pro");
        assert_eq!(group_lists(&c, &c.group[0]), ["hagezi-pro"]);
        assert_eq!(
            normalize_url("HTTPS://Raw.GitHubUserContent.com/a/b"),
            "https://raw.githubusercontent.com/a/b"
        );
    }

    /// REQ: FLT-901 — a service category in `content.categories` and an unknown tier are
    /// problems; an unknown ID is reported by `selection`, never fatal.
    #[test]
    fn flt_901_content_problems_and_unknown_ids() {
        let content = GroupContent {
            level: ContentLevel::Enhanced,
            categories: vec![
                SafeString::new("ai").unwrap(),
                SafeString::new("no-such").unwrap(),
                SafeString::new("adult").unwrap(),
            ],
            tiers: BTreeMap::from([("gambling".to_owned(), "huge".to_owned())]),
            ads: false,
        };
        let p = content_problems(&content);
        assert_eq!(p.len(), 3, "{p:?}");
        let s = selection(&content, AdsTier::Pro);
        assert_eq!(s.unknown, ["ai", "no-such"]);
        assert_eq!(s.categories.len(), 1);
    }

    /// REQ: FLT-901 — the services behind a service category exist.
    #[test]
    fn flt_901_service_categories_name_real_services() {
        let c = catalog();
        let ai = c.category("ai").unwrap();
        let ids = c.service_ids(ai);
        assert!(
            ids.contains(&"chatgpt") && ids.contains(&"claude"),
            "{ids:?}"
        );
    }

    /// REQ: CLD-924 (ADR-1192 points 9 and 10) — a source without a decision is no catalog, and one with terms
    /// of its own, or that we promised not to pass on, cannot be marked as going.
    #[test]
    fn cld_924_every_source_says_whether_its_text_may_go() {
        let c = catalog();
        assert_eq!(c.problems(), Vec::<String>::new());
        let home: Vec<&str> = (c.sources.iter())
            .filter(|s| s.cloud_text == CloudText::No)
            .map(|s| s.id.as_str())
            .collect();
        for id in [
            "bonappetit-porn",
            "packettale-stalkerware",
            "packettale-push-notifications",
        ] {
            assert!(home.contains(&id), "{id}");
            let mut wrong = c.clone();
            let s = wrong.sources.iter_mut().find(|s| s.id == id).unwrap();
            s.cloud_text = CloudText::Yes;
            assert_eq!(wrong.problems().len(), 1, "{id}");
        }
        let mut row = serde_json::to_value(&c.sources[0]).unwrap();
        serde_json::from_value::<Source>(row.clone()).unwrap();
        row.as_object_mut().unwrap().remove("cloud_text");
        assert!(serde_json::from_value::<Source>(row).is_err(), "no default");
    }

    /// REQ: CLD-924 (ADR-1192 point 9) — a server reads every `%XX` of a path, so the form does too,
    /// once: a source that is barred later can have a character other than a letter in its address.
    #[test]
    fn cld_924_an_address_is_the_same_with_any_character_as_percent_xx() {
        let at = |path: &str| same_address(&format!("https://h.example/{path}"));
        assert_eq!(
            at("a%40b%2Bc%2c%28d%29%3De%3bf%21g%27h%24i%26j%20k/l.txt"),
            at("a@b+c,(d)=e;f!g'h$i&j k/l.txt")
        );
        assert_eq!(at("list%C3%A9.txt"), at("list\u{e9}.txt"));
        // Once, and not into a query or a fragment.
        assert_ne!(at("%2541"), at("a"));
        assert_ne!(at("a%3Fb"), at("a"));
        assert_ne!(at("a%23b"), at("a"));
    }
}
