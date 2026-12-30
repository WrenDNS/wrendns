// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLD-920 (T36.10d; ADR-1082, ADR-1085, ADR-1232) - the `[[certificate]]` table: which
//! certificates the cluster gets for its own names from Let's Encrypt, by DNS-01 through a DNS
//! provider. A table of its own rather than a switch on `[[location]]`, because operators and scoped
//! agents may write locations, and only an admin may make the node order a certificate and write to
//! a public zone.
//!
//! The names are built here ([`CertificateConfig::order_names`]) and nowhere else: a location's
//! wildcard and its base, or the names an admin wrote for the cluster. A device's name is never
//! ordered, because every certificate is in public logs for ever.

use std::collections::{BTreeMap, HashSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Config;
use crate::dynamic_dns::{host_name_ok, inside, yes};
use crate::types::SafeString;

/// The entry for the cluster's own names; any other entry is a location's slug.
pub const CLUSTER: &str = "cluster";
/// The most names of the cluster's certificate.
pub const MAX_NAMES: usize = 10;

/// A certificate that the cluster gets and renews by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    /// A location's slug: the certificate is for `*.<slug>.<domain>` and `<slug>.<domain>`. Or
    /// `cluster`: it is for `names`.
    pub name: SafeString,
    /// Only for `cluster`: its names (1 to 10), each inside the provider's zone; `*.` is allowed in
    /// front. Every name is public for ever, in the certificate transparency logs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<SafeString>,
    /// The `[[dns_provider]]` that writes the proof (`_acme-challenge` TXT records). For a location it
    /// may be a `delegated` one.
    pub provider: SafeString,
    /// You agree to the Let's Encrypt subscriber agreement. Nothing is ordered without it.
    pub agree_terms: bool,
    /// Off: nothing is ordered or renewed. The certificate in use stays in use until it ends.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Use Let's Encrypt's staging service, whose certificates no browser or phone trusts: for a first
    /// try, which it does not limit much. On by default; turn it off when the first try worked.
    #[serde(default = "yes")]
    pub staging: bool,
}

/// One name to prove: where its TXT record goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The entry whose zone and credential the record is written with (the validation provider of a
    /// delegated one).
    pub provider: String,
    pub zone: String,
    /// The record's full name.
    pub record: String,
}

impl CertificateConfig {
    /// The names the certificate is ordered for, lowercase and sorted: empty when the location is gone.
    #[must_use]
    pub fn order_names(&self, cfg: &Config) -> Vec<String> {
        let mut out: Vec<String> = if self.name.as_str() == CLUSTER {
            self.names
                .iter()
                .map(|n| n.as_str().to_ascii_lowercase())
                .collect()
        } else {
            base_of(cfg, self.name.as_str())
                .map(|b| vec![format!("*.{b}"), b])
                .unwrap_or_default()
        };
        out.sort();
        out.dedup();
        out
    }

    /// Where the proof for `domain` (a name without `*.`) is written.
    #[must_use]
    pub fn challenge(&self, cfg: &Config, domain: &str) -> Option<Challenge> {
        let p = cfg.dns_provider.iter().find(|p| p.name == self.provider)?;
        if !p.is_delegated() {
            return Some(Challenge {
                provider: p.name.to_string(),
                zone: p.zone.to_string(),
                record: format!("_acme-challenge.{domain}"),
            });
        }
        let to = p.validation_provider(&cfg.dns_provider)?;
        Some(Challenge {
            provider: to.name.to_string(),
            zone: to.zone.to_string(),
            record: crate::challenge_target(self.name.as_str(), to.zone.as_str()),
        })
    }
}

/// `<slug>.<domain>` of a location.
fn base_of(cfg: &Config, slug: &str) -> Option<String> {
    let l = cfg.location.iter().find(|l| l.slug.as_str() == slug)?;
    Some(format!("{slug}.{}", l.parent_domain(cfg)?).to_ascii_lowercase())
}

/// Every problem in the `[[certificate]]` table and in the listeners that name one, as `(path,
/// message)` pairs.
pub fn problems(cfg: &Config) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut err = |p: String, m: String| out.push((p, m));
    let mut seen: HashSet<&str> = HashSet::new();
    for (i, c) in cfg.certificate.iter().enumerate() {
        let at = format!("certificate[{i}]");
        let name = c.name.as_str();
        if !seen.insert(name) {
            err(format!("{at}.name"), format!("`{name}` is used twice"));
        }
        let cluster = name == CLUSTER;
        if cluster {
            if c.names.is_empty() || c.names.len() > MAX_NAMES {
                err(
                    format!("{at}.names"),
                    format!("1 to {MAX_NAMES} names for the cluster's certificate"),
                );
            }
            for (j, n) in c.names.iter().enumerate() {
                if !host_name_ok(n.strip_prefix("*.").unwrap_or(n.as_str())) {
                    err(
                        format!("{at}.names[{j}]"),
                        "a full name such as dns.example.net: lowercase letters, digits and hyphens, no trailing dot, with `*.` in front for a wildcard".into(),
                    );
                }
            }
        } else {
            if !c.names.is_empty() {
                err(
                    format!("{at}.names"),
                    "only for the entry `cluster`: a location's names follow from its slug and domain"
                        .into(),
                );
            }
            if base_of(cfg, name).is_none() {
                err(
                    format!("{at}.name"),
                    format!("no location has the slug `{name}` and a domain (or use `{CLUSTER}`)"),
                );
            }
        }
        if !c.agree_terms {
            err(
                format!("{at}.agree_terms"),
                "agree to the Let's Encrypt subscriber agreement (true), or remove the entry"
                    .into(),
            );
        }
        match cfg.dns_provider.iter().find(|p| p.name == c.provider) {
            None => err(
                format!("{at}.provider"),
                format!("no DNS provider is named `{}`", c.provider),
            ),
            Some(p) if p.is_delegated() && cluster => err(
                format!("{at}.provider"),
                "a `delegated` provider is for a location's certificate only".into(),
            ),
            Some(p) => {
                for n in c.order_names(cfg) {
                    let base = n.strip_prefix("*.").unwrap_or(&n);
                    if !inside(base, p.zone.as_str()) {
                        err(
                            format!("{at}.provider"),
                            format!("`{n}` is outside the zone `{}` of `{}`", p.zone, p.name),
                        );
                        break;
                    }
                }
            }
        }
    }
    for (i, l) in cfg.listen.iter().enumerate() {
        if l.certificate.is_none() {
            continue;
        }
        let at = format!("listen[{i}].certificate");
        if !l.proto.needs_tls() {
            err(at, "only for dot, doh, doh3 and doq listeners".into());
        } else if l.tls.is_some() {
            err(at, "set `tls` or `certificate`, not both".into());
        }
    }
    out
}

/// The listeners that name a certificate no entry has: they serve what is stored until it ends, and
/// wait when nothing is. A warning only, since the listeners are a node's own and the table is the
/// cluster's.
pub fn warnings(cfg: &Config) -> Vec<String> {
    let mut missing: BTreeMap<&str, usize> = BTreeMap::new();
    for l in &cfg.listen {
        if let Some(c) = &l.certificate
            && !cfg.certificate.iter().any(|e| e.name == *c)
        {
            *missing.entry(c.as_str()).or_default() += 1;
        }
    }
    missing
        .into_iter()
        .map(|(c, n)| {
            format!("{n} listener(s) use the certificate `{c}`, which no [[certificate]] entry has: it is not renewed")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[[location]]
slug = "home"
domain = "example.net"
networks = ["192.0.2.0/24"]
[[location]]
slug = "lab"
domain = "example.org"
networks = ["198.51.100.0/24"]
[[dns_provider]]
name = "main"
kind = "cloudflare"
zone = "example.net"
credential_ref = "cf"
[[dns_provider]]
name = "byhand"
kind = "delegated"
zone = "example.org"
delegated_to = "main"
"#;

    fn load(entry: &str) -> Result<Config, String> {
        crate::Loader::new()
            .toml_str("t.toml", format!("{BASE}\n{entry}"))
            .env(Vec::<(String, String)>::new())
            .load()
            .map(|l| l.config)
            .map_err(|e| format!("{e:?}"))
    }

    fn entry(name: &str, provider: &str, more: &str) -> String {
        format!(
            "[[certificate]]\nname = \"{name}\"\nprovider = \"{provider}\"\nagree_terms = true\n{more}\n"
        )
    }

    /// REQ: CLD-903 - off by default; staging first; and a location's certificate is for its wildcard and
    /// its base only, the proof in the provider's zone or, delegated, in the validation zone.
    #[test]
    fn cld_903_the_names_and_the_defaults() {
        assert!(load("").unwrap().certificate.is_empty(), "off by default");
        let c = load(&entry("home", "main", "")).unwrap();
        let e = &c.certificate[0];
        assert!(e.staging && e.enabled);
        assert_eq!(
            e.order_names(&c),
            ["*.home.example.net", "home.example.net"]
        );
        assert_eq!(
            e.challenge(&c, "home.example.net").unwrap(),
            Challenge {
                provider: "main".into(),
                zone: "example.net".into(),
                record: "_acme-challenge.home.example.net".into()
            }
        );
        let c = load(&entry("lab", "byhand", "")).unwrap();
        let ch = c.certificate[0].challenge(&c, "lab.example.org").unwrap();
        assert_eq!(
            (ch.provider.as_str(), ch.record.as_str()),
            ("main", "lab.example.net")
        );
        let c = load(&entry(
            "cluster",
            "main",
            "names = [\"dns.example.net\", \"*.dns.example.net\"]",
        ))
        .unwrap();
        assert_eq!(
            c.certificate[0].order_names(&c),
            ["*.dns.example.net", "dns.example.net"]
        );
    }

    #[test]
    fn cld_903_each_refused_entry_names_the_field() {
        let listener = |more: &str| {
            format!(
                "[[listen]]\nproto = \"dot\"\naddr = \"127.0.0.1:8853\"\nrequire_client_id = false\n{more}\n"
            )
        };
        for (e, field, says) in [
            (
                entry("away", "main", ""),
                "certificate[0].name",
                "no location",
            ),
            (
                entry("home", "main", "names = [\"nas.home.example.net\"]"),
                "certificate[0].names",
                "only for the entry `cluster`",
            ),
            (
                entry("cluster", "main", ""),
                "certificate[0].names",
                "1 to 10",
            ),
            (
                entry("cluster", "main", "names = [\"*.*.example.net\"]"),
                "certificate[0].names[0]",
                "full name",
            ),
            (
                entry("cluster", "main", "names = [\"dns.example.org\"]"),
                "certificate[0].provider",
                "outside the zone",
            ),
            (
                entry("cluster", "byhand", "names = [\"dns.example.org\"]"),
                "certificate[0].provider",
                "location's certificate only",
            ),
            (
                entry("lab", "main", ""),
                "certificate[0].provider",
                "outside",
            ),
            (
                entry("home", "none", ""),
                "certificate[0].provider",
                "no DNS provider",
            ),
            (
                entry("home", "main", "").replace("= true", "= false"),
                "certificate[0].agree_terms",
                "subscriber agreement",
            ),
            (
                format!("{}{}", entry("home", "main", ""), entry("home", "main", "")),
                "certificate[1].name",
                "used twice",
            ),
            (
                listener("certificate = \"home\"").replace("dot", "tcp"),
                "listen[0].certificate",
                "only for dot",
            ),
            (
                listener("certificate = \"home\"\ntls = { cert = \"/a\", key = \"/b\" }"),
                "listen[0].certificate",
                "not both",
            ),
        ] {
            let err = load(&e).expect_err(&e);
            assert!(err.contains(field) && err.contains(says), "{e}: {err}");
        }
        let c = load(&listener("certificate = \"home\"")).unwrap();
        assert_eq!(warnings(&c).len(), 1, "no entry renews it");
    }
}
