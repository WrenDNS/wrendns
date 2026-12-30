// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-903, CLD-920 (T36.10d; ADR-1082, ADR-1085, ADR-1232) - the `[[certificate]]` table: which
//! certificates the cluster gets for its own names from Let's Encrypt, by DNS-01 through a DNS
//! provider. A table of its own rather than a switch on `[[location]]`, because operators and scoped
//! agents may write locations, and only an admin may make the node order a certificate and write to
//! a public zone.
//!
//! What is ordered is what the entry's `names` say and nothing else: they are the names that an admin
//! confirmed. For a location they are its wildcard and its base
//! ([`CertificateConfig::current_names`]); an operator may change the location's domain, and the
//! certificate then stays for the confirmed names until an admin confirms the new ones
//! ([`CertificateConfig::unconfirmed`]). Every certificate is in public logs for ever, so a device's
//! name is never ordered by itself.
//!
//! REQ: API-918, CLD-903 - the one entry [`COMPANIONS`] is the cluster's consent to order for approved
//! companions. It names nothing: what is ordered are the names that an admin allowed for each.

use std::collections::{BTreeMap, HashSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::dynamic_dns::{host_name_ok, inside, yes};
use crate::types::SafeString;
use crate::{Config, DnsProviderConfig};

/// The entry for the cluster's own names.
pub const CLUSTER: &str = "cluster";
/// REQ: API-918 - the reserved entry for approved companions' certificates. A location's slug has no
/// `_`, so no location and no listener can have it.
pub const COMPANIONS: &str = "_companions";
/// The last labels of a domain that no public authority issues for.
const PRIVATE_SUFFIXES: [&str; 8] = [
    "local",
    "lan",
    "home",
    "internal",
    "localhost",
    "test",
    "invalid",
    "example",
];
/// The most names of the cluster's certificate.
pub const MAX_NAMES: usize = 10;

/// A certificate that the cluster gets and renews by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CertificateConfig {
    /// A location's slug: the certificate is for `*.<slug>.<domain>` and `<slug>.<domain>`. Or
    /// `cluster`: it is for `names`. Or `_companions`: the consent to order certificates for
    /// approved companions, with no `names`, a provider that isn't `delegated`, and
    /// `staging = false`.
    pub name: SafeString,
    /// The names the certificate is ordered for. For `cluster`: 1 to 10, each inside the provider's
    /// zone; `*.` is allowed in front. For a location: exactly `*.<slug>.<domain>` and
    /// `<slug>.<domain>`, as an admin's confirmation of them. The API fills them in for a new entry
    /// that leaves them out, and a change that leaves them out keeps them; in a file nothing is
    /// ordered until they are there. When the location's domain
    /// changes later, the certificate stays for these until an admin confirms the new ones. Every
    /// name is public for ever, in the certificate transparency logs.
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
    /// Whether this is the entry [`COMPANIONS`]: it orders nothing by itself.
    #[must_use]
    pub fn is_companions(&self) -> bool {
        self.name.as_str() == COMPANIONS
    }

    /// The names the certificate is ordered for, lowercase and sorted: the ones an admin confirmed.
    /// Empty for a location whose names nobody confirmed yet: then nothing is ordered.
    #[must_use]
    pub fn order_names(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .names
            .iter()
            .map(|n| n.as_str().to_ascii_lowercase())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// The names that follow from the entry now, sorted: a location's wildcard and its base with the
    /// domain it has now (empty when the location or its domain is gone), or the cluster's own.
    #[must_use]
    pub fn current_names(&self, cfg: &Config) -> Vec<String> {
        if self.name.as_str() == CLUSTER {
            return self.order_names();
        }
        base_of(cfg, self.name.as_str())
            .map(|b| vec![format!("*.{b}"), b])
            .unwrap_or_default()
    }

    /// REQ: CLD-903 (ADR-1232 point 2) - the names the location has now, when they are not the ones an admin
    /// confirmed. They are ordered only after an admin confirms them.
    #[must_use]
    pub fn unconfirmed(&self, cfg: &Config) -> Option<Vec<String>> {
        let now = self.current_names(cfg);
        (!now.is_empty() && now != self.order_names()).then_some(now)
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

/// The entry [`COMPANIONS`], when the configuration has it.
#[must_use]
pub fn companions(cfg: &Config) -> Option<&CertificateConfig> {
    cfg.certificate.iter().find(|c| c.is_companions())
}

/// REQ: API-918 - whether a public authority can issue for names below `domain`: not for a single
/// label, `home.arpa`, or a name below a suffix that only a home has.
#[must_use]
pub fn public_domain(domain: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    d != "home.arpa"
        && !d.ends_with(".home.arpa")
        && d.rsplit_once('.')
            .is_some_and(|(_, last)| !PRIVATE_SUFFIXES.contains(&last))
}

/// REQ: API-918 - the DNS providers that can write the proof for `name`: those whose zone has it, but
/// for `delegated` ones. The entry [`COMPANIONS`] takes one of these.
#[must_use]
pub fn providers_for<'a>(cfg: &'a Config, name: &str) -> Vec<&'a DnsProviderConfig> {
    cfg.dns_provider
        .iter()
        .filter(|p| !p.is_delegated() && inside(name, p.zone.as_str()))
        .collect()
}

/// Whether a certificate for `names` (sorted) can be the one of the entry `entry`, whatever domain its
/// location has or had: two names below one domain for a location, 1 to 10 for the cluster.
#[must_use]
pub fn names_fit(entry: &str, names: &[String]) -> bool {
    if entry == CLUSTER {
        (1..=MAX_NAMES).contains(&names.len())
    } else {
        location_form(entry, names)
    }
}

/// Whether `names` (sorted) have the form of the location `slug`'s: its wildcard and its base.
fn location_form(slug: &str, names: &[String]) -> bool {
    matches!(names, [wild, base] if wild.strip_prefix("*.") == Some(base)
        && host_name_ok(base)
        && base.strip_prefix(slug).is_some_and(|d| d.starts_with('.')))
}

/// `<slug>.<domain>` of a location.
fn base_of(cfg: &Config, slug: &str) -> Option<String> {
    let l = cfg.location.iter().find(|l| l.slug.as_str() == slug)?;
    Some(format!("{slug}.{}", l.parent_domain(cfg)?).to_ascii_lowercase())
}

/// REQ: API-918 - what only the entry [`COMPANIONS`] has to keep.
fn companion_problems(c: &CertificateConfig, at: &str, err: &mut impl FnMut(String, String)) {
    if !c.names.is_empty() {
        err(
            format!("{at}.names"),
            format!("leave `names` out of `{COMPANIONS}`: an admin allows each companion's name"),
        );
    }
    // The table's default is the staging service, and there are no test certificates for companions.
    if c.staging {
        err(
            format!("{at}.staging"),
            format!(
                "write `staging = false` in `{COMPANIONS}`: companions get trusted certificates only"
            ),
        );
    }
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
        let companions = c.is_companions();
        if companions {
            companion_problems(c, &at, &mut err);
        } else if cluster {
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
            if !c.names.is_empty() && !location_form(name, &c.order_names()) {
                err(
                    format!("{at}.names"),
                    format!(
                        "a location's certificate is for its two names only: `*.{name}.<domain>` and `{name}.<domain>`"
                    ),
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
            Some(p) if p.is_delegated() && (cluster || companions) => err(
                format!("{at}.provider"),
                "a `delegated` provider is for a location's certificate only".into(),
            ),
            Some(p) => {
                let mut names = c.order_names();
                if names.is_empty() {
                    names = c.current_names(cfg);
                }
                for n in names {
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
        let Some(name) = &l.certificate else {
            continue;
        };
        let at = format!("listen[{i}].certificate");
        // It is the name of a file of the node too.
        if name.as_str() != CLUSTER && !crate::location::slug_ok(name) {
            err(
                at.clone(),
                format!("a location's slug, or `{CLUSTER}`: the name of a [[certificate]] entry"),
            );
        }
        if !l.proto.needs_tls() {
            err(at, "only for dot, doh, doh3 and doq listeners".into());
        } else if l.tls.is_some() {
            err(at, "set `tls` or `certificate`, not both".into());
        }
    }
    out
}

/// The entries whose location has other names than an admin confirmed (REQ: CLD-903, ADR-1232 point 2: a
/// change of the location is not refused for it), and the listeners that name a certificate no entry
/// has: they serve what is stored until it ends, and wait when nothing is. Warnings only, since the
/// listeners are a node's own and the table is the cluster's.
pub fn warnings(cfg: &Config) -> Vec<String> {
    let mut out: Vec<String> = (cfg.certificate.iter())
        .filter_map(|c| {
            let now = c.unconfirmed(cfg)?.join(", ");
            let have = c.order_names().join(", ");
            Some(if have.is_empty() {
                format!("the certificate `{}` is not ordered until an admin confirms its names: set names to {now}", c.name)
            } else {
                format!("the certificate `{}` stays for {have}: the location's names are {now} now, and they are not ordered until an admin confirms them", c.name)
            })
        })
        .collect();
    let mut missing: BTreeMap<&str, usize> = BTreeMap::new();
    for l in &cfg.listen {
        if let Some(c) = &l.certificate
            && !cfg.certificate.iter().any(|e| e.name == *c)
        {
            *missing.entry(c.as_str()).or_default() += 1;
        }
    }
    out.extend(missing.into_iter().map(|(c, n)| {
        format!("{n} listener(s) use the certificate `{c}`, which no [[certificate]] entry has: it is not renewed")
    }));
    out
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
            e.current_names(&c),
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
            c.certificate[0].order_names(),
            ["*.dns.example.net", "dns.example.net"]
        );
        assert_eq!(c.certificate[0].unconfirmed(&c), None);
    }

    /// REQ: CLD-903 (ADR-1232 point 2) - a location's names are ordered only as an admin confirmed them. A
    /// change of its domain, or of `[local] device_domain`, is a warning and changes no order.
    #[test]
    fn cld_903_a_locations_names_wait_for_an_admins_confirmation() {
        let c = load(&entry("home", "main", "")).unwrap();
        let now = vec!["*.home.example.net".to_owned(), "home.example.net".into()];
        assert_eq!(c.certificate[0].order_names(), Vec::<String>::new());
        assert_eq!(c.certificate[0].unconfirmed(&c), Some(now.clone()));
        assert!(warnings(&c)[0].contains("not ordered until"));

        let pin = "names = [\"home.example.net\", \"*.home.example.net\"]";
        let mut c = load(&entry("home", "main", pin)).unwrap();
        assert_eq!(c.certificate[0].order_names(), now);
        assert_eq!(c.certificate[0].unconfirmed(&c), None);
        assert_eq!(warnings(&c), Vec::<String>::new());
        // Even a domain outside the provider's zone is not refused.
        c.location[0].domain = Some(SafeString::new("example.org").unwrap());
        assert_eq!(c.certificate[0].order_names(), now);
        assert_eq!(
            c.certificate[0].unconfirmed(&c).unwrap(),
            ["*.home.example.org", "home.example.org"]
        );
        assert_eq!(problems(&c), []);
        assert!(warnings(&c)[0].contains("stays for *.home.example.net"));
        c.location[0].domain = None;
        c.local.device_domain = Some(SafeString::new("example.com").unwrap());
        assert_eq!(c.certificate[0].order_names(), now);
        assert!(c.certificate[0].unconfirmed(&c).is_some());
    }

    /// REQ: API-918, CLD-903 - the companions' entry: no names, `staging = false` written, no
    /// `delegated` provider; and a location called `companions` is a location like any other.
    #[test]
    fn api_918_the_companions_entry() {
        let c = load(&entry("_companions", "main", "staging = false")).unwrap();
        let e = companions(&c).unwrap();
        assert!(e.is_companions() && e.enabled);
        assert_eq!(e.current_names(&c), Vec::<String>::new());
        assert_eq!(e.unconfirmed(&c), None);
        assert_eq!(warnings(&c), Vec::<String>::new());

        let listener = "[[listen]]\nproto = \"dot\"\naddr = \"127.0.0.1:8853\"\nrequire_client_id = false\ncertificate = \"_companions\"\n";
        for (e, field, says) in [
            (
                entry("_companions", "main", ""),
                "certificate[0].staging",
                "write `staging = false`",
            ),
            (
                entry(
                    "_companions",
                    "main",
                    "staging = false\nnames = [\"a.example.net\"]",
                ),
                "certificate[0].names",
                "leave `names` out",
            ),
            (
                entry("_companions", "byhand", "staging = false"),
                "certificate[0].provider",
                "location's certificate only",
            ),
            (
                listener.to_owned(),
                "listen[0].certificate",
                "a location's slug",
            ),
        ] {
            let err = load(&e).expect_err(&e);
            assert!(err.contains(field) && err.contains(says), "{e}: {err}");
        }

        let named = "[[location]]\nslug = \"companions\"\ndomain = \"example.net\"\nnetworks = [\"203.0.113.0/24\"]\n";
        let c = load(&format!("{named}{}", entry("companions", "main", ""))).unwrap();
        assert!(companions(&c).is_none());
        assert_eq!(
            c.certificate[0].current_names(&c),
            ["*.companions.example.net", "companions.example.net"]
        );
    }

    /// REQ: API-918 - which home domains can have certificates, and which providers can prove a name.
    #[test]
    fn api_918_public_domains_and_providers() {
        for d in [
            "example.net",
            "home.example.net",
            "a.co.uk",
            "lan.example.org",
        ] {
            assert!(public_domain(d), "{d}");
        }
        for d in [
            "lan",
            "home",
            "",
            "home.arpa",
            "a.home.arpa",
            "x.local",
            "x.lan",
            "my.home",
            "x.internal",
            "x.localhost",
            "x.test",
            "x.invalid",
            "x.example",
            "X.LAN.",
        ] {
            assert!(!public_domain(d), "{d}");
        }
        let c = load("").unwrap();
        let of = |n: &str| -> Vec<String> {
            providers_for(&c, n)
                .iter()
                .map(|p| p.name.to_string())
                .collect()
        };
        assert_eq!(of("films.home.example.net"), ["main"]);
        assert!(
            of("films.example.org").is_empty(),
            "a delegated one doesn't count"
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
                "two names only",
            ),
            (
                entry(
                    "home",
                    "main",
                    "names = [\"*.lab.example.net\", \"lab.example.net\"]",
                ),
                "certificate[0].names",
                "two names only",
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
                listener("certificate = \"../home\""),
                "listen[0].certificate",
                "a location's slug",
            ),
            (
                listener("certificate = \"Home\""),
                "listen[0].certificate",
                "a location's slug",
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
