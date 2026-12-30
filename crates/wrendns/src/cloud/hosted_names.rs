// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-927 (T36.7a; ADR-1180 points 8 and 9; ADR-1050 point 2) — the names of this node's DNS site
//! answered at home: `<slug>-dns.<suffix>` and every name below it get the home address, so that a phone
//! reaches the node itself with the same setting as away.
//!
//! REQ: CLD-931 (ADR-1185 point 8) — the two names of the web UI are answered the same way, on a node that
//! passes the UI on behind a DoH listener on port 443: `<slug>.<suffix>` with the home address, and this node's
//! own label with its own address. Another member's label and every other name keep the public answer.
//!
//! The query path asks [`HostedNames::answer`] before the block lists. Without a site that is one relaxed
//! load and one branch. What it answers is built off the query path every few seconds ([`run`]) from the
//! certificate file, the configuration and this host's interfaces.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use tokio::sync::watch;
use tracing::info;
use wrendns_config::{Cidr, Config, ListenProto, Listener};
use wrendns_net::IfAddr;
use wrendns_proto::{EdnsOut, NameBuf, Query, ResponseBuilder, rcode, rtype};

use super::hosted_cert::{HostedFiles, Kind};
use crate::pipeline::Pipeline;

const TTL: u32 = 60;
/// How often the site and the addresses are read again.
const REFRESH: Duration = Duration::from_secs(10);

/// An address that a phone can reach this node at, and the network it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Own {
    iface: String,
    net: Cidr,
}

/// Which names a [`Site`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Names {
    /// The name that all members share.
    main: NameBuf,
    /// The web UI's site: this node's own name, and nothing else beside `main`. `None`: the DNS site, `main` and
    /// every name below it.
    ui: Option<NameBuf>,
}

/// What is answered, and to whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Site {
    names: Names,
    /// The cluster's setting. With it a family that it leaves out has no data.
    fixed: Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)>,
    own: Vec<Own>,
    /// The networks of this node's own interfaces and `[cloud] lan_networks`.
    home: Vec<Cidr>,
}

impl Site {
    /// The site `name` for a node with this configuration and these interfaces. `None`: nothing can be
    /// answered, because no DoT or DoH listener can be reached, or no address is known. `contained`: the
    /// node runs in a container, where an address of a bridge network is one that no phone reaches.
    fn build(name: &str, cfg: &Config, ifaces: &[IfAddr], contained: bool) -> Option<Self> {
        let names = Names {
            main: NameBuf::from_presentation(name).ok()?,
            ui: None,
        };
        let phones = |p: ListenProto| matches!(p, ListenProto::Dot | ListenProto::Doh);
        let listens = cfg.listen.iter().filter(|l| phones(l.proto));
        let listens: Vec<_> = listens.collect();
        Self::of(names, &listens, cfg, ifaces, contained)
    }

    /// REQ: CLD-931 — the same for the web UI, whose site is this node's own name `<label>.<slug>.<suffix>`,
    /// where one of `listens` serves it. `cut_off`: see [`ui_networks`].
    fn build_ui(
        own: &str,
        listens: &[&Listener],
        cfg: &Config,
        ifaces: &[IfAddr],
        contained: bool,
        cut_off: bool,
    ) -> Option<Self> {
        let names = Names {
            main: NameBuf::from_presentation(Kind::Ui.main(own)).ok()?,
            ui: Some(NameBuf::from_presentation(own).ok()?),
        };
        let site = Self::of(names, listens, cfg, ifaces, contained)?;
        // As who is let in there.
        let home = ui_networks(cfg, ifaces, cut_off);
        Some(Self { home, ..site })
    }

    fn of(
        names: Names,
        listens: &[&Listener],
        cfg: &Config,
        ifaces: &[IfAddr],
        contained: bool,
    ) -> Option<Self> {
        if !listens.iter().any(|l| !l.addr.ip().is_loopback()) {
            return None;
        }
        let usable: Vec<&IfAddr> = ifaces.iter().filter(|a| a.up && routable(a.ip)).collect();
        let own: Vec<Own> = usable
            .iter()
            .filter(|a| !of_containers(a, contained))
            // On its usual port and at this address, or a phone that is sent here finds nothing.
            .filter(|a| {
                listens.iter().any(|l| {
                    let port = if l.proto == ListenProto::Dot {
                        853
                    } else {
                        443
                    };
                    let at = l.addr.ip();
                    l.addr.port() == port
                        && (at == a.ip || (at.is_unspecified() && (at.is_ipv6() || a.ip.is_ipv4())))
                })
            })
            .map(|a| Own {
                iface: a.iface.clone(),
                net: net_of(a),
            })
            .collect();
        let set: Vec<IpAddr> = (cfg.cloud.home_addresses.iter())
            .filter_map(|a| a.trim().parse().ok())
            .collect();
        let fixed = (!set.is_empty()).then(|| {
            let v4 = set.iter().find_map(|a| match a {
                IpAddr::V4(a) => Some(*a),
                IpAddr::V6(_) => None,
            });
            let v6 = set.iter().find_map(|a| match a {
                IpAddr::V6(a) => Some(*a),
                IpAddr::V4(_) => None,
            });
            (v4, v6)
        });
        if fixed.is_none() && own.is_empty() {
            return None;
        }
        let home = home_networks(cfg, ifaces, |_| true);
        Some(Self {
            names,
            fixed,
            own,
            home,
        })
    }

    /// The home addresses for the client `peer`; `None`: it gets no local answer. Without the setting only
    /// a client on one of this node's networks does, with the addresses of that same interface: for any
    /// other this node cannot know which of its addresses it reaches, and the public answer works.
    fn addresses(
        &self,
        name: &NameBuf,
        peer: IpAddr,
        gated: bool,
    ) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
        let Names { main, ui } = &self.names;
        let shared = if ui.is_some() {
            name == main
        } else {
            name.is_subdomain_of(main)
        };
        let mine = shared || ui.as_ref() == Some(name);
        // The UI lets nobody else in, so nobody else is sent there.
        if !mine || (gated || ui.is_some()) && !self.home.iter().any(|n| n.contains(peer)) {
            return None;
        }
        // The home address can be another member's at the moment, and a node's own name is only its own.
        if shared && self.fixed.is_some() {
            return self.fixed;
        }
        let near = self.own.iter().find(|o| o.net.contains(peer))?;
        let same = |v4: bool| {
            // In the client's own network first: an interface can have more than one.
            let on = |o: &&Own| o.iface == near.iface && o.net.addr.is_ipv4() == v4;
            let mut all = self.own.iter().filter(on);
            all.clone()
                .find(|o| o.net.contains(peer))
                .or_else(|| all.next())
                .map(|o| o.net.addr)
        };
        let v4 = same(true).and_then(|a| match a {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(_) => None,
        });
        let v6 = same(false).and_then(|a| match a {
            IpAddr::V6(a) => Some(a),
            IpAddr::V4(_) => None,
        });
        Some((v4, v6))
    }

    fn answer(
        &self,
        q: &Query<'_>,
        peer: IpAddr,
        gated: bool,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        let (v4, v6) = self.addresses(&q.qname, peer, gated)?;
        let mut b = ResponseBuilder::new(q, out, rcode::NOERROR).ok()?;
        b.authoritative(true);
        match (q.qtype, v4, v6) {
            (rtype::A, Some(a), _) => b.answer_a(TTL, a).ok()?,
            (rtype::AAAA, _, Some(a)) => b.answer_aaaa(TTL, a).ok()?,
            // HTTPS and SVCB too: the public ones would send the phone to the edge.
            _ => b.authority_soa(TTL).ok()?,
        };
        b.finish(edns).ok()
    }

    fn covers_at(&self, name: &NameBuf, peer: IpAddr, gated: bool) -> bool {
        self.addresses(name, peer, gated).is_some()
    }

    /// REQ: UI-001 — whether `client` gets a local answer for `name`, for the explanation of a query. The
    /// listener is not known there, so an ungated one is assumed.
    pub(crate) fn covers(&self, name: &NameBuf, client: IpAddr) -> bool {
        self.addresses(name, client, false).is_some()
    }
}

/// What this node answers at home: its DNS site, and the names of its web UI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Sites {
    pub(crate) dns: Option<Site>,
    pub(crate) ui: Option<Site>,
}

impl Sites {
    fn each(&self) -> impl Iterator<Item = &Site> {
        [&self.dns, &self.ui].into_iter().flatten()
    }

    /// As [`Site::covers`].
    pub(crate) fn covers(&self, name: &NameBuf, client: IpAddr) -> bool {
        self.each().any(|s| s.covers(name, client))
    }
}

fn net_of(a: &IfAddr) -> Cidr {
    Cidr {
        addr: a.ip,
        prefix: a.prefix,
    }
}

/// The networks whose clients are at home: those of this node's own interfaces that `own` takes, and `[cloud]
/// lan_networks`.
fn home_networks(cfg: &Config, ifaces: &[IfAddr], own: impl Fn(&IfAddr) -> bool) -> Vec<Cidr> {
    let up = ifaces.iter().filter(|a| a.up && routable(a.ip) && own(a));
    let lans = cfg.cloud.lan_networks.iter();
    up.map(net_of)
        .chain(lans.filter_map(|n| Cidr::parse(n).ok()))
        .collect()
}

/// REQ: CLD-931 (ADR-1185 point 5) — the networks whose clients may open the web UI at home. Not a container's or
/// a pod's: where a published port hides the client's address, everybody comes from the bridge. `cut_off`: the
/// node is in one with its own network, and only `[cloud] lan_networks` counts.
fn ui_networks(cfg: &Config, ifaces: &[IfAddr], cut_off: bool) -> Vec<Cidr> {
    home_networks(cfg, ifaces, |a| !cut_off && !of_containers(a, false))
}

/// Whether `a` is an address among containers or pods and not in the home. `contained`: this node runs in one.
pub(crate) fn of_containers(a: &IfAddr, contained: bool) -> bool {
    crate::discovery::sources::is_container_or_overlay(&a.iface)
        || match a.ip {
            IpAddr::V4(ip) => {
                let bridge = ip.octets()[0] == 172 && ip.octets()[1] & 0xf0 == 16;
                in_container_range(a.ip) || contained && bridge
            }
            IpAddr::V6(_) => false,
        }
}

/// Whether `ip` is in a usual container or cluster network (ADR-907): a pod or a bridge, not the home.
fn in_container_range(ip: IpAddr) -> bool {
    wrendns_config::discovery::OVERLAP_WARNINGS
        .iter()
        .any(|(net, _)| Cidr::parse(net).is_ok_and(|n| n.contains(ip)))
}

fn routable(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(a) => !a.is_link_local(),
            IpAddr::V6(a) => a.segments()[0] & 0xffc0 != 0xfe80,
        }
}

/// The site that the query path answers, if there is one.
#[derive(Debug, Default)]
pub(crate) struct HostedNames {
    on: AtomicBool,
    sites: ArcSwapOption<Sites>,
}

impl HostedNames {
    /// The local answer for `q`, or `None` when it is not for the site or not for this client.
    #[inline]
    pub(crate) fn answer(
        &self,
        q: &Query<'_>,
        peer: IpAddr,
        gated: bool,
        out: &mut [u8],
        edns: impl FnOnce() -> Option<EdnsOut<'static>>,
    ) -> Option<usize> {
        if !self.on.load(Ordering::Relaxed) {
            return None;
        }
        self.answer_on(q, peer, gated, out, edns())
    }

    #[cold]
    #[inline(never)]
    fn answer_on(
        &self,
        q: &Query<'_>,
        peer: IpAddr,
        gated: bool,
        out: &mut [u8],
        edns: Option<EdnsOut<'_>>,
    ) -> Option<usize> {
        let sites = self.sites.load();
        let sites = sites.as_ref()?;
        let mine = sites.each().find(|s| s.covers_at(&q.qname, peer, gated))?;
        mine.answer(q, peer, gated, out, edns)
    }

    pub(crate) fn sites(&self) -> Option<Arc<Sites>> {
        self.sites.load_full()
    }

    /// Returns whether it changed.
    pub(crate) fn set(&self, sites: Sites) -> bool {
        let sites = (sites != Sites::default()).then_some(sites);
        if self.sites.load().as_deref() == sites.as_ref() {
            return false;
        }
        let on = sites.is_some();
        self.sites.store(sites.map(Arc::new));
        self.on.store(on, Ordering::Relaxed);
        true
    }
}

/// The sites for `cfg` now, from the certificate files below its data directory, and the home's networks: a node
/// has a site once it has had a certificate, and as long as it serves it, also after its end while the node is
/// linked.
fn current(cfg: &Config) -> (Sites, Vec<Cidr>) {
    let dir = std::path::Path::new(cfg.node.data_dir.as_str());
    let [dns, ui] = HostedFiles::both(dir).map(|f| f.site_in_use());
    let ifaces = wrendns_net::local_addrs().unwrap_or_default();
    let contained = crate::own_networks::has_marker();
    let cut_off = crate::own_networks::is_cut_off();
    let sites = Sites {
        dns: dns.and_then(|n| Site::build(&n, cfg, &ifaces, contained)),
        ui: ui.and_then(|n| {
            let listens = super::ui_at_home::listeners(cfg);
            Site::build_ui(&n, &listens, cfg, &ifaces, contained, cut_off)
        }),
    };
    (sites, ui_networks(cfg, &ifaces, cut_off))
}

/// Keeps the answers up to date until `stop`: a first certificate, a move, a reload, a new address.
pub(crate) async fn run(
    pipeline: Arc<Pipeline>,
    config: impl Fn() -> Arc<Config> + Send + 'static,
    mut stop: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = stop.wait_for(|v| *v) => return,
            _ = tick.tick() => {}
        }
        let cfg = config();
        if let Ok((sites, home)) = tokio::task::spawn_blocking(move || current(&cfg)).await {
            // REQ: CLD-931 — who may reach the web UI there.
            super::ui_at_home::shared().set_networks(home);
            let (dns, ui) = (sites.dns.is_some(), sites.ui.is_some());
            if pipeline.hosted_names.set(sites) {
                info!(
                    dns,
                    ui, "the cloud names that this node answers at home changed"
                );
            }
        }
    }
}

#[cfg(test)]
#[path = "hosted_names_tests.rs"]
pub(crate) mod tests;
