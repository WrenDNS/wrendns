// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-931 (T36.7; ADR-1185 points 5, 6 and 9) — the web UI under its hosted names at home, behind a DoH
//! listener on which an admin turned `ui` on.
//!
//! The listener (`wrendns_net::UiBehind`) says which connection is for the UI; from the TLS session on it is
//! served by the function that the API's own listener uses, with the socket's own address. Nothing here is on
//! the path of a query.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::Router as HttpRouter;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::server::TlsStream;
use tracing::warn;
use wrendns_api::auth::ListenerMeta;
use wrendns_api::model::HealthReason;
use wrendns_config::{Cidr, Config, ListenProto, Listener};
use wrendns_net::{CertStore, HostedCert, UiBehind};

use super::hosted_cert;
use crate::api_tls::{Door, serve_http1};
use crate::http::Sources;

/// How often a member asks the others whether they serve the UI at home.
const EVERY: Duration = Duration::from_secs(300);

/// Whether `l` passes the UI on: the setting, on a listener that has not become one for the internet since.
pub(crate) fn passes(l: &Listener, gated: bool) -> bool {
    l.ui && l.proto == ListenProto::Doh && !gated && !l.proxy_protocol
}

/// The listeners of `cfg` that serve the UI at home: on the port that an address without one means.
pub(crate) fn listeners(cfg: &Config) -> Vec<&Listener> {
    let gated = crate::gate_host::effective_gate;
    let mine = cfg.listen.iter().filter(|l| l.addr.port() == 443);
    mine.filter(|l| passes(l, gated(l))).collect()
}

/// The web UI as the DoH listeners of this process reach it.
pub(crate) struct UiAtHome {
    names: Arc<HostedCert>,
    /// This node's own networks and `[cloud] lan_networks`; nobody is let in before they are known.
    networks: ArcSwap<Vec<Cidr>>,
    /// Set once the API's own listener is up.
    ui: OnceLock<(HttpRouter, Option<Arc<Sources>>)>,
    tls: OnceLock<Arc<rustls::ServerConfig>>,
    /// Another member serves the UI at home, as it said last.
    elsewhere: AtomicBool,
}

impl std::fmt::Debug for UiAtHome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UiAtHome")
            .field("up", &self.ui.get().is_some())
            .finish_non_exhaustive()
    }
}

/// The one of this process.
pub(crate) fn shared() -> Arc<UiAtHome> {
    static SHARED: LazyLock<Arc<UiAtHome>> =
        LazyLock::new(|| Arc::new(UiAtHome::new(hosted_cert::shared_ui())));
    Arc::clone(&SHARED)
}

impl UiAtHome {
    pub(crate) fn new(names: Arc<HostedCert>) -> Self {
        Self {
            names,
            networks: ArcSwap::default(),
            ui: OnceLock::new(),
            tls: OnceLock::new(),
            elsewhere: AtomicBool::new(false),
        }
    }

    /// The web UI is up as `app`: only when it has HTTPS on the network already.
    pub(crate) fn open(&self, app: HttpRouter, companions: Option<Arc<Sources>>) {
        let store = CertStore::hosted_only(Arc::clone(&self.names));
        match store.server_config(&[b"http/1.1"]) {
            Ok(tls) => {
                let _ = self.tls.set(tls);
                let _ = self.ui.set((app, companions));
            }
            Err(e) => warn!("the web UI can't be served at home by its hosted name: {e}"),
        }
    }

    /// The networks whose clients are at home.
    pub(crate) fn set_networks(&self, networks: Vec<Cidr>) {
        if **self.networks.load() != networks {
            self.networks.store(Arc::new(networks));
        }
    }

    /// REQ: CLD-931 (ADR-1185 point 9) — a member that can hold the cluster's home address, and does not
    /// serve the UI there while another one does: after a failover the UI would be gone at home.
    pub(crate) fn health(&self, cfg: &Config) -> Option<HealthReason> {
        let gone = !cfg.cloud.home_addresses.is_empty()
            && self.names.is_loaded()
            && self.elsewhere.load(Ordering::Relaxed)
            && listeners(cfg).is_empty();
        gone.then(|| HealthReason {
            level: crate::health::DEGRADED.to_owned(),
            code: "hosted_ui_not_served".to_owned(),
            summary: "another member serves the web UI at home by its hosted name, and this one does not: when this node holds the home address, the name opens nothing there. Turn on `ui` for a DoH listener on port 443 here too; DNS is not affected".to_owned(),
            node: None,
            link: Some("#/settings?tab=system".to_owned()),
        })
    }
}

impl UiBehind for UiAtHome {
    fn admits(&self, peer: IpAddr) -> bool {
        self.networks.load().iter().any(|n| n.contains(peer))
    }

    fn tls(&self) -> Option<Arc<rustls::ServerConfig>> {
        self.ui.get()?;
        self.tls.get().map(Arc::clone)
    }

    fn serve(
        &self,
        tls: TlsStream<TcpStream>,
        name: String,
        (listen, peer): (SocketAddr, SocketAddr),
        stop: watch::Receiver<bool>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let Some((app, companions)) = self.ui.get().cloned() else {
            return Box::pin(std::future::ready(()));
        };
        let now = crate::pipeline::unix_now().cast_signed();
        // What a public listener of the UI may not do, this way may not do either.
        let public = |a: IpAddr| wrendns_config::is_public_address(a);
        let api = companions.as_ref().map(|s| s.config.load().api.listen.ip());
        let door = Door {
            tls: true,
            hsts: self.names.valid_for(Some(&name), now) == Some(true),
            companions,
            only: Some(name.into()),
            meta: Some(ListenerMeta {
                public: public(listen.ip()) || api.is_some_and(public),
                proxy_protocol: false,
            }),
            ..Door::default()
        };
        Box::pin(serve_http1(TokioIo::new(tls), peer, app, door, stop))
    }
}

/// Asks the other members whether they serve the UI at home, until `stop`, on a node of a cluster with a home
/// address.
pub(crate) async fn run(src: Arc<Sources>, mut stop: watch::Receiver<bool>) {
    let Some(cluster) = src.cluster.clone() else {
        return;
    };
    let here = shared();
    let mut tick = tokio::time::interval(EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Members have to find each other first.
    tick.reset_after(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            _ = tick.tick() => {}
        }
        let mut elsewhere = false;
        if !src.config.load().cloud.home_addresses.is_empty() && here.names.is_loaded() {
            for peer in cluster.reachable_peers() {
                elsewhere |= crate::federated::serves_ui_at_home(&cluster, &peer).await;
            }
        }
        here.elsewhere.store(elsewhere, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "ui_at_home_tests.rs"]
mod tests;
