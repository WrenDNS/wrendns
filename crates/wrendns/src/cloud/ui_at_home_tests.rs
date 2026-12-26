// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLD-931 (ADR-1185 points 5 to 9) — the web UI by its hosted name behind a DoH listener: the same rules as
//! on its own listener, over real sockets. Which connection is whose is tested in `wrendns-net`
//! (`tests/ui_behind.rs`), and that a relayed request is never a local one in `runtime_tests.rs`.

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use wrendns_api::auth::{Auth, Role, Settings};
use wrendns_net::{DohConfig, DohServer};

use super::super::cluster_ops_tests::{NodeHarness, start_primary};
use super::*;

const NAME: &str = "example.wrendns.net";
const PASS: &str = "correct horse battery";

struct Rig {
    server: DohServer,
    names: Arc<HostedCert>,
    client: tokio_rustls::TlsConnector,
    file: std::path::PathBuf,
    node: NodeHarness,
}

fn now() -> i64 {
    crate::pipeline::unix_now().cast_signed()
}

/// A node whose DoH listener passes the UI on for clients in `home`, behind sign-in with `settings`.
async fn rig(home: &str, settings: Settings) -> Rig {
    let (node, _) = start_primary("pi-a").await;
    let made = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let file = node.dir.path().join("ui.pem");
    std::fs::write(&file, made.cert.pem() + &made.signing_key.serialize_pem()).unwrap();
    let names = Arc::new(HostedCert::default());
    names
        .load_dated(&file, Some((now() - 60, now() + 600)))
        .unwrap();
    let state = wrendns_store::state::State::in_memory().unwrap();
    let auth = Arc::new(Auth::new(Arc::new(state), settings));
    let at = crate::pipeline::unix_now();
    auth.create_user("root", PASS, Role::Admin, true, at)
        .unwrap();
    // The API answers only `allowed_networks`, this way too.
    node.src
        .allowed
        .store(Arc::new(vec![Cidr::parse("127.0.0.0/8").unwrap()]));
    let ui = Arc::new(UiAtHome::new(Arc::clone(&names)));
    ui.open(crate::http::api_router(Arc::clone(&node.src), auth), None);
    ui.set_networks(vec![Cidr::parse(home).unwrap()]);

    let store = CertStore::hosted_only(Arc::clone(&names));
    let mut cfg = DohConfig::new("127.0.0.1:0".parse().unwrap(), store);
    cfg.ui_names = Some(Arc::clone(&names));
    cfg.ui = Some(ui);
    let handler = Arc::new(crate::pipeline::Handler(Arc::clone(&node.src.pipeline)));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Rig {
        server: DohServer::bind(cfg, handler).unwrap(),
        names,
        client: tokio_rustls::TlsConnector::from(Arc::new(client)),
        file,
        node,
    }
}

impl Rig {
    /// One request with these header lines, and `body` as JSON: the whole answer in small letters.
    async fn ask(&self, line: &str, headers: &str, body: &str) -> std::io::Result<String> {
        let tcp = TcpStream::connect(self.server.local_addr()).await?;
        let name = ServerName::try_from(NAME).unwrap();
        let mut s = self.client.connect(name, tcp).await?;
        let len = body.len();
        let req = format!(
            "{line} HTTP/1.1\r\n{headers}Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}"
        );
        s.write_all(req.as_bytes()).await?;
        let mut all = Vec::new();
        let _ = s.read_to_end(&mut all).await;
        Ok(String::from_utf8_lossy(&all).to_ascii_lowercase())
    }

    async fn sign_in(&self, more: &str) -> String {
        let body = format!("{{\"username\":\"root\",\"password\":\"{PASS}\"}}");
        let headers = format!("Host: {NAME}\r\n{more}");
        let line = "POST /api/v1/auth/login";
        self.ask(line, &headers, &body).await.unwrap()
    }

    async fn stop(self) {
        self.node.stop.send(true).ok();
        self.server.shutdown().await;
    }
}

fn status(answer: &str) -> &str {
    answer.split(' ').nth(1).unwrap_or_default()
}

// T36.7 AC 4 at home: the page opens by its name with a trusted certificate, and a sign-in works.
#[tokio::test]
async fn cld_931_the_ui_opens_by_its_name_and_signs_in() {
    let r = rig("127.0.0.0/8", Settings::default()).await;
    let host = format!("Host: {NAME}\r\n");
    let page = r.ask("GET /", &host, "").await.unwrap();
    assert_eq!(status(&page), "200", "{page}");
    // ADR-1185 point 7: `the_ui_offers_no_http3`.
    assert!(!page.contains("alt-svc"));
    let origin = format!("Origin: https://{NAME}\r\n");
    let signed = r.sign_in(&origin).await;
    assert_eq!(status(&signed), "200", "{signed}");
    assert!(signed.contains("__host-wrendns_session="), "{signed}");
    r.stop().await;
}

// `a_foreign_origin_is_refused_on_443`.
#[tokio::test]
async fn cld_931_a_foreign_origin_is_refused_on_443() {
    let r = rig("127.0.0.0/8", Settings::default()).await;
    for (more, why) in [
        (
            "Origin: https://evil.example\r\n".to_owned(),
            "origin_refused",
        ),
        ("Origin: null\r\n".to_owned(), "origin_null"),
        (format!("Origin: http://{NAME}\r\n"), "origin_refused"),
        (
            "Sec-Fetch-Site: cross-site\r\n".to_owned(),
            "cross_site_refused",
        ),
    ] {
        let a = r.sign_in(&more).await;
        assert_eq!(status(&a), "403", "{more}{a}");
        assert!(a.contains(why), "{more}{a}");
        assert!(!a.contains("set-cookie"), "{a}");
    }
    r.stop().await;
}

// `the_admin_networks_hold_on_443` and `a_forwarded_address_is_not_believed`.
#[tokio::test]
async fn cld_931_the_admin_networks_hold_and_a_forwarded_address_is_not_believed() {
    let only = |net: &str, len: u8| Settings {
        disable_local_login: true,
        admin_networks: vec![(net.parse().unwrap(), len)],
        ..Settings::default()
    };
    let claimed = "X-Forwarded-For: 203.0.113.9\r\n";
    let outside = rig("127.0.0.0/8", only("203.0.113.0", 24)).await;
    for more in ["", claimed, "Forwarded: for=203.0.113.9\r\n"] {
        let a = outside.sign_in(more).await;
        assert_eq!(status(&a), "403", "{more}{a}");
        assert!(a.contains("\"code\":\"forbidden\""), "{more}{a}");
    }
    // `[access] allowed_networks` holds too.
    outside.node.src.allowed.store(Arc::default());
    let host = format!("Host: {NAME}\r\n");
    let a = outside.ask("GET /", &host, "").await.unwrap();
    assert_eq!(status(&a), "403", "{a}");
    outside.stop().await;
    let inside = rig("127.0.0.0/8", only("127.0.0.0", 8)).await;
    let a = inside.sign_in("").await;
    assert_eq!(status(&a), "200", "{a}");
    inside.stop().await;
}

// `a_dns_name_never_reaches_the_ui`: the host must be the name of the TLS session.
#[tokio::test]
async fn cld_931_a_dns_name_never_reaches_the_ui() {
    let r = rig("127.0.0.0/8", Settings::default()).await;
    for (headers, want) in [
        (format!("Host: {NAME}\r\n"), "200"),
        (format!("Host: {}.:443\r\n", NAME.to_uppercase()), "200"),
        ("Host: example-dns.wrendns.net\r\n".into(), "421"),
        ("Host: n-yl4ylhz6.example.wrendns.net\r\n".into(), "421"),
        (format!("Host: {NAME}:8053\r\n"), "421"),
        (format!("Host: {NAME}\r\nHost: evil.example\r\n"), "421"),
        ("Host: 127.0.0.1\r\n".into(), "421"),
        (String::new(), "421"),
    ] {
        let a = r.ask("GET /livez", &headers, "").await.unwrap();
        assert_eq!(status(&a), want, "{headers}{a}");
    }
    let host = format!("Host: {NAME}\r\n");
    let other = r.ask("GET https://evil.example/livez", &host, "").await;
    assert_eq!(status(&other.unwrap()), "421");
    // DoH's path is not found under the name, as on the relay.
    for path in ["/dns-query", "/dns-query/key?dns=AAAA"] {
        let a = r.ask(&format!("GET {path}"), &host, "").await.unwrap();
        assert_eq!(status(&a), "404", "{path}");
    }
    r.stop().await;
}

// `hsts_only_with_a_valid_certificate`, and nobody from outside the home.
#[tokio::test]
async fn cld_931_hsts_only_with_a_valid_certificate() {
    let r = rig("127.0.0.0/8", Settings::default()).await;
    let host = format!("Host: {NAME}\r\n");
    for (dates, hsts) in [
        ((now() - 60, now() + 60), true),
        ((now() - 60, now() - 1), false),
    ] {
        r.names.load_dated(&r.file, Some(dates)).unwrap();
        let a = r.ask("GET /livez", &host, "").await.unwrap();
        assert_eq!(
            a.contains("strict-transport-security: max-age=31536000\r\n"),
            hsts,
            "{a}"
        );
    }
    r.stop().await;
    let away = rig("192.0.2.0/24", Settings::default()).await;
    assert!(away.ask("GET /livez", &host, "").await.is_err());
    away.stop().await;
}

fn config(toml: &str) -> Config {
    let api = "[api]\nlisten = \"0.0.0.0:8053\"\n[api.tls]\nself_signed = true\n";
    let text = format!("[node]\ndata_dir = \"/tmp/none\"\n{toml}{api}");
    let loaded = wrendns_config::Loader::new()
        .toml_str("t", text)
        .env(Vec::<(String, String)>::new())
        .load();
    loaded.unwrap().config
}

fn doh(addr: &str, more: &str) -> String {
    format!("[[listen]]\nproto = \"doh\"\naddr = \"{addr}\"\n{more}")
}

// ADR-1185 point 5: a device key turned on later ends it at once, and only port 443 counts at home.
#[test]
fn cld_931_only_an_open_listener_on_443_passes_the_ui_on() {
    let _table = crate::gate_host::isolate();
    let on = config(&doh(
        "192.0.2.5:443",
        "require_client_id = false\nui = true\n",
    ));
    assert_eq!(listeners(&on).len(), 1);
    assert!(passes(&on.listen[0], false) && !passes(&on.listen[0], true));
    let mut gated = on.clone();
    gated.listen[0].require_client_id = Some(true);
    wrendns_config::settle_listener_ui(&mut gated);
    assert!(!gated.listen[0].ui);
    assert_eq!(listeners(&gated).len(), 0);
    let other_port = config(&doh("192.168.1.5:8443", "ui = true\n"));
    assert_eq!(listeners(&other_port).len(), 0);
    let off = config(&doh("192.168.1.5:443", ""));
    assert_eq!(listeners(&off).len(), 0);
}

// ADR-1185 point 9: a member without the setting, while another one has it.
#[test]
fn cld_931_a_member_without_the_setting_is_named_by_health() {
    let _table = crate::gate_host::isolate();
    let home = "[cloud]\nhome_addresses = [\"192.168.1.2\"]\n";
    let lacks = config(&(doh("192.168.1.5:443", "") + home));
    let has = config(&(doh("192.168.1.5:443", "ui = true\n") + home));
    let alone = config(&doh("192.168.1.5:443", ""));
    let dir = tempfile::tempdir().unwrap();
    let made = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let file = dir.path().join("ui.pem");
    std::fs::write(&file, made.cert.pem() + &made.signing_key.serialize_pem()).unwrap();
    let ui = UiAtHome::new(Arc::default());
    ui.elsewhere.store(true, Ordering::Relaxed);
    assert!(
        ui.health(&lacks).is_none(),
        "no certificate for the name yet"
    );
    ui.names.load(&file).unwrap();
    assert_eq!(ui.health(&lacks).unwrap().code, "hosted_ui_not_served");
    // It has it; or there is no address to take over; or nobody has it.
    assert!(ui.health(&has).is_none() && ui.health(&alone).is_none());
    ui.elsewhere.store(false, Ordering::Relaxed);
    assert!(ui.health(&lacks).is_none());
}
