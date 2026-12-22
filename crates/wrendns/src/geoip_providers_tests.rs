// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OBS-902, OPS-014, API-901 (T26.11) - end-to-end checks that `MaxMind`'s licence key stays
//! inside the encrypted secret store across rendered TOML, audit logs, status/check responses, and
//! support packages, and that deletion is refused (`409 secret_in_use`) while referenced.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::credential_tests::harness;
use crate::geoip::{GeoIp, Options, editions::EditionId, ttgeo::Limits};

const SENTINEL: &str = "mm-sentinel-secret-99421";

/// Minimal HTTPS server returning 401 while echoing whatever the caller sent, to prove `check_for`
/// never echoes the Basic Auth secret back into `GeoipCheck`.
async fn fake_401_server() -> (String, rustls::pki_types::CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        cert.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
                let body = format!("unauthorized: {SENTINEL}");
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (format!("https://127.0.0.1:{port}/maxmind/"), der)
}

/// REQ: OPS-014, OBS-902 (T26.11 AC 1) - the `MaxMind` licence key never appears in rendered TOML,
/// audit log, `GeoipStatus`, `GeoipCheck` (including on 401 failure), or a support package, and
/// `DELETE /api/v1/secrets/{name}` refuses deletion with `409 secret_in_use`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_014_geoip_key_never_leaves_the_secret_store() {
    let h = harness("");
    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/secrets/geoip.maxmind.license-key",
            Some(&json!({"value": SENTINEL, "kind": "text"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, _, v) = h
        .call(
            "PUT",
            "/api/v1/map-settings/default",
            Some(&json!({
                "geoip": {
                    "enabled": true,
                    "provider": "maxmind",
                    "account_id": "123456",
                    "license_key_ref": "geoip.maxmind.license-key",
                    "databases": { "country": false, "city": true, "network_owner": false }
                }
            })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Referenced secret cannot be deleted.
    let (s, _, del) = h
        .call("DELETE", "/api/v1/secrets/geoip.maxmind.license-key", None)
        .await;
    assert_eq!(
        (s, del["code"].clone()),
        (StatusCode::CONFLICT, json!("secret_in_use")),
        "{del}"
    );

    let (_, _, map_settings) = h.call("GET", "/api/v1/map-settings/default", None).await;
    let (_, _, geoip_status) = h.call("GET", "/api/v1/map/geoip", None).await;
    let (_, _, http_check) = h
        .call("POST", "/api/v1/map/geoip/check?edition=city", None)
        .await;
    let cfg = h.src.config.load_full();
    let rendered_toml = toml::to_string(&*cfg).unwrap();

    // Also run check_for with an unlocked store wired to a local fake 401 server.
    let (base, cert) = fake_401_server().await;
    let g = Arc::new(GeoIp::new(
        Options {
            limits: Limits::TEST,
            extra_roots: vec![cert],
            maxmind_base: Some(base),
            ..Options::default()
        },
        0,
    ));
    g.set_secrets(Arc::clone(&h.src.secrets));
    let check_401 = g.check_for(EditionId::City, &cfg.map.geoip, crate::pipeline::unix_now());
    assert!(!check_401.ok);
    assert_eq!(check_401.code.as_deref(), Some("auth_failed"));

    let mut seen = vec![
        map_settings.to_string(),
        geoip_status.to_string(),
        http_check.to_string(),
        rendered_toml,
        h.audit_text(),
        format!("{check_401:?}"),
    ];
    let req = wrendns_api::model::SupportPackageRequest {
        level: Some("none".into()),
        reveal: Vec::new(),
        query_sample: 0,
        keep_map: false,
        cluster: false,
    };
    let (pkg, _) = crate::support::offline(&cfg, &req).unwrap();
    for f in wrendns_support::archive::read_tar_gz(&pkg.archive).unwrap() {
        seen.push(String::from_utf8_lossy(&f.data).into_owned());
    }
    for text in seen {
        assert!(!text.contains(SENTINEL), "license key leaked in: {text}");
    }
}
