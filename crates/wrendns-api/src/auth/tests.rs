use std::net::{IpAddr, Ipv4Addr};

use super::*;

const T0: u64 = 1_791_072_000;
const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));

fn auth(settings: Settings) -> Auth {
    Auth::new(Arc::new(State::in_memory().unwrap()), settings)
}

// REQ: CLU-005, API-003 (`spec/12` §5, review 05-09) — promotion from a session needs the
// password again (wrong ones count toward the lockout); API tokens pass.
#[test]
fn api_003_promotion_is_confirmed_with_the_password() {
    let a = auth(Settings::default());
    let u = a
        .create_user("root", "correct horse battery", Role::Admin, false, T0)
        .unwrap();
    let session = Principal {
        user_id: u.id,
        username: "root".into(),
        role: Role::Admin,
        role_name: Role::Admin.as_str().into(),
        permissions: PermissionSet::preset(Role::Admin),
        is_custom_role: false,
        via: Via::Session {
            id_hash: Vec::new(),
            csrf: String::new(),
        },
        agent: None,
        display: None,
        relay: None,
        session: None,
        companion: None,
    };
    assert_eq!(
        a.confirm(&session, None, None, T0).unwrap_err().code,
        Code::InvalidParameter
    );
    let wrong = a.confirm(&session, Some("nope"), None, T0).unwrap_err();
    assert_eq!(wrong.code, Code::Forbidden, "not 401: the session is fine");
    assert!(
        a.confirm(&session, Some("correct horse battery"), None, T0)
            .is_ok()
    );
    let token = Principal {
        via: Via::Token { id: "t1".into() },
        ..session.clone()
    };
    assert!(
        a.confirm(&token, None, None, T0).is_ok(),
        "tokens are deliberate"
    );
    for i in 0..=FREE_ATTEMPTS {
        let _ = a.confirm(&session, Some("nope"), None, T0 + u64::from(i));
    }
    assert_eq!(
        a.confirm(&session, Some("correct horse battery"), None, T0 + 10)
            .unwrap_err()
            .code,
        Code::RateLimited,
        "wrong passwords lock like sign-ins"
    );
}

// REQ: API-006 (review 06 q2) — after an audit write failed, the next change first records
// the gap (what went unrecorded and why); once that's on record, changes proceed.
#[test]
fn api_006_a_missed_audit_entry_is_recorded_before_the_next_change() {
    let a = auth(Settings::default());
    assert!(a.audit_ready().is_ok(), "nothing missed");
    *a.audit_gap.lock().unwrap() = Some((1, "disk full".into()));
    assert!(a.audit_ready().is_ok(), "the gap could be recorded");
    assert!(a.audit_gap.lock().unwrap().is_none());
    let gap = a
        .state()
        .audit_page(None, 5, Some("audit.gap"), None)
        .unwrap();
    assert_eq!(gap.len(), 1);
    assert!(
        gap[0].detail.contains("disk full") && gap[0].detail.contains("\"unrecorded\":1"),
        "{gap:?}"
    );
}

#[test]
fn api_003_first_run_setup_token_creates_one_admin() {
    let a = auth(Settings::default());
    assert!(a.setup_required().unwrap());
    let token = a.setup_token().unwrap().unwrap();
    assert_eq!(
        a.setup_token().unwrap().as_deref(),
        Some(token.as_str()),
        "stable until used"
    );
    let e = a
        .setup("wrong", "admin", "long enough password", T0)
        .unwrap_err();
    assert_eq!(e.code, Code::Unauthorized);
    let e = a.setup(&token, "admin", "short", T0).unwrap_err();
    assert_eq!(e.code, Code::InvalidParameter, "password policy");
    let u = a
        .setup(&token, "admin", "long enough password", T0)
        .unwrap();
    assert_eq!(u.role, "admin");
    assert!(!a.setup_required().unwrap());
    assert_eq!(a.setup_token().unwrap(), None);
    let e = a
        .setup(&token, "second", "long enough password", T0)
        .unwrap_err();
    assert_eq!(e.code, Code::Conflict, "only once");
}

#[test]
fn api_003_login_lockout_and_unknown_users() {
    let a = auth(Settings::default());
    a.create_user("ana", "correct horse battery", Role::Viewer, false, T0)
        .unwrap();
    for i in 0..FREE_ATTEMPTS {
        let e = a
            .login("ana", "wrong password!", None, None, IP, T0 + u64::from(i))
            .unwrap_err();
        assert_eq!(e.code, Code::Unauthorized);
    }
    // The sixth failure locks the username (and the address).
    let e = a
        .login("ana", "wrong password!", None, None, IP, T0 + 10)
        .unwrap_err();
    assert_eq!(e.code, Code::Unauthorized);
    let e = a
        .login("ana", "correct horse battery", None, None, IP, T0 + 11)
        .unwrap_err();
    assert_eq!(e.code, Code::RateLimited, "even the right password waits");
    let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    let e = a
        .login("ana", "correct horse battery", None, None, other, T0 + 11)
        .unwrap_err();
    assert_eq!(
        e.code,
        Code::RateLimited,
        "the username is locked from anywhere"
    );
    assert!(
        a.login("ana", "correct horse battery", None, None, other, T0 + 41)
            .is_ok()
    ); // REQ: API-006 — the lock (not each failure) is audited, once per key.
    let locks = a
        .state()
        .audit_page(None, 10, Some("auth.lockout"), None)
        .unwrap();
    assert_eq!(locks.len(), 2, "the username and the address");
    assert!(
        locks
            .iter()
            .any(|e| e.target == "ana" && e.detail.contains("\"failures\":6"))
    );
    // Unknown users fail exactly like wrong passwords.
    let e = a
        .login("nobody", "whatever password", None, None, other, T0 + 50)
        .unwrap_err();
    assert_eq!(
        (e.code, e.detail.as_str()),
        (Code::Unauthorized, "wrong username or password")
    );
}

#[test]
fn api_003_totp_codes_are_single_use_and_recovery_codes_work_once() {
    let a = auth(Settings::default());
    let u = a
        .create_user("ana", "correct horse battery", Role::Admin, false, T0)
        .unwrap();
    let secret = b"12345678901234567890";
    a.state().set_totp(u.id, Some(secret), true, T0).unwrap();
    let e = a
        .login("ana", "correct horse battery", None, None, IP, 59)
        .unwrap_err();
    assert_eq!(e.code, Code::TotpRequired);
    assert!(
        a.login("ana", "correct horse battery", Some("287082"), None, IP, 59)
            .is_ok()
    );
    let e = a
        .login("ana", "correct horse battery", Some("287082"), None, IP, 60)
        .unwrap_err();
    assert_eq!(e.code, Code::Unauthorized, "a code can't be replayed");
    let (codes, hashes) = crypto::recovery_codes();
    a.state().set_recovery_codes(u.id, &hashes).unwrap();
    assert!(
        a.login(
            "ana",
            "correct horse battery",
            None,
            Some(&codes[3]),
            IP,
            61
        )
        .is_ok()
    );
    let e = a
        .login(
            "ana",
            "correct horse battery",
            None,
            Some(&codes[3]),
            IP,
            62,
        )
        .unwrap_err();
    assert_eq!(e.code, Code::Unauthorized, "recovery codes are single-use");
}

#[test]
fn api_003_roles_can_require_totp() {
    let a = auth(Settings {
        totp_required_roles: vec![Role::Admin],
        ..Settings::default()
    });
    a.create_user("root", "correct horse battery", Role::Admin, false, T0)
        .unwrap();
    a.create_user("ana", "correct horse battery", Role::Viewer, false, T0)
        .unwrap();
    let e = a
        .login("root", "correct horse battery", None, None, IP, T0)
        .unwrap_err();
    assert_eq!(e.code, Code::Forbidden, "admins must enroll TOTP first");
    assert!(
        a.login("ana", "correct horse battery", None, None, IP, T0)
            .is_ok()
    );
}

#[test]
fn api_003_sessions_expire_when_idle_and_tokens_are_scoped() {
    let a = auth(Settings::default());
    let u = a
        .create_user("op", "correct horse battery", Role::Operator, false, T0)
        .unwrap();
    let s = a.start_session(&u, IP, T0).unwrap();
    let p = Presented {
        session: Some(&s.cookie),
        ..Presented::default()
    };
    let who = a.authenticate(&p, T0 + 10).unwrap().unwrap();
    assert_eq!((who.username.as_str(), who.role), ("op", Role::Operator));
    assert!(matches!(who.via, Via::Session { .. }));
    assert_eq!(
        a.authenticate(&p, T0 + 86_401).unwrap(),
        None,
        "idle for a day"
    );

    // Tokens: `tt_<id>_<secret>`, hashed at rest, scope caps the owner's role.
    let (id, secret) = (crypto::random_id(), crypto::random_secret());
    a.state()
        .create_token(
            &id,
            u.id,
            "grafana",
            &crypto::secret_hash(&secret),
            "read",
            Some(T0 + 100),
            T0,
        )
        .unwrap();
    let bearer = format!("tt_{id}_{secret}");
    let p = Presented {
        bearer: Some(&bearer),
        ..Presented::default()
    };
    assert_eq!(a.authenticate(&p, T0).unwrap().unwrap().role, Role::Viewer);
    assert_eq!(
        a.authenticate(&p, T0 + 100).unwrap_err().code,
        Code::Unauthorized,
        "expired"
    );
    for bad in [
        "tt_nope",
        &format!("tt_{id}_wrong"),
        &format!("xx_{id}_{secret}"),
    ] {
        let p = Presented {
            bearer: Some(bad),
            ..Presented::default()
        };
        assert_eq!(
            a.authenticate(&p, T0).unwrap_err().code,
            Code::Unauthorized,
            "{bad}"
        );
    }
    // A disabled owner's token stops working.
    a.state()
        .create_token(
            "aaaaaaaaaaaaaaaa",
            u.id,
            "x",
            &crypto::secret_hash("s3cret"),
            "admin",
            None,
            T0,
        )
        .unwrap();
    let p = Presented {
        bearer: Some("tt_aaaaaaaaaaaaaaaa_s3cret"),
        ..Presented::default()
    };
    assert_eq!(
        a.authenticate(&p, T0).unwrap().unwrap().role,
        Role::Operator,
        "capped by the owner"
    );
    a.state().update_user(u.id, None, Some(true), None).unwrap();
    assert_eq!(a.authenticate(&p, T0).unwrap_err().code, Code::Unauthorized);
}

#[test]
fn api_003_http_basic_is_opt_in_and_needs_https() {
    let a = auth(Settings::default());
    let u = a
        .create_user("prom", "correct horse battery", Role::Viewer, true, T0)
        .unwrap();
    a.create_user("ana", "correct horse battery", Role::Viewer, false, T0)
        .unwrap();
    let basic = |user: &str, https| Presented {
        basic: Some((user.to_owned(), "correct horse battery".to_owned())),
        https,
        ..Presented::default()
    };
    assert_eq!(
        a.authenticate(&basic("prom", false), T0).unwrap_err().code,
        Code::Unauthorized
    );
    assert_eq!(
        a.authenticate(&basic("prom", true), T0)
            .unwrap()
            .unwrap()
            .via,
        Via::Basic
    );
    assert_eq!(
        a.authenticate(&basic("ana", true), T0).unwrap_err().code,
        Code::Forbidden,
        "not opted in"
    );
    // Cached for a minute, but a change (here: disabling) takes effect immediately.
    a.state().update_user(u.id, None, Some(true), None).unwrap();
    assert_eq!(
        a.authenticate(&basic("prom", true), T0 + 1)
            .unwrap_err()
            .code,
        Code::Unauthorized
    );
    let lax = auth(Settings {
        allow_insecure_basic: true,
        ..Settings::default()
    });
    lax.create_user("prom", "correct horse battery", Role::Viewer, true, T0)
        .unwrap();
    assert!(
        lax.authenticate(&basic("prom", false), T0)
            .unwrap()
            .is_some()
    );
}

#[test]
fn api_003_bootstrap_admin_from_a_secret_runs_only_on_first_start() {
    let dir = std::env::temp_dir().join(format!("tt-setup-{}", crypto::random_id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("setup-token");
    std::fs::write(&file, "from-file").unwrap();
    let a = auth(Settings {
        setup_token_file: Some(file.clone()),
        ..Settings::default()
    });
    a.set_setup_token("from-file".into());
    assert_eq!(a.setup_token().unwrap().as_deref(), Some("from-file"));
    let e = a
        .bootstrap_admin(
            "root",
            None,
            Some("$argon2i$v=19$m=16,t=2,p=1$c2FsdHNhbHQ$aGFzaA"),
            T0,
        )
        .unwrap_err();
    assert_eq!(e.code, Code::InvalidParameter, "argon2id only");
    let hash = crypto::hash_password("correct horse battery").unwrap();
    let u = a
        .bootstrap_admin("root", None, Some(&hash), T0)
        .unwrap()
        .unwrap();
    assert_eq!(u.role, "admin");
    assert!(
        !file.exists(),
        "the setup token is gone once an admin exists"
    );
    assert_eq!(a.setup_token().unwrap(), None);
    assert!(
        a.login("root", "correct horse battery", None, None, IP, T0)
            .is_ok()
    );
    // Later starts leave existing users alone.
    assert!(
        a.bootstrap_admin("root", Some("another password!"), None, T0)
            .unwrap()
            .is_none()
    );
    assert!(
        a.login("root", "correct horse battery", None, None, IP, T0)
            .is_ok()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// REQ: API-003 (`02 §8`) — password checks are bounded: with every slot taken, a sign-in is
// told to retry (503) instead of starting one more 19 MiB Argon2 verification, and the
// refusal isn't a failed sign-in.
#[test]
fn api_003_password_checks_are_bounded() {
    let a = auth(Settings::default());
    a.create_user("ana", "correct horse battery", Role::Viewer, true, T0)
        .unwrap();
    let slots: Vec<_> = (0..MAX_PASSWORD_CHECKS)
        .map(|_| a.password_check().unwrap())
        .collect();
    assert_eq!(a.password_check().unwrap_err().code, Code::Unavailable);
    let e = a
        .login("ana", "correct horse battery", None, None, IP, T0)
        .unwrap_err();
    assert_eq!((e.code, e.retry_after), (Code::Unavailable, Some(1)));
    let basic = Presented {
        basic: Some(("ana".to_owned(), "correct horse battery".to_owned())),
        https: true,
        ..Presented::default()
    };
    assert_eq!(
        a.authenticate(&basic, T0).unwrap_err().code,
        Code::Unavailable
    );
    drop(slots);
    assert!(
        a.login("ana", "correct horse battery", None, None, IP, T0 + 1)
            .is_ok(),
        "nothing was locked by the refusals"
    );
    assert!(a.authenticate(&basic, T0 + 1).unwrap().is_some());
    assert_eq!(
        a.password_checks.load(std::sync::atomic::Ordering::Acquire),
        0
    );
}

// REQ: API-003 (ADR-029) — HTTP Basic failures count against the address as well as the
// username, so spraying usernames from one address locks it like the sign-in form would.
#[test]
fn api_003_http_basic_lockout_counts_the_address() {
    let a = auth(Settings {
        allow_insecure_basic: true,
        ..Settings::default()
    });
    a.create_user("prom", "correct horse battery", Role::Viewer, true, T0)
        .unwrap();
    let basic = |user: &str, pw: &str| Presented {
        basic: Some((user.to_owned(), pw.to_owned())),
        remote: Some(IP),
        ..Presented::default()
    };
    for i in 0..=FREE_ATTEMPTS {
        let e = a
            .authenticate(
                &basic(&format!("user{i}"), "wrong password!"),
                T0 + u64::from(i),
            )
            .unwrap_err();
        assert_eq!(e.code, Code::Unauthorized);
    }
    let e = a
        .authenticate(&basic("prom", "correct horse battery"), T0 + 10)
        .unwrap_err();
    assert_eq!(e.code, Code::RateLimited, "the address is locked");
    let elsewhere = Presented {
        remote: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
        ..basic("prom", "correct horse battery")
    };
    assert!(
        a.authenticate(&elsewhere, T0 + 10).unwrap().is_some(),
        "another address isn't"
    );
    // A success clears the username's count (as a sign-in does).
    assert!(
        a.authenticate(&basic("prom", "correct horse battery"), T0 + 60)
            .unwrap()
            .is_some()
    );
}

// REQ: OBS-035 (T14.13) — a display session may read what the wall shows and sign out,
// nothing else.
#[test]
fn obs_035_display_sessions_read_only_the_wall() {
    use axum::http::Method;
    for p in [
        "/api/v1/auth/me",
        "/api/v1/system/info",
        "/api/v1/system/health",
        "/api/v1/stats/top",
        "/api/v1/stats/flow",
        "/api/v1/stats/slo/attribution",
        "/api/v1/stats/latency/heatmap",
        "/api/v1/queries/stream",
        "/api/v1/annotations",
    ] {
        assert!(display_allows(&Method::GET, p), "{p}");
    }
    assert!(display_allows(&Method::POST, "/api/v1/auth/logout"));
    for (m, p) in [
        (Method::GET, "/api/v1/queries"),
        (Method::GET, "/api/v1/clients"),
        (Method::GET, "/api/v1/tokens"),
        (Method::GET, "/api/v1/displays"),
        (Method::GET, "/api/v1/config/entries"),
        (Method::GET, "/api/v1/stats"),
        (Method::POST, "/api/v1/stats/top"),
        (Method::POST, "/api/v1/blocking/pause"),
        (Method::DELETE, "/api/v1/displays/x"),
        (Method::GET, "/mcp"),
    ] {
        assert!(!display_allows(&m, p), "{m} {p}");
    }
}

// REQ: OBS-035 (T14.13) — networks: addresses and CIDRs, checked against v4 and v4-mapped
// addresses; none means anywhere.
#[test]
fn obs_035_display_networks() {
    let ok = |n: &str| parse_networks(&[n.to_owned()]).is_ok();
    assert!(ok("10.20.2.0/24") && ok("10.0.0.5") && ok("fd00::/8"));
    assert!(!ok("10.20.2.0/33") && !ok("nope") && !ok("10.0.0.0/x"));
    let ip = |s: &str| s.parse::<IpAddr>().ok();
    assert!(display_network_ok(ip("10.20.2.14"), Some("10.20.2.0/24")));
    assert!(display_network_ok(
        ip("::ffff:10.20.2.14"),
        Some("10.0.0.0/8 10.20.2.0/24")
    ));
    assert!(!display_network_ok(ip("10.30.3.14"), Some("10.20.2.0/24")));
    assert!(!display_network_ok(None, Some("10.20.2.0/24")));
    assert!(display_network_ok(ip("203.0.113.9"), None));
}

// REQ: OBS-035 (T14.13) — a display link opens a session that acts as a display (viewer, no
// idle limit), only from its networks; the code is no API token; revoking ends the session.
#[test]
fn obs_035_display_link_session_and_revocation() {
    let a = auth(Settings::default());
    let u = a
        .create_user("root", "correct horse battery", Role::Admin, false, T0)
        .unwrap();
    let st = a.state();
    st.create_token(
        "abcdefgh12345678",
        u.id,
        "hallway",
        &crypto::secret_hash("s3cret"),
        "read",
        None,
        T0,
    )
    .unwrap();
    st.set_token_display("abcdefgh12345678", Some("192.168.1.0/24"))
        .unwrap();
    let code = "tt_abcdefgh12345678_s3cret";
    // Wrong secret, then from outside its networks.
    assert_eq!(
        a.open_display("tt_abcdefgh12345678_nope", IP, T0)
            .unwrap_err()
            .code,
        Code::Unauthorized
    );
    let outside = IpAddr::V4(Ipv4Addr::new(192, 168, 9, 9));
    assert_eq!(
        a.open_display(code, outside, T0).unwrap_err().code,
        Code::Forbidden
    );
    let (s, name) = a.open_display(code, IP, T0).unwrap();
    assert_eq!(name, "hallway");
    let p = |remote: IpAddr| Presented {
        session: Some(&s.cookie),
        remote: Some(remote),
        ..Presented::default()
    };
    // Two days later, unused: no idle limit for a display.
    let later = T0 + 2 * 86_400;
    let _ = st.purge_sessions(later, later - 86_400);
    let who = a.authenticate(&p(IP), later).unwrap().unwrap();
    assert_eq!(who.display.as_deref(), Some("hallway"));
    assert_eq!(
        (who.role, who.username.as_str()),
        (Role::Viewer, "display:hallway")
    );
    assert_eq!(
        a.authenticate(&p(outside), later).unwrap_err().code,
        Code::Forbidden
    );
    // The code is no bearer token.
    let bearer = Presented {
        bearer: Some(code),
        ..Presented::default()
    };
    assert_eq!(
        a.authenticate(&bearer, later).unwrap_err().code,
        Code::Unauthorized
    );
    // Revoked: the session is gone.
    assert!(st.delete_display_token("abcdefgh12345678").unwrap());
    assert!(a.authenticate(&p(IP), later).unwrap().is_none());
    assert!(a.open_display(code, IP, later).is_err());
}

// REQ: API-004 (ADR-944) - with local sign-in off and the loopback default, password sign-in
// is break-glass on every path: form, HTTP Basic, and an address that is not loopback.
#[test]
fn api_004_break_glass_default_refuses_lan_on_every_path() {
    let loopback = (IpAddr::V4(Ipv4Addr::LOCALHOST), 8);
    let a = auth(Settings {
        disable_local_login: true,
        admin_networks: vec![loopback],
        break_glass_default: true,
        ..Settings::default()
    });
    a.create_user("root", "correct horse battery", Role::Admin, true, T0)
        .unwrap();
    let lan = IP;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    // Form sign-in.
    assert_eq!(
        a.login("root", "correct horse battery", None, None, lan, T0)
            .unwrap_err()
            .code,
        Code::Forbidden
    );
    assert!(
        a.login("root", "correct horse battery", None, None, lo, T0 + 1)
            .is_ok()
    );
    // HTTP Basic, from the LAN and with the address unknown (fails closed).
    let basic = |remote| Presented {
        session: None,
        bearer: None,
        basic: Some(("root".into(), "correct horse battery".into())),
        https: true,
        remote,
        relayed: false,
    };
    assert_eq!(
        a.authenticate(&basic(Some(lan)), T0 + 2).unwrap_err().code,
        Code::Forbidden
    );
    assert_eq!(
        a.authenticate(&basic(None), T0 + 2).unwrap_err().code,
        Code::Forbidden
    );
    assert!(a.authenticate(&basic(Some(lo)), T0 + 3).unwrap().is_some());
}

// REQ: API-004 (ADR-944) - an explicit `allowed_admin_networks` replaces the loopback default.
#[test]
fn api_004_explicit_break_glass_networks_are_used() {
    let a = auth(Settings {
        disable_local_login: true,
        admin_networks: vec![(IP, 32)],
        break_glass_default: false,
        ..Settings::default()
    });
    a.create_user("root", "correct horse battery", Role::Admin, false, T0)
        .unwrap();
    assert!(
        a.login("root", "correct horse battery", None, None, IP, T0)
            .is_ok()
    );
    assert!(
        a.login(
            "root",
            "correct horse battery",
            None,
            None,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            T0 + 1
        )
        .is_err(),
        "loopback is not listed, so it is refused"
    );
}
