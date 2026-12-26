// REQ: OPS-011 (ADR-156) — the whole package, through a real backend over test sources: the files
// each level has, a planted secret and a planted name gone from every file, a dry run with no
// archive, the map held for one download, and one package at a time.

use super::*;
use wrendns_support::archive::read_tar_gz;

/// Packages share the process's log and its busy flag: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn backend(toml: &str) -> ApiBackend {
    let src = crate::http::tests::sources();
    let cfg = wrendns_config::Loader::new()
        .toml_str("t.toml", toml)
        .env(Vec::<(String, String)>::new())
        .load()
        .unwrap()
        .config;
    src.config.store(Arc::new(cfg));
    ApiBackend { src: Arc::new(src) }
}

fn req(level: &str, sample: u32, keep_map: bool) -> SupportPackageRequest {
    SupportPackageRequest {
        level: Some(level.to_owned()),
        reveal: Vec::new(),
        query_sample: sample,
        keep_map,
        cluster: false,
    }
}

fn paths(out: &SupportPackageOutput) -> Vec<String> {
    read_tar_gz(&out.archive)
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect()
}

fn everything(out: &SupportPackageOutput) -> String {
    read_tar_gz(&out.archive)
        .unwrap()
        .into_iter()
        .map(|e| format!("== {}\n{}", e.path, String::from_utf8_lossy(&e.data)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The client's address is one whose text no other private address contains: each package has a random
/// key, and `192.168.1.20` can become `192.168.1.205`, in which a search still finds it.
const TOML: &str = r#"
[node]
name = "home-pi"
[[client]]
name = "Living-TV"
match = ["10.23.45.167"]
[[upstream]]
name = "doh"
url = "https://dns.acme-dns.net/dns-query/abc123secretprofile"
headers = { Authorization = "Bearer hunter2hunter2" }
"#;

#[test]
fn ops_011_a_strict_package_has_its_files_and_nothing_it_shouldnt() {
    let _s = serial();
    let b = backend(TOML);
    support_log::global().push("2026-11-16T04:56:32.000Z  WARN upstream failed for 10.23.45.167 (Living-TV): Bearer hunter2hunter2".to_owned());
    support_log::global().push(
        "2026-11-16T04:56:33.000Z  INFO chatter from home-pi that strict leaves out".to_owned(),
    );
    let out = build(&b, &req("strict", 0, false), false).unwrap();
    assert!(
        out.file_name.starts_with("wrendns-support-") && out.file_name.ends_with(".tar.gz"),
        "{}",
        out.file_name
    );
    assert!(
        !out.file_name.contains("home-pi"),
        "a strict file name has no node name: {}",
        out.file_name
    );
    let p = paths(&out);
    for want in [
        "MANIFEST.json",
        "README.txt",
        "config/effective.json",
        "node/host.json",
        "node/info.json",
        "logs/node.log",
        "metrics/metrics.txt",
    ] {
        assert!(p.iter().any(|x| x == want), "{want} missing in {p:?}");
    }
    for no in ["stats/top.json", "queries/sample.json"] {
        assert!(
            !p.iter().any(|x| x == no),
            "{no} must not be in a strict package"
        );
    }
    let all = everything(&out);
    for gone in [
        "hunter2hunter2",
        "abc123secretprofile",
        "10.23.45.167",
        "Living-TV",
        "home-pi",
        "acme-dns",
        "chatter",
    ] {
        assert!(!all.contains(gone), "{gone} survived at strict:\n{all}");
    }
    assert!(
        all.contains("upstream failed"),
        "the warning stays, redacted:\n{all}"
    );
    assert_eq!(out.manifest["level"], "strict");
    assert!(out.id.is_none());
}

#[test]
fn ops_011_standard_adds_info_lines_the_top_lists_and_the_query_sample() {
    let _s = serial();
    let b = backend(TOML);
    support_log::global()
        .push("2026-11-16T04:56:33.000Z  INFO standard keeps this line".to_owned());
    let out = build(&b, &req("standard", 5, false), false).unwrap();
    let all = everything(&out);
    assert!(all.contains("standard keeps this line"), "{all}");
    let listed: Vec<&str> = out.manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["path"].as_str())
        .collect();
    for want in ["stats/top.json", "queries/sample.json"] {
        assert!(
            listed.contains(&want),
            "{want} not in the manifest: {listed:?}"
        );
    }
    for gone in ["hunter2hunter2", "Living-TV"] {
        assert!(!all.contains(gone), "{gone} survived at standard");
    }
}

#[test]
fn ops_011_none_keeps_real_values_but_never_secrets() {
    let _s = serial();
    let b = backend(TOML);
    support_log::global().push("2026-11-16T04:56:34.000Z  WARN none keeps Living-TV at 10.23.45.167 and drops hunter2hunter2".to_owned());
    let out = build(&b, &req("none", 0, false), false).unwrap();
    let all = everything(&out);
    assert!(
        all.contains("Living-TV") && all.contains("10.23.45.167"),
        "{all}"
    );
    assert!(!all.contains("hunter2hunter2"), "{all}");
    assert!(out.file_name.contains("home-pi"), "{}", out.file_name);
}

#[test]
fn ops_011_a_dry_run_has_the_manifest_and_no_archive() {
    let _s = serial();
    let out = build(&backend(TOML), &req("strict", 0, true), true).unwrap();
    assert_eq!(out.archive, Vec::<u8>::new());
    assert!(out.id.is_none(), "a dry run holds no map");
    assert!(
        out.manifest["files"]
            .as_array()
            .is_some_and(|f| f.len() >= 6),
        "{}",
        out.manifest
    );
}

#[test]
fn ops_011_the_map_is_held_for_one_download_of_that_package() {
    let _s = serial();
    let out = build(&backend(TOML), &req("strict", 0, true), false).unwrap();
    let id = out.id.clone().expect("keepMap holds a map");
    assert_eq!(take_map("not-the-id"), None, "a wrong ID takes nothing");
    let map = take_map(&id).expect("the right ID gets it");
    assert!(
        map.contains("\tLiving-TV\n") && map.contains("\t10.23.45.167\n"),
        "{map}"
    );
    assert_eq!(take_map(&id), None, "once");
    // A newer package replaces the map.
    let first = build(&backend(TOML), &req("strict", 0, true), false)
        .unwrap()
        .id
        .unwrap();
    let second = build(&backend(TOML), &req("strict", 0, true), false)
        .unwrap()
        .id
        .unwrap();
    assert_eq!(take_map(&first), None);
    assert!(take_map(&second).is_some());
}

#[test]
fn ops_011_one_package_at_a_time() {
    let _s = serial();
    let _hold = BusyGuard::take().expect("nothing else is running");
    let e = build(&backend(TOML), &req("strict", 0, false), false).unwrap_err();
    assert_eq!(e.code, Code::Conflict);
    assert!(e.hint.is_some());
}

#[test]
fn ops_011_a_map_expires_after_ten_minutes() {
    let _s = serial();
    *held() = Some(Held {
        id: "x".to_owned(),
        text: "device-1\tpi\n".to_owned(),
        made: Instant::now(),
    });
    let later = Instant::now() + MAP_TTL + Duration::from_secs(1);
    assert_eq!(take_map_at("x", later), None, "expired");
    assert_eq!(take_map("x"), None, "and gone");
    *held() = Some(Held {
        id: "x".to_owned(),
        text: "t".to_owned(),
        made: Instant::now(),
    });
    let soon = Instant::now() + Duration::from_secs(60);
    assert_eq!(
        take_map_at("x", soon).as_deref(),
        Some("t"),
        "still good after a minute"
    );
}

#[test]
fn ops_011_a_slow_collector_is_left_behind_and_the_rest_carry_on() {
    let _s = serial();
    let me = Arc::new(backend(TOML));
    let started = Instant::now();
    let slow = gather_for(Duration::from_millis(60), &me, started, |_| {
        std::thread::sleep(Duration::from_millis(600));
        Value::Null
    });
    let why = slow.unwrap_err();
    assert!(why.starts_with("timed out"), "{why}");
    // The next one still runs.
    let fast = gather_for(
        Duration::from_secs(2),
        &me,
        started,
        |_| json!({ "ok": true }),
    );
    assert_eq!(fast.unwrap()["ok"], true);
    // And a package whose collector timed out names it as missing instead of failing.
    let mut known = Known::new();
    known.add(Category::Device, "pi-box");
    let mut pkg = wrendns_support::package::Package::new(
        wrendns_support::package::Options {
            level: Level::Strict,
            key: [1; 32],
            reveal: Vec::new(),
            created_unix: 0,
            created: "t".to_owned(),
            max_bytes: MAX_BYTES,
            keyed_labels: false,
        },
        &known,
    )
    .unwrap();
    file(
        &mut pkg,
        "x.json",
        "slow",
        Err("timed out after 5 s".to_owned()),
    );
    let done = pkg.finish();
    assert_eq!(
        done.manifest.files[0].note.as_deref(),
        Some("timed out after 5 s")
    );
}

#[test]
fn ops_012_the_newest_watchdog_dump_is_in_the_package_and_its_log_waits_for_standard() {
    let _s = serial();
    let dir = tempfile::tempdir().unwrap();
    let toml = format!(
        "[node]\nname = \"home-pi\"\ndata_dir = \"{}\"\n",
        dir.path().display()
    );
    let wd = dir.path().join("watchdog");
    crate::watchdog::write_dump(&wd, 1_800_000_000, "old dump\n== log, last 0 lines\n").unwrap();
    let report = crate::watchdog::Report {
        time: "2026-11-16T13:37:00.000Z".to_owned(),
        reason: vec!["runtime: the runtime did not run a task for 61 s (limit 60 s)".to_owned()],
        threads: vec![crate::watchdog::ThreadRow {
            tid: 7,
            name: "wrendns-rt".to_owned(),
            state: 'S',
            wchan: "futex_wait_queue".to_owned(),
            syscall: "202".to_owned(),
            utime: 1,
            stime: 1,
        }],
        log: vec!["2026-11-16T13:36:00.000Z  INFO client 10.23.45.167 asked".to_owned()],
        ..crate::watchdog::Report::default()
    };
    crate::watchdog::write_dump(&wd, 1_800_000_600, &crate::watchdog::render_report(&report))
        .unwrap();
    let b = backend(&toml);

    let strict = build(&b, &req("strict", 0, false), false).unwrap();
    let text = read_tar_gz(&strict.archive)
        .unwrap()
        .into_iter()
        .find(|e| e.path == "watchdog/latest-dump.txt")
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
        .expect("the dump is in a strict package");
    assert!(text.contains("did not run a task for 61 s"), "{text}");
    assert!(text.contains("wrendns-rt"), "{text}");
    assert!(!text.contains("old dump"), "only the newest: {text}");
    assert!(
        !text.contains("10.23.45.167") && !text.contains("asked"),
        "no log at strict: {text}"
    );
    assert!(text.contains("left out at the strict level"), "{text}");

    let standard = build(&b, &req("standard", 0, false), false).unwrap();
    let text = read_tar_gz(&standard.archive)
        .unwrap()
        .into_iter()
        .find(|e| e.path == "watchdog/latest-dump.txt")
        .map(|e| String::from_utf8_lossy(&e.data).into_owned())
        .unwrap();
    assert!(
        text.contains("asked"),
        "standard keeps the log lines: {text}"
    );
    assert!(
        !text.contains("10.23.45.167"),
        "redacted like the log: {text}"
    );

    // A node that never wrote one has no such file.
    let plain = build(&backend(TOML), &req("strict", 0, false), false).unwrap();
    assert!(!paths(&plain).iter().any(|p| p.starts_with("watchdog/")));
}

// REQ: OBS-009 — `lists()` carries this node's own hits, by list name. The package reads `lists()`
// directly (`GET /api/v1/lists` swaps in the cluster's totals), so without this every list in a
// package would say it had no hits.
#[test]
fn obs_009_lists_carry_this_nodes_hits_by_name() {
    let b = backend(
        "[[list]]\nname = \"ads\"\nrules = [\"ads.example.com\"]\n\
         [[list]]\nname = \"quiet\"\nrules = [\"quiet.example.com\"]\n",
    );
    b.src.shadow.note_decided("ads");
    b.src.shadow.note_decided("ads");
    let hits: Vec<(String, u64)> = wrendns_api::Backend::lists(&b)
        .into_iter()
        .map(|l| (l.name, l.hits))
        .collect();
    assert_eq!(hits, [("ads".to_owned(), 2), ("quiet".to_owned(), 0)]);
}

// REQ: CLD-902 (T36.5) — `<data_dir>/cloud/` never reaches a support package, live or offline,
// at any level: the package reads a short list of files under the data directory, and the cloud
// key, certificate, pins and binding are not on it.
#[test]
fn cld_902_the_cloud_directory_is_not_in_a_support_package() {
    let _s = serial();
    let tmp = tempfile::tempdir().unwrap();
    let cloud = tmp.path().join("cloud");
    std::fs::create_dir_all(&cloud).unwrap();
    for (n, c) in [
        ("cloud-key.der", "PLANTED-KEY-BYTES-0a1b2c3d4e5f"),
        (
            "cloud-cert.json",
            "{\"chain\":[\"PLANTED-CHAIN-BYTES-6a7b8c9d0e1f\"]}",
        ),
        (
            "requests.json",
            "{\"used_tokens\":[\"PLANTED-TOKEN-5566\"]}",
        ),
        ("tunnel-ca.json", "{\"current_spki\":\"PLANTED-PIN-1122\"}"),
        ("binding.json", "{\"slug\":\"PLANTED-SLUG-3344\"}"),
    ] {
        std::fs::write(cloud.join(n), c).unwrap();
    }
    let dir = tmp.path().display().to_string().replace('\\', "/");
    let toml = format!("[node]\nname = \"home-pi\"\ndata_dir = '{dir}'\n");
    let b = backend(&toml);
    for level in ["strict", "standard", "none"] {
        let out = build(&b, &req(level, 0, false), false).unwrap();
        let listed = paths(&out);
        assert!(
            listed.iter().all(|p| !p.contains("cloud")),
            "{level}: {listed:?}"
        );
        let all = everything(&out);
        assert!(!all.contains("PLANTED-"), "{level}: {all}");
    }
    let cfg = b.src.config.load();
    let (pkg, _) = offline(&cfg, &req("none", 0, false)).unwrap();
    let listed = paths(&pkg);
    assert!(listed.iter().all(|p| !p.contains("cloud")), "{listed:?}");
    assert!(!everything(&pkg).contains("PLANTED-"));
}

// REQ: DSC-922 (T42.7 AC 7) - what a linked computer reported is on the package's list of files at no level: no
// serial, host name or resolver of it, with a report in the node's own database.
#[tokio::test]
async fn dsc_922_a_device_report_is_not_in_a_support_package() {
    use wrendns_api::device_link::report;
    let _s = serial();
    let h = crate::credential_tests::harness("");
    let body = serde_json::json!({
        "schema": 1,
        "hostName": { "value": "PLANTED-HOST" },
        "serial": { "value": "PLANTED-SERIAL-77" },
        "adapters": [{ "mac": { "value": "02005e005377" } }],
        "encryptedDns": { "os": { "server": "planted-doh.example" } },
    });
    let r = report::read(body.to_string().as_bytes()).unwrap();
    report::keep(h.auth.state(), "ln_1", &r, 1, 1).unwrap();
    let kept = h.auth.state().meta_prefix("device_links.report.").unwrap();
    assert!(kept[0].1.contains("PLANTED-SERIAL-77"));
    let b = ApiBackend {
        src: Arc::clone(&h.src),
    };
    for level in ["strict", "standard", "none"] {
        let all = everything(&build(&b, &req(level, 0, false), false).unwrap());
        let all = all.to_lowercase();
        for part in ["planted-", "02005e005377", "02:00:5e:00:53:77"] {
            assert!(!all.contains(part), "{level}: {part}");
        }
    }
}

// REQ: OPS-011, OBS-902 (T26.7, ADR-1122 section 2) — the support package treats a row's `answer`
// like its `client`: the sample's destination address is pseudonymized at the standard level (the
// field stays, the address does not), and kept at `none`.
#[test]
fn ops_011_the_answer_address_is_redacted_like_the_client() {
    let _s = serial();
    let dir = tempfile::tempdir().unwrap();
    let mut src = crate::http::tests::sources();
    let mut cfg = wrendns_config::Config::default();
    cfg.node.data_dir = wrendns_config::SafeString::new(dir.path().to_str().unwrap()).unwrap();
    cfg.telemetry.qlog.enabled = true;
    src.config.store(Arc::new(cfg.clone()));
    let (qlog, stats) = crate::server::query_log(&cfg, None);
    src.qlog = stats;
    let ts = crate::annotations::now_ms() * 1_000 - 30_000_000;
    let mut sink = qlog.unwrap();
    let ev = wrendns_telemetry::QueryEvent {
        ts_us: ts,
        client_ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 9],
        client_ref: 0,
        numbered: 0,
        group: 0,
        qtype: 1,
        qclass: 1,
        rcode: Some(0),
        status: wrendns_telemetry::Status::Forwarded,
        proto: wrendns_telemetry::Proto::Udp,
        flags: 0x8180,
        rule: None,
        upstream: 1,
        attempts: 1,
        t_total_us: 900,
        t_upstream_us: 800,
        resp_size: 60,
        answers: 1,
    };
    let name = wrendns_proto::NameBuf::from_presentation("shop.example").unwrap();
    let rec = wrendns_telemetry::event::Record::Query(
        ev,
        wrendns_telemetry::event::Name::from_wire(name.as_wire()),
        wrendns_telemetry::event::Answer::from_bytes(&[93, 184, 216, 34]),
    );
    wrendns_telemetry::ring::Sink::record(&mut *sink, &rec);
    drop(sink); // flushes the block
    let b = ApiBackend { src: Arc::new(src) };
    let out = build(&b, &req("standard", 5, false), false).unwrap();
    let all = everything(&out);
    assert!(
        all.contains("\"answer\""),
        "the field is in the sample: {all}"
    );
    assert!(
        !all.contains("93.184.216.34"),
        "the answer address survived at standard"
    );
    let out = build(&b, &req("none", 5, false), false).unwrap();
    assert!(
        everything(&out).contains("93.184.216.34"),
        "none keeps real values"
    );
}
