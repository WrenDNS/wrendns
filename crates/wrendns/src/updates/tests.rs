use super::*;

fn fixture(name: &str) -> Vec<u8> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/updates")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn test_key() -> String {
    String::from_utf8(fixture("test.pub"))
        .unwrap()
        .trim()
        .to_owned()
}

// REQ: OPS-004 (ADR-046) — a signed index is read; a tampered one, or one signed with another
// key, is rejected.
#[test]
fn ops_004_index_signature_is_checked() {
    let ix = verified(
        &test_key(),
        &fixture("releases.json"),
        &fixture("releases.json.minisig"),
    )
    .unwrap();
    assert_eq!(ix.version, "0.1.0-edge.60");
    assert_eq!(ix.channel, "edge");
    assert!(
        verified(
            &test_key(),
            &fixture("releases-tampered.json"),
            &fixture("releases.json.minisig")
        )
        .is_err()
    );
    // The real release key doesn't vouch for the test index.
    assert!(
        verified(
            RELEASE_KEY,
            &fixture("releases.json"),
            &fixture("releases.json.minisig")
        )
        .is_err()
    );
}

// An older edge build sees the newer one; same version is up to date; a dev build is newer.
#[test]
fn ops_004_versions_compare_within_a_channel() {
    assert_eq!(compare("0.1.0-edge.47", "0.1.0-edge.60"), "available");
    assert_eq!(compare("0.1.0-edge.60", "0.1.0-edge.60"), "up_to_date");
    assert_eq!(compare("0.1.0-edge.61", "0.1.0-edge.60"), "newer");
    assert_eq!(compare("0.1.0", "0.1.1"), "available");
    assert_eq!(compare("0.2.0", "0.1.9"), "newer");
    assert_eq!(
        compare("0.1.0-edge.99", "0.1.0"),
        "available",
        "the release beats its edge builds"
    );
    assert_eq!(compare("dev", "0.1.0-edge.60"), "newer");
    // REQ: CLU-005 (T21.6, ADR-948) — an unstamped build's `<version>-dev` is not an edge run, so it
    // reads as newer than the index, the same as a bare `dev`.
    assert_eq!(compare("0.8.0-dev", "0.8.0"), "newer");
}

#[test]
fn ops_004_update_instructions_per_install_type() {
    assert!(how("native", "edge").contains("self-update --channel edge"));
    assert!(how("native", "stable").contains("self-update --restart"));
    assert!(how("container", "edge").contains(":edge"));
    assert!(how("helm", "stable").contains("helm upgrade"));
}

/// REQ: OPS-004 — "Check now" with checks off fetches nothing and keeps the status `off`.
#[tokio::test]
async fn ops_004_check_now_respects_check_off() {
    let status = Arc::new(Mutex::new(initial(false)));
    // An unreachable index: a fetch would fail and set `error`.
    let st = check_now(
        Arc::clone(&status),
        false,
        Some("http://127.0.0.1:9/releases.json".into()),
    )
    .await;
    assert_eq!(st.state, "off");
    assert_eq!(st.error, None);
    assert_eq!(st.checked_unix_seconds, None);
}

/// REQ: OPS-004 (ADR-1125 point 31) — the next check follows the interval; after a failure, the
/// interval or an hour, whichever is shorter.
#[test]
fn ops_004_check_wait_follows_interval_and_failure_retries_within_an_hour() {
    let day = Duration::from_hours(24);
    let quarter = Duration::from_mins(15);
    assert_eq!(wait_after(true, day), day);
    assert_eq!(wait_after(false, day), Duration::from_hours(1));
    assert_eq!(wait_after(true, quarter), quarter);
    assert_eq!(wait_after(false, quarter), quarter);
}

/// REQ: CLU-902 (ADR-1125 point 31) — a plan reads the index again when the last check is a minute
/// old or more (or none was made), and not before.
#[tokio::test]
async fn clu_902_plan_refreshes_stale_index() {
    assert!(stale(None, 1_000));
    assert!(stale(Some(1_000 - 60), 1_000));
    assert!(stale(Some(1), 1_000));
    assert!(!stale(Some(1_000 - 59), 1_000));
    assert!(!stale(Some(1_000), 1_000));
    let ran = std::sync::atomic::AtomicBool::new(false);
    refresh_if_stale(Some(900), 1_000, async {
        ran.store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    assert!(ran.load(std::sync::atomic::Ordering::SeqCst));
    ran.store(false, std::sync::atomic::Ordering::SeqCst);
    refresh_if_stale(Some(990), 1_000, async {
        ran.store(true, std::sync::atomic::Ordering::SeqCst);
    })
    .await;
    assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
}

/// REQ: CLU-902 (ADR-1125 point 31) — a refresh that never answers is given up on at the bound, so
/// a plan goes on from the index already held; one that answers in time is waited for.
#[tokio::test(start_paused = true)]
async fn clu_902_a_stalled_refresh_is_bounded() {
    let gave_up = !bounded(PLAN_REFRESH_TIMEOUT, std::future::pending::<()>()).await;
    assert!(gave_up);
    assert!(bounded(PLAN_REFRESH_TIMEOUT, async {}).await);
    assert!(PLAN_REFRESH_TIMEOUT < CHECK_TIMEOUT);
}
