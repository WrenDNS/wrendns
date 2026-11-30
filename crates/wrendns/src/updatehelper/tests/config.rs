// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-903 (T43.1 AC 3) — what the helper reads about the node, from root's inputs only:
//! the configuration files resolved as the node resolves them, read under the trust rules and
//! failing closed; the off switches; the index URL; the service's environment in systemd's
//! order (the manager's, the unit's `Environment=`, its `EnvironmentFile=`).

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

use super::fakes::{Fixture, Release, exec_line, mkdir, write};
use crate::updatehelper::Code;
use crate::updatehelper::state::JobState;
use crate::updatehelper::unitview::{
    config_args, parse_env_file, parse_environment, parse_exec_start, parse_manager_env,
};

fn installs(fx: &Fixture) {
    fx.later();
    fx.helper().install("1.5.0").unwrap();
}

fn refused(fx: &Fixture, code: Code) {
    fx.later();
    let before = fx.server.count();
    fx.refused("1.5.0", code);
    assert_eq!(fx.server.count(), before, "{code:?} made a request");
}

fn set_args(fx: &Fixture, args: &str) {
    let exe = fx.paths.exe();
    fx.systemd
        .set(|u| u.exec_start = vec![exec_line(&exe, args)]);
}

/// A configuration file that cannot be trusted refuses every install, while `status` and the
/// job verbs still work.
fn untrusted_but_serving(fx: &Fixture, setup: impl FnOnce(&Path), undo: impl FnOnce(&Path)) {
    installs(fx);
    let st = fx.state();
    let job = st.journal().unwrap().job.unwrap().id;
    setup(&fx.paths.default_config);
    fx.helper()
        .ready(&job, fx.systemd.unit.borrow().main_pid)
        .unwrap();
    assert_eq!(fx.helper().start_check(&job).unwrap(), JobState::Probation);
    assert!(fx.helper().status().is_ok());
    fx.helper().commit(&job).unwrap();
    // Back to the old binary, then the next install is refused.
    std::fs::copy(fx.paths.prev(), fx.paths.exe()).unwrap();
    refused(fx, Code::ConfigUntrusted);
    undo(&fx.paths.default_config);
}

// REQ: OPS-903 — a configuration file that is a link, group-writable, in a group-writable
// directory, not owned by root, unreadable or not parsing is `config_untrusted`.
#[test]
fn ops_903_untrusted_configuration_refuses_installs_only() {
    let fx = Fixture::new();
    let good = b"[updates]\ncheck = true\n";
    untrusted_but_serving(
        &fx,
        |p| {
            let real = p.with_extension("real");
            std::fs::rename(p, &real).unwrap();
            std::os::unix::fs::symlink(&real, p).unwrap();
        },
        |p| {
            std::fs::remove_file(p).unwrap();
            std::fs::rename(p.with_extension("real"), p).unwrap();
        },
    );
    untrusted_but_serving(
        &fx,
        |p| std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o664)).unwrap(),
        |p| std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o640)).unwrap(),
    );
    untrusted_but_serving(
        &fx,
        |p| mkdir(p.parent().unwrap(), 0o775),
        |p| mkdir(p.parent().unwrap(), 0o755),
    );
    untrusted_but_serving(
        &fx,
        |p| {
            std::fs::remove_file(p).unwrap();
            std::fs::create_dir(p).unwrap();
        },
        |p| {
            std::fs::remove_dir(p).unwrap();
            write(p, good, 0o640);
        },
    );
    untrusted_but_serving(
        &fx,
        |p| write(p, b"[updates\nfrom_ui = true\n", 0o640),
        |p| write(p, good, 0o640),
    );
}

// REQ: OPS-903 — a configuration file not owned by root (this case needs root to give the file
// to another user, so it runs in the build container and CI's root jobs).
#[test]
fn ops_903_configuration_not_owned_by_root_is_untrusted() {
    let fx = Fixture::new();
    if std::fs::metadata(fx.root()).unwrap().uid() != 0 {
        eprintln!("skipped: needs root to chown");
        return;
    }
    std::os::unix::fs::chown(&fx.paths.default_config, Some(12345), None).unwrap();
    refused(&fx, Code::ConfigUntrusted);
    std::os::unix::fs::chown(&fx.paths.default_config, Some(0), None).unwrap();
    installs(&fx);
}

// REQ: OPS-903 — a missing file means its keys are unset; `from_ui = false` in it is
// `disabled`; an `index_url` that is not `https` is `config_untrusted`.
#[test]
fn ops_903_configuration_keys() {
    let fx = Fixture::new();
    std::fs::remove_file(&fx.paths.default_config).unwrap();
    installs(&fx);
    let job = fx.state().journal().unwrap().job.unwrap().id;
    fx.helper()
        .ready(&job, fx.systemd.unit.borrow().main_pid)
        .unwrap();
    fx.helper().start_check(&job).unwrap();
    fx.helper().commit(&job).unwrap();
    std::fs::copy(fx.paths.prev(), fx.paths.exe()).unwrap();
    write(
        &fx.paths.default_config,
        b"[updates]\nfrom_ui = false\n",
        0o640,
    );
    refused(&fx, Code::Disabled);
    write(
        &fx.paths.default_config,
        b"[updates]\nindex_url = \"http://releases.example.net/stable/releases.json\"\n",
        0o640,
    );
    refused(&fx, Code::ConfigUntrusted);
}

// REQ: OPS-903 — `WRENDNS_UPDATES_FROM_UI=false` in the unit's `Environment=` and in an
// `EnvironmentFile=` (read under the file rules) each give `disabled`.
#[test]
fn ops_903_unit_environment_turns_installs_off() {
    let fx = Fixture::new();
    fx.systemd
        .set(|u| u.environment = "WRENDNS_INSTALL=native WRENDNS_UPDATES_FROM_UI=false".into());
    refused(&fx, Code::Disabled);
    fx.systemd
        .set(|u| u.environment = "WRENDNS_INSTALL=native".into());
    let envf = fx.root().join("etc/default-wrendns");
    write(&envf, b"# off\nWRENDNS_UPDATES_FROM_UI=\"false\"\n", 0o644);
    fx.systemd
        .set(|u| u.env_files = vec![format!("{} (ignore_errors=no)", envf.display())]);
    refused(&fx, Code::Disabled);
    std::fs::set_permissions(&envf, std::fs::Permissions::from_mode(0o664)).unwrap();
    refused(&fx, Code::ConfigUntrusted);
    // A missing environment file sets nothing.
    std::fs::remove_file(&envf).unwrap();
    installs(&fx);
}

// REQ: OPS-903 — the manager's environment is read, the unit's `Environment=` overrides it and
// its `EnvironmentFile=` overrides both.
#[test]
fn ops_903_manager_environment_and_its_precedence() {
    let fx = Fixture::new();
    fx.systemd
        .set(|u| u.manager_env = "LANG=C\nWRENDNS_UPDATES_FROM_UI=false\n".into());
    refused(&fx, Code::Disabled);
    fx.systemd
        .set(|u| u.environment = "WRENDNS_UPDATES_FROM_UI=true WRENDNS_INSTALL=native".into());
    installs(&fx);
    let job = fx.state().journal().unwrap().job.unwrap().id;
    fx.helper()
        .ready(&job, fx.systemd.unit.borrow().main_pid)
        .unwrap();
    fx.helper().start_check(&job).unwrap();
    fx.helper().commit(&job).unwrap();
    std::fs::copy(fx.paths.prev(), fx.paths.exe()).unwrap();
    let envf = fx.root().join("etc/default-wrendns");
    write(&envf, b"WRENDNS_UPDATES_FROM_UI=false\n", 0o644);
    fx.systemd
        .set(|u| u.env_files = vec![format!("{} (ignore_errors=yes)", envf.display())]);
    refused(&fx, Code::Disabled);
}

// REQ: OPS-903 — `WRENDNS_UPDATES_INDEX_URL` in the unit's environment (or the manager's) is
// the index fetched, and must be `https`.
#[test]
fn ops_903_index_url_from_the_unit_environment() {
    let fx = Fixture::new();
    let ix = Release::new("1.5.0").index_json();
    fx.server
        .put("/mirror/releases.json.minisig", fx.signer.sign(&ix));
    fx.server.put("/mirror/releases.json", ix);
    fx.server
        .put("/mirror/wrendns-x86_64-linux", Release::new("1.5.0").binary);
    fx.systemd.set(|u| {
        u.environment =
            "WRENDNS_UPDATES_INDEX_URL=https://releases.example.net/mirror/releases.json".into();
    });
    installs(&fx);
    assert!(fx.fetcher.urls.borrow()[0].contains("/mirror/releases.json"));
    let job = fx.state().journal().unwrap().job.unwrap().id;
    fx.helper()
        .ready(&job, fx.systemd.unit.borrow().main_pid)
        .unwrap();
    fx.helper().start_check(&job).unwrap();
    fx.helper().commit(&job).unwrap();
    std::fs::copy(fx.paths.prev(), fx.paths.exe()).unwrap();
    fx.systemd.set(|u| {
        u.environment =
            "WRENDNS_UPDATES_INDEX_URL=http://releases.example.net/mirror/releases.json".into();
    });
    refused(&fx, Code::ConfigUntrusted);
    fx.systemd.set(|u| {
        u.environment = String::new();
        u.manager_env = "WRENDNS_UPDATES_INDEX_URL=ftp://releases.example.net/x\n".into();
    });
    refused(&fx, Code::ConfigUntrusted);
}

// REQ: OPS-903 — the list of files matches the node's: two `-c` files merged in order.
#[test]
fn ops_903_two_config_files_merge_in_order() {
    let fx = Fixture::new();
    let a = fx.root().join("etc/wrendns/a.toml");
    let b = fx.root().join("etc/wrendns/b.toml");
    write(&a, b"[updates]\nfrom_ui = true\n", 0o640);
    write(&b, b"[updates]\nfrom_ui = false\n", 0o640);
    set_args(
        &fx,
        &format!("run -c {} --config={}", a.display(), b.display()),
    );
    let h = fx.helper();
    let inputs = h.inputs(&fx.state(), &h.unit_props().unwrap()).unwrap();
    assert_eq!(inputs.files, vec![a.clone(), b.clone()]);
    refused(&fx, Code::Disabled);
    write(&a, b"[updates]\nfrom_ui = false\n", 0o640);
    write(&b, b"[updates]\nfrom_ui = true\n", 0o640);
    set_args(
        &fx,
        &format!("run --config {} -c={}", a.display(), b.display()),
    );
    installs(&fx);
}

// REQ: OPS-903 — with no `-c`, `WRENDNS_CONFIG` in the unit's `Environment=` names the file;
// with neither, the pre-rename path is read while the new one does not exist.
#[test]
fn ops_903_config_from_wrendns_config_and_the_pre_rename_path() {
    let fx = Fixture::new();
    let env_file = fx.root().join("etc/wrendns/from-env.toml");
    write(&env_file, b"[updates]\nfrom_ui = false\n", 0o640);
    set_args(&fx, "run");
    fx.systemd
        .set(|u| u.environment = format!("WRENDNS_CONFIG={}", env_file.display()));
    refused(&fx, Code::Disabled);
    // The pre-rename variable is taken as the node takes it.
    fx.systemd
        .set(|u| u.environment = format!("TELLTALE_CONFIG={}", env_file.display()));
    refused(&fx, Code::Disabled);
    fx.systemd.set(|u| u.environment = String::new());
    // Neither: the default path; once it is gone, the pre-rename one.
    installs_then_back(&fx);
    std::fs::remove_file(&fx.paths.default_config).unwrap();
    mkdir(fx.paths.legacy_config.parent().unwrap(), 0o755);
    write(
        &fx.paths.legacy_config,
        b"[updates]\nfrom_ui = false\n",
        0o640,
    );
    refused(&fx, Code::Disabled);
}

fn installs_then_back(fx: &Fixture) {
    installs(fx);
    let job = fx.state().journal().unwrap().job.unwrap().id;
    fx.helper()
        .ready(&job, fx.systemd.unit.borrow().main_pid)
        .unwrap();
    fx.helper().start_check(&job).unwrap();
    fx.helper().commit(&job).unwrap();
    std::fs::copy(fx.paths.prev(), fx.paths.exe()).unwrap();
}

// REQ: OPS-903 — an `ExecStart` with a `$`-variable, a `%`-specifier, an argument form the
// helper does not know, a relative path, or more than one command line is `config_untrusted`.
#[test]
fn ops_903_exec_start_the_helper_cannot_reproduce() {
    let fx = Fixture::new();
    let conf = fx.paths.default_config.display().to_string();
    for args in [
        "run -c $CONF".to_owned(),
        "run -c /etc/%i.toml".to_owned(),
        format!("run --verbose -c {conf}"),
        "run -c etc/wrendns.toml".to_owned(),
        format!("serve -c {conf}"),
    ] {
        set_args(&fx, &args);
        refused(&fx, Code::ConfigUntrusted);
    }
    let exe = fx.paths.exe();
    fx.systemd.set(|u| {
        u.exec_start = vec![
            exec_line(&exe, &format!("run -c {conf}")),
            exec_line(&exe, "run"),
        ];
    });
    refused(&fx, Code::ConfigUntrusted);
}

// REQ: OPS-903 — values from a node-managed entry or the helper's own environment never reach
// it: the module reads no environment variable of its own process and nothing under the
// node's data directory (a structural check of its source).
#[test]
fn ops_903_helper_reads_no_environment_or_node_state() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/updatehelper");
    for f in std::fs::read_dir(&dir).unwrap() {
        let p = f.unwrap().path();
        if p.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&p).unwrap();
            for banned in [
                "std::env::var",
                "env::vars",
                "\"state.db\"",
                "/var/lib/wrendns/",
                "/var/lib/wrendns\"",
            ] {
                assert!(!text.contains(banned), "{} uses {banned}", p.display());
            }
        }
    }
    // A node-managed `updates` entry in the node's data directory changes nothing.
    let fx = Fixture::new();
    mkdir(&fx.root().join("var/lib/wrendns"), 0o750);
    write(
        &fx.root().join("var/lib/wrendns/state.db"),
        b"from_ui = false",
        0o640,
    );
    installs(&fx);
}

// REQ: OPS-903 — the parsers of systemd's view.
#[test]
fn ops_903_systemd_view_parsers() {
    let exe = Path::new("/usr/local/bin/wrendns");
    let cmds = parse_exec_start(&exec_line(exe, "run -c /etc/wrendns/wrendns.toml")).unwrap();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].path, "/usr/local/bin/wrendns");
    assert_eq!(
        config_args(&cmds[0].argv).unwrap(),
        vec![std::path::PathBuf::from("/etc/wrendns/wrendns.toml")]
    );
    assert!(parse_exec_start("{ path=/x ; argv[]=/x run -c \"/a b\" ; }").is_err());
    let env = parse_environment(r#"A=1 "B=two words" C=x\ y"#).unwrap();
    assert_eq!(
        env,
        vec![
            ("A".into(), "1".into()),
            ("B".into(), "two words".into()),
            ("C".into(), "x y".into())
        ]
    );
    assert!(parse_environment("\"A=open").is_err());
    assert!(parse_environment("1A=x").is_err());
    let f = parse_env_file("# c\n; c\n\nA=1\nB = 'q w'\nC=\"x\\\"y\"\n").unwrap();
    assert_eq!(f[1], ("B".into(), "q w".into()));
    assert_eq!(f[2], ("C".into(), "x\"y".into()));
    assert!(parse_env_file("A=x\\\n").is_err());
    assert!(parse_env_file("export A=1\n").is_err());
    assert!(parse_manager_env("WRENDNS_CONFIG=$'/a\\nb'\n").is_err());
    assert_eq!(parse_manager_env("X=$'ok'\n").unwrap().len(), 1);
    let _ = Duration::ZERO;
}

// REQ: OPS-903 (design 4.3) — an `EnvironmentFile=` glob, which systemd expands and `systemctl
// show` prints unexpanded, is a list the helper cannot reproduce: `config_untrusted`, never
// "unset" (its files may hold `WRENDNS_UPDATES_FROM_UI=false`).
#[test]
fn ops_903_environment_file_glob_is_untrusted() {
    let fx = Fixture::new();
    let d = fx.root().join("etc/wrendns/env.d");
    mkdir(&d, 0o755);
    write(&d.join("a.conf"), b"WRENDNS_UPDATES_FROM_UI=false\n", 0o600);
    for pattern in ["*.conf", "a.con?", "[a].conf"] {
        let p = d.join(pattern);
        fx.systemd
            .set(|u| u.env_files = vec![format!("{} (ignore_errors=yes)", p.display())]);
        refused(&fx, Code::ConfigUntrusted);
    }
}

// REQ: OPS-903 (ADR-1124 point 8) — a line of an `EnvironmentFile=` that is not an assignment
// is refused by its number; nothing of its content reaches the sentence.
#[test]
fn ops_903_environment_file_errors_quote_no_content() {
    let fx = Fixture::new();
    let envf = fx.root().join("etc/wrendns/env");
    write(&envf, b"# secrets\nexport TOKEN=s3cr3t-value\n", 0o600);
    fx.systemd
        .set(|u| u.env_files = vec![format!("{} (ignore_errors=no)", envf.display())]);
    fx.later();
    let r = fx.refused("1.5.0", Code::ConfigUntrusted);
    assert!(r.sentence.contains("line 2"), "{r}");
    assert!(
        !r.sentence.contains("TOKEN") && !r.sentence.contains("s3cr3t"),
        "{r}"
    );
    let e = parse_env_file("A=1\nB C=x\n").unwrap_err();
    assert!(e.starts_with("line 2:") && !e.contains("B C"), "{e}");
}

// REQ: OPS-903 (ADR-1124 point 3) — with no `-c` and no `WRENDNS_CONFIG`, a default file
// absent from a directory the node user could write is not "unset": the directory is walked
// and refused, so removing the file cannot turn the off switch off.
#[test]
fn ops_903_absent_default_file_in_an_untrusted_directory() {
    let fx = Fixture::new();
    set_args(&fx, "run");
    std::fs::remove_file(&fx.paths.default_config).unwrap();
    installs_then_back(&fx);
    mkdir(fx.paths.default_config.parent().unwrap(), 0o775);
    refused(&fx, Code::ConfigUntrusted);
    mkdir(fx.paths.default_config.parent().unwrap(), 0o755);
    installs(&fx);
}
