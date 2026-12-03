// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: OPS-008, CLU-903 - the DHCP lease store, the record file, the first-start marker and the
//! settle-deadline file (`docs/design/dhcp.md` section 4.5 rules 2, 6, 7 and section 9.1).

#![allow(clippy::unwrap_used, clippy::many_single_char_names)]

use std::net::Ipv4Addr;

use wrendns_dhcp::types::{
    BootMs, ChainEntry, ClientKey, Gen, HOUR, LeaseRow, LeaseState, MIN, NodeRecord, Stamp, Wait,
    WaitCause, WriteOrder,
};
use wrendns_store::dhcp::{
    Batch, DhcpPaths, DhcpStore, DhcpStoreError, Observation, Opened, RecordWrite,
};

fn addr(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n)
}

fn row(n: u8, state: LeaseState, e: i64) -> LeaseRow {
    LeaseRow {
        addr: addr(n),
        client: Some(ClientKey::Mac([2, 0, 0, 0, 0, n])),
        state,
        e: BootMs::new(e),
        p: BootMs::new(e + 10),
        mclt: 15 * MIN,
        lease: HOUR,
        conflict: None,
        h: 0,
        stamp: Stamp {
            g: Gen { owner: 0, id: 7 },
            n: u64::from(n),
        },
        ord: WriteOrder {
            epoch: 1,
            owner: 0,
            seq: 1,
            n: u64::from(n),
        },
    }
}

fn open(dir: &std::path::Path, level: u8) -> (DhcpStore, DhcpPaths) {
    let p = DhcpPaths::in_dir(dir);
    let (s, _) = DhcpStore::open(&p.store, level).unwrap();
    (s, p)
}

#[test]
fn ops_008_store_synchronous_full() {
    let d = tempfile::tempdir().unwrap();
    let (s, p) = open(d.path(), 0);
    assert_eq!(s.synchronous().unwrap(), 2, "FULL");
    drop(s);
    let (s, _) = DhcpStore::open(&p.store, 0).unwrap();
    assert_eq!(s.synchronous().unwrap(), 2, "FULL after a reopen");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&p.store).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600);
    }
}

#[test]
fn ops_008_store_states_round_trip() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, p) = open(d.path(), 0);
    let states = [
        LeaseState::Free,
        LeaseState::Active,
        LeaseState::Expired,
        LeaseState::Released,
        LeaseState::Reset,
        LeaseState::Abandoned,
    ];
    let mut b = Batch::default();
    for (i, st) in states.iter().enumerate() {
        let n = u8::try_from(i + 1).unwrap();
        let mut r = row(n, *st, 1000 * i64::from(n));
        if *st == LeaseState::Free {
            r.client = None;
        }
        if *st == LeaseState::Active {
            r.conflict = Some(ClientKey::Id(vec![1, 2, 3, 4]));
        }
        b.rows.push(r);
    }
    b.reuse.push((addr(3), Some(BootMs::new(555))));
    b.waits.push(Wait {
        cause: WaitCause::Older(Gen { owner: 1, id: 9 }),
        until: BootMs::new(900),
        watch: Some(4),
    });
    b.waits.push(Wait {
        cause: WaitCause::StoreLost,
        until: BootMs::new(901),
        watch: None,
    });
    s.commit(&b, None).unwrap();
    drop(s);

    let (s, _) = DhcpStore::open(&p.store, 0).unwrap();
    let l = s.load().unwrap();
    assert_eq!(l.rows.len(), 6);
    for (i, st) in states.iter().enumerate() {
        let got = &l.rows[i];
        assert_eq!(got.state, *st);
        if *st == LeaseState::Abandoned {
            assert_eq!(got.client, None, "ABANDONED keeps no client");
        } else {
            assert_eq!(got.client, b.rows[i].client);
        }
        if *st != LeaseState::Abandoned {
            assert_eq!(*got, b.rows[i]);
        }
    }
    assert_eq!(l.reuse.get(&addr(3)), Some(&BootMs::new(555)));
    // The watch node is memory only.
    assert_eq!(l.waits.len(), 2);
    assert!(
        l.waits
            .iter()
            .any(|w| w.cause == WaitCause::Older(Gen { owner: 1, id: 9 })
                && w.until == BootMs::new(900)
                && w.watch.is_none())
    );

    // OFFERED is memory only: refused.
    let mut s = s;
    let bad = Batch {
        rows: vec![row(9, LeaseState::Offered, 5)],
        ..Batch::default()
    };
    assert!(matches!(
        s.commit(&bad, None),
        Err(DhcpStoreError::BadRow(_))
    ));
}

#[test]
fn ops_008_store_created_then_existing() {
    let d = tempfile::tempdir().unwrap();
    let p = DhcpPaths::in_dir(d.path());
    let (s, o) = DhcpStore::open(&p.store, 0).unwrap();
    assert_eq!(o, Opened::Created);
    drop(s);
    let (_s, o) = DhcpStore::open(&p.store, 0).unwrap();
    assert_eq!(o, Opened::Existing);
}

#[test]
fn ops_008_store_unreadable_is_distinct_error() {
    let d = tempfile::tempdir().unwrap();
    let p = DhcpPaths::in_dir(d.path());
    std::fs::write(&p.store, vec![0xABu8; 8192]).unwrap();
    let e = DhcpStore::open(&p.store, 0).unwrap_err();
    assert!(e.is_unreadable(), "{e}");
    assert!(matches!(e, DhcpStoreError::Unreadable(_)));

    // A truncated real store is unreadable as well, and a write failure is a different error.
    let d2 = tempfile::tempdir().unwrap();
    let p2 = DhcpPaths::in_dir(d2.path());
    let (mut s, _) = DhcpStore::open(&p2.store, 0).unwrap();
    s.commit(
        &Batch {
            rows: vec![row(1, LeaseState::Active, 10)],
            ..Batch::default()
        },
        None,
    )
    .unwrap();
    drop(s);
    let bytes = std::fs::read(&p2.store).unwrap();
    std::fs::write(&p2.store, &bytes[..bytes.len() / 2]).unwrap();
    for ext in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{ext}", p2.store.display()));
    }
    let r = DhcpStore::open(&p2.store, 0);
    match r {
        Err(e) => assert!(e.is_unreadable(), "{e}"),
        Ok((s, _)) => assert!(s.load().is_err_and(|e| e.is_unreadable())),
    }
    assert!(!DhcpStoreError::BadRow("x".into()).is_unreadable());
    assert!(!DhcpStoreError::TooNew(9).is_unreadable());
}

#[test]
fn ops_008_store_level2_keeps_no_host_name() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, _) = open(d.path(), 2);
    let mut b = Batch::default();
    b.rows.push(row(1, LeaseState::Active, 100));
    b.names.push((addr(1), Some("laptop".into())));
    b.last_clients
        .push((addr(1), Some((ClientKey::Mac([9; 6]), BootMs::new(50)))));
    b.observations.push(Observation {
        at: BootMs::new(60),
        kind: "server-seen".into(),
        detail: "192.0.2.77 offered".into(),
    });
    s.commit(&b, None).unwrap();
    let l = s.load().unwrap();
    assert!(l.names.is_empty());
    assert!(l.last_clients.is_empty());
    assert_eq!(l.observations.len(), 1);
    assert_eq!(l.observations[0].detail, "");

    // Level 0 keeps them; lowering the level to 2 and pruning drops them.
    s.set_level(0);
    s.commit(&b, None).unwrap();
    let l = s.load().unwrap();
    assert_eq!(l.names.get(&addr(1)).map(String::as_str), Some("laptop"));
    assert_eq!(l.last_clients.len(), 1);
    s.set_level(2);
    let pr = s.prune(BootMs::new(100)).unwrap();
    assert_eq!((pr.names, pr.last_clients), (1, 1));
    assert!(s.load().unwrap().names.is_empty());
}

#[test]
fn ops_008_store_prunes_old_clients_and_observations() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, _) = open(d.path(), 0);
    let day = 24 * HOUR;
    let now = BootMs::new(100 * day);
    let mut b = Batch::default();
    b.last_clients
        .push((addr(1), Some((ClientKey::Mac([1; 6]), now.plus(-31 * day)))));
    b.last_clients
        .push((addr(2), Some((ClientKey::Mac([2; 6]), now.plus(-29 * day)))));
    for (days, k) in [(8, "old"), (6, "new")] {
        b.observations.push(Observation {
            at: now.plus(-days * day),
            kind: k.into(),
            detail: String::new(),
        });
    }
    s.commit(&b, None).unwrap();
    s.prune(now).unwrap();
    let l = s.load().unwrap();
    assert_eq!(
        l.last_clients.keys().copied().collect::<Vec<_>>(),
        [addr(2)]
    );
    assert_eq!(l.observations.len(), 1);
    assert_eq!(l.observations[0].kind, "new");
}

#[test]
fn clu_903_chain_entry_per_start_never_pruned() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, p) = open(d.path(), 2);
    for i in 0..3u32 {
        let b = Batch {
            chain: vec![ChainEntry {
                g: Gen {
                    owner: 0,
                    id: 100 + i,
                },
                end_n: u64::from(i) * 10,
                superseded: false,
                placeholder: false,
            }],
            ..Batch::default()
        };
        s.commit(&b, None).unwrap();
        drop(s);
        // A restart: reopen, rewrite, prune at level 2.
        let (mut again, _) = DhcpStore::open(&p.store, 2).unwrap();
        again
            .rewrite_boot_clock(BootMs::new(5), None, None)
            .unwrap();
        again.prune(BootMs::new(10_000_000_000)).unwrap();
        s = again;
    }
    // The end of an earlier generation is updated, not duplicated.
    s.commit(
        &Batch {
            chain: vec![ChainEntry {
                g: Gen { owner: 0, id: 100 },
                end_n: 77,
                superseded: true,
                placeholder: false,
            }],
            ..Batch::default()
        },
        None,
    )
    .unwrap();
    let c = s.load().unwrap().chain;
    assert_eq!(c.len(), 3);
    assert_eq!(c[0].g.id, 100);
    assert_eq!((c[0].end_n, c[0].superseded), (77, true));
    assert_eq!(c[2].g.id, 102);
}

#[test]
fn clu_903_store_rewrite_boot_clock_one_transaction() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, p) = open(d.path(), 0);
    let rec = p.record_file();
    let settle = p.settle_file();
    let mut r = NodeRecord::single(0, 3, 15 * MIN, HOUR);
    r.mclt_win = vec![(10 * MIN, 5 * MIN)];
    r.l_win = vec![(2 * HOUR, 40 * MIN)];
    r.removed_wait.insert(2, 20 * MIN);
    let mut b = Batch::default();
    b.rows.push(row(1, LeaseState::Active, 50_000));
    b.reuse.push((addr(1), Some(BootMs::new(60_000))));
    b.waits.push(Wait {
        cause: WaitCause::NewRecord,
        until: BootMs::new(70_000),
        watch: None,
    });
    b.last_clients
        .push((addr(2), Some((ClientKey::Mac([3; 6]), BootMs::new(40_000)))));
    b.observations.push(Observation {
        at: BootMs::new(45_000),
        kind: "k".into(),
        detail: String::new(),
    });
    s.commit(
        &b,
        Some(RecordWrite {
            file: &rec,
            record: &r,
            now: BootMs::new(30_000),
        }),
    )
    .unwrap();
    settle
        .write(BootMs::new(90_000), BootMs::new(30_000))
        .unwrap();
    s.write_mark(BootMs::new(32_000), Some(&rec), Some(&settle))
        .unwrap();
    assert_eq!(s.mark().unwrap(), Some(BootMs::new(32_000)));

    // The node rebooted: its clock reads 1000. Offset = 1000 - 32000.
    let off = s
        .rewrite_boot_clock(BootMs::new(1000), Some(&rec), Some(&settle))
        .unwrap();
    assert_eq!(off, -31_000);
    let l = s.load().unwrap();
    assert_eq!(l.rows[0].e, BootMs::new(19_000));
    assert_eq!(l.rows[0].p, BootMs::new(19_010));
    assert_eq!(l.reuse[&addr(1)], BootMs::new(29_000));
    assert_eq!(l.waits[0].until, BootMs::new(39_000));
    assert_eq!(l.last_clients[&addr(2)].1, BootMs::new(9_000));
    assert_eq!(l.observations[0].at, BootMs::new(14_000));
    assert_eq!(l.mark, Some(BootMs::new(1000)));
    assert_eq!(settle.read().unwrap(), Some(BootMs::new(59_000)));
    assert_eq!(
        settle.read_with_mark().unwrap(),
        Some((BootMs::new(59_000), BootMs::new(1000)))
    );
    // The record: its mark and window deadlines moved by the same offset; the time left at the
    // mark is what the downtime-free rewrite keeps (5 min was left at 30 s, 2 s have run).
    let back = rec.read().unwrap().unwrap();
    assert_eq!(back.mark, BootMs::new(1000));
    assert_eq!(back.record.mclt_win, vec![(10 * MIN, 5 * MIN - 2000)]);
    assert_eq!(back.record.l_win, vec![(2 * HOUR, 40 * MIN - 2000)]);
    assert_eq!(back.record.removed_wait[&2], 20 * MIN - 2000);
}

#[test]
fn clu_903_store_rewrite_rolls_back_as_one_transaction() {
    // A failure inside the rewrite leaves every time unchanged: break the last statement's table.
    let d = tempfile::tempdir().unwrap();
    let (mut s, p) = open(d.path(), 0);
    let mut b = Batch::default();
    b.rows.push(row(1, LeaseState::Active, 50_000));
    b.waits.push(Wait {
        cause: WaitCause::NewRecord,
        until: BootMs::new(70_000),
        watch: None,
    });
    s.commit(&b, None).unwrap();
    s.write_mark(BootMs::new(1000), None, None).unwrap();
    drop(s);
    let raw = rusqlite::Connection::open(&p.store).unwrap();
    raw.execute_batch("DROP TABLE observations").unwrap();
    drop(raw);
    let (mut s, _) = DhcpStore::open(&p.store, 0).unwrap();
    assert!(s.rewrite_boot_clock(BootMs::new(9000), None, None).is_err());
    let l = s.load();
    // The load fails on the missing table, so read the values directly.
    assert!(l.is_err());
    let raw = rusqlite::Connection::open(&p.store).unwrap();
    let e: i64 = raw
        .query_row("SELECT e FROM leases", [], |r| r.get(0))
        .unwrap();
    let w: i64 = raw
        .query_row("SELECT until FROM waits", [], |r| r.get(0))
        .unwrap();
    let m: String = raw
        .query_row("SELECT value FROM meta WHERE key = 'mark'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!((e, w, m.as_str()), (50_000, 70_000, "1000"));
}

#[test]
fn clu_903_store_rewrite_crash_between_files_and_store_never_double_shifts() {
    // Regression: after a reboot (negative offset), if a crash occurs after record/settle are
    // rewritten and before the SQLite store commits its new mark, the next start must NOT shift
    // record/settle by the negative offset a second time (which would shorten settle_until).
    let d = tempfile::tempdir().unwrap();
    let (mut s, p) = open(d.path(), 0);
    let rec = p.record_file();
    let settle = p.settle_file();
    let mut r = NodeRecord::single(0, 1, 15 * MIN, HOUR);
    r.l_win = vec![(2 * HOUR, 40 * MIN)];
    let mut b = Batch::default();
    b.waits.push(Wait {
        cause: WaitCause::StoreLost,
        until: BootMs::new(1_090_000),
        watch: None,
    });
    s.commit(
        &b,
        Some(RecordWrite {
            file: &rec,
            record: &r,
            now: BootMs::new(1_000_000),
        }),
    )
    .unwrap();
    settle
        .write(BootMs::new(1_090_000), BootMs::new(1_000_000))
        .unwrap();

    // Reboot 1 at now = 5_000 (offset = -995_000): side files rewrite, then crash before store!
    assert_eq!(rec.rewrite_to(BootMs::new(5_000)).unwrap(), Some(-995_000));
    assert_eq!(
        settle.rewrite_to(BootMs::new(5_000)).unwrap(),
        Some(-995_000)
    );
    // Reboot 2 at now = 2_000: full rewrite_boot_clock runs while store still has mark = 1_000_000.
    let off = s
        .rewrite_boot_clock(BootMs::new(2_000), Some(&rec), Some(&settle))
        .unwrap();
    assert_eq!(off, -998_000);
    // Every file keeps the exact 90_000 ms remaining from now = 2_000 (92_000) with zero double shift.
    assert_eq!(s.load().unwrap().waits[0].until, BootMs::new(92_000));
    assert_eq!(settle.read().unwrap(), Some(BootMs::new(92_000)));
    let back = rec.read().unwrap().unwrap();
    assert_eq!(back.mark, BootMs::new(2_000));
    assert_eq!(back.record.l_win, vec![(2 * HOUR, 40 * MIN)]);
}

#[test]
fn clu_903_store_uninitialized_db_reports_created() {
    // Regression: a crash after SQLite creates the file header (non-empty) and before MIGRATION_1
    // commits meta.schema must report Opened::Created, not Opened::Existing, so it cannot mask a
    // lost store.
    let d = tempfile::tempdir().unwrap();
    let p = DhcpPaths::in_dir(d.path());
    let raw = rusqlite::Connection::open(&p.store).unwrap();
    raw.pragma_update(None, "journal_mode", "WAL").unwrap();
    drop(raw);
    assert!(wrendns_store::dhcp::store_present(&p.store));
    let (_s, opened) = DhcpStore::open(&p.store, 0).unwrap();
    assert_eq!(opened, Opened::Created);
}

#[test]
fn clu_903_record_heads_written_with_each_commit() {
    let d = tempfile::tempdir().unwrap();
    let (mut s, p) = open(d.path(), 0);
    let rec = p.record_file();
    assert!(rec.read().unwrap().is_none());
    let mut r = NodeRecord::single(0, 1, 15 * MIN, HOUR);
    for n in 1..=3u64 {
        r.heads.insert(Gen { owner: 0, id: 7 }, n);
        let mut lr = row(1, LeaseState::Active, 1000 * i64::try_from(n).unwrap());
        lr.stamp.n = n;
        let b = Batch {
            rows: vec![lr],
            ..Batch::default()
        };
        s.commit(
            &b,
            Some(RecordWrite {
                file: &rec,
                record: &r,
                now: BootMs::new(i64::try_from(n).unwrap()),
            }),
        )
        .unwrap();
        // The store row and the record's head are both on disk when commit returns.
        let (s2, _) = DhcpStore::open(&p.store, 0).unwrap();
        assert_eq!(s2.load().unwrap().rows[0].stamp.n, n);
        let got = rec.read().unwrap().unwrap();
        assert_eq!(got.record.heads[&Gen { owner: 0, id: 7 }], n);
        assert_eq!(got.mark, BootMs::new(i64::try_from(n).unwrap()));
        assert_eq!(s.mark().unwrap(), Some(got.mark));
    }
    // A store restored from an older copy shows a gap: its head is below the record's.
    let old = d.path().join("old");
    std::fs::create_dir_all(&old).unwrap();
    let (mut os, ops) = open(&old, 0);
    let lr = row(1, LeaseState::Active, 500);
    os.commit(
        &Batch {
            rows: vec![LeaseRow {
                stamp: Stamp {
                    g: Gen { owner: 0, id: 7 },
                    n: 1,
                },
                ..lr
            }],
            ..Batch::default()
        },
        None,
    )
    .unwrap();
    let held = os.load().unwrap().rows[0].stamp.n;
    let recorded = rec.read().unwrap().unwrap().record.heads[&Gen { owner: 0, id: 7 }];
    assert!(held < recorded);
    drop(ops);

    // A record that is not JSON is its own error.
    std::fs::write(&p.record, b"not json").unwrap();
    assert!(matches!(
        rec.read(),
        Err(DhcpStoreError::RecordUnreadable(_))
    ));
}

#[test]
fn clu_903_marker_write_consume_present() {
    let d = tempfile::tempdir().unwrap();
    let p = DhcpPaths::in_dir(d.path());
    let m = p.marker_file();
    assert!(!m.present());
    assert!(!m.consume().unwrap(), "nothing to consume");
    m.write().unwrap();
    assert!(m.present());
    assert!(p.evidence().marker);
    assert!(m.consume().unwrap());
    assert!(!m.present());

    // The evidence is taken before the store is opened.
    let e = p.evidence();
    assert!(!e.store && !e.record && !e.restore_note);
    let (mut s, _) = open(d.path(), 0);
    s.commit(
        &Batch {
            rows: vec![row(1, LeaseState::Active, 5)],
            ..Batch::default()
        },
        Some(RecordWrite {
            file: &p.record_file(),
            record: &NodeRecord::single(0, 1, MIN, HOUR),
            now: BootMs::new(1),
        }),
    )
    .unwrap();
    let e = p.evidence();
    assert!(e.store && e.record);
    p.write_restore_note().unwrap();
    assert!(p.evidence().restore_note);
    p.clear_restore_note().unwrap();
    assert!(!p.evidence().restore_note);
}
