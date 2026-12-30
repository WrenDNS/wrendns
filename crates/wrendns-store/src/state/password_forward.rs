// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: CLU-003 (ADR-045 amended 2026-12-19) — a password change made through a replica.
//!
//! A direct change on the primary ends every other sign-in of the user and keeps the caller's. Made
//! through a replica, the caller's session is in the replica's own database, and the next identity
//! sync would end it with the rest. So the replica **holds** the session while its request is on the
//! way ([`State::hold_session`]) and **settles** it with the answer ([`State::settle_session`]):
//!
//! - the primary changed the password: the row takes the new credentials, the user's other sign-ins
//!   end, the caller's stays;
//! - it did not, or the answer is not known: the session stays only if this user's credentials are
//!   the ones from before the request.
//!
//! The import of identities spares a held session, except for a disabled or replaced account.

use rusqlite::{Connection, OptionalExtension, params};

use super::{Result, State, i};

/// A user's credentials as the primary stored them with a password change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredentials<'a> {
    pub password_hash: &'a str,
    pub password_changed: u64,
    pub sessions_epoch: i64,
}

/// What [`State::change_password`] stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordChanged {
    pub password_changed: u64,
    pub sessions_epoch: i64,
    /// The hashes of the sessions that it ended.
    pub ended: Vec<Vec<u8>>,
}

/// Ends a user's sign-ins except `keep`. A display session belongs to its token, not to them.
/// Returns the ended sessions' hashes.
pub(super) fn end_sign_ins(
    c: &Connection,
    user_id: i64,
    keep: &[Vec<u8>],
) -> rusqlite::Result<Vec<Vec<u8>>> {
    let mut st =
        c.prepare("SELECT id_hash FROM sessions WHERE user_id = ?1 AND display_token IS NULL")?;
    let ended = st
        .query_map([user_id], |r| r.get::<_, Vec<u8>>(0))?
        .filter(|h| !h.as_ref().is_ok_and(|h| keep.contains(h)))
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for h in &ended {
        c.execute("DELETE FROM sessions WHERE id_hash = ?1", [h])?;
    }
    Ok(ended)
}

impl State {
    /// REQ: CLU-003, API-003 — stores a new password, moves the `sessions_epoch` and ends the
    /// user's sign-ins except `keep`, all in one transaction: nobody (an identity sync, a second
    /// change) sees the new password with the old epoch or a session that should have ended.
    ///
    /// `expected`: the password hash that the caller proved to know. `None` is returned, and
    /// nothing changes, when the account is gone, or holds another password by now or is disabled
    /// (a reset by an admin wins over a change that was on its way).
    pub fn change_password(
        &self,
        user_id: i64,
        expected: Option<&str>,
        password_hash: &str,
        now: u64,
        keep: Option<&[u8]>,
    ) -> Result<Option<PasswordChanged>> {
        let conn = self.lock();
        let tx = super::write_tx(&conn)?;
        let sessions_epoch: Option<i64> = tx
            .query_row(
                "UPDATE users SET password_hash = ?2, password_changed = ?3, sessions_epoch = random()
                 WHERE id = ?1 AND (?4 IS NULL OR (password_hash = ?4 AND disabled = 0))
                 RETURNING sessions_epoch",
                params![user_id, password_hash, i(now), expected],
                |r| r.get(0),
            )
            .optional()?;
        let Some(sessions_epoch) = sessions_epoch else {
            return Ok(None);
        };
        let keep: Vec<Vec<u8>> = keep.map(<[u8]>::to_vec).into_iter().collect();
        let ended = end_sign_ins(&tx, user_id, &keep)?;
        tx.commit()?;
        Ok(Some(PasswordChanged {
            password_changed: now,
            sessions_epoch,
            ended,
        }))
    }

    pub(super) fn held_sessions(&self) -> Vec<Vec<u8>> {
        self.held_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Holds a session through the identity sync, until [`Self::settle_session`] (once for each
    /// hold).
    pub fn hold_session(&self, id_hash: &[u8]) {
        self.held_sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(id_hash.to_vec());
    }

    /// Ends the hold on `id_hash`, of the user `user_id` whose credentials were `before` (the
    /// password hash and the sessions epoch) when it began. `new`: what the primary stored for this
    /// session's own change. Returns the hashes of the sessions it ended.
    pub fn settle_session(
        &self,
        user_id: i64,
        id_hash: &[u8],
        before: (&str, i64),
        new: Option<&NewCredentials<'_>>,
    ) -> Result<Vec<Vec<u8>>> {
        let conn = self.lock();
        // Under the database lock, so no import runs between the release and the check.
        {
            let mut held = self
                .held_sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(at) = held.iter().position(|h| h == id_hash) {
                held.swap_remove(at);
            }
        }
        let tx = super::write_tx(&conn)?;
        let now: Option<(String, i64)> = tx
            .query_row(
                "SELECT password_hash, sessions_epoch FROM users WHERE id = ?1",
                [user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let unchanged = now
            .as_ref()
            .is_some_and(|(h, e)| h == before.0 && *e == before.1);
        let ended = match new {
            Some(n) if unchanged => {
                // The sync has not brought the change yet: take it now, as it will.
                tx.execute(
                    "UPDATE users SET password_hash = ?2, password_changed = ?3, sessions_epoch = ?4
                     WHERE id = ?1",
                    params![
                        user_id,
                        n.password_hash,
                        i(n.password_changed),
                        n.sessions_epoch
                    ],
                )?;
                end_sign_ins(&tx, user_id, &[id_hash.to_vec()])?
            }
            // The sync brought exactly this change, and ended the others.
            Some(n)
                if now
                    .as_ref()
                    .is_some_and(|(h, e)| h == n.password_hash && *e == n.sessions_epoch) =>
            {
                Vec::new()
            }
            None if unchanged => Vec::new(),
            // Somebody else's change: it ends this session too.
            _ => {
                tx.execute("DELETE FROM sessions WHERE id_hash = ?1", [id_hash])?;
                vec![id_hash.to_vec()]
            }
        };
        tx.commit()?;
        Ok(ended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A primary and a replica that hold `root`, and the replica's sessions 1 and 2 of that user.
    fn pair() -> (State, State, i64, i64) {
        let (p, r) = (State::in_memory().unwrap(), State::in_memory().unwrap());
        let pid = p.create_user("root", "h1", "admin", false, 1).unwrap().id;
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        let rid = r.user_by_name("root").unwrap().unwrap().id;
        for n in [1u8, 2] {
            r.create_session(&[n; 32], rid, "c", 5, 1000, None).unwrap();
        }
        (p, r, pid, rid)
    }

    fn live(s: &State, n: u8) -> bool {
        s.session(&[n; 32]).unwrap().is_some()
    }

    fn change(p: &State, id: i64, hash: &str) -> (u64, i64) {
        p.set_password(id, hash, 9).unwrap();
        p.delete_user_sessions(id, None).unwrap();
        let u = p.user(id).unwrap().unwrap();
        (u.password_changed, u.sessions_epoch)
    }

    /// REQ: CLU-003 — the caller's session stays and the user's others end, whether the answer or
    /// the identity sync comes first.
    #[test]
    fn clu_003_an_own_password_change_keeps_only_the_callers_session() {
        for sync_first in [false, true] {
            let (p, r, pid, rid) = pair();
            r.hold_session(&[1; 32]);
            let (password_changed, sessions_epoch) = change(&p, pid, "h2");
            let ids = p.export_identities().unwrap();
            if sync_first {
                r.import_identities(&ids).unwrap();
            }
            let new = NewCredentials {
                password_hash: "h2",
                password_changed,
                sessions_epoch,
            };
            r.settle_session(rid, &[1; 32], ("h1", 0), Some(&new))
                .unwrap();
            assert!(live(&r, 1) && !live(&r, 2), "sync first: {sync_first}");
            r.import_identities(&ids).unwrap();
            assert!(live(&r, 1), "a later sync leaves it: {sync_first}");
            change(&p, pid, "h3");
            r.import_identities(&p.export_identities().unwrap())
                .unwrap();
            assert!(!live(&r, 1), "the hold is over");
        }
    }

    /// REQ: CLU-003, API-003 — an admin's reset that lands while the user's own change is on its way
    /// wins: the change proved the old password only. And what a change returns is what it stored.
    #[test]
    fn clu_003_a_reset_wins_over_a_change_that_was_on_its_way() {
        let (p, _, pid, _) = pair();
        for n in [1u8, 2] {
            p.create_session(&[n; 32], pid, "c", 5, 1000, None).unwrap();
        }
        // The user's change has checked "h1"; the reset commits first.
        let reset = p.change_password(pid, None, "reset", 9, None).unwrap();
        assert_eq!(reset.unwrap().ended.len(), 2);
        let late = p.change_password(pid, Some("h1"), "mine", 9, Some(&[1; 32]));
        assert_eq!(late.unwrap(), None);
        assert_eq!(p.user(pid).unwrap().unwrap().password_hash, "reset");

        p.create_session(&[1; 32], pid, "c", 5, 1000, None).unwrap();
        p.create_session(&[2; 32], pid, "c", 5, 1000, None).unwrap();
        let done = p
            .change_password(pid, Some("reset"), "mine", 11, Some(&[1; 32]))
            .unwrap()
            .unwrap();
        assert_eq!(done.ended, vec![vec![2u8; 32]]);
        assert!(live(&p, 1) && !live(&p, 2));
        let sent = &p.export_identities().unwrap().users[0];
        assert_eq!(sent.password_hash, "mine");
        assert_eq!(sent.sessions_epoch, Some(done.sessions_epoch));
        assert_eq!(sent.password_changed, 11);

        p.update_user(pid, None, Some(true), None).unwrap();
        let off = p.change_password(pid, Some("mine"), "again", 12, None);
        assert_eq!(off.unwrap(), None, "disabled meanwhile");
        assert_eq!(p.change_password(999, None, "x", 1, None).unwrap(), None);
    }

    /// REQ: CLU-003 — a hold never saves a session from somebody else's change, an unknown
    /// outcome, or a disabled account.
    #[test]
    fn clu_003_a_held_session_ends_with_any_other_change() {
        let (p, r, pid, rid) = pair();
        r.hold_session(&[1; 32]);
        change(&p, pid, "other");
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(live(&r, 1) && !live(&r, 2));
        r.settle_session(rid, &[1; 32], ("h1", 0), None).unwrap();
        assert!(!live(&r, 1), "refused, and the password is another one");

        let (_, r, _, rid) = pair();
        r.hold_session(&[1; 32]);
        r.settle_session(rid, &[1; 32], ("h1", 0), None).unwrap();
        assert!(live(&r, 1) && live(&r, 2), "refused, nothing changed");

        let (p, r, pid, _) = pair();
        r.hold_session(&[1; 32]);
        p.update_user(pid, None, Some(true), None).unwrap();
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(!live(&r, 1), "disabled");
    }

    /// REQ: CLU-003 — an account disabled and enabled again between two syncs still ends the
    /// replica's sessions: the epoch moved.
    #[test]
    fn clu_003_ended_sign_ins_reach_a_replica_that_missed_the_reason() {
        let (p, r, pid, _) = pair();
        p.update_user(pid, None, Some(true), None).unwrap();
        p.delete_user_sessions(pid, None).unwrap();
        p.update_user(pid, None, Some(false), None).unwrap();
        r.import_identities(&p.export_identities().unwrap())
            .unwrap();
        assert!(!live(&r, 1) && !live(&r, 2));
    }
}
