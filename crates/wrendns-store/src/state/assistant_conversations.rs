// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: AGT-901, AGT-903 (T59.3; ADR-1149; design section 6.3) - node-local assistant
//! conversations in `state.db`.
//!
//! Conversations are never replicated across cluster members and are stripped from backups
//! (`backup.rs`). Each row keeps its metadata alongside a single `state_json` document holding the
//! append-only transcript, per-call request/response offsets, placeholder map, stored read results,
//! pending question, and verified findings.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::{Result, State, i, u};

/// Metadata summary returned when listing conversations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantConvSummary {
    pub id: String,
    pub user_id: String,
    pub username: String,
    pub title: String,
    pub model: String,
    pub effort: String,
    pub pseudonymize: bool,
    pub privacy_level: u8,
    pub created_at: i64,
    pub updated_at: i64,
    pub spent_nanos: u64,
    pub trace_calls: u32,
}

/// Full conversation record including its serialized state blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantConvRow {
    pub summary: AssistantConvSummary,
    pub state_json: String,
}

fn summary_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AssistantConvSummary> {
    let pseudo: i64 = r.get(6)?;
    let privacy: i64 = r.get(7)?;
    let trace: i64 = r.get(11)?;
    Ok(AssistantConvSummary {
        id: r.get(0)?,
        user_id: r.get(1)?,
        username: r.get(2)?,
        title: r.get(3)?,
        model: r.get(4)?,
        effort: r.get(5)?,
        pseudonymize: pseudo != 0,
        privacy_level: u8::try_from(privacy.max(0)).unwrap_or(u8::MAX),
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
        spent_nanos: u(r.get(10)?),
        trace_calls: u32::try_from(trace.max(0)).unwrap_or(u32::MAX),
    })
}

impl State {
    /// Inserts or replaces a conversation row.
    pub fn assistant_conv_put(&self, row: &AssistantConvRow) -> Result<()> {
        let s = &row.summary;
        self.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO assistant_conversations (
                    id, user_id, username, title, model, effort,
                    pseudonymize, privacy_level, created_at, updated_at,
                    spent_nanos, trace_calls, state_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    s.id,
                    s.user_id,
                    s.username,
                    s.title,
                    s.model,
                    s.effort,
                    i64::from(s.pseudonymize),
                    i64::from(s.privacy_level),
                    s.created_at,
                    s.updated_at,
                    i(s.spent_nanos),
                    i64::from(s.trace_calls),
                    row.state_json,
                ],
            )?;
            Ok(())
        })
    }

    /// Updates an existing conversation row in place without resurrecting a deleted or purged row.
    /// Returns `true` if a row was updated, `false` if no row with `row.summary.id` exists.
    pub fn assistant_conv_update(&self, row: &AssistantConvRow) -> Result<bool> {
        let s = &row.summary;
        self.with(|c| {
            let n = c.execute(
                "UPDATE assistant_conversations
                 SET title = ?2, updated_at = ?3, spent_nanos = ?4, trace_calls = ?5, state_json = ?6
                 WHERE id = ?1",
                params![
                    s.id,
                    s.title,
                    s.updated_at,
                    i(s.spent_nanos),
                    i64::from(s.trace_calls),
                    row.state_json,
                ],
            )?;
            Ok(n > 0)
        })
    }

    /// Reads one conversation (metadata + `state_json`), if present.
    pub fn assistant_conv_get(&self, id: &str) -> Result<Option<AssistantConvRow>> {
        self.with(|c| {
            c.query_row(
                "SELECT id, user_id, username, title, model, effort,
                        pseudonymize, privacy_level, created_at, updated_at,
                        spent_nanos, trace_calls, state_json
                 FROM assistant_conversations
                 WHERE id = ?1",
                params![id],
                |r| {
                    Ok(AssistantConvRow {
                        summary: summary_from_row(r)?,
                        state_json: r.get(12)?,
                    })
                },
            )
            .optional()
        })
    }

    /// Lists conversations, newest first. When `user_id` is `Some`, filters to that starter;
    /// `None` lists all (for admins).
    pub fn assistant_conv_list(
        &self,
        user_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AssistantConvSummary>> {
        let cap = i64::try_from(limit.clamp(1, 500)).unwrap_or(500);
        self.with(|c| {
            if let Some(uid) = user_id {
                let mut st = c.prepare(
                    "SELECT id, user_id, username, title, model, effort,
                            pseudonymize, privacy_level, created_at, updated_at,
                            spent_nanos, trace_calls
                     FROM assistant_conversations
                     WHERE user_id = ?1
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?2",
                )?;
                st.query_map(params![uid, cap], summary_from_row)?.collect()
            } else {
                let mut st = c.prepare(
                    "SELECT id, user_id, username, title, model, effort,
                            pseudonymize, privacy_level, created_at, updated_at,
                            spent_nanos, trace_calls
                     FROM assistant_conversations
                     ORDER BY updated_at DESC, id DESC
                     LIMIT ?1",
                )?;
                st.query_map(params![cap], summary_from_row)?.collect()
            }
        })
    }

    /// Deletes one conversation by ID, returning whether a row was removed.
    pub fn assistant_conv_delete(&self, id: &str) -> Result<bool> {
        self.with(|c| {
            let n = c.execute(
                "DELETE FROM assistant_conversations WHERE id = ?1",
                params![id],
            )?;
            Ok(n > 0)
        })
    }

    /// Removes conversations whose `updated_at` is strictly older than `cutoff_unix`.
    pub fn assistant_conv_purge_expired(&self, cutoff_unix: i64) -> Result<usize> {
        self.with(|c| {
            c.execute(
                "DELETE FROM assistant_conversations WHERE updated_at < ?1",
                params![cutoff_unix],
            )
        })
    }

    /// Removes conversations recorded at a looser (numerically lower) query-log privacy level
    /// than `min_privacy_level` (design section 6.3).
    pub fn assistant_conv_purge_looser_privacy(&self, min_privacy_level: u8) -> Result<usize> {
        self.with(|c| {
            c.execute(
                "DELETE FROM assistant_conversations WHERE privacy_level < ?1",
                params![i64::from(min_privacy_level)],
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, user_id: &str, privacy: u8, updated_at: i64) -> AssistantConvRow {
        AssistantConvRow {
            summary: AssistantConvSummary {
                id: id.to_owned(),
                user_id: user_id.to_owned(),
                username: format!("user-{user_id}"),
                title: format!("Conv {id}"),
                model: "claude-sonnet-5-5".to_owned(),
                effort: "medium".to_owned(),
                pseudonymize: true,
                privacy_level: privacy,
                created_at: updated_at - 10,
                updated_at,
                spent_nanos: 123_456,
                trace_calls: 1,
            },
            state_json: format!(r#"{{"id":"{id}"}}"#),
        }
    }

    #[test]
    fn agt_901_conversations_round_trip_purge_retention_and_privacy() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("state.db")).unwrap();

        let c1 = row("c1", "u1", 0, 1_000);
        let c2 = row("c2", "u1", 1, 2_000);
        let c3 = row("c3", "u2", 2, 3_000);
        st.assistant_conv_put(&c1).unwrap();
        st.assistant_conv_put(&c2).unwrap();
        st.assistant_conv_put(&c3).unwrap();

        assert_eq!(st.assistant_conv_get("c2").unwrap(), Some(c2.clone()));
        assert_eq!(st.assistant_conv_get("missing").unwrap(), None);

        // Own vs all listing, newest first.
        let all: Vec<String> = st
            .assistant_conv_list(None, 10)
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(all, vec!["c3", "c2", "c1"]);

        let own: Vec<String> = st
            .assistant_conv_list(Some("u1"), 10)
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(own, vec!["c2", "c1"]);

        // Retention purge drops updated_at < cutoff.
        assert_eq!(st.assistant_conv_purge_expired(1_500).unwrap(), 1);
        assert!(st.assistant_conv_get("c1").unwrap().is_none());
        assert!(st.assistant_conv_get("c2").unwrap().is_some());

        // Tighter privacy level purges looser rows (level < 2).
        assert_eq!(st.assistant_conv_purge_looser_privacy(2).unwrap(), 1);
        assert!(st.assistant_conv_get("c2").unwrap().is_none());
        assert!(st.assistant_conv_get("c3").unwrap().is_some());

        // Delete returns true once, then false.
        assert!(st.assistant_conv_delete("c3").unwrap());
        assert!(!st.assistant_conv_delete("c3").unwrap());
        assert_eq!(st.assistant_conv_list(None, 10).unwrap(), vec![]);
    }

    #[test]
    fn agt_901_conversation_update_does_not_resurrect_deleted_or_purged() {
        let dir = tempfile::tempdir().unwrap();
        let st = State::open(&dir.path().join("state.db")).unwrap();

        let mut c1 = row("c1", "u1", 1, 1_000);
        st.assistant_conv_put(&c1).unwrap();

        // In-place update persists changed mutable fields.
        c1.summary.title = "Updated title".to_owned();
        c1.summary.updated_at = 2_000;
        c1.summary.spent_nanos = 999_000;
        c1.summary.trace_calls = 3;
        c1.state_json = r#"{"id":"c1","turn":2}"#.to_owned();
        assert!(st.assistant_conv_update(&c1).unwrap());
        assert_eq!(st.assistant_conv_get("c1").unwrap(), Some(c1.clone()));

        // Deleting prevents resurrection.
        assert!(st.assistant_conv_delete("c1").unwrap());
        assert!(!st.assistant_conv_update(&c1).unwrap());
        assert!(st.assistant_conv_get("c1").unwrap().is_none());

        // Privacy purge prevents resurrection.
        let c2 = row("c2", "u1", 0, 2_000);
        st.assistant_conv_put(&c2).unwrap();
        assert_eq!(st.assistant_conv_purge_looser_privacy(1).unwrap(), 1);
        assert!(!st.assistant_conv_update(&c2).unwrap());
        assert!(st.assistant_conv_get("c2").unwrap().is_none());

        // Retention purge prevents resurrection.
        let c3 = row("c3", "u1", 2, 1_000);
        st.assistant_conv_put(&c3).unwrap();
        assert_eq!(st.assistant_conv_purge_expired(1_500).unwrap(), 1);
        assert!(!st.assistant_conv_update(&c3).unwrap());
        assert!(st.assistant_conv_get("c3").unwrap().is_none());
    }
}
