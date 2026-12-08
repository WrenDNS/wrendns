// SPDX-License-Identifier: AGPL-3.0-or-later
//! Custom RBAC roles persistence (REQ: API-004; T36.3; ADR-1049 points 5, 6, 8).
//!
//! Stores node-defined custom roles (`custom_roles` table) with slug normalization, bounds,
//! built-in name protection, and in-use deletion protection against both `users` and
//! `hosted_subjects`. Policy semantics (permission parsing and route mapping) live in
//! `wrendns-api`.

use rusqlite::{OptionalExtension, params};

use super::{Result, State, StateError, i, u, write_tx};

/// Maximum number of custom roles stored on a node / cluster.
pub const MAX_CUSTOM_ROLES: usize = 64;

/// Maximum description length in Unicode scalar values.
pub const MAX_DESCRIPTION_CHARS: usize = 256;

/// Built-in preset role names that cannot be created, modified, or deleted as custom roles.
pub const BUILTIN_ROLES: [&str; 3] = ["viewer", "operator", "admin"];

/// One stored custom role row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomRole {
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub created: u64,
    pub updated: u64,
    /// `local` (made on this node) or `cluster` (replicated from the primary).
    pub origin: String,
}

/// Why a custom-role store operation was refused.
#[derive(Debug, thiserror::Error)]
pub enum RoleError {
    #[error("{0}")]
    Invalid(String),
    #[error("`{0}` is a built-in role and cannot be created, changed, or deleted")]
    Builtin(String),
    #[error("a custom role named `{0}` already exists")]
    AlreadyExists(String),
    #[error("no custom role named `{0}`")]
    NotFound(String),
    #[error("at most {MAX_CUSTOM_ROLES} custom roles are allowed")]
    LimitReached,
    #[error(
        "role `{name}` is still assigned to {users} user(s) and {hosted_subjects} hosted subject(s)"
    )]
    InUse {
        name: String,
        users: u64,
        hosted_subjects: u64,
    },
    #[error(transparent)]
    State(#[from] StateError),
}

impl From<rusqlite::Error> for RoleError {
    fn from(e: rusqlite::Error) -> Self {
        Self::State(StateError::Db(e))
    }
}

/// Validates and normalizes a custom role slug (`^[a-z][a-z0-9_-]{0,63}$`, ASCII lowercase).
pub fn normalize_role_slug(raw: &str) -> std::result::Result<String, RoleError> {
    let slug = raw.to_ascii_lowercase();
    let bytes = slug.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(RoleError::Invalid(
            "role name must be 1 to 64 characters matching `^[a-z][a-z0-9_-]{0,63}$`".into(),
        ));
    }
    if !bytes[0].is_ascii_lowercase()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(RoleError::Invalid(format!(
            "invalid role name `{raw}`: use lowercase letters, digits, `-`, or `_`, starting with a letter"
        )));
    }
    Ok(slug)
}

/// Returns whether `name` (case-insensitively) matches one of the built-in preset roles.
#[must_use]
pub fn is_builtin_role(name: &str) -> bool {
    BUILTIN_ROLES.iter().any(|b| b.eq_ignore_ascii_case(name))
}

fn validate_description(description: &str) -> std::result::Result<(), RoleError> {
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(RoleError::Invalid(format!(
            "role description must be at most {MAX_DESCRIPTION_CHARS} characters"
        )));
    }
    Ok(())
}

fn encode_permissions(permissions: &[String]) -> std::result::Result<String, RoleError> {
    let mut sorted: Vec<&str> = permissions.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();
    serde_json::to_string(&sorted).map_err(|e| RoleError::Invalid(format!("permissions: {e}")))
}

pub(crate) fn decode_permissions(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn row_to_role(r: &rusqlite::Row<'_>) -> rusqlite::Result<CustomRole> {
    let perms_raw: String = r.get(2)?;
    Ok(CustomRole {
        name: r.get(0)?,
        description: r.get(1)?,
        permissions: decode_permissions(&perms_raw),
        created: u(r.get(3)?),
        updated: u(r.get(4)?),
        origin: r.get(5)?,
    })
}

impl State {
    /// REQ: API-004 — lists every custom role, ordered by name.
    pub fn roles(&self) -> Result<Vec<CustomRole>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT name, description, permissions, created, updated, origin
                 FROM custom_roles ORDER BY name",
            )?;
            st.query_map([], row_to_role)?.collect()
        })
    }

    /// REQ: API-004 — looks up one custom role by name (case-insensitive).
    pub fn role(&self, name: &str) -> Result<Option<CustomRole>> {
        self.with(|c| {
            c.query_row(
                "SELECT name, description, permissions, created, updated, origin
                 FROM custom_roles WHERE name = ?1",
                [name],
                row_to_role,
            )
            .optional()
        })
    }

    /// REQ: API-004 — creates a new custom role.
    pub fn create_role(
        &self,
        name: &str,
        description: &str,
        permissions: &[String],
        now: u64,
    ) -> std::result::Result<CustomRole, RoleError> {
        let slug = normalize_role_slug(name)?;
        if is_builtin_role(&slug) {
            return Err(RoleError::Builtin(slug));
        }
        validate_description(description)?;
        let perms_json = encode_permissions(permissions)?;
        let conn = self.lock();
        let tx = write_tx(&conn)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM custom_roles WHERE name = ?1",
                [&slug],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            return Err(RoleError::AlreadyExists(slug));
        }
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM custom_roles", [], |r| r.get(0))?;
        if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_CUSTOM_ROLES {
            return Err(RoleError::LimitReached);
        }
        tx.execute(
            "INSERT INTO custom_roles (name, description, permissions, created, updated, origin)
             VALUES (?1, ?2, ?3, ?4, ?5, 'local')",
            params![slug, description, perms_json, i(now), i(now)],
        )?;
        let row = tx.query_row(
            "SELECT name, description, permissions, created, updated, origin
             FROM custom_roles WHERE name = ?1",
            [&slug],
            row_to_role,
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// REQ: API-004 — updates an existing custom role's description and/or permissions.
    pub fn update_role(
        &self,
        name: &str,
        description: Option<&str>,
        permissions: Option<&[String]>,
        now: u64,
    ) -> std::result::Result<CustomRole, RoleError> {
        let slug = normalize_role_slug(name)?;
        if is_builtin_role(&slug) {
            return Err(RoleError::Builtin(slug));
        }
        if let Some(desc) = description {
            validate_description(desc)?;
        }
        let new_perms_json = match permissions {
            Some(p) => Some(encode_permissions(p)?),
            None => None,
        };
        let conn = self.lock();
        let tx = write_tx(&conn)?;
        let existing = tx
            .query_row(
                "SELECT name, description, permissions, created, updated, origin
                 FROM custom_roles WHERE name = ?1",
                [&slug],
                row_to_role,
            )
            .optional()?
            .ok_or_else(|| RoleError::NotFound(slug.clone()))?;
        let next_desc = description.unwrap_or(&existing.description);
        let next_perms = match new_perms_json {
            Some(j) => j,
            None => encode_permissions(&existing.permissions)?,
        };
        tx.execute(
            "UPDATE custom_roles SET description = ?2, permissions = ?3, updated = ?4
             WHERE name = ?1",
            params![existing.name, next_desc, next_perms, i(now)],
        )?;
        let row = tx.query_row(
            "SELECT name, description, permissions, created, updated, origin
             FROM custom_roles WHERE name = ?1",
            [&existing.name],
            row_to_role,
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// REQ: API-004 — removes a custom role, refusing if any user or hosted subject holds it.
    pub fn delete_role(&self, name: &str) -> std::result::Result<(), RoleError> {
        let slug = normalize_role_slug(name)?;
        if is_builtin_role(&slug) {
            return Err(RoleError::Builtin(slug));
        }
        let conn = self.lock();
        let tx = write_tx(&conn)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM custom_roles WHERE name = ?1",
                [&slug],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !exists {
            return Err(RoleError::NotFound(slug));
        }
        let users = u(tx.query_row(
            "SELECT COUNT(*) FROM users WHERE lower(role) = lower(?1)",
            [&slug],
            |r| r.get(0),
        )?);
        let hosted_subjects = u(tx.query_row(
            "SELECT COUNT(*) FROM hosted_subjects WHERE lower(role) = lower(?1)",
            [&slug],
            |r| r.get(0),
        )?);
        if users > 0 || hosted_subjects > 0 {
            return Err(RoleError::InUse {
                name: slug,
                users,
                hosted_subjects,
            });
        }
        tx.execute("DELETE FROM custom_roles WHERE name = ?1", [&slug])?;
        tx.commit()?;
        Ok(())
    }

    /// REQ: API-004 — counts `(users, hosted_subjects)` currently assigned to `name`.
    pub fn role_assignee_counts(&self, name: &str) -> Result<(u64, u64)> {
        self.with(|c| {
            let users = u(c.query_row(
                "SELECT COUNT(*) FROM users WHERE lower(role) = lower(?1)",
                [name],
                |r| r.get(0),
            )?);
            let hosted_subjects = u(c.query_row(
                "SELECT COUNT(*) FROM hosted_subjects WHERE lower(role) = lower(?1)",
                [name],
                |r| r.get(0),
            )?);
            Ok((users, hosted_subjects))
        })
    }

    /// REQ: API-004 — IDs of local/OIDC users currently assigned to `name`.
    pub fn users_with_role(&self, name: &str) -> Result<Vec<i64>> {
        self.with(|c| {
            let mut st =
                c.prepare("SELECT id FROM users WHERE lower(role) = lower(?1) ORDER BY id")?;
            st.query_map([name], |r| r.get(0))?.collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // REQ: API-004 (T36.3) — custom roles CRUD, slug normalization, built-in protection, max-64
    // cap, description limit, and in-use deletion refusal for both local users and hosted subjects.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn api_004_custom_roles_crud_and_constraints() {
        let s = State::in_memory().unwrap();

        // Slug validation and normalization.
        for bad in ["", "1abc", "-abc", "_abc", "a b", "a.b", &"a".repeat(65)] {
            assert!(
                matches!(
                    s.create_role(bad, "", &["records:read".into()], 100),
                    Err(RoleError::Invalid(_))
                ),
                "expected Invalid for `{bad}`"
            );
        }

        // Built-in names refused for create, update, delete (case-insensitive).
        for builtin in ["viewer", "OPERATOR", "Admin"] {
            assert!(matches!(
                s.create_role(builtin, "", &[], 100),
                Err(RoleError::Builtin(_))
            ));
            assert!(matches!(
                s.update_role(builtin, Some("x"), None, 100),
                Err(RoleError::Builtin(_))
            ));
            assert!(matches!(s.delete_role(builtin), Err(RoleError::Builtin(_))));
        }

        // Description length cap.
        let too_long = "x".repeat(MAX_DESCRIPTION_CHARS + 1);
        assert!(matches!(
            s.create_role("dns-editor", &too_long, &[], 100),
            Err(RoleError::Invalid(_))
        ));

        // Create normalizes slug and deduplicates/sorts permissions.
        let created = s
            .create_role(
                "Dns-Editor_1",
                "Manages local records",
                &[
                    "records:update".into(),
                    "records:read".into(),
                    "records:read".into(),
                ],
                1_000,
            )
            .unwrap();
        assert_eq!(created.name, "dns-editor_1");
        assert_eq!(created.description, "Manages local records");
        assert_eq!(created.permissions, vec!["records:read", "records:update"]);
        assert_eq!(created.created, 1_000);
        assert_eq!(created.updated, 1_000);
        assert_eq!(created.origin, "local");

        // Duplicate (case-insensitive) refused.
        assert!(matches!(
            s.create_role("DNS-EDITOR_1", "", &[], 1_001),
            Err(RoleError::AlreadyExists(_))
        ));

        // Read & list.
        assert_eq!(s.role("DNS-editor_1").unwrap(), Some(created.clone()));
        assert_eq!(s.roles().unwrap(), vec![created]);

        // Update description and permissions.
        let updated = s
            .update_role(
                "dns-editor_1",
                Some("Updated desc"),
                Some(&["records:create".into(), "records:read".into()]),
                2_000,
            )
            .unwrap();
        assert_eq!(updated.description, "Updated desc");
        assert_eq!(updated.permissions, vec!["records:create", "records:read"]);
        assert_eq!(updated.created, 1_000);
        assert_eq!(updated.updated, 2_000);

        // Assign to a user -> delete refused with InUse.
        let uid = s
            .create_user("alice", "hash", "dns-editor_1", false, 2_001)
            .unwrap()
            .id;
        assert_eq!(s.role_assignee_counts("dns-editor_1").unwrap(), (1, 0));
        assert_eq!(s.users_with_role("dns-editor_1").unwrap(), vec![uid]);
        assert!(matches!(
            s.delete_role("dns-editor_1"),
            Err(RoleError::InUse {
                users: 1,
                hosted_subjects: 0,
                ..
            })
        ));

        // Also assign to a hosted subject.
        s.upsert_hosted_subject(
            "sub-1",
            "https://issuer.test",
            "dns-editor_1",
            Some("a@example.com"),
            false,
            "admin",
            2_002,
        )
        .unwrap();
        assert_eq!(s.role_assignee_counts("dns-editor_1").unwrap(), (1, 1));

        // Reassign user, still blocked by hosted subject.
        s.update_user(uid, Some("viewer"), None, None).unwrap();
        assert!(matches!(
            s.delete_role("dns-editor_1"),
            Err(RoleError::InUse {
                users: 0,
                hosted_subjects: 1,
                ..
            })
        ));

        // Reassign hosted subject -> delete succeeds.
        s.upsert_hosted_subject(
            "sub-1",
            "https://issuer.test",
            "viewer",
            Some("a@example.com"),
            false,
            "admin",
            2_003,
        )
        .unwrap();
        s.delete_role("dns-editor_1").unwrap();
        assert!(s.role("dns-editor_1").unwrap().is_none());
        assert!(matches!(
            s.delete_role("dns-editor_1"),
            Err(RoleError::NotFound(_))
        ));

        // Max 64 custom roles cap.
        for idx in 0..MAX_CUSTOM_ROLES {
            s.create_role(&format!("role_{idx}"), "", &[], 3_000)
                .unwrap();
        }
        assert!(matches!(
            s.create_role("role_overflow", "", &[], 3_001),
            Err(RoleError::LimitReached)
        ));
    }
}
