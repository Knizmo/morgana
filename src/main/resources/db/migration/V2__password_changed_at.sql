-- ============================================================================
-- Morgana v2 migration — password age, username rules, audit index (Issue #34).
--
-- Approved under the migration-lock policy: V1 is frozen and this is the only
-- schema change for Week 2. Reviewed and owned by Yushi5058.
--
-- 1. vault_entries.password_changed_at — the AI auditor needs real password age.
--    Backfilled from updated_at (the best available approximation for existing
--    rows); the session layer refreshes it only when the password itself changes.
-- 2. users.username — unique case-insensitively and never blank. SQLite cannot
--    add a collation to an existing column, so this uses a NOCASE unique index
--    plus guard triggers instead of a table rebuild (no FK dance required).
-- 3. audit_logs (user_id, created_at) — the audit viewer's newest-first query.
-- ============================================================================

-- SQLite rejects ADD COLUMN with a non-constant default (CURRENT_TIMESTAMP), so the
-- column is added nullable, backfilled here, and written explicitly by the DAO from
-- then on (INSERT uses CURRENT_TIMESTAMP, UPDATE refreshes it only on a real change).
ALTER TABLE vault_entries ADD COLUMN password_changed_at TIMESTAMP;

UPDATE vault_entries SET password_changed_at = updated_at;

-- The DAO writes the column explicitly, but keep the invariant at the database too:
-- any insert that omits it (raw SQL, a future DAO) still gets a real timestamp instead
-- of a NULL that the model would reject on read.
CREATE TRIGGER IF NOT EXISTS vault_entries_password_age_insert
AFTER INSERT ON vault_entries
WHEN NEW.password_changed_at IS NULL
BEGIN
    UPDATE vault_entries SET password_changed_at = CURRENT_TIMESTAMP
    WHERE entry_id = NEW.entry_id;
END;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase
    ON users (username COLLATE NOCASE);

CREATE TRIGGER IF NOT EXISTS users_username_not_blank_insert
BEFORE INSERT ON users
WHEN length(trim(NEW.username)) = 0
BEGIN
    SELECT RAISE(ABORT, 'username must not be blank');
END;

CREATE TRIGGER IF NOT EXISTS users_username_not_blank_update
BEFORE UPDATE OF username ON users
WHEN length(trim(NEW.username)) = 0
BEGIN
    SELECT RAISE(ABORT, 'username must not be blank');
END;

CREATE INDEX IF NOT EXISTS idx_audit_logs_user_created
    ON audit_logs (user_id, created_at);
