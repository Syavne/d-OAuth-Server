-- Users tombstone and optimistic-version columns, plus the single
-- `BEFORE UPDATE` trigger that bumps `version` and stamps `updated_at`.
--
-- Timestamp ordering: 1791676800 follows 1791590400_pii_contract.sql, so this
-- migration applies after the PII contract drop and only touches `users`.
-- Forward-only and schema-only: adds two columns with defaults (existing rows
-- read `tombstone = false`, `version = 1`) and seeds zero rows.
--
-- The trigger is the single bump site for every `users` UPDATE path
-- (repository, CLI maintenance, and the admin API): callers must not assign
-- `updated_at` explicitly on UPDATE.

ALTER TABLE users
  ADD COLUMN tombstone boolean NOT NULL DEFAULT false;

ALTER TABLE users
  ADD COLUMN version bigint NOT NULL DEFAULT 1;

CREATE OR REPLACE FUNCTION users_bump_version() RETURNS trigger AS $$
BEGIN
  NEW.version := OLD.version + 1;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS users_bump_version ON users;
CREATE TRIGGER users_bump_version
  BEFORE UPDATE ON users
  FOR EACH ROW
  EXECUTE FUNCTION users_bump_version();
