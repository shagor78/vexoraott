-- Migration 0002: Phase 3E Dedicated Username Column & Device Limit Indexing
-- Preserves all existing user records cleanly (nullable username, no forced resets).

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS username text;

CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_uidx
  ON users (LOWER(username))
  WHERE username IS NOT NULL;

CREATE INDEX IF NOT EXISTS users_username_idx
  ON users (username);

CREATE INDEX IF NOT EXISTS user_devices_user_revoked_idx
  ON user_devices (user_id, is_revoked);
