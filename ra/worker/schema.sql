-- Copyright VOLQUBIT Inc.
-- For educational use only. Do not misuse.
-- VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY,
  credential_type TEXT NOT NULL,
  azure_json TEXT NOT NULL,
  enrolled_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS challenges (
  nonce TEXT PRIMARY KEY,
  device_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_challenges_expires_at
  ON challenges (expires_at);

CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  checked_at TEXT NOT NULL,
  device_id TEXT,
  result TEXT NOT NULL,
  json TEXT NOT NULL
);
