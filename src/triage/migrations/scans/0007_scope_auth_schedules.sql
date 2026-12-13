-- scans migration 7: authorised scope, login credentials, schedules and technology fingerprints.
--
-- authorised_scope   origins an administrator added beyond the lab allowlist (Option A): own VMs, other lab
--                    machines, a 192.168.x.x network. Each entry records who authorised it and why. Public
--                    internet addresses need allow_public = 1, set explicitly by the administrator.
-- scan_credentials   login details for a scan (kind 'job') or a schedule (kind 'schedule'). The secret part is
--                    Fernet-encrypted; a job's row is deleted when the job ends.
-- scan_schedules     repeat scans of an approved target.

CREATE TABLE IF NOT EXISTS authorised_scope (
          id INTEGER PRIMARY KEY AUTOINCREMENT, origin TEXT NOT NULL, added_by TEXT NOT NULL, added_at TEXT NOT NULL,
          authorisation TEXT NOT NULL, allow_public INTEGER NOT NULL DEFAULT 0,
          active INTEGER NOT NULL DEFAULT 1, revoked_by TEXT, revoked_at TEXT);
CREATE INDEX IF NOT EXISTS authorised_scope_origin ON authorised_scope (origin, active);

CREATE TABLE IF NOT EXISTS scan_credentials (
          kind TEXT NOT NULL CHECK (kind IN ('job','schedule')), ref_id INTEGER NOT NULL,
          method TEXT NOT NULL, config_json TEXT NOT NULL, secret TEXT NOT NULL, created_at TEXT NOT NULL,
          PRIMARY KEY (kind, ref_id));

CREATE TABLE IF NOT EXISTS scan_schedules (
          id INTEGER PRIMARY KEY AUTOINCREMENT, owner TEXT NOT NULL, target_id INTEGER NOT NULL, profile TEXT NOT NULL,
          every TEXT NOT NULL CHECK (every IN ('daily','weekly','monthly')), next_run TEXT NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, last_job_id INTEGER, last_message TEXT,
          options_json TEXT NOT NULL DEFAULT '{}');

ALTER TABLE scan_jobs ADD COLUMN options_json TEXT NOT NULL DEFAULT '{}';
ALTER TABLE scan_jobs ADD COLUMN tech_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE scan_jobs ADD COLUMN schedule_id INTEGER;
