-- scans migration 3: scan targets.
-- Module 2: scan targets with an approval state, and the target a job was started from.

CREATE TABLE IF NOT EXISTS scan_targets (
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, owner TEXT NOT NULL, origin TEXT NOT NULL,
          description TEXT NOT NULL DEFAULT '', is_lab INTEGER NOT NULL DEFAULT 0,
          status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
          decided_by TEXT, decided_at TEXT, UNIQUE (owner, origin));

ALTER TABLE scan_jobs ADD COLUMN target_id INTEGER;
