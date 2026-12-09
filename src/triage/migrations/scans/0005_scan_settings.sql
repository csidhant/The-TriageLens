-- scans migration 5: scan settings.
-- Module 2 completion: scan limits an administrator can edit.

CREATE TABLE IF NOT EXISTS scan_settings (key TEXT PRIMARY KEY, value INTEGER NOT NULL, updated_by TEXT, updated_at TEXT);
