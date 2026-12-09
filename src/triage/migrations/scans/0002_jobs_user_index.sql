-- scans migration 2: jobs user index.

CREATE INDEX IF NOT EXISTS idx_scan_jobs_user ON scan_jobs (username, id);
