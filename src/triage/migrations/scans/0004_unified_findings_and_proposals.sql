-- scans migration 4: unified findings and proposals.
-- Module 3: unified findings, AI-Assisted proposals, and the parent of an approved follow-up job.

CREATE TABLE IF NOT EXISTS scan_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, engine TEXT NOT NULL, rule_id TEXT NOT NULL,
  name TEXT NOT NULL, category TEXT NOT NULL, mode TEXT NOT NULL, url TEXT NOT NULL, param TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL, confidence TEXT NOT NULL, evidence_request TEXT NOT NULL DEFAULT '',
  evidence_response TEXT NOT NULL DEFAULT '', evidence_match TEXT NOT NULL DEFAULT '', remediation TEXT NOT NULL DEFAULT '',
  cwe TEXT NOT NULL DEFAULT '[]', owasp_top10 TEXT NOT NULL DEFAULT '[]', wstg TEXT NOT NULL DEFAULT '[]',
  cve TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS scan_proposals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, category TEXT NOT NULL, reason TEXT NOT NULL,
  model TEXT NOT NULL, prompt_version TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','rejected')),
  decided_by TEXT, decided_at TEXT, child_job_id INTEGER, created_at TEXT NOT NULL, UNIQUE (job_id, category)
);

CREATE INDEX IF NOT EXISTS idx_scan_findings_job ON scan_findings (job_id);

ALTER TABLE scan_jobs ADD COLUMN parent_job_id INTEGER;
