-- scans migration 6: ai analyses and verifications.
-- Module 5: AI analyses, verifications (verifier or person) and analysis batches, kept apart.

CREATE TABLE IF NOT EXISTS finding_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL, job_id INTEGER NOT NULL,
  model TEXT NOT NULL, prompt_version TEXT NOT NULL, kb_revision TEXT NOT NULL DEFAULT '', excluded_tags TEXT NOT NULL DEFAULT '',
  retrieved TEXT NOT NULL DEFAULT '[]', valid INTEGER NOT NULL, output_json TEXT, checker_json TEXT,
  ai_level TEXT NOT NULL CHECK (ai_level IN ('Likely','Potential','False Positive','Needs Manual Verification')),
  flags TEXT NOT NULL DEFAULT '[]', latency_s REAL, raw TEXT NOT NULL DEFAULT '', requested_by TEXT NOT NULL, created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL, job_id INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('verifier','manual')),
  result TEXT NOT NULL CHECK ((kind = 'verifier' AND result IN ('reproduced','absent','inconclusive'))
                              OR (kind = 'manual' AND result IN ('genuine','false_positive'))),
  detail TEXT NOT NULL, by_user TEXT NOT NULL, at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analysis_batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, username TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('queued','running','done','failed')),
  finding_ids TEXT NOT NULL, total INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0, error TEXT,
  model TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_fa_finding ON finding_analyses (finding_id, id);

CREATE INDEX IF NOT EXISTS idx_fv_finding ON finding_verifications (finding_id, id);
