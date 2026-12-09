-- uploads migration 2: uploads user index.

CREATE INDEX IF NOT EXISTS idx_uploads_user ON uploads (username, id);
