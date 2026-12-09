-- uploads migration 3: import engine.
-- Module 4: an import is a scan record of its own engine, so it compares like a live scan.

ALTER TABLE uploads ADD COLUMN engine TEXT NOT NULL DEFAULT '';

UPDATE uploads SET engine = CASE WHEN kind LIKE 'zap%' THEN 'zap-import' ELSE 'burp-import' END;
