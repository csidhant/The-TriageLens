-- knowledge migration 2: source tags.
-- Module 1: contamination tags; existing lab records keep the exclusion they had by source name.

ALTER TABLE kb_records ADD COLUMN source_tag TEXT;

UPDATE kb_records SET source_tag = CASE source WHEN 'OWASP Juice Shop' THEN 'juice-shop' WHEN 'DVWA' THEN 'dvwa' ELSE 'general' END WHERE source_tag IS NULL;

ALTER TABLE rag_analyses ADD COLUMN excluded_tags TEXT;
