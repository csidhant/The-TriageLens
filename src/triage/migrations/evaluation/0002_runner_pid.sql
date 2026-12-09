-- evaluation migration 2: runner pid.
-- Module 6: which process runs a group (so recovery only touches dead runners).

ALTER TABLE eval_groups ADD COLUMN runner_pid INTEGER;
