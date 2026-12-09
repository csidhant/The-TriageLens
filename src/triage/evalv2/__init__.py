"""Module 6: detection accuracy against frozen ground truth (v2 evaluation).

groundtruth  build, load and freeze ground-truth sets (CSV of locations, sha256)
store        the evaluation database (data/evaluation.db): sets, items, runs, raw outcomes
match        pre-registered matching rules: finding -> ground-truth item -> TP/FP/TN/FN
metrics      accuracy, precision, recall, F1, FPR, FNR with "n/a" and a reason for zero denominators
prereg       the pre-registered run specifications; nothing else can be run
detect       the detection run: seed ZAP, active scan, built-in checks, AI pipeline, outcomes per system

This is detection accuracy (did a system find the real vulnerabilities and leave the safe locations alone?).
Triage accuracy (given a reported finding, did the AI judge it correctly?) is a different question and lives
in triage.accuracy; the two are never mixed.
"""
