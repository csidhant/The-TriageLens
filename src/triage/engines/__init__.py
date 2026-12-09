"""Scan engines (Module 3): ZAP (zap_engine) and TriageLens's own safe checks (builtin_engine).

Both follow engines.base.Engine, so the job runner (scans.execute) drives them the same way:
start, poll progress (each poll does a little work), stop on request, collect unified findings.
"""
