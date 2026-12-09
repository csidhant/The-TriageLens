# One-command lab and test targets (NFR3).
COMPOSE = docker compose -f lab/docker-compose.yml
# Stopping needs no secrets: placeholders let compose's variable checks pass when kali.env is not loaded.
STOP = TRIAGE_ZAP_KEY="$${TRIAGE_ZAP_KEY:-x}" TRIAGE_DVWA_DB_PASSWORD="$${TRIAGE_DVWA_DB_PASSWORD:-x}" $(COMPOSE)

.PHONY: setup start doctor lab-up lab-down lab-reset zap-up zap-down dvwa-up dvwa-down bench-up bench-down versions scan-baseline scan-full scan-deep scan-auth test coverage

# Everyday commands.
setup:          ## one-time install and configuration
	./scripts/setup.sh

start:          ## lab, ZAP and dashboard (http://127.0.0.1:8000)
	./scripts/Start_TriageLens.sh

doctor:         ## health check with fixes
	@bash -c 'set -a; [ -f kali.env ] && . ./kali.env >/dev/null; set +a; .venv/bin/triage doctor'

lab-up:
	$(COMPOSE) up -d
	@echo "Juice Shop: http://127.0.0.1:3000"

lab-down:
	$(STOP) down

# Fresh Juice Shop state (it keeps progress in memory, so a restart resets it).
lab-reset:
	$(COMPOSE) down
	$(COMPOSE) up -d

# ZAP daemon for dashboard scans, API on 127.0.0.1:8090 (needs TRIAGE_ZAP_KEY, e.g. from kali.env).
zap-up:
	@test -n "$$TRIAGE_ZAP_KEY" || (echo "set TRIAGE_ZAP_KEY (source kali.env)"; exit 1)
	$(COMPOSE) --profile daemon up -d zap-daemon
	@echo "ZAP API: http://127.0.0.1:8090 (takes about 30 s to start)"

dvwa-up:
	@test -n "$$TRIAGE_DVWA_DB_PASSWORD" || (echo "set TRIAGE_DVWA_DB_PASSWORD (source kali.env)"; exit 1)
	$(COMPOSE) --profile dvwa up -d dvwa-db dvwa dvwa-gateway
	@echo "DVWA: http://127.0.0.1:4280 (first time: open /setup.php and create the database)"

dvwa-down:
	$(STOP) --profile dvwa stop dvwa-gateway dvwa dvwa-db

# OWASP Benchmark 1.2 (Module 6 ground truth) on 127.0.0.1:8443, HTTPS with a self-signed certificate.
bench-up:
	$(COMPOSE) --profile bench up -d benchmark bench-gateway
	@echo "Benchmark: https://127.0.0.1:8443/benchmark/ (Tomcat needs about a minute to start)"

bench-down:
	$(STOP) --profile bench stop bench-gateway benchmark

zap-down:
	$(STOP) --profile daemon stop zap-daemon

# Prints tag and digest of each lab image, for lab/VERSIONS.md.
versions:
	@for img in $$($(COMPOSE) --profile scan config --images); do \
		docker image inspect --format '{{index .RepoTags 0}}  {{index .RepoDigests 0}}' $$img; \
	done

# Spider + passive scan. Report: lab/reports/zap-baseline-plus.json
scan-baseline:
	$(COMPOSE) run --rm zap zap.sh -cmd -autorun /zap/plans/baseline.yaml

# Spider + active scan. Takes an hour or more. Report: lab/reports/zap-full-plus.json
scan-full:
	$(COMPOSE) run --rm zap zap.sh -cmd -autorun /zap/plans/full.yaml

# Week 3: longer spiders, high strength, low threshold. Report: lab/reports/zap-deep-plus.json
scan-deep:
	$(COMPOSE) run --rm zap zap.sh -cmd -autorun /zap/plans/full_deep.yaml

# Same, logged in as a test user. Run as: make scan-auth JS_TOKEN=<token>
# Report: lab/reports/zap-auth-plus.json
scan-auth:
	@test -n "$(JS_TOKEN)" || (echo "set JS_TOKEN=<token of your test user>"; exit 1)
	$(COMPOSE) run --rm -e JS_TOKEN=$(JS_TOKEN) zap zap.sh -cmd -autorun /zap/plans/full_auth.yaml

test:
	pytest

coverage:
	pytest --cov=triage --cov-report=term-missing
