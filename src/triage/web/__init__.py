"""Local web dashboard for the triage project: login, MFA, user admin, read-only results.

Start it with `triage web` (binds to 127.0.0.1 only). Create the first admin with
`triage web-user add <name> --admin`. See docs/web_dashboard.md.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from markupsafe import Markup

from triage import metrics, secretstore
from triage.schema import Finding
from triage.web import auth, data, forms

IDLE_SECONDS = 30 * 60
ABSOLUTE_SECONDS = 8 * 60 * 60


def _secret_key(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_bytes(secrets.token_bytes(32))
        os.chmod(path, 0o600)
    return path.read_bytes()


def _flask_secret() -> bytes:
    """The session-signing key from the secrets file (Module 10); tests pass `secret_file` instead."""
    from triage import secretstore
    raw = secretstore.get("TRIAGE_FLASK_SECRET")
    if not raw:
        raise secretstore.SecretsError("TRIAGE_FLASK_SECRET is not set: run `triage secrets-init` to create the secrets file")
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return raw.encode()


def _fingerprint(user) -> str:
    """Changes when the password, MFA secret, role or active flag change, which ends old sessions."""
    raw = f"{user['password_hash']}|{user['totp_secret']}|{user['role']}|{user['active']}"
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


def render_markdown(text: str) -> Markup:
    """Markdown to HTML with raw HTML switched off, so model output can never inject markup."""
    import markdown

    md = markdown.Markdown(extensions=["tables", "fenced_code", "sane_lists"])
    md.preprocessors.deregister("html_block")
    md.inlinePatterns.deregister("html")
    html = md.convert(text)
    html = re.sub(r'href="(?!https?://|#|/)[^"]*"', 'href="#"', html)
    return Markup(html)


def qr_svg(uri: str) -> Markup:
    import qrcode
    import qrcode.image.svg

    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    svg = buf.getvalue().decode()
    svg = re.sub(r"<\?xml[^>]*\?>", "", svg)
    return Markup(svg)


THEME_COOKIE = "triage_theme"


def _trusted_hosts() -> list[str]:
    """Host names the dashboard answers to: loopback names plus TRIAGE_ALLOWED_HOSTS (comma separated)."""
    extra = [h.strip().lower() for h in os.environ.get("TRIAGE_ALLOWED_HOSTS", "").split(",") if h.strip()]
    return ["127.0.0.1", "localhost", *extra]


def create_app(register_db: str | Path = "data/register.db", users_db: str | Path = "data/web_users.db",
               results_dir: str | Path = "results", secret_file: str | Path | None = None,
               testing: bool = False, knowledge_db: str | Path = "data/knowledge.db",
               scans_db: str | Path = "data/scans.db", scans_dir: str | Path = "data/scans",
               zap_url: str = "http://127.0.0.1:8090",
               uploads_db: str | Path = "data/uploads.db", uploads_dir: str | Path = "data/uploads",
               eval_db: str | Path = "data/evaluation.db") -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=_secret_key(Path(secret_file)) if secret_file is not None else _flask_secret(),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="triage_session",
        # SR-06: only answer to local host names, so a hostile web page cannot reach the dashboard by
        # DNS rebinding (its Host header would be its own name). Extra names: TRIAGE_ALLOWED_HOSTS.
        TRUSTED_HOSTS=_trusted_hosts(),
        MAX_CONTENT_LENGTH=21 * 1024 * 1024,
        TESTING=testing,
        REGISTER_DB=str(register_db),
        USERS_DB=str(users_db),
        RESULTS_DIR=str(results_dir),
        KNOWLEDGE_DB=str(knowledge_db),
        SCANS_DB=str(scans_db),
        SCANS_DIR=str(scans_dir),
        ZAP_URL=zap_url,
        UPLOADS_DB=str(uploads_db),
        UPLOADS_DIR=str(uploads_dir),
        LLM_MODEL=os.environ.get("TRIAGE_MODEL", "qwen3.5-9b"),
        RAG_CLIENT_FACTORY=None,
        SCAN_ZAP_FACTORY=None,
        SCAN_BUILTIN_FACTORY=None,      # tests: a BuiltinEngine with a fake fetch
        SCAN_ADVISOR_FACTORY=None,      # tests: a fake LLM client for AI-Assisted scans
        SCAN_LIMITS=None,
        VERIFY_FETCH=None,              # tests: a fake fetch for the deterministic verifier
        VERIFY_RESOLVER=None,           # tests: a fake DNS resolver for the verifier's scan guard
        EVAL_DB=str(eval_db),
        EVAL_ZAP_FACTORY=None,          # tests: a fake ZAP for the detection evaluation
        EVAL_RUN_KW=None,               # tests: resolver/fetch/tls/sleep overrides for evalv2.detect.run_group
        STATUS_PROBE=None,              # tests: a fake for the top-bar model/ZAP probe; testing mode never probes
    )

    # Jobs a previous dashboard process left queued or running cannot be resumed: mark them failed
    # now, once, before any new job exists (doing it lazily on the first scan also caught that scan).
    if Path(app.config["SCANS_DB"]).exists():
        from triage import scans as _scans
        _rc = _scans.connect(app.config["SCANS_DB"])
        _scans.recover(_rc)
        from triage import findingtriage as _ft
        _ft.recover(_rc)  # AI analysis batches cannot be resumed either
        _rc.close()

    # ---- per-request plumbing ----------------------------------------------------

    def users_conn():
        if "users_conn" not in g:
            g.users_conn = auth.connect(app.config["USERS_DB"])
        return g.users_conn

    def reg_conn():
        if "reg_conn" not in g:
            g.reg_conn = data.connect_ro(app.config["REGISTER_DB"])
        return g.reg_conn

    @app.teardown_appcontext
    def _close(_exc):
        for key in ("users_conn", "reg_conn", "scan_conn", "upl_conn", "eval_conn"):
            c = g.pop(key, None)
            if c is not None:
                c.close()

    def remote() -> str:
        return request.remote_addr or ""

    def owner() -> str | None:
        """None for administrators (they see everything); the username for everyone else."""
        return None if g.user["role"] == "admin" else g.user["username"]

    def owns(record, field: str = "username") -> bool:
        """True if the signed-in user may see this record: an administrator, or its owner."""
        return record is not None and (g.user["role"] == "admin" or record[field] == g.user["username"])

    def require_owner_or_admin(record, field: str = "username"):
        """The one ownership check (plan Module 7) for every route that loads a record by id. Another user's
        record and a missing one both give 404, never 403, so ids cannot be probed."""
        if not owns(record, field):
            abort(404)
        return record

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    _asset_hash: dict[str, tuple[float, str]] = {}

    def asset(name: str) -> str:
        """Address of a static file with a short content hash, so an upgrade is picked up at once."""
        path = Path(app.static_folder) / name
        mtime = path.stat().st_mtime
        if _asset_hash.get(name, (None,))[0] != mtime:
            _asset_hash[name] = (mtime, hashlib.sha256(path.read_bytes()).hexdigest()[:10])
        return url_for("static", filename=name, v=_asset_hash[name][1])

    app.jinja_env.globals["asset"] = asset

    def _pct(v):
        return "n/a" if v is None else f"{v * 100:.1f}%"
    app.jinja_env.filters["pct"] = _pct

    from triage.scanguard import plain_origin as _plain
    app.jinja_env.filters["site"] = lambda o: _plain(o or "")      # display only

    def _dur(seconds):
        if seconds is None:
            return "—"
        m, s = divmod(int(seconds), 60)
        return f"{m} min {s:02d} s" if m else f"{s} s"
    app.jinja_env.filters["dur"] = _dur
    from triage import scans as _scans
    app.jinja_env.globals["scan_duration"] = _scans.duration_s
    from triage import scancats as _scancats, scanhistory as _scanhistory
    app.jinja_env.globals["scan_name"] = _scancats.short_label
    app.jinja_env.globals["scan_severity"] = _scanhistory.severity_of
    from triage.categories import categorise as _categorise
    app.jinja_env.globals["cats_of"] = _categorise

    @app.before_request
    def _csrf_and_session():
        if request.method == "POST" and request.endpoint != "uploads_new":
            request.max_content_length = 64 * 1024     # only the upload route may receive a large body
        if request.method == "POST":
            sent = forms.form(forms.Csrf).csrf
            if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
                abort(400, "Form expired. Go back, reload the page and try again.")
        g.user = None
        uid = session.get("uid")
        if uid and session.get("stage") == "full":
            now = time.time()
            user = auth.user_by_id(users_conn(), uid)
            expired = (now - session.get("seen", 0) > IDLE_SECONDS) or (now - session.get("born", 0) > ABSOLUTE_SECONDS)
            if user is None or not user["active"] or session.get("fp") != _fingerprint(user) or expired:
                session.clear()
                if expired and user is not None:
                    flash("Your session timed out. Please sign in again.")
                return
            session["seen"] = now
            g.user = user

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        # Pages hold findings and are never stored. The style sheet, font and logo are public files with the
        # content hash in their address, so the browser may keep them (no flash of unstyled text on each page).
        static_ok = request.endpoint == "static" and resp.status_code in (200, 304) and request.query_string
        resp.headers["Cache-Control"] = "public, max-age=604800, immutable" if static_ok else "no-store"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"      # SR-07
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return resp

    def _download(text: str, name: str, mime: str):
        from flask import Response
        resp = Response(text, mimetype=mime)
        resp.headers["Content-Disposition"] = f'attachment; filename="{name}"'
        return resp

    def _download_bytes(body: bytes, name: str, mime: str):
        from flask import Response
        resp = Response(body, mimetype=mime)
        resp.headers["Content-Disposition"] = f'attachment; filename="{name}"'
        return resp

    def login_required(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if g.user is None:
                return redirect(url_for("login"))
            return fn(*a, **kw)
        return wrapper

    def admin_required(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if g.user is None:
                return redirect(url_for("login"))
            if g.user["role"] != "admin":
                auth.audit(users_conn(), "forbidden", g.user["username"], request.path, remote())
                abort(403)
            return fn(*a, **kw)
        wrapper.admin_only = True       # read by tests/test_module7.py to find every admin route
        return wrapper

    def pending_user():
        uid = session.get("pending_uid")
        if not uid or time.time() - session.get("pending_at", 0) > 300:
            return None
        user = auth.user_by_id(users_conn(), uid)
        return user if user is not None and user["active"] else None

    def finish_login(user):
        csrf = session.get("csrf")
        session.clear()
        now = time.time()
        session.update(uid=user["id"], stage="full", fp=_fingerprint(user), born=now, seen=now,
                       csrf=csrf or secrets.token_urlsafe(32))
        auth.login_succeeded(users_conn(), user, remote())
        return redirect(url_for("home_page"))

    def after_mfa(user):
        if user["must_change_password"]:
            session["stage"] = "change_password"
            session["pending_at"] = time.time()
            return redirect(url_for("change_password"))
        return finish_login(auth.user_by_id(users_conn(), user["id"]))

    # ---- authentication -----------------------------------------------------------

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user is not None:
            return redirect(url_for("home_page"))
        if request.method == "POST":
            fm = forms.form(forms.Login)
            username, password = fm.username, fm.password
            user, _why = auth.check_password(users_conn(), username, password, remote())
            if user is None:
                flash("Wrong username or password, or the account is locked.")
                return render_template("login.html", username=username), 401
            csrf = session.get("csrf")
            session.clear()
            session.update(pending_uid=user["id"], pending_at=time.time(), stage="mfa", csrf=csrf or secrets.token_urlsafe(32))
            if not user["totp_confirmed"]:
                return redirect(url_for("mfa_setup"))
            return redirect(url_for("mfa"))
        return render_template("login.html", username="")

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        user = pending_user()
        if user is None or session.get("stage") != "mfa":
            return redirect(url_for("login"))
        if not user["totp_confirmed"]:
            return redirect(url_for("mfa_setup"))
        if request.method == "POST":
            if auth.verify_totp(users_conn(), user, forms.form(forms.Code).code, remote()):
                return after_mfa(auth.user_by_id(users_conn(), user["id"]))
            flash("That code is not valid. Use the current 6-digit code from your authenticator app.")
            if auth.user_by_id(users_conn(), user["id"])["locked_until"] > time.time():
                session.clear()
                flash("Too many failed attempts. The account is locked for 15 minutes.")
                return redirect(url_for("login"))
        return render_template("mfa.html", username=user["username"])

    @app.route("/mfa/setup", methods=["GET", "POST"])
    def mfa_setup():
        user = pending_user()
        if user is None or session.get("stage") != "mfa":
            return redirect(url_for("login"))
        if user["totp_confirmed"]:
            return redirect(url_for("mfa"))
        if not user["totp_secret"]:
            auth.start_totp_enrolment(users_conn(), user)
            user = auth.user_by_id(users_conn(), user["id"])
        if request.method == "POST":
            if auth.verify_totp(users_conn(), user, forms.form(forms.Code).code, remote()):
                auth.confirm_totp(users_conn(), user)
                return after_mfa(auth.user_by_id(users_conn(), user["id"]))
            flash("That code did not match. Check the time on your phone and try the next code.")
        plain = auth.totp_secret_of(user)
        uri = auth.provisioning_uri(user["username"], plain)
        secret = " ".join(plain[i:i + 4] for i in range(0, len(plain), 4))
        return render_template("mfa_setup.html", username=user["username"], qr=qr_svg(uri), secret=secret)

    @app.route("/password", methods=["GET", "POST"])
    def change_password():
        forced = session.get("stage") == "change_password"
        user = pending_user() if forced else g.user
        if user is None:
            return redirect(url_for("login"))
        if request.method == "POST":
            fm = forms.form(forms.PasswordChange)
            current, new, again = fm.current, fm.new, fm.again
            from werkzeug.security import check_password_hash
            if not check_password_hash(user["password_hash"], current):
                flash("Your current password is not correct.")
            elif new != again:
                flash("The two new passwords do not match.")
            elif new == current:
                flash("Choose a password different from the current one.")
            else:
                try:
                    auth.set_password(users_conn(), user, new)
                except ValueError as e:
                    flash(str(e))
                else:
                    fresh = auth.user_by_id(users_conn(), user["id"])
                    if forced:
                        return finish_login(fresh)
                    session["fp"] = _fingerprint(fresh)
                    flash("Password changed.")
                    return redirect(url_for("account"))
        return render_template("password.html", forced=forced, username=user["username"], min_len=auth.MIN_PASSWORD)

    @app.route("/logout", methods=["POST"])
    def logout():
        if g.user is not None:
            auth.audit(users_conn(), "logout", g.user["username"], "", remote())
        session.clear()
        flash("You are signed out.")
        return redirect(url_for("login"))

    @app.route("/account")
    @login_required
    def account():
        return render_template("account.html")

    @app.route("/account/theme", methods=["POST"])
    @login_required
    def set_theme():
        """Light, dark or the system's choice; kept in a cookie (no account data changes)."""
        fm = forms.form(forms.ThemeChoice)
        choice = fm.theme
        resp = redirect(fm.next or url_for("account"))
        resp.set_cookie(THEME_COOKIE, choice, max_age=365 * 24 * 3600, httponly=True, samesite="Strict")
        return resp

    # ---- dashboard (read-only) -----------------------------------------------------

    def _class_metrics(rows, cond):
        pairs = [(r["label"], r[cond]) for r in rows if r["label"] in ("genuine", "false_positive") and r[cond]]
        return metrics.classification(pairs) if pairs else None

    @app.context_processor
    def _theme():
        return {"theme": forms.theme_cookie()}

    @app.context_processor
    def _top_bar():
        """Top-bar chips on every signed-in page: model and ZAP reachability, the frozen study."""
        if g.get("user") is None:
            return {}
        from triage.web import status
        probe = app.config["STATUS_PROBE"]
        if probe is None and app.config["TESTING"]:
            chips = {"model": "unknown", "zap": "unknown"}
        else:
            chips = status.current(app.config["ZAP_URL"], probe)
        return {"chips": chips}

    @app.route("/home")
    @login_required
    def home_page():
        """Your own work (admins: everyone's), then the findings that need a person to decide."""
        from triage import home, kb
        from triage import uploads as upl
        summ = home.summary(scan_conn(), upl.listing(upl_conn(), owner()), owner(), g.user["username"])
        ov = data.overview(reg_conn())
        repro = {"labels_sha256": ov.get("labels_sha256") or "", "prompt_versions": ov.get("prompt_versions") or []}
        try:
            import sqlite3
            kp = Path(app.config["KNOWLEDGE_DB"])
            if kp.exists():
                kc = sqlite3.connect(f"file:{kp}?mode=ro", uri=True)
                kc.row_factory = sqlite3.Row
                fr = kb.frozen(kc)
                repro["kb_snapshot"] = (fr or {}).get("snapshot", "")
                kc.close()
        except Exception:  # noqa: BLE001 - the panel is informational
            pass
        try:
            from triage.evalv2 import store
            if Path(app.config["EVAL_DB"]).exists():
                gs = eval_conn().execute("SELECT name, sha256 FROM gt_sets ORDER BY id").fetchall()
                repro["gt"] = [(r["name"], r["sha256"]) for r in gs]
        except Exception:  # noqa: BLE001
            pass
        from triage import analysis
        repro["rag_prompt"] = analysis.PROMPT_VERSION
        from triage import scanhistory
        latest = sorted(scanhistory.latest_by_target(scan_conn(), owner()).values(),
                        key=lambda t: [-n for n in t["severity"].values()])
        return render_template("home.html", latest=latest, s=summ, repro=repro, scope="all users" if owner() is None else "yours")

    @app.route("/")
    @login_required
    def overview():
        conn = reg_conn()
        ov = data.overview(conn)
        rows = data.finding_rows(conn)
        perf = {c: _class_metrics(rows, c) for c in ("B", "C")}
        dist = {}
        for c in ("B", "C"):
            dist[c] = {}
            for lab in ("genuine", "false_positive"):
                sub = [r[c] for r in rows if r["label"] == lab]
                dist[c][lab] = {v: sub.count(v) for v in ("genuine", "false_positive", "uncertain")}
        return render_template("overview.html", ov=ov, perf=perf, dist=dist, lat=data.latency_summary(conn))

    @app.route("/findings")
    @login_required
    def findings():
        rows = data.finding_rows(reg_conn())
        fq = forms.query(forms.FindingsQuery)
        label, cond, q = fq.label, fq.agree, fq.q
        if label in ("genuine", "false_positive"):
            rows = [r for r in rows if r["label"] == label]
        if cond in ("B", "C"):
            rows = [r for r in rows if r[cond] != r["label"]]
        if q:
            rows = [r for r in rows if q in r["name"].lower() or q in r["url"].lower() or q in r["id"].lower()]
        return render_template("findings.html", rows=rows, label=label, agree=cond, q=q)

    @app.route("/findings/<fid>")
    @login_required
    def finding(fid):
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", fid):
            abort(404)
        det = data.finding_detail(reg_conn(), fid)
        if det is None:
            abort(404)
        rag_result = None
        kb_path = Path(app.config["KNOWLEDGE_DB"])
        if kb_path.is_file():
            conn = sqlite3.connect(f"file:{kb_path}?mode=ro", uri=True)
            try:
                # excluded_tags arrived with knowledge-db migration step 2; an older file is shown without it.
                has_ex = any(c[1] == "excluded_tags" for c in conn.execute("PRAGMA table_info(rag_analyses)"))
                row = conn.execute(
                    "SELECT model, classification, output_json, flags, retrieved, latency_s, "
                    + ("excluded_tags" if has_ex else "NULL")
                    + " FROM rag_analyses WHERE finding_id = ? ORDER BY created_at DESC LIMIT 1",
                    (fid,),
                ).fetchone()
                if row:
                    rag_result = {
                        "model": row[0],
                        "classification": row[1],
                        "output": json.loads(row[2] or "{}"),
                        "flags": json.loads(row[3] or "[]"),
                        "retrieved": json.loads(row[4] or "[]"),
                        "latency_s": row[5],
                        "excluded_tags": row[6],
                    }
            finally:
                conn.close()
        from triage import compare as cmpmod
        working = [Finding.model_validate_json(r["json"]) for r in reg_conn().execute("SELECT json FROM findings")]
        return render_template("finding.html", d=det, related=cmpmod.related(det["f"], working),
                               rag_result=rag_result, rag_model=app.config["LLM_MODEL"])

    @app.route("/findings/<fid>/rag", methods=["POST"])
    @admin_required
    def finding_rag(fid):
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", fid) or data.finding_detail(reg_conn(), fid) is None:
            abort(404)
        from triage import kb, rag, safety

        kb_path = Path(app.config["KNOWLEDGE_DB"])
        if not kb_path.is_file():
            flash("Condition D is not ready: initialize and index the knowledge base first.")
            return redirect(url_for("finding", fid=fid))
        conn = None
        try:
            conn = kb.connect(kb_path)
            client_factory = app.config["RAG_CLIENT_FACTORY"]
            if client_factory is None:
                from triage.llm import make_client
                client_factory = make_client
            n = rag.run(reg_conn(), conn, client_factory(), app.config["LLM_MODEL"], ids=[fid])
        except (kb.KBError, safety.SafetyError, urllib.error.URLError, TimeoutError, ValueError, sqlite3.Error) as exc:
            auth.audit(users_conn(), "rag_failed", g.user["username"], f"{fid} :: {str(exc)[:240]}", remote())
            flash(f"Condition D failed: {exc}")
        else:
            auth.audit(users_conn(), "rag_analysis", g.user["username"], f"{fid} model={app.config['LLM_MODEL']}", remote())
            flash("Condition D analysis stored separately from the frozen study." if n else
                  "No new analysis was needed; a result for this model and knowledge index already exists.")
        finally:
            if conn is not None:
                conn.close()
        return redirect(url_for("finding", fid=fid))

    @app.route("/triage")
    @login_required
    def triage_page():
        import sqlite3

        from triage import levels
        findings, labels, _v = data.load_set(reg_conn())
        tq = forms.query(forms.TriageQuery)
        src, klass = tq.src, tq.level
        if klass not in levels.LEVELS + (levels.NOT_ANALYSED,):
            klass = ""
        note = None
        if src == "D":
            path = Path(app.config["KNOWLEDGE_DB"])
            rows = []
            if path.exists():
                kc = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                kc.row_factory = sqlite3.Row
                try:
                    rows = levels.rows_from_rag(kc, findings, labels)
                except sqlite3.Error:
                    rows = []
                finally:
                    kc.close()
            if not any(r.n_outputs for r in rows):
                note = "No condition D analyses exist yet. Run `triage rag-analyse --model MODEL` on the machine with the model."
            label = "condition D (with retrieved knowledge)"
        else:
            rows = levels.rows_from_register(reg_conn(), findings, labels, src)
            label = f"condition {src} ({'alert and evidence' if src == 'C' else 'alert only'})"
        summ = levels.summarise(rows, label)
        shown = sorted([r for r in rows if not klass or r.final == klass], key=levels.risk_rank)
        return render_template("triage.html", summ=summ, rows=shown[:300], total=len(shown), src=src, klass=klass,
                               levels=levels.LEVELS, note=note, na=levels.NOT_ANALYSED)

    @app.route("/triage/download")
    @login_required
    def triage_download():
        from triage import export, levels
        findings, labels, _v = data.load_set(reg_conn())
        tq = forms.query(forms.TriageQuery)
        src, fmt = tq.src, tq.fmt
        if src == "D":
            rows = []
            path = Path(app.config["KNOWLEDGE_DB"])
            if path.exists():
                kc = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                kc.row_factory = sqlite3.Row
                try:
                    rows = levels.rows_from_rag(kc, findings, labels)
                except sqlite3.Error:
                    rows = []
                finally:
                    kc.close()
            if not rows:
                rows = levels._rows(findings, labels, {})
            label = "condition D (with retrieved knowledge)"
        else:
            rows = levels.rows_from_register(reg_conn(), findings, labels, src)
            label = f"condition {src} ({'alert and evidence' if src == 'C' else 'alert only'})"
        summ = levels.summarise(rows, label)
        auth.audit(users_conn(), "download", g.user["username"], f"triage {src} {fmt}", remote())
        if fmt == "csv":
            return _download(export.triage_csv(sorted(rows, key=levels.risk_rank)), f"triage-{src}.csv", "text/csv")
        if fmt == "html":
            return _download(export.summary_html(summ, sorted(rows, key=levels.risk_rank), label, g.user["username"]),
                             f"triage-summary-{src}.html", "text/html")
        return _download(export.summary_markdown(summ, sorted(rows, key=levels.risk_rank), label, g.user["username"]),
                         f"triage-summary-{src}.md", "text/markdown")

    def compare_sources():
        """Scans and imports the signed-in user may compare (admins: all)."""
        from triage import scancats, scans
        from triage import uploads as upl
        out = []
        for j in scans.history(scan_conn(), 200, owner()):
            if j["report_path"]:
                out.append((f"scan:{j['id']}", f"Scan #{j['id']} {j['profile']} {j['origin']} ({j['alerts']})"))
        for u in upl.listing(upl_conn(), owner()):
            out.append((f"upload:{u['id']}", f"Import #{u['id']} {u['engine'] or upl.engine_for(u['kind'])} {u['filename']} ({u['n_findings']})"))
        return out

    def load_source(key: str):
        """(label, unified findings) for 'scan:N' or 'upload:N', or None if missing or not the user's."""
        from triage import scanfindings, scans
        from triage import uploads as upl
        kind, _, num = (key or "").partition(":")
        if not num.isdigit() or len(num) > 9:
            return None
        if kind == "scan":
            j = scans.job(scan_conn(), int(num))
            if not owns(j):
                return None
            return (f"Scan #{j['id']} ({j['profile']})",
                    [scanfindings.from_row(r) for r in scanfindings.for_job(scan_conn(), j["id"])])
        if kind == "upload":
            u = upl.get(upl_conn(), int(num))
            if not owns(u):
                return None
            return f"Import #{u['id']} {u['filename']}", upl.unified(u)
        return None

    def build_comparison():
        from triage import compare as cmpmod
        from triage import scanfindings
        cq = forms.query(forms.CompareQuery)
        mode = cq.mode or "zap_vs_burp"
        if mode not in ("zap_vs_burp", "scanner_vs_C", "scanner_vs_B", "pick"):
            mode = "zap_vs_burp"
        if mode == "pick":
            sa, sb = load_source(cq.a), load_source(cq.b)
            if sa is None or sb is None:
                return None, mode
            (la, a), (lb, b) = sa, sb
        else:
            findings, _labels, verdicts = data.load_set(reg_conn())
            conv = lambda fs: [scanfindings.from_finding(f, "study-" + f.source.value) for f in fs]  # noqa: E731
            if mode == "zap_vs_burp":
                a, b = conv([f for f in findings if f.source.value == "zap"]), conv([f for f in findings if f.source.value == "burp"])
                la, lb = "OWASP ZAP", "Burp Suite"
            else:
                cond = mode[-1]
                a = conv(findings)
                b = conv([f for f in findings if verdicts.get(f.id, {}).get(cond) == "genuine"])
                la, lb = "Scanner findings", f"AI condition {cond}: genuine"
        return cmpmod.compare(a, b, la, lb), mode

    @app.route("/compare")
    @login_required
    def compare_page():
        from triage import compare as cmpmod
        cmp, mode = build_comparison()
        if cmp is None:
            cq = forms.query(forms.CompareQuery)
            if cq.a or cq.b:
                abort(404)          # a named scan or import that is missing or someone else's
            flash("Choose two scans or imports you can see.")
            return redirect(url_for("compare_page"))
        findings, _l, _v = data.load_set(reg_conn())
        return render_template("compare.html", cmp=cmp, mode=mode, cats=cmpmod.by_category(cmp), sources=compare_sources(),
                               sel_a=forms.query(forms.CompareQuery).a, sel_b=forms.query(forms.CompareQuery).b, weights=cmpmod.WEIGHTS,
                               match_at=cmpmod.MATCH_AT, nz=sum(1 for f in findings if f.source.value == "zap"),
                               nb=sum(1 for f in findings if f.source.value == "burp"), args=forms.query(forms.CompareQuery).link_args())

    @app.route("/compare/download")
    @login_required
    def compare_download():
        from triage import compare as cmpmod
        cmp, mode = build_comparison()
        if cmp is None:
            abort(404)
        cq = forms.query(forms.CompareQuery)
        auth.audit(users_conn(), "download", g.user["username"], f"comparison {mode} {cq.a} {cq.b} json".strip(), remote())
        body = json.dumps(cmpmod.to_json(cmp), indent=1)
        return app.response_class(body, mimetype="application/json",
                                  headers={"Content-Disposition": 'attachment; filename="comparison.json"'})

    @app.route("/compare/retest")
    @login_required
    def compare_retest():
        """Two scans read as a retest (earlier = a, later = b): new, fixed, still open. PDF, CSV or JSON."""
        from triage import compare as cmpmod
        from triage import reportpdf
        q = forms.query(forms.RetestQuery)
        sa, sb = load_source(q.a), load_source(q.b)
        if sa is None or sb is None:
            abort(404)
        rt = reportpdf.retest(cmpmod.compare(sa[1], sb[1], sa[0], sb[0]))
        auth.audit(users_conn(), "download", g.user["username"], f"retest {q.a} {q.b} {q.fmt}", remote())
        if q.fmt == "pdf":
            return _download_bytes(reportpdf.retest_pdf(rt, g.user["username"]), "retest.pdf", "application/pdf")
        if q.fmt == "csv":
            return _download(reportpdf.retest_csv(rt), "retest.csv", "text/csv")
        return _download(json.dumps(rt, indent=1), "retest.json", "application/json")

    @app.route("/accuracy")
    @login_required
    def accuracy_page():
        from triage import accuracy as acc
        findings, labels, verdicts = data.load_set(reg_conn())
        res = acc.evaluate(findings, labels, verdicts)
        det = forms.query(forms.AccuracyQuery).det
        if det not in dict(acc.DETECTORS):
            det = "C"
        return render_template("accuracy.html", res=res, detectors=acc.DETECTORS, det=det,
                               n_labelled=sum(1 for f in findings if labels.get(f.id) in ("genuine", "false_positive")))

    # ---- Module 6: detection accuracy against frozen ground truth -----------------------------

    _eval_threads: list = []

    def eval_conn():
        from triage.evalv2 import store
        if "eval_conn" not in g:
            g.eval_conn = store.connect(app.config["EVAL_DB"])
        return g.eval_conn

    @app.route("/evaluation")
    @login_required
    def evaluation_page():
        from triage.evalv2 import detect, groundtruth, metrics as em, prereg, store
        conn = eval_conn()
        store.recover(conn)
        sets = conn.execute("SELECT * FROM gt_sets ORDER BY id").fetchall()
        groups = conn.execute("SELECT * FROM eval_groups ORDER BY id DESC LIMIT 20").fetchall()
        gid = forms.query(forms.EvaluationQuery).group
        done = [x for x in groups if x["state"] == "done"]
        group = next((x for x in groups if x["id"] == gid), None) if gid else (done[0] if done else None)
        view = None
        if group is not None and group["state"] == "done":
            res = detect.results_for(conn, group["id"])
            spec = prereg.SPECS.get(group["spec"])
            cfg = json.loads(group["config"])
            rows = []
            for system, label in (("burp", "Burp"), ("zap", "ZAP"), ("framework", "Framework without AI"),
                                  ("framework_ai", "Framework with AI")):
                if system in res:
                    rows.append({"system": system, "label": label, "m": em.from_outcomes(res[system]["outcomes"]),
                                 "summary": res[system]["summary"]})
                else:
                    rows.append({"system": system, "label": label, "m": None,
                                 "why": cfg.get("not_run", {}).get(system, "not run in this group")})
            cats = sorted({o["category"] for r in res.values() for o in r["outcomes"]})
            per_cat = {s: em.by_category(res[s]["outcomes"]) for s in res}
            h6 = em.paired_items(res["zap"]["outcomes"], res["framework_ai"]["outcomes"]) \
                if "zap" in res and "framework_ai" in res else None
            set_row = conn.execute("SELECT * FROM gt_sets WHERE id = ?", (group["set_id"],)).fetchone()
            view = {"rows": rows, "cats": cats, "per_cat": per_cat, "h6": h6, "cfg": cfg, "set": set_row,
                    "spec_title": spec.title if spec else group["spec"]}
            view.update(_evaluation_extras(conn, group, res, rows))
        running = next((x for x in groups if x["state"] == "running"), None)
        log = conn.execute("SELECT * FROM eval_log WHERE group_id = ? ORDER BY id DESC LIMIT 15",
                           ((running or group)["id"],)).fetchall() if (running or group) else []
        return render_template("evaluation.html", sets=sets, groups=groups, group=group, view=view, running=running,
                               log=log, specs=prereg.SPECS, names=em.NAMES, fmt=em.fmt,
                               frozen_ok={s.id: _spec_ready(conn, s, groundtruth) for s in prereg.SPECS.values()})

    def _evaluation_extras(conn, group, res, rows):
        """Numbers for the charts: run length, item mix, which systems agree, the AI's classes, every item's outcome."""
        from datetime import datetime
        try:
            secs = (datetime.fromisoformat(group["finished_at"]) - datetime.fromisoformat(group["started_at"])).total_seconds()
            duration = f"{int(secs // 3600)} h {int(secs % 3600 // 60)} min" if secs >= 3600 else f"{int(secs // 60)} min"
        except (TypeError, ValueError):
            duration = "—"
        items = conn.execute("SELECT id, item_key, category, url, is_vulnerable FROM gt_items WHERE set_id = ? ORDER BY category, item_key",
                             (group["set_id"],)).fetchall()
        vulnerable = sum(1 for i in items if i["is_vulnerable"])
        by_item = {s: {o["gt_item_id"]: o["outcome"] for o in r["outcomes"] if o["gt_item_id"]} for s, r in res.items()}
        shown = [r for r in rows if r["m"]]
        same = len({tuple(sorted(by_item[r["system"]].items())) for r in shown}) == 1 if shown else False
        main = next((r for r in reversed(shown)), None)
        table = []
        for i in items:
            table.append({"key": i["item_key"], "category": i["category"], "url": i["url"], "vulnerable": bool(i["is_vulnerable"]),
                          "outcomes": {r["system"]: by_item[r["system"]].get(i["id"], "—") for r in shown}})
        ai = res.get("framework_ai", {}).get("summary", {}) or {}
        return {"duration": duration, "items_total": len(items), "items_vulnerable": vulnerable,
                "items_safe": len(items) - vulnerable, "identical": same, "main": main, "shown": shown,
                "item_table": table, "ai_levels": ai.get("ai_levels", {}), "ai_analysed": ai.get("analysed", 0),
                "ai_removed": ai.get("removed_by_ai", 0)}

    def _spec_ready(conn, spec, groundtruth):
        try:
            groundtruth.check_frozen(conn, spec.gt_set, spec.gt_csv, spec.gt_sha256)
            return ""
        except (groundtruth.GroundTruthError, OSError) as exc:
            return str(exc)

    @app.route("/evaluation/run", methods=["POST"])
    @login_required
    @admin_required
    def evaluation_run():
        import threading

        from triage import zapapi
        from triage.evalv2 import detect, prereg, store
        try:
            spec = prereg.get(forms.form(forms.EvaluationRun).spec)
        except KeyError:
            abort(400)
        conn = eval_conn()
        store.recover(conn)
        if app.config["EVAL_ZAP_FACTORY"] is None:
            # Preflight: a run needs the target and ZAP up; refusing here keeps a failed run out of the record.
            from triage import doctor
            from urllib.parse import urlsplit
            u = urlsplit(spec.origin)
            missing = []
            if not doctor._port_open(u.hostname or "127.0.0.1", u.port or 443):
                missing.append(f"the target {spec.origin} is not running (start it: make bench-up, then wait about a minute)")
            if not doctor._probe(lambda: zapapi.ZapClient(app.config["ZAP_URL"], secretstore.get("TRIAGE_ZAP_KEY"), timeout_s=3).version()):
                missing.append("ZAP is not running (make zap-up)")
            if missing:
                auth.audit(users_conn(), "eval_refused", g.user["username"], f"{spec.id}: preflight: {'; '.join(missing)}"[:300], remote())
                flash("Not started: " + "; ".join(missing) + ".")
                return redirect(url_for("evaluation_page"))
        try:
            gid = detect.start_group(conn, spec, g.user["username"])
        except detect.RunRefused as exc:
            auth.audit(users_conn(), "eval_refused", g.user["username"], f"{spec.id}: {exc}"[:300], remote())
            flash(f"Not started: {exc}")
            return redirect(url_for("evaluation_page"))
        auth.audit(users_conn(), "eval_start", g.user["username"], f"group {gid} {spec.id}", remote())
        zap_factory = app.config["EVAL_ZAP_FACTORY"] or (
            lambda: zapapi.ZapClient(app.config["ZAP_URL"], secretstore.get("TRIAGE_ZAP_KEY"), timeout_s=120))
        client_factory = app.config["RAG_CLIENT_FACTORY"]
        if client_factory is None:
            from triage.llm import make_client
            client_factory = make_client
        kw = app.config["EVAL_RUN_KW"] or {}

        def work():
            c = store.connect(app.config["EVAL_DB"])
            try:
                detect.run_group(c, gid, spec, zap_factory(), client_factory(), app.config["KNOWLEDGE_DB"], **kw)
            finally:
                c.close()

        t = threading.Thread(target=work, daemon=True, name=f"eval-{gid}")
        _eval_threads.append(t)
        t.start()
        flash(f"Evaluation run {gid} started ({spec.id}). It takes hours; this page shows its progress.")
        return redirect(url_for("evaluation_page"))

    @app.route("/knowledge")
    @login_required
    def knowledge_page():
        import sqlite3

        from triage import categories as catmod
        from triage import kb
        path = Path(app.config["KNOWLEDGE_DB"])
        if not path.exists():
            return render_template("knowledge.html", ready=False, st=None, hits=[], recs=[], q="", cat="",
                                   cats=catmod.CATEGORIES, rag=[], error=None)
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            st = kb.stats(conn)
            kq = forms.query(forms.KnowledgeQuery)
            q, cat = kq.q, kq.cat
            if cat not in catmod.CATEGORIES:
                cat = ""
            hits, error = [], None
            if q:
                try:
                    hits = kb.search(conn, q, 5, category=cat or None)
                except kb.KBError as exc:
                    error = str(exc)
            recs = [r for r in kb.records(conn) if not cat or r.category == cat]
            rag = [dict(r) for r in conn.execute(
                "SELECT classification, COUNT(*) AS n FROM rag_analyses GROUP BY classification ORDER BY n DESC")]
        finally:
            conn.close()
        return render_template("knowledge.html", ready=True, st=st, hits=hits, recs=recs, q=q, cat=cat,
                               cats=catmod.CATEGORIES, rag=rag, error=error)

    # ---- scans started from the dashboard (admin only, lab targets only) --------------

    def scan_conn():
        from triage import scans
        if "scan_conn" not in g:
            g.scan_conn = scans.connect(app.config["SCANS_DB"])
        return g.scan_conn

    _manager = {}

    def current_limits():
        """Test override, else the defaults with an administrator's saved settings."""
        from triage import scans
        return app.config["SCAN_LIMITS"] or scans.load_limits(scan_conn())

    def scan_manager():
        from triage import scans, zapapi
        if "m" not in _manager:
            factory = app.config["SCAN_ZAP_FACTORY"] or (
                lambda: zapapi.ZapClient(app.config["ZAP_URL"], secretstore.get("TRIAGE_ZAP_KEY")))
            _manager["m"] = scans.Manager(app.config["SCANS_DB"], factory, app.config["SCANS_DIR"],
                                          app.config["SCAN_LIMITS"] or scans.Limits(),
                                          app.config["SCAN_BUILTIN_FACTORY"], app.config["SCAN_ADVISOR_FACTORY"])
        return _manager["m"]

    @app.route("/scans")
    @login_required
    def scans_page():
        from triage import scancats, scanhistory, scans
        raw = forms.query(forms.HistoryQuery).raw()
        f = scanhistory.parse(raw, g.user["role"] == "admin")
        jobs, total, page = scanhistory.search(scan_conn(), owner(), f, scanhistory.page_of(raw))
        pages = max(1, -(-total // scanhistory.PER_PAGE))
        return render_template("scans.html", jobs=jobs, f=f, total=total, page=page, pages=pages,
                               states=scanhistory.STATES, severities=scanhistory.SEVERITIES, engines=scanhistory.ENGINES,
                               label=scancats.profile_label, schedules=scans.schedules(scan_conn(), owner()))

    @app.route("/scans/new")
    @login_required
    def scan_new():
        """The new-scan form. It only offers choices; scans_start and the scan guard decide what may run."""
        from triage import safety, scanauth, scancats, scans, standards
        admin = g.user["role"] == "admin"
        q = forms.query(forms.ScanNewQuery)
        profile = q.profile
        picked = set(profile.partition(":")[2].split(",")) if profile.startswith(("specific:", "custom:")) else set()
        if picked:
            profile = "custom"
        stds = standards.load()
        if not admin or not (profile in ("quick", "full", "ai", "custom") or profile.partition(":")[2] in stds):
            profile = "quick"
        return render_template("scan_new.html", chosen=profile, picked=picked, sel_target=q.target_id, typed=q.target,
                               stds=stds, cats=scancats.load(), viewer_profiles=scans.USER_PROFILES, max_custom=scancats.MAX_CUSTOM,
                               approved=scans.targets(scan_conn(), owner=owner(), status="approved"),
                               allow=sorted(safety.lab_allowlist()),
                               scope=sorted(scans.load_scope(scan_conn()).authorised) if admin else [],
                               login_methods=scanauth.METHODS)

    @app.route("/scans/start", methods=["POST"])
    @login_required
    def scans_start():
        """Admins may scan any allowlisted URL or approved target with any profile. Users may start
        passive scans of their own approved targets only. The scan guard runs on every job either way."""
        from triage import scans
        from triage import scancats
        user, is_admin = g.user["username"], g.user["role"] == "admin"
        sf = forms.form(forms.ScanStart)
        profile = sf.profile
        if profile == "custom":
            profile = scancats.custom_key(sf.chosen_categories())
        tid = sf.target_id

        def again():
            """Back to the form with the same target and scan type (never the login values)."""
            return redirect(url_for("scan_new", target_id=tid or None, target=sf.target if sf.target and "@" not in sf.target else None, profile=profile or None))

        def forbid(why):
            auth.audit(users_conn(), "scan_refused", user, f"{why} (role {g.user['role']})"[:300], remote())
            abort(403)

        t = None
        if tid:
            if not tid.isdigit() or len(tid) > 9:
                abort(400)
            t = scans.target(scan_conn(), int(tid))
            if not owns(t, "owner"):
                forbid(f"target #{tid} is not yours or does not exist")
            if t["status"] != "approved":
                if not is_admin:
                    forbid(f"target #{tid} is {t['status']}, not approved")
                auth.audit(users_conn(), "scan_refused", user, f"target #{tid} is {t['status']}", remote())
                flash(f"Scan not started: target #{tid} is {t['status']}, not approved")
                return again()
            url = t["origin"]
        elif is_admin:
            url = sf.target
        else:
            forbid("users must pick one of their approved targets")
        if not is_admin and profile not in scans.USER_PROFILES:
            forbid(f"users may start Quick scans only, not {profile[:40]!r}")
        from triage import scanauth, scanguard
        from triage.safety import SafetyError
        limits = current_limits()
        try:
            try:
                origin = scanguard.parse_origin(url)
            except SafetyError as exc:
                raise scans.ScanRefused(str(exc)) from None
            try:
                cred = scanauth.build(origin, sf.login_method, **sf.login_kwargs())
            except scanauth.CredentialError as exc:
                raise scans.ScanRefused(f"login settings: {exc}") from None
            excludes = scans.parse_excludes(sf.excludes)
            if sf.repeat != "none":
                if t is None:
                    raise scans.ScanRefused("a repeat scan needs an approved target: pick one from the list")
                if sf.confirm != "yes":
                    raise scans.ScanRefused("tick the box to confirm this is a target you own or are authorised to scan")
                first = _first_run(sf.first_run)
                sid = scans.add_schedule(scan_conn(), user, t["id"], profile, sf.repeat, first, cred, excludes)
                auth.audit(users_conn(), "schedule_created", user,
                           f"schedule #{sid} {sf.repeat} {profile} target #{t['id']}" + (" with login" if cred else ""), remote())
                flash(f"Schedule #{sid} saved: a {scancats.profile_label(profile)} scan of {t['origin']} {sf.repeat}, "
                      f"first at {first.strftime('%Y-%m-%d %H:%M')} UTC. Each run goes through the same checks as a manual scan.")
                return redirect(url_for("scans_page"))
            jid = scans.create_job(scan_conn(), user, url, profile, sf.confirm == "yes", limits,
                                   target_id=t["id"] if t else None, cred=cred, excludes=excludes)
        except scans.ScanRefused as exc:
            auth.audit(users_conn(), "scan_refused", user, f"{url[:120]} :: {exc}"[:300], remote())
            flash(f"Scan not started: {exc}")
            return again()
        auth.audit(users_conn(), "scan_start", user, f"job {jid} {profile} {url[:120]}" + (f" target #{t['id']}" if t else "")
                   + (f" login {cred.method}" if cred else ""), remote())
        scan_manager().start(jid, limits)
        return redirect(url_for("scan_detail", jid=jid))

    def _first_run(raw: str):
        """The first run of a schedule: a time the person gave (UTC, 'YYYY-MM-DDTHH:MM'), or now."""
        from datetime import datetime, timezone
        from triage import scans
        if not raw:
            return datetime.now(timezone.utc)
        try:
            return datetime.fromisoformat(raw).replace(tzinfo=timezone.utc)
        except ValueError:
            raise scans.ScanRefused("first run: give a date and time") from None

    @app.route("/schedules/<int:sid>", methods=["POST"])
    @login_required
    def schedule_action(sid):
        """Pause, resume or delete a repeat scan (its owner or an admin)."""
        from triage import scans
        row = require_owner_or_admin(scans.schedule(scan_conn(), sid), "owner")
        action = forms.form(forms.ScheduleAction).action
        if action == "delete":
            scans.delete_schedule(scan_conn(), sid)
        elif action in ("pause", "resume"):
            scans.set_schedule_enabled(scan_conn(), sid, action == "resume")
        else:
            abort(400)
        auth.audit(users_conn(), f"schedule_{action}", g.user["username"], f"schedule #{sid} target #{row['target_id']}", remote())
        flash(f"Schedule #{sid}: {action}d." if action != "delete" else f"Schedule #{sid} deleted, with its stored login.")
        return redirect(url_for("scans_page"))

    @app.route("/scans/<int:jid>")
    @login_required
    def scan_detail(jid):
        from triage import scanadvisor, scancats, scanfindings, scans
        j = require_owner_or_admin(scans.job(scan_conn(), jid))
        from triage import findingtriage, scanreport
        rows = scanfindings.for_job(scan_conn(), jid)
        lay = findingtriage.layered(scan_conn(), rows)
        bs = findingtriage.batches(scan_conn(), jid)
        busy = any(b["state"] in ("queued", "running") for b in bs)
        summary = scanreport.build(j, rows, lay, scans.events(scan_conn(), jid)) if j["report_path"] else None
        from triage import scanhistory, standards
        prev = scanhistory.previous(scan_conn(), j, owner())
        js = __import__("json")
        from triage import issues as issuemod
        st = j["state"] in scans.ACTIVE_STATES
        return render_template("scan.html", few_pages=scans.FEW_PAGES, tab=forms.query(forms.ScanView).tab, issues=issuemod.group(lay),
                               sev=issuemod.severity_counts(lay) if lay else scanhistory.severity_of(j),
                               n_analysed=sum(1 for f in lay if f["ai"]), j=j, events=scans.events(scan_conn(), jid), active=j["state"] in scans.ACTIVE_STATES or busy,
                               tech=js.loads(j["tech_json"] or "[]"), opts=js.loads(j["options_json"] or "{}"),
                               trend=scanhistory.trend(scan_conn(), j["origin"], owner()), stds=standards.load(),
                               scan_active=st, label=scancats.profile_label(j["profile"]),
                               findings=lay, batches=bs, summary=summary, model=app.config["LLM_MODEL"],
                               batch_max=findingtriage.BATCH_MAX, global_busy=findingtriage.active_batch(scan_conn()),
                               proposals=scanadvisor.for_job(scan_conn(), jid), cats=scancats.load(), prev=prev,
                               pinned=__import__("json").loads(j["pinned"] or "[]"))

    # ---- Module 5: AI analysis, verification and reports for scan findings -------------------

    _analyser = {}

    def analyser():
        from triage import findingtriage, scans
        if "a" not in _analyser:
            factory = app.config["RAG_CLIENT_FACTORY"]
            if factory is None:
                from triage.llm import make_client
                factory = make_client
            _analyser["a"] = findingtriage.Analyser(app.config["SCANS_DB"], app.config["KNOWLEDGE_DB"], factory,
                                                    app.config["LLM_MODEL"], scans.connect)
        return _analyser["a"]

    def scan_and_finding(jid, fid):
        """(job, finding row), or 404 if the scan is not the user's or the finding is not in it."""
        from triage import scans
        j = require_owner_or_admin(scans.job(scan_conn(), jid))
        r = scan_conn().execute("SELECT * FROM scan_findings WHERE id = ? AND job_id = ?", (fid, jid)).fetchone()
        if r is None:
            abort(404)
        return j, r

    @app.route("/scans/<int:jid>/findings/<int:fid>")
    @login_required
    def scan_finding(jid, fid):
        from triage import findingtriage, scanfindings
        j, _r = scan_and_finding(jid, fid)
        rows = scanfindings.for_job(scan_conn(), jid)
        f = next(x for x in findingtriage.layered(scan_conn(), rows) if x["id"] == fid)
        from triage import normalise, scancats
        return render_template("scan_finding.html", j=j, f=f, cats=scancats.load(), sevname=normalise.severity(f["severity"]) or "Info", model=app.config["LLM_MODEL"],
                               busy=findingtriage.active_batch(scan_conn()))

    @app.route("/scans/<int:jid>/analyse", methods=["POST"])
    @login_required
    def scan_analyse(jid):
        from triage import findingtriage, scanfindings, scans
        j = require_owner_or_admin(scans.job(scan_conn(), jid))
        rows = scanfindings.for_job(scan_conn(), jid)
        one = forms.form(forms.ScanAnalyse).finding
        if one:
            if not one.isdigit() or int(one) not in {r["id"] for r in rows}:
                abort(404)
            ids = [int(one)]
        else:
            ids = findingtriage.pick(rows, set(findingtriage.latest_analyses(scan_conn(), jid)))
        try:
            bid = findingtriage.create_batch(scan_conn(), jid, g.user["username"], ids, app.config["LLM_MODEL"])
        except findingtriage.Refused as exc:
            flash(str(exc))
        else:
            auth.audit(users_conn(), "ai_analysis", g.user["username"],
                       f"scan {jid} batch {bid}: {len(ids)} finding(s), model {app.config['LLM_MODEL']}", remote())
            analyser().start(bid)
            flash(f"AI analysis started for {min(len(ids), findingtriage.BATCH_MAX)} finding(s). Its classes are advisory.")
        if one:
            return redirect(url_for("scan_finding", jid=jid, fid=int(one)))
        return redirect(url_for("scan_detail", jid=jid, tab="ai"))

    @app.route("/scans/<int:jid>/findings/<int:fid>/verify", methods=["POST"])
    @login_required
    def scan_verify(jid, fid):
        from triage import findingtriage, scanguard, verify
        _j, r = scan_and_finding(jid, fid)
        vf = forms.form(forms.Verify)
        action = vf.action
        if action == "verifier":
            kw = {}
            if app.config["VERIFY_FETCH"] is not None:
                kw["fetch"] = app.config["VERIFY_FETCH"]
            kw["resolver"] = app.config["VERIFY_RESOLVER"] or scanguard.resolve
            from triage import scans as _sc
            kw["scope"] = _sc.load_scope(scan_conn())
            res = verify.run(r["engine"], r["rule_id"], r["name"], r["url"], **kw)
            findingtriage.add_verifier(scan_conn(), r, res, g.user["username"])
            auth.audit(users_conn(), "verifier_run", g.user["username"], f"scan {jid} finding {fid}: {res.result}", remote())
            flash(f"Verifier: {res.result}. {res.detail}")
        elif action in ("genuine", "false_positive"):
            try:
                findingtriage.add_manual(scan_conn(), r, action, vf.note, g.user["username"])
            except findingtriage.Refused as exc:
                flash(str(exc))
            else:
                auth.audit(users_conn(), "manual_verification", g.user["username"], f"scan {jid} finding {fid}: {action}", remote())
                flash("Your verification is recorded with your name and the time.")
        else:
            abort(400)
        return redirect(url_for("scan_finding", jid=jid, fid=fid))

    @app.route("/scans/<int:jid>/report")
    @login_required
    def scan_report(jid):
        from triage import __version__ as triage_version, findingtriage, scanfindings, scanreport, scans
        j = require_owner_or_admin(scans.job(scan_conn(), jid))
        rows = scanfindings.for_job(scan_conn(), jid)
        rep = scanreport.build(j, rows, findingtriage.layered(scan_conn(), rows), scans.events(scan_conn(), jid))
        fmt = forms.query(forms.ReportQuery).fmt
        auth.audit(users_conn(), "download", g.user["username"], f"scan {jid} report {fmt}", remote())
        if fmt == "json":
            return _download(scanreport.to_json(rep), f"scan-{jid}-report.json", "application/json")
        if fmt == "sarif":
            return _download(scanreport.to_sarif(rep, triage_version), f"scan-{jid}.sarif", "application/sarif+json")
        if fmt == "html":
            return _download(scanreport.to_html(rep, g.user["username"]), f"scan-{jid}-report.html", "text/html")
        if fmt in ("pdf", "exec_pdf"):
            from triage import reportpdf, scancats
            js = __import__("json")
            args = (rep, js.loads(j["options_json"] or "{}"), js.loads(j["tech_json"] or "[]"),
                    scancats.profile_label(j["profile"]), g.user["username"])
            if fmt == "pdf":
                return _download_bytes(reportpdf.technical_pdf(*args), f"scan-{jid}-technical-report.pdf", "application/pdf")
            return _download_bytes(reportpdf.executive_pdf(*args), f"scan-{jid}-executive-summary.pdf", "application/pdf")
        if fmt == "csv":
            from triage import reportpdf
            return _download(reportpdf.findings_csv(rep), f"scan-{jid}-findings.csv", "text/csv")
        return _download(scanreport.to_markdown(rep, g.user["username"]), f"scan-{jid}-report.md", "text/markdown")

    @app.route("/scans/<int:jid>/compliance")
    @login_required
    def scan_compliance(jid):
        """Findings of one scan grouped by a security standard's items (a mapping, never a compliance verdict)."""
        from triage import findingtriage, reportpdf, scancats, scanfindings, scanreport, scans, standards
        j = require_owner_or_admin(scans.job(scan_conn(), jid))
        if not j["report_path"]:
            abort(404)
        q = forms.query(forms.ComplianceQuery)
        stds = standards.load()
        key = q.std if q.std in stds else (j["profile"].partition(":")[2] if j["profile"].startswith("standard:") else "owasp_top10_2025")
        rows = scanfindings.for_job(scan_conn(), jid)
        rep = scanreport.build(j, rows, findingtriage.layered(scan_conn(), rows), scans.events(scan_conn(), jid))
        comp = reportpdf.compliance(rep, stds[key])
        if q.fmt == "html":
            return render_template("compliance.html", j=j, comp=comp, stds=stds, key=key, cats=scancats.load(), label=scancats.profile_label(j["profile"]),
                                   states=standards.STATES)
        auth.audit(users_conn(), "download", g.user["username"], f"scan {jid} compliance {key} {q.fmt}", remote())
        if q.fmt == "pdf":
            return _download_bytes(reportpdf.compliance_pdf(comp, scancats.profile_label(j["profile"]), g.user["username"]),
                                   f"scan-{jid}-{key}.pdf", "application/pdf")
        if q.fmt == "csv":
            return _download(reportpdf.compliance_csv(comp), f"scan-{jid}-{key}.csv", "text/csv")
        return _download(reportpdf.compliance_json(comp), f"scan-{jid}-{key}.json", "application/json")

    @app.route("/scans/<int:jid>/proposals/<int:pid>", methods=["POST"])
    @admin_required
    def scan_proposal(jid, pid):
        """Approve (run as a Specific scan) or reject one AI-Assisted proposal."""
        from triage import scanadvisor, scans
        p = scanadvisor.get(scan_conn(), pid)
        parent = scans.job(scan_conn(), jid)
        if p is None or parent is None or p["job_id"] != jid:
            abort(404)
        df = forms.form(forms.Decide)
        action = df.action
        if action not in ("approve", "reject"):
            abort(400)
        if p["status"] != "pending":
            flash(f"Proposal #{pid} is already {p['status']}.")
            return redirect(url_for("scan_detail", jid=jid))
        user = g.user["username"]
        if action == "reject":
            scanadvisor.decide(scan_conn(), pid, user, False)
            auth.audit(users_conn(), "proposal_rejected", user, f"job {jid} proposal #{pid} {p['category']}", remote())
            return redirect(url_for("scan_detail", jid=jid))
        limits = current_limits()
        profile = f"specific:{p['category']}"
        try:
            child = scans.create_job(scan_conn(), user, parent["origin"], profile, df.confirm == "yes", limits,
                                     target_id=parent["target_id"], parent_job_id=jid)
        except scans.ScanRefused as exc:
            auth.audit(users_conn(), "scan_refused", user, f"proposal #{pid} {profile} :: {exc}"[:300], remote())
            flash(f"Scan not started: {exc}")
            return redirect(url_for("scan_detail", jid=jid))
        scanadvisor.decide(scan_conn(), pid, user, True, child)
        auth.audit(users_conn(), "proposal_approved", user, f"job {jid} proposal #{pid} -> job {child} {profile}", remote())
        auth.audit(users_conn(), "scan_start", user, f"job {child} {profile} {parent['origin']} (AI proposal #{pid})", remote())
        scan_manager().start(child, limits)
        return redirect(url_for("scan_detail", jid=child))

    @app.route("/scans/<int:jid>/stop", methods=["POST"])
    @login_required
    def scan_stop(jid):
        """Admins may stop any scan; other users only their own."""
        from triage import scans
        require_owner_or_admin(scans.job(scan_conn(), jid))
        if scans.request_stop(scan_conn(), jid):
            auth.audit(users_conn(), "scan_stop", g.user["username"], f"job {jid}", remote())
            flash("Stop requested. The scan ends at the next check.")
        return redirect(url_for("scan_detail", jid=jid))

    # ---- scan targets (request, approval queue) ------------------------------------------------

    @app.route("/targets")
    @login_required
    def targets_page():
        from triage import practice, safety, scanhistory, scans
        conn = scan_conn()
        from triage.scanguard import in_scope_list, parse_origin
        in_scope = scans.load_scope(conn)
        return render_template("targets.html", latest=scanhistory.latest_by_target(conn, owner()), practice=practice,
                               practice_sites=[(s, in_scope_list(parse_origin(s.url), in_scope)) for s in practice.SITES],
                               mine=scans.targets(conn, owner=g.user["username"]),
                               queue=scans.targets(conn, status="pending") if g.user["role"] == "admin" else [],
                               every=scans.targets(conn) if g.user["role"] == "admin" else [],
                               allow=sorted(safety.lab_allowlist()), scope_rows=scans.scope_rows(conn),
                               scope=in_scope)

    @app.route("/targets/new", methods=["POST"])
    @login_required
    def targets_new():
        from triage import scans
        tf = forms.form(forms.TargetNew)
        url = tf.origin
        if tf.authorised != "yes":
            auth.audit(users_conn(), "target_refused", g.user["username"], f"{url[:120]} :: authorisation not confirmed", remote())
            flash("Target not recorded: tick the box to confirm you own this target or are authorised to test it.")
            return redirect(url_for("targets_page"))
        try:
            tid = scans.request_target(scan_conn(), g.user["username"], url, tf.description)
        except scans.ScanRefused as exc:
            auth.audit(users_conn(), "target_refused", g.user["username"], f"{url[:120]} :: {exc}"[:300], remote())
            flash(f"Target not recorded: {exc}")
            return redirect(url_for("targets_page"))
        t = scans.target(scan_conn(), tid)
        auth.audit(users_conn(), "target_request", g.user["username"], f"#{tid} {t['origin']} {t['status']}", remote())
        flash(f"Target #{tid} {t['origin']} is {t['status']}."
              + ("" if t["is_lab"] else " It is not on the lab allowlist or in the authorised scope, so an administrator must "
                 "add it to the authorised scope before it can be approved.")
              + (" An administrator must approve it." if t["is_lab"] and t["status"] == "pending" else ""))
        return redirect(url_for("targets_page"))

    @app.route("/targets/scope", methods=["POST"])
    @admin_required
    def scope_add():
        """Add an address beyond the lab allowlist that an administrator owns or is authorised to test (Option A)."""
        from triage import scans
        sf = forms.form(forms.ScopeNew)
        user = g.user["username"]
        if sf.confirm != "yes":
            auth.audit(users_conn(), "scope_refused", user, f"{sf.origin[:120]} :: authorisation not confirmed", remote())
            flash("Not added: tick the box to confirm you own this address or have permission to test it.")
            return redirect(url_for("targets_page"))
        try:
            sid = scans.add_scope(scan_conn(), sf.origin, user, sf.authorisation, sf.allow_public == "yes")
        except scans.ScanRefused as exc:
            auth.audit(users_conn(), "scope_refused", user, f"{sf.origin[:120]} :: {exc}"[:300], remote())
            flash(f"Not added: {exc}")
            return redirect(url_for("targets_page"))
        row = scan_conn().execute("SELECT * FROM authorised_scope WHERE id = ?", (sid,)).fetchone()
        auth.audit(users_conn(), "scope_added", user, f"#{sid} {row['origin']} public={row['allow_public']} :: "
                                                      f"{row['authorisation']}"[:300], remote())
        # The administrator has just recorded the authorisation, so the address is also their approved target.
        tid = scans.request_target(scan_conn(), user, row["origin"], sf.description or row["authorisation"])
        scans.decide_target(scan_conn(), tid, user, True)
        auth.audit(users_conn(), "target_approved", user, f"#{tid} {row['origin']} (added with scope #{sid})", remote())
        flash(f"{row['origin']} added to the authorised scope and to your targets. It is ready to scan.")
        return redirect(url_for("targets_page"))

    @app.route("/targets/scope/<int:sid>/revoke", methods=["POST"])
    @admin_required
    def scope_revoke(sid):
        from triage import scans
        try:
            origin = scans.revoke_scope(scan_conn(), sid, g.user["username"])
        except scans.ScanRefused as exc:
            flash(f"Not changed: {exc}")
            return redirect(url_for("targets_page"))
        auth.audit(users_conn(), "scope_revoked", g.user["username"], f"#{sid} {origin}", remote())
        flash(f"{origin} removed from the authorised scope. New scans of it are refused; its schedules are paused.")
        return redirect(url_for("targets_page"))

    @app.route("/targets/<int:tid>/decide", methods=["POST"])
    @admin_required
    def targets_decide(tid):
        from triage import scans
        action = forms.form(forms.Decide).action
        if action not in ("approve", "reject"):
            abort(400)
        try:
            status = scans.decide_target(scan_conn(), tid, g.user["username"], action == "approve")
        except scans.ScanRefused as exc:
            auth.audit(users_conn(), "target_refused", g.user["username"], f"#{tid} {action} :: {exc}"[:300], remote())
            flash(f"Not changed: {exc}")
            return redirect(url_for("targets_page"))
        auth.audit(users_conn(), f"target_{status}", g.user["username"], f"#{tid}", remote())
        flash(f"Target #{tid} {status}.")
        return redirect(url_for("targets_page"))

    @app.route("/admin/scan-settings", methods=["GET", "POST"])
    @admin_required
    def admin_scan_settings():
        from triage import scans
        conn = scan_conn()
        if request.method == "POST":
            changed, errors = [], []
            current = scans.load_limits(conn)
            sent = forms.form(forms.scan_settings_model(scans.SETTINGS))
            for key in scans.SETTINGS:
                raw = getattr(sent, key)
                if raw is None or raw.strip() == str(getattr(current, key)):
                    continue
                try:
                    value = scans.save_setting(conn, key, raw, g.user["username"])
                    changed.append(f"{key}={value}")
                except scans.ScanRefused as exc:
                    errors.append(str(exc))
            if changed:
                auth.audit(users_conn(), "scan_settings", g.user["username"], ", ".join(changed)[:300], remote())
            flash(("Saved: " + ", ".join(changed) + ". ") if changed else "Nothing changed. " if not errors else "")
            for e in errors:
                flash("Not saved: " + e)
            return redirect(url_for("admin_scan_settings"))
        return render_template("admin_scan_settings.html", settings=scans.SETTINGS, limits=scans.load_limits(conn),
                               rows=scans.settings_rows(conn), override=app.config["SCAN_LIMITS"] is not None)

    # ---- uploaded scanner reports (admin uploads, everyone reads) ----------------------------

    def upl_conn():
        from triage import uploads as upl
        if "upl_conn" not in g:
            g.upl_conn = upl.connect(app.config["UPLOADS_DB"])
        return g.upl_conn

    @app.route("/uploads")
    @login_required
    def uploads_page():
        from triage import uploads as upl
        from triage.parsers import upload as parse
        return render_template("uploads.html", rows=upl.listing(upl_conn(), owner()), kinds=parse.KINDS, max_mb=parse.MAX_BYTES // 1048576)

    @app.route("/uploads/new", methods=["POST"])
    @login_required
    def uploads_new():
        from triage import uploads as upl
        from triage.parsers import upload as parse
        f = forms.files(forms.Upload).report
        if f is None or not f.filename:
            flash("Choose a report file first.")
            return redirect(url_for("uploads_page"))
        data = f.read(parse.MAX_BYTES + 1)
        try:
            uid = upl.add(upl_conn(), g.user["username"], f.filename, data, app.config["UPLOADS_DIR"],
                          quota=None if g.user["role"] == "admin" else upl.MAX_PER_USER)
        except (parse.UploadError, upl.QuotaError) as exc:
            auth.audit(users_conn(), "upload_refused", g.user["username"], f"{upl.safe_name(f.filename)} :: {exc}"[:300], remote())
            flash(f"Not accepted: {exc}")
            return redirect(url_for("uploads_page"))
        row = upl.get(upl_conn(), uid)
        auth.audit(users_conn(), "upload", g.user["username"], f"#{uid} {row['filename']} {row['kind']} {row['n_findings']} findings sha256 {row['sha256'][:16]}", remote())
        return redirect(url_for("upload_detail", uid=uid))

    @app.route("/uploads/<int:uid>")
    @login_required
    def upload_detail(uid):
        from collections import Counter

        from triage import uploads as upl
        from triage.parsers import upload as parse
        row = require_owner_or_admin(upl.get(upl_conn(), uid))
        fs = upl.findings_of(row)
        risk = Counter(f.scanner_risk or "Unknown" for f in fs)
        cats = Counter(_categorise(f) for f in fs)
        return render_template("upload.html", u=row, kind=parse.KINDS.get(row["kind"], row["kind"]), findings=fs[:300], total=len(fs),
                               risk=risk, cats=cats.most_common())

    @app.route("/uploads/<int:uid>/findings.csv")
    @login_required
    def upload_csv(uid):
        from triage import export
        from triage import uploads as upl
        row = require_owner_or_admin(upl.get(upl_conn(), uid))
        auth.audit(users_conn(), "download", g.user["username"], f"upload {uid} csv", remote())
        return _download(export.findings_csv(upl.findings_of(row)), f"upload-{uid}-findings.csv", "text/csv")

    @app.route("/uploads/<int:uid>/delete", methods=["POST"])
    @login_required
    def upload_delete(uid):
        from triage import uploads as upl
        require_owner_or_admin(upl.get(upl_conn(), uid))
        upl.delete(upl_conn(), uid)
        auth.audit(users_conn(), "upload_deleted", g.user["username"], f"#{uid}", remote())
        flash(f"Upload {uid} deleted.")
        return redirect(url_for("uploads_page"))

    @app.route("/runs")
    @login_required
    def runs():
        return render_template("runs.html", runs=data.run_rows(reg_conn()))

    def _md_page(pattern: str, title: str, empty_hint: str):
        folder = Path(app.config["RESULTS_DIR"])
        files = sorted(folder.glob(pattern)) if folder.exists() else []
        if not files:
            return render_template("markdown.html", title=title, body=None, source=None, hint=empty_hint)
        f = files[0]
        return render_template("markdown.html", title=title, body=render_markdown(f.read_text(encoding="utf-8")),
                               source=f.name, updated=time.strftime("%d %b %Y %H:%M", time.localtime(f.stat().st_mtime)))

    @app.route("/results")
    @login_required
    def results():
        return _md_page("results_*.md", "Results", "Run: triage results --model qwen3.5-9b")

    @app.route("/report")
    @login_required
    def report():
        return _md_page("triage_report*.md", "Triage report", "Run: triage report --model qwen3.5-9b")

    @app.route("/about")
    @login_required
    def about():
        return render_template("about.html")

    # ---- administration ---------------------------------------------------------------

    @app.route("/admin/users", methods=["GET", "POST"])
    @admin_required
    def admin_users():
        conn = users_conn()
        new_secret = None
        if request.method == "POST":
            uf = forms.form(forms.UserCreate)
            username, role = uf.username, uf.role
            temp = auth.generate_temp_password()
            try:
                auth.create_user(conn, username, temp, role, created_by=g.user["username"], must_change=True)
            except ValueError as e:
                flash(str(e))
            else:
                new_secret = {"username": username.strip(), "password": temp}
        return render_template("admin_users.html", users=auth.list_users(conn), new=new_secret, now=time.time())

    @app.route("/admin/users/<int:uid>", methods=["POST"])
    @admin_required
    def admin_user_action(uid):
        conn = users_conn()
        user = auth.user_by_id(conn, uid)
        if user is None:
            abort(404)
        action = forms.form(forms.Decide).action
        me = g.user["username"]
        shown = None
        try:
            if action == "reset_mfa":
                auth.reset_mfa(conn, user, me)
                flash(f"MFA reset for {user['username']}. They will set it up again at next sign-in.")
            elif action == "reset_password":
                temp = auth.generate_temp_password()
                auth.set_password(conn, user, temp, by=me, must_change=True)
                shown = {"username": user["username"], "password": temp}
            elif action in ("disable", "enable"):
                if user["id"] == g.user["id"]:
                    raise ValueError("You cannot disable your own account.")
                auth.set_active(conn, user, action == "enable", me)
                flash(f"{user['username']} {'enabled' if action == 'enable' else 'disabled'}.")
            else:
                abort(400)
        except ValueError as e:
            flash(str(e))
        return render_template("admin_users.html", users=auth.list_users(conn), new=shown, now=time.time(), reset=True)

    @app.route("/admin/users/<int:uid>/edit", methods=["GET", "POST"])
    @admin_required
    def admin_user_edit(uid):
        conn = users_conn()
        user = auth.user_by_id(conn, uid)
        if user is None:
            abort(404)
        if request.method == "POST":
            ef = forms.form(forms.UserEdit)
            new_name = ef.username
            role = ef.role if ef.role is not None else user["role"]
            role = auth.ROLE_ALIASES.get(role, role)
            try:
                if user["id"] == g.user["id"] and role != user["role"]:
                    raise ValueError("You cannot change your own role.")
                old = user["username"]
                changes = auth.edit_user(conn, user, username=new_name, role=role, by=g.user["username"])
                fresh = auth.user_by_id(conn, uid)
                if fresh["username"] != old:
                    from triage import scans as scanmod
                    from triage import uploads as upl
                    upl.rename_owner(upl_conn(), old, fresh["username"])
                    scanmod.rename_owner(scan_conn(), old, fresh["username"])
            except ValueError as e:
                flash(str(e))
                return redirect(url_for("admin_user_edit", uid=uid))
            flash("Saved: " + ", ".join(changes) if changes else "Nothing changed.")
            return redirect(url_for("admin_users"))
        return render_template("admin_user_edit.html", u=user, me=g.user["id"] == user["id"])

    @app.route("/admin/health")
    @admin_required
    def admin_health():
        """`triage doctor` in the browser: system, configuration, data, frozen study, lab, ZAP and model."""
        from triage import doctor
        checks = doctor.run(services=not app.config["TESTING"])
        return render_template("health.html", checks=checks, summary=doctor.summary(checks),
                               fails=sum(c.status == doctor.FAIL for c in checks))

    @app.route("/admin/audit")
    @admin_required
    def admin_audit():
        return render_template("audit.html", events=auth.recent_audit(users_conn()))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def _err(e):
        return render_template("error.html", code=e.code, message=e.description), e.code

    from werkzeug.exceptions import SecurityError

    @app.errorhandler(SecurityError)
    def _untrusted_host(e):
        # No page (and no links built from the untrusted Host header): plain text only.
        return ("This dashboard only answers on 127.0.0.1 or localhost.", 400,
                {"Content-Type": "text/plain; charset=utf-8"})

    # ---- repeat scans: a background thread starts due schedules (scans.run_due does every check) -----

    def scheduler_tick() -> list[int]:
        from triage import scans
        conn = scans.connect(app.config["SCANS_DB"])
        uc = auth.connect(app.config["USERS_DB"])
        try:
            def may_run(owner, profile):
                u = auth.get_user(uc, owner)
                if u is None:
                    return "the account no longer exists"
                if not u["active"]:
                    return "the account is disabled"
                if u["role"] != "admin" and profile not in scans.USER_PROFILES:
                    return "the account is no longer an administrator, and users may schedule Quick scans only"
                return ""
            return scans.run_due(conn, scan_manager().start, lambda: app.config["SCAN_LIMITS"] or scans.load_limits(conn),
                                 audit=lambda ev, user, detail: auth.audit(uc, ev, user, detail, "scheduler"),
                                 may_run=may_run)
        finally:
            conn.close()
            uc.close()

    app.config["SCHEDULER_TICK"] = scheduler_tick
    if not testing and os.environ.get("TRIAGE_SCHEDULER", "1") != "0":
        import threading

        def loop():
            from triage import logs
            while True:
                time.sleep(30)
                try:
                    scheduler_tick()
                except Exception as exc:  # noqa: BLE001 - the dashboard keeps running; the next tick retries
                    logs.event("scheduler.error", "warning", error=str(exc)[:300])
        threading.Thread(target=loop, name="scan-scheduler", daemon=True).start()

    return app
