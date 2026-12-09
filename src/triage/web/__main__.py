"""python -m triage.web <command>

  serve                         start the dashboard on http://127.0.0.1:8000
  add-user NAME [--admin]       create an account (asks for the password twice)
  list-users                    show accounts, roles and MFA state
  reset-mfa NAME                clear a user's MFA so they enrol again
  unlock NAME                   clear a lockout after failed sign-ins
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import sys
import time

from triage.web import auth


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    conn = auth.connect(args.users_db)
    try:
        return _run(args, conn)
    finally:
        conn.close()


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m triage.web", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default="data/register.db", help="evaluation register (opened read-only)")
    p.add_argument("--users-db", default="data/web_users.db")
    p.add_argument("--results", default="results")
    p.add_argument("--scans-db", default="data/scans.db")
    p.add_argument("--zap-url", default="http://127.0.0.1:8090", help="ZAP API address (must be loopback)")
    p.add_argument("--kb", default="data/knowledge.db", help="knowledge base (opened read-only)")
    p.add_argument("--eval-db", default="data/evaluation.db", help="detection evaluation (Module 6)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s = sub.add_parser("add-user")
    s.add_argument("name")
    s.add_argument("--admin", action="store_true")
    sub.add_parser("list-users")
    s = sub.add_parser("reset-mfa")
    s.add_argument("name")
    s = sub.add_parser("unlock")
    s.add_argument("name")
    return p


def _run(args, conn) -> int:
    if args.cmd == "serve":
        if not _loopback(args.host):
            print("error: the dashboard only listens on a loopback address (127.0.0.1)", file=sys.stderr)
            return 1
        if not conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]:
            print("error: no admin yet. Run: python -m triage.web add-user <name> --admin", file=sys.stderr)
            return 1
        from triage.web import create_app

        app = create_app(args.db, args.users_db, args.results, knowledge_db=args.kb, scans_db=args.scans_db, zap_url=args.zap_url,
                         eval_db=args.eval_db)
        print(f"Dashboard on http://{args.host}:{args.port}  (Ctrl+C to stop)")
        app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
        return 0

    if args.cmd == "add-user":
        pw = getpass.getpass(f"Password for {args.name} (at least {auth.MIN_PASSWORD} characters): ")
        if pw != getpass.getpass("Same password again: "):
            print("error: passwords do not match", file=sys.stderr)
            return 1
        try:
            auth.create_user(conn, args.name, pw, "admin" if args.admin else "user", created_by=None, must_change=False)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        print(f"created {args.name} ({'admin' if args.admin else 'user'}). MFA is set up at first sign-in.")
        return 0

    if args.cmd == "list-users":
        for u in auth.list_users(conn):
            state = "disabled" if not u["active"] else ("locked" if u["locked_until"] > time.time() else "active")
            print(f"{u['username']:20} {u['role']:7} mfa={'yes' if u['totp_confirmed'] else 'no ':3} {state}")
        return 0

    user = auth.get_user(conn, args.name)
    if user is None:
        print(f"error: no user {args.name}", file=sys.stderr)
        return 1
    if args.cmd == "reset-mfa":
        auth.reset_mfa(conn, user, by="cli")
        print(f"MFA cleared for {args.name}; they will set it up at next sign-in.")
    elif args.cmd == "unlock":
        conn.execute("UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?", (user["id"],))
        conn.commit()
        auth.audit(conn, "unlocked", args.name, "by=cli")
        print(f"{args.name} unlocked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
