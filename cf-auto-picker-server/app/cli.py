"""Operator CLI: ``python -m app.cli <command>``.

Commands never print secrets that already exist; a newly created invite code is
the only value written to stdout, because the operator has to hand it over.
"""

from __future__ import annotations

import argparse
import json
import sys

from .config import ConfigError, Settings
from .db import Database
from .security import hash_token, iso_after_hours, new_token, utcnow


def _settings() -> Settings:
    return Settings.from_env()


def cmd_migrate(args: argparse.Namespace) -> int:
    db = Database(_settings().db_path)
    version = db.migrate()
    print(json.dumps({"status": "ok", "schema_version": version}))
    return 0


def cmd_create_invite(args: argparse.Namespace) -> int:
    settings = _settings()
    db = Database(settings.db_path)
    db.migrate()
    codes = []
    for _ in range(max(1, args.count)):
        code = new_token("invite")
        expires = iso_after_hours(args.ttl_hours)
        with db.tx() as tx:
            tx.execute(
                "INSERT INTO registration_invites (invite_hash, created_at, expires_at)"
                " VALUES (?, ?, ?)",
                (hash_token(settings.token_pepper, code), utcnow(), expires),
            )
        codes.append({"invite_code": code, "expires_at": expires})
    for entry in codes:
        print(entry["invite_code"])
    if args.json:
        print(json.dumps(codes), file=sys.stderr)
    return 0


def cmd_list_devices(args: argparse.Namespace) -> int:
    settings = _settings()
    db = Database(settings.db_path)
    db.migrate()
    rows = db.all(
        "SELECT device_id, label, active, created_at,"
        " (SELECT COUNT(*) FROM active_nodes n"
        "   WHERE n.device_id = devices.device_id) AS nodes"
        " FROM devices ORDER BY created_at"
    )
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        for row in rows:
            print(
                f"{row['device_id']}  active={row['active']}  nodes={row['nodes']}"
                f"  created={row['created_at']}  label={row['label']}"
            )
        print(f"total: {len(rows)}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    report: dict[str, object] = {"ok": False}
    try:
        settings = _settings()
    except ConfigError as exc:
        report["error"] = str(exc)
        print(json.dumps(report, indent=2))
        return 2
    db = Database(settings.db_path)
    report.update(
        {
            "data_dir": str(settings.data_dir),
            "db_path": str(settings.db_path),
            "db_exists": settings.db_path.exists(),
            "db_healthy": db.healthy(),
            "schema_version": db.schema_version() if db.healthy() else None,
            "target_schema_version": db.target_version(),
            "bind": f"{settings.bind_host}:{settings.bind_port}",
            "loopback": settings.bind_host in {"127.0.0.1", "::1", "localhost"},
            "public_base_url": settings.public_base_url or "(unset)",
            "sni": settings.sni,
            "transports": {
                "xhttp": {"port": settings.xhttp_port, "path": settings.xhttp_path},
                "ws": {"port": settings.ws_port, "path": settings.ws_path},
            },
            "pool_size": settings.pool_size,
            "admin_api": settings.admin_enabled,
            "pepper_configured": bool(settings.token_pepper),
            "warnings": settings.warnings,
        }
    )
    if settings.db_path.exists() and db.healthy():
        report["devices"] = db.one("SELECT COUNT(*) AS n FROM devices")["n"]
    report["ok"] = bool(
        report["db_healthy"]
        and report["schema_version"] == report["target_schema_version"]
        and report["pepper_configured"]
    )
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    settings = _settings()
    if args.check_port:
        from .netcheck import port_available

        if not port_available(settings.bind_host, settings.bind_port):
            print(
                f"port {settings.bind_port} on {settings.bind_host} is already in use",
                file=sys.stderr,
            )
            return 3
    uvicorn.run(
        "app.main:create_app",
        factory=True,
        host=settings.bind_host,
        port=settings.bind_port,
        workers=1,
        log_level=settings.log_level,
        access_log=False,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cf-auto-picker")
    sub = parser.add_subparsers(dest="command", required=True)

    migrate = sub.add_parser("migrate", help="create or upgrade the database")
    migrate.set_defaults(func=cmd_migrate)

    invite = sub.add_parser("create-invite", help="create one-time registration invites")
    invite.add_argument("--ttl-hours", type=int, default=168)
    invite.add_argument("--count", type=int, default=1)
    invite.add_argument("--json", action="store_true")
    invite.set_defaults(func=cmd_create_invite)

    devices = sub.add_parser("list-devices", help="list registered devices")
    devices.add_argument("--json", action="store_true")
    devices.set_defaults(func=cmd_list_devices)

    doctor = sub.add_parser("doctor", help="print a configuration/DB report")
    doctor.set_defaults(func=cmd_doctor)

    serve = sub.add_parser("serve", help="run the API")
    serve.add_argument("--check-port", action="store_true")
    serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
