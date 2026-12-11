"""Command line entry point: ``python -m cfpicker.cli`` / ``cfpicker``."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import __version__
from .paths import default_reference_source
from .profiles import ProfileStore, mask_secret
from .runner import Scanner, preview_pool
from .stage1 import inspect_source, write_json_atomic
from .stage2_checkpoint import is_confirmed_pass


def _store(args: argparse.Namespace) -> ProfileStore:
    return ProfileStore(
        Path(args.profile) if getattr(args, "profile", None) else None,
    )


def cmd_scan(args: argparse.Namespace) -> int:
    profile = _store(args).load()
    if args.source:
        profile.stage1.source = args.source
    if args.max_checked:
        profile.stage1.max_checked = int(args.max_checked)
    if args.deadline:
        profile.stage1.deadline_seconds = float(args.deadline)
    out = Path(args.out) if args.out else None

    def progress(event: dict) -> None:
        if args.json:
            print(json.dumps(event, ensure_ascii=False), flush=True)
            return
        kind = event.get("event")
        if kind == "stage1_progress":
            print(
                f"Stage 1: проверено {event['tested']}, найдено {event['found']}, "
                f"{event['elapsed_s']} c",
                flush=True,
            )
        elif kind == "stage1_done":
            print(
                f"Stage 1 завершён: {event['found']} узлов из {event['tested']} "
                f"проверенных ({event['elapsed_s']} c)",
                flush=True,
            )
        elif kind == "tls_progress":
            print(f"TLS: {event['done']}/{event['total']}", flush=True)
        elif kind == "tls_done":
            print(f"TLS готов: {event['tls_ok']} из {event['tested']}", flush=True)
        elif kind == "e2e_progress":
            print(
                f"E2E: {event['done']}/{event['total']} {event['ip']} "
                f"{event['transport']} {'PASS' if event['ok'] else 'FAIL'} "
                f"{event.get('error') or ''}",
                flush=True,
            )
        elif kind == "e2e_done":
            print(f"E2E готов: {event['passed']} из {event['tested']}", flush=True)
        elif kind == "upload_done":
            print(f"Загрузка: принято {event['accepted']}", flush=True)
        elif kind in {"upload_failed", "e2e_skipped"}:
            print(f"{kind}: {event.get('reason')}", flush=True)
        elif kind == "scan_done":
            print("Итог: " + json.dumps(event, ensure_ascii=False), flush=True)

    scanner = Scanner(profile, workdir=out, on_event=progress)
    if args.stage in {"all", "1"}:
        stage1 = scanner.scan_stage1(Path(args.source) if args.source else None, args.max_ips)
    else:
        stage1 = []
    if args.stage in {"all", "tls", "e2e"} and not stage1:
        stage1 = _load_latest(out, "stage1.json")
    if args.stage in {"all", "tls"}:
        tls = scanner.screen_tls(stage1, limit=args.max_candidates) if stage1 else []
    else:
        tls = []
    if args.stage in {"all", "e2e"} and not tls:
        tls = _load_latest(out, "stage1_5.json")
    e2e = []
    if args.stage in {"all", "e2e"} and tls:
        e2e = scanner.verify_e2e(
            tls,
            max_pairs=args.e2e_limit,
            resume=not args.no_resume,
            recheck_failed=args.recheck_failed,
        )
    if args.stage != "all":
        summary = scanner.report.get("e2e_summary") or {}
        report = {
            "stage": args.stage,
            "stage1": len(stage1),
            "tls": len(tls),
            "tls_ok": sum(1 for i in tls if i.get("tls_ok")),
            "e2e": len(e2e),
            # Strict verdict only: a bare e2e_ok is not a PASS.
            "e2e_pass": sum(
                1 for i in e2e if is_confirmed_pass(i, profile.e2e.expected_exit_ip)
            ),
            "e2e_reused": int(summary.get("reused", 0) or 0),
            "e2e_failed": int(summary.get("failed", 0) or 0),
        }
        if out:
            write_json_atomic(out / "report.json", report)
        if not args.json:
            print(json.dumps(report, ensure_ascii=False))
        return 0
    if not args.no_upload and e2e:
        try:
            scanner.upload(e2e)
        except Exception as exc:  # noqa: BLE001
            print(f"Загрузка не выполнена: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
    return 0


def _load_latest(out: Path | None, name: str) -> list[dict]:
    path = (out or Path.cwd()) / name
    if not path.exists():
        print(f"Нет файла предыдущего этапа: {path}", file=sys.stderr)
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def cmd_doctor(args: argparse.Namespace) -> int:
    store = _store(args)
    profile = store.load()
    source = Path(profile.stage1.source or default_reference_source())
    info = inspect_source(source)
    pool = preview_pool(profile)
    data = {
        "engine_version": __version__,
        "python": sys.version.split()[0],
        "profile_warnings": store.warnings,
        "api_base": profile.api_base,
        "api_token": mask_secret(profile.api_token),
        "vless_uuid": mask_secret(profile.vless_uuid),
        "expected_exit_ip_configured": bool(profile.e2e.expected_exit_ip),
        "xray_path": profile.xray_path,
        "xray_exists": Path(profile.xray_path).expanduser().exists(),
        "source": info.to_dict(),
        "pool_size": pool["pool_size"],
        "stage1_strict": profile.stage1.strict,
    }
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    source = Path(args.source or default_reference_source())
    info = inspect_source(source)
    payload = info.to_dict()
    if args.out:
        write_json_atomic(Path(args.out), payload)
    else:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


def cmd_register(args: argparse.Namespace) -> int:
    from .register import register_account

    invite = args.invite or getpass.getpass("Invite code: ")
    store = _store(args)
    profile = store.load()
    result = register_account(
        args.api_base or profile.api_base,
        invite,
        args.name or profile.device_name or "desktop",
    )
    profile.api_base = args.api_base or profile.api_base
    profile.api_token = result["api_token"]
    profile.subscription_token = result["subscription_token"]
    profile.vless_uuid = result["vless_uuid"]
    profile.device_name = args.name or profile.device_name
    store.save(profile)
    print(
        json.dumps(
            {
                "user_id": result.get("user_id"),
                "subscription_url": result.get("subscription_url"),
                "saved_to": str(store.config_path),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cfpicker", description="Cloudflare edge IP picker")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--profile", help="path to profile.json (default: user data dir)")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="run stage 1 / 1.5 / 2 and optionally upload")
    scan.add_argument("--stage", choices=["all", "1", "tls", "e2e"], default="all")
    scan.add_argument("--source", help="CIDR list (default: bundled DrunkLeen snapshot)")
    scan.add_argument("--max-ips", type=int, help="stop after N accepted candidates")
    scan.add_argument(
        "--max-checked",
        type=int,
        help="bound how many addresses Stage 1 probes (default: unlimited)",
    )
    scan.add_argument(
        "--deadline",
        type=float,
        help="Stage 1 time budget in seconds (default: unlimited)",
    )
    scan.add_argument(
        "--max-candidates",
        type=int,
        help="limit how many Stage 1 candidates go to Stage 1.5",
    )
    scan.add_argument(
        "--e2e-limit",
        type=int,
        help="limit the total number of E2E (ip, transport) pairs (0 = all)",
    )
    scan.add_argument(
        "--no-resume",
        action="store_true",
        help="ignore the Stage 2 checkpoint instead of reusing confirmed results",
    )
    scan.add_argument(
        "--recheck-failed",
        action="store_true",
        help="re-verify pairs that previously failed even permanently",
    )
    scan.add_argument("--out", help="artifact directory")
    scan.add_argument("--no-upload", action="store_true")
    scan.add_argument("--json", action="store_true", help="machine readable progress")
    scan.set_defaults(func=cmd_scan)

    doctor = sub.add_parser("doctor", help="show configuration state without secrets")
    doctor.set_defaults(func=cmd_doctor)

    snap = sub.add_parser("snapshot", help="record reference list provenance (sha256)")
    snap.add_argument("--source")
    snap.add_argument("--out")
    snap.set_defaults(func=cmd_snapshot)

    reg = sub.add_parser("register", help="register with an invite code")
    reg.add_argument("--api-base")
    reg.add_argument("--invite")
    reg.add_argument("--name")
    reg.set_defaults(func=cmd_register)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("Прервано пользователем", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
