"""Agent entry point used by systemd and local integration tests."""

from __future__ import annotations

import argparse
import signal
import sys
import threading
from pathlib import Path

from .app import create_server
from .config import AgentConfig, AgentConfigError, default_config_path
from .security import new_token

#: systemd treats these two codes specially (`RestartPreventExitStatus=2`).
#: 2 means "configuration is broken and will not heal by itself"; everything
#: else is a runtime failure and may be restarted.
EXIT_RUNTIME_ERROR = 1
EXIT_CONFIG_ERROR = 2


def _init_config(path: Path, server_id: str, host: str, port: int) -> AgentConfig:
    config = AgentConfig(
        server_id=server_id,
        host=host,
        port=port,
        config_path=path,
        token=None,
    )
    config.validate()
    config.save()
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cloudflare Auto-Picker local agent")
    parser.add_argument("--config", type=Path, default=default_config_path())
    parser.add_argument("--init", action="store_true", help="create an empty config")
    parser.add_argument("--init-token", action="store_true", help="create config and print a token once")
    parser.add_argument("--server-id", default="")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--check", action="store_true", help="validate configuration and exit")
    args = parser.parse_args(argv)

    try:
        if args.init or args.init_token:
            config = _init_config(args.config, args.server_id, args.host, args.port)
            if args.init_token:
                token = new_token()
                config.set_token(token)
                # The installer captures this once over SSH; it is never logged.
                print(token)
            return 0
        config = AgentConfig.from_file(args.config)
        if args.check:
            print("agent config: ok")
            return 0
    except AgentConfigError as exc:
        print(f"agent config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    try:
        server = create_server(config)
    except Exception as exc:  # noqa: BLE001 - never leak a traceback with config
        print(f"agent startup error: {type(exc).__name__}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR
    stopping = False
    worker_error: list[BaseException] = []

    def stop(_signum: int, _frame: object) -> None:
        # Only set a flag here: signal handlers run on the main thread, and
        # BaseServer.shutdown() must not be called from the serving thread.
        nonlocal stopping
        stopping = True

    for name in ("SIGTERM", "SIGINT"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), stop)
    # serve_forever() in a worker thread so SIGTERM can actually stop the
    # process; closing the socket alone left it spinning until systemd's
    # TimeoutStopSec expired (observed as a 90 s `systemctl stop`).
    def serve() -> None:
        try:
            server.serve_forever(poll_interval=0.5)
        except BaseException as exc:  # noqa: BLE001 - reported as exit 1 below
            worker_error.append(exc)

    worker = threading.Thread(target=serve, name="agent-http", daemon=True)
    worker.start()
    print(
        f"cloudflare-picker-agent listening on {config.host}:{config.port}",
        flush=True,
    )
    try:
        while not stopping and worker.is_alive():
            worker.join(0.2)
        if stopping:
            server.shutdown()
        worker.join(5.0)
    finally:
        server.server_close()
    if worker_error and not stopping:
        # A dead serving thread is a runtime failure: exit non-zero so
        # `Restart=on-failure` can revive the agent instead of systemd seeing
        # a clean exit and leaving the service dead.
        print(
            f"agent serving error: {type(worker_error[0]).__name__}", file=sys.stderr
        )
        return EXIT_RUNTIME_ERROR
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
