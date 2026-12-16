#!/usr/bin/env python3
"""Run a shell command on the VPS over SSH, authenticating with a password.

The password is never stored on disk: it is read from the VPS_PASS environment
variable. Normally we use this helper only once, to install an admin key, and
then work with plain `ssh -i`.

Usage:
    VPS_HOST=203.0.113.10 VPS_PASS=... py -3 tools/vps_ssh.py --cmd 'uptime'
    VPS_HOST=203.0.113.10 VPS_PASS=... py -3 tools/vps_ssh.py --install-key ~/.ssh/cf-picker-admin.pub
"""

import argparse
import os
import sys

import paramiko

HOST = os.environ.get("VPS_HOST", "")
USER = os.environ.get("VPS_USER", "root")
PORT = int(os.environ.get("VPS_PORT", "22"))


def connect(password: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=HOST,
        port=PORT,
        username=USER,
        password=password,
        timeout=25,
        banner_timeout=25,
        auth_timeout=25,
        look_for_keys=False,
        allow_agent=False,
    )
    return client


def run(client: paramiko.SSHClient, command: str) -> int:
    _, stdout, stderr = client.exec_command(command, timeout=None)
    for line in stdout:
        sys.stdout.write(line)
    err = stderr.read().decode("utf-8", "replace")
    if err.strip():
        sys.stderr.write(err)
    return stdout.channel.recv_exit_status()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cmd", help="remote command to run")
    parser.add_argument("--install-key", help="path to a local public key to append to authorized_keys")
    args = parser.parse_args()

    if not HOST:
        print("VPS_HOST is not set", file=sys.stderr)
        return 2
    password = os.environ.get("VPS_PASS")
    if not password:
        print("VPS_PASS is not set", file=sys.stderr)
        return 2
    if not args.cmd and not args.install_key:
        parser.error("either --cmd or --install-key is required")

    client = connect(password)
    try:
        status = 0
        if args.install_key:
            with open(args.install_key, "r", encoding="utf-8") as fh:
                key = fh.read().strip()
            status = run(
                client,
                "mkdir -p /root/.ssh && chmod 700 /root/.ssh && "
                "touch /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys && "
                f"grep -qF '{key}' /root/.ssh/authorized_keys || echo '{key}' >> /root/.ssh/authorized_keys",
            )
            if status == 0:
                print("key installed")
        if args.cmd:
            status = run(client, args.cmd)
        return status
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
