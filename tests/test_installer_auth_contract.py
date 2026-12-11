"""Post-install authentication contract of the Agent installer.

The fake transport keeps agent state: it reads the uploaded config, verifies
the ``Authorization: Bearer`` token the installer sends against the stored
PBKDF2 record exactly like ``agent.security.verify_token`` does, and answers
with a real HTTP status code.  A test therefore fails when the installer uses
a different token than the one it wrote, and cannot pass on a bare ``/health``.
"""

from __future__ import annotations

import json

import pytest

from cfpicker.servers.errors import AgentLifecycleError
from cfpicker.servers.installer import AgentInstaller, hash_token

from agent.security import verify_token
from cfpicker.servers.ssh import MockSSHTransport, SSHResult

from test_agent_installer_compat import CONFIG, HEALTH, installer
from test_agent_installer_compat import transport as compat_transport

SERVER = "b" * 32
HEADER = f"/tmp/cfp-agent-header-{SERVER[:8]}"
AUTH = "curl -sS --max-time 30 -w"
TOKEN = "token-value"
OTHER_TOKEN = "other-token-value"


class AuthAgentTransport(MockSSHTransport):
    """Agent emulator: validates the token against the config it loaded."""

    def __init__(
        self,
        *,
        reload_config: bool = True,
        slow_start: int = 0,
        api_down: bool = False,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self.reload_config = reload_config
        self.slow_start = slow_start
        self.api_down = api_down
        self.active_config: bytes | None = None
        self.probes: list[int | None] = []
        self.started = 0

    # -- agent side -----------------------------------------------------
    def upload(self, local, remote, timeout):
        super().upload(local, remote, timeout)
        if remote == CONFIG and self.reload_config:
            self.active_config = self.uploads[remote]

    def _record(self) -> dict | None:
        if not self.active_config:
            return None
        try:
            return json.loads(self.active_config.decode("utf-8")).get("token")
        except (ValueError, UnicodeDecodeError, AttributeError):
            return None

    def _decide(self) -> int | None:
        if self.api_down:
            return None
        if self.slow_start and self.started <= self.slow_start:
            return 503
        header = self.uploads.get(HEADER)
        if not header:
            return 403
        line = header.decode("utf-8", "replace")
        if not line.lower().startswith("authorization: bearer "):
            return 403
        token = line.split(":", 1)[1][len(" bearer ") :].strip()
        if not token:
            return 403
        record = self._record()
        if record is None:
            return 401
        return 200 if verify_token(token, record) else 401

    def _payload(self, status: int | None) -> str:
        if status is None:
            return ""
        if status == 401:
            body = '{"detail":"invalid or revoked token"}'
        elif status == 403:
            body = '{"detail":"missing bearer token"}'
        elif status == 503:
            body = '{"detail":"agent is starting"}'
        else:
            body = f'{{"server_id":"{SERVER}"}}'
        return f"{body}\n{status}\n"

    def execute(self, command: str, timeout: float, max_bytes: int) -> SSHResult:
        if command.startswith(AUTH):
            self.commands_run.append(command)
            status = self._decide()
            self.started += 1
            self.probes.append(status)
            return SSHResult(command, 0, self._payload(status), "", 1)
        return super().execute(command, timeout, max_bytes)


@pytest.mark.parametrize("budget", [15])
def test_auth_probe_budget_exceeds_token_verification(budget):
    # 180k PBKDF2 iterations measured 3.98 s on an emulated aarch64 VM and the
    # agent serialises requests, so a 5 s curl budget produced a false negative.
    assert AgentInstaller.AUTH_TIMEOUT >= budget


def test_probe_reports_no_response_instead_of_passing(tmp_path):
    ssh = agent_transport(api_down=True)
    item = installer(ssh, tmp_path)

    probe = item._auth_probe()

    assert probe["ok"] is False
    assert probe["status"] is None
    assert any("--max-time 30" in cmd for cmd in ssh.commands_run)


def test_curl_zero_code_is_not_a_status(tmp_path):
    class Zero(AuthAgentTransport):
        def execute(self, command, timeout, max_bytes):
            if command.startswith(AUTH):
                return SSHResult(command, 28, "000\n", "curl: (28) timed out", 1)
            return super().execute(command, timeout, max_bytes)

    item = installer(Zero(commands={}, exit_codes={}), tmp_path)

    probe = item._auth_probe()

    assert probe == {"ok": False, "status": None, "body": ""}


def test_agent_transport_fixture():
    assert agent_transport().commands


def agent_transport(**kwargs) -> AuthAgentTransport:
    index = kwargs.pop("existing_config", None)
    fixture = compat_transport()
    commands = dict(fixture.commands)
    commands.pop("curl -sS --max-time 30", None)
    exit_codes = dict(fixture.exit_codes)
    exit_codes["test -e /etc/cloudflare-picker-agent/config.json"] = (
        0 if index is not None else 1
    )
    ssh = AuthAgentTransport(
        commands=commands, exit_codes=exit_codes, **kwargs
    )
    if index is not None:
        record = hash_token(index)
        ssh.uploads[CONFIG] = (
            json.dumps({"schema_version": 1, "token": record}).encode("utf-8")
        )
        if ssh.reload_config:
            ssh.active_config = ssh.uploads[CONFIG]
    return ssh


def short_wait(item: AgentInstaller, monkeypatch, seconds: float = 0.3) -> None:
    """Run the real auth loop, but with a short budget."""
    monkeypatch.setattr(
        item,
        "_wait_auth_probe",
        lambda timeout=90.0: AgentInstaller._wait_auth_probe(item, seconds),
    )


def test_install_authorizes_with_the_token_it_wrote(tmp_path):
    ssh = agent_transport()
    item = installer(ssh, tmp_path)

    state = item.install()

    assert state["status"] == "running"
    assert ssh.probes[-1] == 200
    steps = {step["step"]: step["status"] for step in item.steps}
    assert steps["auth"] == "ok"
    stored = json.loads(ssh.uploads[CONFIG].decode("utf-8"))
    assert verify_token(TOKEN, stored["token"]) is True
    assert verify_token(OTHER_TOKEN, stored["token"]) is False


def test_wrong_token_is_rejected_and_reported_with_status(tmp_path, monkeypatch):
    # The agent keeps the token from a previous life: the token written by this
    # install is valid on disk but the running process does not accept it.
    ssh = agent_transport(existing_config=OTHER_TOKEN, reload_config=False)
    item = installer(ssh, tmp_path)
    short_wait(item, monkeypatch)

    with pytest.raises(AgentLifecycleError) as caught:
        item.install()

    message = str(caught.value)
    assert "authentication" in message and "HTTP 401" in message
    failed = [step for step in item.steps if step["step"] == "auth"][-1]
    assert failed["status"] == "failed"
    assert failed["detail"]["http_status"] == 401
    assert TOKEN not in json.dumps(item.steps)
    assert TOKEN not in message


def test_missing_token_is_rejected(tmp_path, monkeypatch):
    ssh = agent_transport(existing_config=TOKEN, reload_config=False)
    item = installer(ssh, tmp_path)
    item.token = ""
    short_wait(item, monkeypatch)

    probe = item._auth_probe()

    assert probe["ok"] is False
    assert probe["status"] in {401, 403}


def test_corrupted_config_is_rewritten_and_then_accepted(tmp_path):
    ssh = agent_transport()
    ssh.uploads[CONFIG] = b"{ this is not json"
    ssh.active_config = ssh.uploads[CONFIG]
    item = installer(ssh, tmp_path)

    item.install()

    config_step = [step for step in item.steps if step["step"] == "config"][-1]
    assert config_step["detail"]["rewritten"] is True
    assert verify_token(TOKEN, json.loads(ssh.active_config)["token"]) is True
    assert ssh.probes[-1] == 200


def test_mismatched_stored_token_is_rewritten(tmp_path):
    ssh = agent_transport(existing_config=OTHER_TOKEN)
    item = installer(ssh, tmp_path)

    item.install()

    config_step = [step for step in item.steps if step["step"] == "config"][-1]
    assert config_step["detail"]["rewritten"] is True
    assert verify_token(TOKEN, json.loads(ssh.active_config)["token"]) is True
    assert verify_token(OTHER_TOKEN, json.loads(ssh.active_config)["token"]) is False


def test_slow_start_is_waited_for_without_flooding_the_rate_limit(tmp_path):
    ssh = agent_transport(slow_start=2)
    item = installer(ssh, tmp_path)

    item.install()

    assert 503 in ssh.probes
    assert ssh.probes[-1] == 200
    assert len(ssh.probes) <= 12  # bounded backoff, not one request per second


def test_unavailable_api_is_not_a_false_pass(tmp_path, monkeypatch):
    ssh = agent_transport(api_down=True)
    item = installer(ssh, tmp_path)
    monkeypatch.setattr("cfpicker.servers.installer.time.sleep", lambda *_: None)
    short_wait(item, monkeypatch, seconds=0.0)

    probe = item._auth_probe()

    assert probe == {"ok": False, "status": None, "body": ""}


def test_sanitized_body_hides_the_token():
    installer_cls = AgentInstaller

    masked = installer_cls._sanitize_body(
        'Authorization: Bearer cfa_secret_value {"token":"cfa_secret_value"}'
    )

    assert "cfa_secret_value" not in masked
    assert "Bearer ***" in masked


def test_repair_after_partial_install_authorizes(tmp_path):
    # Files exist, service answers /health, but the stored token is stale.
    ssh = agent_transport(existing_config=OTHER_TOKEN)
    ssh.commands[HEALTH] = '{"status":"ok"}\n'
    item = installer(ssh, tmp_path)

    item.install()

    assert ssh.probes[-1] == 200
    assert [step["detail"].get("rewritten") for step in item.steps if step["step"] == "config"][-1] is True
