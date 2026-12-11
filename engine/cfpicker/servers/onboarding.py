"""Resumable VPS onboarding orchestration.

The orchestrator is the single sequence that turns a freshly added VPS into a
manageable card:

    params -> SSH -> OS/arch/resources -> components -> profile
           -> prepare -> agent -> agent API -> 3x-ui -> Auto-Picker
           -> capabilities -> discovery -> registry -> dashboard -> report

Design rules:

* it never speaks SSH itself: every remote effect goes through an injected
  :class:`OnboardingPorts` adapter, so Desktop, Android and tests share exactly
  the same sequence (``ServerService`` supplies the adapter);
* discovery is read-only; only the selected profile may install a component and
  an already installed component is always reused;
* every step has its own status, message and detail and the whole state is
  persisted after each transition, so the process survives an app restart and
  resumes from the first unfinished step;
* a failing optional component (Auto-Picker, 3x-ui) is a warning on its own step
  and never turns the VPS into a full failure;
* no secret, token, UUID or private key is written to the state or the report.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from .agent_package import AGENT_VERSION
from .errors import (
    HostKeyChanged,
    HostKeyUnknown,
    SSHAuthenticationError,
    SSHConnectionError,
    SSHTimeout,
    ServerError,
)
from .models import sanitize
from .os_capabilities import capabilities_from_report
from .onboarding_profiles import (
    AGENT_COMPONENT,
    AUTOPICKER_COMPONENT,
    XUI_COMPONENT,
    PROFILE_FULL,
    all_profiles,
    choose_profile,
    detected_map,
    get_profile,
    install_plan,
    is_known_profile,
    validate_profile,
)
from .operations import safe_error_text

ONBOARDING_STATUSES = (
    "pending",
    "running",
    "success",
    "warning",
    "failed",
    "cancelled",
    "skipped",
)

SUPPORTED_ARCHITECTURES = ("x86_64", "amd64", "aarch64", "arm64", "armv7l")
SUPPORTED_OS_FAMILIES = ("ubuntu", "debian", "almalinux", "rocky", "centos", "fedora")
SUPPORTED_AUTOPICKER_VERSION = "1.0.4"
MIN_DISK_BYTES = 64 * 1024 * 1024
RECOMMENDED_DISK_BYTES = 512 * 1024 * 1024

#: (step id, title, blocking).  Blocking failures stop the sequence before any
#: change is made; non-blocking failures degrade the result but keep the VPS.
STEP_DEFINITIONS: tuple[tuple[str, str, bool], ...] = (
    ("params", "Проверка параметров", True),
    ("ssh_reachability", "SSH доступность", True),
    ("ssh_auth", "SSH аутентификация", True),
    ("os", "Определение ОС", True),
    ("arch", "Архитектура CPU", True),
    ("system", "Системные требования", True),
    ("components", "Обнаружение компонентов", False),
    ("profile", "Профиль установки", True),
    ("prepare", "Подготовка установки", False),
    ("agent_install", "Admin Agent", False),
    ("agent_api", "Agent API", False),
    ("autopicker_install", "Установка Auto-Picker", False),
    ("xui", "Обнаружение 3x-ui", False),
    ("autopicker", "Обнаружение Auto-Picker", False),
    ("capabilities", "Версии и возможности", False),
    ("save_discovery", "Сохранение обнаружения", False),
    ("registry", "Обновление Registry", False),
    ("dashboard", "Обновление Dashboard", False),
    ("report", "Отчёт подключения", False),
)

STEP_IDS = tuple(item[0] for item in STEP_DEFINITIONS)
BLOCKING_STEPS = frozenset(item[0] for item in STEP_DEFINITIONS if item[2])


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def version_tuple(value: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in str(value or "").replace("-", ".").split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


class OnboardingCancelled(RuntimeError):
    """Raised when the caller cancelled the sequence."""


class OnboardingPorts(Protocol):
    """Everything the orchestrator may do to a VPS (implemented by the service)."""

    def record(self) -> dict[str, Any]: ...

    def connect(self) -> None: ...

    def inspect(self) -> dict[str, Any]: ...

    def install_agent(self) -> dict[str, Any]: ...

    def install_autopicker(self) -> dict[str, Any]: ...

    def agent_health(self) -> dict[str, Any]: ...

    def agent_snapshot(self) -> dict[str, Any]: ...

    def xui_status(self) -> dict[str, Any]: ...

    def save_discovery(self, document: dict[str, Any]) -> None: ...

    def update_registry(self, fields: dict[str, Any]) -> None: ...

    def refresh_dashboard(self) -> dict[str, Any]: ...


# ---------------------------------------------------------------------------
# State model
# ---------------------------------------------------------------------------
def _new_step(step_id: str, title: str, blocking: bool) -> "OnboardingStep":
    return OnboardingStep(step_id=step_id, title=title, blocking=blocking)


class OnboardingStep:
    __slots__ = (
        "step_id",
        "title",
        "blocking",
        "status",
        "message",
        "detail",
        "attempts",
        "started_at",
        "finished_at",
    )

    def __init__(
        self,
        *,
        step_id: str,
        title: str,
        blocking: bool = False,
        status: str = "pending",
        message: str = "",
        detail: dict[str, Any] | None = None,
        attempts: int = 0,
        started_at: str = "",
        finished_at: str = "",
    ) -> None:
        self.step_id = step_id
        self.title = title
        self.blocking = bool(blocking)
        self.status = status if status in ONBOARDING_STATUSES else "pending"
        self.message = message
        self.detail = dict(detail or {})
        self.attempts = int(attempts)
        self.started_at = started_at
        self.finished_at = finished_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "title": self.title,
            "blocking": self.blocking,
            "status": self.status,
            "message": self.message,
            "detail": sanitize(self.detail),
            "attempts": self.attempts,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, title: str, blocking: bool) -> "OnboardingStep":
        detail = data.get("detail")
        return cls(
            step_id=str(data.get("step_id") or ""),
            title=str(data.get("title") or title),
            blocking=bool(data.get("blocking", blocking)),
            status=str(data.get("status") or "pending"),
            message=str(data.get("message") or ""),
            detail=detail if isinstance(detail, dict) else {},
            attempts=int(data.get("attempts") or 0),
            started_at=str(data.get("started_at") or ""),
            finished_at=str(data.get("finished_at") or ""),
        )


class OnboardingState:
    def __init__(
        self,
        server_id: str,
        *,
        profile_id: str = "",
        status: str = "pending",
        started_at: str = "",
        updated_at: str = "",
        finished_at: str = "",
        revision: int = 0,
        steps: list[OnboardingStep] | None = None,
        preflight: dict[str, Any] | None = None,
        discovery: dict[str, Any] | None = None,
        decisions: dict[str, Any] | None = None,
        error: str = "",
    ) -> None:
        self.server_id = server_id
        self.profile_id = profile_id
        self.status = status if status in ONBOARDING_STATUSES else "pending"
        self.started_at = started_at
        self.updated_at = updated_at or _now()
        self.finished_at = finished_at
        self.revision = int(revision)
        self.steps = list(steps or [])
        self.preflight = dict(preflight or {})
        self.discovery = dict(discovery or {})
        self.decisions = dict(decisions or {})
        self.error = error
        self.ensure_steps()

    # -------------------------------------------------------------- structure
    def ensure_steps(self) -> None:
        """Add steps introduced by a newer app version without losing history."""
        known = {step.step_id for step in self.steps}
        for step_id, title, blocking in STEP_DEFINITIONS:
            if step_id not in known:
                self.steps.append(_new_step(step_id, title, blocking))
        self.steps.sort(key=lambda step: STEP_IDS.index(step.step_id))
        for step in self.steps:
            for step_id, title, blocking in STEP_DEFINITIONS:
                if step.step_id == step_id:
                    step.title = step.title or title
                    if step.blocking != blocking:
                        step.blocking = blocking
                    break

    def step(self, step_id: str) -> OnboardingStep | None:
        return next((item for item in self.steps if item.step_id == step_id), None)

    def step_status(self, step_id: str) -> str:
        item = self.step(step_id)
        return item.status if item else "pending"

    def statuses(self) -> dict[str, str]:
        return {item.step_id: item.status for item in self.steps}

    def failed_steps(self) -> list[str]:
        return [item.step_id for item in self.steps if item.status == "failed"]

    def unfinished_steps(self) -> list[str]:
        return [
            item.step_id
            for item in self.steps
            if item.status in {"pending", "running", "failed"}
        ]

    def reset(self) -> None:
        for item in self.steps:
            item.status = "pending"
            item.message = ""
            item.detail = {}
            item.started_at = ""
            item.finished_at = ""
        self.status = "pending"
        self.started_at = ""
        self.finished_at = ""
        self.discovery = {}
        self.decisions = {}
        self.error = ""

    def reset_from(self, step_id: str) -> list[str]:
        """Reset a step and every later one; earlier successes are kept."""
        if step_id not in STEP_IDS:
            raise KeyError(f"unknown onboarding step: {step_id}")
        affected: list[str] = []
        started = False
        for item in self.steps:
            if item.step_id == step_id:
                started = True
            if started:
                item.status = "pending"
                item.message = ""
                item.detail = {}
                item.started_at = ""
                item.finished_at = ""
                affected.append(item.step_id)
        return affected

    def completion(self) -> int:
        done = sum(
            1
            for item in self.steps
            if item.status in {"success", "warning", "skipped"}
        )
        return int(round(done * 100 / max(1, len(self.steps))))

    def to_dict(self) -> dict[str, Any]:
        return sanitize(
            {
                "schema_version": 1,
                "server_id": self.server_id,
                "profile_id": self.profile_id,
                "status": self.status,
                "started_at": self.started_at,
                "updated_at": self.updated_at,
                "finished_at": self.finished_at,
                "revision": self.revision,
                "completion": self.completion(),
                "error": self.error,
                "steps": [item.to_dict() for item in self.steps],
                "preflight": self.preflight,
                "discovery": self.discovery,
                "decisions": self.decisions,
            }
        )

    @classmethod
    def from_dict(cls, server_id: str, data: dict[str, Any]) -> "OnboardingState":
        if not isinstance(data, dict):
            return cls(server_id)
        steps: list[OnboardingStep] = []
        titles = {item[0]: (item[1], item[2]) for item in STEP_DEFINITIONS}
        for raw in data.get("steps") or []:
            if not isinstance(raw, dict):
                continue
            step_id = str(raw.get("step_id") or "")
            if step_id not in titles:
                continue
            title, blocking = titles[step_id]
            steps.append(OnboardingStep.from_dict(raw, title=title, blocking=blocking))
        preflight = data.get("preflight")
        discovery = data.get("discovery")
        decisions = data.get("decisions")
        return cls(
            server_id,
            profile_id=str(data.get("profile_id") or ""),
            status=str(data.get("status") or "pending"),
            started_at=str(data.get("started_at") or ""),
            updated_at=str(data.get("updated_at") or ""),
            finished_at=str(data.get("finished_at") or ""),
            revision=int(data.get("revision") or 0),
            steps=steps,
            preflight=preflight if isinstance(preflight, dict) else {},
            discovery=discovery if isinstance(discovery, dict) else {},
            decisions=decisions if isinstance(decisions, dict) else {},
            error=str(data.get("error") or ""),
        )


# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
def _check(
    check_id: str,
    title: str,
    status: str,
    message: str = "",
    detail: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "title": title,
        "status": status,
        "message": message,
        "detail": sanitize(detail or {}),
    }


class OnboardingOrchestrator:
    """Runs and resumes the onboarding sequence for one VPS."""

    def __init__(
        self,
        server_id: str,
        *,
        ports: OnboardingPorts,
        state_path: Path | str | None = None,
        emit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.server_id = server_id
        self.ports = ports
        self.state_path = Path(state_path) if state_path is not None else None
        self._emit = emit or (lambda _event: None)
        self._last_report: dict[str, Any] | None = None

    # ------------------------------------------------------------- persistence
    def load(self) -> OnboardingState:
        if self.state_path is None or not self.state_path.is_file():
            return OnboardingState(self.server_id)
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return OnboardingState(self.server_id)
        return OnboardingState.from_dict(self.server_id, data)

    def save(self, state: OnboardingState) -> None:
        state.updated_at = _now()
        state.revision += 1
        if self.state_path is not None:
            _atomic_json(self.state_path, state.to_dict())

    def _event(self, kind: str, payload: dict[str, Any]) -> None:
        self._emit({"event": kind, "server_id": self.server_id, **payload})

    def _set(
        self,
        state: OnboardingState,
        step: OnboardingStep,
        status: str,
        message: str = "",
        detail: dict[str, Any] | None = None,
    ) -> None:
        step.status = status
        step.message = message[:300]
        step.detail = sanitize(detail or {})
        step.finished_at = _now() if status not in {"running", "pending"} else ""
        self.save(state)
        self._event(
            "server_onboarding_step",
            {
                "step": step.step_id,
                "step_title": step.title,
                "status": status,
                "message": step.message,
                "completion": state.completion(),
            },
        )

    # ---------------------------------------------------------------- preflight
    def preflight(self, *, trust_new: bool = False) -> dict[str, Any]:
        """Read-only diagnostics; never installs, starts or edits anything."""
        del trust_new  # the adapter owns host-key policy
        started = _now()
        checks: list[dict[str, Any]] = []
        report: dict[str, Any] = {}
        connected = False
        auth_failed: BaseException | None = None
        try:
            self.ports.connect()
        except (HostKeyUnknown, HostKeyChanged):
            # The UI must show the fingerprint and ask the owner before trusting.
            raise
        except SSHAuthenticationError as exc:
            auth_failed = exc
        except (SSHConnectionError, SSHTimeout, OSError) as exc:
            checks.append(
                _check(
                    "ssh_reachability",
                    "SSH доступность",
                    "failed",
                    safe_error_text(exc),
                )
            )
            checks.append(_check("ssh_auth", "SSH аутентификация", "skipped"))
        except Exception as exc:  # noqa: BLE001 - adapter boundary
            checks.append(
                _check("ssh_reachability", "SSH доступность", "failed", safe_error_text(exc))
            )
            checks.append(_check("ssh_auth", "SSH аутентификация", "skipped"))
        else:
            connected = True
            checks.append(_check("ssh_reachability", "SSH доступность", "success"))
            checks.append(_check("ssh_auth", "SSH аутентификация", "success"))

        if auth_failed is not None:
            checks.append(_check("ssh_reachability", "SSH доступность", "success"))
            checks.append(
                _check("ssh_auth", "SSH аутентификация", "failed", safe_error_text(auth_failed))
            )
            connected = True  # the TCP/host-key stages succeeded
        if connected and not auth_failed:
            try:
                report = self.ports.inspect()
            except Exception as exc:  # noqa: BLE001
                checks.append(
                    _check("inspection", "Инспекция сервера", "failed", safe_error_text(exc))
                )
                report = {}

        if report:
            checks.extend(self._environment_checks(report))
            components = detected_map(report.get("installed_components") or [])
            checks.extend(self._component_checks(components))
        else:
            for check_id, title in (
                ("os", "Определение ОС"),
                ("arch", "Архитектура CPU"),
                ("systemd", "systemd"),
                ("python", "python3"),
                ("package_manager", "Пакетный менеджер"),
                ("disk", "Свободное место"),
                ("privileges", "Права пользователя"),
                ("agent", "Admin Agent"),
                ("xui", "3x-ui"),
                ("autopicker", "Auto-Picker"),
            ):
                checks.append(_check(check_id, title, "skipped"))

        blocking = [
            {"check_id": item["check_id"], "message": item["message"]}
            for item in checks
            if item["status"] == "failed" and item["check_id"] in BLOCKING_PREFLIGHT
        ]
        warnings = [
            {"check_id": item["check_id"], "message": item["message"]}
            for item in checks
            if item["status"] == "warning"
        ]
        suggestion = (
            choose_profile(report.get("installed_components") or [])
            if report
            else PROFILE_FULL
        )
        return sanitize(
            {
                "schema_version": 1,
                "server_id": self.server_id,
                "checked_at": started,
                "ok": not blocking,
                "checks": checks,
                "blocking": blocking,
                "warnings": warnings,
                "system": report.get("system") or {},
                "network": report.get("network") or {},
                "components": report.get("installed_components") or [],
                "services": report.get("services") or [],
                "profile_suggestion": suggestion,
                "profile_issues": {
                    item.profile_id: validate_profile(
                        item.profile_id,
                        report.get("installed_components") or [],
                        capabilities=self._capabilities(report),
                    )
                    for item in all_profiles()
                },
                "trusted_host_key": bool(report),
            }
        )

    def _capabilities(
        self,
        report: dict[str, Any],
        state: OnboardingState | None = None,
    ) -> dict[str, Any]:
        network = report.get("network") or {}
        system = report.get("system") or {}
        if network:
            return {
                "systemd": bool(network.get("systemd")),
                "python3": bool(network.get("python")),
                "privileged": bool(network.get("is_root") or network.get("sudo_available")),
                "architecture": system.get("architecture") or "",
            }
        # Resumed/retried runs skip the inspection steps: reuse the persisted
        # environment instead of treating every capability as absent.
        stored = state.discovery.get("environment") if state is not None else None
        stored = stored if isinstance(stored, dict) else {}
        return {
            "systemd": bool(stored.get("systemd")),
            "python3": bool(stored.get("python")),
            "privileged": bool(
                stored.get("is_root") or stored.get("sudo_available")
            ),
            "architecture": state.discovery.get("architecture") or ""
            if state is not None
            else "",
        }

    def _environment_checks(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        system = report.get("system") or {}
        network = report.get("network") or {}
        checks: list[dict[str, Any]] = []
        os_name = str(system.get("os_name") or "")
        family = os_name.lower()
        if not os_name:
            checks.append(_check("os", "Определение ОС", "failed", "не удалось определить ОС"))
        elif any(item in family for item in SUPPORTED_OS_FAMILIES):
            checks.append(
                _check("os", "Определение ОС", "success", os_name, {"version": system.get("os_version")})
            )
        else:
            checks.append(
                _check("os", "Определение ОС", "failed", f"неподдерживаемая ОС: {os_name}")
            )
        arch = str(system.get("architecture") or "")
        if arch in SUPPORTED_ARCHITECTURES:
            checks.append(_check("arch", "Архитектура CPU", "success", arch))
        else:
            checks.append(
                _check("arch", "Архитектура CPU", "failed", f"неподдерживаемая архитектура: {arch or 'unknown'}")
            )
        if network.get("systemd"):
            checks.append(_check("systemd", "systemd", "success"))
        else:
            checks.append(_check("systemd", "systemd", "failed", "systemd не найден"))
        if network.get("python"):
            checks.append(
                _check("python", "python3", "success", str(network.get("python")))
            )
        else:
            checks.append(_check("python", "python3", "failed", "python3 не найден"))
        capabilities = capabilities_from_report(report)
        support_status = {
            "supported": "success",
            "supported_with_warnings": "warning",
            "unsupported": "failed",
            "unknown": "failed",
        }.get(capabilities.status, "failed")
        checks.append(
            _check(
                "os_support",
                "Совместимость ОС",
                support_status,
                capabilities.reason
                or f"{capabilities.pretty_name or os_name} {capabilities.version}".strip(),
                capabilities.to_dict(),
            )
        )
        package_manager = str(network.get("package_manager") or "")
        checks.append(
            _check(
                "package_manager",
                "Пакетный менеджер",
                "success" if package_manager else "warning",
                package_manager or "пакетный менеджер не определён",
            )
        )
        disk_free = system.get("disk_free")
        if isinstance(disk_free, int) and disk_free >= MIN_DISK_BYTES:
            checks.append(
                _check(
                    "disk",
                    "Свободное место",
                    "success" if disk_free >= RECOMMENDED_DISK_BYTES else "warning",
                    f"{disk_free // (1024 * 1024)} MiB свободно",
                    {"disk_free": disk_free},
                )
            )
        else:
            checks.append(
                _check(
                    "disk",
                    "Свободное место",
                    "failed",
                    "менее 64 MiB свободного места",
                    {"disk_free": disk_free},
                )
            )
        if network.get("is_root"):
            checks.append(_check("privileges", "Права пользователя", "success", "root"))
        elif network.get("sudo_available"):
            checks.append(
                _check("privileges", "Права пользователя", "success", "passwordless sudo")
            )
        else:
            checks.append(
                _check(
                    "privileges",
                    "Права пользователя",
                    "warning",
                    "нет root/passwordless sudo: установка компонентов недоступна",
                )
            )
        return checks

    def _component_checks(self, components: dict[str, bool]) -> list[dict[str, Any]]:
        checks = []
        for component_id, check_id in (
            (AGENT_COMPONENT, "agent"),
            (XUI_COMPONENT, "xui"),
            (AUTOPICKER_COMPONENT, "autopicker"),
        ):
            present = bool(components.get(component_id))
            checks.append(
                _check(
                    check_id,
                    component_id,
                    "success" if present else "warning",
                    "установлен" if present else "не установлен",
                    {"installed": present},
                )
            )
        return checks

    # --------------------------------------------------------------------- run
    def run(
        self,
        *,
        profile_id: str = "",
        resume: bool = True,
        cancel: Callable[[], bool] | None = None,
        trust_new: bool = False,
    ) -> OnboardingState:
        del trust_new  # adapter policy
        state = self.load() if resume else OnboardingState(self.server_id)
        if not resume:
            state.reset()
        state.ensure_steps()
        if profile_id:
            if not is_known_profile(profile_id):
                raise KeyError(f"unknown install profile: {profile_id}")
            if state.profile_id and state.profile_id != profile_id:
                # A different profile changes which components may be installed;
                # re-plan from the profile step instead of silently keeping the
                # previous decisions.  Discovery before that step is still valid.
                state.reset_from("profile")
            state.profile_id = profile_id
        if not state.started_at:
            state.started_at = _now()
        # A resumed run recomputes the overall status from the steps it runs.
        state.status = "pending"
        state.error = ""
        state.finished_at = ""
        # Rebuild the inspection context from the persisted discovery so a
        # resumed or retried run does not lose facts gathered by skipped steps.
        stored_components = state.discovery.get("components")
        stored_report: dict[str, Any] = {}
        if isinstance(stored_components, list) and stored_components:
            stored_report = {
                "installed_components": stored_components,
                "system": {
                    "architecture": state.discovery.get("architecture") or "",
                },
                "network": {},
            }
        ctx: dict[str, Any] = {
            "report": stored_report,
            "stored_report": bool(stored_report),
            "agent_health": (
                {"agent_version": state.discovery.get("agent_version") or ""}
                if state.discovery.get("agent_api")
                else None
            ),
            "agent_snapshot": None,
            "agent_error": None,
            "xui_status": None,
            "xui_error": None,
            "auth_error": None,
            "connected": False,
        }
        try:
            for step_id, title, blocking in STEP_DEFINITIONS:
                step = state.step(step_id)
                if step is None:  # pragma: no cover - ensure_steps guarantees it
                    continue
                if step.status in {"success", "skipped"} and step.finished_at:
                    continue
                if cancel is not None and cancel():
                    raise OnboardingCancelled()
                step.status = "running"
                step.started_at = _now()
                step.finished_at = ""
                step.attempts += 1
                self.save(state)
                self._event(
                    "server_onboarding_step",
                    {
                        "step": step.step_id,
                        "step_title": step.title,
                        "status": "running",
                        "message": "",
                        "completion": state.completion(),
                    },
                )
                status, message, detail = self._execute(step_id, state, ctx)
                self._set(state, step, status, message, detail)
                if status == "failed" and blocking:
                    state.status = "failed"
                    state.error = message
                    break
        except OnboardingCancelled:
            self._cancel_remaining(state)
            state.status = "cancelled"
        except Exception as exc:  # noqa: BLE001 - adapter boundary
            state.status = "failed"
            state.error = safe_error_text(exc)
            for item in state.steps:
                if item.status == "running":
                    self._set(state, item, "failed", state.error)
        state.finished_at = _now()
        if state.status != "cancelled":
            state.status = self._overall(state)
        self.save(state)
        self._event(
            "server_onboarding_done",
            {
                "status": state.status,
                "completion": state.completion(),
                "profile_id": state.profile_id,
            },
        )
        return state

    def _cancel_remaining(self, state: OnboardingState) -> None:
        for item in state.steps:
            if item.status in {"pending", "running"}:
                self._set(state, item, "cancelled", "отменено пользователем")

    @staticmethod
    def _overall(state: OnboardingState) -> str:
        if any(
            item.status == "failed" and item.blocking for item in state.steps
        ):
            return "failed"
        if any(item.status == "cancelled" for item in state.steps):
            return "cancelled"
        if any(item.status == "failed" for item in state.steps):
            return "warning"
        if any(item.status == "warning" for item in state.steps):
            return "warning"
        return "success"

    def retry(
        self,
        step_id: str,
        *,
        cancel: Callable[[], bool] | None = None,
    ) -> OnboardingState:
        """Re-run one failed step (and everything after it), keeping successes."""
        state = self.load()
        state.reset_from(step_id)
        state.status = "pending"
        state.error = ""
        self.save(state)
        return self.run(resume=True, cancel=cancel)

    # ----------------------------------------------------------------- execute
    def _execute(
        self,
        step_id: str,
        state: OnboardingState,
        ctx: dict[str, Any],
    ) -> tuple[str, str, dict[str, Any]]:
        handler = getattr(self, f"_step_{step_id}", None)
        if handler is None:  # pragma: no cover - defensive
            return "skipped", "нет обработчика", {}
        return handler(state, ctx)

    def _step_params(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        record = self.ports.record()
        issues: list[str] = []
        for field in ("name", "host", "username", "auth_method"):
            if not str(record.get(field) or "").strip():
                issues.append(f"поле {field} обязательно")
        port = record.get("port", 22)
        if not isinstance(port, int) or not 1 <= port <= 65535:
            issues.append("порт должен быть 1..65535")
        if record.get("auth_method") in {"password", "private_key"} and not record.get(
            "credentials_present"
        ):
            issues.append("не сохранены SSH credentials для выбранного способа входа")
        if issues:
            return "failed", "; ".join(issues), {"issues": issues}
        return (
            "success",
            f"{record.get('host')}:{record.get('port')} · {record.get('auth_method')}",
            {"host": record.get("host"), "port": port, "auth_method": record.get("auth_method")},
        )

    def _step_ssh_reachability(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        try:
            self.ports.connect()
        except SSHAuthenticationError as exc:
            ctx["auth_error"] = exc
            return "success", "SSH отвечает, требуется авторизация", {}
        except (SSHConnectionError, SSHTimeout) as exc:
            return "failed", safe_error_text(exc), {}
        except (OSError, ServerError) as exc:
            return "failed", safe_error_text(exc), {}
        ctx["connected"] = True
        return "success", "SSH соединение установлено", {}

    def _step_ssh_auth(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        if ctx.get("auth_error") is not None:
            return "failed", safe_error_text(ctx["auth_error"]), {}
        if not ctx.get("connected"):
            return "failed", "SSH соединение не установлено", {}
        return "success", "аутентификация пройдена", {}

    def _inspect(self, ctx: dict[str, Any], *, fresh: bool = False) -> dict[str, Any]:
        """Return the inspection report; ``fresh`` re-verifies the live VPS.

        A resumed run starts from a persisted report so skipped steps keep their
        facts, but any step that is actually executed must observe reality (a
        retry may follow a completed install or a changed target).
        """
        report = ctx.get("report")
        if isinstance(report, dict) and report and not fresh:
            return report
        report = self.ports.inspect()
        ctx["report"] = report if isinstance(report, dict) else {}
        ctx["stored_report"] = False
        return ctx["report"]

    def _step_os(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        try:
            report = self._inspect(ctx, fresh=True)
        except Exception as exc:  # noqa: BLE001
            return "failed", safe_error_text(exc), {}
        system = report.get("system") or {}
        os_name = str(system.get("os_name") or "")
        if not os_name:
            return "failed", "не удалось определить ОС", {}
        family = os_name.lower()
        if not any(item in family for item in SUPPORTED_OS_FAMILIES):
            return (
                "failed",
                f"неподдерживаемая ОС: {os_name}",
                {"os_name": os_name},
            )
        return (
            "success",
            f"{os_name} {system.get('os_version') or ''}".strip(),
            {
                "os_name": os_name,
                "os_version": system.get("os_version") or "",
                "kernel": system.get("kernel") or "",
            },
        )

    def _step_arch(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        system = (ctx.get("report") or {}).get("system") or {}
        arch = str(system.get("architecture") or "")
        if arch not in SUPPORTED_ARCHITECTURES:
            return "failed", f"неподдерживаемая архитектура: {arch or 'unknown'}", {"architecture": arch}
        return "success", arch, {"architecture": arch}

    def _step_system(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        try:
            report = self._inspect(ctx, fresh=bool(ctx.get("stored_report")))
        except Exception as exc:  # noqa: BLE001
            return "failed", safe_error_text(exc), {}
        system = report.get("system") or {}
        network = report.get("network") or {}
        # One structural classification instead of guessing from a title.
        capabilities = capabilities_from_report(report)
        state.discovery["os_support"] = capabilities.to_dict()
        if not capabilities.supported:
            return (
                "failed",
                f"платформа не поддерживается: {capabilities.reason}",
                capabilities.to_dict(),
            )
        if not network.get("systemd"):
            return "failed", "systemd не найден: установка компонентов невозможна", {}
        disk_free = system.get("disk_free")
        if isinstance(disk_free, int) and disk_free < MIN_DISK_BYTES:
            return (
                "failed",
                f"недостаточно места: {disk_free // (1024 * 1024)} MiB, нужно 64 MiB",
                {"disk_free": disk_free},
            )
        warnings: list[str] = []
        if not network.get("python"):
            warnings.append("python3 не найден")
        if not network.get("package_manager"):
            warnings.append("пакетный менеджер не определён")
        if not (network.get("is_root") or network.get("sudo_available")):
            warnings.append("нет root/passwordless sudo")
        detail = {
            "systemd": bool(network.get("systemd")),
            "python": bool(network.get("python")),
            "package_manager": network.get("package_manager") or "",
            "disk_free": disk_free,
            "is_root": bool(network.get("is_root")),
            "sudo_available": bool(network.get("sudo_available")),
            "os_support": capabilities.to_dict(),
        }
        warnings.extend(capabilities.warnings)
        # Persisted so profile/prepare validation keeps working after a resume
        # that skips the inspection steps.
        state.discovery["environment"] = detail
        if warnings:
            return "warning", "; ".join(warnings), detail
        return "success", "systemd, python3 и место доступны", detail

    def _step_components(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        try:
            report = self._inspect(ctx, fresh=True)
        except Exception as exc:  # noqa: BLE001
            return "failed", safe_error_text(exc), {}
        components = list(report.get("installed_components") or [])
        detected = detected_map(components)
        # Components installed by an earlier (possibly interrupted) run are real
        # even though the fresh inspection of a mocked/older target may not list
        # them yet.
        if state.discovery.get("agent_installed"):
            detected[AGENT_COMPONENT] = True
        if state.discovery.get("autopicker_installed"):
            detected[AUTOPICKER_COMPONENT] = True
        state.discovery["components"] = components
        state.discovery["detected"] = detected
        state.discovery["architecture"] = (
            (report.get("system") or {}).get("architecture") or ""
        )
        names = [
            item.get("component_id") for item in components if item.get("installed")
        ]
        return (
            "success",
            "обнаружено: " + (", ".join(str(name) for name in names) or "ничего"),
            {"detected": detected},
        )

    def _step_profile(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        report = ctx.get("report") or {}
        components = self._effective_components(state, report)
        if not state.profile_id:
            state.profile_id = choose_profile(components)
        capabilities = self._capabilities(report, state)
        issues = validate_profile(state.profile_id, components, capabilities=capabilities)
        if issues:
            return "failed", "; ".join(issues), {"profile_id": state.profile_id, "issues": issues}
        item = get_profile(state.profile_id)
        return (
            "success",
            f"{item.label}",
            {
                "profile_id": item.profile_id,
                "install": list(item.install),
                "install_missing": item.install_missing,
                "discover": list(item.discover),
            },
        )

    @staticmethod
    def _effective_components(
        state: OnboardingState, report: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Merge the inspection list with components installed by this run."""
        components = [
            dict(item)
            for item in (report.get("installed_components") or [])
            if isinstance(item, dict)
        ]
        by_id = {str(item.get("component_id")): item for item in components}
        for component_id, flag in (
            (AGENT_COMPONENT, "agent_installed"),
            (AUTOPICKER_COMPONENT, "autopicker_installed"),
        ):
            if not state.discovery.get(flag):
                continue
            if component_id in by_id:
                by_id[component_id]["installed"] = True
            else:
                components.append(
                    {
                        "component_id": component_id,
                        "installed": True,
                        "evidence": "installed by onboarding",
                        "version": "",
                        "path": "",
                        "api_available": False,
                    }
                )
        return components

    def _step_prepare(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        detected = dict(state.discovery.get("detected") or {})
        if state.discovery.get("agent_installed"):
            detected[AGENT_COMPONENT] = True
        if state.discovery.get("autopicker_installed"):
            detected[AUTOPICKER_COMPONENT] = True
        plan = install_plan(state.profile_id or PROFILE_FULL, detected)
        state.decisions = plan
        pending = [name for name, action in plan.items() if action == "install"]
        reused = [name for name, action in plan.items() if action == "reuse"]
        if not pending:
            return (
                "skipped",
                "все компоненты уже присутствуют или не входят в профиль",
                {"plan": plan, "reused": reused},
            )
        capabilities = self._capabilities(ctx.get("report") or {}, state)
        if "root" in get_profile(state.profile_id or PROFILE_FULL).requires and not capabilities.get(
            "privileged"
        ):
            return (
                "failed",
                "профиль требует root/passwordless sudo, но прав недостаточно",
                {"plan": plan},
            )
        return "success", "к установке: " + ", ".join(pending), {"plan": plan, "reused": reused}

    def _step_agent_install(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        action = str(state.decisions.get(AGENT_COMPONENT) or "absent")
        if action == "reuse":
            # Files on disk are not proof of a working agent: an interrupted
            # install leaves /opt and the unit behind without a token or a
            # running service.  Skip only when the live API really answers;
            # otherwise fall through and repair the installation.
            try:
                health = self.ports.agent_health()
            except Exception:  # noqa: BLE001 - unreachable: repair below
                health = None
            if isinstance(health, dict) and health.get("status") == "ok":
                version = str(health.get("agent_version") or "")
                state.discovery["agent_installed"] = True
                state.discovery["agent_version"] = version
                state.discovery["agent_api"] = True
                ctx["agent_health"] = health
                return (
                    "skipped",
                    "Admin Agent уже установлен и отвечает — переустановка не требуется"
                    + (f" ({version})" if version else ""),
                    {"action": "reuse_verified", "agent_version": version},
                )
            action = "install"
        if action != "install":
            return "skipped", "профиль не устанавливает Admin Agent", {}
        # Checkpoint safety: after an interrupted install the on-disk discovery
        # may still say "absent" while the agent is already running.  Ask the
        # live Agent API first; only install when it really does not answer.
        try:
            existing_health = self.ports.agent_health()
        except Exception:  # noqa: BLE001 - unreachable or no token: install
            existing_health = None
        if isinstance(existing_health, dict) and existing_health.get("status") == "ok":
            version = str(existing_health.get("agent_version") or "")
            state.discovery["agent_installed"] = True
            state.discovery["agent_version"] = version
            state.discovery["agent_api"] = True
            ctx["agent_health"] = existing_health
            return (
                "success",
                "Admin Agent уже установлен и отвечает — повторная установка не нужна"
                + (f" ({version})" if version else ""),
                {"action": "reuse_verified", "agent_version": version},
            )
        try:
            result = self.ports.install_agent()
        except Exception as exc:  # noqa: BLE001 - degrade, keep the VPS usable
            return "failed", safe_error_text(exc), {"action": "install"}
        version = str((result or {}).get("version") or "")
        state.discovery["agent_installed"] = True
        state.discovery["agent_version"] = version
        return "success", f"Admin Agent установлен ({version or 'версия неизвестна'})", result or {}

    def _step_agent_api(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        detected = dict(state.discovery.get("detected") or {})
        if not (detected.get(AGENT_COMPONENT) or state.discovery.get("agent_installed")):
            return "skipped", "Admin Agent не установлен", {}
        try:
            health = self.ports.agent_health()
        except Exception as exc:  # noqa: BLE001 - agent may be unreachable
            ctx["agent_error"] = exc
            state.discovery["agent_api"] = False
            return "warning", safe_error_text(exc), {}
        ctx["agent_health"] = health if isinstance(health, dict) else {}
        version = str((health or {}).get("agent_version") or "")
        state.discovery["agent_version"] = version or state.discovery.get("agent_version", "")
        state.discovery["agent_api"] = True
        return (
            "success",
            f"Agent API доступен ({version or 'версия неизвестна'})",
            {"agent_version": version, "status": (health or {}).get("status")},
        )

    def _step_autopicker_install(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        action = str(state.decisions.get(AUTOPICKER_COMPONENT) or "absent")
        if action == "reuse":
            return "skipped", "Auto-Picker уже установлен — переустановка не требуется", {}
        if action != "install":
            return "skipped", "профиль не устанавливает Auto-Picker", {}
        try:
            result = self.ports.install_autopicker()
        except Exception as exc:  # noqa: BLE001 - optional component
            return "failed", safe_error_text(exc), {"action": "install"}
        state.discovery["autopicker_installed"] = True
        state.discovery["autopicker_install"] = result if isinstance(result, dict) else {}
        version = str((result or {}).get("version") or "")
        return (
            "success",
            "Auto-Picker установлен" + (f" ({version})" if version else ""),
            {"version": version},
        )

    def _step_xui(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        report = ctx.get("report") or {}
        evidence = detected_map(report.get("installed_components") or [])
        api_payload: dict[str, Any] | None = None
        if ctx.get("agent_health") is not None:
            try:
                payload = self.ports.xui_status()
            except Exception as exc:  # noqa: BLE001
                ctx["xui_error"] = exc
            else:
                api_payload = payload if isinstance(payload, dict) else {}
        api_available = bool(api_payload) and api_payload.get("available") is not False
        installed = bool(evidence.get(XUI_COMPONENT)) or api_available
        version = ""
        if api_available:
            version = str(
                api_payload.get("version")
                or (api_payload.get("panel") or {}).get("version")
                or ""
            )
        state.discovery["xui"] = {
            "installed": installed,
            "version": version,
            "api_available": api_available,
        }
        if not installed:
            return "warning", "3x-ui не обнаружен", state.discovery["xui"]
        message = "3x-ui обнаружен" + (f" ({version})" if version else "")
        return "success", message, state.discovery["xui"]

    def _step_autopicker(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        report = ctx.get("report") or {}
        evidence = detected_map(report.get("installed_components") or [])
        snapshot: dict[str, Any] | None = None
        if ctx.get("agent_health") is not None:
            try:
                payload = self.ports.agent_snapshot()
            except Exception as exc:  # noqa: BLE001
                ctx["autopicker_error"] = exc
            else:
                snapshot = payload if isinstance(payload, dict) else {}
                ctx["agent_snapshot"] = snapshot
        installed = (
            bool(evidence.get(AUTOPICKER_COMPONENT))
            or bool(state.discovery.get("autopicker_installed"))
            or bool(snapshot and snapshot.get("available") is not False)
        )
        contract = ""
        version = ""
        available = False
        error = ""
        if snapshot is not None:
            available = snapshot.get("available") is not False
            contract = str(snapshot.get("contract") or "")
            status_block = snapshot.get("status") or {}
            version = str(status_block.get("api_version") or "")
            error = str(snapshot.get("error") or "")
        if not installed:
            state.discovery["autopicker"] = {
                "installed": False,
                "available": False,
                "contract": "",
                "version": "",
            }
            return "warning", "Cloudflare Auto-Picker не обнаружен", state.discovery["autopicker"]
        info = {
            "installed": True,
            "available": available or (snapshot is None),
            "contract": contract,
            "admin_api_route": "/api/admin" if contract == "package" else "/admin/api",
            "api_kind": "package" if contract == "package" else ("legacy" if contract else "unknown"),
            "version": version,
            "agent_snapshot": snapshot is not None,
            "error": error[:200],
        }
        state.discovery["autopicker"] = info
        if snapshot is not None and not available:
            return "warning", f"Auto-Picker недоступен: {error or 'нет ответа'}", info
        message = "Auto-Picker обнаружен" + (f" (v{version})" if version else "")
        if contract:
            message += f" · {info['admin_api_route']}"
        return "success", message, info

    def _step_capabilities(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        detected = dict(state.discovery.get("detected") or {})
        agent_version = str(state.discovery.get("agent_version") or "")
        autopicker = state.discovery.get("autopicker") or {}
        capabilities: list[str] = []
        warnings: list[str] = []
        if detected.get(AGENT_COMPONENT) or state.discovery.get("agent_installed"):
            capabilities.append("agent")
        if ctx.get("agent_health") is not None:
            capabilities.append("agent_api")
        xui_state = state.discovery.get("xui")
        xui_state = xui_state if isinstance(xui_state, dict) else {}
        if xui_state.get("installed"):
            capabilities.append("xui")
            capabilities.append("xui_api" if xui_state.get("api_available") else "xui_files")
        if autopicker.get("installed"):
            capabilities.append("autopicker")
            if autopicker.get("agent_snapshot"):
                capabilities.append("autopicker_snapshot")
            if autopicker.get("contract") == "package":
                capabilities.append("autopicker:package")
            elif autopicker.get("contract") == "legacy":
                capabilities.append("autopicker:legacy")
        update_available = False
        if agent_version and version_tuple(agent_version) < version_tuple(AGENT_VERSION):
            update_available = True
            capabilities.append("agent:update_available")
            warnings.append(
                f"Agent {agent_version} старше ожидаемого {AGENT_VERSION}"
            )
        package_version = str(autopicker.get("version") or "")
        compatible: bool | None = None
        if package_version:
            compatible = version_tuple(package_version) >= version_tuple(SUPPORTED_AUTOPICKER_VERSION)
            if not compatible:
                warnings.append(
                    f"Auto-Picker {package_version} старше поддерживаемого "
                    f"{SUPPORTED_AUTOPICKER_VERSION}"
                )
        elif autopicker.get("installed"):
            warnings.append("версия Auto-Picker не определена")
        if autopicker.get("installed") and not autopicker.get("agent_snapshot"):
            warnings.append("Auto-Picker найден на диске, Agent API недоступен: возможности ограничены")
        inventory = {
            "agent_version": agent_version,
            "expected_agent_version": AGENT_VERSION,
            "agent_update_available": update_available,
            "autopicker_version": package_version,
            "autopicker_contract": autopicker.get("contract") or "",
            "autopicker_min_supported": SUPPORTED_AUTOPICKER_VERSION,
            "autopicker_compatible": compatible,
            "capabilities": capabilities,
        }
        state.discovery["capabilities"] = inventory
        state.decisions["capabilities"] = capabilities
        if warnings:
            return "warning", "; ".join(warnings)[:280], inventory
        return "success", "возможности определены", inventory

    def _step_save_discovery(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        document = {
            "server_id": self.server_id,
            "saved_at": _now(),
            "profile_id": state.profile_id,
            "preflight": state.preflight,
            "components": state.discovery.get("components") or [],
            "detected": state.discovery.get("detected") or {},
            "xui": state.discovery.get("xui") or {},
            "autopicker": state.discovery.get("autopicker") or {},
            "capabilities": state.discovery.get("capabilities") or {},
        }
        try:
            self.ports.save_discovery(document)
        except Exception as exc:  # noqa: BLE001
            return "warning", f"обнаружение не сохранено: {safe_error_text(exc)}", {}
        return "success", "результаты обнаружения сохранены", {"components": document["detected"]}

    def _step_registry(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        detected = dict(state.discovery.get("detected") or {})
        agent_online = ctx.get("agent_health") is not None
        agent_installed = bool(
            detected.get(AGENT_COMPONENT) or state.discovery.get("agent_installed")
        )
        if agent_online:
            agent_status = "running"
        elif agent_installed:
            agent_status = "installed"
        else:
            agent_status = "not_installed"
        auto = state.discovery.get("autopicker") or {}
        fields = {
            "status": "online",
            "agent_status": agent_status,
            "agent_version": str(state.discovery.get("agent_version") or ""),
            "capabilities": list(
                (state.discovery.get("capabilities") or {}).get("capabilities") or []
            ),
            "metadata": {
                "onboarding": {
                    "profile_id": state.profile_id,
                    "status": state.status,
                    "finished_at": state.finished_at,
                    "components": {
                        AGENT_COMPONENT: agent_status,
                        XUI_COMPONENT: bool((state.discovery.get("xui") or {}).get("installed")),
                        AUTOPICKER_COMPONENT: bool(auto.get("installed")),
                    },
                    "autopicker_contract": auto.get("contract") or "",
                    "autopicker_version": auto.get("version") or "",
                }
            },
        }
        try:
            self.ports.update_registry(fields)
        except Exception as exc:  # noqa: BLE001
            return "warning", f"состояние VPS не сохранено: {safe_error_text(exc)}", {}
        return "success", "карточка VPS обновлена", {"agent_status": agent_status}

    def _step_dashboard(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        if ctx.get("agent_health") is None:
            return "skipped", "Agent API недоступен: Dashboard обновится позже", {}
        try:
            dashboard = self.ports.refresh_dashboard()
        except Exception as exc:  # noqa: BLE001
            return "warning", f"Dashboard не обновлён: {safe_error_text(exc)}", {}
        components = (dashboard or {}).get("components") if isinstance(dashboard, dict) else {}
        states = {
            name: str(value.get("status"))
            for name, value in (components or {}).items()
            if isinstance(value, dict)
        }
        state.discovery["dashboard"] = states
        if not states:
            return "warning", "Dashboard не вернул компоненты", {}
        return "success", "Dashboard обновлён", {"components": states}

    def _step_report(
        self, state: OnboardingState, ctx: dict[str, Any]
    ) -> tuple[str, str, dict[str, Any]]:
        self._last_report = self.build_report(state)
        return "success", "отчёт сформирован", {"degraded": bool(self._warnings())}

    # ------------------------------------------------------------------ report
    def _warnings(self) -> list[str]:
        state = self.load()
        return [
            f"{item.title}: {item.message}"
            for item in state.steps
            if item.status in {"warning", "failed"}
        ]

    def build_report(self, state: OnboardingState | None = None) -> dict[str, Any]:
        state = state or self.load()
        record = self.ports.record()
        detected = dict(state.discovery.get("detected") or {})
        report = {
            "schema_version": 1,
            "server_id": self.server_id,
            "generated_at": _now(),
            "server": {
                "name": record.get("name") or "",
                "host": record.get("host") or "",
                "port": record.get("port") or 22,
                "username": record.get("username") or "",
                "auth_method": record.get("auth_method") or "",
            },
            "profile": {
                "profile_id": state.profile_id,
                "label": get_profile(state.profile_id).label
                if is_known_profile(state.profile_id)
                else "",
            },
            "status": state.status,
            "completion": state.completion(),
            "started_at": state.started_at,
            "finished_at": state.finished_at,
            "environment": {
                "os_name": record.get("os_name") or "",
                "os_version": record.get("os_version") or "",
                "architecture": record.get("architecture") or "",
                "kernel": record.get("kernel") or "",
            },
            "components": {
                "agent": detected.get(AGENT_COMPONENT, False),
                "xui": bool((state.discovery.get("xui") or {}).get("installed")),
                "autopicker": bool((state.discovery.get("autopicker") or {}).get("installed")),
                "autopicker_contract": (state.discovery.get("autopicker") or {}).get("contract") or "",
                "autopicker_version": (state.discovery.get("autopicker") or {}).get("version") or "",
                "agent_version": state.discovery.get("agent_version") or "",
            },
            "capabilities": state.discovery.get("capabilities") or {},
            "steps": [
                {
                    "step_id": item.step_id,
                    "title": item.title,
                    "status": item.status,
                    "message": item.message,
                    "blocking": item.blocking,
                    "attempts": item.attempts,
                    "started_at": item.started_at,
                    "finished_at": item.finished_at,
                }
                for item in state.steps
            ],
            "warnings": [
                {"step": item.step_id, "message": item.message}
                for item in state.steps
                if item.status == "warning"
            ],
            "errors": [
                {"step": item.step_id, "message": item.message}
                for item in state.steps
                if item.status == "failed"
            ],
            "recovery": {
                "resumable": state.status in {"cancelled", "failed", "warning", "pending"},
                "next_step": (state.unfinished_steps() or [""])[0],
                "failed_steps": state.failed_steps(),
            },
        }
        return sanitize(report)

    def report(self) -> dict[str, Any]:
        return self.build_report(self.load())


#: Preflight checks that block installation when they fail.
BLOCKING_PREFLIGHT = frozenset(
    {
        "ssh_reachability",
        "ssh_auth",
        "inspection",
        "os",
        "arch",
        "systemd",
        "python",
        "disk",
    }
)


def onboarding_profiles_document() -> list[dict[str, Any]]:
    return [item.to_dict() for item in all_profiles()]


__all__ = [
    "BLOCKING_PREFLIGHT",
    "BLOCKING_STEPS",
    "MIN_DISK_BYTES",
    "ONBOARDING_STATUSES",
    "OnboardingCancelled",
    "OnboardingOrchestrator",
    "OnboardingPorts",
    "OnboardingState",
    "OnboardingStep",
    "RECOMMENDED_DISK_BYTES",
    "STEP_DEFINITIONS",
    "STEP_IDS",
    "SUPPORTED_ARCHITECTURES",
    "SUPPORTED_AUTOPICKER_VERSION",
    "SUPPORTED_OS_FAMILIES",
    "onboarding_profiles_document",
    "version_tuple",
]
