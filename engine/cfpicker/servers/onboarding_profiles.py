"""Install profiles for the VPS onboarding lifecycle.

A profile is a declarative decision about *what may be changed* on a target:

* ``install``          - components this profile may install;
* ``install_missing``  - install only components that were not detected;
* ``discover``         - components that are only detected, never installed;
* ``create_configs``   - which local configuration documents are produced;
* ``requires``         - mandatory platform capabilities;
* ``requires_component`` - a component that must already exist on the target;
* ``post_checks``      - read-only checks executed after installation.

Re-running onboarding with the same profile is idempotent: the orchestrator
compares the plan with the last successful state and with the live discovery
before it changes anything.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

PROFILE_FULL = "full"
PROFILE_XUI_EXISTING = "xui_existing"
PROFILE_AUTOPICKER_EXISTING = "autopicker_existing"
PROFILE_COMPONENTS_EXISTING = "components_existing"
PROFILE_AGENT_RECONNECT = "agent_reconnect"

AGENT_COMPONENT = "cloudflare-picker-agent"
AUTOPICKER_COMPONENT = "cf-auto-picker"
XUI_COMPONENT = "3x-ui"


@dataclass(frozen=True)
class OnboardingProfile:
    profile_id: str
    label: str
    description: str
    install: tuple[str, ...] = ()
    install_missing: bool = False
    discover: tuple[str, ...] = ()
    create_configs: tuple[str, ...] = ()
    requires: tuple[str, ...] = ("systemd",)
    requires_component: tuple[str, ...] = ()
    post_checks: tuple[str, ...] = ()
    allows_privilege_warning: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "label": self.label,
            "description": self.description,
            "install": list(self.install),
            "install_missing": self.install_missing,
            "discover": list(self.discover),
            "create_configs": list(self.create_configs),
            "requires": list(self.requires),
            "requires_component": list(self.requires_component),
            "post_checks": list(self.post_checks),
        }


ALL_COMPONENTS = (AGENT_COMPONENT, AUTOPICKER_COMPONENT, XUI_COMPONENT)

_PROFILES: tuple[OnboardingProfile, ...] = (
    OnboardingProfile(
        profile_id=PROFILE_FULL,
        label="Чистый VPS — полный набор",
        description=(
            "Устанавливает Admin Agent и Cloudflare Auto-Picker, затем "
            "обнаруживает 3x-ui. Используется для нового сервера."
        ),
        install=(AGENT_COMPONENT, AUTOPICKER_COMPONENT),
        discover=(XUI_COMPONENT, AUTOPICKER_COMPONENT, AGENT_COMPONENT),
        create_configs=("agent", "autopicker"),
        requires=("systemd", "python3", "root"),
        post_checks=("agent_api", "xui", "autopicker"),
    ),
    OnboardingProfile(
        profile_id=PROFILE_XUI_EXISTING,
        label="Существующий 3x-ui",
        description=(
            "Подключает уже работающий 3x-ui, устанавливает только Admin Agent "
            "и обнаруживает Auto-Picker без изменений."
        ),
        install=(AGENT_COMPONENT,),
        discover=(XUI_COMPONENT, AUTOPICKER_COMPONENT, AGENT_COMPONENT),
        create_configs=("agent",),
        requires=("systemd", "python3", "root"),
        requires_component=(XUI_COMPONENT,),
        post_checks=("agent_api", "xui"),
    ),
    OnboardingProfile(
        profile_id=PROFILE_AUTOPICKER_EXISTING,
        label="Существующий Auto-Picker",
        description=(
            "Обнаруживает и подключает уже установленный Cloudflare Auto-Picker "
            "(включая cf-auto-picker-server), устанавливает только Admin Agent."
        ),
        install=(AGENT_COMPONENT,),
        discover=(AUTOPICKER_COMPONENT, XUI_COMPONENT, AGENT_COMPONENT),
        create_configs=("agent",),
        requires=("systemd", "python3", "root"),
        requires_component=(AUTOPICKER_COMPONENT,),
        post_checks=("agent_api", "autopicker"),
    ),
    OnboardingProfile(
        profile_id=PROFILE_COMPONENTS_EXISTING,
        label="Только отсутствующие компоненты",
        description=(
            "Ничего не переустанавливает: доустанавливает лишь те компоненты, "
            "которых на сервере нет, остальные только обнаруживает."
        ),
        install=(),
        install_missing=True,
        discover=(AGENT_COMPONENT, AUTOPICKER_COMPONENT, XUI_COMPONENT),
        create_configs=("agent",),
        requires=("systemd",),
        post_checks=("agent_api", "xui", "autopicker"),
    ),
    OnboardingProfile(
        profile_id=PROFILE_AGENT_RECONNECT,
        label="Повторное подключение (Agent уже установлен)",
        description=(
            "Не устанавливает и не изменяет ничего: только проверяет SSH, "
            "Agent API, 3x-ui и Auto-Picker и обновляет карточку VPS."
        ),
        install=(),
        discover=(AGENT_COMPONENT, AUTOPICKER_COMPONENT, XUI_COMPONENT),
        create_configs=(),
        requires=(),
        requires_component=(AGENT_COMPONENT,),
        post_checks=("agent_api", "xui", "autopicker"),
    ),
)


def all_profiles() -> tuple[OnboardingProfile, ...]:
    return _PROFILES


def profile_ids() -> tuple[str, ...]:
    return tuple(item.profile_id for item in _PROFILES)


def get_profile(profile_id: str) -> OnboardingProfile:
    for item in _PROFILES:
        if item.profile_id == profile_id:
            return item
    raise KeyError(f"unknown install profile: {profile_id}")


def is_known_profile(profile_id: str) -> bool:
    return any(item.profile_id == profile_id for item in _PROFILES)


def detected_map(components: Iterable[dict[str, Any]] | dict[str, Any]) -> dict[str, bool]:
    """Normalise inspection components (or a simple mapping) to ``id -> bool``."""
    if isinstance(components, dict):
        return {str(key): bool(value) for key, value in components.items()}
    result: dict[str, bool] = {}
    for item in components:
        if not isinstance(item, dict):
            continue
        component_id = str(item.get("component_id") or "")
        if not component_id:
            continue
        result[component_id] = bool(item.get("installed"))
    return result


def choose_profile(
    components: Iterable[dict[str, Any]] | dict[str, Any],
    *,
    agent_api_online: bool = False,
) -> str:
    """Suggest a profile from what is already on the target (never installs)."""
    detected = detected_map(components)
    agent = detected.get(AGENT_COMPONENT, False)
    autopicker = detected.get(AUTOPICKER_COMPONENT, False)
    xui = detected.get(XUI_COMPONENT, False)
    if agent and agent_api_online:
        return PROFILE_AGENT_RECONNECT
    if autopicker:
        return PROFILE_AUTOPICKER_EXISTING
    if xui:
        return PROFILE_XUI_EXISTING
    if agent or autopicker or xui:
        return PROFILE_COMPONENTS_EXISTING
    return PROFILE_FULL


def validate_profile(
    profile_id: str,
    components: Iterable[dict[str, Any]] | dict[str, Any] | None = None,
    *,
    capabilities: dict[str, Any] | None = None,
) -> list[str]:
    """Return blocking issues for a profile on a target (empty when usable)."""
    if not is_known_profile(profile_id):
        return [f"unknown install profile: {profile_id}"]
    item = get_profile(profile_id)
    issues: list[str] = []
    detected = detected_map(components or {})
    caps = capabilities or {}
    for requirement in item.requires:
        if requirement == "systemd" and caps.get("systemd") is False:
            issues.append("profile requires systemd")
        elif requirement == "python3" and caps.get("python3") is False:
            issues.append("profile requires python3")
        elif requirement == "root" and caps.get("privileged") is False:
            issues.append("profile requires root or passwordless sudo")
    for component_id in item.requires_component:
        if not detected.get(component_id):
            issues.append(f"profile requires an existing {component_id}")
    return issues


def install_plan(
    profile_id: str,
    detected: Iterable[dict[str, Any]] | dict[str, Any],
) -> dict[str, str]:
    """Decide ``install`` / ``reuse`` / ``absent`` for every installable component.

    The result is what the orchestrator uses to avoid re-installing a working
    component: an already present component is always ``reuse``.
    """
    item = get_profile(profile_id)
    found = detected_map(detected)
    planned: dict[str, str] = {}
    for component_id in ALL_COMPONENTS:
        present = bool(found.get(component_id))
        if present:
            planned[component_id] = "reuse"
        elif component_id in item.install or item.install_missing:
            planned[component_id] = "install"
        else:
            planned[component_id] = "absent"
    return planned


def profile_as_dict(profile_id: str) -> dict[str, Any]:
    return get_profile(profile_id).to_dict()


__all__ = [
    "AGENT_COMPONENT",
    "AUTOPICKER_COMPONENT",
    "OnboardingProfile",
    "PROFILE_AGENT_RECONNECT",
    "PROFILE_AUTOPICKER_EXISTING",
    "PROFILE_COMPONENTS_EXISTING",
    "PROFILE_FULL",
    "PROFILE_XUI_EXISTING",
    "XUI_COMPONENT",
    "all_profiles",
    "choose_profile",
    "detected_map",
    "get_profile",
    "install_plan",
    "is_known_profile",
    "profile_as_dict",
    "profile_ids",
    "validate_profile",
]
