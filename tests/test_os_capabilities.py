"""OS capability matrix: Ubuntu 22.04/24.04 and Debian 12/13.

These are unit tests over parsed facts, not real hosts: they prove the
classification logic, never that a distribution was installed end to end.
"""

from __future__ import annotations

import json

import pytest

from cfpicker.servers.os_capabilities import (
    AGENT_PACKAGES,
    capabilities_from_report,
    classify_os,
    normalize_version,
    parse_os_release,
)

UBUNTU_2204 = """PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
VERSION_CODENAME=jammy
ID=ubuntu
ID_LIKE=debian
"""
UBUNTU_2404 = """PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
"""
DEBIAN_12 = """PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION_CODENAME=bookworm
ID=debian
"""
DEBIAN_13 = """PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
NAME="Debian GNU/Linux"
VERSION_ID="13"
VERSION_CODENAME=trixie
ID=debian
"""

GOOD = dict(
    architecture="x86_64",
    systemd_available=True,
    systemd_running=True,
    python="Python 3.12.3",
    apt_available=True,
    privileged=True,
    installed_packages=list(AGENT_PACKAGES),
)


def caps(text: str, **overrides):
    values = dict(GOOD)
    values.update(overrides)
    return classify_os(parse_os_release(text), **values)


@pytest.mark.parametrize(
    "text,distro,version,codename",
    [
        (UBUNTU_2204, "ubuntu", "22.04", "jammy"),
        (UBUNTU_2404, "ubuntu", "24.04", "noble"),
        (DEBIAN_12, "debian", "12", "bookworm"),
        (DEBIAN_13, "debian", "13", "trixie"),
    ],
)
def test_supported_matrix(text, distro, version, codename):
    result = caps(text)
    assert result.status == "supported", result.reason
    assert result.supported is True
    assert result.distro_id == distro
    assert result.version == version
    assert result.codename == codename
    assert result.blocking_reason == ""
    assert result.missing_packages == ()


@pytest.mark.parametrize(
    "text",
    [
        'PRETTY_NAME="Fedora Linux 40"\nID=fedora\nVERSION_ID=40\n',
        'PRETTY_NAME="CentOS Stream 9"\nID="centos"\nID_LIKE="rhel fedora"\nVERSION_ID="9"\n',
        'PRETTY_NAME="AlmaLinux 9"\nID=almalinux\nID_LIKE="rhel centos fedora"\n',
    ],
)
def test_unsupported_distributions_are_not_guessed_from_name(text):
    result = caps(text)
    assert result.status == "unsupported"
    assert result.blocking_reason
    # An ID_LIKE of rhel/fedora must not be accepted as Debian-like.
    assert result.family == ""


@pytest.mark.parametrize(
    "text,needle",
    [
        ('ID=ubuntu\nVERSION_ID="20.04"\nVERSION_CODENAME=focal\n', "20.04"),
        ('ID=debian\nVERSION_ID="11"\nVERSION_CODENAME=bullseye\n', "11"),
        ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=jammy\n', "codename"),
        ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n', "armv7l"),
    ],
)
def test_unsupported_versions_and_architectures(text, needle):
    overrides = {"architecture": "armv7l"} if needle == "armv7l" else {}
    result = caps(text, **overrides)
    assert result.status == "unsupported"
    assert needle in result.reason


def test_unknown_when_os_release_is_missing():
    result = classify_os({}, **GOOD)
    assert result.status == "unknown"
    assert "os-release" in result.reason
    assert result.supported is False


def test_id_like_is_used_only_as_a_family_hint():
    release = parse_os_release(
        'PRETTY_NAME="Custom"\nID=custom\nID_LIKE="ubuntu debian"\nVERSION_ID="24.04"\n'
        "VERSION_CODENAME=noble\n"
    )
    result = classify_os(release, **GOOD)
    # Family resolves, but support requires an explicit distro+version entry.
    assert result.family in {"ubuntu", "debian"}
    assert result.status == "unsupported"


@pytest.mark.parametrize(
    "text,needle",
    [
        ('ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n', "systemd"),
        ('ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n', "apt"),
        ('ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n', "systemd"),
    ],
)
def test_missing_platform_primitives_block_before_install(text, needle):
    if needle == "apt":
        result = caps(text, apt_available=False)
    elif "systemd" in needle:
        result = caps(text, systemd_available=False)
    else:
        result = caps(text)
    if needle == "systemd" and "ID=ubuntu" in text:
        result = caps(text, systemd_running=False)
    assert result.status == "unsupported"
    assert needle in result.reason


def test_dead_systemd_is_never_reported_as_supported():
    """A unit file exists but PID 1 does not answer: install must not proceed."""
    result = caps(UBUNTU_2404, systemd_running=False)
    assert result.status == "unsupported"
    assert "PID 1" in result.reason


def test_old_python_is_unsupported():
    result = caps(DEBIAN_12, python="Python 3.8.18")
    assert result.status == "unsupported"
    assert "3.8" in result.reason


def test_missing_python_is_a_warning_installable_via_apt():
    result = caps(UBUNTU_2204, python="")
    assert result.status == "supported_with_warnings"
    assert any("python3" in item for item in result.warnings)


def test_missing_packages_are_reported_and_installable():
    result = caps(DEBIAN_12, installed_packages=["python3", "tar"])
    assert result.status == "supported_with_warnings"
    assert set(result.missing_packages) == {"python3-venv", "curl", "ca-certificates"}
    assert any("apt" in item for item in result.warnings)


def test_unprivileged_host_is_supported_with_warning():
    """Compatibility is a distro question; privileges are a profile gate."""
    result = caps(UBUNTU_2404, privileged=False)
    assert result.status == "supported_with_warnings"
    assert any("root" in item for item in result.warnings)


def test_twelve_and_thirteen_debian_versions_parse_without_suffix():
    assert normalize_version("12") == "12"
    assert normalize_version("13") == "13"
    assert normalize_version("24.04.1 LTS") == "24.04"
    assert normalize_version("22.04") == "22.04"
    assert normalize_version("") == ""
    assert normalize_version("not-a-version") == ""


def test_os_release_quotes_and_comments():
    parsed = parse_os_release(
        "# comment\nID='ubuntu'\nVERSION_ID=\"22.04\"\nID_LIKE=\"debian ubuntu\"\n"
        'UBUNTU_CODENAME="jammy"\n'
    )
    assert parsed["id"] == "ubuntu"
    assert parsed["version_id"] == "22.04"
    assert parsed["id_like"] == ("debian", "ubuntu")
    assert parsed["codename"] == "jammy"


def test_capabilities_from_discovery_report():
    report = {
        "system": {
            "os_name": "Ubuntu 24.04.1 LTS",
            "os_version": "24.04",
            "os_id": "ubuntu",
            "os_id_like": ["debian"],
            "os_codename": "noble",
            "architecture": "x86_64",
            "disk_free": 8 * 1024**3,
        },
        "network": {
            "systemd": True,
            "systemd_running": True,
            "python": "Python 3.12.3",
            "package_manager": "apt-get",
            "is_root": True,
            "sudo_available": False,
        },
        "packages": [
            {"package": "python3", "installed": True},
            {"package": "python3-venv", "installed": False},
            {"package": "tar", "installed": True},
            {"package": "curl", "installed": True},
            {"package": "ca-certificates", "installed": True},
        ],
    }
    result = capabilities_from_report(report)
    assert result.status == "supported_with_warnings"
    assert result.missing_packages == ("python3-venv",)
    assert result.version == "24.04"


def test_capabilities_from_report_without_package_data_does_not_invent_gaps():
    report = {
        "system": {
            "os_name": "Debian GNU/Linux 12 (bookworm)",
            "os_version": "12",
            "os_id": "debian",
            "os_codename": "bookworm",
            "architecture": "x86_64",
        },
        "network": {
            "systemd": True,
            "systemd_running": True,
            "python": "Python 3.11.2",
            "package_manager": "apt-get",
            "is_root": True,
        },
    }
    result = capabilities_from_report(report)
    assert result.status == "supported"
    assert result.missing_packages == ()


def test_capabilities_are_json_serializable():
    payload = json.dumps(caps(UBUNTU_2404).to_dict(), ensure_ascii=False)
    assert '"status": "supported"' in payload
    assert "SHA256" not in payload
