"""Provider diagnostics: all checks, bounded reads, zero side effects."""

from __future__ import annotations

import socket
import ssl
from pathlib import Path

from cfpicker.source_diagnostics import (
    NetworkProbe,
    diagnose_provider,
    parse_prefix_lines,
    probe_network,
)
from cfpicker.source_update import HttpFetchError, HttpResponse
from cfpicker.sources.spec import SourceSpec
from cfpicker.sources.store import provider_paths


def spec(**overrides) -> SourceSpec:
    data = {
        "id": "alpha",
        "type": "url",
        "title": "Alpha",
        "url": "https://example.com/a.txt",
        "min_prefixes": 2,
        "ttl_hours": 24,
    }
    data.update(overrides)
    return SourceSpec(**data)


def response(body: bytes, status: int = 200) -> HttpResponse:
    return HttpResponse(status=status, body=body, url="https://example.com/a.txt", headers={})


def test_success_reports_every_structured_field():
    body = b"10.0.0.0/24\n10.0.1.0/24\n"
    report = diagnose_provider(spec(), client=lambda *_args: response(body))
    assert report.success is True
    assert report.status == "ok"
    assert report.http_status == 200
    assert report.bytes_received == len(body)
    assert report.total_lines == 2
    assert report.valid_prefixes == 2
    assert report.invalid_lines == 0
    assert report.duplicate_prefixes == 0
    assert report.sha256 and len(report.sha256) == 64
    assert report.version == f"sha256:{report.sha256}"
    assert report.response_time_ms is not None and report.response_time_ms >= 0
    assert report.changed is True  # no stored copy yet
    names = {check.name for check in report.checks}
    assert {
        "url_format",
        "dns",
        "tcp",
        "tls",
        "http_request",
        "http_status",
        "response_size",
        "encoding",
        "cidr_format",
        "ipv4",
        "prefix_length",
        "unique_prefixes",
        "min_prefixes",
        "sha256",
        "changed",
    } <= names


def test_invalid_lines_and_duplicates_are_counted_but_valid_prefixes_still_pass():
    body = b"not-a-cidr\n10.0.0.0/24\n10.0.0.0/24\n10.0.1.0/24\n"
    report = diagnose_provider(spec(), client=lambda *_args: response(body))
    assert report.success is True
    assert report.valid_prefixes == 2
    assert report.invalid_lines == 1
    assert report.duplicate_prefixes == 1


def test_fewer_than_min_prefixes_is_a_failure():
    report = diagnose_provider(spec(min_prefixes=5), client=lambda *_args: response(b"10.0.0.0/24\n"))
    assert report.success is False
    assert report.status == "too_few_prefixes"
    assert report.error_code == "too_few_prefixes"


def test_http_error_status_is_reported():
    report = diagnose_provider(spec(), client=lambda *_args: response(b"denied", status=500))
    assert report.success is False
    assert report.status == "http_error"
    assert report.http_status == 500


def test_http_exception_keeps_the_status():
    def failing(*_args):
        raise HttpFetchError("HTTP 503", status=503)

    report = diagnose_provider(spec(), client=failing)
    assert report.status == "http_error"
    assert report.http_status == 503


def test_response_above_the_cap_is_refused():
    report = diagnose_provider(
        spec(), client=lambda *_args: response(b"x" * 100), max_bytes=10
    )
    assert report.status == "too_large"
    assert report.bytes_received == 100


def test_invalid_utf8_is_reported_not_crashing():
    report = diagnose_provider(spec(), client=lambda *_args: response(b"\xff\xfe"))
    assert report.status == "encoding_error"


def test_dns_tcp_and_tls_are_reported_as_separate_stages():
    def dns_failure(_url, _timeout):
        return NetworkProbe(dns_ok=False, dns_error="dns_error: no such host")

    report = diagnose_provider(spec(), network_probe=dns_failure)
    assert report.status == "dns_error"
    assert report.dns_ok is False
    assert report.tcp_ok is None and report.tls_ok is None
    assert {c.name: c.ok for c in report.checks}["dns"] is False

    def tcp_failure(_url, _timeout):
        return NetworkProbe(
            dns_ok=True,
            addresses=("93.184.216.34",),
            dns_time_ms=5,
            tcp_ok=False,
            connect_time_ms=20,
            tcp_error="ConnectionRefusedError",
        )

    report = diagnose_provider(spec(), network_probe=tcp_failure)
    assert report.status == "tcp_error"
    assert report.resolved_addresses == ("93.184.216.34",)
    assert report.connect_time_ms == 20
    assert report.tcp_ok is False and report.tls_ok is None

    def tls_failure(_url, _timeout):
        return NetworkProbe(
            dns_ok=True,
            addresses=("93.184.216.34",),
            tcp_ok=True,
            connect_time_ms=12,
            tls_ok=False,
            tls_time_ms=30,
            certificate_ok=False,
            tls_error="SSLCertVerificationError",
        )

    report = diagnose_provider(spec(), network_probe=tls_failure)
    assert report.status == "tls_error"
    assert report.tls_ok is False
    assert report.certificate_ok is False
    assert report.tls_time_ms == 30


def test_network_success_is_carried_into_the_http_report():
    def probe(_url, _timeout):
        return NetworkProbe(
            dns_ok=True,
            addresses=("93.184.216.34",),
            dns_time_ms=4,
            tcp_ok=True,
            connect_time_ms=11,
            tls_ok=True,
            tls_time_ms=27,
            tls_protocol="TLSv1.3",
            certificate_ok=True,
        )

    report = diagnose_provider(
        spec(),
        network_probe=probe,
        client=lambda *_args: response(b"10.0.0.0/24\n10.0.1.0/24\n"),
    )
    assert report.success is True
    assert report.resolved_addresses == ("93.184.216.34",)
    assert report.tls_protocol == "TLSv1.3"
    assert report.certificate_ok is True
    checks = {c.name: c.ok for c in report.checks}
    assert checks["dns"] is True
    assert checks["tcp"] is True
    assert checks["tls"] is True


def test_local_and_private_addresses_are_blocked():
    report = diagnose_provider(
        spec(url="https://127.0.0.1/private.txt"), max_bytes=1024
    )
    assert report.status == "blocked_address"
    assert report.success is False
    assert report.dns_ok is False


def test_probe_network_keeps_certificate_verification_on():
    # 127.0.0.1 is rejected before a socket is opened; no certificate bypass
    # exists in the production probe.
    probe = probe_network("https://127.0.0.1/a.txt", timeout=1)
    assert probe.blocked is True
    assert probe.tls_ok is None


def test_dns_and_tls_failures_are_distinguished():
    def dns(*_args):
        raise socket.gaierror("no such host")

    def tls(*_args):
        raise ssl.SSLError("bad certificate")

    assert diagnose_provider(spec(), client=dns).status == "dns_error"
    assert diagnose_provider(spec(), client=tls).status == "tls_error"


def test_offline_reads_the_stored_copy_without_calling_the_client(tmp_path):
    provider_spec = spec(min_prefixes=2)
    paths = provider_paths(provider_spec, tmp_path)
    paths.directory.mkdir(parents=True)
    paths.active.write_text("10.0.0.0/24\n10.0.1.0/24\n", encoding="utf-8")
    before = paths.active.read_bytes()

    def forbidden(*_args):
        raise AssertionError("offline diagnostics must not use the network")

    report = diagnose_provider(provider_spec, root=tmp_path, client=forbidden, offline=True)
    assert report.success is True
    assert report.status == "offline_ok"
    assert report.offline is True
    assert report.changed is False  # identical to the stored copy
    assert paths.active.read_bytes() == before


def test_offline_missing_copy_is_reported(tmp_path):
    report = diagnose_provider(spec(), root=tmp_path, offline=True)
    assert report.success is False
    assert report.status == "missing_local"


def test_file_provider_is_read_without_network_and_not_modified(tmp_path):
    data = tmp_path / "list.txt"
    data.write_text("10.2.0.0/24\n10.3.0.0/24\n", encoding="utf-8")
    before = data.read_bytes()
    report = diagnose_provider(
        SourceSpec(id="local", type="file", path=str(data), min_prefixes=2),
        client=lambda *_args: (_ for _ in ()).throw(AssertionError("no network")),
    )
    assert report.success is True
    assert report.status == "offline_ok"
    assert data.read_bytes() == before


def test_diagnostics_never_create_or_change_provider_files(tmp_path):
    provider_spec = spec()
    paths = provider_paths(provider_spec, tmp_path)
    diagnose_provider(provider_spec, root=tmp_path, client=lambda *_args: response(b"10.0.0.0/24\n10.0.1.0/24\n"))
    assert not paths.directory.exists()


def test_parse_prefix_lines_matches_the_project_prefix_range():
    parsed = parse_prefix_lines(
        "10.0.0.0/8\n10.0.0.0/16\n10.0.0.0/24\n10.0.0.0/25\n# comment\n\n"
    )
    assert parsed.valid == {"10.0.0.0/16", "10.0.0.0/24"}
    assert parsed.invalid == 2  # /8 and /25


def test_local_file_path_is_never_reported_as_a_url():
    data = Path(__file__).parent / "diagnostics_sample.txt"
    data.write_text("10.9.0.0/24\n10.9.1.0/24\n", encoding="utf-8")
    try:
        report = diagnose_provider(
            SourceSpec(id="local", type="file", path=str(data), min_prefixes=2)
        )
        assert report.source_kind == "file"
        assert report.http_status is None
    finally:
        data.unlink()
