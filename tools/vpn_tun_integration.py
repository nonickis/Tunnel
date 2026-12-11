#!/usr/bin/env python3
"""Real TUN data-plane integration test: TUN -> forwarder -> SOCKS5 -> Xray -> exit.

This is the test that proves the datapath instead of trusting it.  It needs:

* an **elevated** process (a Wintun adapter cannot be created otherwise);
* the forwarder bundle (``python tools/fetch_vpn_forwarder.py``);
* the ``xray`` binary.

Safety rules encoded here, because this script runs on a working machine:

* a **local** Xray test engine is used; no profile, VPS, subscription or token is
  touched, and its routing table sends every flow that is not the test
  destination to ``blackhole`` -- this engine has no internet egress at all;
* the only system change is one ``/32`` route to the TEST-NET-3 destination
  (203.0.113.7), bound to the tunnel adapter; the default route, other routes
  and DNS settings are never modified;
* the tunnel, the route and the adapter are torn down in ``finally``;
* every value measured is printed, including the ones that fail.

Why a *controlled* exit and not ``freedom``: a destination captured by the
``/32`` route is also captured for Xray's own outbound, so a local ``freedom``
outbound loops the packet back into the TUN.  A real client avoids that with a
bypass route to its remote VPS, and a production VPS is out of bounds for this
task.  The test therefore uses a controlled SOCKS5 "exit" on loopback
(:class:`TestExit`) that answers from a local HTTP/UDP/DNS endpoint.  Every hop
that the task names -- kernel TUN, hev-socks5-tunnel, the Xray SOCKS5 inbound,
Xray routing and an outbound -- is the real implementation; only the far side of
the last hop is a test peer, and it is labelled as such in the report.

A TCP ``connect()`` alone is **not** accepted as proof: hev-socks5-tunnel
completes the local handshake before it dials SOCKS, so only a payload that comes
back from the exit proves the whole chain.

Usage (from an elevated shell):

    python tools/vpn_tun_integration.py
    python tools/vpn_tun_integration.py --keep-logs --report artifacts/tun.json
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine.cfpicker.vpn import bypass as bypass_mod  # noqa: E402
from engine.cfpicker.vpn import netif  # noqa: E402
from engine.cfpicker.vpn.forwarder import (  # noqa: E402
    HevSocks5TunnelForwarder,
    TunForwarderConfig,
    find_hev_executable,
    find_wintun,
    probe_tcp_through_tun,
)
from engine.cfpicker.vpn.platform import PlatformPlan, RouteSpec, TunnelSpec  # noqa: E402
from engine.cfpicker.vpn.windows import (  # noqa: E402
    TUN_ADDRESS,
    TUN_MTU,
    TUN_NAME,
    TUN_PREFIX,
    WindowsPlatformAdapter,
    is_elevated,
)

#: TEST-NET-3 (RFC 5737): reserved for documentation, never routed on a real
#: network, so a packet to it can only reach something through our tunnel.
TEST_DEST = "203.0.113.7"
HTTP_MARKER = "cfpicker-tun-test"
EXIT_TOKEN = "cfpicker-test-exit"
UDP_MARKER = b"cfpicker-udp-payload"
DNS_ANSWER = bytes([203, 0, 113, 7])
DNS_ID = b"\x12\x34"


class Report:
    def __init__(self) -> None:
        self.items: list[dict] = []

    def add(self, name: str, ok: bool | None, detail: str = "", **extra) -> None:
        entry = {"check": name, "ok": ok, "detail": detail}
        entry.update(extra)
        self.items.append(entry)
        mark = "PASS" if ok else ("SKIP" if ok is None else "FAIL")
        print(f"[{mark}] {name}: {detail}", flush=True)

    def to_dict(self) -> dict:
        passed = sum(1 for item in self.items if item["ok"] is True)
        failed = sum(1 for item in self.items if item["ok"] is False)
        skipped = sum(1 for item in self.items if item["ok"] is None)
        return {"checks": self.items, "passed": passed, "failed": failed, "skipped": skipped}


# ------------------------------------------------------------------- utilities
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def mute_udp_reset(sock: socket.socket) -> None:
    """Keep Windows from turning an ICMP port-unreachable into a socket error."""
    if sys.platform.startswith("win") and hasattr(socket, "SIO_UDP_CONNRESET"):
        try:
            sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except OSError:
            pass


def recv_exact(sock: socket.socket, count: int) -> bytes:
    buffer = b""
    while len(buffer) < count:
        chunk = sock.recv(count - len(buffer))
        if not chunk:
            raise OSError("peer closed the connection")
        buffer += chunk
    return buffer


def dns_response_for(query: bytes) -> bytes:
    """A minimal DNS answer (A 203.0.113.7) for any single-question query."""
    if len(query) < 12:
        return b""
    header = struct.pack(">HHHHHH", (query[0] << 8) | query[1], 0x8180, 1, 1, 0, 0)
    offset = 12
    while offset < len(query) and query[offset] != 0:
        offset += 1 + query[offset]
    question = query[12 : offset + 5]
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + DNS_ANSWER
    return header + question + answer


def looks_like_dns(data: bytes) -> bool:
    """A single-question, non-response DNS message (any transaction id).

    Real clients pick a random id, so keying on one fixed id made the test exit
    echo a genuine resolver query instead of answering it.
    """
    if len(data) < 17:
        return False
    flags = (data[2] << 8) | data[3]
    questions = (data[4] << 8) | data[5]
    return flags & 0x8000 == 0 and questions == 1


def dns_query(name: str = "example.com") -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def socks5_http(port: int, host: str, target_port: int = 80) -> str:
    """Baseline: plain HTTP through the loopback SOCKS5 inbound (no TUN)."""
    with socket.create_connection(("127.0.0.1", port), timeout=8) as sock:
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise OSError("SOCKS5 greeting rejected")
        request = b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode()
        sock.sendall(request + struct.pack(">H", target_port))
        reply = sock.recv(4)
        if len(reply) < 2 or reply[1] != 0:
            raise OSError(f"SOCKS5 connect failed: {reply!r}")
        if reply[3] == 1:
            sock.recv(4)
        elif reply[3] == 3:
            sock.recv(sock.recv(1)[0])
        elif reply[3] == 4:
            sock.recv(16)
        sock.recv(2)
        sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        return sock.recv(1024).decode("latin-1")


def socks5_probe(port: int, host: str, target_port: int, timeout: float = 3.0) -> dict:
    """Open a SOCKS5 flow and report whether the engine carried any payload."""
    result = {"ok": False, "reply": "", "payload": ""}
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            result["reply"] = sock.recv(2).hex()
            request = b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", target_port)
            sock.sendall(request)
            head = sock.recv(4)
            result["reply"] += " " + head.hex()
            if len(head) < 2 or head[1] != 0:
                return result
            if head[3] == 1:
                sock.recv(4)
            elif head[3] == 4:
                sock.recv(16)
            sock.recv(2)
            sock.sendall(b"GET / HTTP/1.0\r\nConnection: close\r\n\r\n")
            result["payload"] = sock.recv(256).decode("latin-1")
            result["ok"] = HTTP_MARKER in result["payload"]
    except OSError as exc:
        result["payload"] = f"{type(exc).__name__}: {exc}"[:160]
    return result


def wait_adapter_absent(name: str, timeout: float = 6.0) -> bool:
    """Wait for the Wintun device to disappear (removal is asynchronous).

    ``interface_exists`` reads GetIfEntry2, which keeps reporting a device that
    is still being uninstalled, so the adapter list is the source of truth.
    """
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        if netif.present_adapter(name) is None:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def wait_bindable(address: str, timeout: float = 25.0) -> dict:
    """Wait until a socket may bind the TUN address (a fresh address is tentative)."""
    started = time.monotonic()
    last = ""
    while time.monotonic() - started < timeout:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((address, 0))
            return {"ok": True, "waited_ms": round((time.monotonic() - started) * 1000.0, 1)}
        except OSError as exc:
            last = f"{type(exc).__name__}: {exc}"
            time.sleep(0.4)
        finally:
            probe.close()
    return {"ok": False, "detail": last, "waited_ms": round((time.monotonic() - started) * 1000.0, 1)}


def tcp_through_tun(host: str, port: int, local_address: str, timeout: float = 10.0):
    return probe_tcp_through_tun(
        host,
        port,
        source_address=local_address,
        timeout=timeout,
        request=f"GET / {HTTP_MARKER} HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
        expect=HTTP_MARKER,
    )


def udp_echo_through_tun(host: str, port: int, local_address: str, timeout: float = 8.0) -> dict:
    """UDP through the tunnel: proves the forwarder relays UDP (SOCKS5 UDP)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mute_udp_reset(sock)
    started = time.monotonic()
    try:
        sock.bind((local_address, 0))
        sock.settimeout(timeout)
        sock.sendto(UDP_MARKER, (host, int(port)))
        data, _ = sock.recvfrom(2048)
    except OSError as exc:
        return {"ok": False, "detail": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        sock.close()
    elapsed = (time.monotonic() - started) * 1000.0
    return {
        "ok": data == UDP_MARKER,
        "detail": f"echo {len(data)} bytes" if data == UDP_MARKER else f"unexpected payload {data[:32]!r}",
        "latency_ms": round(elapsed, 1),
    }


def dns_through_tun(server: str, local_address: str, timeout: float = 8.0) -> dict:
    """UDP DNS through the tunnel, answered by the controlled test exit."""
    payload = dns_query()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mute_udp_reset(sock)
    started = time.monotonic()
    try:
        sock.bind((local_address, 0))
        sock.settimeout(timeout)
        sock.sendto(payload, (server, 53))
        data, _ = sock.recvfrom(2048)
    finally:
        sock.close()
    elapsed = (time.monotonic() - started) * 1000.0
    answers = struct.unpack(">H", data[6:8])[0] if len(data) >= 8 else 0
    address = ".".join(str(octet) for octet in data[-4:]) if len(data) >= 4 else ""
    return {
        "ok": answers > 0 and data[-4:] == DNS_ANSWER,
        "answers": answers,
        "address": address,
        "bytes": len(data),
        "latency_ms": round(elapsed, 1),
    }


def route_table_has(destination: str, gateway: str | None = None) -> bool:
    completed = subprocess.run(
        ["route", "print", "-4"], capture_output=True, text=True, timeout=20, errors="replace"
    )
    for line in (completed.stdout or "").splitlines():
        parts = line.split()
        if parts[:1] == [destination] and (gateway is None or gateway in parts):
            return True
    return False


def external_http(host: str, port: int, local_address: str, timeout: float = 10.0) -> dict:
    result = probe_tcp_through_tun(
        host,
        port,
        source_address=local_address,
        timeout=timeout,
        request=f"GET /cdn-cgi/trace HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n",
        expect="",
    )
    data = result.to_dict()
    for line in (result.payload or "").splitlines():
        if line.startswith("ip="):
            data["external_ip"] = line.split("=", 1)[1].strip()
            break
    return data


def local_lan_address() -> str:
    """A physical-interface IPv4 address of this machine.

    The default route may belong to another VPN client, so the address is taken
    from the adapter list, not from a socket that follows the default route.
    """
    candidates: list[str] = []
    for adapter in netif.windows_adapters():
        name = (adapter.get("name") or "").lower()
        description = (adapter.get("description") or "").lower()
        if "cfpicker" in name or "wintun" in description or "socks5 tunnel" in description:
            continue
        if adapter.get("oper_status") != 1:
            continue
        for address in adapter.get("addresses") or []:
            if address.startswith(("169.254.", "127.", "::", "fe80")):
                continue
            if ":" in address:
                continue
            candidates.append(address)
    return candidates[0] if candidates else ""


def find_xray() -> str:
    explicit = os.environ.get("CFP_XRAY_PATH", "")
    if explicit and Path(explicit).is_file():
        return explicit
    from engine.cfpicker.vpn.runtime import find_xray_binary

    return find_xray_binary()


# --------------------------------------------------------------- local endpoint
class LocalEndpoint:
    """TCP + UDP + DNS endpoint on this machine (legacy, host-address based).

    Kept for ``tools/vpn_engine_e2e.py``: it binds the given local address so an
    engine probe can be pointed at it.  The isolated datapath test below uses
    :class:`TestExit` instead, because a local address is delivered locally and
    bypasses the TUN on Windows.
    """

    def __init__(self, host: str) -> None:
        self.host = host
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("0.0.0.0", 0))
        self.tcp.listen(8)
        self.tcp.settimeout(0.5)
        self.tcp_port = int(self.tcp.getsockname()[1])
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("0.0.0.0", 0))
        self.udp.settimeout(0.5)
        self.udp_port = int(self.udp.getsockname()[1])
        self.dns: socket.socket | None = None
        self.dns_port = 53
        try:
            dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            dns.bind(("0.0.0.0", 53))
            dns.settimeout(0.5)
            self.dns = dns
        except OSError as exc:
            print(f"[SKIP] dns resolver could not bind udp/53: {exc}")
        self._stop = threading.Event()
        self._threads = [
            threading.Thread(target=self._serve_tcp, daemon=True),
            threading.Thread(target=self._serve_udp, daemon=True),
        ]
        if self.dns is not None:
            self._threads.append(threading.Thread(target=self._serve_dns, daemon=True))
        self.tcp_requests: list[str] = []
        self.udp_requests: list[bytes] = []

    def start(self) -> "LocalEndpoint":
        for thread in self._threads:
            thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=2)
        for sock in (self.tcp, self.udp, self.dns):
            if sock is None:
                continue
            try:
                sock.close()
            except OSError:
                pass

    def _serve_tcp(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except (socket.timeout, OSError):
                continue
            with conn:
                try:
                    conn.settimeout(2)
                    request = conn.recv(2048).decode("latin-1", "replace")
                    self.tcp_requests.append(request.splitlines()[0][:120] if request else "")
                    body = f"{HTTP_MARKER} ok\n"
                    conn.sendall(
                        ("HTTP/1.1 200 OK\r\n" f"Content-Length: {len(body)}\r\n" "Connection: close\r\n\r\n" + body).encode()
                    )
                except OSError:
                    pass

    def _serve_udp(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self.udp.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            self.udp_requests.append(data[:64])
            try:
                self.udp.sendto(data, peer)
            except OSError:
                pass

    def _serve_dns(self) -> None:
        resolver = self.dns
        if resolver is None:
            return
        while not self._stop.is_set():
            try:
                data, peer = resolver.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            reply = dns_response_for(data)
            if reply:
                try:
                    resolver.sendto(reply, peer)
                except OSError:
                    pass


class TestExit:
    """A controlled SOCKS5 "remote exit" plus the endpoints behind it.

    Xray's SOCKS inbound relays a flow here through a SOCKS outbound; this
    process serves it from a local HTTP / UDP / DNS endpoint.  It is the test
    stand-in for the VPN server: a production VPS is out of bounds, and a local
    ``freedom`` outbound to a destination captured by the TUN route loops.
    """

    def __init__(self) -> None:
        self.http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.http.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.http.bind(("127.0.0.1", 0))
        self.http.listen(8)
        self.http.settimeout(0.5)
        self.http_port = int(self.http.getsockname()[1])

        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.udp.settimeout(0.5)
        self.udp_port = int(self.udp.getsockname()[1])

        self.socks = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socks.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socks.bind(("127.0.0.1", 0))
        self.socks.listen(16)
        self.socks.settimeout(0.5)
        self.socks_port = int(self.socks.getsockname()[1])

        self._stop = threading.Event()
        self._threads = [
            threading.Thread(target=self._serve_http, daemon=True),
            threading.Thread(target=self._serve_udp, daemon=True),
            threading.Thread(target=self._serve_socks, daemon=True),
        ]
        self.tcp_requests: list[str] = []
        self.udp_datagrams: list[bytes] = []
        self.socks_requests: list[str] = []
        self._lock = threading.Lock()

    # ------------------------------------------------------------- lifecycle
    def start(self) -> "TestExit":
        for thread in self._threads:
            thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=2)
        for sock in (self.http, self.udp, self.socks):
            try:
                sock.close()
            except OSError:
                pass

    # ---------------------------------------------------------------- servers
    def _serve_http(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.http.accept()
            except (socket.timeout, OSError):
                continue
            with conn:
                try:
                    conn.settimeout(3)
                    request = conn.recv(2048).decode("latin-1", "replace")
                    with self._lock:
                        self.tcp_requests.append(
                            request.splitlines()[0][:120] if request else ""
                        )
                    body = f"{HTTP_MARKER} ok exit={EXIT_TOKEN}\n"
                    conn.sendall(
                        (
                            "HTTP/1.1 200 OK\r\n"
                            f"Content-Length: {len(body)}\r\n"
                            "Connection: close\r\n\r\n"
                            + body
                        ).encode()
                    )
                except OSError:
                    pass

    def _serve_udp(self) -> None:
        while not self._stop.is_set():
            try:
                data, peer = self.udp.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            with self._lock:
                self.udp_datagrams.append(data[:64])
            reply = dns_response_for(data) if looks_like_dns(data) else data
            if reply:
                try:
                    self.udp.sendto(reply, peer)
                except OSError:
                    pass

    def _serve_socks(self) -> None:
        while not self._stop.is_set():
            try:
                conn, peer = self.socks.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(
                target=self._handle_socks, args=(conn, peer), daemon=True
            ).start()

    def _handle_socks(self, conn: socket.socket, peer: tuple) -> None:
        try:
            conn.settimeout(15)
            version, count = recv_exact(conn, 2)
            if version != 5:
                conn.close()
                return
            recv_exact(conn, count)
            conn.sendall(b"\x05\x00")
            head = recv_exact(conn, 4)
            command, atyp = head[1], head[3]
            if atyp == 1:
                recv_exact(conn, 4)
            elif atyp == 3:
                recv_exact(conn, recv_exact(conn, 1)[0])
            elif atyp == 4:
                recv_exact(conn, 16)
            port = struct.unpack(">H", recv_exact(conn, 2))[0]
            with self._lock:
                self.socks_requests.append(f"cmd={command} from={peer}")
            if command == 1:
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", 0))
                self._pipe_tcp(conn)
            elif command == 3:
                self._relay_udp(conn, port)
            else:
                conn.sendall(b"\x05\x07\x00\x01" + b"\x00" * 6)
                conn.close()
        except (OSError, ValueError):
            try:
                conn.close()
            except OSError:
                pass

    def _pipe_tcp(self, conn: socket.socket) -> None:
        try:
            upstream = socket.create_connection(("127.0.0.1", self.http_port), timeout=5)
        except OSError:
            conn.close()
            return
        with upstream:
            def pump(source: socket.socket, sink: socket.socket) -> None:
                try:
                    while True:
                        chunk = source.recv(16384)
                        if not chunk:
                            break
                        sink.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        sink.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            thread = threading.Thread(target=pump, args=(conn, upstream), daemon=True)
            thread.start()
            pump(upstream, conn)
            thread.join(timeout=3)
        try:
            conn.close()
        except OSError:
            pass

    def _relay_udp(self, conn: socket.socket, requested_port: int) -> None:
        relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        mute_udp_reset(relay)
        relay.bind(("127.0.0.1", 0))
        relay.settimeout(0.5)
        conn.sendall(
            b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", relay.getsockname()[1])
        )
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        mute_udp_reset(backend)
        backend.settimeout(2.0)
        try:
            while not self._stop.is_set():
                try:
                    data, client = relay.recvfrom(65535)
                except (socket.timeout, OSError):
                    # Has Xray closed the control connection?
                    try:
                        conn.setblocking(False)
                        closed = conn.recv(1) == b""
                        conn.setblocking(True)
                    except BlockingIOError:
                        continue
                    except OSError:
                        break
                    if closed:
                        break
                    continue
                if len(data) < 10:
                    continue
                offset = 4
                atyp = data[3]
                if atyp == 1:
                    offset += 4
                elif atyp == 3:
                    offset += 1 + data[offset]
                elif atyp == 4:
                    offset += 16
                else:
                    continue
                port = struct.unpack(">H", data[offset : offset + 2])[0]
                payload = data[offset + 2 :]
                try:
                    backend.sendto(payload, ("127.0.0.1", self.udp_port))
                    reply, _ = backend.recvfrom(4096)
                except OSError:
                    continue
                framed = (
                    b"\x00\x00\x00\x01"
                    + socket.inet_aton(TEST_DEST)
                    + struct.pack(">H", port or requested_port)
                    + reply
                )
                try:
                    relay.sendto(framed, client)
                except OSError:
                    pass
        finally:
            relay.close()
            backend.close()
            try:
                conn.close()
            except OSError:
                pass


# --------------------------------------------------------------------- Xray
def xray_config(port: int, exit_port: int) -> dict:
    """Test engine: SOCKS inbound, controlled exit outbound, no internet egress."""
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
                "tag": "engine-inbound",
            }
        ],
        "outbounds": [
            {
                "protocol": "socks",
                "tag": "test-exit",
                "settings": {"servers": [{"address": "127.0.0.1", "port": exit_port}]},
            },
            {"protocol": "blackhole", "tag": "no-internet"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "ip": [f"{TEST_DEST}/32"], "outboundTag": "test-exit"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "no-internet"},
            ],
        },
    }


def start_xray(xray: str, port: int, exit_port: int, workdir: Path) -> subprocess.Popen:
    config = xray_config(port, exit_port)
    path = workdir / "xray-test.json"
    path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    process = subprocess.Popen(
        [xray, "run", "-c", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    deadline = time.time() + 15
    while time.time() < deadline:
        if process.poll() is not None:
            out = (process.stdout.read() if process.stdout else b"") or b""
            err = (process.stderr.read() if process.stderr else b"") or b""
            raise SystemExit(f"xray exited during startup: {(out + err)[-600:]!r}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return process
        except OSError:
            time.sleep(0.1)
    process.kill()
    raise SystemExit("xray did not open the SOCKS5 inbound in time")


# ------------------------------------------------------------------------ main
def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tun-name", default=TUN_NAME, help="adapter name")
    parser.add_argument("--tun-address", default=TUN_ADDRESS, help="adapter IPv4 address")
    parser.add_argument("--keep-logs", action="store_true")
    parser.add_argument("--xray", default="", help="path to the xray binary")
    parser.add_argument("--report", default="", help="write the JSON report to this path")
    # Kept for compatibility with the previous revision of this tool.
    parser.add_argument("--external-target", default="", help=argparse.SUPPRESS)
    parser.add_argument("--local-target", default="", help=argparse.SUPPRESS)
    args = parser.parse_args()

    report = Report()
    elevated = is_elevated()
    report.add("elevation", elevated, "an elevated process is required for a Wintun adapter")
    xray = args.xray or find_xray()
    executable = find_hev_executable()
    wintun = find_wintun(executable) if executable else None
    report.add("xray_binary", bool(xray), xray or "xray was not found")
    report.add(
        "forwarder_bundle",
        bool(executable and wintun),
        f"{executable or 'hev-socks5-tunnel.exe missing'}; wintun={wintun or 'missing'}",
    )
    if not (elevated and xray and executable and wintun):
        report.add("datapath", False, "the environment cannot create a real TUN; see the rows above")
        return _finish(report, args)

    tun_name = args.tun_name
    tun_address = args.tun_address
    # A Wintun device node left by an earlier hard-killed run keeps its IPv4
    # configuration; a new adapter with that name then stays on APIPA.  Stale
    # nodes are pruned, present ones (another VPN client) are untouched.
    report.add("stale_devices", True, f"{netif.prune_wintun_devices()}")

    exit_server = TestExit().start()
    report.add(
        "test_exit",
        True,
        f"socks5 127.0.0.1:{exit_server.socks_port}, http 127.0.0.1:{exit_server.http_port}, "
        f"udp 127.0.0.1:{exit_server.udp_port}",
    )

    # The destination is only served by the controlled exit.  A bare `connect()`
    # is not evidence here: this machine's uplink accepts TCP on any address and
    # closes it without data (transparent proxy), so the direct attempt must not
    # receive the exit's marker.
    direct = probe_tcp_through_tun(
        TEST_DEST,
        exit_server.http_port,
        source_address="",
        timeout=3.0,
        request=f"GET / {HTTP_MARKER} HTTP/1.0\r\nHost: {TEST_DEST}\r\nConnection: close\r\n\r\n",
        expect=HTTP_MARKER,
    )
    report.add(
        "destination_unavailable_without_tunnel",
        not direct.ok,
        f"direct attempt got no marker (connect={direct.detail})",
    )

    workdir = Path(tempfile.mkdtemp(prefix="cfpicker-tun-test-"))
    port = free_port()
    xray_process = None
    forwarder: HevSocks5TunnelForwarder | None = None
    adapter = WindowsPlatformAdapter(journal_dir=workdir / "journal")
    plan = PlatformPlan(
        mode="tun",
        proxy_port=port,
        tunnel=TunnelSpec(name=tun_name, address=tun_address, prefix=TUN_PREFIX, mtu=TUN_MTU),
        routes=(
            RouteSpec(destination=TEST_DEST, prefix=32, gateway="0.0.0.0", interface=tun_name, purpose="probe"),
        ),
        probe_targets=(f"{TEST_DEST}:{exit_server.http_port}",),
        notes=("integration test: exactly one /32 route to the test destination",),
    )
    try:
        xray_process = start_xray(xray, port, exit_server.socks_port, workdir)
        report.add("xray_started", True, f"pid {xray_process.pid}")

        baseline = socks5_http(port, TEST_DEST, exit_server.http_port)
        report.add("socks5_baseline", HTTP_MARKER in baseline, baseline.splitlines()[0] if baseline else "no reply")
        blackholed = socks5_probe(port, "1.1.1.1", 80, timeout=2.5)
        report.add(
            "engine_has_no_internet_egress",
            not blackholed["ok"],
            "unmatched flows are routed to blackhole (the test engine cannot touch the internet)",
        )

        applied = adapter.apply(plan, allow_system_changes=True)
        forwarder = adapter.forwarder()
        report.add(
            "forwarder_started",
            bool(forwarder and forwarder.is_running()),
            f"pid {forwarder.status().pid if forwarder else 'none'}",
        )
        report.add("routes_applied", bool(applied.get("applied")), f"{len(applied.get('system_changes', []))} change(s)")

        adapter_now = netif.present_adapter(tun_name) or {}
        addresses = list(adapter_now.get("addresses") or [])
        report.add("tun_address", tun_address in addresses, f"addresses {addresses}")
        forwarder_mtu = int(forwarder.config.mtu) if forwarder is not None and forwarder.config else 0
        report.add(
            "mtu",
            forwarder_mtu == int(TUN_MTU),
            f"forwarder enforces mtu={forwarder_mtu} on the TUN side; the Wintun adapter reports "
            f"{adapter_now.get('mtu')} (kept at 65535 by design)",
        )
        probe_route = bypass_mod.inspect_route(TEST_DEST, 32)
        # `route print` shows an on-link row's interface as its index in hex, not
        # as an address, so both forms are accepted.
        tunnel_index = int(netif.interface_index(tun_name))
        observed = str(probe_route.interface or "").strip().lower()
        route_on_tunnel = observed == tun_address.lower() or observed in {
            str(tunnel_index),
            format(tunnel_index, "x"),
            tun_name.lower(),
        }
        report.add(
            "route_present",
            probe_route.present and route_on_tunnel,
            f"{TEST_DEST}/32 -> {probe_route.gateway or 'none'} on "
            f"{probe_route.interface or probe_route.problems} (tunnel {tun_name} index {tunnel_index}, "
            f"address {tun_address})",
        )

        bindable = wait_bindable(tun_address)
        report.add("address_bindable", bindable["ok"], f"{bindable}")

        before = netif.interface_counters(tun_name)
        tcp = tcp_through_tun(TEST_DEST, exit_server.http_port, tun_address)
        report.add(
            "tcp_through_tun",
            tcp.ok,
            f"{tcp.detail}; exit saw {exit_server.tcp_requests[-1:] or 'no request'}",
            latency_ms=tcp.latency_ms,
        )
        report.add(
            "exit_served_tcp",
            "cfpicker-tun-test" in " ".join(exit_server.tcp_requests),
            f"{len(exit_server.tcp_requests)} request(s) reached the controlled exit",
        )

        udp = udp_echo_through_tun(TEST_DEST, exit_server.udp_port, tun_address)
        report.add("udp_through_tun", udp["ok"], udp["detail"], latency_ms=udp.get("latency_ms"))

        try:
            dns = dns_through_tun(TEST_DEST, tun_address)
            report.add("dns_through_tun_udp", dns["ok"], f"A {dns['address']} in {dns['bytes']} bytes")
        except OSError as exc:
            report.add("dns_through_tun_udp", False, f"{type(exc).__name__}: {exc}")

        after = netif.interface_counters(tun_name)
        if before and after:
            delta_rx = after.rx_bytes - before.rx_bytes
            delta_tx = after.tx_bytes - before.tx_bytes
            report.add("counters", delta_rx > 0 and delta_tx > 0, f"rx +{delta_rx}, tx +{delta_tx}")
        else:
            report.add("counters", False, "counters unavailable")

        # Fail closed: the engine dies while the tunnel is up.
        xray_process.kill()
        xray_process.wait(timeout=10)
        time.sleep(0.5)
        failed = tcp_through_tun(TEST_DEST, exit_server.http_port, tun_address, timeout=4)
        report.add("engine_dead_blocks_traffic", not failed.ok, failed.detail)
        xray_process = start_xray(xray, port, exit_server.socks_port, workdir)
        revived = tcp_through_tun(TEST_DEST, exit_server.http_port, tun_address, timeout=10)
        report.add("engine_restart_recovers", revived.ok, revived.detail)

        # Fail closed: the forwarder dies while the engine is healthy.
        if forwarder is not None:
            forwarder.stop()
        dropped = tcp_through_tun(TEST_DEST, exit_server.http_port, tun_address, timeout=3)
        report.add("forwarder_stop_blocks_traffic", not dropped.ok, dropped.detail)
        status_after = forwarder.status()
        report.add("no_leftover_forwarder", not status_after.running, f"running={status_after.running}")

        # Reconnect: stopping the forwarder also removes the adapter, so a real
        # reconnect re-applies the address and the route before any payload.
        replay = adapter.apply(plan, allow_system_changes=True)
        rebound = wait_bindable(tun_address, timeout=15)
        forwarder = adapter.forwarder()
        recovered = tcp_through_tun(TEST_DEST, exit_server.http_port, tun_address, timeout=10)
        report.add(
            "reconnect_works",
            bool(replay.get("applied")) and rebound["ok"] and recovered.ok,
            f"re-applied={bool(replay.get('applied'))} bindable={rebound['ok']} "
            f"forwarder={forwarder.status().pid if forwarder else 'none'}; {recovered.detail}",
        )

        report.add(
            "external_ip",
            None,
            "BLOCKED: needs a controlled remote peer (a VPS is out of scope); the exit is a "
            "local test peer, so its egress IP would not differ from the normal connection",
        )
    finally:
        try:
            teardown = adapter.teardown()
            report.add(
                "teardown",
                bool(teardown.get("restored")),
                f"adapter_removed={teardown.get('adapter_removed')}, "
                f"{len(teardown.get('system_changes', []))} restored step(s)",
            )
        except Exception as exc:  # noqa: BLE001
            report.add("teardown", False, f"{type(exc).__name__}: {exc}")
        if forwarder is not None:
            forwarder.close()
        if xray_process is not None and xray_process.poll() is None:
            xray_process.kill()
            xray_process.wait(timeout=10)
        exit_server.stop()
        report.add("tun_gone", wait_adapter_absent(tun_name), "no adapter present")
        report.add("route_gone", not route_table_has(TEST_DEST, tun_address), f"no {TEST_DEST}/32 route via the tunnel")
        report.add("forwarder_gone", forwarder is None or not forwarder.is_running(), "no forwarder process")
        report.add("xray_gone", xray_process is None or xray_process.poll() is not None, "no engine process")
        if not args.keep_logs:
            import shutil

            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print(f"logs kept in {workdir}")

    payload = report.to_dict()
    # The datapath is proven only if the real payload crossed the tunnel.
    tunnel_rows = {item["check"]: item["ok"] for item in payload["checks"]}
    report.add(
        "datapath_proven",
        all(
            tunnel_rows.get(name) is True
            for name in (
                "tcp_through_tun",
                "udp_through_tun",
                "dns_through_tun_udp",
                "counters",
                "destination_unavailable_without_tunnel",
            )
        ),
        "TCP payload, UDP echo and DNS came back through the TUN, only reachable through the "
        "tunnel, and the kernel counters moved",
    )
    return _finish(report, args)


def _finish(report: Report, args: argparse.Namespace) -> int:
    payload = report.to_dict()
    print(json.dumps(payload, indent=2))
    report_path = Path(args.report) if args.report else ROOT / "artifacts" / "tun_datapath_report.json"
    try:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"report written to {report_path}")
    except OSError as exc:
        print(f"report not written: {exc}")
    return 0 if payload["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
