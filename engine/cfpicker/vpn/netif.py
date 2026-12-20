"""Network interface facts, read without changing anything.

The data plane needs two kinds of facts from the operating system:

* **does the TUN adapter exist and is it up?** -- so a forwarder that silently
  failed to create its interface is detected instead of reported as running;
* **how many bytes crossed that interface?** -- so traffic counters come from
  the kernel instead of from a guess.

On Windows both come from ``GetIfEntry2`` (IP Helper API), which needs no
privileges and reports the real per-interface counters the adapter driver keeps.
On other platforms the same information comes from ``/sys/class/net``.

Writes (address assignment, adapter deletion) are separate, explicit functions:
nothing here changes the machine unless a caller asks for it.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from .quiet import quiet_run

_MAX_ALIAS = 257
_ERROR_INSUFFICIENT_BUFFER = 122


class _Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _NetLuid(ctypes.Structure):
    _fields_ = [("Value", ctypes.c_ulonglong)]


class _MibIfRow2(ctypes.Structure):
    """``MIB_IF_ROW2`` from ``netioapi.h`` (the fields we read are verified)."""

    _fields_ = [
        ("InterfaceLuid", _NetLuid),
        ("InterfaceIndex", wintypes.DWORD),
        ("InterfaceGuid", _Guid),
        ("Alias", wintypes.WCHAR * _MAX_ALIAS),
        ("Description", wintypes.WCHAR * _MAX_ALIAS),
        ("PhysicalAddressLength", wintypes.DWORD),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TunnelType", wintypes.DWORD),
        ("MediaType", wintypes.DWORD),
        ("PhysicalMediumType", wintypes.DWORD),
        ("AccessType", wintypes.DWORD),
        ("DirectionType", wintypes.DWORD),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", wintypes.DWORD),
        ("AdminStatus", wintypes.DWORD),
        ("MediaConnectState", wintypes.DWORD),
        ("NetworkGuid", _Guid),
        ("ConnectionType", wintypes.DWORD),
        ("TransmitLinkSpeed", ctypes.c_ulonglong),
        ("ReceiveLinkSpeed", ctypes.c_ulonglong),
        ("InOctets", ctypes.c_ulonglong),
        ("InUcastPkts", ctypes.c_ulonglong),
        ("InNUcastPkts", ctypes.c_ulonglong),
        ("InDiscards", ctypes.c_ulonglong),
        ("InErrors", ctypes.c_ulonglong),
        ("InUnknownProtos", ctypes.c_ulonglong),
        ("InUcastOctets", ctypes.c_ulonglong),
        ("InMulticastOctets", ctypes.c_ulonglong),
        ("InBroadcastOctets", ctypes.c_ulonglong),
        ("OutOctets", ctypes.c_ulonglong),
        ("OutUcastPkts", ctypes.c_ulonglong),
        ("OutNUcastPkts", ctypes.c_ulonglong),
        ("OutDiscards", ctypes.c_ulonglong),
        ("OutErrors", ctypes.c_ulonglong),
        ("OutUcastOctets", ctypes.c_ulonglong),
        ("OutMulticastOctets", ctypes.c_ulonglong),
        ("OutBroadcastOctets", ctypes.c_ulonglong),
        ("OutQLen", ctypes.c_ulonglong),
    ]


@dataclass(frozen=True)
class InterfaceCounters:
    """Live counters of one interface, as the kernel reports them."""

    name: str
    index: int = 0
    mtu: int = 0
    oper_status: int = 0
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    source: str = ""

    @property
    def up(self) -> bool:
        # 1 == IfOperStatusUp
        return self.oper_status == 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "index": self.index,
            "mtu": self.mtu,
            "oper_status": self.oper_status,
            "up": self.up,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "rx_packets": self.rx_packets,
            "tx_packets": self.tx_packets,
            "source": self.source,
        }


def _iphlpapi() -> Any:
    library = ctypes.WinDLL("iphlpapi", use_last_error=True)
    library.GetIfEntry2.argtypes = [ctypes.POINTER(_MibIfRow2)]
    library.GetIfEntry2.restype = wintypes.DWORD
    library.GetNumberOfInterfaces.argtypes = [ctypes.POINTER(wintypes.ULONG)]
    library.GetNumberOfInterfaces.restype = wintypes.DWORD
    return library


def windows_interfaces() -> list[InterfaceCounters]:
    """Every interface the IP Helper API knows about; empty when unavailable."""
    if not sys.platform.startswith("win"):
        return []
    try:
        library = _iphlpapi()
    except (AttributeError, OSError):
        return []
    count = wintypes.ULONG()
    if library.GetNumberOfInterfaces(ctypes.byref(count)) != 0:
        return []
    found: list[InterfaceCounters] = []
    # Interface indexes are not guaranteed to be contiguous, so scan a window
    # past the reported count and keep every row the API accepts.
    for index in range(1, int(count.value) + 64):
        row = _MibIfRow2()
        row.InterfaceIndex = index
        if library.GetIfEntry2(ctypes.byref(row)) != 0:
            continue
        found.append(
            InterfaceCounters(
                name=str(row.Alias),
                index=int(row.InterfaceIndex),
                mtu=int(row.Mtu),
                oper_status=int(row.OperStatus),
                rx_bytes=int(row.InOctets),
                tx_bytes=int(row.OutOctets),
                rx_packets=int(row.InUcastPkts) + int(row.InNUcastPkts),
                tx_packets=int(row.OutUcastPkts) + int(row.OutNUcastPkts),
                source="GetIfEntry2",
            )
        )
    return found


def _sysfs_counters(name: str) -> InterfaceCounters | None:
    base = Path("/sys/class/net") / name
    try:
        rx_bytes = int((base / "statistics" / "rx_bytes").read_text().strip())
        tx_bytes = int((base / "statistics" / "tx_bytes").read_text().strip())
        rx_packets = int((base / "statistics" / "rx_packets").read_text().strip())
        tx_packets = int((base / "statistics" / "tx_packets").read_text().strip())
        mtu = int((base / "mtu").read_text().strip())
    except (OSError, ValueError):
        return None
    try:
        oper = (base / "operstate").read_text().strip()
    except OSError:
        oper = ""
    return InterfaceCounters(
        name=name,
        mtu=mtu,
        oper_status=1 if oper == "up" else 0,
        rx_bytes=rx_bytes,
        tx_bytes=tx_bytes,
        rx_packets=rx_packets,
        tx_packets=tx_packets,
        source="sysfs",
    )


def interface_counters(name: str) -> InterfaceCounters | None:
    """Counters for exactly one interface, matched case-insensitively."""
    wanted = str(name or "").strip().lower()
    if not wanted:
        return None
    if sys.platform.startswith("win"):
        for item in windows_interfaces():
            if item.name.strip().lower() == wanted:
                return item
        return None
    for item in os.listdir("/sys/class/net") if os.path.isdir("/sys/class/net") else []:
        if item.strip().lower() == wanted:
            return _sysfs_counters(item)
    return None


class _UnicastAddress(ctypes.Structure):
    pass


class _SocketAddress(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _SockaddrIn(ctypes.Structure):
    _fields_ = [("sin_family", wintypes.USHORT), ("sin_port", wintypes.USHORT), ("sin_addr", ctypes.c_ubyte * 4), ("sin_zero", ctypes.c_ubyte * 8)]


class _SockaddrIn6(ctypes.Structure):
    _fields_ = [
        ("sin6_family", wintypes.USHORT),
        ("sin6_port", wintypes.USHORT),
        ("sin6_flowinfo", wintypes.ULONG),
        ("sin6_addr", ctypes.c_ubyte * 16),
        ("sin6_scope_id", wintypes.ULONG),
    ]


_UnicastAddress._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", ctypes.POINTER(_UnicastAddress)),
    ("Address", _SocketAddress),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", wintypes.ULONG),
    ("PreferredLifetime", wintypes.ULONG),
    ("LeaseLifetime", wintypes.ULONG),
    ("OnLinkPrefixLength", ctypes.c_ubyte),
]


class _DnsServerAddress(ctypes.Structure):
    pass


#: ``IP_ADAPTER_DNS_SERVER_ADDRESS``: Length, Reserved, Next, then SOCKET_ADDRESS.
_DnsServerAddress._fields_ = [
    ("Length", wintypes.ULONG),
    ("Reserved", wintypes.DWORD),
    ("Next", ctypes.POINTER(_DnsServerAddress)),
    ("Address", _SocketAddress),
]


class _AdapterAddresses(ctypes.Structure):
    pass


_AdapterAddresses._fields_ = [
    ("Length", wintypes.ULONG),
    ("IfIndex", wintypes.DWORD),
    ("Next", ctypes.POINTER(_AdapterAddresses)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(_UnicastAddress)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.POINTER(_DnsServerAddress)),
    ("DnsSuffix", wintypes.LPWSTR),
    ("Description", wintypes.LPWSTR),
    ("FriendlyName", wintypes.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wintypes.ULONG),
    ("Flags", wintypes.ULONG),
    ("Mtu", wintypes.ULONG),
    ("IfType", wintypes.ULONG),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", wintypes.ULONG),
    ("ZoneIndices", wintypes.ULONG * 16),
    ("FirstPrefix", ctypes.c_void_p),
]

_GAA_INCLUDE_PREFIX = 0x0010
_ERROR_NO_DATA = 232


def _format_sockaddr(address: _SocketAddress) -> str:
    if not address.lpSockaddr:
        return ""
    family = ctypes.cast(address.lpSockaddr, ctypes.POINTER(wintypes.USHORT)).contents.value
    if family == 2:  # AF_INET
        raw = ctypes.cast(address.lpSockaddr, ctypes.POINTER(_SockaddrIn)).contents
        return ".".join(str(octet) for octet in raw.sin_addr)
    if family == 23:  # AF_INET6
        raw = ctypes.cast(address.lpSockaddr, ctypes.POINTER(_SockaddrIn6)).contents
        groups = [int.from_bytes(bytes(raw.sin6_addr[i : i + 2]), "big") for i in range(0, 16, 2)]
        return ":".join(f"{group:x}" for group in groups)
    return ""


def windows_adapters() -> list[dict[str, Any]]:
    """Adapters that are *present* right now (``GetAdaptersAddresses``).

    ``GetIfEntry2`` keeps an entry for a Wintun adapter after its device has
    been removed, so presence and addresses come from here instead.
    """
    if not sys.platform.startswith("win"):
        return []
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
    except (AttributeError, OSError):
        return []
    iphlpapi.GetAdaptersAddresses.argtypes = [
        wintypes.ULONG,
        wintypes.ULONG,
        ctypes.c_void_p,
        ctypes.POINTER(_AdapterAddresses),
        ctypes.POINTER(wintypes.ULONG),
    ]
    iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG
    size = wintypes.ULONG(16 * 1024)
    for _ in range(4):
        buffer = ctypes.create_string_buffer(int(size.value))
        code = int(
            iphlpapi.GetAdaptersAddresses(
                0, _GAA_INCLUDE_PREFIX, None, ctypes.cast(buffer, ctypes.POINTER(_AdapterAddresses)), ctypes.byref(size)
            )
        )
        if code == _ERROR_INSUFFICIENT_BUFFER:
            continue
        if code != 0:
            return []
        adapters: list[dict[str, Any]] = []
        node = ctypes.cast(buffer, ctypes.POINTER(_AdapterAddresses))
        while node:
            item = node.contents
            addresses: list[str] = []
            unicast = item.FirstUnicastAddress
            while unicast:
                text = _format_sockaddr(unicast.contents.Address)
                if text:
                    addresses.append(text)
                unicast = unicast.contents.Next
            dns_servers: list[str] = []
            dns = item.FirstDnsServerAddress
            while dns:
                text = _format_sockaddr(dns.contents.Address)
                if text and text not in dns_servers:
                    dns_servers.append(text)
                dns = dns.contents.Next
            adapters.append(
                {
                    "name": str(item.FriendlyName or ""),
                    "index": int(item.IfIndex),
                    "guid": (item.AdapterName or b"").decode("ascii", "replace"),
                    "mtu": int(item.Mtu),
                    "oper_status": int(item.OperStatus),
                    "description": str(item.Description or ""),
                    "addresses": addresses,
                    "dns_servers": dns_servers,
                }
            )
            node = item.Next
        return adapters
    return []


def system_dns_servers() -> tuple[str, ...]:
    """IPv4 DNS servers of the active physical adapters, read without changes."

    Used by the wap chain: names that are not foreign are resolved through the
    operator resolver, which is reachable on the real link.  Tunnel adapters
    and loopback are skipped, and link-local addresses are not resolvers.
    """
    if not sys.platform.startswith("win"):
        return ()
    found: list[str] = []
    for adapter in windows_adapters():
        if int(adapter.get("oper_status") or 0) != 1:
            continue
        text = f"{adapter.get('name') or ''} {adapter.get('description') or ''}".lower()
        if int(adapter.get("index") or 0) == 1 or any(
            marker in text
            for marker in (
                "cfpicker",
                "wintun",
                "sing-tun",
                "vpn",
                "wireguard",
                "openvpn",
                "tailscale",
                "tap-",
                "tunnel",
            )
        ):
            continue
        for server in adapter.get("dns_servers") or ():
            item = str(server or "").strip()
            if not item or ":" in item or item.startswith(("127.", "0.", "169.254.")):
                continue
            if item not in found:
                found.append(item)
    return tuple(found)


def present_adapter(name: str) -> dict[str, Any] | None:
    wanted = str(name or "").strip().lower()
    if not wanted:
        return None
    for item in windows_adapters():
        if item["name"].strip().lower() == wanted:
            return item
    return None


def interface_exists(name: str) -> bool:
    """True only for an adapter that is actually present on this machine."""
    if sys.platform.startswith("win"):
        return present_adapter(name) is not None
    return interface_counters(name) is not None


def interface_addresses(name: str) -> list[str]:
    if sys.platform.startswith("win"):
        adapter = present_adapter(name)
        return list(adapter["addresses"]) if adapter else []
    counters = interface_counters(name)
    return [] if counters is None else []


#: SOCKADDR_INET is a union of SOCKADDR_IN (16) and SOCKADDR_IN6 (28); keeping
#: the raw 28 bytes avoids a union whose extra members would shift every field
#: after it -- which made InterfaceLuid land on the wrong offset and made the
#: IP Helper call fail with ERROR_FILE_NOT_FOUND.
class _SockaddrInet(ctypes.Structure):
    _fields_ = [("raw", ctypes.c_ubyte * 28)]

    def set_ipv4(self, octets: list[int]) -> None:
        self.raw[0] = 2  # AF_INET (little endian ushort)
        self.raw[1] = 0
        self.raw[2] = 0  # port
        self.raw[3] = 0
        for position, octet in enumerate(octets):
            self.raw[4 + position] = octet


class _MibUnicastIpAddressRow(ctypes.Structure):
    _fields_ = [
        ("Address", _SockaddrInet),
        ("InterfaceLuid", ctypes.c_ulonglong),
        ("InterfaceIndex", wintypes.ULONG),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
        ("SkipAsSource", ctypes.c_ubyte),
        ("DadState", ctypes.c_int),
        ("ScopeId", wintypes.ULONG),
        ("CreationTimeStamp", ctypes.c_longlong),
    ]


_ERROR_OBJECT_ALREADY_EXISTS = 5010
_IP_PREFIX_ORIGIN_MANUAL = 1
_IP_SUFFIX_ORIGIN_MANUAL = 1

_DAD_STATES = {0: "invalid", 1: "tentative", 2: "duplicate", 3: "deprecated", 4: "preferred"}


class _MibUnicastIpAddressTable(ctypes.Structure):
    _fields_ = [
        ("NumEntries", wintypes.DWORD),
        ("Table", _MibUnicastIpAddressRow * 1),
    ]


def _inet_text(address: Any) -> str:
    """Text of a bare ``SOCKADDR_IN`` held in a MIB row."""
    raw = bytes(getattr(address, "raw", b""))
    if len(raw) < 8 or raw[0] != 2:
        return ""
    return ".".join(str(part) for part in raw[4:8])


def address_state(name: str, address: str) -> str:
    """DAD state of one IPv4 address: ``preferred``, ``tentative`` and so on.

    Windows keeps a freshly assigned address in ``tentative`` while it checks
    for duplicates, and a socket bound to a tentative address fails with
    ``WSAEADDRNOTAVAIL`` (10049).  Callers wait for ``preferred`` first.
    """
    if not sys.platform.startswith("win"):
        return ""
    wanted = str(address or "").strip()
    if not wanted:
        return ""
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
    except (AttributeError, OSError):
        return ""
    iphlpapi.GetUnicastIpAddressTable.argtypes = [
        wintypes.ULONG,
        ctypes.POINTER(ctypes.POINTER(_MibUnicastIpAddressTable)),
    ]
    iphlpapi.GetUnicastIpAddressTable.restype = wintypes.DWORD
    iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]
    table = ctypes.POINTER(_MibUnicastIpAddressTable)()
    if int(iphlpapi.GetUnicastIpAddressTable(2, ctypes.byref(table))) != 0 or not table:
        return ""
    try:
        count = int(table.contents.NumEntries)
        rows = ctypes.cast(
            ctypes.byref(table.contents.Table),
            ctypes.POINTER(_MibUnicastIpAddressRow * count),
        ).contents
        for row in rows:
            if _inet_text(row.Address) != wanted:
                continue
            return _DAD_STATES.get(int(row.DadState), "")
        return ""
    finally:
        iphlpapi.FreeMibTable(ctypes.cast(table, ctypes.c_void_p))


def assign_ipv4(name: str, address: str, prefix: int = 32) -> dict[str, Any]:
    """Assign the TUN address through IP Helper, keyed by the adapter's LUID.

    ``netsh ... name=<alias>`` addresses a *name*: with an old Wintun adapter of
    the same name still registered it answers "the object already exists" and
    the fresh adapter ends up without an IPv4 address, which silently breaks
    routing into the tunnel.  ``CreateUnicastIpAddressEntry`` works on the
    adapter itself.
    """
    if not sys.platform.startswith("win"):
        return {"applied": False, "reason": "only implemented for Windows"}
    try:
        # Validate the address before it reaches the API.
        octets = [int(part) for part in str(address).split(".")]
        if len(octets) != 4 or any(not 0 <= part <= 255 for part in octets):
            raise ValueError(address)
    except ValueError:
        return {"applied": False, "reason": f"not an IPv4 address: {address!r}"}
    adapter = present_adapter(name)
    if adapter is None:
        return {"applied": False, "reason": "adapter is not present"}
    if str(address) in interface_addresses(name):
        # The forwarder already set the address when it created the adapter.
        # Re-setting it through netsh drops the address to ``tentative`` for a
        # moment, and a socket bound in that window fails with error 10049.
        return {
            "applied": True,
            "address": str(address),
            "prefix": int(prefix),
            "interface": adapter["name"],
            "exit_code": 0,
            "detail": "already assigned by the forwarder",
        }
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
    except (AttributeError, OSError):
        return {"applied": False, "reason": "iphlpapi could not be loaded"}
    iphlpapi.ConvertInterfaceIndexToLuid.argtypes = [wintypes.ULONG, ctypes.POINTER(ctypes.c_ulonglong)]
    iphlpapi.ConvertInterfaceIndexToLuid.restype = wintypes.DWORD
    iphlpapi.InitializeUnicastIpAddressEntry.argtypes = [ctypes.POINTER(_MibUnicastIpAddressRow)]
    iphlpapi.InitializeUnicastIpAddressEntry.restype = None
    iphlpapi.CreateUnicastIpAddressEntry.argtypes = [ctypes.POINTER(_MibUnicastIpAddressRow)]
    iphlpapi.CreateUnicastIpAddressEntry.restype = wintypes.DWORD
    luid = ctypes.c_ulonglong(0)
    code = int(iphlpapi.ConvertInterfaceIndexToLuid(int(adapter["index"]), ctypes.byref(luid)))
    if code != 0:
        return {"applied": False, "reason": "interface index has no LUID", "code": code}
    row = _MibUnicastIpAddressRow()
    iphlpapi.InitializeUnicastIpAddressEntry(ctypes.byref(row))
    row.Address.set_ipv4(octets)
    row.InterfaceLuid = luid.value
    row.InterfaceIndex = int(adapter["index"])
    row.OnLinkPrefixLength = max(0, min(32, int(prefix)))
    row.PrefixOrigin = _IP_PREFIX_ORIGIN_MANUAL
    row.SuffixOrigin = _IP_SUFFIX_ORIGIN_MANUAL
    row.ValidLifetime = 0xFFFFFFFF
    row.PreferredLifetime = 0xFFFFFFFF
    code = int(iphlpapi.CreateUnicastIpAddressEntry(ctypes.byref(row)))
    applied = code == 0 or code == _ERROR_OBJECT_ALREADY_EXISTS
    return {
        "applied": applied,
        "address": str(address),
        "prefix": int(prefix),
        "interface": adapter["name"],
        "code": code,
        "detail": "created" if code == 0 else ("already present" if applied else "CreateUnicastIpAddressEntry failed"),
    }


def set_interface_mtu(name: str, mtu: int, *, run: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Set the interface MTU (Wintun defaults to 65535, which is not what a VPN
    stack expects when it advertises an MTU to TCP)."""
    if not sys.platform.startswith("win"):
        return {"applied": False, "reason": "only implemented for Windows"}
    runner = run or quiet_run
    command = [_netsh(), "interface", "ipv4", "set", "subinterface", f"interface={name}", f"mtu={int(mtu)}", "store=persistent"]
    try:
        completed = runner(command, capture_output=True, timeout=20, check=False)
        code = int(getattr(completed, "returncode", -1))
        output = ((getattr(completed, "stdout", b"") or b"") + (getattr(completed, "stderr", b"") or b""))
        detail = output.decode("mbcs", "replace").strip()[:300]
    except (OSError, subprocess.SubprocessError) as exc:
        return {"applied": False, "command": command, "error": f"{type(exc).__name__}: {exc}"[:200]}
    return {"applied": code == 0, "command": command, "exit_code": code, "output": detail}


def interface_index(name: str) -> int:
    counters = interface_counters(name)
    return int(counters.index) if counters is not None else 0


def mask_from_prefix(prefix: int) -> str:
    import ipaddress

    try:
        return str(ipaddress.IPv4Network(f"0.0.0.0/{int(prefix)}").netmask)
    except (ValueError, ipaddress.NetmaskValueError):
        return "255.255.255.255"


def _netsh() -> str:
    import shutil

    if not sys.platform.startswith("win"):
        return "netsh"
    return shutil.which("netsh") or str(
        Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netsh.exe"
    )


def set_ipv4_address(
    name: str,
    address: str,
    prefix: int = 24,
    *,
    run: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Assign an IPv4 address to the TUN adapter.

    IP Helper handles the real case (per-adapter LUID); ``netsh`` stays as the
    fallback and for callers that inject a command runner.
    """
    if run is None and sys.platform.startswith("win"):
        attempt = assign_ipv4(name, address, prefix)
        if attempt.get("applied"):
            return {"command": ["CreateUnicastIpAddressEntry"], "exit_code": 0, "output": str(attempt)}
    runner = run or quiet_run
    command = [
        _netsh(),
        "interface",
        "ipv4",
        "set",
        "address",
        f"name={name}",
        "source=static",
        f"address={address}",
        f"mask={mask_from_prefix(prefix)}",
    ]
    try:
        completed = runner(command, capture_output=True, timeout=20, check=False)
        code = int(getattr(completed, "returncode", -1))
        output = ((getattr(completed, "stdout", b"") or b"") + (getattr(completed, "stderr", b"") or b""))
        detail = output.decode("mbcs", "replace").strip()[:400]
    except (OSError, subprocess.SubprocessError) as exc:
        return {"command": command, "exit_code": -1, "error": f"{type(exc).__name__}: {exc}"[:200]}
    return {"command": command, "exit_code": code, "output": detail}


CM_GETIDLIST_FILTER_ENUMERATOR = 0x1
CM_REMOVE_UI_NOT_OK = 0x1
CM_REMOVE_NO_RESTART = 0x2
#: Without this a device node that is not present cannot be located at all
#: (CM_Locate_DevNode returns CR_NO_SUCH_DEVNODE).
CM_LOCATE_DEVNODE_PHANTOM = 0x1


def wintun_device_nodes() -> list[str]:
    """Device instance ids of every Wintun adapter present on the machine."""
    if not sys.platform.startswith("win"):
        return []
    try:
        cfgmgr32 = ctypes.WinDLL("cfgmgr32.dll", use_last_error=True)
    except (AttributeError, OSError):
        return []
    cfgmgr32.CM_Get_Device_ID_List_SizeW.argtypes = [
        ctypes.POINTER(wintypes.ULONG),
        wintypes.LPCWSTR,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_Device_ID_List_SizeW.restype = wintypes.ULONG
    cfgmgr32.CM_Get_Device_ID_ListW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.ULONG,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Get_Device_ID_ListW.restype = wintypes.ULONG
    size = wintypes.ULONG(0)
    # Wintun adapters are software devices: the enumerator is SWD and the
    # instance id is the adapter GUID (SWD\\Wintun\\{GUID}).
    if cfgmgr32.CM_Get_Device_ID_List_SizeW(
        ctypes.byref(size), "SWD", CM_GETIDLIST_FILTER_ENUMERATOR
    ) != 0:
        return []
    buffer = ctypes.create_unicode_buffer(max(int(size.value), 1))
    if cfgmgr32.CM_Get_Device_ID_ListW("SWD", buffer, size, CM_GETIDLIST_FILTER_ENUMERATOR) != 0:
        return []
    return [
        item
        for item in buffer[:].split("\0")
        if item and item.split("\\")[1:2] == ["Wintun"]
    ]


def delete_wintun_adapter(name: str, *, dll: Path | str | None = None) -> dict[str, Any]:
    """Remove a Wintun adapter left behind by the forwarder.

    ``wintun.dll`` 0.14 exports no ``WintunDeleteAdapter`` (only create / open /
    close), so closing the adapter keeps the device node in the system.  The
    device node is therefore removed through Configuration Manager
    (``CM_Remove_SubTree``), which needs the same elevation as creation.
    """
    if not sys.platform.startswith("win"):
        return {"deleted": False, "reason": "not running on Windows"}
    adapter = present_adapter(name)
    if adapter is None:
        return {"deleted": False, "reason": "adapter is not present", "adapter": str(name)}
    guid = str(adapter.get("guid") or "")
    node = _device_node_for_adapter(guid) or "SWD\\Wintun\\" + guid.upper()
    cfgmgr32 = ctypes.WinDLL("cfgmgr32.dll", use_last_error=True)
    cfgmgr32.CM_Locate_DevNodeW.argtypes = [
        ctypes.POINTER(wintypes.ULONG),
        wintypes.LPCWSTR,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Locate_DevNodeW.restype = wintypes.ULONG
    remove = getattr(cfgmgr32, "CM_Remove_SubTreeW", None) or cfgmgr32.CM_Remove_SubTree
    remove.argtypes = [wintypes.ULONG, wintypes.ULONG]
    remove.restype = wintypes.ULONG
    devinst = wintypes.ULONG(0)
    code = cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), node, CM_LOCATE_DEVNODE_PHANTOM)
    if code != 0:
        return {"deleted": False, "reason": "device node not found", "device_id": node, "locate": int(code)}
    code = remove(devinst, CM_REMOVE_UI_NOT_OK | CM_REMOVE_NO_RESTART)
    return {
        "deleted": code == 0,
        "adapter": str(name),
        "device_id": node,
        "remove": int(code),
        "reboot_required": False,
    }


def prune_wintun_devices(*, keep_guids: Iterable[str] = ()) -> dict[str, Any]:
    """Remove Wintun device nodes that no present adapter uses.

    Each Wintun adapter is a software device (``SWD\\Wintun\\{GUID}``) that
    outlives a hard-killed process.  A leftover node keeps the old adapter's
    IPv4 configuration, and a new adapter with the same name then stays on an
    APIPA address instead of the TUN address -- which silently breaks routing
    into the tunnel.  Nodes of *present* adapters (for example another VPN
    client) are never touched.
    """
    if not sys.platform.startswith("win"):
        return {"removed": [], "reason": "not running on Windows"}
    keep = {str(guid).strip().upper() for guid in keep_guids if guid}
    for adapter in windows_adapters():
        guid = str(adapter.get("guid") or "").strip().upper()
        if guid:
            keep.add(guid)
    removable = [
        node
        for node in wintun_device_nodes()
        if node.split("\\")[-1].upper() not in keep
    ]
    if not removable:
        return {"removed": [], "kept": sorted(keep)}
    cfgmgr32 = ctypes.WinDLL("cfgmgr32.dll", use_last_error=True)
    cfgmgr32.CM_Locate_DevNodeW.argtypes = [
        ctypes.POINTER(wintypes.ULONG),
        wintypes.LPCWSTR,
        wintypes.ULONG,
    ]
    cfgmgr32.CM_Locate_DevNodeW.restype = wintypes.ULONG
    remove = getattr(cfgmgr32, "CM_Remove_SubTreeW", None) or cfgmgr32.CM_Remove_SubTree
    remove.argtypes = [wintypes.ULONG, wintypes.ULONG]
    remove.restype = wintypes.ULONG
    removed: list[dict[str, Any]] = []
    for node in removable:
        devinst = wintypes.ULONG(0)
        code = cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), node, CM_LOCATE_DEVNODE_PHANTOM)
        if code != 0:
            removed.append({"device_id": node, "locate": int(code)})
            continue
        code = remove(devinst, CM_REMOVE_UI_NOT_OK | CM_REMOVE_NO_RESTART)
        removed.append({"device_id": node, "remove": int(code)})
    return {"removed": removed, "kept": sorted(keep)}


def _device_node_for_adapter(guid: str) -> str:
    """PnpInstanceID of a network adapter, as recorded by the network class key."""
    if not guid or not sys.platform.startswith("win"):
        return ""
    import winreg

    key = (
        r"SYSTEM\CurrentControlSet\Control\Network"
        r"\{4D36E972-E325-11CE-BFC1-08002BE10318}" + f"\\{guid}\\Connection"
    )
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
            return str(winreg.QueryValueEx(handle, "PnpInstanceID")[0])
    except OSError:
        return ""


__all__ = [
    "InterfaceCounters",
    "delete_wintun_adapter",
    "interface_counters",
    "interface_exists",
    "interface_index",
    "assign_ipv4",
    "mask_from_prefix",
    "present_adapter",
    "prune_wintun_devices",
    "set_interface_mtu",
    "set_ipv4_address",
    "system_dns_servers",
    "windows_adapters",
    "windows_interfaces",
    "wintun_device_nodes",
]
