"""Unified VPN engine for the Multi-VPS Admin App (Windows + Android).

The engine connects to a server directly from the application, so no third
party VPN client has to be installed.  Its contract is platform independent;
only the tunnel plumbing differs per platform.

Reused, not re-invented: :class:`~cfpicker.clients.models.ClientProfile`,
:class:`~cfpicker.clients.connection.ConnectionSpec`,
:class:`~cfpicker.clients.store.ClientProfileStore`,
:class:`~cfpicker.clients.serializer.ProfileSerializer` and
:class:`~cfpicker.local.config_refresh.LocalConfigRefreshManager`.
"""

from .android import AndroidPlatformAdapter, JniusBridge, NativeTunnelBridge
from .config import (
    CapabilityMatrix,
    EngineConfig,
    EngineConfigBuilder,
    EngineSettings,
    FeatureRequirement,
    InboundSpec,
    parse_version,
)
from .diagnostics import EngineDiagnostics
from .engine import ActiveConnection, VPNEngine, build_engine
from .forwarder import (
    DataPlaneResult,
    ForwarderStatus,
    HevSocks5TunnelForwarder,
    TunForwarder,
    TunForwarderConfig,
    UnavailableForwarder,
    find_hev_executable,
    find_wintun,
    probe_tcp_through_tun,
)
from .errors import (
    EngineConfigError,
    EngineRuntimeError,
    PlatformError,
    ProfileResolutionError,
    StateTransitionError,
    VPNError,
)
from .health import HealthChecker, HealthResult, socks5_connect
from .monitor import ConnectionMonitor, ReconnectController, ReconnectPolicy, ReconnectReport
from .platform import (
    AdapterRegistry,
    LoopbackAdapter,
    PlatformAdapter,
    PlatformCapabilities,
    PlatformPlan,
    RouteSpec,
    TunnelSpec,
    default_registry,
)
from .resolver import ProfileResolver, ResolvedProfile
from .runtime import (
    RuntimeDescriptor,
    RuntimeStatus,
    UnavailableRuntime,
    XrayBinaryRuntime,
    XrayRuntime,
    find_xray_binary,
)
from .states import ACTIVE_STATES, BUSY_STATES, TRANSITIONS, VPNState, StateMachine
from .stats import ByteCounters, StatsSnapshot, TrafficStats, read_byte_counters
from .windows import WindowsPlatformAdapter

__all__ = [
    "ACTIVE_STATES",
    "AdapterRegistry",
    "ActiveConnection",
    "AndroidPlatformAdapter",
    "BUSY_STATES",
    "ByteCounters",
    "CapabilityMatrix",
    "ConnectionMonitor",
    "DataPlaneResult",
    "EngineConfig",
    "EngineConfigBuilder",
    "EngineConfigError",
    "EngineDiagnostics",
    "EngineRuntimeError",
    "EngineSettings",
    "FeatureRequirement",
    "ForwarderStatus",
    "HealthChecker",
    "HevSocks5TunnelForwarder",
    "HealthResult",
    "InboundSpec",
    "JniusBridge",
    "LoopbackAdapter",
    "NativeTunnelBridge",
    "PlatformAdapter",
    "PlatformCapabilities",
    "PlatformError",
    "PlatformPlan",
    "ProfileResolutionError",
    "ProfileResolver",
    "ReconnectController",
    "ReconnectPolicy",
    "ReconnectReport",
    "ResolvedProfile",
    "RouteSpec",
    "RuntimeDescriptor",
    "RuntimeStatus",
    "StateMachine",
    "StateTransitionError",
    "StatsSnapshot",
    "TRANSITIONS",
    "TrafficStats",
    "TunForwarder",
    "TunForwarderConfig",
    "TunnelSpec",
    "UnavailableForwarder",
    "UnavailableRuntime",
    "VPNEngine",
    "VPNError",
    "VPNState",
    "WindowsPlatformAdapter",
    "XrayBinaryRuntime",
    "XrayRuntime",
    "build_engine",
    "default_registry",
    "find_hev_executable",
    "find_wintun",
    "find_xray_binary",
    "parse_version",
    "probe_tcp_through_tun",
    "read_byte_counters",
    "socks5_connect",
]
