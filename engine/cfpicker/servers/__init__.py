"""Multi-VPS management core.

The package is intentionally independent from the scanner UI.  Desktop and
Android both use the same registry, SSH adapter, discovery, agent lifecycle and
server-scoped repository.  All network access is through an injectable transport;
tests use an in-memory transport and a local mock SSH server only.
"""

from .agent import AgentLifecycle, InstallProfile
from .connection import SSHCredentials, SSHOptions, SSHResult
from .discovery import Inspector, ServerInspectionReport
from .errors import (
    AgentLifecycleError,
    AgentError,
    AgentOwnershipError,
    DuplicateServerEndpoint,
    HostKeyChanged,
    HostKeyUnknown,
    ServerNotFound,
    ServerRegistryError,
    ServerValidationError,
    SSHConnectionError,
)
from .models import ServerRecord
from .onboarding import (
    ONBOARDING_STATUSES,
    OnboardingOrchestrator,
    OnboardingPorts,
    OnboardingState,
    OnboardingStep,
)
from .onboarding_profiles import (
    OnboardingProfile,
    all_profiles,
    choose_profile,
    install_plan,
    validate_profile,
)
from .operations import Operation, OperationManager, OperationResult
from .registry import ServerRegistry
from .repository import ServerDataRepository
from .ssh import (
    KnownHostsStore,
    MockSSHTransport,
    ParamikoSSHTransport,
    SSHConnection,
    SSHFingerprint,
)

__all__ = [
    "AgentError",
    "AgentLifecycle",
    "AgentLifecycleError",
    "HostKeyChanged",
    "HostKeyUnknown",
    "InstallProfile",
    "Inspector",
    "KnownHostsStore",
    "MockSSHTransport",
    "ONBOARDING_STATUSES",
    "OnboardingOrchestrator",
    "OnboardingPorts",
    "OnboardingProfile",
    "OnboardingState",
    "OnboardingStep",
    "Operation",
    "OperationManager",
    "OperationResult",
    "all_profiles",
    "choose_profile",
    "install_plan",
    "validate_profile",
    "ParamikoSSHTransport",
    "SSHCredentials",
    "SSHConnection",
    "SSHFingerprint",
    "SSHOptions",
    "SSHResult",
    "ServerDataRepository",
    "ServerInspectionReport",
    "ServerNotFound",
    "ServerRecord",
    "ServerRegistry",
    "ServerRegistryError",
    "ServerValidationError",
    "SSHConnectionError",
]
