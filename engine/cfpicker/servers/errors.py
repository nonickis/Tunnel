"""Typed, secret-free errors for the multi-VPS subsystem."""

from __future__ import annotations


class ServerError(RuntimeError):
    """Base class; messages are safe to show in the UI and logs."""


class ServerRegistryError(ServerError):
    pass


class ServerValidationError(ServerRegistryError):
    def __init__(self, issues: list[str]) -> None:
        self.issues = tuple(issues)
        super().__init__("; ".join(issues))


class ServerNotFound(ServerRegistryError):
    pass


class DuplicateServerEndpoint(ServerRegistryError):
    """The same normalized host + SSH port is already registered.

    ``existing`` is the record that already owns the endpoint.  Nothing is
    written when this is raised; callers may open the existing card or ask the
    user to create a separate profile explicitly (``allow_duplicate=True``).
    """

    def __init__(self, existing, host: str, port: int) -> None:
        self.existing = existing
        self.host = host
        self.port = int(port)
        super().__init__(
            f"server endpoint {host}:{port} is already registered as "
            f"{getattr(existing, 'name', '')} ({getattr(existing, 'server_id', '')}); "
            "open the existing card or create a separate profile explicitly"
        )

    def as_dict(self) -> dict:
        return {
            "existing_server_id": self.existing.server_id,
            "existing_name": self.existing.name,
            "host": self.host,
            "port": self.port,
        }


class ServerBusy(ServerError):
    pass


class SSHError(ServerError):
    pass


class SSHConnectionError(SSHError):
    pass


class SSHAuthenticationError(SSHConnectionError):
    pass


class SSHCommandError(SSHError):
    pass


class SSHTimeout(SSHError):
    pass


class HostKeyUnknown(SSHError):
    def __init__(self, host: str, port: int, fingerprint: str) -> None:
        self.host = host
        self.port = port
        self.fingerprint = fingerprint
        super().__init__(
            f"host key for {host}:{port} is not trusted yet ({fingerprint}); "
            "confirm it before connecting"
        )


class HostKeyChanged(SSHError):
    def __init__(self, host: str, port: int, expected: str, actual: str) -> None:
        self.host = host
        self.port = port
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"host key for {host}:{port} changed; expected {expected}, got {actual}. "
            "Connection refused until the key is explicitly updated."
        )


class AgentError(ServerError):
    pass


class AgentLifecycleError(AgentError):
    pass


class AgentOwnershipError(AgentLifecycleError):
    """This physical agent installation belongs to a different server card.

    Fixed paths (unit name, config path, port, install dir) mean one host can
    run exactly one agent.  The owner card is recorded on the host itself; a
    different card must not silently rewrite that config and take the agent
    away from its owner.
    """

    def __init__(self, owner, requesting_server_id: str) -> None:
        self.owner = owner
        self.requesting_server_id = requesting_server_id
        name = getattr(owner, "server_name", "") or getattr(owner, "server_id", "")
        super().__init__(
            "this VPS already runs an agent owned by another server card "
            f"({name}, {getattr(owner, 'server_id', '')[:8]}…). "
            "Open the owner card to repair or reinstall it; a separate profile "
            "cannot take over the same agent install. Explicit takeover is required."
        )

    def as_dict(self) -> dict:
        return {
            "owner_server_id": getattr(self.owner, "server_id", ""),
            "owner_name": getattr(self.owner, "server_name", ""),
            "requesting_server_id": self.requesting_server_id,
        }


class OperationError(ServerError):
    pass


__all__ = [
    "AgentError",
    "AgentLifecycleError",
    "AgentOwnershipError",
    "DuplicateServerEndpoint",
    "HostKeyChanged",
    "HostKeyUnknown",
    "OperationError",
    "SSHAuthenticationError",
    "SSHCommandError",
    "SSHConnectionError",
    "SSHError",
    "SSHTimeout",
    "ServerBusy",
    "ServerError",
    "ServerNotFound",
    "ServerRegistryError",
    "ServerValidationError",
]
