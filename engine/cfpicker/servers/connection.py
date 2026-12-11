"""Connection configuration types (kept separate for a stable public import)."""

from .credentials import SSHCredentials
from .ssh import SSHConfig, SSHOptions, SSHResult

__all__ = ["SSHCredentials", "SSHConfig", "SSHOptions", "SSHResult"]
