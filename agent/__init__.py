"""Cloudflare Auto-Picker local VPS agent.

The agent is intentionally independent from the desktop/Android application:
it only uses the Python standard library, listens on loopback by default and
exposes a fixed read/backup API.  It never exposes a remote shell.
"""

__version__ = "1.1.0"
API_VERSION = "v1"

__all__ = ["__version__", "API_VERSION"]
