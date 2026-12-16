"""Cloudflare Auto-Picker shared engine.

The same code powers the CLI, the Windows GUI and the Android front-end.
No platform specific code lives in this package.
"""

__version__ = "0.1.0"
API_VERSION = 1
MIN_SUPPORTED_API_VERSION = 1
USER_AGENT = f"CloudflarePicker/{__version__} (+https://github.com/nonickis/Tunnel)"
