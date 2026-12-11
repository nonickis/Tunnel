"""CF Auto-Picker Server — standalone, VPS-independent API.

Derived from the production implementation running on the owner's VPS at
/opt/cf-auto-picker (see ../source-snapshot/app.py) with the multi-device
schema that is live in /opt/cf-auto-picker/data.sqlite3.

The server only receives verified results from a Termux scanner and serves
per-device VLESS subscriptions.  It never scans, never proxies traffic and
exposes no shell or admin-exec endpoint.
"""

__version__ = "1.0.4"
API_VERSION = 1
SERVER_NAME = "cf-auto-picker-server"
