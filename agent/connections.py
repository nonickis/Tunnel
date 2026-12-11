"""Development shim for the canonical connection model.

``build_agent_archive`` replaces this file in the shipped agent with
``engine/cfpicker/clients/connection.py`` (same bytes, no ``cfpicker`` import),
so the agent stays dependency-free while desktop, tests and the server import
one single implementation.
"""

from cfpicker.clients.connection import *  # noqa: F401,F403
from cfpicker.clients.connection import __all__  # noqa: F401
