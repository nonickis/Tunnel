"""Client profiles: normalised connections, identities, serialisation, storage.

The package is installable (``engine`` is packaged as ``cfpicker``), so the
server application and the desktop share exactly one profile implementation.
"""

from .connection import (
    CapabilityReport,
    ConnectionSpec,
    Issue,
    UnsupportedConnection,
    capabilities_from_inbounds,
    parse_inbound,
    round_trip,
    share_uri,
)

from .importer import ImportResult, ProfileImporter, parse_json_document, parse_manual, parse_uri
from .models import ClientIdentity, ClientProfile, ProfileSource, ProfileValidation
from .serializer import ProfileSerializer
from .store import ClientProfileStore, ClientProfileStoreError, default_root

__all__ = [
    "CapabilityReport",
    "ClientIdentity",
    "ClientProfile",
    "ClientProfileStore",
    "ClientProfileStoreError",
    "ConnectionSpec",
    "ImportResult",
    "Issue",
    "ProfileImporter",
    "ProfileSerializer",
    "ProfileSource",
    "ProfileValidation",
    "UnsupportedConnection",
    "capabilities_from_inbounds",
    "default_root",
    "parse_inbound",
    "parse_json_document",
    "parse_manual",
    "parse_uri",
    "round_trip",
    "share_uri",
]
