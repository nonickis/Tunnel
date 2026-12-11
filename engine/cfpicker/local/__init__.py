"""Local-first picker data: results, node pools, import, outbox, runner status.

This layer never contacts a server.  It stores what the Auto-Picker already
produced and prepares profiles for a future embedded VPN engine.
"""

from .config_refresh import (
    LocalConfigRefreshManager,
    REFRESH_STATES,
    RefreshError,
    RefreshOperation,
)
from .connection_factory import LocalProfileError, LocalProfileService
from .import_service import ImportReport, LocalPickerImportService, export_results
from .pipeline import (
    PipelineConfig,
    PipelineError,
    PipelineProgress,
    PipelineReport,
    PipelineScanner,
    TlsStage1Probe,
    XrayE2eVerifier,
    build_ip_pool,
)
from .outbox import OutboxEntry, OutboxQueue
from .pools import LocalNode, LocalNodePool, LocalPickerStore, PoolError, PoolPolicy
from .results import LocalPickerResult, ResultError
from .runner import RunnerStatus, RunnerUnavailable, platform_audit, runner_for_platform

__all__ = [
    "ImportReport",
    "LocalConfigRefreshManager",
    "LocalNode",
    "LocalNodePool",
    "LocalPickerImportService",
    "LocalPickerResult",
    "LocalPickerStore",
    "LocalProfileError",
    "LocalProfileService",
    "OutboxEntry",
    "OutboxQueue",
    "PipelineConfig",
    "PipelineError",
    "PipelineProgress",
    "PipelineReport",
    "PipelineScanner",
    "PoolError",
    "PoolPolicy",
    "REFRESH_STATES",
    "RefreshError",
    "RefreshOperation",
    "TlsStage1Probe",
    "XrayE2eVerifier",
    "build_ip_pool",
    "ResultError",
    "RunnerStatus",
    "RunnerUnavailable",
    "export_results",
    "platform_audit",
    "runner_for_platform",
]
