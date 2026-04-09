"""
╔══════════════════════════════════════════════════════════════════╗
║   PFE Security Orchestrator                                      ║
║   Point d'entrée unifié pour tous les moteurs de scan            ║
║                                                                  ║
║   Usage :                                                        ║
║     from orchestrator import ScanOrchestrator                    ║
║     orch = ScanOrchestrator()                                    ║
║     report = orch.run_all_scans("http://localhost:3000")         ║
╚══════════════════════════════════════════════════════════════════╝
"""

from .engine import ScanOrchestrator
from .models import (
    OrchestratorReport,
    EngineResult,
    UnifiedFinding,
    Severity,
    ScanStatus,
)
from .config import (
    OrchestratorConfig,
    load_orchestrator_config,
)

__version__ = "1.0.0"

__all__ = [
    "ScanOrchestrator",
    "OrchestratorReport",
    "EngineResult",
    "UnifiedFinding",
    "Severity",
    "ScanStatus",
    "OrchestratorConfig",
    "load_orchestrator_config",
]
