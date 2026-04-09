"""
Orchestrator — Adapters Registry
Auto-enregistrement de tous les adaptateurs disponibles.
"""

from .base_adapter import BaseEngineAdapter
from .broken_access_adapter import BrokenAccessAdapter
from .integrity_adapter import IntegrityAdapter
from .logging_adapter import LoggingAdapter
from .misconfiguration_adapter import MisconfigurationAdapter
from .sqli_adapter import SQLiAdapter
from .pentest_lab_adapter import (
    ExceptionLabAdapter,
    SupplyChainLabAdapter,
    CryptoLabAdapter,
    AuthLabAdapter,
)

# Registre global des adaptateurs
ADAPTER_REGISTRY: dict[str, type[BaseEngineAdapter]] = {
    "broken_access":    BrokenAccessAdapter,
    "integrity":        IntegrityAdapter,
    "logging":          LoggingAdapter,
    "misconfiguration": MisconfigurationAdapter,
    "sqli":             SQLiAdapter,
    "exception_lab":    ExceptionLabAdapter,
    "supply_chain_lab": SupplyChainLabAdapter,
    "crypto_lab":       CryptoLabAdapter,
    "auth_lab":         AuthLabAdapter,
}


def get_adapter(engine_name: str) -> type[BaseEngineAdapter]:
    """Retourne la classe d'adaptateur pour un moteur donné."""
    adapter_class = ADAPTER_REGISTRY.get(engine_name)
    if not adapter_class:
        raise ValueError(
            f"Adaptateur inconnu : '{engine_name}'. "
            f"Disponibles : {list(ADAPTER_REGISTRY.keys())}"
        )
    return adapter_class


__all__ = [
    "BaseEngineAdapter",
    "BrokenAccessAdapter",
    "IntegrityAdapter",
    "LoggingAdapter",
    "MisconfigurationAdapter",
    "SQLiAdapter",
    "ExceptionLabAdapter",
    "SupplyChainLabAdapter",
    "CryptoLabAdapter",
    "AuthLabAdapter",
    "ADAPTER_REGISTRY",
    "get_adapter",
]
