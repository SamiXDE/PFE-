"""
╔══════════════════════════════════════════════════════════════════╗
║   Orchestrator — Configuration Centralisée                       ║
║   Charge la config globale + supporte les variables d'env        ║
╚══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml


# ─────────────────────────────────────────────
# CONFIGURATION DATACLASS
# ─────────────────────────────────────────────

@dataclass
class OrchestratorConfig:
    """Configuration centralisée pour l'orchestrateur."""

    # Cible
    target_url:       str  = "http://localhost:3000"
    timeout:          int  = 10
    max_retries:      int  = 3
    verify_ssl:       bool = False
    delay_between:    float = 0.2

    # Moteurs activés
    engines_enabled:  list[str] = field(default_factory=lambda: [
        "broken_access",
        "integrity",
        "logging",
        "misconfiguration",
        "sqli",
        "exception_lab",
        "supply_chain_lab",
        "crypto_lab",
        "auth_lab",
    ])

    # Credentials de test (partagés)
    default_credentials: list[dict] = field(default_factory=lambda: [
        {"username": "alice",  "password": "password123"},
        {"username": "bob",    "password": "password123"},
        {"username": "admin",  "password": "admin123"},
    ])

    # Sortie
    output_dir:       str  = "orchestrator_results"
    log_level:        str  = "INFO"
    json_output:      bool = True
    html_output:      bool = True

    # Chemins des moteurs (relatifs à la racine backend/)
    engine_paths: dict[str, str] = field(default_factory=lambda: {
        "broken_access":    "01_files_brocken acces",
        "integrity":        "08_integrity-lab-engine",
        "logging":          "09_logging-lab-engine",
        "misconfiguration": "02_misConfiguration",
        "sqli":             "A05_sql_injection",
        "exception_lab":    "pentest-assistant/exception-lab/engine",
        "supply_chain_lab": "pentest-assistant/supply-chain-lab/engine",
        "crypto_lab":       "pentest-assistant/crypto-lab-improved/engine",
        "auth_lab":         "pentest-assistant/auth-lab/engine",
    })


# ─────────────────────────────────────────────
# LOADER
# ─────────────────────────────────────────────

_PROJECT_ROOT = Path(__file__).parent.parent


def load_orchestrator_config(
    config_path: Optional[str] = None,
) -> OrchestratorConfig:
    """
    Charge la configuration depuis un fichier YAML optionnel
    et les variables d'environnement.

    Priorité : ENV > YAML > Défauts
    """
    raw: dict = {}

    # Charger le YAML si fourni ou si le fichier par défaut existe
    if config_path:
        yaml_path = Path(config_path)
    else:
        yaml_path = _PROJECT_ROOT / "orchestrator_config.yaml"

    if yaml_path.exists():
        with open(yaml_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}

    # Construire la config
    config = OrchestratorConfig(
        target_url=raw.get("target_url", OrchestratorConfig.target_url),
        timeout=raw.get("timeout", OrchestratorConfig.timeout),
        max_retries=raw.get("max_retries", OrchestratorConfig.max_retries),
        verify_ssl=raw.get("verify_ssl", OrchestratorConfig.verify_ssl),
        delay_between=raw.get("delay_between", OrchestratorConfig.delay_between),
        engines_enabled=raw.get("engines_enabled", OrchestratorConfig().engines_enabled),
        output_dir=raw.get("output_dir", OrchestratorConfig.output_dir),
        log_level=raw.get("log_level", OrchestratorConfig.log_level),
        json_output=raw.get("json_output", OrchestratorConfig.json_output),
        html_output=raw.get("html_output", OrchestratorConfig.html_output),
    )

    # Surcharges env
    if os.getenv("TARGET_URL"):
        config.target_url = os.environ["TARGET_URL"]
    if os.getenv("LOG_LEVEL"):
        config.log_level = os.environ["LOG_LEVEL"]
    if os.getenv("ENGINES_ENABLED"):
        config.engines_enabled = os.environ["ENGINES_ENABLED"].split(",")

    # Fusionner chemins YAML + défauts (permet d’ajouter de nouveaux moteurs dans le YAML)
    default_paths = OrchestratorConfig().engine_paths
    merged = dict(default_paths)
    if raw.get("engine_paths"):
        merged.update(raw["engine_paths"])
    config.engine_paths = merged

    return config


def get_engine_path(config: OrchestratorConfig, engine_name: str) -> Path:
    """Retourne le chemin absolu d'un moteur."""
    relative = config.engine_paths.get(engine_name)
    if not relative:
        raise ValueError(f"Moteur inconnu : {engine_name}")
    return _PROJECT_ROOT / relative


def get_project_root() -> Path:
    """Retourne le chemin racine du projet."""
    return _PROJECT_ROOT
