"""
config_loader.py — Configuration pour Integrity-Lab (A08:2025)
Charge config.yaml + variables d'environnement.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml
from dotenv import load_dotenv


# ─────────────────────────────────────────────
# DATACLASSES DE CONFIGURATION
# ─────────────────────────────────────────────

@dataclass
class TargetConfig:
    base_url:     str  = "http://localhost:3000"
    ip_address:   str  = "127.0.0.1"
    timeout:      int  = 10
    max_retries:  int  = 3
    verify_ssl:   bool = False


@dataclass
class ScanConfig:
    delay_between_requests: float = 0.2
    max_concurrent:         int   = 5
    user_agent:             str   = "Integrity-Lab-Scanner/1.0 (Academic Research)"
    default_credentials: list[dict] = field(default_factory=lambda: [
        {"username": "alice",   "password": "password123"},
        {"username": "bob",     "password": "password123"},
        {"username": "admin",   "password": "admin123"},
    ])


@dataclass
class ModulesConfig:
    # Module Deserialization
    deserial_endpoints: list[str] = field(default_factory=lambda: [
        "/api/session",
        "/api/user/profile",
        "/api/cart",
        "/api/preferences",
        "/api/data",
        "/api/object",
        "/api/restore",
        "/api/import",
    ])
    deserial_cookie_names: list[str] = field(default_factory=lambda: [
        "session", "sess", "user", "data", "state",
        "cart", "profile", "token", "auth", "obj",
    ])

    # Module Supply Chain
    supply_chain_project_path: str = "."
    supply_chain_check_sri:    bool = True
    supply_chain_npm_audit:    bool = True
    supply_chain_pip_audit:    bool = True
    known_malicious_packages: list[str] = field(default_factory=lambda: [
        "colourama",    # typosquat de colorama
        "djago",        # typosquat de django
        "requests-win", # malveillant connu
        "ctx",          # compromis 2022
        "noblesse",     # malveillant connu
        "loglib-modules", # malveillant connu
        "python-dateutil2", # typosquat
        "urlib3",       # typosquat de urllib3
        "pyyaml2",      # typosquat
        "setup-tools",  # typosquat de setuptools
    ])

    # Module Mass Assignment
    mass_assignment_endpoints: list[str] = field(default_factory=lambda: [
        "/user/update",
        "/profile/update",
        "/account/update",
        "/user/register",
        "/auth/register",
    ])
    mass_assignment_extra_fields: list[dict] = field(default_factory=lambda: [
        {"role": "admin"},
        {"is_admin": True},
        {"admin": True},
        {"role": "superuser"},
        {"verified": True},
        {"balance": 999999},
        {"credits": 99999},
        {"__proto__": {"admin": True}},
        {"constructor": {"prototype": {"admin": True}}},
    ])

    # Module Integrity Check (SRI / signatures)
    integrity_check_endpoints: list[str] = field(default_factory=lambda: [
        "/",
        "/login",
        "/dashboard",
        "/admin",
    ])
    external_script_domains_trusted: list[str] = field(default_factory=lambda: [
        "cdn.jsdelivr.net",
        "cdnjs.cloudflare.com",
        "unpkg.com",
        "code.jquery.com",
    ])

    # Module CI/CD Auditor
    cicd_exposed_files: list[str] = field(default_factory=lambda: [
        "/.github/workflows/deploy.yml",
        "/.gitlab-ci.yml",
        "/.travis.yml",
        "/Jenkinsfile",
        "/.circleci/config.yml",
        "/azure-pipelines.yml",
        "/.drone.yml",
        "/docker-compose.yml",
        "/Dockerfile",
        "/.env",
        "/.env.ci",
        "/deploy.sh",
        "/deploy.py",
        "/Makefile",
        "/.k8s",
        "/kubernetes",
        "/helm",
        "/terraform",
    ])

    # Module Cookie Integrity
    cookie_integrity_endpoints: list[str] = field(default_factory=lambda: [
        "/api/auth/login",
        "/api/auth/me",
        "/api/account",
        "/api/admin",
    ])
    cookie_manipulation_payloads: list[dict] = field(default_factory=lambda: [
        {"role": "admin"},
        {"is_admin": "true"},
        {"admin": "1"},
        {"level": "99"},
    ])

    # Module Update Integrity
    update_endpoints: list[str] = field(default_factory=lambda: [
        "/api/update",
        "/api/update/check",
        "/api/firmware/update",
        "/api/plugin/install",
        "/api/package/install",
        "/update",
        "/upgrade",
    ])


@dataclass
class OutputConfig:
    results_dir: str  = "results"
    log_file:    str  = "logs/engine.log"
    json_output: bool = False
    log_level:   str  = "INFO"


@dataclass
class BackendConfig:
    enabled:   bool         = False
    base_url:  str          = "http://localhost:8000"
    api_token: str          = ""
    scan_id:   Optional[str] = None


@dataclass
class EngineConfig:
    target:  TargetConfig  = field(default_factory=TargetConfig)
    scan:    ScanConfig    = field(default_factory=ScanConfig)
    modules: ModulesConfig = field(default_factory=ModulesConfig)
    output:  OutputConfig  = field(default_factory=OutputConfig)
    backend: BackendConfig = field(default_factory=BackendConfig)


# ─────────────────────────────────────────────
# LOADER
# ─────────────────────────────────────────────

_CONFIG_CACHE: Optional[EngineConfig] = None


def load_config(
    config_path: str = "config/config.yaml",
    env_path:    str = ".env",
    force_reload: bool = False,
) -> EngineConfig:
    global _CONFIG_CACHE
    if _CONFIG_CACHE and not force_reload:
        return _CONFIG_CACHE

    if Path(env_path).exists():
        load_dotenv(env_path)

    raw: dict = {}
    if Path(config_path).exists():
        with open(config_path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}

    config = EngineConfig(
        target=TargetConfig(
            base_url=raw.get("target", {}).get("base_url", "http://localhost:3000"),
            ip_address=raw.get("target", {}).get("ip_address", "127.0.0.1"),
            timeout=raw.get("target", {}).get("timeout", 10),
            max_retries=raw.get("target", {}).get("max_retries", 3),
            verify_ssl=raw.get("target", {}).get("verify_ssl", False),
        ),
        scan=ScanConfig(
            delay_between_requests=raw.get("scan", {}).get("delay_between_requests", 0.2),
            max_concurrent=raw.get("scan", {}).get("max_concurrent", 5),
            user_agent=raw.get("scan", {}).get("user_agent", "Integrity-Lab-Scanner/1.0"),
            default_credentials=raw.get("scan", {}).get(
                "default_credentials", ScanConfig().default_credentials
            ),
        ),
        modules=ModulesConfig(**{
            k: v for k, v in raw.get("modules", {}).items()
            if hasattr(ModulesConfig, k)
        }) if raw.get("modules") else ModulesConfig(),
        output=OutputConfig(
            results_dir=raw.get("output", {}).get("results_dir", "results"),
            log_file=raw.get("output", {}).get("log_file", "logs/engine.log"),
            json_output=raw.get("output", {}).get("json_output", False),
            log_level=raw.get("output", {}).get("log_level", "INFO"),
        ),
        backend=BackendConfig(
            enabled=raw.get("backend", {}).get("enabled", False),
            base_url=raw.get("backend", {}).get("base_url", "http://localhost:8000"),
            api_token=raw.get("backend", {}).get("api_token", ""),
        ),
    )

    # Surcharges env
    if os.getenv("TARGET_URL"):
        config.target.base_url = os.environ["TARGET_URL"]
    if os.getenv("LOG_LEVEL"):
        config.output.log_level = os.environ["LOG_LEVEL"]
    if os.getenv("BACKEND_URL"):
        config.backend.base_url = os.environ["BACKEND_URL"]
    if os.getenv("BACKEND_TOKEN"):
        config.backend.api_token = os.environ["BACKEND_TOKEN"]

    _CONFIG_CACHE = config
    return config


def get_config(force_reload: bool = False) -> EngineConfig:
    """Compat helper used by legacy imports in core package."""
    return load_config(force_reload=force_reload)
