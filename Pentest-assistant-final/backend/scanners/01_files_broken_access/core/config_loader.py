# ============================================================
# BAC-Lab Engine — Config Loader
# Fichier: engine/core/config_loader.py
# Description: Charge et valide la configuration depuis
#              config.yaml et les variables d'environnement.
#              Aucune valeur hardcodée dans le code.
# ============================================================

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

from core.logger import get_logger

log = get_logger(__name__)

# Chemin par défaut de la configuration
DEFAULT_CONFIG_PATH = Path(__file__).parent.parent / "config" / "config.yaml"


class EngineConfig:
    """
    Objet de configuration unique chargé une fois au démarrage.
    Toutes les valeurs sont accessibles via des attributs typés.

    Pattern Singleton léger — une seule instance par run.
    """

    def __init__(self, config_path: Path | None = None):
        self._raw: dict[str, Any] = {}
        self._config_path = config_path or DEFAULT_CONFIG_PATH
        self._load()

    def _load(self) -> None:
        """Charge config.yaml et surcharge avec les variables d'env."""

        # ─── Charger .env si présent ─────────────────────────
        env_file = Path(__file__).parent.parent / ".env"
        if env_file.exists():
            load_dotenv(env_file)
            log.debug(f"Fichier .env chargé depuis {env_file}")
        else:
            log.debug("Aucun fichier .env trouvé — variables système utilisées")

        # ─── Charger config.yaml ─────────────────────────────
        if not self._config_path.exists():
            raise FileNotFoundError(
                f"Fichier de config introuvable : {self._config_path}\n"
                f"Créez-le en copiant config/config.yaml.example"
            )

        with open(self._config_path, "r", encoding="utf-8") as f:
            self._raw = yaml.safe_load(f) or {}

        log.debug(f"Config chargée depuis {self._config_path}")

        # ─── Surcharges depuis variables d'environnement ─────
        # La variable d'env a toujours priorité sur config.yaml
        env_overrides = {
            "TARGET_BASE_URL": ["target", "base_url"],
            "HTTP_TIMEOUT":    ["http", "timeout"],
            "HTTP_PROXY":      ["http", "proxy"],
        }

        for env_key, yaml_path in env_overrides.items():
            env_val = os.getenv(env_key)
            if env_val:
                self._set_nested(yaml_path, env_val)
                log.debug(f"Override env: {env_key} → {'.'.join(yaml_path)} = {env_val}")

        log.info(f"Configuration chargée — Cible: {self.target_base_url}")

    def _set_nested(self, path: list[str], value: Any) -> None:
        """Modifie une clé imbriquée dans le dict raw."""
        d = self._raw
        for key in path[:-1]:
            d = d.setdefault(key, {})
        d[path[-1]] = value

    def _get(self, *keys: str, default: Any = None) -> Any:
        """Accès sécurisé à une valeur imbriquée."""
        d = self._raw
        try:
            for key in keys:
                d = d[key]
            return d
        except (KeyError, TypeError):
            return default

    # ─── Accesseurs typés — Target ───────────────────────────

    @property
    def target_base_url(self) -> str:
        url = self._get("target", "base_url", default="http://localhost:3000")
        return url.rstrip("/")

    @property
    def target_name(self) -> str:
        return self._get("target", "name", default="Unknown Target")

    # ─── Accesseurs typés — HTTP ─────────────────────────────

    @property
    def http_timeout(self) -> int:
        return int(self._get("http", "timeout", default=10))

    @property
    def http_max_retries(self) -> int:
        return int(self._get("http", "max_retries", default=3))

    @property
    def http_delay(self) -> float:
        return float(self._get("http", "delay_between_requests", default=0.3))

    @property
    def http_verify_ssl(self) -> bool:
        return bool(self._get("http", "verify_ssl", default=False))

    @property
    def http_user_agent(self) -> str:
        return self._get(
            "http", "user_agent",
            default="BAC-Lab-Scanner/1.0"
        )

    @property
    def http_proxy(self) -> str | None:
        proxy = self._get("http", "proxy")
        return proxy if proxy else None

    # ─── Accesseurs typés — Comptes de test ──────────────────

    @property
    def test_accounts(self) -> list[dict[str, Any]]:
        return self._get("test_accounts", default=[])

    def get_account(self, username: str) -> dict[str, Any] | None:
        """Retourne le compte de test par son username."""
        for account in self.test_accounts:
            if account.get("username") == username:
                return account
        return None

    # ─── Accesseurs typés — Endpoints ────────────────────────

    @property
    def endpoints(self) -> dict[str, str]:
        return self._get("endpoints", default={})

    def get_endpoint(self, name: str) -> str:
        """Retourne le chemin d'un endpoint par son nom."""
        path = self.endpoints.get(name, "")
        return f"{self.target_base_url}{path}"

    # ─── Accesseurs typés — Par Module ───────────────────────

    @property
    def idor_config(self) -> dict[str, Any]:
        return self._get("idor", default={})

    @property
    def privesc_config(self) -> dict[str, Any]:
        return self._get("privesc", default={})

    @property
    def jwt_config(self) -> dict[str, Any]:
        return self._get("jwt", default={})

    @property
    def cors_config(self) -> dict[str, Any]:
        return self._get("cors", default={})

    @property
    def force_browser_config(self) -> dict[str, Any]:
        return self._get("force_browser", default={})

    @property
    def csrf_config(self) -> dict[str, Any]:
        return self._get("csrf", default={})

    # ─── Accesseurs typés — Output ───────────────────────────

    @property
    def reports_dir(self) -> Path:
        dir_name = self._get("output", "reports_dir", default="reports")
        path = Path(dir_name)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def verbose(self) -> bool:
        return bool(self._get("output", "verbose", default=True))

    def __repr__(self) -> str:
        return (
            f"EngineConfig("
            f"target='{self.target_base_url}', "
            f"timeout={self.http_timeout}s)"
        )


# ─── Instance globale (chargée une fois) ─────────────────────
_config_instance: EngineConfig | None = None


def get_config(config_path: Path | None = None) -> EngineConfig:
    """
    Retourne l'instance singleton de la configuration.

    Premier appel : charge le fichier config.yaml
    Appels suivants : retourne l'instance déjà chargée

    Usage:
        from core.config_loader import get_config
        cfg = get_config()
        print(cfg.target_base_url)
    """
    global _config_instance
    if _config_instance is None:
        _config_instance = EngineConfig(config_path)
    return _config_instance


def reload_config(config_path: Path | None = None) -> EngineConfig:
    """Force le rechargement de la config (utile pour les tests)."""
    global _config_instance
    _config_instance = EngineConfig(config_path)
    return _config_instance
