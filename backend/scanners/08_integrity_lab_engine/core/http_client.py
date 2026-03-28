"""
http_client.py — Client HTTP centralisé pour les modules d'attaque
Gère les sessions, l'authentification, les retries et le logging des requêtes.
"""

from __future__ import annotations

import time
import urllib3
from typing import Optional, Any
from contextlib import contextmanager

import requests
from requests import Response, Session
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from core.config_loader import EngineConfig
from core.logger import get_logger

# Désactiver les warnings SSL (lab avec certs auto-signés)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

log = get_logger(__name__)


# ─────────────────────────────────────────────
# SESSION FACTORY
# ─────────────────────────────────────────────

def create_session(config: EngineConfig, token: Optional[str] = None) -> Session:
    """
    Crée une session requests configurée avec :
    - Retry automatique (3 tentatives, backoff exponentiel)
    - Headers communs (User-Agent, Content-Type)
    - Token JWT si fourni
    - SSL verify désactivé pour le lab

    Args:
        config: Configuration de l'engine
        token:  JWT token pour les requêtes authentifiées

    Returns:
        Session requests configurée
    """
    session = Session()

    # Retry strategy — ne pas retry sur les 4xx (pas des erreurs réseau)
    retry_strategy = Retry(
        total=config.target.max_retries,
        backoff_factor=0.5,
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    # Headers par défaut
    session.headers.update({
        "User-Agent":   config.scan.user_agent,
        "Content-Type": "application/json",
        "Accept":       "application/json",
    })

    if token:
        session.headers["Authorization"] = f"Bearer {token}"

    session.verify = config.target.verify_ssl

    return session


# ─────────────────────────────────────────────
# AUTHENTICATOR
# ─────────────────────────────────────────────

class Authenticator:
    """
    Gère l'authentification contre l'application cible.
    Supporte login par credentials + récupération du JWT.
    """

    def __init__(self, config: EngineConfig):
        self.config = config
        self._session = create_session(config)
        self._tokens: dict[str, str] = {}   # username → token

    def login(self, username: str, password: str) -> Optional[str]:
        """
        Tente de s'authentifier et retourne le JWT token.

        Returns:
            str: token JWT si succès, None sinon
        """
        if username in self._tokens:
            return self._tokens[username]

        url = f"{self.config.target.base_url}/api/auth/login"
        try:
            resp = self._session.post(
                url,
                json={"username": username, "password": password},
                timeout=self.config.target.timeout,
            )

            if resp.status_code == 200:
                data = resp.json()
                # Chercher le token dans la réponse (différentes clés possibles)
                token = (
                    data.get("token") or
                    data.get("access_token") or
                    data.get("accessToken") or
                    data.get("jwt")
                )
                if token:
                    self._tokens[username] = token
                    log.debug("auth_success", username=username)
                    return token
                else:
                    log.warning("auth_no_token", username=username, keys=list(data.keys()))
            else:
                log.warning("auth_failed", username=username, status=resp.status_code)

        except requests.RequestException as e:
            log.error("auth_request_error", username=username, error=str(e))

        return None

    def login_all(self) -> dict[str, Optional[str]]:
        """
        Authentifie tous les utilisateurs définis dans la config.

        Returns:
            dict: {username: token}
        """
        results = {}
        for cred in self.config.scan.default_credentials:
            username = cred["username"]
            password = cred["password"]
            token = self.login(username, password)
            results[username] = token
        return results

    def get_authenticated_session(self, username: str, password: str) -> Optional[Session]:
        """Retourne une session pré-authentifiée pour un utilisateur."""
        token = self.login(username, password)
        if token:
            return create_session(self.config, token=token)
        return None


# ─────────────────────────────────────────────
# HTTP CLIENT WRAPPER
# ─────────────────────────────────────────────

class HttpClient:
    """
    Wrapper autour de requests.Session avec :
    - Logging automatique de chaque requête
    - Gestion centralisée des erreurs
    - Rate limiting (délai entre requêtes)
    - Capture des paires requête/réponse pour les findings
    """

    def __init__(self, config: EngineConfig, token: Optional[str] = None):
        self.config  = config
        self.session = create_session(config, token=token)
        self._request_count = 0

    def _rate_limit(self) -> None:
        """Applique le délai entre requêtes."""
        if self.config.scan.delay_between_requests > 0:
            time.sleep(self.config.scan.delay_between_requests)

    def _log_request(self, method: str, url: str, status: int, duration_ms: int) -> None:
        log.debug(
            "http_request",
            method=method,
            url=url,
            status=status,
            duration_ms=duration_ms,
            count=self._request_count,
        )

    def request(
        self,
        method:  str,
        path:    str,
        *,
        headers: Optional[dict] = None,
        params:  Optional[dict] = None,
        json:    Optional[Any]  = None,
        data:    Optional[Any]  = None,
        extra_headers: Optional[dict] = None,
        timeout: Optional[int]  = None,
    ) -> Optional[Response]:
        """
        Effectue une requête HTTP avec logging et gestion d'erreurs.

        Args:
            method:        Méthode HTTP
            path:          Chemin relatif (ex: /api/account/1) ou URL absolue
            headers:       Headers supplémentaires
            params:        Query parameters
            json:          Body JSON
            data:          Body form-data
            extra_headers: Headers additionnels (ex: pour tester Origin)
            timeout:       Timeout en secondes

        Returns:
            Response ou None si erreur
        """
        # Construire l'URL complète
        if path.startswith("http://") or path.startswith("https://"):
            url = path
        else:
            url = f"{self.config.target.base_url}{path}"

        # Fusionner les headers
        req_headers = {}
        if headers:
            req_headers.update(headers)
        if extra_headers:
            req_headers.update(extra_headers)

        self._rate_limit()
        self._request_count += 1
        start = time.perf_counter()

        try:
            resp = self.session.request(
                method=method.upper(),
                url=url,
                headers=req_headers if req_headers else None,
                params=params,
                json=json,
                data=data,
                timeout=timeout or self.config.target.timeout,
            )
            duration_ms = int((time.perf_counter() - start) * 1000)
            self._log_request(method, url, resp.status_code, duration_ms)
            return resp

        except requests.Timeout:
            log.warning("request_timeout", method=method, url=url)
        except requests.ConnectionError:
            log.error("request_connection_error", method=method, url=url)
        except requests.RequestException as e:
            log.error("request_error", method=method, url=url, error=str(e))

        return None

    def get(self, path: str, **kwargs) -> Optional[Response]:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs) -> Optional[Response]:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs) -> Optional[Response]:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs) -> Optional[Response]:
        return self.request("DELETE", path, **kwargs)

    def format_request(self, method: str, url: str, headers: dict, body: Any = None) -> str:
        """Formate une requête HTTP pour l'inclure dans un finding."""
        lines = [f"{method} {url} HTTP/1.1"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        if body:
            lines.append("")
            lines.append(str(body))
        return "\n".join(lines)

    def format_response(self, resp: Response) -> str:
        """Formate une réponse HTTP pour l'inclure dans un finding."""
        lines = [f"HTTP {resp.status_code}"]
        for k, v in resp.headers.items():
            lines.append(f"{k}: {v}")
        lines.append("")
        try:
            # JSON pretty
            import json
            body = json.dumps(resp.json(), indent=2)[:2000]  # Limiter à 2000 chars
        except Exception:
            body = resp.text[:2000]
        lines.append(body)
        return "\n".join(lines)

    @property
    def total_requests(self) -> int:
        return self._request_count

    def set_token(self, token: str) -> None:
        """Met à jour le token JWT de la session."""
        self.session.headers["Authorization"] = f"Bearer {token}"

    def clear_auth(self) -> None:
        """Supprime l'authentification de la session."""
        self.session.headers.pop("Authorization", None)


# ─────────────────────────────────────────────
# CONTEXT MANAGER
# ─────────────────────────────────────────────

@contextmanager
def get_client(config: EngineConfig, token: Optional[str] = None):
    """
    Context manager pour utiliser HttpClient proprement.

    Usage:
        with get_client(config, token=token) as client:
            resp = client.get("/api/users")
    """
    client = HttpClient(config, token=token)
    try:
        yield client
    finally:
        client.session.close()
        log.debug("session_closed", total_requests=client.total_requests)
