# ============================================================
# BAC-Lab Engine — HTTP Client Centralisé
# Fichier: engine/core/http_client.py
# Description: Fournit un client HTTP configuré et partagé
#              pour tous les modules. Gère : sessions,
#              authentification, retry, logging des requêtes.
# ============================================================

from __future__ import annotations

import time
from typing import Any

import httpx

from core.config_loader import EngineConfig, get_config
from core.logger import get_logger

log = get_logger(__name__)


class HTTPClient:
    """
    Client HTTP wrapper autour de httpx.
    Gère :
      - Headers communs (User-Agent, Content-Type)
      - Gestion de session (cookies, tokens JWT)
      - Retry automatique sur erreur réseau
      - Délai configurable entre les requêtes
      - Logging de chaque requête/réponse
      - Proxy (pour capturer avec Burp Suite si besoin)
    """

    def __init__(self, config: EngineConfig | None = None):
        self.config = config or get_config()
        self._session_token: str | None = None
        self._client = self._build_client()

    def _build_client(self) -> httpx.Client:
        """Construit le client httpx avec la configuration du lab."""

        # Configuration du proxy
        proxies = None
        if self.config.http_proxy:
            proxies = {
                "http://": self.config.http_proxy,
                "https://": self.config.http_proxy,
            }
            log.info(f"Proxy configuré: {self.config.http_proxy}")

        # Headers par défaut
        headers = {
            "User-Agent": self.config.http_user_agent,
            "Accept": "application/json, text/html, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive",
        }

        client = httpx.Client(
            base_url=self.config.target_base_url,
            headers=headers,
            timeout=httpx.Timeout(self.config.http_timeout),
            verify=self.config.http_verify_ssl,
            follow_redirects=True,
        )

        log.debug(f"HTTPClient construit — Base URL: {self.config.target_base_url}")
        return client

    # ─── Authentification ────────────────────────────────────

    def authenticate(self, username: str, password: str) -> str | None:
        """
        Authentifie un utilisateur sur la cible et stocke le token.

        Args:
            username: Nom d'utilisateur du compte de test
            password: Mot de passe

        Returns:
            Token JWT si succès, None si échec
        """
        login_endpoint = self.config.endpoints.get("login", "/api/auth/login")

        try:
            log.info(f"Authentification en cours — utilisateur: {username}")
            response = self.post(
                login_endpoint,
                json={"username": username, "password": password},
                authenticated=False   # Pas de token pour le login
            )

            if response.status_code == 200:
                data = response.json()
                token = data.get("token") or data.get("access_token")

                if token:
                    self._session_token = token
                    self._client.headers.update({"Authorization": f"Bearer {token}"})
                    log.info(f"Authentification réussie — {username} | Token obtenu")
                    return token
                else:
                    log.warning(f"Login 200 mais pas de token dans la réponse: {data}")
                    return None
            else:
                log.warning(
                    f"Échec authentification — {username} | "
                    f"Status: {response.status_code}"
                )
                return None

        except Exception as e:
            log.error(f"Erreur lors de l'authentification de {username}: {e}")
            return None

    def set_token(self, token: str) -> None:
        """Définit manuellement un token JWT (utile pour les tests JWT)."""
        self._session_token = token
        self._client.headers.update({"Authorization": f"Bearer {token}"})

    def clear_auth(self) -> None:
        """Supprime l'authentification courante."""
        self._session_token = None
        self._client.headers.pop("Authorization", None)

    # ─── Méthodes HTTP ───────────────────────────────────────

    def get(
        self,
        url: str,
        params: dict | None = None,
        headers: dict | None = None,
        authenticated: bool = True,
    ) -> httpx.Response:
        """
        Effectue une requête GET.

        Args:
            url: URL relative ou absolue
            params: Query parameters
            headers: Headers additionnels (surchargent les défauts)
            authenticated: Si False, retire le header Authorization

        Returns:
            Objet httpx.Response
        """
        return self._request(
            "GET", url,
            params=params,
            headers=headers,
            authenticated=authenticated
        )

    def post(
        self,
        url: str,
        json: dict | None = None,
        data: dict | None = None,
        headers: dict | None = None,
        authenticated: bool = True,
    ) -> httpx.Response:
        """Effectue une requête POST."""
        return self._request(
            "POST", url,
            json=json,
            data=data,
            headers=headers,
            authenticated=authenticated
        )

    def put(
        self,
        url: str,
        json: dict | None = None,
        headers: dict | None = None,
        authenticated: bool = True,
    ) -> httpx.Response:
        """Effectue une requête PUT."""
        return self._request(
            "PUT", url,
            json=json,
            headers=headers,
            authenticated=authenticated
        )

    def delete(
        self,
        url: str,
        headers: dict | None = None,
        authenticated: bool = True,
    ) -> httpx.Response:
        """Effectue une requête DELETE."""
        return self._request(
            "DELETE", url,
            headers=headers,
            authenticated=authenticated
        )

    def request_raw(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """Requête brute sans gestion automatique du token."""
        return self._request(method, url, headers=headers, authenticated=False, **kwargs)

    # ─── Méthode interne ─────────────────────────────────────

    def _request(
        self,
        method: str,
        url: str,
        authenticated: bool = True,
        headers: dict | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        """
        Méthode interne qui effectue la requête avec retry et logging.
        """
        # Headers temporaires (sans modifier le client global)
        req_headers = {}
        if not authenticated:
            req_headers["Authorization"] = ""  # Retire le token

        if headers:
            req_headers.update(headers)

        # Retry loop
        last_error: Exception | None = None
        for attempt in range(1, self.config.http_max_retries + 1):
            try:
                # Délai entre requêtes (respecter la cible)
                if attempt > 1:
                    time.sleep(self.config.http_delay * attempt)
                elif self.config.http_delay > 0:
                    time.sleep(self.config.http_delay)

                # Construire la requête
                request = self._client.build_request(
                    method,
                    url,
                    headers=req_headers if req_headers else None,
                    **kwargs
                )

                log.debug(f"→ {method} {url} (tentative {attempt}/{self.config.http_max_retries})")

                response = self._client.send(request)

                log.debug(
                    f"← {response.status_code} {method} {url} "
                    f"({len(response.content)} bytes)"
                )

                return response

            except httpx.TimeoutException as e:
                last_error = e
                log.warning(f"Timeout sur {method} {url} (tentative {attempt})")

            except httpx.NetworkError as e:
                last_error = e
                log.warning(f"Erreur réseau sur {method} {url}: {e}")

            except Exception as e:
                last_error = e
                log.error(f"Erreur inattendue sur {method} {url}: {e}")
                raise  # Erreur non-réseau → on ne retry pas

        # Toutes les tentatives ont échoué
        log.error(
            f"Échec après {self.config.http_max_retries} tentatives: "
            f"{method} {url} — {last_error}"
        )
        raise ConnectionError(
            f"Impossible de joindre {url} après "
            f"{self.config.http_max_retries} tentatives: {last_error}"
        )

    # ─── Utilitaires ─────────────────────────────────────────

    def is_reachable(self) -> bool:
        """Vérifie que la cible est joignable (health check)."""
        try:
            response = self._client.get("/", timeout=5)
            return response.status_code < 500
        except Exception:
            return False

    def close(self) -> None:
        """Ferme proprement la session HTTP."""
        self._client.close()
        log.debug("HTTPClient fermé")

    def __enter__(self) -> "HTTPClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    @property
    def current_token(self) -> str | None:
        return self._session_token

    def clone_unauthenticated(self) -> "HTTPClient":
        """
        Retourne un nouveau client sans authentification.
        Utile pour simuler des requêtes anonymes.
        """
        client = HTTPClient(self.config)
        client.clear_auth()
        return client

    def clone_with_token(self, token: str) -> "HTTPClient":
        """
        Retourne un nouveau client avec un token différent.
        Utile pour tester avec plusieurs rôles.
        """
        client = HTTPClient(self.config)
        client.set_token(token)
        return client
