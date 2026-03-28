# ============================================================
# BAC-Lab Engine — Module 1 : IDOR Scanner
# Fichier: engine/modules/idor_scanner.py
#
# VULNÉRABILITÉ CIBLÉE : Insecure Direct Object Reference (IDOR)
# CWE     : CWE-639 (Authorization Bypass Through User-Controlled Key)
# OWASP   : A01:2025 — Broken Access Control
#
# DESCRIPTION TECHNIQUE :
# L'IDOR se produit quand une application utilise des identifiants
# prévisibles (ID numériques, UUIDs) dans les URLs ou paramètres
# sans vérifier que l'utilisateur est propriétaire de la ressource.
#
# EXEMPLE CONCRET SUR VULNBANK :
#   Alice (id=1) est authentifiée.
#   Elle accède à GET /api/account/2 (compte de Bob)
#   → L'application retourne les données de Bob sans erreur.
#   → C'est un IDOR : Alice peut lire les comptes de tous les users.
# ============================================================

from __future__ import annotations

import time
from typing import Any

from core.base_module import BaseModule
from core.http_client import HTTPClient
from core.result_models import ScanResult, Severity


class IDORScanner(BaseModule):
    """
    Scanne les endpoints de l'application cible pour détecter
    les vulnérabilités IDOR (Insecure Direct Object Reference).

    Stratégie de test :
    1. S'authentifier en tant qu'Alice (utilisateur normal, id=1)
    2. Tenter d'accéder aux ressources appartenant à d'autres IDs
    3. Si accès accordé → IDOR confirmé
    4. Tester aussi sans authentification → IDOR + accès anonyme
    """

    NAME         = "idor_scanner"
    DISPLAY_NAME = "IDOR Scanner"
    DESCRIPTION  = (
        "Détecte les vulnérabilités IDOR (Insecure Direct Object Reference) "
        "en testant l'accès à des ressources appartenant à d'autres utilisateurs. "
        "CWE-639 | OWASP A01:2025"
    )

    def run(self) -> ScanResult:
        """Point d'entrée principal du module IDOR."""
        self._start()

        # Vérification préalable
        if not self._check_target_reachable():
            self.result.status = "failed"
            self.result.add_error("Cible inaccessible")
            return self._finish()

        try:
            # ÉTAPE 1 : Obtenir les tokens de chaque compte de test
            self.log.info("ÉTAPE 1 — Authentification des comptes de test")
            tokens = self._authenticate_all_accounts()

            if not tokens:
                self.result.add_error("Aucun compte de test n'a pu s'authentifier")
                self.result.status = "failed"
                return self._finish()

            # ÉTAPE 2 : Tester les endpoints avec accès croisé
            self.log.info("ÉTAPE 2 — Test d'accès croisé (IDOR horizontal)")
            self._test_horizontal_idor(tokens)

            # ÉTAPE 3 : Tester l'accès non authentifié
            self.log.info("ÉTAPE 3 — Test d'accès non authentifié")
            self._test_unauthenticated_access()

            # ÉTAPE 4 : Tester les paramètres de requête
            self.log.info("ÉTAPE 4 — Test IDOR via query parameters")
            self._test_query_parameter_idor(tokens)

        except Exception as e:
            self.log.error(f"Erreur inattendue dans IDOR Scanner: {e}", exc_info=True)
            self.result.add_error(str(e))

        return self._finish()

    # ─── ÉTAPE 1 : Authentification ──────────────────────────

    def _authenticate_all_accounts(self) -> dict[str, str]:
        """
        Authentifie tous les comptes de test et retourne leurs tokens.

        Returns:
            Dict {username: token}
        """
        tokens: dict[str, str] = {}
        accounts = self.config.test_accounts

        for account in accounts:
            username = account.get("username", "")
            password = account.get("password", "")

            if not username or not password:
                continue

            # Créer un client temporaire pour ce compte
            temp_client = HTTPClient(self.config)
            token = temp_client.authenticate(username, password)
            temp_client.close()
            self._count_request()

            if token:
                tokens[username] = token
                self.log.info(f"  ✓ Authentifié: {username} (id={account.get('id')})")
            else:
                self.log.warning(f"  ✗ Échec: {username}")

        self.log.info(f"  → {len(tokens)}/{len(accounts)} comptes authentifiés")
        return tokens

    # ─── ÉTAPE 2 : IDOR Horizontal ───────────────────────────

    def _test_horizontal_idor(self, tokens: dict[str, str]) -> None:
        """
        Test principal : un utilisateur tente d'accéder aux ressources
        d'un autre utilisateur (même niveau de privilège).

        Exemple : Alice (id=1) accède à /api/account/2 (Bob)
        """
        idor_cfg = self.config.idor_config
        endpoints_templates = idor_cfg.get("endpoints_to_test", [
            "/api/account/{id}",
            "/api/user/{id}/profile",
        ])

        id_start = idor_cfg.get("id_range_start", 1)
        id_end   = idor_cfg.get("id_range_end", 10)

        # Obtenir les IDs des comptes de test connus
        known_accounts = {
            acc["username"]: acc["id"]
            for acc in self.config.test_accounts
            if "id" in acc
        }

        for username, token in tokens.items():
            own_id = known_accounts.get(username, -1)
            user_client = HTTPClient(self.config)
            user_client.set_token(token)

            self.log.info(f"  Test IDOR avec compte: {username} (ID propre: {own_id})")

            for id_to_test in range(id_start, id_end + 1):
                # Ignorer son propre ID (pas un IDOR)
                if id_to_test == own_id:
                    continue

                for endpoint_template in endpoints_templates:
                    endpoint = endpoint_template.replace("{id}", str(id_to_test))

                    try:
                        response = user_client.get(endpoint)
                        self._count_request()

                        is_idor = self._evaluate_idor_response(
                            response,
                            requester_id=own_id,
                            target_id=id_to_test,
                        )

                        if is_idor:
                            self.add_finding(
                                title=f"IDOR: {username} accède à la ressource #{id_to_test}",
                                severity=Severity.HIGH,
                                description=(
                                    f"L'utilisateur '{username}' (id={own_id}) peut accéder "
                                    f"aux données de la ressource id={id_to_test} sans autorisation. "
                                    f"L'application ne vérifie pas la propriété de la ressource demandée."
                                ),
                                endpoint=f"{self.target_url}{endpoint}",
                                method="GET",
                                parameter="id",
                                evidence=(
                                    f"HTTP {response.status_code} — "
                                    f"Réponse: {response.text[:300]}"
                                ),
                                remediation=(
                                    "Vérifier côté serveur que l'utilisateur authentifié est "
                                    "propriétaire de la ressource demandée. Ne jamais se fier "
                                    "uniquement à l'ID passé par le client. "
                                    "Implémenter un contrôle: if (resource.owner_id != current_user.id) → 403"
                                ),
                                cwe_id="CWE-639",
                                cvss_score=6.5,
                                request_sample=(
                                    f"GET {endpoint} HTTP/1.1\n"
                                    f"Host: {self.target_url.replace('http://', '')}\n"
                                    f"Authorization: Bearer {token[:20]}...\n"
                                ),
                                response_sample=response.text[:500],
                            )

                    except Exception as e:
                        self.log.debug(f"Erreur sur {endpoint} avec ID {id_to_test}: {e}")
                        self.result.add_error(f"Erreur test {endpoint}: {e}")

            user_client.close()

    def _evaluate_idor_response(
        self,
        response: Any,
        requester_id: int,
        target_id: int,
    ) -> bool:
        """
        Détermine si une réponse HTTP indique un IDOR.

        Un IDOR est confirmé si :
        - Status 200 (OK) sur une ressource appartenant à un autre
        - Le corps contient des données qui ne semblent pas vides
        - Ce n'est pas juste une réponse générique

        Args:
            response: Réponse httpx
            requester_id: ID de l'utilisateur qui fait la requête
            target_id: ID de la ressource demandée

        Returns:
            True si IDOR détecté
        """
        # Statuts qui indiquent clairement un accès autorisé
        success_statuses = {200, 201}

        if response.status_code not in success_statuses:
            return False

        # Vérifier que la réponse contient du contenu
        if not response.text or len(response.text) < 10:
            return False

        # Essayer de parser le JSON pour vérifier que c'est des données réelles
        try:
            data = response.json()
            # Si la réponse est un objet non vide, c'est un IDOR
            if isinstance(data, dict) and len(data) > 0:
                return True
            if isinstance(data, list) and len(data) > 0:
                return True
        except Exception:
            # Pas du JSON, mais contenu non vide = potentiellement IDOR
            if len(response.text) > 50:
                return True

        return False

    # ─── ÉTAPE 3 : Accès non authentifié ─────────────────────

    def _test_unauthenticated_access(self) -> None:
        """
        Teste l'accès aux endpoints sans aucune authentification.
        Si accessible sans token → vulnérabilité encore plus grave.
        """
        idor_cfg = self.config.idor_config
        endpoints_templates = idor_cfg.get("endpoints_to_test", ["/api/account/{id}"])

        anon_client = self.client.clone_unauthenticated()

        for endpoint_template in endpoints_templates:
            for test_id in [1, 2, 3]:
                endpoint = endpoint_template.replace("{id}", str(test_id))

                try:
                    response = anon_client.get(endpoint, authenticated=False)
                    self._count_request()

                    if response.status_code == 200 and response.text:
                        self.add_finding(
                            title=f"Accès non authentifié à la ressource #{test_id}",
                            severity=Severity.CRITICAL,
                            description=(
                                f"L'endpoint {endpoint} retourne des données sensibles "
                                f"sans aucune authentification. N'importe qui peut accéder "
                                f"aux données des utilisateurs sans se connecter."
                            ),
                            endpoint=f"{self.target_url}{endpoint}",
                            method="GET",
                            evidence=(
                                f"HTTP {response.status_code} sans token — "
                                f"Réponse: {response.text[:300]}"
                            ),
                            remediation=(
                                "Implémenter un middleware d'authentification sur tous "
                                "les endpoints protégés. Retourner 401 si aucun token valide. "
                                "Ne jamais exposer des données sans vérification d'identité."
                            ),
                            cwe_id="CWE-306",
                            cvss_score=9.1,
                            request_sample=(
                                f"GET {endpoint} HTTP/1.1\n"
                                f"Host: {self.target_url.replace('http://', '')}\n"
                                f"# Aucun header Authorization\n"
                            ),
                            response_sample=response.text[:500],
                        )

                except Exception as e:
                    self.log.debug(f"Erreur test non-auth sur {endpoint}: {e}")

        anon_client.close()

    # ─── ÉTAPE 4 : IDOR via Query Parameters ─────────────────

    def _test_query_parameter_idor(self, tokens: dict[str, str]) -> None:
        """
        Teste l'IDOR via les query parameters (ex: ?user_id=2).
        Certaines APIs acceptent l'ID via le query string plutôt que le path.
        """
        idor_cfg = self.config.idor_config
        id_params = idor_cfg.get("id_parameters", ["id", "user_id", "uid"])

        if not tokens:
            return

        # Utiliser le premier compte disponible
        username = list(tokens.keys())[0]
        token    = tokens[username]
        own_id   = next(
            (a["id"] for a in self.config.test_accounts if a.get("username") == username),
            1
        )

        test_client = HTTPClient(self.config)
        test_client.set_token(token)

        # Endpoints qui pourraient accepter un ID en query param
        endpoints = ["/api/account", "/api/user/profile", "/api/invoice"]

        for endpoint in endpoints:
            for param_name in id_params:
                for target_id in [1, 2, 3]:
                    if target_id == own_id:
                        continue

                    try:
                        response = test_client.get(
                            endpoint,
                            params={param_name: str(target_id)}
                        )
                        self._count_request()

                        if response.status_code == 200 and response.text and len(response.text) > 20:
                            self.add_finding(
                                title=f"IDOR via query param: ?{param_name}={target_id}",
                                severity=Severity.HIGH,
                                description=(
                                    f"L'endpoint {endpoint} accepte un paramètre "
                                    f"'{param_name}' dans la query string et retourne les données "
                                    f"de l'utilisateur {target_id} sans vérification de propriété."
                                ),
                                endpoint=f"{self.target_url}{endpoint}?{param_name}={target_id}",
                                method="GET",
                                parameter=param_name,
                                payload_used=f"?{param_name}={target_id}",
                                evidence=f"HTTP 200 — {response.text[:200]}",
                                remediation=(
                                    "Ne pas utiliser les IDs fournis par le client. "
                                    "Extraire l'ID de l'utilisateur depuis le token JWT côté serveur. "
                                    "Utiliser: const userId = req.user.id (depuis le token décodé)"
                                ),
                                cwe_id="CWE-639",
                                cvss_score=6.5,
                            )

                    except Exception as e:
                        self.log.debug(f"Erreur {endpoint}?{param_name}={target_id}: {e}")

        test_client.close()
