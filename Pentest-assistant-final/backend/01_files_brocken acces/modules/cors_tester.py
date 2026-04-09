# ============================================================
# BAC-Lab Engine — Module 4 : CORS Tester
# Fichier: engine/modules/cors_tester.py
#
# VULNÉRABILITÉ CIBLÉE : CORS Misconfiguration
# CWE     : CWE-346 (Origin Validation Error)
# OWASP   : A01:2025 — Broken Access Control
#
# DESCRIPTION TECHNIQUE :
# Une mauvaise configuration CORS permet à un site malveillant
# de faire des requêtes cross-origin vers l'API en utilisant
# les cookies/tokens de la victime.
# ============================================================

from __future__ import annotations

from core.base_module import BaseModule
from core.http_client import HTTPClient
from core.result_models import ScanResult, Severity


class CORSTester(BaseModule):
    """
    Teste les misconfigurations CORS de l'application cible.

    Tests réalisés :
    1. Origin arbitraire accepté
    2. Wildcard (*) avec credentials
    3. Null origin accepté
    4. Reflexive origin (echo de l'origin)
    5. Endpoints sensibles avec CORS ouvert
    """

    NAME         = "cors_tester"
    DISPLAY_NAME = "CORS Tester"
    DESCRIPTION  = (
        "Détecte les misconfigurations CORS qui permettent à des "
        "origines non autorisées d'accéder aux ressources de l'API. "
        "CWE-346 | OWASP A01:2025"
    )

    def run(self) -> ScanResult:
        """Point d'entrée principal du module CORS."""
        self._start()

        if not self._check_target_reachable():
            self.result.status = "failed"
            return self._finish()

        try:
            user_token = self._authenticate_as("alice")

            self.log.info("ÉTAPE 1 — Test d'origines malveillantes")
            self._test_malicious_origins(user_token)

            self.log.info("ÉTAPE 2 — Test Null Origin")
            self._test_null_origin(user_token)

            self.log.info("ÉTAPE 3 — Test Reflexive Origin")
            self._test_reflexive_origin(user_token)

            self.log.info("ÉTAPE 4 — Test Wildcard + Credentials")
            self._test_wildcard_credentials(user_token)

        except Exception as e:
            self.log.error(f"Erreur dans CORS Tester: {e}", exc_info=True)
            self.result.add_error(str(e))

        return self._finish()

    def _test_malicious_origins(self, token: str | None) -> None:
        """Teste si des origines arbitraires sont acceptées."""
        cors_cfg   = self.config.cors_config
        origins    = cors_cfg.get("malicious_origins", ["https://evil.com"])
        endpoints  = cors_cfg.get("endpoints_to_test", ["/api/account/1"])

        for origin in origins:
            for endpoint in endpoints:
                try:
                    # Requête avec Origin malveillant
                    extra_headers = {
                        "Origin": origin,
                        "Access-Control-Request-Method": "GET",
                    }

                    client = HTTPClient(self.config)
                    if token:
                        client.set_token(token)

                    response = client.get(endpoint, headers=extra_headers)
                    self._count_request()

                    acao = response.headers.get("Access-Control-Allow-Origin", "")
                    acac = response.headers.get("Access-Control-Allow-Credentials", "false")

                    is_vulnerable = (
                        acao == origin
                        or acao == "*"
                    )

                    is_critical = is_vulnerable and acac.lower() == "true"

                    if is_critical:
                        self.add_finding(
                            title=f"CORS Critique: origin '{origin}' accepté avec credentials",
                            severity=Severity.CRITICAL,
                            description=(
                                f"L'API accepte les requêtes depuis '{origin}' ET "
                                f"autorise les credentials (cookies, tokens). "
                                f"Un attaquant peut héberger {origin} et effectuer "
                                f"des requêtes authentifiées à la place de la victime."
                            ),
                            endpoint=f"{self.target_url}{endpoint}",
                            method="GET",
                            evidence=(
                                f"Access-Control-Allow-Origin: {acao}\n"
                                f"Access-Control-Allow-Credentials: {acac}"
                            ),
                            remediation=(
                                "Définir une whitelist stricte des origines autorisées. "
                                "Ne jamais combiner ACAO: * avec Allow-Credentials: true. "
                                "Vérifier l'origine contre une liste: if (!allowedOrigins.includes(origin)) return;"
                            ),
                            cwe_id="CWE-346",
                            cvss_score=9.1,
                        )
                    elif is_vulnerable:
                        self.add_finding(
                            title=f"CORS: origin '{origin}' reflété sans restrictions",
                            severity=Severity.HIGH,
                            description=(
                                f"L'API accepte les requêtes cross-origin depuis '{origin}'. "
                                f"Sans credentials, l'impact est limité mais permet "
                                f"la lecture de données potentiellement sensibles."
                            ),
                            endpoint=f"{self.target_url}{endpoint}",
                            method="GET",
                            evidence=f"Access-Control-Allow-Origin: {acao}",
                            remediation=(
                                "Restreindre l'origin à votre domaine frontend uniquement."
                            ),
                            cwe_id="CWE-346",
                            cvss_score=6.5,
                        )

                    client.close()

                except Exception as e:
                    self.log.debug(f"Erreur CORS test {origin} → {endpoint}: {e}")

    def _test_null_origin(self, token: str | None) -> None:
        """Teste si l'origin 'null' est accepté (attaque via iframe sandbox)."""
        endpoint = "/api/account/1"
        client   = HTTPClient(self.config)
        if token:
            client.set_token(token)

        try:
            response = client.get(endpoint, headers={"Origin": "null"})
            self._count_request()

            acao = response.headers.get("Access-Control-Allow-Origin", "")
            if acao == "null":
                self.add_finding(
                    title="CORS: Null Origin accepté (attaque iframe sandbox)",
                    severity=Severity.HIGH,
                    description=(
                        "L'API accepte l'Origin 'null'. Ce vecteur est exploitable "
                        "via une iframe sandbox ou un fichier local. "
                        "Des pages sandbox peuvent obtenir une origine 'null' et "
                        "effectuer des requêtes cross-origin authentifiées."
                    ),
                    endpoint=f"{self.target_url}{endpoint}",
                    method="GET",
                    evidence=f"Access-Control-Allow-Origin: null",
                    remediation=(
                        "Ne jamais autoriser l'origin 'null'. "
                        "Bloquer explicitement: if (origin === 'null') reject();"
                    ),
                    cwe_id="CWE-346",
                    cvss_score=7.5,
                )
        except Exception as e:
            self.log.debug(f"Erreur null origin test: {e}")
        finally:
            client.close()

    def _test_reflexive_origin(self, token: str | None) -> None:
        """Teste si le serveur reflète n'importe quelle origin (miroir)."""
        test_origin = "https://this-is-definitely-not-allowed.xyz"
        endpoint    = "/api/account/1"
        client      = HTTPClient(self.config)
        if token:
            client.set_token(token)

        try:
            response = client.get(endpoint, headers={"Origin": test_origin})
            self._count_request()

            acao = response.headers.get("Access-Control-Allow-Origin", "")
            if acao == test_origin:
                self.add_finding(
                    title="CORS: Reflexive Origin — toute origin acceptée",
                    severity=Severity.CRITICAL,
                    description=(
                        "Le serveur reflète n'importe quelle valeur d'Origin dans "
                        "le header Access-Control-Allow-Origin. Cela revient à une "
                        "configuration wildcard mais en contournant la protection navigateur."
                    ),
                    endpoint=f"{self.target_url}{endpoint}",
                    method="GET",
                    evidence=f"Origin envoyé: {test_origin}\nACAO reçu: {acao}",
                    remediation=(
                        "Ne jamais copier l'origin du client dans la réponse. "
                        "Utiliser une whitelist statique des origines autorisées."
                    ),
                    cwe_id="CWE-346",
                    cvss_score=9.1,
                )
        except Exception as e:
            self.log.debug(f"Erreur reflexive origin test: {e}")
        finally:
            client.close()

    def _test_wildcard_credentials(self, token: str | None) -> None:
        """Vérifie la combinaison ACAO: * + Allow-Credentials: true."""
        endpoint = "/api/account/1"
        client   = HTTPClient(self.config)
        if token:
            client.set_token(token)

        try:
            response = client.get(endpoint, headers={"Origin": "https://random.com"})
            self._count_request()

            acao = response.headers.get("Access-Control-Allow-Origin", "")
            acac = response.headers.get("Access-Control-Allow-Credentials", "")

            if acao == "*" and acac.lower() == "true":
                self.add_finding(
                    title="CORS: Wildcard (*) + Allow-Credentials: true — invalide et dangereux",
                    severity=Severity.HIGH,
                    description=(
                        "La combinaison ACAO: * avec Allow-Credentials: true est "
                        "rejetée par les navigateurs modernes mais peut être exploitée "
                        "par des clients non-navigateur. Cette configuration est invalide "
                        "selon la RFC et indique une mauvaise compréhension de CORS."
                    ),
                    endpoint=f"{self.target_url}{endpoint}",
                    method="GET",
                    evidence=(
                        f"Access-Control-Allow-Origin: *\n"
                        f"Access-Control-Allow-Credentials: true"
                    ),
                    remediation=(
                        "Spécifier une origin précise au lieu de '*' quand "
                        "Allow-Credentials est true."
                    ),
                    cwe_id="CWE-346",
                    cvss_score=6.5,
                )
        except Exception as e:
            self.log.debug(f"Erreur wildcard test: {e}")
        finally:
            client.close()
