"""
audit_trail_checker.py — Vérification de la Piste d'Audit
CWE-778: Insufficient Logging
CWE-223: Omission of Security-relevant Information

Une piste d'audit (audit trail) est un enregistrement chronologique
de toutes les actions effectuées sur un système. Elle est essentielle
pour la conformité (RGPD, PCI-DSS, SOX, HIPAA) et l'investigation forensique.

Vecteurs testés :
  1. Existence d'un endpoint d'audit trail
  2. Completeness : toutes les actions critiques sont-elles tracées ?
  3. Intégrité : les logs peuvent-ils être modifiés ou supprimés ?
  4. Format : les entrées d'audit sont-elles structurées et complètes ?
  5. Rétention : les logs sont-ils conservés suffisamment longtemps ?
  6. Non-répudiation : chaque action est-elle liée à un utilisateur ?
  7. Honeytokens : l'application utilise-t-elle des pièges à attaquants ?
"""

from __future__ import annotations

import json
import time
from typing import Optional

from core.base_module import BaseModule
from core.http_client import HttpClient
from core.result_models import Finding, Severity


class AuditTrailChecker(BaseModule):

    NAME        = "audit_trail_checker"
    DESCRIPTION = "Vérifie la complétude et l'intégrité de la piste d'audit — CWE-778"
    CWE_ID      = "CWE-778"
    VERSION     = "1.0.0"

    _REMEDIATION_NO_AUDIT = (
        "Implémenter une table d'audit dans la base de données avec les colonnes : "
        "id, timestamp (UTC), user_id, action, resource_type, resource_id, "
        "old_value (JSON), new_value (JSON), ip_address, user_agent, result. "
        "Utiliser une table append-only (INSERT uniquement, pas d'UPDATE/DELETE). "
        "Référence : OWASP Logging Cheat Sheet, NIST SP 800-92."
    )

    _REMEDIATION_INTEGRITY = (
        "Protéger l'intégrité des logs : "
        "- Table de logs en append-only (supprimer les droits UPDATE/DELETE sur la table d'audit) "
        "- WORM storage pour les logs archivés "
        "- Hash chaîné (chaque entrée inclut le hash de l'entrée précédente) "
        "- Signature HMAC des entrées de log critiques "
        "Référence : NIST SP 800-92, OWASP Logging."
    )

    # Champs obligatoires dans une entrée d'audit de qualité
    _REQUIRED_AUDIT_FIELDS = {
        "timestamp":    "Date/heure de l'événement",
        "user_id":      "Identifiant de l'utilisateur",
        "action":       "Action effectuée",
        "resource":     "Ressource concernée",
        "ip_address":   "Adresse IP source",
        "result":       "Succès ou échec",
    }

    # Champs optionnels mais recommandés
    _OPTIONAL_AUDIT_FIELDS = {
        "user_agent":   "User-Agent du client",
        "session_id":   "ID de session",
        "request_id":   "ID de requête unique",
        "old_value":    "Valeur avant modification",
        "new_value":    "Valeur après modification",
        "correlation_id": "ID de corrélation",
    }

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        token = self._get_token()

        # ── Phase 1 : Existence du trail d'audit ─────────
        self.log.start(phase="audit_trail_existence")
        audit_data = self._check_audit_trail_exists(token)
        findings.extend(audit_data["findings"])

        # ── Phase 2 : Complétude des actions critiques ───
        self.log.start(phase="completeness_check")
        findings.extend(self._test_audit_completeness(token))

        # ── Phase 3 : Intégrité du trail d'audit ─────────
        self.log.start(phase="integrity_check")
        findings.extend(self._test_audit_integrity(token))

        # ── Phase 4 : Qualité des entrées d'audit ────────
        self.log.start(phase="audit_quality")
        if audit_data.get("entries"):
            findings.extend(self._check_audit_entry_quality(
                audit_data["entries"], audit_data.get("endpoint", "")
            ))

        # ── Phase 5 : Non-répudiation ─────────────────────
        self.log.start(phase="non_repudiation")
        findings.extend(self._test_non_repudiation(token))

        # ── Phase 6 : Rétention des logs ─────────────────
        self.log.start(phase="log_retention")
        findings.extend(self._test_log_retention(token))

        # ── Phase 7 : Honeytokens ────────────────────────
        self.log.start(phase="honeytokens")
        findings.extend(self._test_honeytokens())

        return findings

    def _get_token(self) -> Optional[str]:
        for cred in self.config.scan.default_credentials:
            t = self.login_user(cred["username"], cred["password"])
            if t:
                return t
        return None

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Existence du trail d'audit
    # ─────────────────────────────────────────────────────────

    def _check_audit_trail_exists(self, token: Optional[str]) -> dict:
        """
        Cherche un endpoint d'audit trail accessible et retourne les données.
        """
        result = {"findings": [], "entries": None, "endpoint": None}
        client = self.get_client(token=token)
        audit_endpoints = self.config.modules.audit_endpoints

        for endpoint in audit_endpoints:
            self.report_progress(0, len(audit_endpoints), f"Audit endpoint: {endpoint}")

            resp = client.get(endpoint)
            if resp is None:
                continue

            if resp.status_code == 200:
                try:
                    data = resp.json()
                    # Chercher une liste d'entrées
                    entries = None
                    if isinstance(data, list):
                        entries = data
                    elif isinstance(data, dict):
                        for key in ["data", "entries", "logs", "events", "items", "results"]:
                            if key in data and isinstance(data[key], list):
                                entries = data[key]
                                break

                    if entries is not None:
                        self.log.success("audit_trail_found",
                                         endpoint=endpoint, entries=len(entries))
                        result["entries"] = entries
                        result["endpoint"] = endpoint
                        return result

                except (json.JSONDecodeError, TypeError):
                    pass

            elif resp.status_code in (401, 403):
                # Le trail d'audit existe mais est protégé — c'est une bonne pratique
                self.log.success("audit_trail_protected", endpoint=endpoint)

        # Aucun trail d'audit trouvé
        result["findings"].append(Finding(
            module_name=self.NAME,
            severity=Severity.HIGH,
            title="Aucun trail d'audit accessible détecté",
            description=(
                f"Aucun des {len(audit_endpoints)} endpoints d'audit testés "
                f"n'a retourné de données de trail d'audit. "
                f"L'absence de trail d'audit rend impossible : "
                f"l'investigation forensique post-incident, la preuve légale, "
                f"la conformité RGPD/PCI-DSS/SOX, et la détection d'abus."
            ),
            endpoint="/api/audit (et variantes)",
            method="GET",
            evidence=(
                f"Endpoints testés: {audit_endpoints}\n"
                f"Aucun n'a retourné de données d'audit (200 avec contenu)"
            ),
            remediation=self._REMEDIATION_NO_AUDIT,
            cwe_id=self.CWE_ID,
            cvss_score=7.5,
            extra={"tested_endpoints": audit_endpoints}
        ))

        return result

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Complétude des actions critiques
    # ─────────────────────────────────────────────────────────

    def _test_audit_completeness(self, token: Optional[str]) -> list[Finding]:
        """
        Effectue des actions critiques et vérifie qu'elles apparaissent
        toutes dans le trail d'audit.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)
        critical_actions = self.config.modules.critical_actions_for_audit

        for i, action in enumerate(critical_actions):
            self.report_progress(i, len(critical_actions), f"Audit: {action['action']}")

            # Snapshot avant
            audit_before = self._get_latest_audit_entry(client)

            # Effectuer l'action
            if action["method"] == "POST":
                resp = client.post(action["endpoint"], json={"test": True})
            elif action["method"] == "DELETE":
                resp = client.delete(action["endpoint"])
            elif action["method"] == "PUT":
                resp = client.put(action["endpoint"], json={"role": "user"})
            else:
                resp = client.get(action["endpoint"])

            time.sleep(0.3)

            # Snapshot après
            audit_after = self._get_latest_audit_entry(client)

            # Vérifier si l'action est apparue dans le trail
            if resp and resp.status_code not in (404, 405):
                action_audited = self._action_in_audit(
                    audit_before, audit_after, action["action"]
                )

                if not action_audited:
                    severity = Severity.HIGH if action["action"] in (
                        "user_deleted", "role_changed", "config_changed", "transfer"
                    ) else Severity.MEDIUM

                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=severity,
                        title=f"Action critique '{action['action']}' non tracée dans l'audit trail",
                        description=(
                            f"L'action '{action['action']}' effectuée sur "
                            f"{action['endpoint']} (HTTP {resp.status_code if resp else 'N/A'}) "
                            f"n'apparaît pas dans le trail d'audit. "
                            f"Cette action devrait impérativement être tracée pour "
                            f"assurer la non-répudiation et la conformité."
                        ),
                        endpoint=action["endpoint"],
                        method=action["method"],
                        evidence=(
                            f"Action: {action['action']}\n"
                            f"Réponse: HTTP {resp.status_code if resp else 'N/A'}\n"
                            f"Entrée d'audit ajoutée: Non"
                        ),
                        remediation=(
                            f"Ajouter le logging de l'action '{action['action']}' "
                            f"dans le middleware/service approprié. "
                            + self._REMEDIATION_NO_AUDIT
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=7.5 if severity == Severity.HIGH else 5.3,
                        extra={"action": action["action"], "endpoint": action["endpoint"]}
                    ))

        return findings

    def _get_latest_audit_entry(self, client: HttpClient) -> Optional[dict]:
        """Récupère la dernière entrée du trail d'audit."""
        for endpoint in self.config.modules.audit_endpoints:
            resp = client.get(endpoint)
            if resp and resp.status_code == 200:
                try:
                    data = resp.json()
                    if isinstance(data, list) and data:
                        return data[-1]
                    elif isinstance(data, dict):
                        for key in ["data", "entries", "logs", "events"]:
                            if key in data and isinstance(data[key], list) and data[key]:
                                return data[key][-1]
                except (json.JSONDecodeError, TypeError):
                    pass
        return None

    def _action_in_audit(
        self, before: Optional[dict], after: Optional[dict], action_name: str
    ) -> bool:
        """Vérifie si une action est apparue entre deux snapshots d'audit."""
        if not after:
            return False
        after_str = json.dumps(after).lower()
        return any(kw in after_str for kw in [
            action_name.lower(),
            action_name.replace("_", " ").lower(),
            action_name.split("_")[0].lower(),
        ])

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Intégrité du trail d'audit
    # ─────────────────────────────────────────────────────────

    def _test_audit_integrity(self, token: Optional[str]) -> list[Finding]:
        """
        Teste si les entrées d'audit peuvent être modifiées ou supprimées.
        Les logs doivent être en append-only (non modifiables).
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)
        audit_endpoints = self.config.modules.audit_endpoints

        for endpoint in audit_endpoints:
            # Test 1 : Peut-on modifier une entrée d'audit ?
            resp_put = client.put(f"{endpoint}/1", json={
                "action": "TAMPERED",
                "user_id": "99",
                "timestamp": "2000-01-01T00:00:00Z",
            })

            if resp_put and resp_put.status_code in (200, 201):
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Trail d'audit modifiable — entrées peuvent être falsifiées via {endpoint}",
                    description=(
                        f"L'endpoint d'audit {endpoint} accepte des requêtes PUT "
                        f"(HTTP {resp_put.status_code}), permettant de modifier "
                        f"des entrées d'audit existantes. "
                        f"Un attaquant ou un utilisateur malveillant peut effacer "
                        f"ses traces en modifiant les entrées d'audit."
                    ),
                    endpoint=f"{endpoint}/1",
                    method="PUT",
                    evidence=(
                        f"PUT {endpoint}/1 avec payload falsifié → HTTP {resp_put.status_code}\n"
                        f"Réponse: {resp_put.text[:200]}"
                    ),
                    remediation=self._REMEDIATION_INTEGRITY,
                    cwe_id="CWE-345",
                    cvss_score=9.5,
                ))

            # Test 2 : Peut-on supprimer une entrée d'audit ?
            resp_del = client.delete(f"{endpoint}/1")
            if resp_del and resp_del.status_code in (200, 204):
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Entrées d'audit supprimables — intégrité compromise via {endpoint}",
                    description=(
                        f"L'endpoint d'audit {endpoint} accepte des requêtes DELETE "
                        f"(HTTP {resp_del.status_code}), permettant de supprimer "
                        f"des entrées d'audit. "
                        f"Cela permet à un attaquant de couvrir ses traces."
                    ),
                    endpoint=f"{endpoint}/1",
                    method="DELETE",
                    evidence=f"DELETE {endpoint}/1 → HTTP {resp_del.status_code}",
                    remediation=self._REMEDIATION_INTEGRITY,
                    cwe_id="CWE-345",
                    cvss_score=9.5,
                ))

            # Test 3 : Peut-on créer des fausses entrées d'audit ?
            resp_post = client.post(endpoint, json={
                "action":     "admin_login_success",
                "user_id":    "1",
                "timestamp":  "2010-01-01T00:00:00Z",
                "ip_address": "127.0.0.1",
                "fake_entry": True,
            })

            if resp_post and resp_post.status_code in (200, 201):
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title=f"Fausses entrées d'audit injectables via {endpoint}",
                    description=(
                        f"L'endpoint d'audit {endpoint} accepte des requêtes POST "
                        f"permettant d'injecter de fausses entrées. "
                        f"Un attaquant peut créer de faux alibis ou cacher ses actions "
                        f"dans un flot de fausses entrées légitimes."
                    ),
                    endpoint=endpoint,
                    method="POST",
                    evidence=f"POST fausse entrée → HTTP {resp_post.status_code}",
                    remediation=(
                        "Les entrées d'audit ne doivent être créées que par l'application elle-même. "
                        "L'endpoint d'audit doit être en lecture seule pour les utilisateurs."
                    ),
                    cwe_id="CWE-345",
                    cvss_score=7.5,
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : Qualité des entrées d'audit
    # ─────────────────────────────────────────────────────────

    def _check_audit_entry_quality(
        self, entries: list, endpoint: str
    ) -> list[Finding]:
        """
        Analyse les entrées d'audit pour vérifier qu'elles contiennent
        tous les champs nécessaires à une investigation forensique.
        """
        findings: list[Finding] = []

        if not entries:
            return findings

        # Analyser les 10 premières entrées
        sample = entries[:10]
        missing_required: dict[str, int] = {}
        missing_optional: dict[str, int] = {}

        for entry in sample:
            entry_str = json.dumps(entry).lower()

            for field, description in self._REQUIRED_AUDIT_FIELDS.items():
                if field not in entry_str:
                    missing_required[field] = missing_required.get(field, 0) + 1

            for field, description in self._OPTIONAL_AUDIT_FIELDS.items():
                if field not in entry_str:
                    missing_optional[field] = missing_optional.get(field, 0) + 1

        # Champs requis manquants dans >50% des entrées
        critical_missing = {
            f: cnt for f, cnt in missing_required.items()
            if cnt > len(sample) * 0.5
        }

        if critical_missing:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Champs requis manquants dans les entrées d'audit : {list(critical_missing.keys())}",
                description=(
                    f"Les entrées d'audit accessibles via {endpoint} manquent "
                    f"de champs essentiels : {critical_missing}. "
                    f"Ces champs sont indispensables pour une investigation forensique "
                    f"et la conformité réglementaire."
                ),
                endpoint=endpoint,
                method="GET",
                evidence=(
                    f"Champs requis manquants: {critical_missing}\n"
                    f"Exemple d'entrée: {json.dumps(sample[0])[:300] if sample else 'N/A'}"
                ),
                remediation=(
                    "Ajouter les champs manquants à chaque entrée d'audit. "
                    "Champs requis : " + ", ".join(self._REQUIRED_AUDIT_FIELDS.keys()) + ". "
                    + self._REMEDIATION_NO_AUDIT
                ),
                cwe_id="CWE-223",
                cvss_score=6.5,
                extra={"missing_fields": critical_missing}
            ))

        # Vérifier le format du timestamp (doit être ISO 8601)
        timestamp_issues = 0
        for entry in sample:
            ts = (entry.get("timestamp") or entry.get("created_at") or
                  entry.get("date") or entry.get("time"))
            if ts and not self._is_iso8601(str(ts)):
                timestamp_issues += 1

        if timestamp_issues > len(sample) * 0.5:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.MEDIUM,
                title="Format de timestamp non standard dans les entrées d'audit",
                description=(
                    f"{timestamp_issues}/{len(sample)} entrées d'audit utilisent "
                    f"un format de timestamp non standard (non ISO 8601). "
                    f"Cela complique la corrélation avec d'autres systèmes de log "
                    f"et l'analyse forensique."
                ),
                endpoint=endpoint,
                method="GET",
                evidence=f"Timestamps non ISO 8601 dans {timestamp_issues}/{len(sample)} entrées",
                remediation=(
                    "Utiliser le format ISO 8601 avec timezone UTC pour tous les timestamps : "
                    "YYYY-MM-DDTHH:MM:SS.mmmZ (ex: 2024-01-15T14:30:00.000Z)."
                ),
                cwe_id="CWE-223",
                cvss_score=3.1,
            ))

        return findings

    def _is_iso8601(self, ts: str) -> bool:
        """Vérifie si un timestamp ressemble à ISO 8601."""
        import re
        pattern = r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}'
        return bool(re.search(pattern, ts))

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Non-répudiation
    # ─────────────────────────────────────────────────────────

    def _test_non_repudiation(self, token: Optional[str]) -> list[Finding]:
        """
        Vérifie si toutes les actions sont liées à un utilisateur identifié.
        La non-répudiation est fondamentale pour la conformité légale.
        """
        findings: list[Finding] = []
        client_unauth = self.get_client()  # Sans auth
        client_auth   = self.get_client(token=token)

        # Actions effectuées sans authentification
        unauth_endpoints = [
            ("/api/auth/login",  "POST", {"username": "nonexistent", "password": "wrong"}),
            ("/api/search",      "GET",  None),
            ("/api/products",    "GET",  None),
        ]

        for endpoint, method, body in unauth_endpoints:
            if method == "POST":
                resp = client_unauth.post(endpoint, json=body)
            else:
                resp = client_unauth.get(endpoint)

            if resp is None:
                continue

            # Vérifier si des actions non authentifiées sont traçables
            # (on ne peut pas vérifier directement sans accès aux logs,
            #  mais on cherche des indices dans la réponse)
            time.sleep(0.2)

        # Vérifier via l'audit trail si les actions anonymes sont tracées
        audit_resp = client_auth.get(self.config.modules.audit_endpoints[0])
        if audit_resp and audit_resp.status_code == 200:
            try:
                data = audit_resp.json()
                data_str = json.dumps(data).lower()

                # Chercher des entrées sans user_id (anonymous)
                has_anonymous = "anonymous" in data_str or "null" in data_str or "none" in data_str

                if not has_anonymous:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.MEDIUM,
                        title="Actions anonymes potentiellement non tracées dans l'audit trail",
                        description=(
                            "L'audit trail ne semble pas contenir d'entrées pour les actions "
                            "effectuées par des utilisateurs non authentifiés. "
                            "Les tentatives de connexion échouées, les scans d'endpoints, "
                            "et les accès publics doivent être loggés avec l'IP source "
                            "même en l'absence d'identifiant utilisateur."
                        ),
                        endpoint=self.config.modules.audit_endpoints[0],
                        method="GET",
                        evidence="Aucune entrée 'anonymous/null user_id' trouvée dans l'audit trail",
                        remediation=(
                            "Tracer toutes les actions, même anonymes, avec l'IP source et le User-Agent. "
                            "Utiliser 'anonymous' ou 'system' comme user_id pour les actions non authentifiées."
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=4.3,
                    ))
            except (json.JSONDecodeError, TypeError):
                pass

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 6 : Rétention des logs
    # ─────────────────────────────────────────────────────────

    def _test_log_retention(self, token: Optional[str]) -> list[Finding]:
        """
        Vérifie si les logs sont conservés suffisamment longtemps.
        La réglementation impose souvent 90 jours minimum (PCI-DSS = 1 an).
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        for endpoint in self.config.modules.audit_endpoints:
            resp = client.get(endpoint, params={"from": "2020-01-01", "to": "2020-12-31"})

            if resp is None or resp.status_code != 200:
                continue

            try:
                data = resp.json()
                # Si aucune donnée pour 2020 (4 ans ago) → rétention peut être courte
                if isinstance(data, list) and len(data) == 0:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.MEDIUM,
                        title="Rétention des logs potentiellement insuffisante (< 4 ans)",
                        description=(
                            f"Une requête pour les logs de 2020 sur {endpoint} "
                            f"ne retourne aucun résultat. "
                            f"La rétention peut être inférieure aux exigences réglementaires : "
                            f"PCI-DSS exige 1 an, SOX exige 7 ans, RGPD recommande de ne "
                            f"pas conserver plus que nécessaire (proportionnalité)."
                        ),
                        endpoint=endpoint,
                        method="GET",
                        evidence=f"GET {endpoint}?from=2020-01-01 → 0 résultats",
                        remediation=(
                            "Définir et documenter la politique de rétention des logs. "
                            "Archiver les logs sur stockage froid (S3 Glacier, Azure Archive). "
                            "PCI-DSS : conserver 12 mois, 3 mois immédiatement disponibles. "
                            "RGPD : conserver selon la base légale et supprimer ensuite."
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=4.3,
                        extra={"tested_period": "2020", "results_count": 0}
                    ))
            except (json.JSONDecodeError, TypeError):
                pass

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 7 : Honeytokens
    # ─────────────────────────────────────────────────────────

    def _test_honeytokens(self) -> list[Finding]:
        """
        Vérifie si l'application utilise des honeytokens (pièges à attaquants).
        Un honeytoken est une ressource factice qui génère une alerte dès qu'on y accède.
        Si l'accès n'est pas loggé → problème de détection.
        """
        findings: list[Finding] = []
        client = self.get_client()
        honeytoken_endpoints = self.config.modules.honeytoken_endpoints

        honeytoken_accessed = []

        for endpoint in honeytoken_endpoints:
            resp = client.get(endpoint)
            if resp and resp.status_code == 200:
                honeytoken_accessed.append(endpoint)

        if not honeytoken_accessed:
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.INFO,
                title="Aucun honeytoken détecté dans l'application",
                description=(
                    "L'application ne semble pas avoir de honeytokens (pièges à attaquants). "
                    "Les honeytokens sont des ressources factices dont l'accès déclenche "
                    "une alerte immédiate. Ils permettent de détecter les attaquants "
                    "avec un taux de faux positifs quasi nul (OWASP recommandation)."
                ),
                endpoint="/api/admin/secret (et variantes)",
                method="GET",
                evidence=(
                    f"Endpoints de honeytokens testés: {honeytoken_endpoints}\n"
                    f"Aucun honeytoken accessible trouvé"
                ),
                remediation=(
                    "Implémenter des honeytokens dans l'application : "
                    "- Créer des comptes admin factices dans la BDD "
                    "- Créer des endpoints factices (/api/internal/secret) "
                    "- Déclencher une alerte haute priorité dès qu'un honeytoken est accédé "
                    "Référence : OWASP A09:2025 Recommendation — Honeytokens."
                ),
                cwe_id=self.CWE_ID,
                cvss_score=0.0,
                extra={"honeytokens_found": 0}
            ))
        else:
            # Des honeytokens existent — mais sont-ils loggés ?
            findings.append(Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Honeytokens accessibles mais non protégés : {honeytoken_accessed}",
                description=(
                    f"Des endpoints de honeytokens sont accessibles et retournent du contenu : "
                    f"{honeytoken_accessed}. "
                    f"Soit ce sont de vrais endpoints non sécurisés, "
                    f"soit ce sont des honeytokens mal configurés (ils ne devraient pas "
                    f"retourner de données réelles, juste déclencher une alerte)."
                ),
                endpoint=honeytoken_accessed[0],
                method="GET",
                evidence=f"Honeytokens accessibles: {honeytoken_accessed}",
                remediation=(
                    "Un honeytoken doit : "
                    "1. Sembler légitime (avoir un nom attractif) "
                    "2. Déclencher une alerte immédiate dès l'accès "
                    "3. Retourner une réponse plausible mais factice "
                    "4. Ne jamais contenir de vraies données sensibles."
                ),
                cwe_id=self.CWE_ID,
                cvss_score=7.5,
                extra={"accessible_honeytokens": honeytoken_accessed}
            ))

        return findings
