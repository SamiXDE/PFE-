"""
deserial_scanner.py — Détection de la Désérialisation Non Sécurisée
CWE-502: Deserialization of Untrusted Data

Vecteurs testés :
  1. Cookies base64 contenant des objets sérialisés (Python Pickle, PHP, Java)
  2. Endpoints acceptant du JSON avec des patterns de désérialisation dangereux
  3. Paramètres POST contenant des objets sérialisés
  4. Headers X-* avec données sérialisées
  5. Détection de la signature "rO0" (Java base64), "O:" (PHP), pickletools (Python)
  6. Prototype pollution via JSON malformé (__proto__, constructor)
  7. Réponse différentielle (timing / contenu) pour détecter l'exécution
"""

from __future__ import annotations

import base64
import hashlib
import json
import pickle
import struct
import time
from typing import Optional, Any

from core.base_module import BaseModule
from core.http_client import HttpClient
from core.result_models import Finding, Severity


class DeserialScanner(BaseModule):

    NAME        = "deserial_scanner"
    DESCRIPTION = "Détecte la désérialisation non sécurisée — CWE-502"
    CWE_ID      = "CWE-502"
    VERSION     = "1.0.0"

    _REMEDIATION = (
        "Ne jamais désérialiser des données provenant de sources non fiables. "
        "Utiliser des formats de données sûrs (JSON, XML validé) plutôt que pickle/Java/PHP native. "
        "Implémenter une vérification d'intégrité (HMAC) avant toute désérialisation. "
        "Utiliser allowlists de classes si la désérialisation est indispensable. "
        "Exécuter le désérialiseur dans un environnement sandbox. "
        "Référence : OWASP Deserialization Cheat Sheet, CWE-502."
    )

    # ─── Signatures de formats sérialisés ────────────────────
    # Java serialized object : bytes magiques AC ED 00 05
    JAVA_MAGIC_B64     = base64.b64encode(b'\xac\xed\x00\x05').decode()[:4]  # "rO0A"
    # PHP serialize : O: (object), a: (array), s: (string)
    PHP_PATTERNS       = ["O:", "a:", "s:", "O;", "C:"]
    # Python pickle protocol markers
    PICKLE_OPCODES     = [b'\x80\x02', b'\x80\x03', b'\x80\x04', b'\x80\x05', b'(dp']

    # ─── Payloads de canary (inoffensifs, juste pour détecter) ─
    # On n'envoie PAS de RCE payloads — uniquement des marqueurs détectables
    _CANARY_VALUE  = "INTEGRITY_LAB_CANARY_12345"
    _CANARY_MARKER = "integrity_lab_deserial_test"

    def run(self) -> list[Finding]:
        findings: list[Finding] = []

        # Auth
        token = self._get_token()

        # ── Phase 1 : Détection des cookies sérialisés ───────
        self.log.start(phase="cookie_serialization_detection")
        findings.extend(self._detect_serialized_cookies(token))

        # ── Phase 2 : Endpoints acceptant des objets ─────────
        self.log.start(phase="endpoint_deserialization_probe")
        findings.extend(self._probe_deserialization_endpoints(token))

        # ── Phase 3 : Détection prototype pollution JSON ─────
        self.log.start(phase="prototype_pollution")
        findings.extend(self._test_prototype_pollution(token))

        # ── Phase 4 : Détection YAML unsafe load ─────────────
        self.log.start(phase="yaml_injection")
        findings.extend(self._test_yaml_deserialization(token))

        # ── Phase 5 : Headers avec données sérialisées ───────
        self.log.start(phase="serialized_headers")
        findings.extend(self._test_serialized_headers(token))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 1 : Cookies contenant des données sérialisées
    # ─────────────────────────────────────────────────────────

    def _detect_serialized_cookies(self, token: Optional[str]) -> list[Finding]:
        """
        Inspecte les cookies retournés par le serveur pour détecter
        des objets sérialisés en base64 (PHP, Java, Python pickle).
        """
        findings: list[Finding] = []
        import requests as req_lib
        import urllib3
        urllib3.disable_warnings()

        # Login pour obtenir les cookies de session
        for cred in self.config.scan.default_credentials:
            try:
                session = req_lib.Session()
                session.verify = False
                resp = session.post(
                    self.url("/api/auth/login"),
                    json={"username": cred["username"], "password": cred["password"]},
                    timeout=self.config.target.timeout,
                )

                if resp.status_code != 200:
                    continue

                # Analyser chaque cookie retourné
                for cookie in session.cookies:
                    cookie_val = cookie.value or ""
                    finding = self._analyze_cookie_value(cookie.name, cookie_val)
                    if finding:
                        findings.append(finding)

                # Aussi analyser les Set-Cookie headers
                for header_name, header_val in resp.headers.items():
                    if header_name.lower() == "set-cookie":
                        self._analyze_set_cookie_header(header_val, findings)

                break  # Un login sufffit

            except Exception as e:
                self.log.error("cookie_detection_error", error=str(e))

        return findings

    def _analyze_cookie_value(self, name: str, value: str) -> Optional[Finding]:
        """Analyse la valeur d'un cookie pour détecter de la sérialisation."""
        if not value or len(value) < 8:
            return None

        # Tenter le décodage base64
        padded = value + "=" * (4 - len(value) % 4 % 4)
        try:
            decoded = base64.b64decode(padded)

            # Java: magic bytes AC ED
            if decoded[:2] == b'\xac\xed':
                return Finding(
                    module_name=self.NAME,
                    severity=Severity.CRITICAL,
                    title=f"Cookie '{name}' contient un objet Java sérialisé",
                    description=(
                        f"Le cookie '{name}' contient des magic bytes Java (AC ED 00 05). "
                        f"Si ce cookie est désérialisé côté serveur sans validation, "
                        f"un attaquant peut forger un objet malveillant (gadget chain) "
                        f"pour obtenir une exécution de code arbitraire (RCE)."
                    ),
                    endpoint="/api/auth/login",
                    method="POST",
                    parameter=f"Cookie:{name}",
                    evidence=(
                        f"Cookie: {name}={value[:50]}...\n"
                        f"Décodé (hex): {decoded[:20].hex()}\n"
                        f"Magic bytes Java: AC ED 00 05 ✓"
                    ),
                    remediation=self._REMEDIATION,
                    cwe_id=self.CWE_ID,
                    cvss_score=9.8,
                    extra={"cookie_name": name, "format": "Java", "magic": "ACED0005"}
                )

            # Python Pickle: opcodes
            for opcode in self.PICKLE_OPCODES:
                if decoded[:len(opcode)] == opcode:
                    return Finding(
                        module_name=self.NAME,
                        severity=Severity.CRITICAL,
                        title=f"Cookie '{name}' contient un objet Python Pickle",
                        description=(
                            f"Le cookie '{name}' contient des données Python pickle "
                            f"(opcode: {opcode.hex()}). "
                            f"pickle.loads() sur des données non fiables permet l'exécution "
                            f"de code arbitraire. C'est l'une des vulnérabilités Python les plus graves."
                        ),
                        endpoint="/api/auth/login",
                        method="POST",
                        parameter=f"Cookie:{name}",
                        evidence=(
                            f"Cookie: {name}={value[:50]}...\n"
                            f"Opcode Pickle détecté: {opcode.hex()}"
                        ),
                        remediation=self._REMEDIATION,
                        cwe_id=self.CWE_ID,
                        cvss_score=10.0,
                        extra={"cookie_name": name, "format": "Python Pickle"}
                    )

            # PHP serialize: O:, a:, s:
            try:
                decoded_str = decoded.decode("utf-8", errors="ignore")
                for pattern in self.PHP_PATTERNS:
                    if decoded_str.startswith(pattern) or f";{pattern}" in decoded_str:
                        return Finding(
                            module_name=self.NAME,
                            severity=Severity.HIGH,
                            title=f"Cookie '{name}' contient un objet PHP sérialisé",
                            description=(
                                f"Le cookie '{name}' contient des données PHP sérialisées "
                                f"(pattern: '{pattern}'). "
                                f"Si unserialize() est appelé sur ce cookie côté serveur, "
                                f"un attaquant peut exploiter des gadget chains PHP (POP chains)."
                            ),
                            endpoint="/api/auth/login",
                            method="POST",
                            parameter=f"Cookie:{name}",
                            evidence=(
                                f"Cookie: {name}={value[:50]}...\n"
                                f"Pattern PHP sérialisé: '{pattern}' détecté\n"
                                f"Valeur décodée: {decoded_str[:100]}"
                            ),
                            remediation=self._REMEDIATION,
                            cwe_id=self.CWE_ID,
                            cvss_score=8.8,
                            extra={"cookie_name": name, "format": "PHP", "pattern": pattern}
                        )
            except Exception:
                pass

            # JSON avec champs suspects (classe, type, __class__)
            try:
                json_data = json.loads(decoded)
                suspicious_keys = ["__class__", "__type__", "@class", "@type", "javaClass",
                                   "_type", "type", "class", "__python_class__"]
                found_keys = [k for k in suspicious_keys if k in str(json_data)]
                if found_keys:
                    return Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"Cookie '{name}' contient des métadonnées de type JSON (désérialisation polymorphique)",
                        description=(
                            f"Le cookie '{name}' est un objet JSON contenant des champs "
                            f"suspects de typage ({found_keys}). "
                            f"Des frameworks comme Jackson (Java), Newtonsoft.Json (.NET) "
                            f"ou PyYAML peuvent exécuter du code lors de la désérialisation "
                            f"si le type polymorphique est activé."
                        ),
                        endpoint="/api/auth/login",
                        method="POST",
                        parameter=f"Cookie:{name}",
                        evidence=f"Champs suspects: {found_keys}\nJSON: {json.dumps(json_data)[:200]}",
                        remediation=self._REMEDIATION,
                        cwe_id=self.CWE_ID,
                        cvss_score=7.5,
                        extra={"cookie_name": name, "format": "JSON polymorphic", "keys": found_keys}
                    )
            except (json.JSONDecodeError, UnicodeDecodeError):
                pass

        except Exception:
            # Le cookie n'est pas du base64 valide — pas grave
            pass

        return None

    def _analyze_set_cookie_header(self, header: str, findings: list[Finding]) -> None:
        """Parse un Set-Cookie header et analyse chaque valeur."""
        parts = header.split(";")
        if not parts:
            return
        name_val = parts[0].strip()
        if "=" not in name_val:
            return
        name, val = name_val.split("=", 1)
        finding = self._analyze_cookie_value(name.strip(), val.strip())
        if finding:
            findings.append(finding)

    # ─────────────────────────────────────────────────────────
    # PHASE 2 : Endpoints avec désérialisation
    # ─────────────────────────────────────────────────────────

    def _probe_deserialization_endpoints(self, token: Optional[str]) -> list[Finding]:
        """
        Envoie des payloads base64 (canary) aux endpoints susceptibles
        de désérialiser des données et analyse les réponses différentielles.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)
        endpoints = self.config.modules.deserial_endpoints

        # Payloads de canary (inoffensifs — détection seulement)
        canary_payloads = self._build_canary_payloads()

        for i, endpoint in enumerate(endpoints):
            self.report_progress(i, len(endpoints), f"Probe endpoint: {endpoint}")

            for payload_name, payload_data, content_type in canary_payloads:
                headers = {"Content-Type": content_type}

                # Timing baseline avec payload normal
                t_start_normal = time.perf_counter()
                resp_normal = client.get(endpoint)
                t_normal = time.perf_counter() - t_start_normal

                if resp_normal is None:
                    continue

                # Envoi du payload suspect
                t_start_attack = time.perf_counter()
                resp_attack = client.post(
                    endpoint,
                    data=payload_data if isinstance(payload_data, bytes) else None,
                    json=payload_data if isinstance(payload_data, dict) else None,
                    headers=headers if isinstance(payload_data, bytes) else None,
                )
                t_attack = time.perf_counter() - t_start_attack

                if resp_attack is None:
                    continue

                # Détecter les réponses suspectes
                finding = self._analyze_deserial_response(
                    endpoint, payload_name, resp_normal, resp_attack,
                    t_normal, t_attack, client
                )
                if finding:
                    findings.append(finding)

        return findings

    def _build_canary_payloads(self) -> list[tuple]:
        """
        Construit des payloads canary INOFFENSIFS pour la détection.
        Ces payloads ne contiennent PAS de code exécutable — uniquement
        des marqueurs de structure pour détecter si le serveur désérialise.
        """
        payloads = []

        # 1. Pickle Python — sérialisation d'un dictionnaire inoffensif
        safe_dict = {"_integrity_test": self._CANARY_MARKER, "type": "canary"}
        pickle_bytes = pickle.dumps(safe_dict, protocol=2)
        pickle_b64 = base64.b64encode(pickle_bytes).decode()
        payloads.append((
            "python_pickle_safe",
            pickle_b64.encode(),
            "application/octet-stream"
        ))

        # 2. JSON avec champs de type (Jackson/polymorphic)
        payloads.append((
            "json_type_field",
            {"@type": "java.lang.String", "value": self._CANARY_MARKER},
            "application/json"
        ))

        # 3. JSON avec __class__ (Python jsonpickle style)
        payloads.append((
            "json_class_field",
            {"__class__": "dict", "__module__": "builtins", "value": self._CANARY_MARKER},
            "application/json"
        ))

        # 4. YAML unsafe (tag Python)
        payloads.append((
            "yaml_python_tag",
            f"!!python/object/apply:os.getpid []\ncanary: {self._CANARY_MARKER}".encode(),
            "application/x-yaml"
        ))

        return payloads

    def _analyze_deserial_response(
        self, endpoint, payload_name, resp_normal, resp_attack,
        t_normal, t_attack, client
    ) -> Optional[Finding]:
        """Analyse la réponse pour détecter une désérialisation."""

        # Erreur 500 avec payload sérialisé = possible tentative de désérialisation
        if resp_attack.status_code == 500 and resp_normal.status_code != 500:
            return Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Endpoint {endpoint} lève une erreur 500 sur payload sérialisé",
                description=(
                    f"L'endpoint {endpoint} retourne HTTP 500 uniquement avec le payload "
                    f"'{payload_name}', ce qui suggère que le serveur tente de désérialiser "
                    f"les données et échoue sur un objet inattendu. "
                    f"Cela indique la présence d'un désérialiseur actif."
                ),
                endpoint=endpoint,
                method="POST",
                parameter=payload_name,
                evidence=(
                    f"Réponse normale ({endpoint} GET): HTTP {resp_normal.status_code}\n"
                    f"Réponse avec payload {payload_name}: HTTP {resp_attack.status_code}\n"
                    f"Réponse (500): {resp_attack.text[:300]}"
                ),
                request_sample=f"POST {self.url(endpoint)}\nContent-Type: application/octet-stream\n[payload sérialisé]",
                response_sample=client.format_response(resp_attack),
                remediation=self._REMEDIATION,
                cwe_id=self.CWE_ID,
                cvss_score=8.1,
                extra={"payload_type": payload_name, "timing_normal": t_normal, "timing_attack": t_attack}
            )

        # Délai significatif = possible désérialisation bloquante (sleep gadget)
        if t_attack > t_normal * 3 and t_attack > 2.0:
            return Finding(
                module_name=self.NAME,
                severity=Severity.HIGH,
                title=f"Délai anormal détecté sur {endpoint} avec payload sérialisé",
                description=(
                    f"L'endpoint {endpoint} prend {t_attack:.2f}s avec le payload '{payload_name}' "
                    f"vs {t_normal:.2f}s normalement (×{t_attack/max(t_normal,0.01):.1f}). "
                    f"Ce délai peut indiquer l'exécution d'un gadget de désérialisation."
                ),
                endpoint=endpoint,
                method="POST",
                evidence=(
                    f"Temps normal: {t_normal*1000:.0f}ms\n"
                    f"Temps avec payload: {t_attack*1000:.0f}ms\n"
                    f"Ratio: ×{t_attack/max(t_normal,0.01):.1f}"
                ),
                remediation=self._REMEDIATION,
                cwe_id=self.CWE_ID,
                cvss_score=7.5,
                extra={"payload_type": payload_name, "timing_ratio": t_attack / max(t_normal, 0.01)}
            )

        # Le canary apparaît dans la réponse = désérialisation confirmée
        if self._CANARY_MARKER in (resp_attack.text or ""):
            return Finding(
                module_name=self.NAME,
                severity=Severity.CRITICAL,
                title=f"Désérialisation confirmée — canary reflété par {endpoint}",
                description=(
                    f"Le marqueur canary '{self._CANARY_MARKER}' inclus dans le payload "
                    f"'{payload_name}' a été retrouvé dans la réponse de {endpoint}. "
                    f"Cela confirme que le serveur désérialise les données entrantes "
                    f"et expose le contenu désérialisé."
                ),
                endpoint=endpoint,
                method="POST",
                evidence=f"Canary '{self._CANARY_MARKER}' trouvé dans la réponse: {resp_attack.text[:300]}",
                response_sample=client.format_response(resp_attack),
                remediation=self._REMEDIATION,
                cwe_id=self.CWE_ID,
                cvss_score=9.8,
                extra={"payload_type": payload_name, "canary_found": True}
            )

        return None

    # ─────────────────────────────────────────────────────────
    # PHASE 3 : Prototype Pollution
    # ─────────────────────────────────────────────────────────

    def _test_prototype_pollution(self, token: Optional[str]) -> list[Finding]:
        """
        Teste si le serveur est vulnérable au Prototype Pollution
        via des payloads JSON avec __proto__ ou constructor.prototype.
        CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        pollution_payloads = [
            {
                "payload_name": "proto_admin",
                "data": {
                    "__proto__": {"role": "admin", "is_admin": True},
                    "username": "test_pollution"
                }
            },
            {
                "payload_name": "constructor_prototype",
                "data": {
                    "constructor": {
                        "prototype": {"isAdmin": True, "role": "admin"}
                    }
                }
            },
            {
                "payload_name": "deep_proto",
                "data": {
                    "a": {"__proto__": {"polluted": True}},
                    "username": "test"
                }
            },
            {
                "payload_name": "json_proto_string",
                "data": json.loads('{"__proto__": {"polluted": "yes"}}')
            },
        ]

        endpoints = self.config.modules.mass_assignment_endpoints

        for endpoint in endpoints[:3]:  # Limiter aux 3 premiers
            for pp in pollution_payloads:
                self.report_progress(0, 1, f"Prototype Pollution: {pp['payload_name']} → {endpoint}")

                # Baseline
                resp_normal = client.get(endpoint.replace("/update", "/profile"))

                resp_attack = client.post(endpoint, json=pp["data"])

                if resp_attack is None:
                    continue

                # Vérifier si la propriété polluée est visible
                try:
                    resp_data = resp_attack.json()
                    resp_str = json.dumps(resp_data)
                    pollution_indicators = ["polluted", "role.*admin", "is_admin.*true", "isAdmin.*true"]

                    for indicator in ["polluted", "admin"]:
                        if indicator in resp_str.lower() and resp_attack.status_code == 200:
                            findings.append(Finding(
                                module_name=self.NAME,
                                severity=Severity.HIGH,
                                title=f"Prototype Pollution possible via {endpoint}",
                                description=(
                                    f"L'endpoint {endpoint} semble accepter et traiter "
                                    f"des champs __proto__ ou constructor.prototype dans le JSON. "
                                    f"En JavaScript/Node.js, cela peut polluer le prototype global "
                                    f"Object et permettre une escalade de privilèges."
                                ),
                                endpoint=endpoint,
                                method="POST",
                                parameter="__proto__",
                                evidence=(
                                    f"Payload: {json.dumps(pp['data'])[:200]}\n"
                                    f"Réponse: HTTP {resp_attack.status_code}\n"
                                    f"Indicateur trouvé: '{indicator}' dans la réponse"
                                ),
                                request_sample=f"POST {self.url(endpoint)}\n{json.dumps(pp['data'], indent=2)}",
                                response_sample=client.format_response(resp_attack),
                                remediation=(
                                    "Utiliser Object.create(null) pour créer des objets sans prototype. "
                                    "Valider et sanitiser les clés JSON (rejeter __proto__, constructor, prototype). "
                                    "Utiliser un schéma de validation strict (Joi, Zod, Pydantic). "
                                    "Référence : CWE-915, OWASP Prototype Pollution."
                                ),
                                cwe_id="CWE-915",
                                cvss_score=8.1,
                                extra={"payload": pp["payload_name"], "indicator": indicator}
                            ))
                            break
                except (json.JSONDecodeError, TypeError):
                    pass

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 4 : YAML Unsafe Load
    # ─────────────────────────────────────────────────────────

    def _test_yaml_deserialization(self, token: Optional[str]) -> list[Finding]:
        """
        Détecte si des endpoints acceptent du YAML et utilisent yaml.load() unsafe.
        Un tag Python !!python/object/apply: peut exécuter du code arbitraire.
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        yaml_endpoints = [
            "/api/import",
            "/api/upload",
            "/api/config/import",
            "/api/data/import",
            "/api/template",
        ]

        # Payload YAML inoffensif avec tag Python (canary uniquement)
        yaml_canary = f"""
canary: {self._CANARY_MARKER}
test_value: integrity_lab_yaml_test
# Tag Python — si yaml.load() unsafe est utilisé, ceci sera parsé
""".strip()

        yaml_exploit_like = f"""
!!python/object/apply:os.getcwd []
""".strip()

        for endpoint in yaml_endpoints:
            self.report_progress(0, len(yaml_endpoints), f"YAML test: {endpoint}")

            resp = client.post(
                endpoint,
                data=yaml_canary.encode("utf-8"),
                headers={"Content-Type": "application/x-yaml"},
            )

            if resp is None:
                continue

            # 200 avec Content-Type YAML accepté = potentiellement vulnérable
            if resp.status_code in (200, 201):
                resp_content_type = resp.headers.get("content-type", "").lower()
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.HIGH,
                    title=f"Endpoint {endpoint} accepte du YAML non validé",
                    description=(
                        f"L'endpoint {endpoint} accepte du contenu YAML "
                        f"(Content-Type: application/x-yaml) et retourne HTTP {resp.status_code}. "
                        f"Si yaml.load() est utilisé au lieu de yaml.safe_load(), "
                        f"un attaquant peut injecter des tags Python pour exécuter du code arbitraire."
                    ),
                    endpoint=endpoint,
                    method="POST",
                    evidence=(
                        f"Content-Type: application/x-yaml accepté → HTTP {resp.status_code}\n"
                        f"Payload YAML envoyé avec canary: {self._CANARY_MARKER}"
                    ),
                    request_sample=(
                        f"POST {self.url(endpoint)} HTTP/1.1\n"
                        f"Content-Type: application/x-yaml\n\n"
                        f"{yaml_canary}"
                    ),
                    response_sample=client.format_response(resp),
                    remediation=(
                        "Toujours utiliser yaml.safe_load() au lieu de yaml.load(). "
                        "Ne jamais désérialiser du YAML provenant d'une source non fiable. "
                        "Préférer JSON pour les APIs web. "
                        "Référence : PyYAML security, CWE-502."
                    ),
                    cwe_id=self.CWE_ID,
                    cvss_score=8.8,
                    extra={"content_type_accepted": "application/x-yaml"}
                ))

            # 500 = tentative de parsing qui a échoué
            elif resp.status_code == 500:
                findings.append(Finding(
                    module_name=self.NAME,
                    severity=Severity.MEDIUM,
                    title=f"Erreur 500 sur YAML — possible parsing YAML côté serveur",
                    description=(
                        f"L'endpoint {endpoint} retourne HTTP 500 avec un payload YAML, "
                        f"ce qui peut indiquer une tentative de parsing YAML qui a échoué. "
                        f"Investiguer si yaml.load() (unsafe) est utilisé."
                    ),
                    endpoint=endpoint,
                    method="POST",
                    evidence=f"HTTP 500 sur payload YAML: {resp.text[:300]}",
                    remediation="Utiliser yaml.safe_load() et gérer les erreurs de parsing proprement.",
                    cwe_id=self.CWE_ID,
                    cvss_score=5.3,
                ))

        return findings

    # ─────────────────────────────────────────────────────────
    # PHASE 5 : Headers sérialisés
    # ─────────────────────────────────────────────────────────

    def _test_serialized_headers(self, token: Optional[str]) -> list[Finding]:
        """
        Certains frameworks passent des objets sérialisés dans des headers
        custom (X-Session-Data, X-User-Data, etc.).
        """
        findings: list[Finding] = []
        client = self.get_client(token=token)

        # Payload pickle inoffensif encodé en base64
        safe_obj = {"test": self._CANARY_MARKER, "user": "test"}
        pickle_b64 = base64.b64encode(pickle.dumps(safe_obj, protocol=2)).decode()

        # PHP sérialisé inoffensif
        php_serial = f's:{len(self._CANARY_MARKER)}:"{self._CANARY_MARKER}";'
        php_b64 = base64.b64encode(php_serial.encode()).decode()

        custom_headers_payloads = [
            ("X-Session-Data",   pickle_b64),
            ("X-User-Object",    pickle_b64),
            ("X-Serialized",     pickle_b64),
            ("X-PHP-Object",     php_b64),
            ("X-State",          pickle_b64),
        ]

        endpoints = ["/api/auth/me", "/api/account", "/api/profile"]

        for endpoint in endpoints[:2]:
            for header_name, header_val in custom_headers_payloads:
                resp = client.get(
                    endpoint,
                    extra_headers={header_name: header_val},
                )

                if resp and resp.status_code == 500:
                    findings.append(Finding(
                        module_name=self.NAME,
                        severity=Severity.HIGH,
                        title=f"Erreur 500 sur header sérialisé '{header_name}' → {endpoint}",
                        description=(
                            f"L'endpoint {endpoint} retourne HTTP 500 quand le header "
                            f"'{header_name}' contient un objet sérialisé en base64. "
                            f"Cela suggère une tentative de désérialisation de ce header."
                        ),
                        endpoint=endpoint,
                        method="GET",
                        parameter=header_name,
                        evidence=f"Header {header_name}: {header_val[:50]}... → HTTP 500",
                        remediation=(
                            "Ne jamais désérialiser le contenu de headers HTTP sans vérification. "
                            "Utiliser des formats structurés simples (JWT signé, JSON validé)."
                        ),
                        cwe_id=self.CWE_ID,
                        cvss_score=7.5,
                        extra={"header": header_name, "format": "pickle/php"}
                    ))

        return findings

    def _get_token(self) -> Optional[str]:
        for cred in self.config.scan.default_credentials:
            t = self.login_user(cred["username"], cred["password"])
            if t:
                return t
        return None
