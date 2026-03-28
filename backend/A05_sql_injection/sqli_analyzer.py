#!/usr/bin/env python3
"""
📦 sqli_analyzer.py - Analyse de réponse, normalisation, diff, scoring
Version avancée avec détection multi-niveaux et analyse contextuelle
"""
import re
import hashlib
import time
from difflib import SequenceMatcher
from typing import Dict, List, Tuple, Optional, Set
from collections import Counter
from config import (
    SQL_ERROR_PATTERNS, BACKEND_SIGS, ScannerConfig
)


class ResponseAnalyzer:
    """Analyse les réponses HTTP pour détecter les vulnérabilités SQLi."""

    def __init__(self):
        self._html_patterns = [re.compile(p) for p in ScannerConfig.HTML_IGNORE_PATTERNS]
        self._waf_patterns = [re.compile(p, re.IGNORECASE) for p in ScannerConfig.WAF_PATTERNS]
        self._redirect_patterns = [re.compile(p, re.IGNORECASE) for p in ScannerConfig.REDIRECT_PATTERNS]
        self._generic_error_patterns = {
            'oracle', 'mysql', 'mariadb', 'postgresql', 'sqlite', 'mssql', 'sql server',
            'driver', 'warning:', 'fatal error', 'database error', 'sql error'
        }

    # ==========================================================================
    # NORMALISATION HTML
    # ==========================================================================
    def normalize_html(self, html: str) -> str:
        """
        Normalise le HTML en supprimant les éléments dynamiques.
        Réduit les faux positifs dus aux tokens CSRF, timestamps, etc.
        """
        if not html:
            return ""

        normalized = html
        for pattern in self._html_patterns:
            normalized = pattern.sub('', normalized)

        # Supprimer les espaces multiples
        normalized = re.sub(r'\s+', ' ', normalized).strip()

        # Supprimer les commentaires HTML
        normalized = re.sub(r'<!--.*?-->', '', normalized, flags=re.DOTALL)

        return normalized

    # ==========================================================================
    # COMPARAISON DE CONTENU
    # ==========================================================================
    def similarity_ratio(self, text1: str, text2: str) -> float:
        """
        Calcule le ratio de similarité entre deux textes normalisés.
        Retourne un score de 0.0 (différent) à 1.0 (identique).
        """
        norm1 = self.normalize_html(text1)
        norm2 = self.normalize_html(text2)

        if not norm1 and not norm2:
            return 1.0
        if not norm1 or not norm2:
            return 0.0

        return SequenceMatcher(None, norm1, norm2).ratio()

    def content_hash(self, text: str) -> str:
        """Génère un hash du contenu normalisé pour comparaison rapide."""
        normalized = self.normalize_html(text)
        return hashlib.md5(normalized.encode()).hexdigest()

    def is_significant_diff(self, baseline_text: str, response_text: str,
                            threshold: float = 0.90) -> bool:
        """
        Détermine si la différence entre baseline et réponse est significative.
        True = différence détectée (potentielle vulnérabilité)
        """
        ratio = self.similarity_ratio(baseline_text, response_text)
        return ratio < threshold

    # ==========================================================================
    # DÉTECTION D'ERREURS SQL
    # ==========================================================================
    def detect_sql_errors(self, text: str) -> Tuple[bool, Optional[str]]:
        """
        Détecte les erreurs SQL dans le texte.
        Retourne: (détecté, backend_identifié)
        """
        if not text:
            return False, None

        text_lower = text.lower()

        # Vérifier les patterns d'erreur
        has_error = any(pattern in text_lower for pattern in SQL_ERROR_PATTERNS)
        if not has_error:
            return False, None

        # Identifier le backend
        backend = self._detect_backend(text_lower)
        return True, backend

    def _matched_sql_patterns(self, text: str) -> Set[str]:
        """Retourne les signatures SQL effectivement présentes dans le texte."""
        if not text:
            return set()
        text_lower = text.lower()
        return {pattern for pattern in SQL_ERROR_PATTERNS if pattern in text_lower}

    def _is_generic_error_pattern(self, pattern: str) -> bool:
        """Filtre les signatures trop génériques qui causent des faux positifs."""
        normalized = pattern.lower().strip()
        return normalized in self._generic_error_patterns or len(normalized) < 5

    def _matched_backend_signatures(self, text: str) -> Dict[str, Set[str]]:
        """Retourne les signatures backend spécifiques réellement visibles."""
        if not text:
            return {}

        text_lower = text.lower()
        matches = {}
        for backend, sigs in BACKEND_SIGS.items():
            backend_matches = {
                sig for sig in sigs
                if sig in text_lower and not self._is_generic_error_pattern(sig)
            }
            if backend_matches:
                matches[backend] = backend_matches
        return matches

    def _detect_backend_differential(self, baseline_text: str, response_text: str) -> Tuple[Optional[str], List[str]]:
        """Identifie un backend seulement si des signatures nouvelles apparaissent après injection."""
        baseline_matches = self._matched_backend_signatures(baseline_text)
        response_matches = self._matched_backend_signatures(response_text)

        best_backend = None
        best_matches: List[str] = []
        best_score = 0

        for backend, matches in response_matches.items():
            new_matches = matches - baseline_matches.get(backend, set())
            score = sum(len(sig) for sig in new_matches)
            if score > best_score:
                best_backend = backend
                best_matches = sorted(new_matches, key=len, reverse=True)
                best_score = score

        return best_backend, best_matches

    def analyze_error_based(self, baseline_text: str, response_text: str,
                            baseline_status: int = 200, response_status: int = 200) -> Dict:
        """
        Valide une SQLi error-based seulement si la réponse injectée apporte
        des signatures SQL nouvelles et un changement réel par rapport à la baseline.
        """
        result = {
            'is_vulnerable': False,
            'confidence': 'LOW',
            'backend': None,
            'evidence': '',
            'matched_patterns': [],
            'new_patterns': [],
            'similarity': 1.0,
            'status_changed': False,
            'length_delta': 0,
        }

        if not response_text:
            return result

        baseline_text = baseline_text or ''
        baseline_matches = self._matched_sql_patterns(baseline_text)
        response_matches = self._matched_sql_patterns(response_text)
        if not response_matches:
            return result

        new_patterns = response_matches - baseline_matches
        meaningful_new_patterns = sorted(
            (pattern for pattern in new_patterns if not self._is_generic_error_pattern(pattern)),
            key=len,
            reverse=True,
        )

        normalized_baseline = self.normalize_html(baseline_text)
        normalized_response = self.normalize_html(response_text)
        similarity = self.similarity_ratio(baseline_text, response_text) if baseline_text else 0.0
        status_changed = baseline_status != response_status if baseline_text else response_status >= 500
        length_delta = abs(len(normalized_response) - len(normalized_baseline))
        backend, backend_signatures = self._detect_backend_differential(baseline_text, response_text)

        strong_change = status_changed or similarity < 0.95 or length_delta > 120
        moderate_change = status_changed or similarity < 0.985 or length_delta > 40

        result.update({
            'matched_patterns': sorted(response_matches),
            'new_patterns': meaningful_new_patterns,
            'backend': backend,
            'similarity': similarity,
            'status_changed': status_changed,
            'length_delta': length_delta,
        })

        if meaningful_new_patterns and strong_change:
            result['is_vulnerable'] = True
            result['confidence'] = 'HIGH'
        elif meaningful_new_patterns and moderate_change:
            result['is_vulnerable'] = True
            result['confidence'] = 'MEDIUM'
        elif not baseline_text and meaningful_new_patterns:
            result['is_vulnerable'] = True
            result['confidence'] = 'MEDIUM'
        elif backend and backend_signatures and strong_change:
            result['is_vulnerable'] = True
            result['confidence'] = 'MEDIUM'
        else:
            return result

        evidence_parts = []
        evidence_parts.append(f"Nouveaux patterns SQL: {', '.join(meaningful_new_patterns[:3])}")
        if backend and backend_signatures:
            evidence_parts.append(f"Backend probable: {backend} via {', '.join(backend_signatures[:2])}")
        if status_changed:
            evidence_parts.append(f"Status différent: {baseline_status} → {response_status}")
        evidence_parts.append(f"Similarité baseline/réponse: {similarity:.3f}")
        if length_delta:
            evidence_parts.append(f"Delta longueur normalisée: {length_delta}")
        result['evidence'] = ' | '.join(evidence_parts)

        return result

    def _detect_backend(self, text: str) -> Optional[str]:
        """Identifie le SGBD depuis les signatures d'erreur."""
        for backend, sigs in BACKEND_SIGS.items():
            if any(sig in text for sig in sigs):
                return backend
        return None

    # ==========================================================================
    # DÉTECTION WAF
    # ==========================================================================
    def detect_waf(self, text: str, status_code: int) -> Tuple[bool, str]:
        """
        Détecte la présence d'un WAF.
        Retourne: (waf_détecté, raison)
        """
        text_lower = text.lower()

        # Vérifier status codes suspects
        if status_code in [403, 406, 429, 503]:
            return True, f"Status code suspect: {status_code}"

        # Vérifier patterns WAF
        for pattern in self._waf_patterns:
            if pattern.search(text_lower):
                return True, f"Pattern WAF détecté: {pattern.pattern}"

        return False, ""

    # ==========================================================================
    # DÉTECTION REDIRECTION
    # ==========================================================================
    def detect_redirect_to_login(self, text: str, url: str) -> bool:
        """Détecte si la réponse est une redirection vers login."""
        text_lower = text.lower()
        url_lower = url.lower()

        for pattern in self._redirect_patterns:
            if pattern.search(text_lower) or pattern.search(url_lower):
                return True
        return False

    # ==========================================================================
    # ANALYSE BOOLEAN-BASED
    # ==========================================================================
    def analyze_boolean_based(self, baseline_text: str, true_text: str,
                              false_text: str) -> Dict:
        """
        Analyse les réponses pour détection boolean-based.
        TRUE doit ressembler à baseline, FALSE doit être différent.
        """
        sim_true = self.similarity_ratio(baseline_text, true_text)
        sim_false = self.similarity_ratio(baseline_text, false_text)
        sim_true_false = self.similarity_ratio(true_text, false_text)

        result = {
            'similarity_true': sim_true,
            'similarity_false': sim_false,
            'similarity_true_false': sim_true_false,
            'is_vulnerable': False,
            'confidence': 'LOW',
            'evidence': ''
        }

        # TRUE ressemble à baseline (>90%) ET FALSE est différent (<80%)
        if sim_true >= ScannerConfig.SIMILARITY_THRESHOLD_HIGH:
            if sim_false <= ScannerConfig.SIMILARITY_THRESHOLD_LOW:
                result['is_vulnerable'] = True
                result['confidence'] = 'HIGH'
                result['evidence'] = (
                    f"TRUE similarity: {sim_true:.2f} (baseline match), "
                    f"FALSE similarity: {sim_false:.2f} (different)"
                )
            elif sim_true_false < 0.85:
                result['is_vulnerable'] = True
                result['confidence'] = 'MEDIUM'
                result['evidence'] = (
                    f"TRUE similarity: {sim_true:.2f}, "
                    f"TRUE vs FALSE different: {sim_true_false:.2f}"
                )

        return result

    # ==========================================================================
    # ANALYSE TIME-BASED
    # ==========================================================================
    def analyze_time_based(self, elapsed_time: float, baseline_avg: float,
                           baseline_std: float = 0.5) -> Dict:
        """
        Analyse le temps de réponse pour détection time-based.
        Compare avec la moyenne baseline + marge.
        """
        threshold = max(baseline_avg + ScannerConfig.TIME_DELAY_THRESHOLD,
                        ScannerConfig.TIME_DELAY_THRESHOLD)

        result = {
            'elapsed_time': elapsed_time,
            'baseline_avg': baseline_avg,
            'threshold': threshold,
            'is_vulnerable': False,
            'confidence': 'MEDIUM',
            'evidence': ''
        }

        if elapsed_time > threshold:
            result['is_vulnerable'] = True
            # Plus le délai est grand, plus la confiance est haute
            if elapsed_time > threshold * 1.5:
                result['confidence'] = 'HIGH'
            result['evidence'] = (
                f"Delay: {elapsed_time:.2f}s (Baseline: {baseline_avg:.2f}s, "
                f"Threshold: {threshold:.2f}s)"
            )

        return result

    # ==========================================================================
    # SCORING DE CONFIANCE
    # ==========================================================================
    def calculate_confidence_score(self, detection_type: str,
                                   evidence: Dict) -> str:
        """
        Calcule le niveau de confiance final basé sur le type de détection
        et les preuves collectées.
        """
        scores = {
            'error_based': {'base': 90, 'with_backend': 95},
            'boolean_based': {'base': 85, 'high_similarity': 95},
            'union_based': {'base': 90, 'with_data': 98},
            'time_based': {'base': 70, 'high_delay': 85},
        }

        score_config = scores.get(detection_type, {'base': 50})
        score = score_config['base']

        # Ajustements basés sur les preuves
        if detection_type == 'error_based' and evidence.get('backend'):
            score = score_config['with_backend']

        if detection_type == 'boolean_based':
            if evidence.get('similarity_true', 0) > 0.95:
                score = score_config['high_similarity']

        if detection_type == 'time_based':
            if evidence.get('elapsed_time', 0) > 5.0:
                score = score_config['high_delay']

        # Conversion en niveau textuel
        if score >= 90:
            return ScannerConfig.CONFIDENCE_HIGH
        elif score >= 70:
            return ScannerConfig.CONFIDENCE_MEDIUM
        else:
            return ScannerConfig.CONFIDENCE_LOW

    # ==========================================================================
    # BASELINE
    # ==========================================================================
    def create_baseline(self, response) -> Dict:
        """
        Crée une baseline complète pour un endpoint.
        Inclut: status_code, content_hash, normalized_length, avg_time
        """
        return {
            'status_code': response.status_code,
            'content_hash': self.content_hash(response.text),
            'normalized_length': len(self.normalize_html(response.text)),
            'headers_hash': hashlib.md5(
                str(dict(response.headers)).encode()
            ).hexdigest(),
            'timestamp': time.time(),
            'content_type': response.headers.get('Content-Type', ''),
            'server': response.headers.get('Server', ''),
        }

    # ==========================================================================
    # DÉTECTION UNION-BASED AVANCÉE
    # ==========================================================================
    def detect_union_columns(self, response_text: str, baseline_text: str) -> Optional[int]:
        """
        Détecte le nombre de colonnes dans une injection UNION réussie.
        Cherche des patterns spécifiques dans la réponse.
        """
        # Patterns pour détecter les résultats UNION
        union_patterns = [
            r'NULL.*NULL',  # NULL NULL NULL pattern
            r'\d+.*\d+.*\d+',  # 1 2 3 pattern
            r'column \d+',  # Erreur de colonne
            r'operand should contain \d+ column',
        ]

        for pattern in union_patterns:
            matches = re.findall(pattern, response_text, re.IGNORECASE)
            if matches:
                # Essayer d'extraire le nombre de colonnes
                numbers = re.findall(r'\d+', str(matches))
                if numbers:
                    return int(numbers[-1])

        return None

    def analyze_union_response(self, response_text: str, payload: str) -> Dict:
        """
        Analyse une réponse pour détecter une injection UNION réussie.
        Retourne des informations détaillées sur la vulnérabilité.
        """
        result = {
            'is_vulnerable': False,
            'confidence': 'LOW',
            'columns_found': None,
            'data_extracted': [],
            'evidence': '',
            'backend': None,
        }

        # Détecter les erreurs SQL (indication du nombre de colonnes)
        has_error, backend = self.detect_sql_errors(response_text)
        if has_error:
            result['backend'] = backend

            # Chercher des informations sur le nombre de colonnes
            col_match = re.search(r'(\d+)\s*column', response_text, re.IGNORECASE)
            if col_match:
                result['columns_found'] = int(col_match.group(1))
                result['evidence'] = f"Erreur révélant {result['columns_found']} colonnes"

        # Détecter des données extraites (version, database, etc.)
        data_patterns = {
            'version': r'(\d+\.\d+\.\d+)',
            'database': r'database[:\s]+([a-zA-Z0-9_]+)',
            'user': r'user[:\s]+([a-zA-Z0-9_@]+)',
            'table': r'table[:\s]+([a-zA-Z0-9_]+)',
        }

        for data_type, pattern in data_patterns.items():
            matches = re.findall(pattern, response_text, re.IGNORECASE)
            if matches:
                result['data_extracted'].append({
                    'type': data_type,
                    'values': matches
                })
                result['is_vulnerable'] = True
                result['confidence'] = 'HIGH'

        return result

    # ==========================================================================
    # ANALYSE DE CONTENU AVANCÉE
    # ==========================================================================
    def extract_reflection_points(self, response_text: str, payload: str) -> List[Dict]:
        """
        Identifie les points de réflexion du payload dans la réponse.
        Utile pour déterminer le contexte d'injection (HTML, JS, SQL, etc.)
        """
        reflection_points = []

        # Chercher le payload ou des parties du payload
        payload_clean = payload.strip()

        # Contextes possibles
        contexts = [
            ('html_tag', r'<[^>]*' + re.escape(payload_clean) + r'[^>]*>'),
            ('html_attribute', r'[a-zA-Z]+="[^"]*' + re.escape(payload_clean) + r'[^"]*"'),
            ('javascript', r'<script[^>]*>.*?' + re.escape(payload_clean) + r'.*?</script>'),
            ('sql_query', r'(SELECT|INSERT|UPDATE|DELETE).*?' + re.escape(payload_clean)),
            ('json', r'\{[^}]*"[^"]*":\s*"[^"]*' + re.escape(payload_clean) + r'[^"]*"[^}]*\}'),
        ]

        for context_type, pattern in contexts:
            matches = re.finditer(pattern, response_text, re.IGNORECASE | re.DOTALL)
            for match in matches:
                reflection_points.append({
                    'context': context_type,
                    'position': match.start(),
                    'snippet': match.group(0)[:100]  # Limiter à 100 caractères
                })

        return reflection_points

    def detect_data_leakage(self, response_text: str) -> Dict:
        """
        Détecte des fuites de données sensibles dans la réponse.
        Utile pour identifier les informations exposées via SQLi.
        """
        leaks = {
            'found': False,
            'types': [],
            'details': []
        }

        # Patterns pour données sensibles
        sensitive_patterns = {
            'email': r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
            'phone': r'\+?[1-9]\d{1,14}',
            'ip_address': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'credit_card': r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
            'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
            'password_hash': r'\b[a-fA-F0-9]{32,64}\b',  # MD5, SHA256, etc.
            'api_key': r'(?i)(api[_-]?key|apikey|api[_-]?token)["\s:=]+([a-zA-Z0-9_-]{20,})',
            'jwt_token': r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
        }

        for leak_type, pattern in sensitive_patterns.items():
            matches = re.findall(pattern, response_text)
            if matches:
                leaks['found'] = True
                leaks['types'].append(leak_type)
                leaks['details'].append({
                    'type': leak_type,
                    'count': len(matches),
                    'samples': matches[:3]  # Limiter aux 3 premiers
                })

        return leaks

    def analyze_response_structure(self, response_text: str) -> Dict:
        """
        Analyse la structure de la réponse pour détecter des anomalies.
        """
        structure = {
            'html_tags_count': len(re.findall(r'<[^>]+>', response_text)),
            'script_tags': len(re.findall(r'<script[^>]*>', response_text, re.IGNORECASE)),
            'forms_count': len(re.findall(r'<form[^>]*>', response_text, re.IGNORECASE)),
            'input_fields': len(re.findall(r'<input[^>]*>', response_text, re.IGNORECASE)),
            'links_count': len(re.findall(r'<a[^>]+href', response_text, re.IGNORECASE)),
            'json_objects': len(re.findall(r'\{[^{}]*\}', response_text)),
            'has_doctype': bool(re.search(r'<!DOCTYPE', response_text, re.IGNORECASE)),
            'has_meta_tags': bool(re.search(r'<meta[^>]*>', response_text, re.IGNORECASE)),
        }

        # Calculer un score de structure
        structure['structure_score'] = (
            structure['html_tags_count'] / 100 * 0.3 +
            structure['forms_count'] * 0.2 +
            structure['input_fields'] * 0.1 +
            (1 if structure['has_doctype'] else 0) * 0.2 +
            (1 if structure['has_meta_tags'] else 0) * 0.2
        )

        return structure

    # ==========================================================================
    # DÉTECTION DE BACKEND AVANCÉE
    # ==========================================================================
    def fingerprint_database(self, response_text: str, headers: Dict) -> Dict:
        """
        Empreinte digitale avancée du SGBD basée sur multiples indicateurs.
        """
        fingerprint = {
            'backend': None,
            'version': None,
            'confidence': 0,
            'indicators': []
        }

        # Analyser les erreurs
        has_error, backend = self.detect_sql_errors(response_text)
        if backend:
            fingerprint['backend'] = backend
            fingerprint['confidence'] += 40
            fingerprint['indicators'].append(f"Error message: {backend}")

        # Analyser les headers
        server_header = headers.get('X-Powered-By', '') + headers.get('Server', '')

        backend_headers = {
            'mysql': ['mysql', 'mariadb'],
            'postgresql': ['postgres', 'postgresql'],
            'mssql': ['microsoft', 'sql server', 'iis'],
            'oracle': ['oracle'],
        }

        for db, keywords in backend_headers.items():
            if any(kw in server_header.lower() for kw in keywords):
                if not fingerprint['backend']:
                    fingerprint['backend'] = db
                fingerprint['confidence'] += 30
                fingerprint['indicators'].append(f"Server header: {db}")

        # Extraire la version si disponible
        version_match = re.search(r'(\d+\.\d+\.\d+)', response_text)
        if version_match:
            fingerprint['version'] = version_match.group(1)
            fingerprint['confidence'] += 20
            fingerprint['indicators'].append(f"Version detected: {fingerprint['version']}")

        return fingerprint

    # ==========================================================================
    # ANALYSE BLIND SQL INJECTION AVANCÉE
    # ==========================================================================
    def analyze_blind_injection_pattern(self, responses: List[Dict]) -> Dict:
        """
        Analyse un pattern de réponses pour blind injection.
        Détecte les patterns TRUE/FALSE cohérents sur plusieurs tests.

        Args:
            responses: Liste de dicts avec 'payload', 'expected' (True/False), 'response'
        """
        result = {
            'is_vulnerable': False,
            'confidence': 'LOW',
            'consistency_rate': 0.0,
            'evidence': [],
            'pattern_detected': None,
        }

        if not responses or len(responses) < 3:
            return result

        # Analyser la cohérence des réponses
        correct_predictions = 0
        baseline_hash = None

        for item in responses:
            response_hash = self.content_hash(item['response'].text)
            expected = item['expected']

            if baseline_hash is None:
                if expected:  # Premier TRUE devient la baseline
                    baseline_hash = response_hash

            if baseline_hash:
                matches_baseline = (response_hash == baseline_hash)
                if matches_baseline == expected:
                    correct_predictions += 1
                    result['evidence'].append(f"✓ Payload: {item['payload'][:50]}...")
                else:
                    result['evidence'].append(f"✗ Payload: {item['payload'][:50]}...")

        # Calculer le taux de cohérence
        result['consistency_rate'] = correct_predictions / len(responses)

        # Déterminer la vulnérabilité
        if result['consistency_rate'] >= 0.80:
            result['is_vulnerable'] = True
            result['confidence'] = 'HIGH' if result['consistency_rate'] >= 0.90 else 'MEDIUM'
            result['pattern_detected'] = 'content_based'

        return result

    def extract_blind_data_binary(self, test_func, charset: str = 'abcdefghijklmnopqrstuvwxyz0123456789',
                                  max_length: int = 50) -> str:
        """
        Extraction de données par recherche binaire pour blind injection.

        Args:
            test_func: Fonction qui teste une condition et retourne True/False
            charset: Ensemble de caractères possibles
            max_length: Longueur maximale à extraire

        Returns:
            Données extraites
        """
        result = ""

        for position in range(1, max_length + 1):
            # Recherche binaire dans le charset
            left, right = 0, len(charset) - 1
            found_char = None

            while left <= right:
                mid = (left + right) // 2
                char = charset[mid]

                # Test si le caractère à cette position est >= char
                if test_func(position, char, '>='):
                    if test_func(position, char, '='):
                        found_char = char
                        break
                    else:
                        left = mid + 1
                else:
                    right = mid - 1

            if found_char:
                result += found_char
            else:
                break  # Fin de la chaîne

        return result

    # ==========================================================================
    # STATISTIQUES ET MÉTRIQUES
    # ==========================================================================
    def calculate_response_metrics(self, responses: List) -> Dict:
        """
        Calcule des métriques statistiques sur un ensemble de réponses.
        Utile pour établir des baselines et détecter des anomalies.
        """
        if not responses:
            return {}

        import statistics

        sizes = [len(r.text) for r in responses]
        times = [getattr(r, 'elapsed', None) for r in responses if hasattr(r, 'elapsed')]
        times = [t.total_seconds() for t in times if t]
        status_codes = [r.status_code for r in responses]

        metrics = {
            'count': len(responses),
            'size': {
                'mean': statistics.mean(sizes) if sizes else 0,
                'median': statistics.median(sizes) if sizes else 0,
                'stdev': statistics.stdev(sizes) if len(sizes) > 1 else 0,
                'min': min(sizes) if sizes else 0,
                'max': max(sizes) if sizes else 0,
            },
            'time': {
                'mean': statistics.mean(times) if times else 0,
                'median': statistics.median(times) if times else 0,
                'stdev': statistics.stdev(times) if len(times) > 1 else 0,
                'min': min(times) if times else 0,
                'max': max(times) if times else 0,
            },
            'status_codes': {
                'unique': list(set(status_codes)),
                'most_common': max(set(status_codes), key=status_codes.count) if status_codes else None,
            }
        }

        return metrics

    def detect_anomaly(self, value: float, baseline_mean: float,
                      baseline_std: float, threshold: float = 3.0) -> bool:
        """
        Détecte une anomalie en utilisant la méthode des écarts-types (z-score).

        Args:
            value: Valeur à tester
            baseline_mean: Moyenne de la baseline
            baseline_std: Écart-type de la baseline
            threshold: Seuil en nombre d'écarts-types (défaut: 3.0)
        """
        if baseline_std == 0:
            return abs(value - baseline_mean) > 0.1

        z_score = abs((value - baseline_mean) / baseline_std)
        return z_score > threshold

    # ==========================================================================
    # GÉNÉRATION DE RAPPORTS D'ANALYSE
    # ==========================================================================
    def generate_analysis_report(self, scan_results: List[Dict]) -> Dict:
        """
        Génère un rapport d'analyse complet basé sur les résultats du scan.
        """
        report = {
            'summary': {
                'total_tests': len(scan_results),
                'vulnerabilities_found': 0,
                'high_confidence': 0,
                'medium_confidence': 0,
                'low_confidence': 0,
            },
            'vulnerabilities': [],
            'backends_detected': set(),
            'waf_detected': False,
            'recommendations': [],
        }

        for result in scan_results:
            if result.get('is_vulnerable'):
                report['summary']['vulnerabilities_found'] += 1

                confidence = result.get('confidence', 'LOW')
                if confidence == 'HIGH':
                    report['summary']['high_confidence'] += 1
                elif confidence == 'MEDIUM':
                    report['summary']['medium_confidence'] += 1
                else:
                    report['summary']['low_confidence'] += 1

                report['vulnerabilities'].append(result)

                if result.get('backend'):
                    report['backends_detected'].add(result['backend'])

            if result.get('waf_detected'):
                report['waf_detected'] = True

        # Générer des recommandations
        if report['summary']['vulnerabilities_found'] > 0:
            report['recommendations'].extend([
                "Utiliser des requêtes préparées (prepared statements)",
                "Implémenter une validation stricte des entrées utilisateur",
                "Utiliser un ORM avec protection contre les injections SQL",
                "Appliquer le principe du moindre privilège pour les comptes de base de données",
                "Mettre en place un WAF (Web Application Firewall)",
            ])

        if report['waf_detected']:
            report['recommendations'].append(
                "Revue de la configuration WAF - Des vulnérabilités ont été détectées malgré la présence d'un WAF"
            )

        report['backends_detected'] = list(report['backends_detected'])

        return report


# =============================================================================
# CLASSE D'ANALYSE CONTEXTUELLE AVANCÉE
# =============================================================================
class ContextualAnalyzer:
    """
    Analyse contextuelle avancée pour détecter le type exact d'injection
    et le contexte d'exécution SQL.
    """

    def __init__(self):
        self.injection_contexts = {
            'string_literal': [r"'[^']*'", r'"[^"]*"'],
            'numeric': [r'\b\d+\b', r'id\s*=\s*\d+'],
            'order_by': [r'ORDER\s+BY\s+', r'order\s*='],
            'group_by': [r'GROUP\s+BY\s+'],
            'where_clause': [r'WHERE\s+', r'AND\s+', r'OR\s+'],
            'having_clause': [r'HAVING\s+'],
            'limit_clause': [r'LIMIT\s+\d+', r'OFFSET\s+\d+'],
            'insert_values': [r'INSERT\s+INTO.*VALUES', r'\([^)]+\)'],
            'update_set': [r'UPDATE.*SET', r'SET\s+\w+\s*='],
        }

        self.sql_functions = {
            'aggregate': ['COUNT', 'SUM', 'AVG', 'MIN', 'MAX', 'GROUP_CONCAT'],
            'string': ['CONCAT', 'SUBSTRING', 'LENGTH', 'UPPER', 'LOWER', 'TRIM'],
            'date': ['NOW', 'CURDATE', 'DATE', 'YEAR', 'MONTH', 'DAY'],
            'conditional': ['IF', 'CASE', 'WHEN', 'THEN', 'ELSE'],
            'information': ['VERSION', 'DATABASE', 'USER', 'CURRENT_USER'],
        }

    def identify_injection_context(self, original_query_hint: str,
                                   response_text: str) -> Dict:
        """
        Identifie le contexte précis de l'injection SQL.

        Args:
            original_query_hint: Indice sur la requête originale (URL, paramètre, etc.)
            response_text: Réponse HTTP

        Returns:
            Dict avec contexte détecté et recommandations spécifiques
        """
        context_info = {
            'detected_contexts': [],
            'primary_context': None,
            'injection_point': None,
            'recommended_techniques': [],
            'escape_requirements': [],
        }

        # Analyser les patterns de contexte
        for context_name, patterns in self.injection_contexts.items():
            for pattern in patterns:
                if re.search(pattern, response_text, re.IGNORECASE):
                    context_info['detected_contexts'].append(context_name)

        # Déterminer le contexte principal
        if context_info['detected_contexts']:
            context_info['primary_context'] = context_info['detected_contexts'][0]

        # Recommandations basées sur le contexte
        if 'string_literal' in context_info['detected_contexts']:
            context_info['recommended_techniques'].extend(['error_based', 'union_based'])
            context_info['escape_requirements'].append("Échapper les quotes")

        if 'numeric' in context_info['detected_contexts']:
            context_info['recommended_techniques'].extend(['union_based', 'boolean_based'])
            context_info['escape_requirements'].append("Pas d'échappement nécessaire")

        if 'order_by' in context_info['detected_contexts']:
            context_info['recommended_techniques'].append('boolean_based')
            context_info['escape_requirements'].append("Injection dans clause ORDER BY")

        return context_info

    def detect_sql_dialect_features(self, response_text: str) -> Dict:
        """
        Détecte les fonctionnalités spécifiques au dialecte SQL utilisé.
        """
        features = {
            'functions_detected': [],
            'keywords_detected': [],
            'syntax_features': [],
            'backend_hints': set(),
        }

        text_upper = response_text.upper()

        # Détecter les fonctions SQL
        for func_type, functions in self.sql_functions.items():
            for func in functions:
                if func in text_upper:
                    features['functions_detected'].append({
                        'function': func,
                        'type': func_type
                    })

        # Détecter les caractéristiques syntaxiques spécifiques
        syntax_patterns = {
            'mysql': [r'CONCAT_WS', r'GROUP_CONCAT', r'LIMIT\s+\d+\s*,\s*\d+', r'`\w+`'],
            'postgresql': [r'::', r'ARRAY', r'ROW', r'\$\d+'],
            'mssql': [r'\[dbo\]', r'EXEC\s+', r'@@', r'IDENTITY'],
            'oracle': [r'DUAL', r'ROWNUM', r'SYS\.', r'NVL'],
            'sqlite': [r'PRAGMA', r'AUTOINCREMENT', r'sqlite_'],
        }

        for backend, patterns in syntax_patterns.items():
            for pattern in patterns:
                if re.search(pattern, response_text, re.IGNORECASE):
                    features['backend_hints'].add(backend)
                    features['syntax_features'].append(f"{backend}: {pattern}")

        features['backend_hints'] = list(features['backend_hints'])

        return features

    def analyze_query_structure(self, suspected_query: str) -> Dict:
        """
        Analyse la structure d'une requête SQL suspectée.
        """
        structure = {
            'query_type': None,
            'tables_referenced': [],
            'columns_referenced': [],
            'conditions': [],
            'joins': [],
            'subqueries': 0,
            'complexity_score': 0,
        }

        # Détecter le type de requête
        query_types = ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'UNION', 'DROP', 'CREATE']
        for qtype in query_types:
            if re.search(rf'\b{qtype}\b', suspected_query, re.IGNORECASE):
                structure['query_type'] = qtype
                break

        # Extraire les tables
        table_patterns = [
            r'FROM\s+(\w+)',
            r'JOIN\s+(\w+)',
            r'INTO\s+(\w+)',
            r'UPDATE\s+(\w+)',
        ]
        for pattern in table_patterns:
            matches = re.findall(pattern, suspected_query, re.IGNORECASE)
            structure['tables_referenced'].extend(matches)

        # Compter les subqueries
        structure['subqueries'] = suspected_query.count('(SELECT')

        # Calculer le score de complexité
        structure['complexity_score'] = (
            len(structure['tables_referenced']) * 10 +
            len(structure['columns_referenced']) * 5 +
            structure['subqueries'] * 20 +
            suspected_query.count('JOIN') * 15
        )

        return structure


# =============================================================================
# CLASSE D'ANALYSE DE PAYLOADS
# =============================================================================
class PayloadAnalyzer:
    """
    Analyse les payloads d'injection et leur efficacité.
    """

    def __init__(self):
        self.payload_categories = {
            'basic': ['\'', '"', '1\'', '1"'],
            'boolean': ['AND 1=1', 'AND 1=2', 'OR 1=1'],
            'time_based': ['SLEEP', 'BENCHMARK', 'WAITFOR', 'PG_SLEEP'],
            'union': ['UNION SELECT', 'UNION ALL SELECT'],
            'stacked': [';', '; --', '/**/;/**/'],
            'comment': ['--', '#', '/*', '*/'],
            'encoding': ['%27', '%22', '\x00', 'CHAR(', 'HEX('],
            'evasion': ['/**/OR/**/', '/*!50000OR*/', 'UnIoN', 'SeLeCt'],
        }

        self.payload_success_patterns = {
            'error': SQL_ERROR_PATTERNS,
            'data_leak': [r'root@', r'admin@', r'\d+\.\d+\.\d+', r'database:'],
            'structural_change': [r'<table', r'<tr>', r'<td>', r'\{.*\}'],
        }

    def categorize_payload(self, payload: str) -> List[str]:
        """
        Catégorise un payload selon ses caractéristiques.
        """
        categories = []
        payload_upper = payload.upper()

        for category, keywords in self.payload_categories.items():
            for keyword in keywords:
                if keyword.upper() in payload_upper:
                    categories.append(category)
                    break

        return categories if categories else ['unknown']

    def calculate_payload_complexity(self, payload: str) -> Dict:
        """
        Calcule la complexité d'un payload.
        """
        complexity = {
            'length': len(payload),
            'special_chars_count': len(re.findall(r'[^a-zA-Z0-9\s]', payload)),
            'sql_keywords_count': 0,
            'encoding_techniques': 0,
            'complexity_score': 0,
        }

        # Compter les mots-clés SQL
        sql_keywords = ['SELECT', 'FROM', 'WHERE', 'UNION', 'AND', 'OR', 'INSERT',
                       'UPDATE', 'DELETE', 'DROP', 'CREATE', 'TABLE']
        for keyword in sql_keywords:
            complexity['sql_keywords_count'] += payload.upper().count(keyword)

        # Détecter les techniques d'encodage
        encoding_patterns = [r'%[0-9A-F]{2}', r'\\x[0-9A-F]{2}', r'CHAR\(', r'HEX\(', r'0x']
        for pattern in encoding_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                complexity['encoding_techniques'] += 1

        # Score de complexité
        complexity['complexity_score'] = (
            complexity['length'] * 0.1 +
            complexity['special_chars_count'] * 2 +
            complexity['sql_keywords_count'] * 5 +
            complexity['encoding_techniques'] * 10
        )

        return complexity

    def evaluate_payload_stealth(self, payload: str) -> Dict:
        """
        Évalue la furtivité d'un payload (capacité à éviter la détection WAF).
        """
        stealth = {
            'stealth_score': 100,  # Score sur 100
            'detected_patterns': [],
            'recommendations': [],
        }

        # Patterns suspects facilement détectables
        obvious_patterns = [
            (r'UNION\s+SELECT', 'UNION SELECT classique', -30),
            (r'OR\s+1\s*=\s*1', 'OR 1=1 basique', -25),
            (r'--', 'Commentaires SQL évidents', -15),
            (r"'\s+OR\s+'", 'Quote OR quote', -20),
            (r';.*DROP', 'DROP dangereux', -40),
            (r'SLEEP\(\d+\)', 'SLEEP avec durée fixe', -20),
        ]

        for pattern, description, penalty in obvious_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                stealth['stealth_score'] += penalty
                stealth['detected_patterns'].append(description)

        # Patterns furtifs (bonus)
        stealthy_patterns = [
            (r'/\*.*\*/', 'Utilisation de commentaires inline', +10),
            (r'CHAR\(', 'Encodage CHAR', +15),
            (r'CONCAT', 'Concaténation', +10),
            (r'[uU][nN][iI][oO][nN]', 'Casse mixte', +15),
            (r'%[0-9A-F]{2}', 'URL encoding', +10),
        ]

        for pattern, description, bonus in stealthy_patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                stealth['stealth_score'] += bonus

        # Limiter entre 0 et 100
        stealth['stealth_score'] = max(0, min(100, stealth['stealth_score']))

        # Recommandations
        if stealth['stealth_score'] < 50:
            stealth['recommendations'].extend([
                "Utiliser l'encodage (URL, HEX, CHAR)",
                "Mélanger la casse des mots-clés",
                "Utiliser des commentaires inline",
                "Fragmenter les payloads",
            ])

        return stealth

    def generate_payload_variants(self, base_payload: str,
                                  techniques: List[str] = None) -> List[str]:
        """
        Génère des variantes d'un payload avec différentes techniques d'évasion.

        Args:
            base_payload: Payload de base
            techniques: Liste des techniques à appliquer
                       ['case', 'comment', 'encoding', 'concat']
        """
        if techniques is None:
            techniques = ['case', 'comment', 'encoding']

        variants = [base_payload]

        for technique in techniques:
            if technique == 'case':
                # Mélanger la casse
                variant = ''.join(
                    c.upper() if i % 2 == 0 else c.lower()
                    for i, c in enumerate(base_payload)
                )
                variants.append(variant)

            elif technique == 'comment':
                # Ajouter des commentaires inline
                variant = base_payload.replace(' ', '/**/')
                variants.append(variant)

                variant = base_payload.replace('SELECT', 'SEL/**/ECT')
                variants.append(variant)

            elif technique == 'encoding':
                # URL encoding
                variant = ''.join(f'%{ord(c):02X}' if c in ['\'', '"', ' '] else c
                                 for c in base_payload)
                variants.append(variant)

            elif technique == 'concat':
                # Concaténation
                if 'SELECT' in base_payload.upper():
                    variant = base_payload.replace('SELECT', 'CONCAT(CHAR(83),CHAR(69),CHAR(76),CHAR(69),CHAR(67),CHAR(84))')
                    variants.append(variant)

        return list(set(variants))  # Supprimer les doublons


# =============================================================================
# CLASSE DE DÉTECTION DE PATTERNS COMPLEXES
# =============================================================================
class PatternDetector:
    """
    Détection de patterns complexes et comportements suspects dans les réponses.
    """

    def __init__(self):
        self.suspicious_patterns = {
            'debug_info': [
                r'SQL\s+Error', r'Warning:', r'Notice:', r'Debug:',
                r'Stack\s+trace', r'Call\s+stack', r'Exception:',
            ],
            'path_disclosure': [
                r'[A-Z]:\\[\w\\]+', r'/var/www/', r'/usr/local/',
                r'/home/[\w/]+', r'C:\\xampp\\', r'/opt/',
            ],
            'database_structure': [
                r'Table\s+\'\w+\'', r'Column\s+\'\w+\'', r'Database\s+\'\w+\'',
                r'information_schema', r'sys\.', r'mysql\.',
            ],
            'version_info': [
                r'Version\s+\d+\.\d+', r'Server\s+version', r'PHP/\d+\.\d+',
                r'Apache/\d+\.\d+', r'nginx/\d+\.\d+',
            ],
        }

        self.behavior_patterns = {
            'defensive': ['blocked', 'forbidden', 'denied', 'suspicious'],
            'vulnerable': ['syntax error', 'unexpected', 'invalid', 'unknown'],
            'informative': ['warning', 'notice', 'deprecated', 'failed'],
        }

    def detect_information_disclosure(self, response_text: str) -> Dict:
        """
        Détecte toutes les formes de divulgation d'informations.
        """
        disclosures = {
            'found': False,
            'categories': [],
            'details': {},
            'severity': 'LOW',
        }

        for category, patterns in self.suspicious_patterns.items():
            matches = []
            for pattern in patterns:
                found = re.findall(pattern, response_text, re.IGNORECASE)
                if found:
                    matches.extend(found)

            if matches:
                disclosures['found'] = True
                disclosures['categories'].append(category)
                disclosures['details'][category] = {
                    'count': len(matches),
                    'samples': matches[:5]
                }

        # Calculer la sévérité
        if 'database_structure' in disclosures['categories']:
            disclosures['severity'] = 'HIGH'
        elif 'debug_info' in disclosures['categories']:
            disclosures['severity'] = 'MEDIUM'

        return disclosures

    def analyze_response_behavior(self, response_text: str,
                                  status_code: int) -> Dict:
        """
        Analyse le comportement de la réponse pour classification.
        """
        behavior = {
            'type': 'normal',
            'indicators': [],
            'confidence': 0,
            'description': '',
        }

        text_lower = response_text.lower()

        # Vérifier chaque type de comportement
        for behavior_type, keywords in self.behavior_patterns.items():
            matches = sum(1 for kw in keywords if kw in text_lower)
            if matches > 0:
                behavior['type'] = behavior_type
                behavior['indicators'].append(f"{matches} keywords matched")
                behavior['confidence'] = min(100, matches * 25)

        # Analyser le status code
        if status_code >= 500:
            behavior['type'] = 'error'
            behavior['indicators'].append(f"Server error: {status_code}")
            behavior['confidence'] = max(behavior['confidence'], 75)
        elif status_code in [403, 406]:
            behavior['type'] = 'defensive'
            behavior['indicators'].append(f"Defensive response: {status_code}")
            behavior['confidence'] = max(behavior['confidence'], 80)

        # Description
        descriptions = {
            'defensive': "Le serveur bloque activement les tentatives d'injection",
            'vulnerable': "Le serveur semble vulnérable avec erreurs SQL",
            'informative': "Le serveur divulgue des informations utiles",
            'error': "Le serveur rencontre des erreurs internes",
            'normal': "Réponse normale sans indices significatifs",
        }
        behavior['description'] = descriptions.get(behavior['type'], '')

        return behavior

    def detect_rate_limiting(self, response_history: List[Dict]) -> Dict:
        """
        Détecte si le serveur applique une limitation de débit.

        Args:
            response_history: Liste de dicts avec 'timestamp', 'status_code', 'text'
        """
        rate_limit = {
            'detected': False,
            'evidence': [],
            'pattern': None,
            'recommendation': '',
        }

        if len(response_history) < 5:
            return rate_limit

        # Analyser les status codes
        recent_429 = sum(1 for r in response_history[-10:] if r.get('status_code') == 429)
        if recent_429 > 0:
            rate_limit['detected'] = True
            rate_limit['pattern'] = 'HTTP 429 Too Many Requests'
            rate_limit['evidence'].append(f"{recent_429} réponses 429 détectées")

        # Analyser les temps de réponse (augmentation progressive)
        if len(response_history) >= 10:
            recent_times = [r.get('elapsed', 0) for r in response_history[-10:]]
            if recent_times and max(recent_times) > min(recent_times) * 3:
                rate_limit['detected'] = True
                rate_limit['pattern'] = 'Ralentissement progressif'
                rate_limit['evidence'].append("Temps de réponse augmentant de façon suspecte")

        # Chercher des messages de rate limiting
        rate_limit_keywords = ['rate limit', 'too many requests', 'slow down',
                              'retry after', 'throttle']
        for response in response_history[-5:]:
            text_lower = response.get('text', '').lower()
            for keyword in rate_limit_keywords:
                if keyword in text_lower:
                    rate_limit['detected'] = True
                    rate_limit['evidence'].append(f"Keyword détecté: {keyword}")
                    break

        if rate_limit['detected']:
            rate_limit['recommendation'] = (
                "Réduire le taux de requêtes, ajouter des délais aléatoires, "
                "et considérer l'utilisation de proxies rotatifs"
            )

        return rate_limit

    def detect_honeypot(self, response_text: str, headers: Dict) -> Dict:
        """
        Détecte les signes d'un honeypot ou d'un système de tromperie.
        """
        honeypot = {
            'suspected': False,
            'indicators': [],
            'confidence': 0,
            'warnings': [],
        }

        # Indicateurs de honeypot
        honeypot_indicators = [
            (r'honeypot', 'Mot "honeypot" présent', 50),
            (r'trap', 'Indicateur de piège', 30),
            (r'fake', 'Contenu possiblement faux', 20),
            (r'canary', 'Token canary détecté', 40),
        ]

        for pattern, description, score in honeypot_indicators:
            if re.search(pattern, response_text, re.IGNORECASE):
                honeypot['suspected'] = True
                honeypot['indicators'].append(description)
                honeypot['confidence'] += score

        # Headers suspects
        suspicious_headers = ['X-Honeypot', 'X-Trap', 'X-Decoy']
        for header in suspicious_headers:
            if header in headers:
                honeypot['suspected'] = True
                honeypot['indicators'].append(f"Header suspect: {header}")
                honeypot['confidence'] += 30

        # Comportement incohérent
        if len(response_text) > 0 and len(response_text) < 100:
            if 'success' in response_text.lower() and 'error' in response_text.lower():
                honeypot['suspected'] = True
                honeypot['indicators'].append("Réponse incohérente (success + error)")
                honeypot['confidence'] += 25

        honeypot['confidence'] = min(100, honeypot['confidence'])

        if honeypot['suspected']:
            honeypot['warnings'].extend([
                "⚠️ Ce système pourrait être un honeypot",
                "⚠️ Vos activités pourraient être enregistrées",
                "⚠️ Envisagez de cesser les tests sur cette cible",
            ])

        return honeypot


# =============================================================================
# CLASSE DE SCORING MULTI-FACTEURS
# =============================================================================
class MultiFactorScorer:
    """
    Système de scoring avancé prenant en compte multiples facteurs
    pour déterminer la probabilité et la sévérité d'une vulnérabilité.
    """

    def __init__(self):
        self.factor_weights = {
            'error_detection': 40,
            'content_difference': 25,
            'time_anomaly': 30,
            'data_leakage': 50,
            'backend_identified': 35,
            'consistent_pattern': 45,
            'waf_bypass': 20,
        }

    def calculate_vulnerability_score(self, factors: Dict) -> Dict:
        """
        Calcule un score de vulnérabilité basé sur plusieurs facteurs.

        Args:
            factors: Dict avec les facteurs détectés (True/False ou valeurs numériques)

        Returns:
            Dict avec score, niveau de confiance et analyse
        """
        total_score = 0
        max_possible = 0
        detected_factors = []

        for factor, weight in self.factor_weights.items():
            max_possible += weight

            if factor in factors:
                factor_value = factors[factor]

                # Convertir en score (0-1)
                if isinstance(factor_value, bool):
                    score = 1.0 if factor_value else 0.0
                elif isinstance(factor_value, (int, float)):
                    score = min(1.0, max(0.0, factor_value))
                else:
                    score = 0.0

                contribution = weight * score
                total_score += contribution

                if score > 0:
                    detected_factors.append({
                        'factor': factor,
                        'score': score,
                        'contribution': contribution,
                    })

        # Normaliser sur 100
        final_score = (total_score / max_possible) * 100 if max_possible > 0 else 0

        # Déterminer le niveau de confiance
        if final_score >= 80:
            confidence = 'CRITICAL'
            likelihood = 'Très probable'
        elif final_score >= 60:
            confidence = 'HIGH'
            likelihood = 'Probable'
        elif final_score >= 40:
            confidence = 'MEDIUM'
            likelihood = 'Possible'
        elif final_score >= 20:
            confidence = 'LOW'
            likelihood = 'Peu probable'
        else:
            confidence = 'INFO'
            likelihood = 'Très peu probable'

        return {
            'score': round(final_score, 2),
            'confidence': confidence,
            'likelihood': likelihood,
            'detected_factors': detected_factors,
            'max_possible': max_possible,
            'factors_count': len(detected_factors),
        }

    def compare_vulnerability_scores(self, scores: List[Dict]) -> Dict:
        """
        Compare plusieurs scores de vulnérabilité pour identifier la plus sévère.
        """
        if not scores:
            return {}

        # Trier par score décroissant
        sorted_scores = sorted(scores, key=lambda x: x.get('score', 0), reverse=True)

        comparison = {
            'highest_score': sorted_scores[0],
            'lowest_score': sorted_scores[-1],
            'average_score': sum(s.get('score', 0) for s in scores) / len(scores),
            'severity_distribution': Counter(s.get('confidence', 'INFO') for s in scores),
            'recommendation': '',
        }

        # Recommandation basée sur le score le plus élevé
        highest = comparison['highest_score']
        if highest.get('score', 0) >= 80:
            comparison['recommendation'] = "Vulnérabilité critique détectée - Action immédiate requise"
        elif highest.get('score', 0) >= 60:
            comparison['recommendation'] = "Vulnérabilité significative - Correction prioritaire"
        elif highest.get('score', 0) >= 40:
            comparison['recommendation'] = "Vulnérabilité potentielle - Investigation approfondie recommandée"
        else:
            comparison['recommendation'] = "Risque faible - Surveillance continue"

        return comparison
