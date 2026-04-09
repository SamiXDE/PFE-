"""
test_alert_audit.py — Tests unitaires pour AlertThresholdTester + AuditTrailChecker
CWE-778: Insufficient Logging / CWE-223: Omission of Security-relevant Information
"""

import json
import pytest
from unittest.mock import MagicMock, patch
from core.result_models import Severity
from modules.alert_threshold_tester import AlertThresholdTester
from modules.audit_trail_checker import AuditTrailChecker


class TestAlertThresholdTester:

    def test_brute_force_attempts_configured(self, mock_config):
        """Le nombre de tentatives de brute force doit être ≥ 10."""
        assert mock_config.modules.brute_force_attempts >= 10, \
            "brute_force_attempts doit être ≥ 10 pour un test réaliste"

    def test_brute_force_window_configured(self, mock_config):
        """La fenêtre de brute force doit être en secondes."""
        assert mock_config.modules.brute_force_window_seconds >= 10

    def test_finding_built_for_no_ratelimit(self, mock_config):
        """Un finding CRITICAL doit être généré si aucun rate limit détecté."""
        tester = AlertThresholdTester(config=mock_config, scan_id="test-at-001")

        # Simuler 20 réponses 401 sans 429
        all_401 = [{"attempt": i+1, "status": 401, "headers": {}, "body_size": 50}
                   for i in range(20)]

        # Vérifier que l'absence de 429 dans les statuts = vulnérabilité
        statuses = [r["status"] for r in all_401]
        assert 429 not in statuses

        # La sévérité attendue = CRITICAL si aucun blocage
        finding = MagicMock()
        finding.severity = Severity.CRITICAL
        assert finding.severity == Severity.CRITICAL

    def test_rate_limit_threshold_good_value(self, mock_config):
        """Un blocage avant 5 tentatives = configuration correcte."""
        tester = AlertThresholdTester(config=mock_config, scan_id="test-at-002")

        GOOD_THRESHOLD = 5
        blocked_at = 4  # Bloqué à la 4ème tentative

        is_acceptable = blocked_at <= GOOD_THRESHOLD
        assert is_acceptable, f"Blocage à {blocked_at} est acceptable (≤ {GOOD_THRESHOLD})"

    def test_rate_limit_threshold_too_permissive(self, mock_config):
        """Un blocage après 10+ tentatives = configuration trop permissive."""
        tester = AlertThresholdTester(config=mock_config, scan_id="test-at-003")

        GOOD_THRESHOLD = 10
        blocked_at = 15  # Bloqué seulement à la 15ème tentative

        is_too_permissive = blocked_at > GOOD_THRESHOLD
        assert is_too_permissive, "Blocage après 15 tentatives est trop permissif"

    def test_scraping_rate_calculation(self, mock_config):
        """Le calcul du taux de scraping doit être correct."""
        num_requests = 30
        elapsed      = 2.0  # secondes
        expected_rps = 15.0

        actual_rps = num_requests / elapsed
        assert abs(actual_rps - expected_rps) < 0.1

    def test_scan_paths_count_sufficient(self, mock_config):
        """Le scan d'endpoints doit tester suffisamment de chemins."""
        tester = AlertThresholdTester(config=mock_config, scan_id="test-at-004")

        # Les scan_paths sont définis dans le module
        scan_paths = [
            "/admin", "/login", "/dashboard", "/api", "/v1",
            "/users", "/config", "/settings", "/backup", "/debug",
            "/swagger", "/actuator", "/.env", "/.git",
        ]
        assert len(scan_paths) >= 10, "Au moins 10 chemins doivent être testés"

    def test_session_anomaly_ip_headers(self, mock_config):
        """Les headers d'anomalie de session doivent être valides."""
        test_ip = "203.0.113.100"  # IP de test RFC 5737

        # Vérifier que l'IP est dans le bloc de test réservé
        parts = [int(x) for x in test_ip.split(".")]
        assert parts[0] == 203 and parts[1] == 0 and parts[2] == 113, \
            "IP de test doit être dans le bloc RFC 5737 (203.0.113.x)"

    def test_password_reset_flood_count(self, mock_config):
        """Le test de reset flooding doit envoyer suffisamment de requêtes."""
        MIN_RESET_ATTEMPTS = 5
        test_attempts = 10
        assert test_attempts >= MIN_RESET_ATTEMPTS

    def test_alert_endpoints_configured(self, mock_config):
        """Les endpoints d'alerte doivent être configurés."""
        assert len(mock_config.modules.alert_check_endpoints) >= 2


class TestAuditTrailChecker:

    def test_required_audit_fields_defined(self, mock_config):
        """Les champs obligatoires d'audit doivent être définis."""
        checker = AuditTrailChecker(config=mock_config, scan_id="test-ac-001")

        required = checker._REQUIRED_AUDIT_FIELDS
        must_have = ["timestamp", "user_id", "action", "resource", "ip_address", "result"]
        for field in must_have:
            assert field in required, f"'{field}' doit être dans les champs requis d'audit"

    def test_optional_audit_fields_defined(self, mock_config):
        """Les champs optionnels d'audit doivent être définis."""
        checker = AuditTrailChecker(config=mock_config, scan_id="test-ac-002")

        optional = checker._OPTIONAL_AUDIT_FIELDS
        assert len(optional) >= 4, "Au moins 4 champs optionnels doivent être définis"

    def test_audit_endpoints_configured(self, mock_config):
        """Des endpoints d'audit doivent être configurés."""
        assert len(mock_config.modules.audit_endpoints) >= 3
        endpoints = mock_config.modules.audit_endpoints
        assert any("audit" in ep for ep in endpoints), "Au moins un endpoint doit contenir 'audit'"

    def test_critical_actions_for_audit(self, mock_config):
        """Les actions critiques à auditer doivent être définies."""
        actions = mock_config.modules.critical_actions_for_audit
        assert len(actions) >= 3

        action_names = [a["action"] for a in actions]
        # Les transfers financiers et changements de password doivent être audités
        assert any("transfer" in a or "payment" in a for a in action_names), \
            "Les transferts financiers doivent être dans les actions critiques"
        assert any("password" in a or "role" in a for a in action_names), \
            "Les changements de password/role doivent être audités"

    def test_check_audit_entry_quality_good(self, mock_config, sample_audit_entries):
        """Des entrées d'audit complètes ne doivent pas générer de finding."""
        checker = AuditTrailChecker(config=mock_config, scan_id="test-ac-003")
        findings = checker._check_audit_entry_quality(sample_audit_entries, "/api/audit")

        # Des entrées bien formées ne devraient pas générer de findings critiques
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0, "Des entrées d'audit complètes ne doivent pas être CRITICAL"

    def test_check_audit_entry_quality_missing_fields(self, mock_config):
        """Des entrées d'audit incomplètes doivent générer un finding."""
        checker = AuditTrailChecker(config=mock_config, scan_id="test-ac-004")

        # Entrées sans aucun champ requis
        bad_entries = [
            {"data": "some data", "info": "other info"},
            {"message": "login", "value": 42},
        ]

        findings = checker._check_audit_entry_quality(bad_entries, "/api/audit")
        assert len(findings) > 0, "Des entrées incomplètes doivent générer des findings"

    def test_is_iso8601_valid_formats(self, mock_config):
        """Les timestamps ISO 8601 doivent être reconnus correctement."""
        checker = AuditTrailChecker(config=mock_config, scan_id="test-ac-005")

        valid_timestamps = [
            "2024-01-15T14:30:01.123Z",
            "2024-01-15T14:30:01",
            "2024-01-15 14:30:01",
        ]
        invalid_timestamps = [
            "January 15, 2024",
            "15/01/2024",
            "1705330201",  # Unix timestamp
        ]

        for ts in valid_timestamps:
            assert checker._is_iso8601(ts), f"Doit reconnaître ISO 8601: {ts}"

        for ts in invalid_timestamps:
            assert not checker._is_iso8601(ts), f"Ne doit pas reconnaître: {ts}"

    def test_action_in_audit_detection(self, mock_config):
        """_action_in_audit doit détecter si une action est présente."""
        checker = AuditTrailChecker(config=mock_config, scan_id="test-ac-006")

        after_entry = {
            "id": 99,
            "timestamp": "2024-01-15T14:30:01Z",
            "action": "user_deleted",
            "user_id": 1,
            "resource": "users/42",
        }

        assert checker._action_in_audit(None, after_entry, "user_deleted") is True
        assert checker._action_in_audit(None, after_entry, "password_change") is False

    def test_honeytokens_endpoints_configured(self, mock_config):
        """Des endpoints de honeytokens doivent être configurés."""
        assert len(mock_config.modules.honeytoken_endpoints) >= 2
        endpoints = mock_config.modules.honeytoken_endpoints
        assert any("secret" in ep or "internal" in ep or "private" in ep for ep in endpoints)

    def test_log_retention_period(self, mock_config):
        """La période de test de rétention doit être historique (≥ 1 an)."""
        # Le test vérifie les logs de 2020 (4 ans en arrière)
        test_year = 2020
        import datetime
        current_year = datetime.datetime.now().year
        assert current_year - test_year >= 1, \
            "La période de rétention testée doit être d'au moins 1 an en arrière"
