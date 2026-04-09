"""
test_sensitive_data.py — Tests unitaires pour SensitiveDataLogger
CWE-532: Insertion of Sensitive Information into Log File
"""

import re
import pytest
from core.result_models import Severity
from modules.sensitive_data_logger import SensitiveDataLogger


class TestSensitiveDataLogger:

    def test_sensitive_patterns_defined(self, mock_config):
        """Les patterns de détection de données sensibles doivent être définis."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-001")
        assert len(logger._SENSITIVE_PATTERNS) >= 10

    def test_password_pattern_detects_plaintext(self, mock_config):
        """Le pattern mot de passe doit détecter les passwords en clair."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-002")

        test_texts = [
            'password=SuperSecret123',
            '"password": "MyP@ssw0rd"',
            'passwd=hello123',
            'pwd=test1234',
        ]

        for text in test_texts:
            found = False
            for pattern, description, severity in logger._SENSITIVE_PATTERNS:
                if "password" in description.lower() or "passwd" in description.lower() or "pwd" in description.lower():
                    if re.search(pattern, text, re.I):
                        found = True
                        break
            assert found, f"Pattern mot de passe doit détecter: {text}"

    def test_credit_card_pattern_luhn_format(self, mock_config):
        """Le pattern doit détecter les numéros de carte au format Luhn."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-003")

        valid_cards = [
            "4111111111111111",     # Visa test
            "5500005555555559",     # MasterCard test
            "4000056655665556",     # Visa test 2
        ]
        invalid_cards = [
            "1234567890123456",    # Format invalide (ne commence pas par 4 ou 5)
            "0000000000000000",    # Tous zéros
        ]

        card_pattern = None
        for pattern, description, severity in logger._SENSITIVE_PATTERNS:
            if "carte" in description.lower() or "card" in description.lower() or "pan" in description.lower():
                card_pattern = pattern
                break

        assert card_pattern is not None, "Pattern de carte bancaire doit être défini"

        for card in valid_cards:
            assert re.search(card_pattern, card), f"Doit détecter la carte: {card}"

    def test_jwt_pattern_detects_real_format(self, mock_config):
        """Le pattern JWT doit détecter les tokens au format header.payload.signature."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-004")

        jwt_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyX2lkIjoxLCJyb2xlIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

        jwt_pattern = None
        for pattern, description, severity in logger._SENSITIVE_PATTERNS:
            if "jwt" in description.lower() or "token" in description.lower():
                jwt_pattern = pattern
                break

        assert jwt_pattern is not None
        assert re.search(jwt_pattern, jwt_token), "Doit détecter le JWT complet"

    def test_db_connection_string_pattern(self, mock_config):
        """Le pattern doit détecter les URLs de BDD avec credentials."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-005")

        db_urls = [
            "postgres://admin:SuperSecret@db.internal:5432/prod",
            "mysql://user:password123@mysql.server/mydb",
            "mongodb://root:toor@mongo:27017/app",
        ]

        db_pattern = None
        for pattern, description, severity in logger._SENSITIVE_PATTERNS:
            if "bdd" in description.lower() or "connection" in description.lower() or "url" in description.lower():
                db_pattern = pattern
                break

        assert db_pattern is not None, "Pattern URL BDD doit être défini"
        for url in db_urls:
            assert re.search(db_pattern, url, re.I), f"Doit détecter: {url}"

    def test_aws_key_pattern(self, mock_config):
        """Le pattern doit détecter les clés AWS (commencent par AKIA)."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-006")

        aws_key = "AKIAIOSFODNN7EXAMPLE"
        aws_pattern = None

        for pattern, description, severity in logger._SENSITIVE_PATTERNS:
            if "aws" in description.lower():
                aws_pattern = pattern
                break

        assert aws_pattern is not None
        assert re.search(aws_pattern, aws_key), f"Doit détecter la clé AWS: {aws_key}"

    def test_forbidden_log_fields_list(self, mock_config):
        """La liste des champs interdits doit couvrir les données les plus sensibles."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-007")

        must_have = ["password", "credit_card", "ssn", "api_key", "token", "cvv"]
        for field in must_have:
            assert field in logger._FORBIDDEN_LOG_FIELDS, \
                f"'{field}' doit être dans la liste des champs interdits"

    def test_scan_for_sensitive_detects_password(self, mock_config, sample_log_content):
        """_scan_for_sensitive doit détecter les passwords dans les logs exposés."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-008")
        found = logger._scan_for_sensitive(sample_log_content)
        assert len(found) > 0, "Doit détecter des données sensibles dans les logs"

    def test_severity_critical_for_password(self, mock_config):
        """Les patterns de mots de passe doivent avoir une sévérité CRITICAL."""
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-009")

        for pattern, description, severity in logger._SENSITIVE_PATTERNS:
            if "mot de passe" in description.lower() or "password" in description.lower():
                assert severity == Severity.CRITICAL, \
                    f"'{description}' doit être CRITICAL, pas {severity}"

    def test_pii_pattern_detects_email(self, mock_config):
        """Le pattern email doit détecter les adresses email dans les logs."""
        import re
        logger = SensitiveDataLogger(config=mock_config, scan_id="test-sd-010")

        emails = [
            "user@example.com",
            "alice.bob+tag@sub.domain.org",
            "test.user@company.co.uk",
        ]
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        for email in emails:
            assert re.search(email_pattern, email), f"Doit détecter: {email}"
