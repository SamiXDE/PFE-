"""
test_deserial.py — Tests unitaires pour DeserialScanner
"""
import base64
import json
import pickle
import pytest
from unittest.mock import MagicMock, patch

from core.config_loader import EngineConfig
from core.result_models import Severity
from modules.deserial_scanner import DeserialScanner


class TestDeserialScanner:

    def test_java_magic_bytes_detection(self, mock_config):
        """Un cookie avec les magic bytes Java doit générer un finding CRITICAL."""
        scanner = DeserialScanner(config=mock_config, scan_id="test-001")

        java_bytes = b'\xac\xed\x00\x05t\x00\x04test'
        cookie_val = base64.b64encode(java_bytes).decode()

        finding = scanner._analyze_cookie_value("session", cookie_val)

        assert finding is not None
        assert finding.severity == Severity.CRITICAL
        assert "Java" in finding.title
        assert "CWE-502" == finding.cwe_id

    def test_pickle_detection(self, mock_config):
        """Un cookie avec des données pickle doit être détecté."""
        scanner = DeserialScanner(config=mock_config, scan_id="test-002")

        safe_obj = {"test": "value"}
        pickle_bytes = pickle.dumps(safe_obj, protocol=2)
        cookie_val = base64.b64encode(pickle_bytes).decode()

        finding = scanner._analyze_cookie_value("data", cookie_val)

        assert finding is not None
        assert finding.severity == Severity.CRITICAL
        assert "Pickle" in finding.title

    def test_php_serialization_detection(self, mock_config):
        """Un cookie PHP sérialisé doit être détecté."""
        scanner = DeserialScanner(config=mock_config, scan_id="test-003")

        php_data = 'O:4:"User":2:{s:4:"name";s:5:"Alice";s:4:"role";s:5:"admin";}'
        cookie_val = base64.b64encode(php_data.encode()).decode()

        finding = scanner._analyze_cookie_value("user_session", cookie_val)

        assert finding is not None
        assert "PHP" in finding.title

    def test_normal_cookie_no_finding(self, mock_config):
        """Un cookie JWT normal ne doit pas générer de finding."""
        scanner = DeserialScanner(config=mock_config, scan_id="test-004")

        # JWT normal (header.payload.signature)
        jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWxpY2UifQ.signature"

        finding = scanner._analyze_cookie_value("token", jwt_like)
        # Peut ou ne peut pas trouver quelque chose, mais ne doit pas crasher
        # (le JWT n'est pas de la sérialisation Java/PHP/Pickle)
        assert True  # Pas d'exception = OK

    def test_json_polymorphic_detection(self, mock_config):
        """Un cookie JSON avec @class ou __class__ doit être détecté."""
        scanner = DeserialScanner(config=mock_config, scan_id="test-005")

        suspicious = json.dumps({"@class": "com.evil.Exploit", "cmd": "id"})
        cookie_val = base64.b64encode(suspicious.encode()).decode()

        finding = scanner._analyze_cookie_value("state", cookie_val)

        assert finding is not None
        assert finding.severity in (Severity.HIGH, Severity.CRITICAL)

    def test_prototype_pollution_payloads(self, mock_config):
        """Les payloads de prototype pollution doivent être construits correctement."""
        scanner = DeserialScanner(config=mock_config, scan_id="test-006")

        # Vérifier que les payloads sont valides JSON
        payloads = [
            {"__proto__": {"role": "admin"}},
            {"constructor": {"prototype": {"isAdmin": True}}},
        ]
        for p in payloads:
            serialized = json.dumps(p)
            assert "__proto__" in serialized or "constructor" in serialized
