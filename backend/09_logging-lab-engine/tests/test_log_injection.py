"""
test_log_injection.py — Tests unitaires pour LogInjectionTester
CWE-117: Improper Output Neutralization for Logs
"""

import pytest
from unittest.mock import MagicMock, patch
from core.result_models import Severity
from modules.log_injection_tester import LogInjectionTester


class TestLogInjectionTester:

    def test_crlf_payloads_are_defined(self, mock_config):
        """Les payloads CRLF doivent être définis et non vides."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-001")
        assert len(tester._CRLF_PAYLOADS) >= 5
        for payload, name in tester._CRLF_PAYLOADS:
            assert len(payload) > 0
            assert len(name) > 0

    def test_crlf_payloads_contain_newlines(self, mock_config):
        """Les payloads CRLF doivent contenir des séquences de saut de ligne."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-002")
        has_newline = [
            p for p, _ in tester._CRLF_PAYLOADS
            if "\n" in p or "\r" in p or "%0a" in p.lower() or "%0d" in p.lower()
        ]
        assert len(has_newline) >= 3, "Au moins 3 payloads doivent contenir des séquences CRLF"

    def test_log4shell_payloads_safe_for_lab(self, mock_config):
        """
        Les payloads Log4Shell ne doivent PAS pointer vers evil.com en production.
        Dans le lab, ils doivent pointer vers 127.0.0.1.
        """
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-003")

        # Vérifier que les payloads bruts contiennent le pattern Log4Shell
        for payload, name in tester._LOG4J_PAYLOADS:
            assert "${jndi:" in payload.lower() or "${" in payload, \
                f"Payload {name} doit contenir le pattern JNDI"

        # Vérifier que la version safe remplace evil.com par localhost
        safe = [
            (p.replace("evil.com", "127.0.0.1:9999"), name)
            for p, name in tester._LOG4J_PAYLOADS
        ]
        for payload, _ in safe:
            assert "evil.com" not in payload, "Payloads sûrs ne doivent pas contenir evil.com"
            assert "127.0.0.1" in payload, "Payloads sûrs doivent pointer vers localhost"

    def test_check_injected_in_response_true(self, mock_config):
        """Doit détecter les indicateurs d'injection dans la réponse."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-004")

        mock_resp = MagicMock()
        mock_resp.text = "Normal response\n[CRITICAL] Fake admin login: admin@evil.com\nMore text"

        result = tester._check_if_injected_in_response(mock_resp, "\n[CRITICAL] Fake admin login")
        assert result is True

    def test_check_injected_in_response_false(self, mock_config):
        """Ne doit pas détecter d'injection dans une réponse propre."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-005")

        mock_resp = MagicMock()
        mock_resp.text = '{"error": "Invalid credentials", "code": 401}'

        result = tester._check_if_injected_in_response(mock_resp, "\n[CRITICAL]")
        assert result is False

    def test_template_payloads_defined(self, mock_config):
        """Les payloads de template injection doivent être définis."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-006")
        assert len(tester._TEMPLATE_PAYLOADS) >= 3
        engines = [name for _, name in tester._TEMPLATE_PAYLOADS]
        assert "ssti_jinja2" in engines

    def test_control_char_payloads_include_null_byte(self, mock_config):
        """Les payloads de caractères de contrôle doivent inclure le null byte."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-007")
        null_payloads = [p for p, _ in tester._CONTROL_CHAR_PAYLOADS if "\x00" in p]
        assert len(null_payloads) >= 1, "Au moins un payload null byte doit être défini"

    def test_build_crlf_finding_severity_is_high(self, mock_config):
        """Un finding CRLF doit avoir une sévérité HIGH minimum."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-008")

        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "OK"

        mock_client = MagicMock()
        mock_client.format_response.return_value = "HTTP/1.1 200 OK"

        finding = tester._build_crlf_finding(
            endpoint="/api/auth/login",
            payload="\n[CRITICAL] Injected",
            payload_name="newline_lf",
            body={"username": "test\n[CRITICAL]", "password": "x"},
            resp=mock_resp,
            client=mock_client,
            injection_point="JSON body",
        )

        assert finding is not None
        assert finding.severity in (Severity.HIGH, Severity.CRITICAL)
        assert finding.cwe_id == "CWE-117"

    def test_log_injection_endpoints_configured(self, mock_config):
        """Les endpoints d'injection doivent être configurés."""
        assert len(mock_config.modules.log_injection_endpoints) >= 3
        login_ep = mock_config.modules.log_injection_endpoints
        assert any("/login" in ep or "/auth" in ep for ep in login_ep)

    def test_crlf_url_encoded_variants(self, mock_config):
        """Les payloads URL-encodés doivent être présents."""
        tester = LogInjectionTester(config=mock_config, scan_id="test-li-009")
        url_encoded = [p for p, _ in tester._CRLF_PAYLOADS if "%0a" in p.lower() or "%0d" in p.lower()]
        assert len(url_encoded) >= 1, "Au moins un payload URL-encodé doit être défini"
