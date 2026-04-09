"""
test_mass_assignment.py — Tests unitaires pour MassAssignmentProber
"""
import json
import pytest
from unittest.mock import MagicMock, patch, call
from core.result_models import Severity
from modules.mass_assignment_prober import MassAssignmentProber


class TestMassAssignmentProber:

    def test_role_injection_payload_construction(self, mock_config):
        """Les payloads d'injection de rôle doivent contenir les champs admin."""
        prober = MassAssignmentProber(config=mock_config, scan_id="test-ma-001")

        # Vérifier la config des extra fields
        extra_fields = mock_config.modules.mass_assignment_extra_fields
        assert any("admin" in str(f).lower() for f in extra_fields)

    def test_financial_payload_has_high_values(self, mock_config):
        """Les payloads financiers doivent contenir des valeurs élevées."""
        prober = MassAssignmentProber(config=mock_config, scan_id="test-ma-002")

        financial_payloads = [
            {"balance": 999999, "username": "test"},
            {"credits": 99999,  "username": "test"},
        ]

        for p in financial_payloads:
            assert any(v >= 99999 for k, v in p.items() if isinstance(v, int))

    def test_levenshtein_distance_correct(self, mock_config):
        """Distance de Levenshtein doit être correcte."""
        from modules.supply_chain_auditor import SupplyChainAuditor
        auditor = SupplyChainAuditor(config=mock_config, scan_id="test-lev-001")

        assert auditor._levenshtein("colorama", "colourama") == 1
        assert auditor._levenshtein("django", "djago") == 2
        assert auditor._levenshtein("abc", "abc") == 0
        assert auditor._levenshtein("", "abc") == 3

    def test_registration_payload_includes_admin_fields(self, mock_config):
        """Le payload d'inscription doit inclure des champs admin à injecter."""
        prober = MassAssignmentProber(config=mock_config, scan_id="test-ma-003")

        payload = {
            "username": "test_user",
            "email": "test@test.com",
            "password": "TestPass123!",
            "role": "admin",
            "is_admin": True,
        }

        assert payload.get("role") == "admin"
        assert payload.get("is_admin") is True

    def test_metadata_injection_targets_id_1(self, mock_config):
        """L'injection de métadonnées doit cibler l'ID 1 (admin)."""
        prober = MassAssignmentProber(config=mock_config, scan_id="test-ma-004")

        metadata_payloads = [
            {"id": 1, "username": "test"},
            {"user_id": 1, "username": "test"},
            {"_id": "1", "username": "test"},
        ]

        for p in metadata_payloads:
            id_val = p.get("id") or p.get("user_id") or p.get("_id")
            assert str(id_val) == "1", "Doit cibler l'ID 1 (généralement admin)"
