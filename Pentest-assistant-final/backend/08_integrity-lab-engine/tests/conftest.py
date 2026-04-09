"""
conftest.py — Configuration globale des tests Pytest
Integrity-Lab Engine — A08:2025
"""

import pytest
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config_loader import EngineConfig, TargetConfig, ScanConfig, ModulesConfig, OutputConfig


@pytest.fixture
def mock_config() -> EngineConfig:
    """Configuration de test avec des valeurs sûres pour le lab."""
    return EngineConfig(
        target=TargetConfig(
            base_url="http://localhost:3000",
            ip_address="127.0.0.1",
            timeout=5,
            max_retries=1,
            verify_ssl=False,
        ),
        scan=ScanConfig(
            delay_between_requests=0.0,
            max_concurrent=2,
            default_credentials=[
                {"username": "alice", "password": "password123"},
                {"username": "admin", "password": "admin123"},
            ],
        ),
        modules=ModulesConfig(),
        output=OutputConfig(log_level="DEBUG"),
    )


@pytest.fixture
def mock_response_200():
    """Mock d'une réponse HTTP 200."""
    resp = MagicMock()
    resp.status_code = 200
    resp.text = '{"id": 1, "username": "alice", "role": "user"}'
    resp.json.return_value = {"id": 1, "username": "alice", "role": "user"}
    resp.headers = {"Content-Type": "application/json"}
    resp.content = resp.text.encode()
    return resp


@pytest.fixture
def mock_response_403():
    """Mock d'une réponse HTTP 403."""
    resp = MagicMock()
    resp.status_code = 403
    resp.text = '{"error": "Forbidden"}'
    resp.json.return_value = {"error": "Forbidden"}
    resp.headers = {"Content-Type": "application/json"}
    resp.content = resp.text.encode()
    return resp
