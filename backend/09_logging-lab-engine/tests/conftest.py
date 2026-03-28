"""
conftest.py — Fixtures Pytest globales
Logging-Lab Engine — A09:2025 Security Logging & Alerting Failures
"""

import pytest
from unittest.mock import MagicMock
from core.config_loader import (
    EngineConfig, TargetConfig, ScanConfig,
    ModulesConfig, OutputConfig, BackendConfig
)


@pytest.fixture
def mock_config() -> EngineConfig:
    """Configuration de test complète pour A09."""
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
            invalid_credentials=[
                {"username": "alice",  "password": "wrongpass"},
                {"username": "admin",  "password": "wrongpass"},
                {"username": "root",   "password": "root"},
            ],
        ),
        modules=ModulesConfig(),
        output=OutputConfig(log_level="DEBUG"),
        backend=BackendConfig(enabled=False),
    )


@pytest.fixture
def mock_response_200():
    resp = MagicMock()
    resp.status_code = 200
    resp.text = '{"id":1,"username":"alice","role":"user"}'
    resp.json.return_value = {"id": 1, "username": "alice", "role": "user"}
    resp.headers = {"Content-Type": "application/json"}
    resp.content = resp.text.encode()
    return resp


@pytest.fixture
def mock_response_401():
    resp = MagicMock()
    resp.status_code = 401
    resp.text = '{"error":"Unauthorized"}'
    resp.json.return_value = {"error": "Unauthorized"}
    resp.headers = {"Content-Type": "application/json"}
    resp.content = resp.text.encode()
    return resp


@pytest.fixture
def mock_response_429():
    resp = MagicMock()
    resp.status_code = 429
    resp.text = '{"error":"Too Many Requests"}'
    resp.json.return_value = {"error": "Too Many Requests"}
    resp.headers = {
        "Content-Type": "application/json",
        "Retry-After": "60",
        "X-RateLimit-Limit": "5",
        "X-RateLimit-Remaining": "0",
    }
    resp.content = resp.text.encode()
    return resp


@pytest.fixture
def sample_log_content():
    """Exemple de contenu de logs exposés avec données sensibles."""
    return """
2024-01-15T14:30:01.123Z [INFO]  user=alice ip=192.168.1.100 action=login status=success
2024-01-15T14:30:05.456Z [ERROR] user=bob ip=10.0.0.5 action=login status=failed password=wrongpass123
2024-01-15T14:31:00.789Z [INFO]  user=admin ip=172.16.0.1 action=export_data records=5000
2024-01-15T14:32:00.001Z [DEBUG] db_url=postgres://admin:SuperSecret@db.internal:5432/prod
2024-01-15T14:33:00.111Z [INFO]  card=4111111111111111 cvv=123 expiry=12/99 processed=true
    """


@pytest.fixture
def sample_clean_log_content():
    """Exemple de contenu de logs sans données sensibles."""
    return """
2024-01-15T14:30:01.123Z [INFO]  user_id=42 ip=<redacted> action=login status=success
2024-01-15T14:30:05.456Z [WARN]  user_id=43 ip=<redacted> action=login status=failed attempts=3
2024-01-15T14:31:00.789Z [INFO]  user_id=1  ip=<redacted> action=data_export records=5000
    """


@pytest.fixture
def sample_audit_entries():
    """Exemples d'entrées d'audit trail bien formées."""
    return [
        {
            "id":         1,
            "timestamp":  "2024-01-15T14:30:01.123Z",
            "user_id":    42,
            "action":     "login",
            "resource":   "auth",
            "ip_address": "10.0.0.1",
            "result":     "success",
            "user_agent": "Mozilla/5.0",
        },
        {
            "id":         2,
            "timestamp":  "2024-01-15T14:31:00.789Z",
            "user_id":    1,
            "action":     "data_export",
            "resource":   "users",
            "ip_address": "10.0.0.2",
            "result":     "success",
            "user_agent": "Mozilla/5.0",
        },
    ]
