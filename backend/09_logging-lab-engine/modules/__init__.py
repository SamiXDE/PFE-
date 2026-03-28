"""
Logging-Lab Engine — Modules Registry
A09:2025 Security Logging & Alerting Failures
"""

from modules.log_injection_tester       import LogInjectionTester
from modules.sensitive_data_logger      import SensitiveDataLogger
from modules.insufficient_logging_prober import InsufficientLoggingProber
from modules.alert_threshold_tester     import AlertThresholdTester
from modules.audit_trail_checker        import AuditTrailChecker
from modules.log_exposure_detector      import LogExposureDetector

MODULE_REGISTRY: dict = {
    "log_inject":   LogInjectionTester,
    "sensitive":    SensitiveDataLogger,
    "insufficient": InsufficientLoggingProber,
    "alerting":     AlertThresholdTester,
    "audit_trail":  AuditTrailChecker,
    "log_exposure": LogExposureDetector,
}

MODULE_META = {
    "log_inject": {
        "name":        "Log Injection Tester",
        "description": "CRLF injection, Log4Shell, template injection dans logs",
        "cwe":         "CWE-117",
        "color":       "red",
        "severity":    "critical",
    },
    "sensitive": {
        "name":        "Sensitive Data Logger",
        "description": "PII, passwords, cartes bancaires dans les logs",
        "cwe":         "CWE-532",
        "color":       "red",
        "severity":    "high",
    },
    "insufficient": {
        "name":        "Insufficient Logging Prober",
        "description": "Événements de sécurité non loggés (login, admin, attaques)",
        "cwe":         "CWE-778",
        "color":       "yellow",
        "severity":    "medium",
    },
    "alerting": {
        "name":        "Alert Threshold Tester",
        "description": "Brute force, scraping, rate limiting, account lockout",
        "cwe":         "CWE-778",
        "color":       "yellow",
        "severity":    "medium",
    },
    "audit_trail": {
        "name":        "Audit Trail Checker",
        "description": "Complétude, intégrité, non-répudiation, honeytokens",
        "cwe":         "CWE-223",
        "color":       "blue",
        "severity":    "low",
    },
    "log_exposure": {
        "name":        "Log Exposure Detector",
        "description": "Logs accessibles publiquement, actuator, path traversal",
        "cwe":         "CWE-532",
        "color":       "blue",
        "severity":    "high",
    },
}

__all__ = [
    "LogInjectionTester", "SensitiveDataLogger", "InsufficientLoggingProber",
    "AlertThresholdTester", "AuditTrailChecker", "LogExposureDetector",
    "MODULE_REGISTRY", "MODULE_META",
]
