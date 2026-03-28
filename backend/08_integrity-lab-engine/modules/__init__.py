"""
Integrity-Lab Engine — Modules Registry
A08:2025 Software & Data Integrity Failures
"""

from modules.deserial_scanner        import DeserialScanner
from modules.supply_chain_auditor    import SupplyChainAuditor
from modules.mass_assignment_prober  import MassAssignmentProber
from modules.integrity_checker       import IntegrityChecker
from modules.cicd_auditor            import CICDAuditor
from modules.cookie_integrity_tester import CookieIntegrityTester

MODULE_REGISTRY: dict = {
    "deserial":      DeserialScanner,
    "supply_chain":  SupplyChainAuditor,
    "mass_assign":   MassAssignmentProber,
    "integrity":     IntegrityChecker,
    "cicd":          CICDAuditor,
    "cookie":        CookieIntegrityTester,
}

MODULE_META = {
    "deserial": {
        "name":        "Deserialization Scanner",
        "description": "Insecure Deserialization (Pickle, Java, PHP, YAML)",
        "cwe":         "CWE-502",
        "color":       "red",
    },
    "supply_chain": {
        "name":        "Supply Chain Auditor",
        "description": "Dépendances vulnérables, typosquats, SRI manquant",
        "cwe":         "CWE-829 / CWE-494",
        "color":       "red",
    },
    "mass_assign": {
        "name":        "Mass Assignment Prober",
        "description": "Injection de champs admin/financiers via API",
        "cwe":         "CWE-915",
        "color":       "yellow",
    },
    "integrity": {
        "name":        "Integrity Checker",
        "description": "Tokens non signés, upload sans validation, cookies",
        "cwe":         "CWE-345 / CWE-353",
        "color":       "yellow",
    },
    "cicd": {
        "name":        "CI/CD Auditor",
        "description": "Pipeline exposé, secrets, webhooks, GitHub Actions",
        "cwe":         "CWE-506 / CWE-829",
        "color":       "blue",
    },
    "cookie": {
        "name":        "Cookie Integrity Tester",
        "description": "Cookies de décision de sécurité, session fixation",
        "cwe":         "CWE-565 / CWE-784",
        "color":       "blue",
    },
}

__all__ = [
    "DeserialScanner", "SupplyChainAuditor", "MassAssignmentProber",
    "IntegrityChecker", "CICDAuditor", "CookieIntegrityTester",
    "MODULE_REGISTRY", "MODULE_META",
]
