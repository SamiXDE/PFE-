"""
Test rapide de l'intégration du moteur misconfiguration dans l'orchestrateur.
Usage : python -m orchestrator.test_orchestrator
"""

from __future__ import annotations

import sys
import os

# Assurer que le dossier racine du projet est dans le path
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


def test_import_adapter():
    """Test 1 — Import du nouvel adaptateur."""
    from orchestrator.adapters.misconfiguration_adapter import MisconfigurationAdapter
    print("[OK] Import MisconfigurationAdapter réussi")
    assert MisconfigurationAdapter.ENGINE_NAME == "misconfiguration"
    assert MisconfigurationAdapter.OWASP_CATEGORY == "A02:2025"
    print(f"     ENGINE_NAME    = {MisconfigurationAdapter.ENGINE_NAME}")
    print(f"     OWASP_CATEGORY = {MisconfigurationAdapter.OWASP_CATEGORY}")
    print(f"     ENGINE_DISPLAY = {MisconfigurationAdapter.ENGINE_DISPLAY}")


def test_adapter_in_registry():
    """Test 2 — L'adaptateur est dans le registre global."""
    from orchestrator.adapters import ADAPTER_REGISTRY
    assert "misconfiguration" in ADAPTER_REGISTRY, (
        f"'misconfiguration' absent du registre ! Clés : {list(ADAPTER_REGISTRY.keys())}"
    )
    print(f"[OK] 'misconfiguration' présent dans ADAPTER_REGISTRY")
    print(f"     Tous les moteurs : {list(ADAPTER_REGISTRY.keys())}")


def test_list_modules():
    """Test 3 — list_available_modules() retourne les 16 checks."""
    from orchestrator.config import load_orchestrator_config
    from orchestrator.adapters.misconfiguration_adapter import MisconfigurationAdapter

    config = load_orchestrator_config()
    adapter = MisconfigurationAdapter(config)
    modules = adapter.list_available_modules()

    print(f"[OK] list_available_modules() → {len(modules)} modules")
    assert len(modules) == 16, f"Attendu 16, obtenu {len(modules)}"

    for mod_id, meta in modules.items():
        print(f"     • {mod_id}: {meta['name']} ({meta['cwe']})")


def test_orchestrator_discovery():
    """Test 4 — ScanOrchestrator découvre le moteur misconfiguration."""
    from orchestrator import ScanOrchestrator

    orch = ScanOrchestrator()

    assert "misconfiguration" in orch.available_engines, (
        f"'misconfiguration' absent des engines ! Disponibles : {orch.available_engines}"
    )
    print(f"[OK] ScanOrchestrator.available_engines = {orch.available_engines}")

    # Vérifier via list_all_engines
    all_engines = orch.list_all_engines()
    assert "misconfiguration" in all_engines
    misconfig_info = all_engines["misconfiguration"]
    print(f"     display_name    = {misconfig_info['display_name']}")
    print(f"     owasp_category  = {misconfig_info['owasp_category']}")
    print(f"     modules_count   = {len(misconfig_info['modules'])}")


def test_list_all_modules():
    """Test 5 — list_all_modules() inclut les modules misconfiguration."""
    from orchestrator import ScanOrchestrator

    orch = ScanOrchestrator()
    all_modules = orch.list_all_modules()

    misconfig_modules = [m for m in all_modules if m["engine"] == "misconfiguration"]
    print(f"[OK] list_all_modules() contient {len(misconfig_modules)} modules misconfiguration")
    assert len(misconfig_modules) == 16, f"Attendu 16, obtenu {len(misconfig_modules)}"

    print(f"[OK] total_modules (tous moteurs) = {orch.total_modules}")


def main():
    print("=" * 60)
    print("  TEST — Intégration moteur misconfiguration")
    print("=" * 60)

    tests = [
        test_import_adapter,
        test_adapter_in_registry,
        test_list_modules,
        test_orchestrator_discovery,
        test_list_all_modules,
    ]

    passed = 0
    failed = 0

    for test_fn in tests:
        print(f"\n── {test_fn.__doc__} ──")
        try:
            test_fn()
            passed += 1
        except Exception as e:
            failed += 1
            print(f"[FAIL] {type(e).__name__}: {e}")
            import traceback
            traceback.print_exc()

    print(f"\n{'=' * 60}")
    print(f"  RÉSULTAT : {passed} passés, {failed} échoués sur {len(tests)}")
    print(f"{'=' * 60}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
