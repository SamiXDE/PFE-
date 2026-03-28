# 📐 SCHÉMA COMPLET — Integrity-Lab Engine
# A08:2025 Software & Data Integrity Failures

```
integrity-lab/
└── engine/
    │
    ├── 📄 main.py                          ← CLI principal (entry point)
    ├── 📄 requirements.txt                 ← Toutes les dépendances Python
    │
    ├── 📁 core/                            ← Noyau partagé (framework)
    │   ├── 📄 __init__.py                  ← Exports publics du package
    │   ├── 📄 config_loader.py             ← Lecture config.yaml + .env → EngineConfig
    │   ├── 📄 logger.py                    ← structlog : logs colorés + JSON
    │   ├── 📄 result_models.py             ← Finding, ModuleResult, ScanResult, Severity
    │   ├── 📄 http_client.py               ← HttpClient + Authenticator (requests)
    │   └── 📄 base_module.py               ← Classe abstraite BaseModule
    │
    ├── 📁 modules/                         ← 6 modules d'attaque A08
    │   ├── 📄 __init__.py                  ← MODULE_REGISTRY + MODULE_META
    │   ├── 📄 deserial_scanner.py          ← M1: Désérialisation (CWE-502)
    │   ├── 📄 supply_chain_auditor.py      ← M2: Supply Chain (CWE-829, CWE-494)
    │   ├── 📄 mass_assignment_prober.py    ← M3: Mass Assignment (CWE-915)
    │   ├── 📄 integrity_checker.py         ← M4: Intégrité données (CWE-345, CWE-353)
    │   ├── 📄 cicd_auditor.py              ← M5: CI/CD Pipeline (CWE-506, CWE-829)
    │   └── 📄 cookie_integrity_tester.py   ← M6: Cookies (CWE-565, CWE-784)
    │
    ├── 📁 config/
    │   ├── 📄 config.yaml                  ← Configuration principale du lab
    │   └── 📁 wordlists/                   ← Listes de chemins (hérité du bac-lab)
    │
    ├── 📁 tests/
    │   ├── 📄 conftest.py                  ← Fixtures Pytest partagées
    │   ├── 📄 test_deserial.py             ← Tests module désérialisation
    │   ├── 📄 test_mass_assignment.py      ← Tests mass assignment
    │   └── 📄 test_supply_chain.py         ← Tests supply chain
    │
    ├── 📁 results/                         ← JSON + HTML des scans (auto-créé)
    └── 📁 logs/                            ← Logs engine.log (auto-créé)
```

## 🔗 Flux d'exécution

```
main.py (CLI)
    │
    ├── parse args (click)
    ├── load_config() → EngineConfig
    ├── setup_logging()
    │
    └── Pour chaque module sélectionné :
            │
            ├── Instancier ModuleClass(config, scan_id, callback)
            ├── module.execute()
            │       ├── setup logger/auth/client
            │       ├── module.run() ← LOGIQUE MÉTIER
            │       │       ├── Phase 1: ...
            │       │       ├── Phase 2: ...
            │       │       └── Phase N: ...
            │       └── wrap → ModuleResult
            │
            └── Afficher résultats (rich)
                Sauvegarder JSON/HTML
```

## 🗺️ Modules et CWEs couverts

| Module                    | Fichier                      | CWEs Couverts              | Phases |
|---------------------------|------------------------------|----------------------------|--------|
| Deserialization Scanner   | deserial_scanner.py          | CWE-502, CWE-915           | 5      |
| Supply Chain Auditor      | supply_chain_auditor.py      | CWE-829, CWE-494, CWE-830  | 7      |
| Mass Assignment Prober    | mass_assignment_prober.py    | CWE-915                    | 6      |
| Integrity Checker         | integrity_checker.py         | CWE-345, CWE-353, CWE-565  | 6      |
| CI/CD Auditor             | cicd_auditor.py              | CWE-506, CWE-829, CWE-312  | 6      |
| Cookie Integrity Tester   | cookie_integrity_tester.py   | CWE-565, CWE-784, CWE-384  | 6      |
