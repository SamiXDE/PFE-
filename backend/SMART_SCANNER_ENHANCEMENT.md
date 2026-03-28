# Smart Security Scanner - Interface CLI Améliorée

## 🎯 Objectif Accompli

Transformer le `smart_scanner.py` en une interface CLI moderne et professionnelle similaire à `simple_scan.py`, avec sauvegarde automatique des rapports dans `orchestrator_results`.

## ✨ Améliorations Réalisées

### 1. Interface Rich Moderne
- **Bannière ASCII stylée** avec design professionnel
- **Tables Rich** pour afficher les options de scan
- **Logs colorés** par phase (RECON/VALID/SCAN)
- **Barres de progression** pour chaque phase du scan
- **Panels Rich** pour les messages importants

### 2. Interface CLI Améliorée
- **Mode interactif** complet avec configuration guidée
- **Mode CLI** avec arguments étendus
- **Prompts intelligents** avec validation d'URL
- **Configuration avancée** options (timeouts, auth, proxy)
- **Confirmation avant lancement** du scan

### 3. Rapports Professionnels
- **Sauvegarde automatique** dans `orchestrator_results/`
- **Fichiers JSON** avec données structurées
- **Rapports HTML** avec design dark moderne
- **ID unique** pour chaque scan (`smart_<id>_<timestamp>`)
- **Statistiques détaillées** et findings par sévérité

### 4. Fonctionnalités Techniques
- **3 phases de scan** avec progression visuelle
- **Score de risque** calculé automatiquement
- **Icônes de sévérité** (🔴🟠🟡🔵⚪)
- **Résumé intelligent** avec Rich console
- **Gestion d'erreurs** élégante

## 🚀 Utilisation

### Mode Interactif (Recommandé)
```bash
python smart_scanner.py
```

### Mode CLI Direct
```bash
python smart_scanner.py --target https://example.com --verbose
```

### Options Avancées
```bash
python smart_scanner.py \
  --target https://example.com \
  --verbose \
  --timeout-discovery 5 \
  --timeout-scan 15 \
  --max-pages 30 \
  --ignore-robots
```

## 📊 Rapports Générés

Les rapports sont automatiquement sauvegardés dans `orchestrator_results/`:

- **JSON**: `smart_a48b5cd4_20260327_024140.json`
- **HTML**: `smart_a48b5cd4_20260327_024140.html`

## 🎨 Interface Visuelle

### Bannière
```
████████╗████████╗ ██████╗██╗  ██╗███████╗███████╗████████╗██████╗  █████╗ ████████╗ ██████╗ ██████╗
██╔════╝██╔════╝██╔════╝██║  ██║██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
█████╗  ██████╗ ██║     ███████║█████╗  ███████╗   ██║   ██████╔╝███████║   ██║   ██║   ██║██████╔╝
██╔══╝  ██╔══██╗██║     ██╔══██║██╔══╝  ╚════██║   ██║   ██╔══██╗██╔══██║   ██║   ██║   ██║██╔══██╗
██║     ██║  ██║╚██████╗██║  ██║███████╗███████║   ██║   ██║  ██║██║  ██║   ██║   ╚██████╔╝██║  ██║
╚═╝     ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
```

### Barres de Progression
```
🔍 Phase 1: Découverte... ████████████████████████████████ 100%
✅ Phase 2: Validation... ████████████████████████████████ 100%
🚨 Phase 3: Scan de sécurité... ████████████████████████████████ 100%
```

### Résumé Coloré
```
📊 Résumé du Smart Scan
  Cible           : https://httpbin.org
  URLs découvertes: 2
  URLs validées   : 2
  Endpoints testés: 2
  Total findings  : 2
  🔴 Critical  : 0
  🟠 High      : 0
  🟡 Medium    : 2
  🔵 Low       : 0
  Score de risque   : 5.0/10
```

## 🔧 Technologies Utilisées

- **Rich** - Interface terminal moderne
- **Requests** - HTTP client
- **UUID** - Génération d'ID uniques
- **Pathlib** - Gestion des fichiers
- **JSON** - Serialisation des rapports

## 📈 Résultats

✅ **Interface CLI professionnelle** similaire à `simple_scan.py`
✅ **Rapports automatiques** dans `orchestrator_results/`
✅ **Design moderne** avec bannières et tables
✅ **Progression visuelle** du scan
✅ **Logs colorés** et organisés
✅ **Configuration flexible** (interactif + CLI)
✅ **Rapports HTML** professionnels
✅ **Score de risque** intelligent

Le Smart Scanner est maintenant une solution complète et professionnelle pour les tests de sécurité web! 🛡️
