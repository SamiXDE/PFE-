# Logging-Lab Engine — Interface CLI Interactive

## Description

Ce script fournit une interface CLI interactive pour faciliter l'utilisation de Logging-Lab Engine. Il guide l'utilisateur pas à pas dans la configuration et l'exécution des scans de sécurité.

## Utilisation

```bash
python interactive_cli.py
```

## Fonctionnalités

### 🎯 Configuration guidée
- Demande automatiquement l'URL du site à tester
- Validation des URLs saisies
- Interface interactive avec Rich

### 📦 Sélection des modules
- **all** - Exécute tous les modules disponibles
- **quick** - Modules critiques et haute sévérité uniquement
- **custom** - Sélection personnalisée des modules

### 🔍 Exécution du scan
- Barre de progression en temps réel
- Affichage des résultats module par module
- Sauvegarde automatique des résultats

### 📊 Rapport détaillé
- Résumé du scan avec métriques clés
- Liste des findings détectés
- Classification par sévérité

## Modules disponibles

Le script détecte automatiquement tous les modules présents dans le dossier `modules/` et les propose à l'utilisateur.

## Résultats

Les résultats sont sauvegardés dans le dossier `results/` au format JSON:
```
results/scan_<scan_id>_<timestamp>.json
```

## Dépendances

Les mêmes dépendances que le projet principal:
- click
- rich  
- requests
- PyYAML
- etc.

## Exemple d'utilisation

```
╔══════════════════════════════════════════════════════════════════╗
║          LOGGING-LAB ENGINE — Interface CLI Interactive           ║
╚══════════════════════════════════════════════════════════════════╝

Bienvenue dans l'interface interactive de Logging-Lab Engine!

🎯 Configuration du scan
Entrez l'URL du site à tester: http://localhost:3000
✅ URL cible définie: http://localhost:3000

📦 Modules de scan disponibles
┌─────────┬─────────────────────────────────────┬──────────┐
│ Module  │ Description                         │ Sévérité │
├─────────┼─────────────────────────────────────┼──────────┤
│ idor    │ Insecure Direct Object References   │ high     │
│ jwt     │ JWT Token Security                  │ critical │
...

🔧 Sélection des modules
Choisissez une option [all/quick/custom]: quick
✅ 2 modules rapides sélectionnés

📋 Résumé de la configuration
┌───────────────┬─────────────────┐
│ Paramètre     │ Valeur          │
├───────────────┼─────────────────┤
│ URL cible     │ http://localhost:3000 │
│ Modules sélec. │ 2               │
│ Modules       │ idor, jwt       │
└───────────────┴─────────────────┘

🚀 Lancer le scan maintenant? [y/N]: y

🔍 Lancement du scan...
✅ idor: 0 findings
🔴 jwt: 3 findings

💾 Résultats sauvegardés: results/scan_a1b2c3d4_20250320_143022.json

📊 Résultats du scan
┌─────────────┬──────────────┐
│ Métrique    │ Valeur       │
├─────────────┼──────────────┤
│ Scan ID     │ a1b2c3d4...  │
│ URL cible   │ http://localhost:3000 │
│ Modules ex. │ 2            │
│ Total find. │ 3            │
│ Durée       │ 12.45s       │
└─────────────┴──────────────┘

🚨 Findings détectés:
▶ jwt (3 findings)
  • ● JWT token weak signing algorithm
  • ● JWT token missing expiration
  • ● JWT token vulnerable to replay attacks
```
