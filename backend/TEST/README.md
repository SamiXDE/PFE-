# 🚀 Hybrid Security Scanner

## 📋 Description

Le **Hybrid Security Scanner** combine intelligemment le Smart Scanner et le Simple Scan pour optimiser les tests de sécurité :

1. **Phase 1 - Smart Discovery** : Découvre automatiquement toutes les URLs valides du site cible
2. **Phase 2 - Simple Scan** : Teste les vulnérabilités sur les URLs découvertes

## 🎯 Avantages

- ⚡ **Optimisation du temps** : Pas de scan en aveugle
- 🔍 **Découverte complète** : Crawler, sitemap, OpenAPI, JavaScript
- 🎯 **Tests ciblés** : Simple Scan ne teste que les URLs valides
- 📊 **Rapports unifiés** : Vue d'ensemble complète
- 💾 **Sauvegarde automatique** : Tous les résultats dans `data_url/`

## 📁 Structure des Dossiers

```
TEST/
├── hybrid_security_scanner.py  # Scanner hybride principal
├── view_results.py             # Visualiseur de résultats
├── run_hybrid_scan.py          # Lanceur facile
├── README.md                   # Documentation (ce fichier)
└── data_url/                   # Dossier de résultats (créé automatiquement)
    ├── hybrid_xxx_timestamp_urls.json      # URLs découvertes
    ├── hybrid_xxx_timestamp_smart.json    # Rapport Smart Scanner
    ├── hybrid_xxx_timestamp_simple.json   # Rapport Simple Scan
    └── hybrid_xxx_timestamp_hybrid_report.json  # Rapport final unifié
```

## 🚀 Utilisation Rapide

### 1. Lancer le Scanner Hybride

```bash
# Option 1: Lanceur facile
python run_hybrid_scan.py

# Option 2: Directement
python hybrid_security_scanner.py
```

### 2. Exemple de Session

```
🌐 Veuillez entrer l'URL de la cible à scanner
📍 URL de la cible [https://project-sahara-traveling.vercel.app]: https://mon-site.com

⚙️  Configuration Smart Scanner (Phase 1)
🤖 Ignorer robots.txt ? [y/N]: N
📝 Mode verbeux Smart Scanner ? [Y/n]: Y
⏱️  Timeout découverte (secondes) [5]: 5
📄 Max pages à crawler [50]: 30

🛡️  Configuration Simple Scan (Phase 2)
🎯 Sélectionnez les moteurs à exécuter (ex: 1,3,4 ou 5 pour tout) [5]: 5

🔥 Lancer le scan hybride maintenant ? [Y/n]: Y
```

### 3. Visualiser les Résultats

```bash
python view_results.py
```

## 📊 Rapports Générés

### Fichiers Créés dans `data_url/`

1. **`{scan_id}_{timestamp}_urls.json`**
   - URLs découvertes par le Smart Scanner
   - Endpoints validés pour le Simple Scan
   - Structure optimisée pour les tests

2. **`{scan_id}_{timestamp}_smart.json`**
   - Rapport complet du Smart Scanner
   - Findings de sécurité découverts
   - Statistiques de découverte

3. **`{scan_id}_{timestamp}_simple.json`**
   - Résultats du Simple Scan
   - Vulnérabilités par moteur
   - Analyse détaillée

4. **`{scan_id}_{timestamp}_hybrid_report.json`**
   - Rapport unifié des deux phases
   - Synthèse complète
   - Score de risque global

## 🔍 Fonctionnalités Détaillées

### Phase 1 - Smart Discovery

- **Crawler HTML** : Explore les liens dans les pages
- **Sitemap.xml** : Extrait les URLs du sitemap
- **OpenAPI/Swagger** : Détecte les endpoints API
- **JavaScript Parsing** : Analyse les fichiers JS
- **Validation** : Vérifie chaque URL trouvée

### Phase 2 - Simple Scan

- **Broken Access Control (A01)** : IDOR, CORS, JWT, CSRF
- **Security Misconfiguration (A02)** : Ports, configs par défaut
- **Software & Data Integrity (A08)** : Désérialisation, supply chain
- **Security Logging (A09)** : Log injection, monitoring

## 📈 Exemple de Résultats

```
📊 Résumé du Scan Hybride Complet

  Cible              : https://mon-site.com
  Scan ID            : hybrid_a1b2c3d4
  Phase 1 Discovery  : 45 URLs
  Phase 2 Simple Scan: 4 moteurs

  🔍 Smart Findings  : 3
  🛡️  Simple Findings: 2
  📊 Total Findings  : 5

  Score de risque global : 6.5/10

💾 Rapport hybride sauvegardé: hybrid_a1b2c3d4_20260327_030000_hybrid_report.json
📁 Tous les fichiers sont dans: data_url/
```

## ⚙️ Configuration Avancée

### Options Smart Scanner

- `ignore_robots` : Ignorer robots.txt (défaut: False)
- `timeout_discovery` : Timeout découverte (défaut: 5s)
- `timeout_scan` : Timeout scan (défaut: 15s)
- `max_pages` : Max pages à crawler (défaut: 50)
- `max_js_files` : Max fichiers JS (défaut: 20)

### Moteurs Simple Scan

1. **Broken Access Control** : Tests d'accès non autorisés
2. **Security Misconfiguration** : Configurations par défaut
3. **Software & Data Integrity** : Intégrité des données
4. **Security Logging** : Logs et monitoring
5. **TOUS** : Lancer tous les moteurs

## 🎯 Cas d'Usage

### 1. Audit de Sécurité Complet
```bash
python run_hybrid_scan.py
# Scanner complet avec tous les moteurs
```

### 2. Test Rapide
```bash
python hybrid_security_scanner.py --target https://site.com
# Utilise les configurations par défaut
```

### 3. Analyse des Résultats
```bash
python view_results.py
# Interface interactive pour voir tous les scans
```

## 🔧 Dépannage

### Problèmes Communs

1. **"Cible inaccessible"**
   - Vérifiez que l'URL est correcte
   - Assurez-vous que le site est accessible

2. **"Timeout"**
   - Augmentez les valeurs de timeout
   - Réduisez le nombre de pages à crawler

3. **"Pas de findings"**
   - Essayez avec plus de pages
   - Vérifiez la configuration des moteurs

### Logs et Débogage

- Activez le mode verbeux pour plus de détails
- Les rapports contiennent des informations détaillées
- Utilisez `view_results.py` pour analyser les scans précédents

## 🚀 Prochaines Améliorations

- [ ] Interface web pour les rapports
- [ ] Export PDF des rapports
- [ ] Intégration CI/CD
- [ ] Base de données des scans
- [ ] Alertes automatiques

## 📝 Notes

- Le scanner respecte `robots.txt` par défaut
- Les scans sont sauvegardés automatiquement
- Utilisez de manière éthique et responsable
- Idéal pour les audits de sécurité internes

---

**Auteur** : PFE Cybersécurité  
**Version** : 1.0  
**Licence** : Usage académique uniquement
