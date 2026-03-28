# 🔍 URL Discovery & Endpoint Mapper

Outil de découverte automatique des endpoints réels d'un site web.
Analyse le site et génère les `config.yaml` corrects pour les 3 moteurs de scan PFE.

## 📦 Installation

```bash
pip install -r requirements.txt
```

## 🚀 Utilisation

### Basique (XAMPP sur localhost)
```bash
python url_discovery.py --target http://localhost
```

### Avec sous-dossier XAMPP
```bash
python url_discovery.py --target http://localhost/ecampus
```

### Mode profond (plus de pages)
```bash
python url_discovery.py --target http://localhost --deep
```

### Avec login spécifique
```bash
python url_discovery.py --target http://localhost --auth-url /login.php
```

### Toutes les options
```bash
python url_discovery.py --target http://localhost \
  --output ./mes-configs \
  --max-pages 300 \
  --max-depth 5 \
  --delay 0.2 \
  --timeout 15
```

## 📁 Fichiers générés

```
generated-configs/
├── bac-lab-config.yaml        ← Config pour A01 (Broken Access Control)
├── integrity-lab-config.yaml  ← Config pour A08 (Data Integrity)
├── logging-lab-config.yaml    ← Config pour A09 (Logging & Alerting)
└── discovery-report.json      ← Rapport complet de tous les endpoints
```

## 📋 Ce que l'outil détecte

| Élément              | Comment |
|----------------------|---------|
| Pages HTML           | Crawl + extraction liens |
| Formulaires          | Action, méthode, champs |
| Champ login/password | Analyse des inputs |
| Routes AJAX/API      | Extraction depuis JS |
| Endpoints admin      | Probe + classification |
| Stack technique      | Headers HTTP |
| Sitemap/Robots       | robots.txt + sitemap.xml |

## 🔄 Workflow complet

```
1. python url_discovery.py --target http://localhost
          ↓
2. Vérifier generated-configs/*.yaml
          ↓
3. Ajuster les credentials dans chaque config
          ↓
4. Copier dans les moteurs :
   bac-lab/engine/config/config.yaml
   integrity-lab/engine/config/config.yaml
   logging-lab/engine/config/config.yaml
          ↓
5. python main.py scan --all
```
