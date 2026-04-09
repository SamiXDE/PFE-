# Tools defensifs - detection de vulnerabilites

Ces scripts sont concus pour des audits autorises, non destructifs.

## Scripts inclus

- `headers_audit.py` : verifie les en-tetes HTTP de securite
- `tls_audit.py` : controle TLS/version/cipher/certificat
- `passive_crawl_audit.py` : analyse HTML/forms/robots (passif)
- `reflection_audit.py` : detecte la reflection d'entree (test non intrusif)
- `run_all.py` : lance plusieurs scripts et agrege le JSON

## Usage rapide

Depuis `backend/Tools`:

```powershell
python headers_audit.py --target https://example.com
python tls_audit.py --target https://example.com
python passive_crawl_audit.py --target https://example.com
python reflection_audit.py --target https://example.com
python run_all.py --target https://example.com --tools all
```

## Format de sortie

Chaque script retourne:

- `tool`, `target`, `status`
- `duration_seconds`
- `findings_count`
- `findings[]` avec:
  - `severity` (`info|low|medium|high`)
  - `title`
  - `evidence`
  - `recommendation`
  - `cwe`
