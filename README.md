# Pentest Assistant v2.0.0

Application web de pentest avec frontend React (Vite) et backend FastAPI.

## Structure

- `frontend/cyber-pentest-hub`: interface utilisateur
- `backend`: API, orchestrateur de scans et stockage

## Lancement rapide

### Frontend

```powershell
cd frontend/cyber-pentest-hub
npm install
npm run dev
```

### Backend

```powershell
cd backend
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe api_server.py
```

## Variables d'environnement

- Backend: `backend/.env`
- Frontend: `frontend/cyber-pentest-hub/.env`
