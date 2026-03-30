@echo off
setlocal

set "VENV_PY=%~dp0.venv\Scripts\python.exe"
if not exist "%VENV_PY%" (
  echo [ERROR] Python du venv introuvable: "%VENV_PY%"
  echo Crée d'abord le venv avec: py -3.13 -m venv .venv
  exit /b 1
)

"%VENV_PY%" %*
