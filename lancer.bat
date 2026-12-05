@echo off
if not exist .env (
  echo Fichier .env absent. Copiez .env.example vers .env puis configurez les mots de passe.
  pause
  exit /b 1
)
docker compose up -d --build
if errorlevel 1 exit /b 1
start http://localhost:8083
pause
