#!/bin/sh
if [ ! -f .env ]; then
  echo "Fichier .env absent. Copiez .env.example vers .env puis configurez les mots de passe."
  exit 1
fi
docker compose up -d --build && echo "Application : http://localhost:8083"
