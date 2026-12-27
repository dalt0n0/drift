#!/usr/bin/env bash
# Drift -- pull latest and restart
set -euo pipefail

cd "$(dirname "$0")/.."

DC="docker compose -f deploy/docker-compose.yml --env-file .env"

echo "[+] Pulling latest..."
git pull

echo "[+] Rebuilding images..."
$DC build api worker ui

echo "[+] Stopping the worker (running scans continue after the update)..."
$DC stop worker

echo "[+] Running migrations..."
$DC run --rm api alembic upgrade head

echo "[+] Restarting..."
$DC up -d --remove-orphans

echo "[+] Done. UI → http://localhost:3000"
