#!/usr/bin/env bash
set -euo pipefail

# Shield Guard — 1-Command VPS Launcher (Ubuntu / Debian)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ ! -f ".env" ]; then
  echo "⚠️  .env file not found! Creating .env from .env.example..."
  cp .env.example .env
  echo "👉 Please edit .env with your BOT_TOKEN and ADMIN_ID, then re-run ./start_vps.sh"
  exit 1
fi

PYTHON_BIN="python3"
if command -v python3.11 >/dev/null 2>&1; then
  PYTHON_BIN="python3.11"
fi

if [ ! -d ".venv" ]; then
  echo "🔧 Creating virtual environment using $PYTHON_BIN..."
  "$PYTHON_BIN" -m venv .venv
fi

source .venv/bin/activate
pip install --upgrade pip >/dev/null
pip install -r requirements.txt

echo "🚀 Starting Shield Guard Bot..."
exec python main.py
