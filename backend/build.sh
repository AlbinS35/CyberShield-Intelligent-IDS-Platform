#!/usr/bin/env bash
# ─── CyberShield Render Build Script ─────────────────────────────────────────
# Executed by Render before starting the web service.
# Runs migrations, collects static files, and (optionally) seeds demo data.
set -o errexit

echo "📦 Installing Python dependencies…"
pip install --upgrade pip
pip install -r requirements.txt

echo "🗄️  Running database migrations…"
python manage.py migrate --no-input

echo "📂 Collecting static files…"
python manage.py collectstatic --no-input --clear

if [ "${RUN_DEMO_SEED:-false}" = "true" ]; then
  echo "🌱 Seeding the database with demo users…"
  python -c "import bootstrap_db; bootstrap_db.create_seed_data()"
else
  echo "demo seed skipped"
fi

echo "✅ Build complete — ready to start Uvicorn ASGI server."
