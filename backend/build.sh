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

echo "🔐 Backfilling unsealed event hash chains (if any)…"
python -c "import os, django; os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'cybershield_core.settings'); django.setup(); from ingestion.models import NetworkEvent; from django.core.management import call_command; n = NetworkEvent.objects.filter(log_hash='').count(); print(f'Unsealed events: {n}'); call_command('backfill_hash_chain') if n else print('Skipping backfill_hash_chain (all events sealed).')"

echo "🔒 Locking down public schema RLS and privileges…"
python manage.py lockdown_public_schema || { echo "❌ lockdown_public_schema failed; aborting build."; exit 1; }

echo "📂 Collecting static files…"
python manage.py collectstatic --no-input --clear

if [ "${RUN_DEMO_SEED:-false}" = "true" ]; then
  echo "🌱 Seeding the database with demo users…"
  python -c "import bootstrap_db; bootstrap_db.create_seed_data()"
else
  echo "demo seed skipped"
fi

echo "✅ Build complete — ready to start Uvicorn ASGI server."
