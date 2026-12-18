# CyberShield Phase 2 Release Checklist

Ordered release procedure for merging Phase 2 into `main` without breaking live production or losing data.

## Pre-Merge & Rollout Steps

- [ ] **1. Production database backup (`pg_dump` outside repository):**
  Run `pg_dump "<production-connection-string>" -Fc -f cybershield_pre_phase2.dump` into a secure directory outside the Git workspace and confirm the dump is non-empty.
- [ ] **2. Restore rehearsal on a second database:**
  Create a staging/preview PostgreSQL database and verify `pg_restore --no-owner --no-privileges -d "<preview-dsn>" cybershield_pre_phase2.dump` completes cleanly before running any Phase 2 migrations.
- [ ] **3. Verify exact pending schema migrations to apply:**
  Confirm `python manage.py migrate --no-input` applies only these expected Phase 2 migrations on the preview database first:
  - `detection`: `0004` through `0012`
  - `ingestion`: `0003` through `0005`
  - `forensics`: `0002` through `0003`
  - `core`: `0002`
  - `authentication`: `0002` (`PasswordResetOTP`)
  - `token_blacklist`: `0001_initial` through `0013_alter_blacklistedtoken_options_and_more` (`rest_framework_simplejwt.token_blacklist`)
- [ ] **4. Turn off Supabase Data API and run `lockdown_public_schema`:**
  In Supabase Dashboard -> Project Settings -> API, disable/turn off the Supabase Data API (PostgREST), and confirm `python manage.py lockdown_public_schema` passes (`backend/build.sh` runs it automatically after `migrate` and `backfill_hash_chain`, enabling RLS on all `public` tables and revoking `anon`/`authenticated` access).
- [ ] **5. Preview deploy from tip branch (`phase2/db-lockdown`):**
  Deploy a preview backend pointing ONLY at the restored preview database (never production) with safe rollout defaults:
  - `STAGE2_MODE=off`
  - `MERKLE_ANCHOR=none`
  - `PYTHON_VERSION=3.12.9`
  - `USE_REDIS_STREAMS=False`
- [ ] **5. Verify split health endpoints:**
  - Confirm `GET /api/health/` is public and returns **only** `{"status": "ok" | "degraded"}` (no model, cache, or version fields).
  - Confirm `GET /api/health/detail/` returns `401`/`403` for anonymous and `ANALYST` users, and returns `200` with `model`, `stage2`, `cache`, and `version` for `ORG_MANAGER` and `SYS_ADMIN`.
  - Run automated smoke verification (use `--timeout 60` for Render free-tier cold starts): `python scripts/post_deploy_check.py https://<your-backend-url> --timeout 60`.
- [ ] **6. Measure `TRUSTED_PROXY_COUNT` and lock down `debug-ip`:**
  Temporarily set `ENABLE_DEBUG_IP=true` on the preview service only, send direct Render and Vercel-rewrite `curl` probes as `SYS_ADMIN` (with and without spoofed `X-Forwarded-For`), set `TRUSTED_PROXY_COUNT` to the measured proxy hop count, then **unset `ENABLE_DEBUG_IP` (`false`)** and remove the temporary diagnostic endpoint before final production use.
- [ ] **7. Audit new Phase 2 environment variables (names & defaults only — never commit secret values):**
  - `MODEL_MANIFEST` (default: `suricata16_manifest.json`)
  - `MODEL_ALLOW_FALLBACK` (default: `False`)
  - `STAGE2_MODE` (default: `off`)
  - `STAGE2_POLICY` (default: `policy1`)
  - `SHAP_WARMUP` (default: `false`)
  - `USE_REDIS_STREAMS` (default: `False`)
  - `INGESTION_STREAM_KEY` (default: `cybershield:telemetry:stream`)
  - `INGESTION_STREAM_GROUP` (default: `cybershield-workers`)
  - `INGESTION_STREAM_MAXLEN` (default: `10000`)
  - `TRUSTED_PROXY_COUNT` (default: `0`)
  - `DRF_ANON_THROTTLE_RATE` (default: `100/day`)
  - `DRF_USER_THROTTLE_RATE` (default: `10000/day`)
  - `DRF_AGENT_POLL_THROTTLE_RATE` (default: `120/minute`)
  - `DISABLE_SERVER_SIDE_CURSORS` (default: `False`; auto-enabled for port `6543` PgBouncer)
  - `AUTO_CONTAIN_CLASSES` (default: `DOS_DDOS,BRUTEFORCE`)
  - `AUTO_BLOCK_TTL_MINUTES` (default: `60`, max `1440`)
  - `AUTO_BLOCK_MAX_ACTIVE` (default: `200`)
  - `PLATFORM_OWN_IPS` (default: empty)
  - `PRIVATE_BLOCK_ALLOWED_CIDRS` (default: empty — keep empty outside isolated lab networks)
  - `MERKLE_ANCHOR` (default: `none`)
  - `MERKLE_MIN_BATCH_EVENTS` (default: `10`)
  - `MERKLE_MAX_AGE_MINUTES` (default: `60`)
  - `CRON_SECRET` (default: empty — keeps `POST /api/forensics/merkle/seal-due/` disabled with `404` when unset)
  - `GEOIP_PATH` (default: empty)
  - `ASSET_RISK_DECAY_HALF_LIFE_DAYS` (default: `7.0`)
  - `ENABLE_DEBUG_IP` (default: `false` — preview only)
  - `ENABLE_SEED_ENDPOINT` (default: `False` — keep false in production; `/api/seed/` returns 404 when off)
  - `RUN_DEMO_SEED` (default: `false` — keep false in production so `build.sh` skips demo seeding)
  - `DEMO_SEED_PASSWORD` (no default; required only for `manage.py seed_demo_firm` or when `RUN_DEMO_SEED=true`)
  - `EMAIL_PROVIDER` (default: `console`; set to `brevo` for HTTPS email delivery in production)
  - `BREVO_API_KEY` (default: empty; required when `EMAIL_PROVIDER=brevo`)
  - `EMAIL_FROM_ADDRESS` (default: `noreply@cybershield.demo` — **must be a sender verified in Brevo, not the `.demo` default**, when using Brevo)
  - `EMAIL_FROM_NAME` (default: `CyberShield Security`)
  - `DRF_PASSWORD_RESET_IP_RATE` (default: `3/hour`)
  - `DRF_PASSWORD_RESET_EMAIL_RATE` (default: `3/hour`)
- [ ] **8. Merge to `main` and tag release:**
  Once preview checks and migrations succeed on the rehearsal DB, merge the verified Phase 2 branch into `main` and create annotated tag `v2.0-phase2`.
- [ ] **9. Rollback procedure:**
  Re-deploy tag `v1.0-phase1` **AND** restore the pre-Phase-2 `pg_dump` backup (`cybershield_pre_phase2.dump`), because Phase 2 migrations alter/extend schemas and are **not safely reversible without the backup**.

## Known Limitations at Release

- **Hosted containment is `SIMULATED`:** Cloud deployment has no customer perimeter firewall access; real IP blocking occurs only when the pull-based `cybershield_agent.py` runs on an on-prem Linux gateway.
- **Enforcement agent untested on a live firewall:** Agent logic is covered only by mocked unit tests (`subprocess` mocked) and dry-run mode.
- **OpenTimestamps live confirmation untested in deployment:** Merkle batching and `.ots` anchoring code exist, but end-to-end Bitcoin confirmation upgrading has not been verified in live production.
- **2017 lab training data:** Models were trained on `CIC-IDS2017` and may experience domain shift on live enterprise traffic.
- **Stage 2 defaults to `off`:** Hybrid CNN-BiLSTM ONNX inference stays disabled until explicitly switched to `shadow` or `active` within Render memory limits.
- **No automatic Merkle sealing on Render free tier:** No background Celery beat/worker process runs continuously on free-tier web hosting, so `seal_merkle_batches` requires a scheduled job or external cron trigger.

## How to Enable Periodic Merkle Sealing (Post-Release Only)

> **Important:** Enable external cron scheduling **only after** the Phase 2 production release and migration checks are complete.

1. Generate a long random `CRON_SECRET` and set it in your Render backend environment variables (empty/unset keeps `POST /api/forensics/merkle/seal-due/` disabled with `404`).
2. Add GitHub Actions repository secrets `BACKEND_URL` (e.g. your production Render URL) and `CRON_SECRET` (matching Render).
3. Copy `docs/cron/seal-due.example.yml` to `.github/workflows/seal-due.yml`, verify manually via `workflow_dispatch`, then uncomment the `schedule:` (`*/30 * * * *`) lines.
4. **Alternative:** Instead of GitHub Actions, configure an external scheduler such as **cron-job.org** to send a `POST` request to `https://<backend-host>/api/forensics/merkle/seal-due/` with header `X-Cron-Secret: <your-secret>` and a 60–90s timeout.
