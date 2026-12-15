# CyberShield Deployment & Pilot Guide

CyberShield is an affordable **network intrusion detection, explainable alerting, gated response, and tamper-evident forensics** platform built for small organisations such as chartered accountancy (CA) firms and co-operative offices. It is a detection and evidence layer—not a standalone replacement for endpoint security, backups, or access controls.

---

## 1. CA-Firm Pilot Rollout (Step by Step)

1. **Install the Platform:** Deploy the Django backend, PostgreSQL database, Redis, Celery worker, and React dashboard using `docker-compose.yml` on a local office server (or cloud Render/Vercel/Supabase/Upstash for the web tier). Leave `PRIVATE_BLOCK_ALLOWED_CIDRS=` empty in production so internal staff PCs are never auto-blocked.
2. **Place Network & Endpoint Sensors:**
   - **Suricata (Network):** Run Suricata on your perimeter firewall (e.g., pfSense/OPNsense) or on a dedicated Linux sensor attached to a managed switch **mirror (SPAN) port**. Ship `eve.json` logs using `suricata/watcher.py` with a scoped ingestion token.
   - **Wazuh (Endpoints):** Install Wazuh agents on your Tally/file server and key staff workstations to monitor logins, process events, and file integrity.
3. **Configure the On-Prem Enforcement Agent (Dry-Run First):**
   - Generate a key on the backend: `python manage.py create_enforcement_agent --tenant <slug> --name gateway-01`.
   - Install `agent/cybershield_agent.py` on your Linux gateway and configure `/etc/cybershield/agent.json`.
   - **Mandatory Allowlist:** Put your **default gateway/router IP**, **DNS resolvers**, **CyberShield server/platform IP**, and critical external portals (tax/GST/banking) into both `IPAllowlist` and the agent's local `allowlist` before leaving `--dry-run`.
   - Keep `AUTO_BLOCK_TTL_MINUTES=60` (max `1440`) and `AUTO_BLOCK_MAX_ACTIVE=200`.
4. **Shadow Mode (2–4 Weeks Before Enforcement):**
   - Set `STAGE2_MODE=shadow`, `STAGE2_POLICY=policy1`, and run the Linux agent in **`--dry-run`** mode.
   - Review alerts, SHAP attributions, and false-positive noise with staff during real office hours, adding trusted servers or partners to `IPAllowlist` (and importing your DHCP lease / asset CSV with `manage.py import_assets`).
5. **Enable Scoped Auto-Blocking:**
   - Switch the enforcement agent to **`--enforce`** (systemd service) and keep `AUTO_CONTAIN_CLASSES=DOS_DDOS,BRUTEFORCE`. All other categories (`PORTSCAN`, `WEBATTACK`, `BOT`, `INFILTRATION`) and any internal/private source IP remain analyst-reviewed rather than auto-blocked.

---

## 2. Baseline Security Checklist (Required Alongside CyberShield)

CyberShield cannot stop phishing emails, stolen passwords, or an insider copying files onto a USB drive. Ensure these basics are in place before any pilot:

- [ ] **Multi-Factor Authentication (MFA):** Enforced on remote access (VPN/RDP), email, tax/GST portals, and CyberShield admin logins.
- [ ] **Patching:** Regular OS, firewall firmware, browser, and accounting/Tally server updates.
- [ ] **Offline Backups:** Automated daily backups with at least one offline/immutable copy tested by a restore drill.
- [ ] **Least Privilege & Endpoint Protection:** Non-admin daily user accounts and updated antivirus/EDR on all workstations.

---

## 3. Privacy, DPDP Notice & Consent Points

- **Written Scope:** Obtain written management sign-off specifying which network segments, servers, and retention periods are monitored.
- **Staff Notice & Consent (DPDP Act):** Provide clear written notice to employees that network flow metadata, login events, and asset ownership registers are logged strictly for cybersecurity and incident investigation.
- **Data Minimization:**
  - Private/internal IPs are **never** sent to external GeoIP or RDAP services; external lookups carry the notice *"Approximate. An IP identifies a connection, not a person."*
  - Asset `owner_name` is hidden from Analysts and visible only to `INVESTIGATOR`, `ORG_MANAGER`, and `SYS_ADMIN`.
- **CERT-In Alignment:** Preserve SHA-256 hash chains, Merkle batch proofs, and NTP-synced timestamps for incident reporting and audit traceability.

---

## 4. Rollback Plan

If unexpected blocks, false positives, or performance issues occur, revert safely in under two minutes:

1. **Disarm Firewall Enforcement Immediately:** Change the agent service back to `--dry-run` or stop it (`sudo systemctl stop cybershield-agent`), then remove active `cybershield:` rules on the Linux gateway (`iptables -S INPUT | grep cybershield` and delete matching rules) and deactivate entries in `IPBlocklist`.
2. **Disable Auto-Containment Policies:** Set `AUTO_CONTAIN_CLASSES=` (empty) and restart the backend so all alerts stay manual-review only.
3. **Revert ML Cascade to Phase-1 Baseline:** Set `STAGE2_MODE=off` cleanly (falls back immediately to the single-stage `suricata16` Random Forest without removing any logged data).

---

## 5. Home-Lab Verification Mode (`PRIVATE_BLOCK_ALLOWED_CIDRS`)

When demonstrating end-to-end auto-blocking on a local **Host-Only VM lab** (e.g., Kali attacker VM `192.168.56.50`, Ubuntu/Suricata gateway VM, and CyberShield on `192.168.56.2`), all IPs are RFC1918 private addresses and will normally be refused (`REJECTED`).

- **Isolated Lab Only:** Set `PRIVATE_BLOCK_ALLOWED_CIDRS=192.168.56.0/24` and `PLATFORM_OWN_IPS=192.168.56.2` in your lab `.env` (and add your host/gateway/DNS IPs to the agent `allowlist` and `IPAllowlist`).
- Loopback (`127/8`, `::1`), link-local (`169.254/16`), multicast, reserved, allowlisted IPs, and `PLATFORM_OWN_IPS` **stay refused in every case** even when a lab CIDR is configured.
- **Warning:** **Never** set `PRIVATE_BLOCK_ALLOWED_CIDRS` on a live office or production server.
