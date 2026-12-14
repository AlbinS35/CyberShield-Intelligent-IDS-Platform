# CyberShield On-Prem Enforcement Agent

Lightweight pull-model Linux firewall agent (`agent/cybershield_agent.py`) that polls your CyberShield backend for `QUEUED` IP block commands and applies time-limited `iptables` / `ip6tables` `DROP` rules on an on-prem Linux gateway or host.

## Security Warning (`root` / `CAP_NET_ADMIN`)

- **Privilege warning:** Modifying Netfilter rules (`iptables -I` / `-D`) requires **`root`** privileges (or `CAP_NET_ADMIN` + `CAP_NET_RAW`). Only run `--enforce` on a dedicated Linux gateway or protected server, and **never** store your gateway's own IP or admin workstation outside the allowlist.
- **Safe defaults:** The agent defaults to **`--dry-run`** (zero firewall calls). You must pass **`--enforce`** explicitly to modify `iptables`.
- **Hardcoded local safety guards:** Even before invoking `iptables`, the agent re-validates every IP locally with `ipaddress` and refuses RFC1918 private networks (`10/8`, `172.16/12`, `192.168/16`), loopback, link-local, multicast, reserved addresses, and your local `allowlist` CIDRs. Commands are executed via argument lists (`shell=False`), never a shell string.

## Required Allowlist & Limits Configuration

Before running `--enforce`, configure your `allowlist` and caps carefully so automated blocks never sever essential connectivity:

- **Mandatory `allowlist` entries:** Always include your **default gateway/router IP**, **DNS resolvers** (ISP/upstream DNS and internal forwarders), and **critical external services** (e.g., your CyberShield backend IP/hostname if static, banking/tax/compliance portals, NTP, and package mirrors).
- **Recommended `max_active_rules`:** Set `max_active_rules` to **`200`** (matching the backend's default `AUTO_BLOCK_MAX_ACTIVE=200`) to protect kernel netfilter table size and memory.
- **Recommended block lifetime:** Keep `AUTO_BLOCK_TTL_MINUTES` at **`60` minutes** (maximum `1440` minutes / 24 hours) so transient dynamic/NAT IPs expire automatically.

## Quick Setup

1. Register an agent on the CyberShield backend (prints the API key **once**):
   ```bash
   python backend/manage.py create_enforcement_agent --tenant my-org --name gateway-01
   ```
2. Install configuration and secret environment file on your Linux gateway:
   ```bash
   sudo mkdir -p /etc/cybershield /opt/cybershield-agent
   sudo cp agent/cybershield_agent.py /opt/cybershield-agent/
   sudo cp agent/config.example.json /etc/cybershield/agent.json
   # Edit /etc/cybershield/agent.json with your api_base_url and local allowlist
   ```
3. Store the key in `/etc/cybershield/agent.env` (`chmod 600`):
   ```ini
   CYBERSHIELD_AGENT_KEY=paste-generated-key-here
   ```
4. Test once in dry-run mode first:
   ```bash
   set -a && source /etc/cybershield/agent.env && set +a
   python3 /opt/cybershield-agent/cybershield_agent.py --config /etc/cybershield/agent.json --dry-run --once
   ```

## `systemd` Unit Example (`/etc/systemd/system/cybershield-agent.service`)

```ini
[Unit]
Description=CyberShield On-Prem Enforcement Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=/etc/cybershield/agent.env
ExecStart=/usr/bin/python3 /opt/cybershield-agent/cybershield_agent.py --config /etc/cybershield/agent.json --enforce
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
```

Enable and start:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cybershield-agent
sudo journalctl -u cybershield-agent -f
```
