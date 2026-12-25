# Honeypot Lab — Real Attacker Telemetry

A deployable SSH honeypot stack that captures real attacker sessions, stores
them in PostgreSQL, and visualizes them in a React dashboard. Built as **Phase 2**
of the Break & Secure security portfolio.

## Architecture

```
Attacker → Cowrie SSH honeypot (port 2222)
              ↓ JSONL logs
   FastAPI Collector → PostgreSQL → React + Recharts Dashboard
              ↓
      Telegram alert on unexpected countries
```

## Services

| Service | Port | Purpose |
|---------|------|---------|
| Cowrie | 2222 | SSH honeypot — logs logins, commands, file downloads |
| PostgreSQL | 5432 | Stores sessions, login attempts, commands |
| Collector (FastAPI) | 8000 | Tails Cowrie logs, enriches with geo, serves dashboard API |
| Dashboard (Next.js) | 3000 | Visualizes attacker IPs, countries, top passwords, command history |

## Quick start (Docker)

```bash
cd D:\Projects\Honeypot-Lab

# 1. Copy env and add your Telegram credentials (optional)
cp collector/.env.example .env
# edit .env with TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID

# 2. Build and run
docker compose up --build

# 3. Open dashboard
# http://localhost:3000  (start dashboard separately — see below)

# 4. Attack the honeypot from another machine
ssh -p 2222 root@<your-vps-ip>
# try common passwords: root/123456, admin/admin, etc.
```

## Dashboard (Next.js)

```bash
cd dashboard
npm install
npm run dev   # http://localhost:3000
```

The dashboard calls `http://localhost:8000/api/stats` for summary cards and
`/api/sessions/{id}/commands` for command history.

## What you'll see

- **Top attacker countries** (via ipapi.co lookup)
- **Most attempted passwords** (root/toor, admin/password, etc.)
- **Real commands** attackers type after they get in (`wget`, `curl`, `chmod`, crypto miners)
- **Session timelines** with start/end times
- **Telegram alert** when a session comes from outside your `ALERT_COUNTRIES` (default: IN)

## Interview talking points

- "I deployed a low-interaction honeypot (Cowrie) on a public VPS and captured real attacker behavior over 30 days."
- "I built the ingestion pipeline myself — FastAPI tails Cowrie's JSONL logs, normalizes them into PostgreSQL, and the dashboard visualizes trends."
- "I added geo-enrichment and Telegram alerts so I could respond to sessions from unexpected countries in near real-time."
- "This taught me that attackers hit SSH within minutes of a VPS going public, and they almost always try the same 10 passwords."

## Next steps

- Add Cowrie `output_http` to push logs directly to the collector instead of file-tailing
- Add a blocklist integration (auto-add abusive IPs to a cloud firewall)
- Add malware download capture from Cowrie's `downloads` directory

⚠️ Run this on an isolated VPS, never on your home PC or production network.
