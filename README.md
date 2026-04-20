# 🛡️ SOC Automation Engine

> **Automated SOC triage pipeline** — monitors an email inbox for `.json` / `.eml` files, extracts all URLs, cross-references them against multiple threat intelligence sources, auto-blocks malicious URLs, and produces structured investigation reports with a live web dashboard.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![No pip required](https://img.shields.io/badge/Core-stdlib%20only-orange)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)

---

## ✨ Features

| Feature | Detail |
|---------|--------|
| 📥 **Inbox Monitoring** | Watches `inbox/` folder, processes `.json` and `.eml` files |
| 🔗 **URL Extraction** | Pulls all `http://` and `https://` URLs from every email field |
| 🧠 **Heuristic Engine** | 8-signal local scoring (no API key required) |
| 🌐 **URLhaus** | Free public threat feed by abuse.ch — no key needed |
| 🦠 **VirusTotal API** | 95+ AV engines (optional, free tier available) |
| 🔒 **Auto-Block** | Malicious URLs appended to `blocklist.txt` automatically |
| 📄 **Markdown Reports** | Detailed `Investigation_Report.md` per triage session |
| 🖥️ **Live Dashboard** | Dark-mode SPA at `http://127.0.0.1:8080` |
| 📨 **Real Email Fetch** | IMAP connector for Gmail, Outlook, Yahoo, iCloud |
| ⚙️ **Config-Driven** | All settings in `config.json` — zero code changes needed |

---

## 📁 Project Structure

```
soc-automation-engine/
│
├── soc_monitor.py          # 🏠 Core engine — inbox watch + triage pipeline
├── triage.py               # 🔒 Blocklist manager
├── dashboard_server.py     # 🌐 Web dashboard HTTP server + REST API
├── email_fetcher.py        # 📨 Real email IMAP connector
│
├── config.example.json     # ⚙️  Configuration template (copy → config.json)
├── .env.example            # 🔑 Environment variables template
├── requirements.txt        # 📦 Dependencies (stdlib only for core)
├── LICENSE                 # MIT
│
├── inbox/                  # 📥 Drop email files here (gitignored contents)
│   └── .gitkeep
│
├── dashboard/              # 🖥️  Web dashboard UI
│   ├── index.html
│   ├── style.css
│   └── app.js
│
├── artifacts/              # 📄 Auto-generated reports (gitignored)
│   └── Investigation_Report.md
│
# Auto-generated (gitignored):
# ├── config.json           # Your real config with credentials
# ├── blocklist.txt         # Blocked URLs
# ├── .stats.json           # Live statistics
# ├── .processed_emails.log # Deduplication tracker
# └── .fetched_ids.log      # Email fetch deduplication
```

---

## 🚀 Quick Start

### 1. Clone & configure

```bash
git clone https://github.com/YOUR_USERNAME/soc-automation-engine.git
cd soc-automation-engine

# Create your config from the template
cp config.example.json config.json
```

### 2. Add a test email

```bash
# Create the inbox directory if needed
mkdir inbox

# Drop a test email in
echo '{"sender":"test@scam-site.com","subject":"Urgent","body":"Click: http://malicious-example.com/login"}' > inbox/test.json
```

### 3. Run a scan

```bash
python soc_monitor.py
```

### 4. Open the dashboard

```bash
python dashboard_server.py
# → http://127.0.0.1:8080 opens automatically
```

---

## ⌨️ All Terminal Commands

### `soc_monitor.py` — Core Engine

```bash
# ── Scanning ──────────────────────────────────────────────────────────
python soc_monitor.py                     # Single-pass scan of inbox/
python soc_monitor.py scan                # Explicit single scan (same as above)
python soc_monitor.py watch               # Continuous monitor (polls every 5s)
python soc_monitor.py watch --interval 30 # Custom poll interval (seconds)

# ── URL Analysis ──────────────────────────────────────────────────────
python soc_monitor.py url http://evil.com         # Analyze a specific URL
python soc_monitor.py url http://evil.com/login   # Interactive: asks to block if malicious

# ── Information ───────────────────────────────────────────────────────
python soc_monitor.py stats               # Print live statistics
python soc_monitor.py config              # Show resolved active configuration
python soc_monitor.py --version           # Show version number

# ── Flags (combine with any command) ─────────────────────────────────
python soc_monitor.py --no-block          # Analyze without writing to blocklist
python soc_monitor.py --no-report         # Analyze without generating report
python soc_monitor.py --inbox ./other     # Override inbox directory
python soc_monitor.py --config alt.json   # Use alternate config file

# ── Stopping watch mode ───────────────────────────────────────────────
# Press Ctrl+C in the terminal running watch mode
# → Prints "Monitor stopped. Goodbye." and exits cleanly (code 0)
```

### `triage.py` — Blocklist Manager

```bash
python triage.py http://evil-site.com             # Manually block a URL
python triage.py https://phishing.example.com     # Deduplicates automatically
python triage.py                                  # Scan inbox and print found URLs
```

### `dashboard_server.py` — Web Dashboard

```bash
python dashboard_server.py                    # Start at http://127.0.0.1:8080
python dashboard_server.py --port 9000        # Custom port
python dashboard_server.py --host 0.0.0.0    # Expose on network (LAN access)
python dashboard_server.py --no-open          # Don't auto-open browser
# Press Ctrl+C to stop (exits with code 0)
```

### `email_fetcher.py` — Real Email Connector (IMAP)

```bash
python email_fetcher.py                       # Fetch unread emails once
python email_fetcher.py --all                 # Fetch ALL emails (not just unread)
python email_fetcher.py --limit 50            # Fetch last N emails
python email_fetcher.py --folder SPAM         # Check Spam folder
python email_fetcher.py --watch               # Continuously poll every 60s
python email_fetcher.py --watch --every 30    # Poll every 30s
python email_fetcher.py --test                # Test connection only (no files saved)
python email_fetcher.py --dry-run             # Fetch but don't write to inbox/
```

### Workflow Resets & Maintenance

```bash
# Re-process all inbox emails from scratch
del .processed_emails.log              # Windows
rm .processed_emails.log               # Linux/macOS
python soc_monitor.py

# Clear all stats and start fresh
del .stats.json
python soc_monitor.py

# View current blocklist
type blocklist.txt                     # Windows
cat blocklist.txt                      # Linux/macOS

# Count blocked URLs
findstr /c:"http" blocklist.txt | find /c "http"   # Windows
grep -c "^http" blocklist.txt                       # Linux/macOS

# View recent alerts via API
curl http://127.0.0.1:8080/api/alerts
curl http://127.0.0.1:8080/api/stats
curl http://127.0.0.1:8080/api/blocklist
```

### Environment Variables (alternative to config.json)

```powershell
# Windows PowerShell
$env:VIRUSTOTAL_API_KEY = "your_key_here"
$env:EMAIL_ADDRESS      = "you@gmail.com"
$env:EMAIL_PASSWORD     = "your-app-password"
python soc_monitor.py
```

```bash
# Linux / macOS / Git Bash
export VIRUSTOTAL_API_KEY="your_key_here"
export EMAIL_ADDRESS="you@gmail.com"
export EMAIL_PASSWORD="your-app-password"
python soc_monitor.py
```

### Recommended 3-Terminal Production Setup

```
Terminal 1:  python soc_monitor.py watch        ← engine (continuous)
Terminal 2:  python dashboard_server.py          ← dashboard
Terminal 3:  python email_fetcher.py --watch     ← live email feed
```

---

## ⚙️ Configuration

Copy `config.example.json` → `config.json` and fill in your values.

### Key Settings

| Setting | Path in config.json | Default | Description |
|---------|---------------------|---------|-------------|
| Poll interval | `engine.poll_interval_seconds` | `5` | How often watch mode checks inbox |
| HIGH threshold | `engine.threat_score_high` | `80` | Heuristic score for HIGH verdict |
| Auto-block | `engine.auto_block` | `true` | Automatically add malicious URLs to blocklist |
| Auto-report | `engine.auto_report` | `true` | Generate Investigation_Report.md |
| VirusTotal key | env `VIRUSTOTAL_API_KEY` | — | Set in environment, not in config |
| Dashboard port | `dashboard.port` | `8080` | Web UI port |
| Email address | `email_account.address` | — | Your real email for IMAP fetch |
| Email password | `email_account.password` | — | App Password for Gmail/Outlook |

---

## 🔑 Getting API Keys

### VirusTotal (optional, free)
1. Sign up at [virustotal.com](https://www.virustotal.com)
2. Go to your profile → **API Key**
3. Free tier: **500 lookups/day**
4. Set: `$env:VIRUSTOTAL_API_KEY = "your_key"` (Windows) or `export VIRUSTOTAL_API_KEY="your_key"` (Linux/macOS)

### URLhaus (no key required)
Enabled by default. Free public threat feed by [abuse.ch](https://urlhaus.abuse.ch/).

### Gmail App Password
1. Enable 2-Step Verification on your Google Account
2. Go to [myaccount.google.com](https://myaccount.google.com) → Security → **App Passwords**
3. Generate → Mail → copy the 16-char password
4. Add to `config.json` → `email_account.password`

---

## 🌐 Dashboard API Reference

All endpoints return JSON. Dashboard auto-refreshes every 10 seconds.

| Endpoint | Method | Response |
|----------|--------|----------|
| `/api/stats` | GET | Counters, last scan time, inbox file list |
| `/api/alerts` | GET | Last 50 threat alerts with metadata |
| `/api/blocklist` | GET | All blocked URL entries with notes |
| `/api/report` | GET | Raw `Investigation_Report.md` text |
| `/api/config` | GET | Active resolved configuration |
| `/api/health` | GET | Server health check |

---

## 📧 Supported Email Formats

### JSON
```json
{
  "sender":  "attacker@evil.com",
  "subject": "Urgent: verify now",
  "body":    "Click: http://phishing.example.com/login"
}
```

### EML (raw RFC 2822)
```
From: attacker@evil.com
Subject: Urgent
Content-Type: text/plain

Click: http://phishing.example.com/login
```

---

## 🧠 Threat Intelligence Sources

| Source | API Key | What it detects |
|--------|---------|-----------------|
| **Heuristic Engine** | None | Domain/TLD/keyword/IP/encoding/length signals |
| **URLhaus (abuse.ch)** | None | Active malware distribution URLs |
| **VirusTotal** | Free key | 95+ AV engines + community reputation |

### Heuristic Scoring (0–100)

| Signal | Points |
|--------|--------|
| Known-bad domain match | +80 |
| Raw IP address as host | +40 |
| Suspicious TLD (`.tk`, `.xyz`, `.top`…) | +30 |
| Heavy URL encoding (obfuscation) | +25 |
| High-risk keyword in path (`login`, `verify`…) | +10 each |
| Excessive subdomains | +20 |
| Abnormally long URL | +15 |
| HTTP instead of HTTPS | +10 |

- **≥ 80** → `HIGH` 🚨 — auto-blocked
- **50–79** → `MEDIUM` ⚠️ — auto-blocked
- **< 50** → `LOW` ✅ — not blocked

---

## 📋 MITRE ATT&CK Coverage

| Technique | ID | Tactic |
|-----------|-----|--------|
| Phishing: Spearphishing Link | **T1566.001** | Initial Access |
| Valid Accounts (credential harvest) | **T1078** | Credential Access |
| Application Layer Protocol | **T1071** | Command & Control |

---

## 🐍 Requirements

- **Python 3.10+** — no pip installs needed for core features
- All standard library: `imaplib`, `email`, `urllib`, `http.server`, `json`, `re`, `signal`

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit: `git commit -m "Add: my feature"`
4. Push: `git push origin feature/my-feature`
5. Open a Pull Request

---

## 📄 License

MIT — see [LICENSE](LICENSE) for details.

---

*Built for blue teamers who want automated first-pass triage without the enterprise price tag.*
