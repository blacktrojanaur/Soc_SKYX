"""
╔═══════════════════════════════════════════════════════════════════════╗
║          SOC AUTOMATION ENGINE  v2.0  —  soc_monitor.py              ║
║  ─────────────────────────────────────────────────────────────────   ║
║  Inbox Watch  →  URL Extract  →  Multi-Source Threat Intel           ║
║  →  Auto-Block  →  Markdown Report  →  Live Dashboard API            ║
╚═══════════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────
#  VERSION
# ─────────────────────────────────────────────────────────────────────
VERSION = "2.0.0"

BANNER = f"""
╔══════════════════════════════════════════════════════════════╗
║  🛡️   SOC Automation Engine  v{VERSION}                        ║
║  Monitor · Detect · Block · Report · Dashboard              ║
╚══════════════════════════════════════════════════════════════╝"""

# ─────────────────────────────────────────────────────────────────────
#  CONFIG LOADER
# ─────────────────────────────────────────────────────────────────────

_DEFAULT_CONFIG = {
    "engine": {
        "name": "SOC Automation Engine",
        "version": VERSION,
        "log_level": "INFO",
        "poll_interval_seconds": 5,
        "threat_score_high": 80,
        "threat_score_medium": 50,
        "auto_block": True,
        "auto_report": True,
    },
    "paths": {
        "inbox_dir": "inbox",
        "blocklist_file": "blocklist.txt",
        "artifacts_dir": "artifacts",
        "report_file": "artifacts/Investigation_Report.md",
        "processed_log": ".processed_emails.log",
        "stats_file": ".stats.json",
        "alerts_file": ".alerts.json",
    },
    "threat_intel": {
        "virustotal": {
            "enabled": True,
            "api_key_env": "VIRUSTOTAL_API_KEY",
            "api_url": "https://www.virustotal.com/api/v3/urls",
            "timeout_seconds": 10,
        },
        "urlhaus": {
            "enabled": True,
            "api_url": "https://urlhaus-api.abuse.ch/v1/url/",
            "timeout_seconds": 10,
        },
    },
    "heuristics": {
        "enabled": True,
        "known_bad_domains": [
            "malicious-example.com",
            "phishing-test.com",
            "scam-site.com",
            "evil-corp.net",
            "badactor.xyz",
            "fakebank.tk",
        ],
        "suspicious_tlds": [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club", ".online", ".site"],
        "high_risk_keywords": [
            "login", "signin", "verify", "update", "secure", "account",
            "banking", "paypal", "ebay", "amazon", "microsoft", "apple",
            "password", "credential", "wallet", "urgent", "click", "confirm",
        ],
    },
    "dashboard": {
        "enabled": True,
        "host": "127.0.0.1",
        "port": 8080,
        "auto_open_browser": True,
    },
}


def load_config(config_path: str = "config.json") -> dict:
    """Load config from file, falling back to defaults for any missing keys."""

    def deep_merge(base: dict, override: dict) -> dict:
        result = dict(base)
        for k, v in override.items():
            if k in result and isinstance(result[k], dict) and isinstance(v, dict):
                result[k] = deep_merge(result[k], v)
            else:
                result[k] = v
        return result

    cfg = dict(_DEFAULT_CONFIG)
    if Path(config_path).exists():
        try:
            with open(config_path, encoding="utf-8") as f:
                user_cfg = json.load(f)
            cfg = deep_merge(cfg, user_cfg)
        except Exception as e:
            log("WARN", f"Could not load config.json — using defaults. ({e})")
    return cfg


# ─────────────────────────────────────────────────────────────────────
#  LOGGING
# ─────────────────────────────────────────────────────────────────────

_ICONS = {
    "INFO":   "ℹ️ ",
    "WARN":   "⚠️ ",
    "SCAN":   "🔍",
    "THREAT": "🚨",
    "SAFE":   "✅",
    "BLOCK":  "🔒",
    "REPORT": "📄",
    "ERROR":  "❌",
    "WATCH":  "👁️ ",
    "API":    "🌐",
    "STAT":   "📊",
    "START":  "🚀",
}


def log(level: str, msg: str) -> None:
    ts   = datetime.now().strftime("%H:%M:%S")
    icon = _ICONS.get(level, "  ")
    print(f"[{ts}] [{level:<6}] {icon} {msg}", flush=True)


# ─────────────────────────────────────────────────────────────────────
#  STATS TRACKER
# ─────────────────────────────────────────────────────────────────────

class Stats:
    """Persistent JSON stats store for the dashboard."""

    def __init__(self, path: Path):
        self.path = path
        self._data: dict = self._load()

    def _load(self) -> dict:
        if self.path.exists():
            try:
                with open(self.path, encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {
            "emails_scanned": 0,
            "urls_analyzed": 0,
            "threats_detected": 0,
            "urls_blocked": 0,
            "last_scan": None,
            "first_run": datetime.now(timezone.utc).isoformat(),
            "recent_alerts": [],
        }

    def save(self) -> None:
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self._data, f, indent=2)

    def increment(self, key: str, amount: int = 1) -> None:
        self._data[key] = self._data.get(key, 0) + amount
        self.save()

    def set(self, key: str, value) -> None:
        self._data[key] = value
        self.save()

    def add_alert(self, alert: dict) -> None:
        alerts = self._data.get("recent_alerts", [])
        alerts.insert(0, alert)
        self._data["recent_alerts"] = alerts[:50]  # keep last 50
        self.save()

    def get(self, key: str, default=None):
        return self._data.get(key, default)

    @property
    def data(self) -> dict:
        return self._data


# ─────────────────────────────────────────────────────────────────────
#  EMAIL PARSING
# ─────────────────────────────────────────────────────────────────────

def extract_urls(text: str) -> list[str]:
    """Pull every http/https URL from a block of text."""
    pattern = re.compile(r'https?://[^\s<>"\'}\])]+')
    raw = pattern.findall(text)
    # Clean trailing punctuation
    cleaned = [u.rstrip(".,;:!?)\"'") for u in raw]
    return list(dict.fromkeys(cleaned))  # deduplicate, preserve order


def read_email_file(filepath: Path) -> dict:
    """Parse .json or .eml into a unified email dict."""
    meta = {
        "sender": "unknown",
        "subject": "unknown",
        "body": "",
        "raw": "",
        "filepath": str(filepath),
        "filename": filepath.name,
        "format": filepath.suffix.lstrip("."),
    }

    try:
        if filepath.suffix == ".json":
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)
            meta["sender"]  = data.get("sender", "unknown")
            meta["subject"] = data.get("subject", "unknown")
            meta["body"]    = data.get("body", "")
            meta["raw"]     = json.dumps(data)

        elif filepath.suffix == ".eml":
            with open(filepath, encoding="utf-8", errors="ignore") as f:
                raw = f.read()
            meta["raw"] = raw
            for line in raw.splitlines():
                ll = line.lower()
                if ll.startswith("from:"):
                    meta["sender"] = line.split(":", 1)[1].strip()
                elif ll.startswith("subject:"):
                    meta["subject"] = line.split(":", 1)[1].strip()
            meta["body"] = raw

    except Exception as e:
        log("ERROR", f"Failed to parse {filepath.name}: {e}")

    # union of all text fields for URL extraction
    full_text = " ".join([meta["raw"], meta["body"],
                          meta.get("sender", ""), meta.get("subject", "")])
    meta["urls"] = extract_urls(full_text)
    return meta


# ─────────────────────────────────────────────────────────────────────
#  THREAT INTELLIGENCE — HEURISTIC ENGINE
# ─────────────────────────────────────────────────────────────────────

def heuristic_check(url: str, cfg: dict) -> dict:
    """Local multi-signal heuristic analysis — requires no API key."""
    h_cfg  = cfg.get("heuristics", {})
    e_cfg  = cfg.get("engine", {})
    HIGH   = e_cfg.get("threat_score_high", 80)
    MEDIUM = e_cfg.get("threat_score_medium", 50)

    BAD_DOMAINS   = h_cfg.get("known_bad_domains", [])
    BAD_TLDS      = h_cfg.get("suspicious_tlds", [])
    RISK_KEYWORDS = h_cfg.get("high_risk_keywords", [])

    parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]  # strip port
    path   = parsed.path.lower()
    query  = parsed.query.lower()

    flags: list[str] = []
    score = 0

    # ── Signal 1: Known-bad domains ──────────────────────────────────
    for bad in BAD_DOMAINS:
        if bad in domain:
            flags.append(f"Domain matches known-bad list: '{bad}'")
            score += 80

    # ── Signal 2: Suspicious TLD ─────────────────────────────────────
    for tld in BAD_TLDS:
        if domain.endswith(tld):
            flags.append(f"Suspicious TLD: '{tld}'")
            score += 30

    # ── Signal 3: High-risk keywords ─────────────────────────────────
    matched = [kw for kw in RISK_KEYWORDS if kw in path or kw in domain or kw in query]
    if matched:
        flags.append(f"High-risk keywords: {matched}")
        score += len(matched) * 10

    # ── Signal 4: Plain IP host ───────────────────────────────────────
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain):
        flags.append("URL uses raw IP address — suspicious")
        score += 40

    # ── Signal 5: Too many subdomains ────────────────────────────────
    parts = domain.split(".")
    if len(parts) > 4:
        flags.append(f"Excessive subdomains ({len(parts)-2}) — possible evasion")
        score += 20

    # ── Signal 6: Very long URL ───────────────────────────────────────
    if len(url) > 150:
        flags.append(f"Abnormally long URL ({len(url)} chars)")
        score += 15

    # ── Signal 7: Heavy URL-encoding ─────────────────────────────────
    enc = url.count("%")
    if enc > 5:
        flags.append(f"Heavy URL encoding ({enc} encoded chars) — possible obfuscation")
        score += 25

    # ── Signal 8: HTTP (not HTTPS) ───────────────────────────────────
    if url.startswith("http://"):
        flags.append("Unencrypted HTTP — no TLS protection")
        score += 10

    score = min(score, 100)
    level = "HIGH" if score >= HIGH else "MEDIUM" if score >= MEDIUM else "LOW"

    return {
        "source": "Local Heuristic Engine",
        "status": "checked",
        "malicious": score >= MEDIUM,
        "threat_level": level,
        "score": score,
        "flags": flags,
        "reason": (
            f"Score {score}/100 ({level}). Signals: {'; '.join(flags)}"
            if flags else f"No suspicious patterns (score: {score}/100)."
        ),
    }


# ─────────────────────────────────────────────────────────────────────
#  THREAT INTELLIGENCE — VIRUSTOTAL API v3
# ─────────────────────────────────────────────────────────────────────

def vt_check(url: str, cfg: dict) -> dict:
    """Query VirusTotal API v3. Requires VIRUSTOTAL_API_KEY env var."""
    vt_cfg  = cfg.get("threat_intel", {}).get("virustotal", {})
    enabled = vt_cfg.get("enabled", True)
    key_env = vt_cfg.get("api_key_env", "VIRUSTOTAL_API_KEY")
    timeout = vt_cfg.get("timeout_seconds", 10)
    api_url = vt_cfg.get("api_url", "https://www.virustotal.com/api/v3/urls")

    if not enabled:
        return {"source": "VirusTotal", "status": "disabled", "malicious": False}

    api_key = os.environ.get(key_env, "")
    if not api_key:
        return {
            "source": "VirusTotal",
            "status": "skipped",
            "malicious": False,
            "reason": f"No API key (set env var {key_env})",
        }

    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        req = urllib.request.Request(
            f"{api_url}/{url_id}",
            headers={"x-apikey": api_key}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())

        attrs   = data["data"]["attributes"]
        stats   = attrs["last_analysis_stats"]
        cats    = attrs.get("categories", {})
        malicious_n  = stats.get("malicious", 0)
        suspicious_n = stats.get("suspicious", 0)
        total        = sum(stats.values())
        flagged_by   = [
            name for name, res in attrs.get("last_analysis_results", {}).items()
            if res.get("category") in ("malicious", "suspicious")
        ]
        is_malicious = malicious_n > 0 or suspicious_n >= 3

        return {
            "source": "VirusTotal API",
            "status": "checked",
            "malicious": is_malicious,
            "malicious_count": malicious_n,
            "suspicious_count": suspicious_n,
            "total_engines": total,
            "categories": list(set(cats.values())),
            "flagged_by": flagged_by[:10],
            "stats": stats,
            "reason": (
                f"{malicious_n} malicious + {suspicious_n} suspicious out of {total} engines."
                + (f" Flagged by: {', '.join(flagged_by[:5])}" if flagged_by else "")
            ),
        }

    except urllib.error.HTTPError as e:
        return {
            "source": "VirusTotal API",
            "status": "error",
            "malicious": False,
            "reason": f"HTTP {e.code}: {e.reason}",
        }
    except Exception as e:
        return {
            "source": "VirusTotal API",
            "status": "error",
            "malicious": False,
            "reason": str(e),
        }


# ─────────────────────────────────────────────────────────────────────
#  THREAT INTELLIGENCE — URLhaus (abuse.ch)
# ─────────────────────────────────────────────────────────────────────

def urlhaus_check(url: str, cfg: dict) -> dict:
    """Query URLhaus API (no key required — free public API)."""
    uh_cfg  = cfg.get("threat_intel", {}).get("urlhaus", {})
    enabled = uh_cfg.get("enabled", True)
    api_url = uh_cfg.get("api_url", "https://urlhaus-api.abuse.ch/v1/url/")
    timeout = uh_cfg.get("timeout_seconds", 10)

    if not enabled:
        return {"source": "URLhaus", "status": "disabled", "malicious": False}

    try:
        post_data = urllib.parse.urlencode({"url": url}).encode()
        req = urllib.request.Request(
            api_url,
            data=post_data,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())

        query_status = data.get("query_status", "no_results")

        if query_status == "is_page":
            tags     = data.get("tags") or []
            threat   = data.get("threat", "unknown")
            url_status = data.get("url_status", "unknown")
            is_malicious = url_status in ("online", "unknown")
            return {
                "source": "URLhaus (abuse.ch)",
                "status": "checked",
                "malicious": is_malicious,
                "url_status": url_status,
                "threat": threat,
                "tags": tags,
                "reason": (
                    f"URL found in URLhaus database. Status: {url_status}. "
                    f"Threat: {threat}. Tags: {tags}"
                ),
            }
        else:
            return {
                "source": "URLhaus (abuse.ch)",
                "status": "checked",
                "malicious": False,
                "reason": "URL not found in URLhaus database.",
            }

    except Exception as e:
        return {
            "source": "URLhaus (abuse.ch)",
            "status": "error",
            "malicious": False,
            "reason": str(e),
        }


# ─────────────────────────────────────────────────────────────────────
#  COMBINED ANALYSIS
# ─────────────────────────────────────────────────────────────────────

def analyze_url(url: str, cfg: dict) -> dict:
    """Run all configured TI checks on a single URL and return a verdict."""
    log("SCAN", f"Analyzing → {url}")

    checks: list[dict] = []

    # 1. Heuristics (always run)
    if cfg.get("heuristics", {}).get("enabled", True):
        h = heuristic_check(url, cfg)
        checks.append(h)
        log("SCAN", f"  Heuristic score: {h.get('score','?')}/100 [{h.get('threat_level')}]")

    # 2. VirusTotal
    vt = vt_check(url, cfg)
    checks.append(vt)
    if vt["status"] == "checked":
        log("API", f"  VirusTotal: {vt.get('malicious_count',0)} malicious / "
            f"{vt.get('total_engines','?')} engines")

    # 3. URLhaus
    uh = urlhaus_check(url, cfg)
    checks.append(uh)
    if uh["status"] == "checked":
        log("API", f"  URLhaus: {'Found ⚠️' if uh.get('malicious') else 'Not listed ✅'}")

    # Final verdict
    any_malicious = any(c.get("malicious", False) for c in checks)

    # Aggregate threat level
    levels = [c.get("threat_level", "LOW") for c in checks]
    if "HIGH" in levels:
        agg_level = "HIGH"
    elif "MEDIUM" in levels:
        agg_level = "MEDIUM"
    else:
        agg_level = "LOW"

    result = {
        "url": url,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "verdict": "MALICIOUS" if any_malicious else "CLEAN",
        "threat_level": agg_level if any_malicious else "LOW",
        "checks": checks,
    }

    icon = "🚨 MALICIOUS" if any_malicious else "✅ CLEAN"
    log(
        "THREAT" if any_malicious else "SAFE",
        f"Verdict for {url}: {icon}  [Level: {result['threat_level']}]",
    )
    return result


# ─────────────────────────────────────────────────────────────────────
#  BLOCKLIST
# ─────────────────────────────────────────────────────────────────────

def update_blocklist(url: str) -> bool:
    """Call triage.py via subprocess to append URL to blocklist.txt."""
    result = subprocess.run(
        [sys.executable, "triage.py", url],
        capture_output=True,
        text=True,
    )
    output = result.stdout.strip()
    if output:
        print(f"         {output}")
    if result.stderr:
        log("ERROR", result.stderr.strip())
    if "[BLOCKED]" in output:
        log("BLOCK", f"Blocklist updated → {url}")
        return True
    return False


# ─────────────────────────────────────────────────────────────────────
#  REPORT GENERATOR
# ─────────────────────────────────────────────────────────────────────

def generate_report(
    email_meta: dict,
    url_analyses: list[dict],
    cfg: dict,
) -> None:
    artifacts_dir = Path(cfg["paths"]["artifacts_dir"])
    report_file   = Path(cfg["paths"]["report_file"])
    artifacts_dir.mkdir(exist_ok=True)

    ts_now       = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    malicious    = [a for a in url_analyses if a["verdict"] == "MALICIOUS"]
    verdict_icon = "🚨 THREAT DETECTED" if malicious else "✅ ALL CLEAR"

    lines: list[str] = []

    lines += [
        "",
        "---",
        "",
        f"## 📧 Email — {ts_now}",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| **File** | `{email_meta['filename']}` |",
        f"| **Format** | `{email_meta['format'].upper()}` |",
        f"| **Sender** | `{email_meta['sender']}` |",
        f"| **Subject** | {email_meta['subject']} |",
        f"| **URLs Found** | {len(url_analyses)} |",
        f"| **Malicious** | {len(malicious)} |",
        f"| **Verdict** | **{verdict_icon}** |",
        "",
    ]

    for a in url_analyses:
        url      = a["url"]
        verdict  = a["verdict"]
        level    = a["threat_level"]
        is_bad   = verdict == "MALICIOUS"
        icon     = "🚨" if is_bad else "✅"

        lines += [
            f"### {icon} `{url}`",
            "",
            f"| Property | Value |",
            f"|----------|-------|",
            f"| Verdict | **`{verdict}`** |",
            f"| Threat Level | `{level}` |",
            f"| Checked | {a['timestamp']} |",
            f"| Action | {'⛔ Added to blocklist' if is_bad else '✅ No action required'} |",
            "",
            "#### Intelligence Check Results",
            "",
        ]

        for chk in a["checks"]:
            src    = chk.get("source", "Unknown")
            status = chk.get("status", "?")
            mal    = "⚠️ YES" if chk.get("malicious") else "✅ No"
            reason = chk.get("reason", "—")

            lines += [f"**🔬 {src}** (status: `{status}`)", ""]
            lines.append(f"- **Malicious:** {mal}")
            lines.append(f"- **Reason:** {reason}")

            if "score" in chk:
                lines.append(f"- **Heuristic Score:** `{chk['score']}/100`")
            if "flags" in chk and chk["flags"]:
                lines.append("- **Flags:**")
                for flag in chk["flags"]:
                    lines.append(f"  - ⚑ {flag}")
            if "stats" in chk:
                s = chk["stats"]
                lines.append(
                    f"- **Engines:** 🔴 {s.get('malicious',0)} malicious · "
                    f"🟡 {s.get('suspicious',0)} suspicious · "
                    f"🟢 {s.get('undetected',0)} clean"
                )
            if "flagged_by" in chk and chk["flagged_by"]:
                lines.append(f"- **Flagged by:** {', '.join(chk['flagged_by'])}")
            lines.append("")

        action_line = (
            "> ⛔ **BLOCKED** — URL appended to `blocklist.txt`"
            if is_bad else
            "> ✅ **No block applied** — URL appears clean"
        )
        lines += [action_line, ""]

    # Header if first run
    if not report_file.exists():
        header = [
            "# 🛡️ SOC Investigation Report",
            "",
            f"> Auto-generated by **SOC Automation Engine v{VERSION}**  ",
            f"> Started: {ts_now}  ",
            "> Format: Append-only — newest investigations appear at the bottom",
            "",
        ]
        with open(report_file, "w", encoding="utf-8") as f:
            f.write("\n".join(header))

    with open(report_file, "a", encoding="utf-8") as f:
        f.write("\n".join(lines))

    log("REPORT", f"Updated → {report_file}")


# ─────────────────────────────────────────────────────────────────────
#  PROCESSED LOG
# ─────────────────────────────────────────────────────────────────────

def load_processed(cfg: dict) -> set[str]:
    path = Path(cfg["paths"]["processed_log"])
    if path.exists():
        return set(path.read_text(encoding="utf-8").splitlines())
    return set()


def mark_processed(filepath: str, cfg: dict) -> None:
    path = Path(cfg["paths"]["processed_log"])
    with open(path, "a", encoding="utf-8") as f:
        f.write(filepath + "\n")


# ─────────────────────────────────────────────────────────────────────
#  EMAIL PROCESSOR
# ─────────────────────────────────────────────────────────────────────

def process_email(filepath: Path, cfg: dict, stats: Stats) -> None:
    log("SCAN", f"▶ Processing: {filepath.name}")
    email_meta = read_email_file(filepath)
    urls       = email_meta.get("urls", [])

    log("INFO", f"  Sender  : {email_meta['sender']}")
    log("INFO", f"  Subject : {email_meta['subject']}")
    log("INFO", f"  URLs    : {len(urls)} found")

    stats.increment("emails_scanned")

    if not urls:
        log("INFO", "  No URLs found — skipping analysis")
        mark_processed(str(filepath), cfg)
        return

    url_analyses  = []
    threats_found = 0

    for url in urls:
        analysis = analyze_url(url, cfg)
        url_analyses.append(analysis)
        stats.increment("urls_analyzed")

        is_malicious = analysis["verdict"] == "MALICIOUS"
        if is_malicious:
            threats_found += 1
            stats.increment("threats_detected")

            if cfg["engine"].get("auto_block", True):
                blocked = update_blocklist(url)
                if blocked:
                    stats.increment("urls_blocked")

            # Add to alerts feed
            stats.add_alert({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "url": url,
                "threat_level": analysis["threat_level"],
                "source_file": filepath.name,
                "sender": email_meta["sender"],
                "subject": email_meta["subject"],
            })

    if cfg["engine"].get("auto_report", True):
        generate_report(email_meta, url_analyses, cfg)

    stats.set("last_scan", datetime.now(timezone.utc).isoformat())

    log(
        "STAT",
        f"  ✅ Done — {len(urls)} URL(s), {threats_found} threat(s) detected",
    )
    mark_processed(str(filepath), cfg)


# ─────────────────────────────────────────────────────────────────────
#  INBOX SCANNER
# ─────────────────────────────────────────────────────────────────────

def scan_inbox(cfg: dict, stats: Stats) -> int:
    """Single-pass inbox scan. Returns number of files processed."""
    inbox_dir = Path(cfg["paths"]["inbox_dir"])
    processed = load_processed(cfg)
    count     = 0

    if not inbox_dir.exists():
        log("ERROR", f"Inbox directory not found: {inbox_dir}")
        return 0

    for entry in sorted(inbox_dir.iterdir()):
        if entry.is_file() and entry.suffix in (".json", ".eml"):
            if str(entry) not in processed:
                process_email(entry, cfg, stats)
                count += 1

    if count == 0:
        log("INFO", "No new email files in inbox.")

    return count


# ─────────────────────────────────────────────────────────────────────
#  WATCH MODE
# ─────────────────────────────────────────────────────────────────────

_running = True


def _signal_handler(sig, frame):
    global _running
    _running = False
    print()
    log("INFO", "Shutdown signal received — stopping monitor cleanly…")


def watch_inbox(cfg: dict, stats: Stats) -> None:
    """Continuous polling loop with graceful Ctrl+C handling."""
    interval = cfg["engine"].get("poll_interval_seconds", 5)

    signal.signal(signal.SIGINT, _signal_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _signal_handler)

    log("WATCH", f"Inbox monitor started (polling every {interval}s) — press Ctrl+C to stop")
    log("INFO",  f"VirusTotal: {'✅ Key loaded' if os.environ.get('VIRUSTOTAL_API_KEY') else '⚠️  No key — heuristics + URLhaus mode'}")
    log("INFO",  f"URLhaus :   ✅ Enabled (free, no key required)")
    print()

    while _running:
        scan_inbox(cfg, stats)
        # Sleep in short slices so Ctrl+C is responsive
        for _ in range(interval * 4):
            if not _running:
                break
            time.sleep(0.25)

    log("INFO", "Monitor stopped. Goodbye.")


# ─────────────────────────────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="soc_monitor",
        description=f"SOC Automation Engine v{VERSION} — Inbox URL Threat Triage",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python soc_monitor.py              # Single-pass scan
  python soc_monitor.py watch        # Continuous inbox monitor
  python soc_monitor.py scan --once  # Explicit single scan
  python soc_monitor.py stats        # Print current statistics
  python soc_monitor.py config       # Show active configuration
  python soc_monitor.py url <url>    # Analyze a specific URL

Options:
  --config PATH    Use a custom config file (default: config.json)
  --inbox PATH     Override inbox directory
  --no-block       Analyze only, do not update blocklist
  --no-report      Skip report generation
  --version        Show engine version
""",
    )
    p.add_argument("--version", action="version", version=f"SOC Automation Engine v{VERSION}")
    p.add_argument("--config", default="config.json", metavar="PATH",
                   help="Path to config.json (default: config.json)")
    p.add_argument("--inbox", metavar="PATH",
                   help="Override inbox directory path")
    p.add_argument("--no-block", action="store_true",
                   help="Analyze URLs but don't update blocklist")
    p.add_argument("--no-report", action="store_true",
                   help="Skip markdown report generation")
    p.add_argument("--interval", type=int, metavar="SECS",
                   help="Poll interval for watch mode (default: 5)")

    sub = p.add_subparsers(dest="command")

    sub.add_parser("watch", help="Start continuous inbox monitor")
    sub.add_parser("scan",  help="Run a single-pass scan (default)")
    sub.add_parser("stats", help="Print current triage statistics")
    sub.add_parser("config",help="Display active configuration")

    url_p = sub.add_parser("url", help="Analyze a specific URL directly")
    url_p.add_argument("target_url", metavar="URL", help="URL to analyze")

    return p


def cmd_stats(cfg: dict, stats: Stats) -> None:
    d = stats.data
    print(f"\n{'─'*50}")
    print(f"  SOC Automation Engine — Statistics")
    print(f"{'─'*50}")
    print(f"  Emails Scanned    : {d.get('emails_scanned', 0)}")
    print(f"  URLs Analyzed     : {d.get('urls_analyzed', 0)}")
    print(f"  Threats Detected  : {d.get('threats_detected', 0)}")
    print(f"  URLs Blocked      : {d.get('urls_blocked', 0)}")
    print(f"  Last Scan         : {d.get('last_scan', 'Never')}")
    print(f"  First Run         : {d.get('first_run', 'Unknown')}")
    if d.get("recent_alerts"):
        print(f"\n  Recent Alerts ({min(5, len(d['recent_alerts']))}):")
        for alert in d["recent_alerts"][:5]:
            print(f"    🚨 {alert['url']}  [{alert['threat_level']}]  @ {alert['timestamp']}")
    print(f"{'─'*50}\n")


def cmd_config(cfg: dict) -> None:
    print("\nActive Configuration:")
    print(json.dumps(cfg, indent=2))
    print()


def cmd_url(target_url: str, cfg: dict) -> None:
    log("SCAN", f"Direct URL analysis: {target_url}")
    print()
    analysis = analyze_url(target_url, cfg)
    print(f"\n{'─'*60}")
    print(f"  URL      : {analysis['url']}")
    print(f"  Verdict  : {analysis['verdict']}")
    print(f"  Level    : {analysis['threat_level']}")
    print(f"  Checks   : {len(analysis['checks'])}")
    for chk in analysis["checks"]:
        src  = chk.get("source", "?")
        res  = "⚠️  MALICIOUS" if chk.get("malicious") else "✅ Clean"
        stat = chk.get("status", "?")
        rsn  = chk.get("reason", "")
        print(f"  [{stat:8}] {src}: {res}")
        if rsn:
            print(f"             {rsn}")
    print(f"{'─'*60}\n")

    if analysis["verdict"] == "MALICIOUS" and not False:
        ans = input("Block this URL? [y/N]: ").strip().lower()
        if ans == "y":
            update_blocklist(target_url)


# ─────────────────────────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = build_parser()
    args   = parser.parse_args()

    # Load config
    cfg = load_config(args.config)

    # Apply CLI overrides
    if args.inbox:
        cfg["paths"]["inbox_dir"] = args.inbox
    if args.no_block:
        cfg["engine"]["auto_block"] = False
    if args.no_report:
        cfg["engine"]["auto_report"] = False
    if args.interval:
        cfg["engine"]["poll_interval_seconds"] = args.interval

    # Stats
    stats_path = Path(cfg["paths"]["stats_file"])
    stats = Stats(stats_path)

    # Print banner for interactive modes
    cmd = args.command or "scan"
    if cmd not in ("stats", "config"):
        print(BANNER)

    # ── Dispatch ─────────────────────────────────────────────────────
    if cmd == "stats":
        cmd_stats(cfg, stats)
        return 0

    if cmd == "config":
        cmd_config(cfg)
        return 0

    if cmd == "url":
        cmd_url(args.target_url, cfg)
        return 0

    # Startup info
    log("START", f"SOC Automation Engine v{VERSION}")
    log("INFO",  f"Working directory : {Path.cwd()}")
    log("INFO",  f"Inbox             : {Path(cfg['paths']['inbox_dir']).resolve()}")
    log("INFO",  f"Blocklist         : {Path(cfg['paths']['blocklist_file']).resolve()}")
    log("INFO",  f"Report            : {Path(cfg['paths']['report_file']).resolve()}")
    vt_key = os.environ.get(
        cfg["threat_intel"]["virustotal"].get("api_key_env", "VIRUSTOTAL_API_KEY"), "")
    log("INFO",  f"VirusTotal API    : {'✅ Key loaded' if vt_key else '⚠️  No key — heuristic + URLhaus mode'}")
    log("INFO",  f"URLhaus           : ✅ Enabled (no key required)")
    print()

    if cmd == "watch":
        watch_inbox(cfg, stats)
    else:
        # Default: single scan
        log("SCAN", "Running single-pass inbox scan…")
        scan_inbox(cfg, stats)
        log("INFO", "Scan complete.")
        log("INFO", f"  Run 'python soc_monitor.py stats' for statistics")
        log("INFO", f"  Run 'python soc_monitor.py watch' for continuous monitoring")

    return 0


if __name__ == "__main__":
    sys.exit(main())
