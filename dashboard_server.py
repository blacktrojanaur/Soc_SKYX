"""
dashboard_server.py — SOC Automation Engine Web Dashboard
==========================================================
Launches a local HTTP server serving the dashboard UI and a REST API.

Usage:
    python dashboard_server.py                 # default port 8080
    python dashboard_server.py --port 9000     # custom port
    python dashboard_server.py --no-open       # don't auto-launch browser
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import sys
import threading
import webbrowser
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse


BASE_DIR       = Path(__file__).parent
DASHBOARD_DIR  = BASE_DIR / "dashboard"
BLOCKLIST_FILE = BASE_DIR / "blocklist.txt"
REPORT_FILE    = BASE_DIR / "artifacts" / "Investigation_Report.md"
STATS_FILE     = BASE_DIR / ".stats.json"
ALERTS_FILE    = BASE_DIR / ".alerts.json"
CONFIG_FILE    = BASE_DIR / "config.json"
INBOX_DIR      = BASE_DIR / "inbox"
ARTIFACTS_DIR  = BASE_DIR / "artifacts"


# ─────────────────────────────────────────────────────────────────────
#  API Helpers
# ─────────────────────────────────────────────────────────────────────

def _read_json(path: Path, default=None):
    try:
        if path.exists():
            with open(path, encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return default if default is not None else {}


def _read_text(path: Path) -> str:
    try:
        if path.exists():
            return path.read_text(encoding="utf-8")
    except Exception:
        pass
    return ""


def api_stats() -> dict:
    stats = _read_json(STATS_FILE, {})
    # Enrich with live counts
    blocklist_entries = []
    if BLOCKLIST_FILE.exists():
        for line in BLOCKLIST_FILE.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                blocklist_entries.append(stripped)

    inbox_files = []
    if INBOX_DIR.exists():
        inbox_files = [
            f.name for f in INBOX_DIR.iterdir()
            if f.is_file() and f.suffix in (".json", ".eml")
        ]

    reports = []
    if ARTIFACTS_DIR.exists():
        reports = [f.name for f in ARTIFACTS_DIR.iterdir() if f.is_file()]

    return {
        **stats,
        "blocklist_count": len(blocklist_entries),
        "inbox_file_count": len(inbox_files),
        "inbox_files": inbox_files,
        "report_count": len(reports),
        "server_time": datetime.now().isoformat(),
        "engine_version": "2.0.0",
    }


def api_blocklist() -> list[dict]:
    entries = []
    if not BLOCKLIST_FILE.exists():
        return entries
    for i, line in enumerate(BLOCKLIST_FILE.read_text(encoding="utf-8").splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split("#", 1)
        url   = parts[0].strip()
        note  = parts[1].strip() if len(parts) > 1 else ""
        entries.append({"id": i, "url": url, "note": note})
    return entries


def api_alerts() -> list[dict]:
    stats = _read_json(STATS_FILE, {})
    return stats.get("recent_alerts", [])


def api_report() -> str:
    return _read_text(REPORT_FILE)


def api_config() -> dict:
    return _read_json(CONFIG_FILE, {})


def api_health() -> dict:
    return {
        "status": "ok",
        "engine": "SOC Automation Engine v2.0.0",
        "time": datetime.now().isoformat(),
    }


# ─────────────────────────────────────────────────────────────────────
#  HTTP Handler
# ─────────────────────────────────────────────────────────────────────

class DashboardHandler(http.server.SimpleHTTPRequestHandler):
    """Serves static dashboard files + REST API endpoints."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DASHBOARD_DIR), **kwargs)

    def log_message(self, fmt, *args):
        # Suppress noisy access logs; only show errors
        if args and str(args[1]) not in ("200", "304"):
            ts = datetime.now().strftime("%H:%M:%S")
            print(f"[{ts}] [HTTP  ] 🌐 {self.path} → {args[1]}", flush=True)

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path

        # ── API endpoints ────────────────────────────────────────────
        routes = {
            "/api/stats":     (api_stats, 200),
            "/api/blocklist": (api_blocklist, 200),
            "/api/alerts":    (api_alerts, 200),
            "/api/report":    (api_report, 200),
            "/api/config":    (api_config, 200),
            "/api/health":    (api_health, 200),
        }

        if path in routes:
            handler_fn, code = routes[path]
            data = handler_fn()
            body = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)
            return

        # ── Static files (dashboard/) ─────────────────────────────────
        # Map / → index.html
        if path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.end_headers()


# ─────────────────────────────────────────────────────────────────────
#  Server
# ─────────────────────────────────────────────────────────────────────

def start_server(host: str = "127.0.0.1", port: int = 8080, auto_open: bool = True):
    if not DASHBOARD_DIR.exists():
        print(f"❌ Dashboard directory not found: {DASHBOARD_DIR}")
        print("   Make sure 'dashboard/' folder exists with index.html inside.")
        sys.exit(1)

    server = http.server.HTTPServer((host, port), DashboardHandler)
    url    = f"http://{host}:{port}"

    print(f"""
╔══════════════════════════════════════════════════════════════╗
║  🛡️   SOC Dashboard Server  v2.0.0                          ║
╚══════════════════════════════════════════════════════════════╝

  Dashboard  →  {url}
  API Stats  →  {url}/api/stats
  Blocklist  →  {url}/api/blocklist
  Alerts     →  {url}/api/alerts

  Press Ctrl+C to stop.
""", flush=True)

    if auto_open:
        # Open browser on a slight delay so server is ready
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[INFO] Dashboard server stopped. (exit 0)")
        sys.exit(0)


# ─────────────────────────────────────────────────────────────────────
#  Entry Point
# ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    p = argparse.ArgumentParser(
        prog="dashboard_server",
        description="SOC Automation Engine — Web Dashboard Server",
    )
    p.add_argument("--host",    default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    p.add_argument("--port",    default=8080, type=int, help="Port (default: 8080)")
    p.add_argument("--no-open", action="store_true", help="Don't auto-open browser")
    args = p.parse_args()

    start_server(host=args.host, port=args.port, auto_open=not args.no_open)
