"""
╔═══════════════════════════════════════════════════════════════════╗
║        email_fetcher.py  —  SOC Automation Engine v2.0           ║
║  Connects to your real email account via IMAP, pulls new emails,  ║
║  saves them to inbox/ as JSON → soc_monitor picks them up.        ║
╚═══════════════════════════════════════════════════════════════════╝

SETUP (one-time):
─────────────────
1. Add your credentials to config.json under "email_account"
   OR set environment variables:
       EMAIL_ADDRESS   = you@gmail.com
       EMAIL_PASSWORD  = your-app-password
       EMAIL_IMAP_HOST = imap.gmail.com   (auto-detected for Gmail/Outlook)

GMAIL USERS — get an App Password:
   Google Account → Security → 2-Step Verification → App Passwords
   Generate one for "Mail" → use it as EMAIL_PASSWORD
   (Your real Gmail password will NOT work — App Password only)

OUTLOOK/HOTMAIL USERS:
   Enable IMAP: Settings → View all Outlook settings → Mail → Sync email → IMAP
   Use your normal Microsoft password OR an App Password

Usage:
   python email_fetcher.py              # fetch once, save to inbox/
   python email_fetcher.py --watch      # fetch every 60s continuously
   python email_fetcher.py --folder SPAM  # read a specific mailbox folder
   python email_fetcher.py --limit 20   # fetch last N emails
   python email_fetcher.py --test       # test connection only
"""

from __future__ import annotations

import argparse
import email
import email.header
import email.policy
import imaplib
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────────────────────────
#  KNOWN IMAP SERVERS  (auto-detected from email domain)
# ─────────────────────────────────────────────────────────────────
IMAP_PROVIDERS = {
    "gmail.com":        ("imap.gmail.com",          993),
    "googlemail.com":   ("imap.gmail.com",          993),
    "outlook.com":      ("imap-mail.outlook.com",   993),
    "hotmail.com":      ("imap-mail.outlook.com",   993),
    "live.com":         ("imap-mail.outlook.com",   993),
    "yahoo.com":        ("imap.mail.yahoo.com",     993),
    "ymail.com":        ("imap.mail.yahoo.com",     993),
    "icloud.com":       ("imap.mail.me.com",        993),
    "me.com":           ("imap.mail.me.com",        993),
    "protonmail.com":   ("127.0.0.1",               1143),  # needs ProtonMail Bridge
    "zoho.com":         ("imap.zoho.com",           993),
    "aol.com":          ("imap.aol.com",            993),
}

CONFIG_FILE = Path("config.json")
INBOX_DIR   = Path("inbox")

# ─────────────────────────────────────────────────────────────────
#  LOGGING
# ─────────────────────────────────────────────────────────────────

def log(level: str, msg: str) -> None:
    icons = {"INFO": "ℹ️ ", "OK": "✅", "WARN": "⚠️ ", "ERROR": "❌",
             "FETCH": "📨", "SAVE": "💾", "CONN": "🔌", "SKIP": "⏭️ "}
    ts   = datetime.now().strftime("%H:%M:%S")
    icon = icons.get(level, "  ")
    print(f"[{ts}] [{level:<5}] {icon} {msg}", flush=True)


# ─────────────────────────────────────────────────────────────────
#  CONFIG & CREDENTIALS
# ─────────────────────────────────────────────────────────────────

def load_email_config() -> dict:
    """Load email account settings from config.json or environment variables."""
    cfg = {}

    # 1. Try config.json first
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, encoding="utf-8") as f:
                full = json.load(f)
            cfg = full.get("email_account", {})
        except Exception:
            pass

    # 2. Environment variable overrides
    env_map = {
        "address":   "EMAIL_ADDRESS",
        "password":  "EMAIL_PASSWORD",
        "imap_host": "EMAIL_IMAP_HOST",
        "imap_port": "EMAIL_IMAP_PORT",
        "folder":    "EMAIL_FOLDER",
    }
    for key, env in env_map.items():
        val = os.environ.get(env)
        if val:
            cfg[key] = int(val) if key == "imap_port" else val

    return cfg


def resolve_imap(address: str, cfg: dict) -> tuple[str, int]:
    """Auto-detect IMAP host/port from email domain, or use configured values."""
    if cfg.get("imap_host"):
        return cfg["imap_host"], int(cfg.get("imap_port", 993))

    domain = address.split("@")[-1].lower()
    if domain in IMAP_PROVIDERS:
        host, port = IMAP_PROVIDERS[domain]
        log("INFO", f"Auto-detected IMAP server for {domain}: {host}:{port}")
        return host, port

    # Fallback: try mail.<domain>
    fallback = f"imap.{domain}"
    log("WARN", f"Unknown provider '{domain}', trying {fallback}:993")
    return fallback, 993


# ─────────────────────────────────────────────────────────────────
#  EMAIL DECODING HELPERS
# ─────────────────────────────────────────────────────────────────

def decode_header_value(raw: str) -> str:
    """Decode RFC 2047 encoded email header (handles UTF-8, base64, QP)."""
    if not raw:
        return ""
    parts = email.header.decode_header(raw)
    decoded = []
    for part, charset in parts:
        if isinstance(part, bytes):
            try:
                decoded.append(part.decode(charset or "utf-8", errors="replace"))
            except Exception:
                decoded.append(part.decode("latin-1", errors="replace"))
        else:
            decoded.append(str(part))
    return " ".join(decoded).strip()


def extract_body(msg: email.message.Message) -> str:
    """Extract plain text body from a possibly-multipart email."""
    body = ""

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition  = str(part.get("Content-Disposition", ""))

            if content_type == "text/plain" and "attachment" not in disposition:
                charset = part.get_content_charset() or "utf-8"
                try:
                    body += part.get_payload(decode=True).decode(charset, errors="replace")
                except Exception:
                    body += str(part.get_payload())

            elif content_type == "text/html" and not body and "attachment" not in disposition:
                # Fallback: strip HTML tags for URL extraction
                charset = part.get_content_charset() or "utf-8"
                try:
                    html = part.get_payload(decode=True).decode(charset, errors="replace")
                    body += re.sub(r"<[^>]+>", " ", html)
                except Exception:
                    pass
    else:
        charset = msg.get_content_charset() or "utf-8"
        try:
            body = msg.get_payload(decode=True).decode(charset, errors="replace")
        except Exception:
            body = str(msg.get_payload())

    return body.strip()


# ─────────────────────────────────────────────────────────────────
#  IMAP CONNECTION
# ─────────────────────────────────────────────────────────────────

def connect_imap(address: str, password: str, host: str, port: int) -> imaplib.IMAP4_SSL:
    """Connect and authenticate to the IMAP server."""
    log("CONN", f"Connecting to {host}:{port}…")
    try:
        mail = imaplib.IMAP4_SSL(host, port)
        mail.login(address, password)
        log("OK",   f"Authenticated as {address}")
        return mail
    except imaplib.IMAP4.error as e:
        msg = str(e)
        # Give actionable hints for common failures
        if "invalid credentials" in msg.lower() or "authentication failed" in msg.lower():
            log("ERROR", "Authentication failed. Common fixes:")
            if "gmail" in host:
                log("ERROR", "  Gmail: Use an App Password (not your real password).")
                log("ERROR", "  Get one at: myaccount.google.com → Security → App Passwords")
            elif "outlook" in host:
                log("ERROR", "  Outlook: Enable IMAP in Settings → Mail → Sync email")
            log("ERROR", f"  Raw error: {msg}")
        else:
            log("ERROR", f"IMAP error: {msg}")
        sys.exit(1)
    except OSError as e:
        log("ERROR", f"Could not reach {host}:{port} — {e}")
        log("ERROR", "Check your internet connection and IMAP host in config.json")
        sys.exit(1)


# ─────────────────────────────────────────────────────────────────
#  FETCH EMAILS
# ─────────────────────────────────────────────────────────────────

def fetch_emails(
    mail: imaplib.IMAP4_SSL,
    folder:     str = "INBOX",
    limit:      int = 20,
    unread_only: bool = True,
) -> list[dict]:
    """
    Fetch emails from the specified folder.
    Returns a list of parsed email dicts.
    """
    # Select folder
    status, count = mail.select(f'"{folder}"')
    if status != "OK":
        # Some servers use different folder names
        for alt in ["Inbox", "inbox", "INBOX"]:
            status, count = mail.select(alt)
            if status == "OK":
                folder = alt
                break
        if status != "OK":
            log("ERROR", f"Could not open folder '{folder}': {count}")
            return []

    log("INFO", f"Opened folder '{folder}' — {count[0].decode()} messages total")

    # Search for emails
    if unread_only:
        status, data = mail.search(None, "UNSEEN")
        search_desc = "unread"
    else:
        status, data = mail.search(None, "ALL")
        search_desc = "all"

    if status != "OK" or not data[0]:
        log("INFO", f"No {search_desc} emails found in {folder}.")
        return []

    ids = data[0].split()
    log("INFO", f"Found {len(ids)} {search_desc} email(s). Fetching last {min(limit, len(ids))}…")

    # Take the most recent `limit` emails
    ids_to_fetch = ids[-limit:]

    results = []
    for uid in reversed(ids_to_fetch):  # newest first
        try:
            status, msg_data = mail.fetch(uid, "(RFC822)")
            if status != "OK":
                continue

            raw_bytes = msg_data[0][1]
            msg = email.message_from_bytes(raw_bytes, policy=email.policy.compat32)

            sender  = decode_header_value(msg.get("From", "unknown"))
            subject = decode_header_value(msg.get("Subject", "(no subject)"))
            date    = msg.get("Date", "")
            body    = extract_body(msg)
            msg_id  = msg.get("Message-ID", uid.decode())

            results.append({
                "uid":      uid.decode(),
                "msg_id":   msg_id,
                "sender":   sender,
                "subject":  subject,
                "date":     date,
                "body":     body,
                "raw":      raw_bytes.decode("utf-8", errors="replace"),
            })

        except Exception as e:
            log("WARN", f"Could not parse email uid={uid}: {e}")
            continue

    return results


# ─────────────────────────────────────────────────────────────────
#  SAVE TO INBOX/
# ─────────────────────────────────────────────────────────────────

_SEEN_MSG_IDS_FILE = Path(".fetched_ids.log")


def load_seen_ids() -> set[str]:
    if _SEEN_MSG_IDS_FILE.exists():
        return set(_SEEN_MSG_IDS_FILE.read_text().splitlines())
    return set()


def mark_seen_id(msg_id: str) -> None:
    with open(_SEEN_MSG_IDS_FILE, "a") as f:
        f.write(msg_id + "\n")


def save_to_inbox(parsed: dict, dry_run: bool = False) -> str | None:
    """
    Save a parsed email dict to inbox/ as a JSON file.
    Deduplicates by Message-ID so the same email is never saved twice.
    Returns the filepath saved, or None if skipped.
    """
    msg_id = parsed.get("msg_id", parsed["uid"])
    seen   = load_seen_ids()

    if msg_id in seen:
        log("SKIP", f"Already fetched: {parsed['subject'][:60]}")
        return None

    INBOX_DIR.mkdir(exist_ok=True)

    # Safe filename from subject + uid
    safe_subject = re.sub(r"[^a-zA-Z0-9_-]", "_", parsed["subject"][:40]).strip("_")
    filename = f"email_{parsed['uid']}_{safe_subject}.json"
    filepath = INBOX_DIR / filename

    payload = {
        "sender":   parsed["sender"],
        "subject":  parsed["subject"],
        "date":     parsed["date"],
        "msg_id":   msg_id,
        "body":     parsed["body"],
    }

    if not dry_run:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        mark_seen_id(msg_id)
        log("SAVE", f"Saved → inbox/{filename}")

    return str(filepath)


# ─────────────────────────────────────────────────────────────────
#  MAIN FETCH CYCLE
# ─────────────────────────────────────────────────────────────────

def run_fetch(cfg: dict, folder: str, limit: int, unread_only: bool, dry_run: bool) -> int:
    """One fetch cycle. Returns number of new emails saved."""
    address  = cfg.get("address", "")
    password = cfg.get("password", "")

    if not address or not password:
        log("ERROR", "Email address or password not configured.")
        log("ERROR", "Add them to config.json → email_account, OR set env vars:")
        log("ERROR", "  EMAIL_ADDRESS=you@gmail.com")
        log("ERROR", "  EMAIL_PASSWORD=your-app-password")
        sys.exit(1)

    host, port = resolve_imap(address, cfg)

    mail   = connect_imap(address, password, host, port)
    emails = fetch_emails(mail, folder=folder, limit=limit, unread_only=unread_only)
    mail.logout()

    saved = 0
    for parsed in emails:
        path = save_to_inbox(parsed, dry_run=dry_run)
        if path:
            saved += 1

    log("OK", f"Fetch complete — {saved} new email(s) saved to inbox/")
    if saved > 0 and not dry_run:
        log("INFO", "soc_monitor.py will pick them up on the next poll (watch mode)")
        log("INFO", "Or run: python soc_monitor.py  to scan now")

    return saved


# ─────────────────────────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="email_fetcher",
        description="SOC Engine — Real Email Account Fetcher (IMAP)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python email_fetcher.py                     # Fetch unread emails once
  python email_fetcher.py --all               # Fetch ALL emails (not just unread)
  python email_fetcher.py --limit 50          # Fetch last 50 emails
  python email_fetcher.py --folder SPAM       # Check your Spam folder too
  python email_fetcher.py --watch             # Continuously poll every 60s
  python email_fetcher.py --watch --every 30  # Poll every 30s
  python email_fetcher.py --test              # Test connection only (no save)
  python email_fetcher.py --dry-run           # Fetch but don't save files

Setup (config.json):
  {
    "email_account": {
      "address":   "you@gmail.com",
      "password":  "your-app-password",
      "folder":    "INBOX",
      "fetch_limit": 20,
      "unread_only": true
    }
  }
""",
    )
    p.add_argument("--test",     action="store_true", help="Test connection only")
    p.add_argument("--dry-run",  action="store_true", help="Fetch but don't write files")
    p.add_argument("--all",      action="store_true", help="Fetch all emails (default: unread only)")
    p.add_argument("--folder",   default=None,        help="Mailbox folder (default: INBOX)")
    p.add_argument("--limit",    type=int, default=None, help="Max emails to fetch (default: 20)")
    p.add_argument("--watch",    action="store_true", help="Continuously poll inbox")
    p.add_argument("--every",    type=int, default=60, help="Poll interval in seconds for --watch (default: 60)")
    return p


def main() -> int:
    print("""
╔══════════════════════════════════════════════════════════════╗
║  📨  SOC Email Fetcher  —  IMAP Inbox Connector             ║
║  Pulls real emails → saves to inbox/ → engine processes      ║
╚══════════════════════════════════════════════════════════════╝
""")

    parser = build_parser()
    args   = parser.parse_args()

    # Load config
    cfg          = load_email_config()
    folder       = args.folder    or cfg.get("folder",       "INBOX")
    limit        = args.limit     or cfg.get("fetch_limit",  20)
    unread_only  = not args.all   and cfg.get("unread_only", True)

    # Test mode
    if args.test:
        address  = cfg.get("address", "")
        password = cfg.get("password", "")
        if not address or not password:
            log("ERROR", "No credentials found. Add to config.json or set EMAIL_ADDRESS / EMAIL_PASSWORD env vars.")
            return 1
        host, port = resolve_imap(address, cfg)
        mail = connect_imap(address, password, host, port)
        status, count = mail.select("INBOX")
        total = count[0].decode() if count else "?"
        log("OK", f"Connection successful! INBOX contains {total} messages.")
        mail.logout()
        return 0

    if args.watch:
        log("INFO", f"Watch mode — polling every {args.every}s (Ctrl+C to stop)")
        log("INFO", f"Fetching from: {cfg.get('address', '(not set)')}")
        print()
        while True:
            try:
                run_fetch(cfg, folder, limit, unread_only, args.dry_run)
                log("INFO", f"Sleeping {args.every}s…")
                time.sleep(args.every)
            except KeyboardInterrupt:
                print()
                log("INFO", "Stopped. Goodbye.")
                break
        return 0

    return 0 if run_fetch(cfg, folder, limit, unread_only, args.dry_run) >= 0 else 1


if __name__ == "__main__":
    sys.exit(main())
