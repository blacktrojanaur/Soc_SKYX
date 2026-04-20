"""
triage.py — SOC Blocklist Manager
===================================
Manages the blocklist.txt file.
Called directly:   python triage.py <url>          → appends URL
Called by monitor: imported or subprocess'd by soc_monitor.py
"""

import os
import sys
import json
import re
from datetime import datetime

BLOCKLIST_FILE = "blocklist.txt"


def update_blocklist(url: str) -> bool:
    """
    Append a malicious URL to the blocklist file.
    Deduplicates — won't add a URL that's already blocked.
    Returns True if added, False if already present.
    """
    existing = set()
    if os.path.exists(BLOCKLIST_FILE):
        with open(BLOCKLIST_FILE, "r") as f:
            for line in f:
                stripped = line.strip()
                # skip comments and blank lines
                if stripped and not stripped.startswith("#"):
                    existing.add(stripped.split()[0])  # handle "url  # comment" format

    if url in existing:
        print(f"[INFO] Already blocked: {url}")
        return False

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"{url}  # added {timestamp}\n"

    with open(BLOCKLIST_FILE, "a") as f:
        f.write(entry)

    print(f"[BLOCKED] ✅ Added to blocklist: {url}")
    return True


def extract_urls_from_text(text: str) -> list:
    """Extract all http/https URLs from a text string."""
    pattern = re.compile(r'https?://[^\s<>"\'}\])]+')
    return list(set(pattern.findall(text)))


def extract_urls_from_json(filepath: str) -> list:
    """Extract URLs from a JSON email file."""
    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)

    all_text = ""
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, str):
                all_text += " " + value
    elif isinstance(data, str):
        all_text = data

    return extract_urls_from_text(all_text)


def extract_urls_from_eml(filepath: str) -> list:
    """Extract URLs from a raw .eml email file."""
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()
    return extract_urls_from_text(content)


def scan_inbox(inbox_dir: str = "inbox") -> dict:
    """
    Scan the inbox directory for .json and .eml files.
    Returns a dict of filename → {'filepath': ..., 'urls': [...]}
    """
    if not os.path.exists(inbox_dir):
        print(f"[ERROR] Inbox directory '{inbox_dir}' not found.")
        return {}

    results = {}
    for filename in sorted(os.listdir(inbox_dir)):
        filepath = os.path.join(inbox_dir, filename)
        if not os.path.isfile(filepath):
            continue

        urls = []
        if filename.endswith(".json"):
            urls = extract_urls_from_json(filepath)
        elif filename.endswith(".eml"):
            urls = extract_urls_from_eml(filepath)

        if urls:
            results[filename] = {"filepath": filepath, "urls": urls}
            print(f"[SCAN] {filename}: Found {len(urls)} URL(s) → {urls}")

    return results


# ─────────────────────────────
#  Entry point
# ─────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) > 1:
        # Direct blocklist mode: python triage.py <url>
        url = sys.argv[1]
        update_blocklist(url)
    else:
        # Scan mode: python triage.py
        print("=" * 60)
        print("SOC TRIAGE - Inbox Scanner")
        print(f"Timestamp: {datetime.now().isoformat()}")
        print("=" * 60)
        results = scan_inbox()
        if not results:
            print("[INFO] No emails with URLs found in inbox.")
        else:
            print(f"\n[SUMMARY] Scanned {len(results)} file(s) with extractable URLs.")
            for fname, info in results.items():
                for url in info["urls"]:
                    print(f"  → {url}")
