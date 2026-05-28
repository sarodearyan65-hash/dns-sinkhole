"""
Threat Feed Integration
Fetches updated malicious domain lists from public threat intelligence feeds
(URLhaus, Abuse.ch, etc.) and populates the blacklist automatically.
"""

import requests
import logging
import re
import time
import threading
from database import Database

logger = logging.getLogger(__name__)

# Public threat intelligence feeds
DEFAULT_FEEDS = [
    {
        "name": "URLhaus Domains",
        "url": "https://urlhaus.abuse.ch/downloads/hostfile/",
        "format": "hostfile",  # 0.0.0.0 <domain> or 127.0.0.1 <domain>
    },
    {
        "name": "StevenBlack Hosts (ads + malware)",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "format": "hostfile",
    },
]


class ThreatFeedManager:
    def __init__(self, db: Database = None, interval_hours: int = 6):
        self.db = db or Database()
        self.interval_seconds = interval_hours * 3600
        self._stop_event = threading.Event()

    # ──────────────────────────────────────────────
    # Feed fetching
    # ──────────────────────────────────────────────

    def fetch_hostfile(self, url: str, source_name: str) -> list[str]:
        """
        Parse a hosts-file formatted feed.
        Lines look like:  0.0.0.0 malware.example.com
        Returns list of domain strings.
        """
        domains = []
        try:
            logger.info(f"Fetching feed: {url}")
            resp = requests.get(url, timeout=30, headers={"User-Agent": "DNSSinkhole/1.0"})
            resp.raise_for_status()

            for line in resp.text.splitlines():
                line = line.strip()
                # Skip comments and empty lines
                if not line or line.startswith("#"):
                    continue
                # Match lines like:  0.0.0.0 domain.com  or  127.0.0.1 domain.com
                match = re.match(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+(\S+)$", line)
                if match:
                    domain = match.group(1).lower()
                    # Skip localhost entries
                    if domain in ("localhost", "localhost.localdomain", "broadcasthost"):
                        continue
                    # Basic domain validation
                    if re.match(r"^[a-z0-9]([a-z0-9\-\.]+)?[a-z0-9]$", domain):
                        domains.append(domain)

            logger.info(f"Parsed {len(domains)} domains from {source_name}")
        except requests.RequestException as e:
            logger.error(f"Failed to fetch {url}: {e}")

        return domains

    def update_feed(self, feed: dict) -> int:
        """Fetch one feed and bulk-insert new domains. Returns count added."""
        if feed["format"] == "hostfile":
            domains = self.fetch_hostfile(feed["url"], feed["name"])
        else:
            logger.warning(f"Unknown feed format: {feed['format']}")
            return 0

        added = 0
        for domain in domains:
            if self.db.add_domain(domain, reason="threat-feed", source=feed["name"]):
                added += 1

        logger.info(f"[{feed['name']}] {added} new domains added to blacklist.")
        return added

    def update_all_feeds(self):
        """Fetch all configured feeds and update the blacklist."""
        logger.info("Starting threat feed update cycle...")
        total = 0
        for feed in DEFAULT_FEEDS:
            count = self.update_feed(feed)
            total += count
            # Be polite — don't hammer servers
            time.sleep(2)
        logger.info(f"Threat feed update complete. {total} new domains added.")
        return total

    # ──────────────────────────────────────────────
    # Scheduled auto-update (background thread)
    # ──────────────────────────────────────────────

    def start_scheduler(self):
        """Run threat feed updates on a background thread at set intervals."""
        def _loop():
            logger.info(
                f"Threat feed scheduler started (interval: {self.interval_seconds // 3600}h)"
            )
            while not self._stop_event.is_set():
                self.update_all_feeds()
                # Wait for next cycle or until stopped
                self._stop_event.wait(timeout=self.interval_seconds)

        thread = threading.Thread(target=_loop, daemon=True, name="ThreatFeedScheduler")
        thread.start()
        logger.info("Threat feed background scheduler running.")
        return thread

    def stop_scheduler(self):
        self._stop_event.set()
        logger.info("Threat feed scheduler stopped.")

    # ──────────────────────────────────────────────
    # Manual single-domain import
    # ──────────────────────────────────────────────

    def import_from_text(self, text: str, source: str = "manual-import") -> int:
        """
        Import domains from a plain-text list (one domain per line).
        Returns count of domains added.
        """
        added = 0
        for line in text.splitlines():
            domain = line.strip().lower()
            if domain and re.match(r"^[a-z0-9]([a-z0-9\-\.]+)?[a-z0-9]$", domain):
                if self.db.add_domain(domain, reason="bulk-import", source=source):
                    added += 1
        logger.info(f"Bulk import: {added} new domains added from '{source}'.")
        return added


if __name__ == "__main__":
    # Quick test — fetch all feeds once
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    mgr = ThreatFeedManager()
    mgr.update_all_feeds()
