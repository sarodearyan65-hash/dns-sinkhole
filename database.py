import sqlite3
import threading

DB_PATH = "sinkhole.db"
_lock = threading.Lock()

def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.commit()
    return conn

class Database:
    def __init__(self, db_path=DB_PATH):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = get_conn()
        with _lock:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS blacklist (
                    id       INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain   TEXT NOT NULL UNIQUE,
                    reason   TEXT DEFAULT 'manual',
                    added_on TEXT DEFAULT (datetime('now')),
                    source   TEXT DEFAULT 'manual'
                );
                CREATE TABLE IF NOT EXISTS query_logs (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_ip  TEXT NOT NULL,
                    domain     TEXT NOT NULL,
                    query_type TEXT NOT NULL,
                    blocked    INTEGER NOT NULL DEFAULT 0,
                    timestamp  TEXT DEFAULT (datetime('now'))
                );
                CREATE TABLE IF NOT EXISTS threat_feeds (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    name         TEXT NOT NULL,
                    url          TEXT NOT NULL UNIQUE,
                    last_updated TEXT,
                    domain_count INTEGER DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_blacklist_domain
                    ON blacklist(domain);
                CREATE INDEX IF NOT EXISTS idx_logs_timestamp
                    ON query_logs(timestamp);
            """)
            conn.commit()
        conn.close()
        self._seed_demo_data()

    def _seed_demo_data(self):
        demo = [
            ("malware-host.com",   "Known malware site",       "demo"),
            ("phishing-site.net",  "Phishing harvester",       "demo"),
            ("c2-server.xyz",      "Command and control",      "demo"),
            ("badactor.ru",        "Known bad actor",          "demo"),
            ("trojan-download.tk", "Trojan dropper",           "demo"),
        ]
        conn = get_conn()
        with _lock:
            for domain, reason, source in demo:
                try:
                    conn.execute(
                        "INSERT OR IGNORE INTO blacklist "
                        "(domain,reason,source) VALUES (?,?,?)",
                        (domain, reason, source)
                    )
                except Exception:
                    pass
            conn.commit()
        conn.close()

    def is_blocked(self, domain: str) -> bool:
        parts = domain.lower().split(".")
        candidates = [".".join(parts[i:]) for i in range(len(parts))]
        placeholders = ",".join("?" * len(candidates))
        conn = get_conn()
        with _lock:
            cur = conn.execute(
                f"SELECT 1 FROM blacklist "
                f"WHERE domain IN ({placeholders}) LIMIT 1",
                candidates
            )
            result = cur.fetchone() is not None
        conn.close()
        return result

    def add_domain(self, domain, reason="manual", source="manual"):
        conn = get_conn()
        with _lock:
            try:
                conn.execute(
                    "INSERT INTO blacklist (domain,reason,source) "
                    "VALUES (?,?,?)",
                    (domain.lower().strip(), reason, source)
                )
                conn.commit()
                result = True
            except sqlite3.IntegrityError:
                result = False
        conn.close()
        return result

    def remove_domain(self, domain):
        conn = get_conn()
        with _lock:
            conn.execute(
                "DELETE FROM blacklist WHERE domain=?",
                (domain.lower().strip(),)
            )
            conn.commit()
        conn.close()
        return True

    def get_blacklist(self, page=1, per_page=30):
        offset = (page - 1) * per_page
        conn = get_conn()
        with _lock:
            rows = conn.execute(
                "SELECT * FROM blacklist "
                "ORDER BY added_on DESC LIMIT ? OFFSET ?",
                (per_page, offset)
            ).fetchall()
            total = conn.execute(
                "SELECT COUNT(*) FROM blacklist"
            ).fetchone()[0]
        conn.close()
        return [dict(r) for r in rows], total

    def search_blacklist(self, query):
        conn = get_conn()
        with _lock:
            rows = conn.execute(
                "SELECT * FROM blacklist "
                "WHERE domain LIKE ? ORDER BY domain",
                (f"%{query}%",)
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def log_query(self, client_ip, domain, query_type, blocked):
        conn = get_conn()
        with _lock:
            conn.execute(
                "INSERT INTO query_logs "
                "(client_ip,domain,query_type,blocked) "
                "VALUES (?,?,?,?)",
                (client_ip, domain.lower(), query_type, int(blocked))
            )
            conn.commit()
        conn.close()

    def get_recent_logs(self, limit=100):
        conn = get_conn()
        with _lock:
            rows = conn.execute(
                "SELECT * FROM query_logs "
                "ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def get_stats(self):
        conn = get_conn()
        with _lock:
            total_bl = conn.execute(
                "SELECT COUNT(*) FROM blacklist"
            ).fetchone()[0]
            total_q = conn.execute(
                "SELECT COUNT(*) FROM query_logs"
            ).fetchone()[0]
            blocked_q = conn.execute(
                "SELECT COUNT(*) FROM query_logs WHERE blocked=1"
            ).fetchone()[0]
            top_blocked = [dict(r) for r in conn.execute("""
                SELECT domain, COUNT(*) as hits
                FROM query_logs WHERE blocked=1
                GROUP BY domain ORDER BY hits DESC LIMIT 5
            """).fetchall()]
            top_clients = [dict(r) for r in conn.execute("""
                SELECT client_ip, COUNT(*) as queries
                FROM query_logs
                GROUP BY client_ip
                ORDER BY queries DESC LIMIT 5
            """).fetchall()]
            hourly = [dict(r) for r in conn.execute("""
                SELECT strftime('%H', timestamp) as hour,
                       COUNT(*) as count
                FROM query_logs
                WHERE timestamp >= datetime('now','-24 hours')
                GROUP BY hour ORDER BY hour
            """).fetchall()]
        conn.close()
        return {
            "total_blacklisted_domains": total_bl,
            "total_queries":             total_q,
            "total_blocked_queries":     blocked_q,
            "allowed_queries":           total_q - blocked_q,
            "block_rate": round(
                blocked_q / total_q * 100, 1
            ) if total_q else 0,
            "top_blocked_domains": top_blocked,
            "top_clients":         top_clients,
            "hourly_queries":      hourly,
        }

    def add_feed(self, name, url):
        conn = get_conn()
        with _lock:
            try:
                conn.execute(
                    "INSERT INTO threat_feeds (name,url) VALUES (?,?)",
                    (name, url)
                )
                conn.commit()
                result = True
            except sqlite3.IntegrityError:
                result = False
        conn.close()
        return result

    def get_feeds(self):
        conn = get_conn()
        with _lock:
            rows = conn.execute(
                "SELECT * FROM threat_feeds ORDER BY name"
            ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def update_feed_stats(self, feed_id, domain_count):
        conn = get_conn()
        with _lock:
            conn.execute(
                "UPDATE threat_feeds "
                "SET last_updated=datetime('now'), "
                "domain_count=? WHERE id=?",
                (domain_count, feed_id)
            )
            conn.commit()
        conn.close()