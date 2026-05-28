import threading
import sys
import logging
import socket

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s → %(message)s",
)
logger = logging.getLogger("main")


def test_port():
    """Check if port 5353 is actually open and receiving."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 5353))
        sock.close()
        return True
    except OSError as e:
        logger.error(f"Port 5353 already in use or blocked: {e}")
        return False


def start_dns_server():
    from dns_server import DNSSinkholeServer
    try:
        server = DNSSinkholeServer(host="0.0.0.0", port=5353)
        logger.info("DNS Sinkhole server starting on UDP port 5353 ...")
        server.start()
    except Exception as e:
        logger.error(f"DNS Server crashed: {e}")


def start_dashboard():
    from dashboard import app, db
    db.add_feed("URLhaus Domains",
                "https://urlhaus.abuse.ch/downloads/hostfile/")
    db.add_feed("StevenBlack Hosts",
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts")
    logger.info("Flask dashboard starting on http://127.0.0.1:5000 ...")
    app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)


def main():
    print("""
╔══════════════════════════════════════════════════════╗
║          DNS SINKHOLE — by Aryan & Karan             ║
║  Blocks malicious domains via DNS redirection        ║
╠══════════════════════════════════════════════════════╣
║  DNS Server  → UDP port 5353                        ║
║  Dashboard   → http://127.0.0.1:5000                ║
╚══════════════════════════════════════════════════════╝
    """)

    dns_thread = threading.Thread(
        target=start_dns_server, daemon=True, name="DNSServer"
    )
    dns_thread.start()

    # Give DNS server 2 seconds to start
    import time
    time.sleep(2)

    if dns_thread.is_alive():
        logger.info("DNS server thread is running ✅")
    else:
        logger.error("DNS server thread died ❌ — check errors above")

    try:
        start_dashboard()
    except KeyboardInterrupt:
        logger.info("Shutting down...")
        sys.exit(0)


if __name__ == "__main__":
    main()