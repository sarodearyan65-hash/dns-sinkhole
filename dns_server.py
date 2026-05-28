import socket
import threading
import logging
from dnslib import DNSRecord, RR, A, QTYPE, RCODE

logging.basicConfig(level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

SINKHOLE_IP  = "127.0.0.1"
UPSTREAM_DNS = ("8.8.8.8", 53)

class DNSSinkholeServer:
    def __init__(self, host="127.0.0.1", port=5353):
        self.host = host
        self.port = port
        self.running = False
        self.sock = None
        from database import Database
        self.db = Database()

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.settimeout(1.0)
        try:
            self.sock.bind((self.host, self.port))
        except Exception as e:
            logger.error(f"Cannot bind to {self.host}:{self.port} → {e}")
            return
        self.running = True
        logger.info(f"DNS Sinkhole listening on {self.host}:{self.port}")
        logger.info(f"Upstream resolver: {UPSTREAM_DNS[0]}")
        while self.running:
            try:
                data, addr = self.sock.recvfrom(512)
                t = threading.Thread(
                    target=self.handle_query,
                    args=(data, addr), daemon=True)
                t.start()
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    logger.error(f"Server error: {e}")

    def stop(self):
        self.running = False
        if self.sock:
            self.sock.close()

    def handle_query(self, data, addr):
        try:
            request = DNSRecord.parse(data)
            qname = str(request.q.qname).rstrip(".")
            qtype = QTYPE[request.q.qtype]
            if self.db.is_blocked(qname):
                reply = request.reply()
                reply.add_answer(RR(
                    rname=request.q.qname,
                    rtype=QTYPE.A,
                    rdata=A(SINKHOLE_IP),
                    ttl=60))
                self.sock.sendto(reply.pack(), addr)
                self.db.log_query(addr[0], qname, qtype, blocked=True)
                logger.warning(f"BLOCKED  {qname} → {SINKHOLE_IP}")
            else:
                up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                up.settimeout(5)
                try:
                    up.sendto(data, UPSTREAM_DNS)
                    resp, _ = up.recvfrom(4096)
                    self.sock.sendto(resp, addr)
                finally:
                    up.close()
                self.db.log_query(addr[0], qname, qtype, blocked=False)
                logger.info(f"ALLOWED  {qname}")
        except Exception as e:
            logger.error(f"Query error: {e}")