import socket
import requests
import re
from datetime import datetime
from database import Database

db = Database()

# ─────────────────────────────────────────────────────
# VirusTotal Free API Key
# Get free key from: virustotal.com (optional)
# Leave empty string if you dont have one
# ─────────────────────────────────────────────────────
VT_API_KEY = "ef739a1560661e34208c71dabdd0a89bdffcf41f3c52c1855b89793f0a6abf8e"

# ─────────────────────────────────────────────────────
# LAYER 2 — Verified Official Domains
# ─────────────────────────────────────────────────────
OFFICIAL_DOMAINS = {
    # Indian Government
    "echallan.parivahan.gov.in": "Official Echallan Govt Site",
    "parivahan.gov.in":          "Official Parivahan Govt Site",
    "incometax.gov.in":          "Official Income Tax Govt Site",
    "onlinesbi.sbi":             "Official SBI Bank",
    "sbi.co.in":                 "Official SBI Bank",
    "hdfcbank.com":              "Official HDFC Bank",
    "icicibank.com":             "Official ICICI Bank",
    "irctc.co.in":               "Official IRCTC Railways",
    "uidai.gov.in":              "Official Aadhaar Govt Site",
    "epfindia.gov.in":           "Official EPF India",
    "digilocker.gov.in":         "Official DigiLocker Govt",
    "cowin.gov.in":              "Official CoWIN Govt Site",
    "passport.gov.in":           "Official Passport Govt Site",
    "mca.gov.in":                "Official MCA Govt Site",
    "gst.gov.in":                "Official GST Govt Site",
    # Mahanagar Gas
    "mahanagargas.com":          "Official Mahanagar Gas MGL",
    "mgl.co.in":                 "Official Mahanagar Gas MGL",
    "mgldirect.com":             "Official MGL Direct Portal",
    # Popular Sites
    "google.com":                "Official Google",
    "youtube.com":               "Official YouTube",
    "facebook.com":              "Official Facebook",
    "instagram.com":             "Official Instagram",
    "whatsapp.com":              "Official WhatsApp",
    "amazon.in":                 "Official Amazon India",
    "flipkart.com":              "Official Flipkart",
    "github.com":                "Official GitHub",
    "microsoft.com":             "Official Microsoft",
    "apple.com":                 "Official Apple",
}

# ─────────────────────────────────────────────────────
# LAYER 3 — Suspicious Keywords
# ─────────────────────────────────────────────────────
SUSPICIOUS_KEYWORDS = [
    "sbi", "hdfc", "icici", "bank", "parivahan",
    "echallan", "challan", "irctc", "aadhaar", "aadhar",
    "epf", "pf", "income-tax", "incometax", "gst",
    "passport", "digilocker", "uidai", "cowin",
    # Mahanagar Gas keywords
    "mahanagar", "mahanagargas", "mgl", "gas", "piped-gas",
    "png-bill", "cng", "gas-bill", "gas-pay", "mglgas",
    "mgl-pay", "gas-connection", "pipeline-gas",
    # Other keywords
    "gov", "india", "payment", "pay", "verify",
    "secure", "login", "update", "account", "free",
    "prize", "win", "lucky", "offer", "reward",
    "netflix", "amazon", "flipkart", "whatsapp",
    "recharge", "refund", "kyc", "otp", "alert",
]

# ─────────────────────────────────────────────────────
# Helper Functions
# ─────────────────────────────────────────────────────

def get_real_ip(domain):
    """Get real IP address of domain by querying Google DNS (8.8.8.8) directly"""
    try:
        import struct
        # Build minimal DNS A-record query packet
        query_id = b'\xAB\xCD'
        flags    = b'\x01\x00'
        header   = query_id + flags + b'\x00\x01\x00\x00\x00\x00\x00\x00'
        qname    = b''
        for part in domain.split('.'):
            qname += bytes([len(part)]) + part.encode()
        qname += b'\x00\x00\x01\x00\x01'  # null + type A + class IN
        packet = header + qname

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(packet, ("8.8.8.8", 53))
        response, _ = s.recvfrom(512)
        s.close()

        # Parse response — skip question section, find answer IP
        pos = 12
        while response[pos] != 0:
            pos += response[pos] + 1
        pos += 5   # skip null byte + qtype + qclass (5 bytes)

        # Walk answer records
        while pos < len(response):
            pos += 2   # name pointer
            rtype  = struct.unpack('!H', response[pos:pos+2])[0]; pos += 2
            pos += 2   # class
            pos += 4   # ttl
            rdlen  = struct.unpack('!H', response[pos:pos+2])[0]; pos += 2
            if rtype == 1 and rdlen == 4:  # A record
                ip = '.'.join(str(b) for b in response[pos:pos+4])
                return ip
            pos += rdlen
        return "Could not resolve"
    except:
        return "Could not resolve"


def check_virustotal(domain):
    """LAYER 5 — Check domain against VirusTotal API"""
    if not VT_API_KEY:
        return 0, 0, 0
    try:
        url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            data  = resp.json()
            stats = data["data"]["attributes"]["last_analysis_stats"]
            malicious  = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            total      = sum(stats.values())
            return malicious, suspicious, total
    except:
        pass
    return 0, 0, 0


def is_fake_official_site(domain):
    """LAYER 3 — Check if domain is pretending to be official site"""
    domain_lower = domain.lower()

    # If it IS the real official site — not fake
    if domain_lower in OFFICIAL_DOMAINS:
        return False, None

    # Check if domain contains official site keywords
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in domain_lower:
            for official, name in OFFICIAL_DOMAINS.items():
                official_keyword = official.split(".")[0]
                if official_keyword in domain_lower:
                    return True, f"Pretending to be {name} ({official})"
            return True, f"Contains suspicious keyword: '{keyword}'"

    return False, None


def ml_score(domain):
    """
    LAYER 4 — ML Based Domain Scoring
    Checks suspicious patterns in domain name
    Returns score 0-100 (higher = more suspicious)
    Score >= 50 = BLOCKED
    """
    score   = 0
    reasons = []

    # Rule 1 — Too many hyphens
    hyphens = domain.count("-")
    if hyphens >= 3:
        score += 25
        reasons.append(f"Too many hyphens ({hyphens})")

    # Rule 2 — Too many numbers
    numbers = sum(c.isdigit() for c in domain)
    if numbers >= 4:
        score += 20
        reasons.append(f"Too many numbers ({numbers})")

    # Rule 3 — Domain too long
    if len(domain) > 30:
        score += 20
        reasons.append(f"Very long domain ({len(domain)} chars)")

    # Rule 4 — Suspicious TLD
    bad_tlds = [
        ".xyz", ".tk", ".ru", ".top", ".pw",
        ".click", ".download", ".zip", ".loan",
        ".gq", ".ml", ".cf", ".ga"
    ]
    for tld in bad_tlds:
        if domain.endswith(tld):
            score += 25
            reasons.append(f"Suspicious TLD ({tld})")
            break

    # Rule 5 — Suspicious words
    bad_words = [
        "free", "win", "prize", "lucky", "click",
        "verify", "secure", "login", "update",
        "pay", "bill", "bank", "account", "kyc",
        "crack", "hack", "cheat", "fake", "fraud"
    ]
    for word in bad_words:
        if word in domain:
            score += 15
            reasons.append(f"Suspicious word: '{word}'")
            break

    # Rule 6 — Random looking string (5+ consonants together)
    consonants = re.findall(r'[bcdfghjklmnpqrstvwxyz]{5,}', domain)
    if consonants:
        score += 20
        reasons.append("Random string pattern detected")

    return min(score, 100), reasons


# ─────────────────────────────────────────────────────
# Main Check Function — 5 Layers
# ─────────────────────────────────────────────────────

def check_domain(domain):
    domain = domain.lower().strip()
    print(f"\n  Checking '{domain}'...")

    # ── LAYER 1 — Local Blacklist ──────────────────
    if db.is_blocked(domain):
        db.log_query("192.168.0.110", domain, "A", blocked=True)
        print(f"""
  +==================================================+
  |  DANGER --- MALICIOUS DOMAIN                     |
  |  Domain  : {domain:38s}|
  |  Returns : 127.0.0.1 (Blocked)                  |
  |  Source  : Local Blacklist (Layer 1)             |
  |  Status  : BLOCKED by DNS Sinkhole               |
  +==================================================+
""")
        return

    # ── LAYER 2 — Official Site Verification ───────
    if domain in OFFICIAL_DOMAINS:
        real_ip = get_real_ip(domain)
        db.log_query("192.168.0.110", domain, "A", blocked=False)
        print(f"""
  +==================================================+
  |  SAFE --- VERIFIED OFFICIAL SITE                 |
  |  Domain  : {domain:38s}|
  |  Real IP : {real_ip:38s}|
  |  Source  : {OFFICIAL_DOMAINS[domain]:38s}|
  |  Status  : ALLOWED (Layer 2 Verified)            |
  +==================================================+
""")
        return

    # ── LAYER 3 — Keyword Detection ────────────────
    is_fake, reason = is_fake_official_site(domain)
    if is_fake:
        db.add_domain(
            domain,
            reason=f"Fake official site - {reason}",
            source="keyword-detection"
        )
        db.log_query("192.168.0.110", domain, "A", blocked=True)
        print(f"""
  +==================================================+
  |  DANGER --- FAKE GOVERNMENT / OFFICIAL SITE      |
  |  Domain  : {domain:38s}|
  |  Returns : 127.0.0.1 (Blocked)                  |
  |  Reason  : {str(reason)[:38]:38s}|
  |  Source  : Keyword Detection (Layer 3)           |
  |  Action  : Auto-added to blacklist!              |
  +==================================================+
""")
        return

    # ── LAYER 4 — ML Domain Scoring ────────────────
    score, reasons = ml_score(domain)
    if score >= 50:
        db.add_domain(
            domain,
            reason=f"ML Score {score}/100 - {', '.join(reasons)}",
            source="ml-detection"
        )
        db.log_query("192.168.0.110", domain, "A", blocked=True)
        reason_text = reasons[0] if reasons else "Pattern detected"
        print(f"""
  +==================================================+
  |  DANGER --- ML DETECTED SUSPICIOUS DOMAIN        |
  |  Domain   : {domain:37s}|
  |  ML Score : {score}/100  (50+ = suspicious)           |
  |  Reason   : {str(reason_text)[:37]:37s}|
  |  Returns  : 127.0.0.1 (Blocked)                 |
  |  Source   : ML Detection (Layer 4)               |
  |  Action   : Auto-added to blacklist!             |
  +==================================================+
""")
        return

    # ── LAYER 5 — VirusTotal API ───────────────────
    if VT_API_KEY:
        print(f"  Checking VirusTotal online database...")
        malicious, suspicious, total = check_virustotal(domain)

        if malicious > 0 or suspicious > 2:
            db.add_domain(
                domain,
                reason=f"VirusTotal: {malicious} malicious engines",
                source="virustotal-api"
            )
            db.log_query("192.168.0.110", domain, "A", blocked=True)
            print(f"""
  +==================================================+
  |  DANGER --- MALICIOUS DOMAIN (VirusTotal)        |
  |  Domain   : {domain:37s}|
  |  Returns  : 127.0.0.1 (Blocked)                 |
  |  VT Score : {malicious} malicious / {total} engines checked      |
  |  Source   : VirusTotal Live API (Layer 5)        |
  |  Action   : Auto-added to blacklist!             |
  +==================================================+
""")
            return

    # ── ALL LAYERS PASSED — DOMAIN IS SAFE ─────────
    real_ip = get_real_ip(domain)
    db.log_query("192.168.0.110", domain, "A", blocked=False)
    score_text = f"ML Score: {score}/100 (safe)"
    print(f"""
  +==================================================+
  |  SAFE --- LEGITIMATE DOMAIN                      |
  |  Domain   : {domain:37s}|
  |  Real IP  : {real_ip:37s}|
  |  ML Score : {score}/100 (below 50 = safe)             |
  |  Status   : ALLOWED - All 5 layers passed        |
  +==================================================+
""")


# ─────────────────────────────────────────────────────
# Run
# ─────────────────────────────────────────────────────

print("\n" + "="*52)
print("   DNS SINKHOLE --- Smart Domain Checker")
print("   5 Layer Protection System")
print("   by Aryan Sarode & Karan Deshmukh")
print("="*52)
print("\nLayers:")
print("  Layer 1 - Local Blacklist")
print("  Layer 2 - Official Site Verification")
print("  Layer 3 - Keyword Detection")
print("  Layer 4 - ML Domain Scoring")
print("  Layer 5 - VirusTotal API (if key added)")
print("\nType any domain to check  (or 'quit' to exit)")
print("="*52 + "\n")

while True:
    domain = input("Enter domain: ").strip().lower()
    if domain == "quit":
        print("Exiting...")
        break
    if not domain:
        continue
    check_domain(domain)
    print("  Refresh dashboard: http://127.0.0.1:5000\n")