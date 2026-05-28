"""
DNS Sinkhole Simulator
Directly tests the database and logs queries
without needing UDP/network — works 100% on Windows
"""
from database import Database

db = Database()

def check_domain(domain):
    blocked = db.is_blocked(domain)
    db.log_query("192.168.0.110", domain, "A", blocked=blocked)
    if blocked:
        print(f"  {domain:35s} → 127.0.0.1   ❌ BLOCKED")
    else:
        print(f"  {domain:35s} → REAL IP     ✅ ALLOWED")

print("\n" + "="*55)
print("    DNS SINKHOLE TEST — Aryan & Karan")
print("="*55)

print("\n🔴 MALICIOUS domains (should be BLOCKED):")
check_domain("malware-host.com")
check_domain("phishing-site.net")
check_domain("c2-server.xyz")
check_domain("badactor.ru")
check_domain("trojan-download.tk")

print("\n🟢 REAL domains (should be ALLOWED):")
check_domain("google.com")
check_domain("godrej.com")
check_domain("youtube.com")
check_domain("github.com")
check_domain("amazon.com")

print("\n" + "="*55)
print("  Now refresh: http://127.0.0.1:5000")
print("="*55 + "\n")