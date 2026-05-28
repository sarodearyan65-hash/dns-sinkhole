from database import Database

db = Database()

doh_servers = [
    ("dns.google",              "Google DoH server"),
    ("dns.cloudflare.com",      "Cloudflare DoH server"),
    ("cloudflare-dns.com",      "Cloudflare DoH server"),
    ("doh.opendns.com",         "OpenDNS DoH server"),
    ("doh.cleanbrowsing.org",   "CleanBrowsing DoH"),
    ("doh.dns.sb",              "DNS.SB DoH server"),
    ("dns.quad9.net",           "Quad9 DoH server"),
    ("doh.xfinity.com",         "Xfinity DoH server"),
]

print("\nBlocking DoH servers...")
print("="*45)
for domain, reason in doh_servers:
    added = db.add_domain(domain, reason=reason, source="doh-blocker")
    if added:
        print(f"  Blocked -> {domain}")
    else:
        print(f"  Already blocked -> {domain}")
print("="*45)
print("DoH bypass now blocked!")
print("Refresh dashboard to see them in blacklist.")