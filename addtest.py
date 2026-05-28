# Create addtest.py in your folder
from database import Database

db = Database()

domain = input("Enter domain to add: ")
db.add_domain(domain, reason="examiner-test", source="manual")
print(f"✅ '{domain}' added to blacklist!")

# Now test it immediately
blocked = db.is_blocked(domain)
db.log_query("192.168.0.110", domain, "A", blocked=True)
print(f"Testing '{domain}' → BLOCKED ❌" if blocked else f"NOT blocked")
print("\nRefresh dashboard to see it!")