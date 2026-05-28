# 🛡️ DNS Sinkhole — Smart Malicious Domain Blocker

> A 5-Layer DNS Sinkhole system that detects and blocks malicious domains, phishing sites, and cyber threats in real time — built with Python, Flask, and SQLite.

**By Aryan Sarode & Karan Deshmukh**

---

## 🚀 What is DNS Sinkhole?

A **DNS Sinkhole** intercepts DNS queries and redirects malicious domain requests to a safe IP (`127.0.0.1`), effectively blocking access to:
- Malware & C2 (Command & Control) servers
- Phishing & fake government/bank websites
- Suspicious domains detected by ML scoring
- Domains flagged by VirusTotal (70+ antivirus engines)

---

## 🧱 5-Layer Protection System

| Layer | Method | Description |
|-------|--------|-------------|
| **Layer 1** | Local Blacklist | SQLite database of known malicious domains |
| **Layer 2** | Official Whitelist | Verified list of legitimate govt/bank sites |
| **Layer 3** | Keyword Detection | Detects fake sites mimicking SBI, IRCTC, Aadhaar, MGL etc. |
| **Layer 4** | ML Domain Scoring | Scores domains 0–100 based on suspicious patterns |
| **Layer 5** | VirusTotal API | Live check against 70+ antivirus engines |

---

## ✨ Features

- 🔴 **Real-time DNS filtering** on UDP port 5353
- 🧠 **ML-based scoring** — hyphens, digits, TLD, length, keywords
- 🕵️ **Phishing detection** — catches fake SBI, HDFC, IRCTC, MGL sites
- 🌐 **VirusTotal API integration** for live threat intelligence
- 📊 **Flask Web Dashboard** — live stats, charts, blacklist management
- 📋 **Query logging** — full audit trail of all DNS queries
- 🔗 **Threat feed integration** — URLhaus, StevenBlack hosts
- 🚫 **DoH blocker** — prevents DNS-over-HTTPS bypass

---

## 📁 Project Structure

```
dns-sinkhole/
├── main.py           # Entry point — starts DNS server + dashboard
├── dns_server.py     # UDP DNS server (port 5353)
├── check.py          # Interactive 5-layer domain checker
├── database.py       # SQLite database handler (WAL mode)
├── dashboard.py      # Flask web dashboard
├── block_doh.py      # Blocks DNS-over-HTTPS servers
├── simulate.py       # Test DNS queries without network
├── addtest.py        # Manually add domains to blacklist
└── test.py           # UDP DNS query tester
```

---

## ⚙️ Installation & Setup

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/dns-sinkhole.git
cd dns-sinkhole
```

### 2. Install dependencies
```bash
pip install flask dnslib requests
```

### 3. Run the project
```bash
python main.py
```

This starts:
- **DNS Server** → `UDP 0.0.0.0:5353`
- **Dashboard** → `http://127.0.0.1:5000`

---

## 🧪 Testing

**Simulate DNS queries (no network needed):**
```bash
python simulate.py
```

**Check a specific domain (5-layer check):**
```bash
python check.py
# Enter domain: malware-host.com
```

**Add a domain to blacklist:**
```bash
python addtest.py
```

**Block DoH servers:**
```bash
python block_doh.py
```

---

## 📊 Dashboard Preview

The Flask dashboard (`http://127.0.0.1:5000`) provides:
- Live query statistics (total, blocked, allowed, block rate)
- Hourly query chart (last 24 hours)
- Top blocked domains
- Blacklist management (add/remove/search)
- Full query logs with timestamps
- Threat feed management

---

## 🔍 ML Scoring Rules (Layer 4)

| Rule | Condition | Score |
|------|-----------|-------|
| Too many hyphens | 3+ hyphens | +25 |
| Too many numbers | 4+ digits | +20 |
| Very long domain | 30+ characters | +20 |
| Suspicious TLD | `.xyz .tk .ru .pw .click` | +25 |
| Bad keywords | `free win prize hack kyc` | +15 |
| Random string | 5+ consonants in a row | +20 |

**Score ≥ 50 = BLOCKED automatically**

---

## 🏛️ Indian Govt & Bank Sites Protected

The system specifically protects against fake versions of:
- SBI, HDFC, ICICI Bank
- IRCTC, Aadhaar (UIDAI), Income Tax, GST
- Parivahan, DigiLocker, EPF India
- Mahanagar Gas (MGL), Passport Seva

---

## 🛠️ Tech Stack

- **Python 3** — Core language
- **dnslib** — DNS packet parsing
- **Flask** — Web dashboard
- **SQLite** — Database (WAL mode for concurrency)
- **VirusTotal API** — Threat intelligence
- **Chart.js** — Dashboard charts

---

## 👨‍💻 Authors

- **Aryan Sarode**
- **Karan Deshmukh**

---

## 📄 License

This project is for educational purposes. Free to use and modify.

---

> ⭐ If you found this useful, please star the repository!
