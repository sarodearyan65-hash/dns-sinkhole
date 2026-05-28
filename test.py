import socket, struct

def query(domain, server="127.0.0.1", port=5353):
    ID = b'\xAB\xCD'
    flags = b'\x01\x00'
    header = ID + flags + b'\x00\x01\x00\x00\x00\x00\x00\x00'
    q = b''
    for p in domain.split('.'):
        q += bytes([len(p)]) + p.encode()
    q += b'\x00\x00\x01\x00\x01'
    pkt = header + q
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(pkt, (server, port))
        r, _ = s.recvfrom(512)
        # find answer IP
        pos = 12
        while r[pos] != 0:
            pos += r[pos] + 1
        pos += 5  # null + type + class
        pos += 2 + 2 + 2 + 4  # name ptr + type + class + ttl
        rdlen = struct.unpack('!H', r[pos:pos+2])[0]
        pos += 2
        if rdlen == 4:
            ip = '.'.join(str(b) for b in r[pos:pos+4])
            status = "❌ BLOCKED" if ip == "127.0.0.1" else "✅ ALLOWED"
            print(f"  {domain:30s} → {ip:16s} {status}")
        else:
            print(f"  {domain:30s} → got response (rdlen={rdlen})")
    except socket.timeout:
        print(f"  {domain:30s} → ⚠️  TIMEOUT")
    except Exception as e:
        print(f"  {domain:30s} → ERROR: {e}")
    finally:
        s.close()

print("\n" + "="*55)
print("    DNS SINKHOLE TEST — Aryan & Karan")
print("="*55)
print("\n🔴 MALICIOUS domains (should be BLOCKED):")
query("malware-host.com")
query("phishing-site.net")
query("c2-server.xyz")
query("badactor.ru")

print("\n🟢 REAL domains (should be ALLOWED):")
query("google.com")
query("godrej.com")
query("youtube.com")
print("\n" + "="*55)