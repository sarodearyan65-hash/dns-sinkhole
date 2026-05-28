import socket

def test_dns(domain):
    import struct

    # Build a simple DNS query
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)

    # Simple DNS query packet for domain
    query = bytearray([
        0x00, 0x01,  # ID
        0x01, 0x00,  # Flags
        0x00, 0x01,  # Questions
        0x00, 0x00,  # Answers
        0x00, 0x00,  # Authority
        0x00, 0x00,  # Additional
    ])

    # Encode domain
    for part in domain.split("."):
        query.append(len(part))
        query.extend(part.encode())
    query.extend([0x00, 0x00, 0x01, 0x00, 0x01])

    try:
        sock.sendto(bytes(query), ("127.0.0.1", 5353))
        response, _ = sock.recvfrom(512)
        print(f"✅ {domain} → Server responded! DNS is working.")
    except socket.timeout:
        print(f"❌ {domain} → No response. DNS server not reachable.")
    finally:
        sock.close()

test_dns("google.com")
test_dns("malware-host.com")