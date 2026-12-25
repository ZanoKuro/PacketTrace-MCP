"""Generate synthetic DFIR .pcap test fixtures using Scapy."""

from __future__ import annotations

import argparse
import base64
import hashlib
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

CLIENT_MAC = "00:11:22:33:44:55"
SERVER_MAC = "66:77:88:99:aa:bb"


def build_attack_scan_http() -> list[Packet]:
    """Build PCAP with 20-port SYN scan, HTTP Basic Auth cleartext, and 12 HTTP 404/500 errors."""
    packets: list[Packet] = []
    t = 1_700_000_000.0

    # 1. SYN scan across 20 distinct ports (192.168.1.50 -> 10.0.0.10)
    for idx, port in enumerate(range(20, 40)):
        pkt = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src="192.168.1.50", dst="10.0.0.10")
            / TCP(sport=40000 + idx, dport=port, flags="S", seq=1000 + idx)
        )
        pkt.time = t
        packets.append(pkt)
        t += 0.05

    # 2. HTTP Basic Auth cleartext session (complete TCP handshake + HTTP request/response)
    creds = base64.b64encode(b"admin:SuperSecret123").decode("ascii")
    http_req = (
        f"GET /admin/login HTTP/1.1\r\n"
        f"Host: intranet.corp.local\r\n"
        f"User-Agent: curl/8.5.0\r\n"
        f"Authorization: Basic {creds}\r\n\r\n"
    ).encode("ascii")
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 2\r\n\r\nOK"
    )
    for is_client, flags, sport, dport, seq, ack, payload in [
        (True, "S", 51000, 80, 100, 0, b""),
        (False, "SA", 80, 51000, 200, 101, b""),
        (True, "A", 51000, 80, 101, 201, b""),
        (True, "PA", 51000, 80, 101, 201, http_req),
        (False, "PA", 80, 51000, 201, 101 + len(http_req), http_resp),
        (True, "FA", 51000, 80, 101 + len(http_req), 201 + len(http_resp), b""),
        (False, "FA", 80, 51000, 201 + len(http_resp), 102 + len(http_req), b""),
        (True, "A", 51000, 80, 102 + len(http_req), 202 + len(http_resp), b""),
    ]:
        src_mac = CLIENT_MAC if is_client else SERVER_MAC
        dst_mac = SERVER_MAC if is_client else CLIENT_MAC
        src_ip = "192.168.1.50" if is_client else "10.0.0.10"
        dst_ip = "10.0.0.10" if is_client else "192.168.1.50"
        pkt = (
            Ether(src=src_mac, dst=dst_mac)
            / IP(src=src_ip, dst=dst_ip)
            / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        pkt.time = t
        packets.append(pkt)
        t += 0.1

    # 3. HTTP 404/500 error spike (12 error responses: 8 x 404, 4 x 500)
    for i in range(12):
        sport = 52000 + i
        req = f"GET /secret_{i} HTTP/1.1\r\nHost: intranet.corp.local\r\n\r\n".encode("ascii")
        if i < 8:
            resp = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found"
        else:
            resp = (
                b"HTTP/1.1 500 Internal Server Error\r\n"
                b"Content-Length: 12\r\n\r\nServer Error"
            )
        p1 = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src="192.168.1.50", dst="10.0.0.10")
            / TCP(sport=sport, dport=80, flags="PA", seq=1, ack=1)
            / Raw(load=req)
        )
        p1.time = t
        p2 = (
            Ether(src=SERVER_MAC, dst=CLIENT_MAC)
            / IP(src="10.0.0.10", dst="192.168.1.50")
            / TCP(sport=80, dport=sport, flags="PA", seq=1, ack=1 + len(req))
            / Raw(load=resp)
        )
        p2.time = t + 0.02
        packets.extend([p1, p2])
        t += 0.2

    return packets


def build_phishing_smtp() -> list[Packet]:
    """Build PCAP containing a complete SMTP phishing session with MIME attachment invoice.txt."""
    packets: list[Packet] = []
    t = 1_700_001_000.0
    client_ip = "203.0.113.45"
    server_ip = "10.0.0.25"
    client_port = 45000
    server_port = 25

    c_seq, s_seq = 1000, 2000

    # TCP 3-way handshake
    for is_client, flags, seq, ack in [
        (True, "S", c_seq, 0),
        (False, "SA", s_seq, c_seq + 1),
        (True, "A", c_seq + 1, s_seq + 1),
    ]:
        pkt = (
            Ether(
                src=CLIENT_MAC if is_client else SERVER_MAC,
                dst=SERVER_MAC if is_client else CLIENT_MAC,
            )
            / IP(
                src=client_ip if is_client else server_ip,
                dst=server_ip if is_client else client_ip,
            )
            / TCP(
                sport=client_port if is_client else server_port,
                dport=server_port if is_client else client_port,
                flags=flags,
                seq=seq,
                ack=ack,
            )
        )
        pkt.time = t
        packets.append(pkt)
        t += 0.05

    c_seq += 1
    s_seq += 1

    mime_body = (
        "From: billing@fake-invoice.test\r\n"
        "To: finance@victim.local\r\n"
        "Subject: Urgent Overdue Invoice #8821\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="BOUNDARY123"\r\n\r\n'
        "--BOUNDARY123\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "Please review the attached invoice immediately.\r\n"
        "--BOUNDARY123\r\n"
        'Content-Type: text/plain; name="invoice.txt"\r\n'
        'Content-Disposition: attachment; filename="invoice.txt"\r\n\r\n'
        "SYNTHETIC_PHISHING_ATTACHMENT_CONTENT_SAFE_FOR_TEST\r\n"
        "--BOUNDARY123--\r\n.\r\n"
    ).encode("ascii")

    exchanges = [
        ("S", b"220 mail.victim.local ESMTP\r\n"),
        ("C", b"EHLO attacker.test\r\n"),
        ("S", b"250-mail.victim.local\r\n250 OK\r\n"),
        ("C", b"MAIL FROM:<billing@fake-invoice.test>\r\n"),
        ("S", b"250 OK\r\n"),
        ("C", b"RCPT TO:<finance@victim.local>\r\n"),
        ("S", b"250 OK\r\n"),
        ("C", b"DATA\r\n"),
        ("S", b"354 End data with <CR><LF>.<CR><LF>\r\n"),
        ("C", mime_body),
        ("S", b"250 Queued\r\n"),
        ("C", b"QUIT\r\n"),
        ("S", b"221 Bye\r\n"),
    ]

    for role, payload in exchanges:
        is_client = role == "C"
        seq = c_seq if is_client else s_seq
        ack = s_seq if is_client else c_seq
        pkt = (
            Ether(
                src=CLIENT_MAC if is_client else SERVER_MAC,
                dst=SERVER_MAC if is_client else CLIENT_MAC,
            )
            / IP(
                src=client_ip if is_client else server_ip,
                dst=server_ip if is_client else client_ip,
            )
            / TCP(
                sport=client_port if is_client else server_port,
                dport=server_port if is_client else client_port,
                flags="PA",
                seq=seq,
                ack=ack,
            )
            / Raw(load=payload)
        )
        pkt.time = t
        packets.append(pkt)
        if is_client:
            c_seq += len(payload)
        else:
            s_seq += len(payload)
        t += 0.25

    # Clean TCP teardown
    for is_client, flags, seq, ack in [
        (True, "FA", c_seq, s_seq),
        (False, "FA", s_seq, c_seq + 1),
        (True, "A", c_seq + 1, s_seq + 1),
    ]:
        pkt = (
            Ether(
                src=CLIENT_MAC if is_client else SERVER_MAC,
                dst=SERVER_MAC if is_client else CLIENT_MAC,
            )
            / IP(
                src=client_ip if is_client else server_ip,
                dst=server_ip if is_client else client_ip,
            )
            / TCP(
                sport=client_port if is_client else server_port,
                dport=server_port if is_client else client_port,
                flags=flags,
                seq=seq,
                ack=ack,
            )
        )
        pkt.time = t
        packets.append(pkt)
        t += 0.05

    return packets


def build_dns_tunnel_and_beacon() -> list[Packet]:
    """Build PCAP with 20 high-entropy DNS TXT/A queries and 10 periodic 5.0s C2 TCP beacons."""
    packets: list[Packet] = []
    t = 1_700_002_000.0

    # 1. 20 high-entropy DNS TXT/A queries with base32/hex subdomains (>= 20 chars)
    for i in range(20):
        digest = hashlib.sha256(f"packettrace-dns-exfil-chunk-{i:02d}".encode()).digest()
        if i % 2 == 0:
            # 32-char RFC 4648 lowercase base32 label (entropy > 4.0)
            label = base64.b32encode(digest).decode("ascii").lower().rstrip("=")[:32]
            qtype = "TXT"
        else:
            # 48-char lowercase hex label (<= 63 DNS max, entropy > 3.7)
            label = digest.hex()[:48]
            qtype = "A"
        qname = f"{label}.exfil.evil-example.test"
        pkt = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src="10.0.0.88", dst="8.8.8.8")
            / UDP(sport=53000 + i, dport=53)
            / DNS(id=0x1000 + i, rd=1, qd=DNSQR(qname=qname, qtype=qtype))
        )
        pkt.time = t
        packets.append(pkt)
        t += 0.5

    # 2. 10 periodic C2 TCP beacons spaced exactly 5.0 seconds apart
    beacon_t = t + 5.0
    for i in range(10):
        pkt = (
            Ether(src=CLIENT_MAC, dst=SERVER_MAC)
            / IP(src="10.0.0.88", dst="198.51.100.77")
            / TCP(sport=55000 + i, dport=443, flags="S", seq=5000 + i)
        )
        pkt.time = beacon_t
        packets.append(pkt)
        beacon_t += 5.0

    return packets


def generate_all(out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs = [
        (out_dir / "attack_scan_http.pcap", build_attack_scan_http()),
        (out_dir / "phishing_smtp.pcap", build_phishing_smtp()),
        (out_dir / "dns_tunnel.pcap", build_dns_tunnel_and_beacon()),
    ]
    written: list[Path] = []
    for path, pkts in outputs:
        wrpcap(str(path), pkts)
        written.append(path)
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic DFIR PCAP fixtures.")
    parser.add_argument("--out", type=Path, default=Path("./evidence"))
    args = parser.parse_args()
    for path in generate_all(args.out):
        print(f"Generated {path} ({path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
