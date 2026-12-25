"""Unit and integration tests for anomaly detection rules and detect_anomalies tool."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

from packettrace_mcp import server
from packettrace_mcp.config import Settings
from packettrace_mcp.engines.anomaly_rules import (
    detect_beaconing,
    detect_cleartext_credentials,
    detect_dns_tunneling,
    detect_http_error_spike,
    detect_port_scan,
)
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.tools.anomalies import detect_anomalies
from tests.fixtures.generate_pcaps import generate_all


def _resolve_wireshark_binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    if os.name == "nt":
        candidate = Path(r"C:\Program Files\Wireshark") / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
    pytest.fail(f"Required Wireshark CLI binary not found: {name}")


def _build_clean_benign_pcap(path: Path) -> None:
    """Create a clean, benign PCAP with normal DNS, HTTP 200 OK, and irregular TCP traffic."""
    packets: list[Packet] = []
    t = 1_700_005_000.0
    client_mac = "00:11:22:33:44:55"
    server_mac = "66:77:88:99:aa:bb"

    # 3 normal low-entropy DNS queries
    for idx, domain in enumerate(["www.example.com", "docs.python.org", "status.github.com"]):
        pkt = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src="192.168.10.20", dst="8.8.8.8")
            / UDP(sport=51000 + idx, dport=53)
            / DNS(id=0x2000 + idx, rd=1, qd=DNSQR(qname=domain, qtype="A"))
        )
        pkt.time = t
        packets.append(pkt)
        t += 1.3

    # 3 normal HTTP 200 OK exchanges (no Basic Auth, no 4xx/5xx spike)
    for idx in range(3):
        sport = 52000 + idx
        req = (
            f"GET /page_{idx} HTTP/1.1\r\n"
            "Host: www.example.com\r\n"
            "User-Agent: Mozilla/5.0\r\n\r\n"
        ).encode("ascii")
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHello"
        p_syn = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src="192.168.10.20", dst="93.184.216.34")
            / TCP(sport=sport, dport=80, flags="S", seq=100)
        )
        p_syn.time = t
        p_req = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src="192.168.10.20", dst="93.184.216.34")
            / TCP(sport=sport, dport=80, flags="PA", seq=101, ack=1)
            / Raw(load=req)
        )
        p_req.time = t + 0.05
        p_resp = (
            Ether(src=server_mac, dst=client_mac)
            / IP(src="93.184.216.34", dst="192.168.10.20")
            / TCP(sport=80, dport=sport, flags="PA", seq=1, ack=101 + len(req))
            / Raw(load=resp)
        )
        p_resp.time = t + 0.1
        packets.extend([p_syn, p_req, p_resp])
        t += 3.7 + idx * 4.9

    # 9 irregular TCP connections to port 443 (high CV -> NOT beaconing)
    irregular_gaps = [1.0, 14.5, 2.2, 29.0, 0.8, 19.3, 4.1, 35.6]
    for idx in range(9):
        pkt = (
            Ether(src=client_mac, dst=server_mac)
            / IP(src="192.168.10.20", dst="93.184.216.34")
            / TCP(sport=53000 + idx, dport=443, flags="S", seq=500 + idx)
        )
        pkt.time = t
        packets.append(pkt)
        if idx < len(irregular_gaps):
            t += irregular_gaps[idx]

    wrpcap(str(path), packets)


@pytest.fixture()
def anomaly_settings(tmp_path: Path) -> Settings:
    evidence_dir = tmp_path / "evidence"
    quarantine_dir = tmp_path / "quarantine"
    audit_log = tmp_path / "audit_log.jsonl"
    generate_all(evidence_dir)
    _build_clean_benign_pcap(evidence_dir / "benign_normal.pcap")

    return Settings(
        evidence_dir=evidence_dir,
        quarantine_dir=quarantine_dir,
        audit_log=audit_log,
        tshark_path=_resolve_wireshark_binary("tshark"),
        capinfos_path=_resolve_wireshark_binary("capinfos"),
        redact_default=True,
        redact_private_ips=False,
    )


# ---------------------------------------------------------------------------
# Pure-Python Unit Tests for All 5 Detectors
# ---------------------------------------------------------------------------


def test_pure_python_all_five_detectors() -> None:
    # 1. Port scan
    syn_recs = [(i + 1, "192.168.1.50", "10.0.0.10", 100 + i) for i in range(16)]
    scan_findings = detect_port_scan(syn_recs, threshold=15)
    assert len(scan_findings) == 1
    assert scan_findings[0].rule_id == "PORT_SCAN_SYN"
    assert len(scan_findings[0].evidence_frames) == 16

    # 2. DNS tunneling
    dns_recs = [
        (i + 1, "10.0.0.88", f"a1b2c3d4e5f6g7h8i9j{i:02d}k.exfil.example.test")
        for i in range(12)
    ]
    dns_findings = detect_dns_tunneling(
        dns_recs,
        entropy_threshold=3.5,
        min_suspicious_queries=10,
    )
    assert len(dns_findings) == 1
    assert dns_findings[0].rule_id == "DNS_TUNNELING"
    assert len(dns_findings[0].evidence_frames) == 12

    # 3. Cleartext credentials (HTTP Basic, FTP PASS, SMTP AUTH LOGIN)
    cred_recs = [
        (10, "192.168.1.50", "10.0.0.10", "HTTP", "Authorization: Basic"),
        (20, "192.168.1.50", "10.0.0.21", "FTP", "FTP USER"),
        (22, "192.168.1.50", "10.0.0.21", "FTP", "FTP PASS"),
        (30, "192.168.1.50", "10.0.0.25", "SMTP", "SMTP AUTH LOGIN"),
    ]
    cred_findings = detect_cleartext_credentials(cred_recs)
    assert len(cred_findings) == 3
    assert {f.entities["protocol"] for f in cred_findings} == {"HTTP", "FTP", "SMTP"}
    assert all(f.rule_id == "CLEARTEXT_CREDENTIALS" for f in cred_findings)

    # 4. HTTP error spike
    http_errs = [(50 + i, "192.168.1.50", "10.0.0.10", 404 if i < 8 else 500) for i in range(11)]
    err_findings = detect_http_error_spike(http_errs, threshold=10)
    assert len(err_findings) == 1
    assert err_findings[0].rule_id == "HTTP_ERROR_SPIKE"
    assert err_findings[0].entities["status_codes"] == {"404": 8, "500": 3}

    # 5. Beaconing (periodic vs irregular)
    periodic = [
        (100 + i, 1700000000.0 + i * 5.0, "10.0.0.88", "198.51.100.77", 443)
        for i in range(9)
    ]
    beacon_findings = detect_beaconing(periodic)
    assert len(beacon_findings) == 1
    assert beacon_findings[0].rule_id == "BEACONING_PERIODIC"
    assert beacon_findings[0].entities["coefficient_of_variation"] == 0.0

    irregular = [
        (200 + i, ts, "10.0.0.88", "198.51.100.77", 443)
        for i, ts in enumerate([10.0, 11.0, 25.0, 26.5, 60.0, 62.0, 95.0, 96.0, 150.0])
    ]
    assert detect_beaconing(irregular) == []


# ---------------------------------------------------------------------------
# Integration Tests Across All 3 Fixtures + Clean Benign PCAP
# ---------------------------------------------------------------------------


def test_detect_anomalies_on_attack_scan_http(anomaly_settings: Settings) -> None:
    pcap_path = anomaly_settings.resolved_evidence_dir() / "attack_scan_http.pcap"
    expected_sha = compute_sha256(pcap_path)

    res = detect_anomalies("attack_scan_http.pcap", settings=anomaly_settings)
    assert res["ok"] is True
    assert res["tool"] == "detect_anomalies"
    assert res["evidence_file"] == "attack_scan_http.pcap"
    assert res["evidence_sha256"] == expected_sha

    findings = res["data"]["findings"]
    by_rule = {f["rule_id"]: f for f in findings}
    assert set(by_rule.keys()) == {
        "PORT_SCAN_SYN",
        "CLEARTEXT_CREDENTIALS",
        "HTTP_ERROR_SPIKE",
    }

    assert len(by_rule["PORT_SCAN_SYN"]["evidence_frames"]) >= 20
    assert by_rule["CLEARTEXT_CREDENTIALS"]["evidence_frames"] == [24]
    assert len(by_rule["HTTP_ERROR_SPIKE"]["evidence_frames"]) == 12
    assert by_rule["HTTP_ERROR_SPIKE"]["entities"]["status_codes"] == {"404": 8, "500": 4}
    # Ensure raw cleartext password is never leaked in findings
    assert "YWRtaW46U3VwZXJTZWNyZXQxMjM=" not in str(findings)


def test_detect_anomalies_on_dns_tunnel(anomaly_settings: Settings) -> None:
    res = detect_anomalies("dns_tunnel.pcap", settings=anomaly_settings)
    assert res["ok"] is True

    findings = res["data"]["findings"]
    by_rule = {f["rule_id"]: f for f in findings}
    assert set(by_rule.keys()) == {"DNS_TUNNELING", "BEACONING_PERIODIC"}

    dns_f = by_rule["DNS_TUNNELING"]
    assert dns_f["entities"]["base_domain"] == "exfil.evil-example.test"
    assert dns_f["entities"]["unique_suspicious_subdomains"] == 20
    assert len(dns_f["evidence_frames"]) == 20

    beacon_f = by_rule["BEACONING_PERIODIC"]
    assert beacon_f["entities"]["dst_ip"] == "198.51.100.77"
    assert beacon_f["entities"]["dst_port"] == 443
    assert beacon_f["entities"]["connection_count"] == 10
    assert abs(beacon_f["entities"]["mean_interval_sec"] - 5.0) < 1e-4
    assert len(beacon_f["evidence_frames"]) == 10


def test_detect_anomalies_on_phishing_smtp_and_benign_pcap_zero_false_positives(
    anomaly_settings: Settings,
) -> None:
    smtp_res = detect_anomalies("phishing_smtp.pcap", settings=anomaly_settings)
    assert smtp_res["ok"] is True
    assert smtp_res["data"]["findings"] == []

    benign_res = detect_anomalies("benign_normal.pcap", settings=anomaly_settings)
    assert benign_res["ok"] is True
    assert benign_res["data"]["findings"] == []


def test_server_registered_detect_anomalies_and_audit(
    anomaly_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PACKETTRACE_EVIDENCE_DIR", str(anomaly_settings.evidence_dir))
    monkeypatch.setenv("PACKETTRACE_QUARANTINE_DIR", str(anomaly_settings.quarantine_dir))
    monkeypatch.setenv("PACKETTRACE_AUDIT_LOG", str(anomaly_settings.audit_log))
    monkeypatch.setenv("PACKETTRACE_TSHARK_PATH", anomaly_settings.tshark_path)
    monkeypatch.setenv("PACKETTRACE_CAPINFOS_PATH", anomaly_settings.capinfos_path)

    res = server.detect_anomalies("attack_scan_http.pcap")
    assert res["ok"] is True
    assert len(res["data"]["findings"]) == 3

    audit = ForensicAuditLogger(anomaly_settings.resolved_audit_log())
    sha = compute_sha256(anomaly_settings.resolved_evidence_dir() / "attack_scan_http.pcap")
    entries = audit.read_for_sha256(sha)
    assert any(e["tool"] == "detect_anomalies" and e["status"] == "ok" for e in entries)
