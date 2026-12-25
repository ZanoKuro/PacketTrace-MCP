"""Integration tests for investigation MCP tools (follow_stream and extract_iocs)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from packettrace_mcp import server
from packettrace_mcp.config import Settings
from packettrace_mcp.engines.ioc_extractor import (
    extract_iocs_from_tsv,
    is_private_ip,
    longest_label_entropy,
)
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.tools.investigation import extract_iocs, follow_stream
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


@pytest.fixture()
def investigation_settings(tmp_path: Path) -> Settings:
    evidence_dir = tmp_path / "evidence"
    quarantine_dir = tmp_path / "quarantine"
    audit_log = tmp_path / "audit_log.jsonl"
    generate_all(evidence_dir)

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
# Pure-Python IoC Extractor Unit Checks
# ---------------------------------------------------------------------------


def test_ioc_extractor_helpers_and_tls_sni_parsing() -> None:
    assert is_private_ip("10.0.0.10") is True
    assert is_private_ip("192.168.1.50") is True
    assert is_private_ip("8.8.8.8") is False
    assert is_private_ip("203.0.113.45") is False
    assert is_private_ip("198.51.100.77") is False
    assert longest_label_entropy("a1b2c3d4e5f6g7h8i9j0k1l2.exfil.evil-example.test") > 3.5

    synthetic_tsv = (
        "frame.number\tip.src\tip.dst\tipv6.src\tipv6.dst\tdns.qry.name\tdns.qry.type\t"
        "http.host\thttp.request.method\thttp.request.uri\thttp.user_agent\t"
        "tls.handshake.extensions_server_name\timf.from\timf.to\timf.subject\t"
        "smtp.req.command\tsmtp.req.parameter\n"
        "7\t10.0.0.88\t198.51.100.77\t\t\t\t\t\t\t\t\tc2.evil-example.test\t\t\t\t\t\n"
    )
    data, truncated = extract_iocs_from_tsv(synthetic_tsv, include_private_ips=True)
    assert truncated is False
    assert [item.value for item in data.tls_sni] == ["c2.evil-example.test"]
    assert data.tls_sni[0].sample_frames == [7]
    assert [item.value for item in data.external_ips] == ["198.51.100.77"]
    assert [item.value for item in data.private_ips] == ["10.0.0.88"]


# ---------------------------------------------------------------------------
# Tool 4: follow_stream across all 3 PCAP fixtures
# ---------------------------------------------------------------------------


def test_follow_stream_redacts_basic_auth_on_attack_scan_http(
    investigation_settings: Settings,
) -> None:
    pcap_path = investigation_settings.resolved_evidence_dir() / "attack_scan_http.pcap"
    expected_sha = compute_sha256(pcap_path)

    # TCP stream 20 is the HTTP Basic Auth session
    redacted_res = follow_stream(
        "attack_scan_http.pcap",
        protocol="tcp",
        stream_id=20,
        redact_sensitive=True,
        settings=investigation_settings,
    )
    assert redacted_res["ok"] is True
    assert redacted_res["tool"] == "follow_stream"
    assert redacted_res["evidence_file"] == "attack_scan_http.pcap"
    assert redacted_res["evidence_sha256"] == expected_sha
    assert redacted_res["redacted"] is True
    assert redacted_res["truncated"] is False

    data = redacted_res["data"]
    assert data["protocol"] == "tcp"
    assert data["stream_id"] == 20
    assert data["client_endpoint"] == "192.168.1.50:51000"
    assert data["server_endpoint"] == "10.0.0.10:80"
    assert "GET /admin/login HTTP/1.1" in data["content"]
    assert "Authorization: Basic [REDACTED_AUTH]" in data["content"]
    assert "YWRtaW46U3VwZXJTZWNyZXQxMjM=" not in data["content"]

    # Explicit redact_sensitive=False reveals original Basic Auth payload
    raw_res = follow_stream(
        "attack_scan_http.pcap",
        protocol="tcp",
        stream_id=20,
        redact_sensitive=False,
        settings=investigation_settings,
    )
    assert raw_res["ok"] is True
    assert raw_res["redacted"] is False
    assert "Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=" in raw_res["data"]["content"]


def test_follow_stream_smtp_and_truncation_on_phishing_smtp(
    investigation_settings: Settings,
) -> None:
    res = follow_stream(
        "phishing_smtp.pcap",
        protocol="smtp",
        stream_id=0,
        max_bytes=4096,
        settings=investigation_settings,
    )
    assert res["ok"] is True
    assert res["data"]["protocol"] == "smtp"
    assert res["data"]["client_endpoint"] == "203.0.113.45:45000"
    assert res["data"]["server_endpoint"] == "10.0.0.25:25"
    assert "EHLO attacker.test" in res["data"]["content"]
    assert 'filename="invoice.txt"' in res["data"]["content"]
    assert res["truncated"] is False

    # Enforce max_bytes truncation cap (256 bytes minimum)
    clipped = follow_stream(
        "phishing_smtp.pcap",
        protocol="smtp",
        stream_id=0,
        max_bytes=256,
        settings=investigation_settings,
    )
    assert clipped["ok"] is True
    assert clipped["truncated"] is True
    assert clipped["data"]["byte_length"] <= 256


def test_follow_stream_udp_on_dns_tunnel_and_error_cases(
    investigation_settings: Settings,
) -> None:
    udp_res = follow_stream(
        "dns_tunnel.pcap",
        protocol="udp",
        stream_id=0,
        settings=investigation_settings,
    )
    assert udp_res["ok"] is True
    assert udp_res["data"]["protocol"] == "udp"
    assert udp_res["data"]["server_endpoint"] == "8.8.8.8:53"
    assert "exfil" in udp_res["data"]["content"]

    # Nonexistent stream returns NOT_FOUND
    missing = follow_stream(
        "dns_tunnel.pcap",
        protocol="tcp",
        stream_id=999,
        settings=investigation_settings,
    )
    assert missing["ok"] is False
    assert missing["error"]["code"] == "NOT_FOUND"

    # Out-of-bounds max_bytes returns INVALID_FILTER
    bad_cap = follow_stream(
        "dns_tunnel.pcap",
        protocol="udp",
        stream_id=0,
        max_bytes=64,
        settings=investigation_settings,
    )
    assert bad_cap["ok"] is False
    assert bad_cap["error"]["code"] == "INVALID_FILTER"


# ---------------------------------------------------------------------------
# Tool 5: extract_iocs across all 3 PCAP fixtures
# ---------------------------------------------------------------------------


def test_extract_iocs_on_attack_scan_http(investigation_settings: Settings) -> None:
    pcap_path = investigation_settings.resolved_evidence_dir() / "attack_scan_http.pcap"
    expected_sha = compute_sha256(pcap_path)

    # Default include_private_ips=False omits private IPs
    res_no_priv = extract_iocs("attack_scan_http.pcap", settings=investigation_settings)
    assert res_no_priv["ok"] is True
    assert res_no_priv["evidence_sha256"] == expected_sha
    assert res_no_priv["data"]["private_ips"] == []
    assert res_no_priv["data"]["external_ips"] == []

    # include_private_ips=True extracts both internal IPs with sample frames
    res = extract_iocs(
        "attack_scan_http.pcap",
        include_private_ips=True,
        settings=investigation_settings,
    )
    assert res["ok"] is True
    data = res["data"]
    priv_ips = {item["value"] for item in data["private_ips"]}
    assert priv_ips == {"192.168.1.50", "10.0.0.10"}
    assert all(len(item["sample_frames"]) > 0 for item in data["private_ips"])

    hosts = {item["host"]: item for item in data["http_hosts"]}
    assert "intranet.corp.local" in hosts
    assert hosts["intranet.corp.local"]["count"] == 13

    uris = {(item["uri"], item["method"]) for item in data["http_uris"]}
    assert ("/admin/login", "GET") in uris
    assert ("/secret_0", "GET") in uris

    uas = {item["value"] for item in data["user_agents"]}
    assert "curl/8.5.0" in uas


def test_extract_iocs_on_phishing_smtp(investigation_settings: Settings) -> None:
    res = extract_iocs(
        "phishing_smtp.pcap",
        include_private_ips=True,
        settings=investigation_settings,
    )
    assert res["ok"] is True
    data = res["data"]

    ext_ips = {item["value"] for item in data["external_ips"]}
    priv_ips = {item["value"] for item in data["private_ips"]}
    assert "203.0.113.45" in ext_ips
    assert "10.0.0.25" in priv_ips

    assert len(data["smtp_entities"]) == 1
    entity = data["smtp_entities"][0]
    assert entity["sender"] == "billing@fake-invoice.test"
    assert entity["recipient"] == "finance@victim.local"
    assert entity["subject"] == "Urgent Overdue Invoice #8821"
    assert entity["frame"] >= 1


def test_extract_iocs_on_dns_tunnel_and_truncation_cap(
    investigation_settings: Settings,
) -> None:
    res = extract_iocs(
        "dns_tunnel.pcap",
        include_private_ips=True,
        settings=investigation_settings,
    )
    assert res["ok"] is True
    assert res["truncated"] is False
    data = res["data"]

    ext_ips = {item["value"] for item in data["external_ips"]}
    assert {"8.8.8.8", "198.51.100.77"} <= ext_ips
    priv_ips = {item["value"] for item in data["private_ips"]}
    assert "10.0.0.88" in priv_ips

    dns_items = data["dns_queries"]
    assert len(dns_items) == 20
    qtypes = {item["qtype"] for item in dns_items}
    assert {"TXT", "A"} <= qtypes
    assert all(item["domain"].endswith(".exfil.evil-example.test") for item in dns_items)
    assert all(item["max_label_entropy"] >= 3.5 for item in dns_items)
    assert all(len(item["sample_frames"]) == 1 for item in dns_items)

    # max_items_per_category cap triggers truncated=True
    capped = extract_iocs(
        "dns_tunnel.pcap",
        max_items_per_category=5,
        settings=investigation_settings,
    )
    assert capped["ok"] is True
    assert capped["truncated"] is True
    assert len(capped["data"]["dns_queries"]) == 5


def test_server_registered_investigation_tools_and_audit(
    investigation_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PACKETTRACE_EVIDENCE_DIR", str(investigation_settings.evidence_dir))
    monkeypatch.setenv("PACKETTRACE_QUARANTINE_DIR", str(investigation_settings.quarantine_dir))
    monkeypatch.setenv("PACKETTRACE_AUDIT_LOG", str(investigation_settings.audit_log))
    monkeypatch.setenv("PACKETTRACE_TSHARK_PATH", investigation_settings.tshark_path)
    monkeypatch.setenv("PACKETTRACE_CAPINFOS_PATH", investigation_settings.capinfos_path)

    stream_res = server.follow_stream("attack_scan_http.pcap", protocol="tcp", stream_id=20)
    assert stream_res["ok"] is True
    assert "YWRtaW46U3VwZXJTZWNyZXQxMjM=" not in stream_res["data"]["content"]

    ioc_res = server.extract_iocs("dns_tunnel.pcap")
    assert ioc_res["ok"] is True
    assert len(ioc_res["data"]["dns_queries"]) == 20

    audit = ForensicAuditLogger(investigation_settings.resolved_audit_log())
    dns_sha = compute_sha256(investigation_settings.resolved_evidence_dir() / "dns_tunnel.pcap")
    entries = audit.read_for_sha256(dns_sha)
    assert any(e["tool"] == "extract_iocs" and e["status"] == "ok" for e in entries)
