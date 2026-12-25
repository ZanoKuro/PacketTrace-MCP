"""Integration tests for triage MCP tools (pcap_overview and search_packets)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from packettrace_mcp import server
from packettrace_mcp.config import Settings
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.tools.triage import pcap_overview, search_packets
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
def triage_env(tmp_path: Path) -> tuple[Settings, Path]:
    evidence_dir = tmp_path / "evidence"
    quarantine_dir = tmp_path / "quarantine"
    audit_log = tmp_path / "audit_log.jsonl"
    generate_all(evidence_dir)

    settings = Settings(
        evidence_dir=evidence_dir,
        quarantine_dir=quarantine_dir,
        audit_log=audit_log,
        tshark_path=_resolve_wireshark_binary("tshark"),
        capinfos_path=_resolve_wireshark_binary("capinfos"),
        redact_default=True,
        redact_private_ips=False,
    )
    return settings, evidence_dir / "attack_scan_http.pcap"


def test_pcap_overview_on_attack_scan_http(triage_env: tuple[Settings, Path]) -> None:
    settings, pcap_path = triage_env
    expected_sha = compute_sha256(pcap_path)

    res = pcap_overview("attack_scan_http.pcap", top_n=10, settings=settings)

    assert res["ok"] is True
    assert res["tool"] == "pcap_overview"
    assert res["evidence_file"] == "attack_scan_http.pcap"
    assert res["evidence_sha256"] == expected_sha
    assert res["truncated"] is False
    assert res["redacted"] is True

    data = res["data"]
    assert data["packet_count"] == 52
    assert data["duration_seconds"] is not None
    assert data["duration_seconds"] > 3.5
    assert data["first_packet_utc"].endswith("Z")
    assert data["last_packet_utc"].endswith("Z")

    proto_map = {p["protocol"]: p for p in data["protocols"]}
    # Wireshark 4.6+ emits a root "frame" entry; Wireshark 4.4 and earlier start at "eth".
    if "frame" in proto_map:
        assert proto_map["frame"]["frames"] == 52
    assert proto_map["eth"]["frames"] == 52
    assert proto_map["ip"]["frames"] == 52
    assert proto_map["tcp"]["frames"] == 52
    assert proto_map["http"]["frames"] == 26

    talker_ips = {t["ip"] for t in data["top_talkers"]}
    assert {"192.168.1.50", "10.0.0.10"} <= talker_ips

    assert len(data["top_ports"]) == 10
    assert data["top_ports"][0]["protocol"] == "tcp"
    assert data["top_ports"][0]["port"] == 80
    assert data["top_ports"][0]["frames"] == 32

    # Verify forensic audit log recorded the invocation
    audit = ForensicAuditLogger(settings.resolved_audit_log())
    entries = audit.read_for_sha256(expected_sha)
    assert len(entries) == 1
    assert entries[0]["tool"] == "pcap_overview"
    assert entries[0]["status"] == "ok"


def test_pcap_overview_redacts_private_ips_when_enabled(triage_env: tuple[Settings, Path]) -> None:
    settings, _ = triage_env
    strict_settings = settings.model_copy(update={"redact_private_ips": True})

    res = pcap_overview(
        "attack_scan_http.pcap",
        top_n=5,
        redact_sensitive=True,
        settings=strict_settings,
    )
    assert res["ok"] is True
    assert res["redacted"] is True
    talker_ips = [t["ip"] for t in res["data"]["top_talkers"]]
    assert all(ip == "[REDACTED_PRIVATE_IP]" for ip in talker_ips)


def test_pcap_overview_rejects_invalid_top_n(triage_env: tuple[Settings, Path]) -> None:
    settings, _ = triage_env
    res = pcap_overview("attack_scan_http.pcap", top_n=0, settings=settings)
    assert res["ok"] is False
    assert res["error"]["code"] == "INVALID_FILTER"


def test_search_packets_filter_and_pagination(triage_env: tuple[Settings, Path]) -> None:
    settings, pcap_path = triage_env
    expected_sha = compute_sha256(pcap_path)

    res = search_packets("attack_scan_http.pcap", display_filter="http", settings=settings)
    assert res["ok"] is True
    assert res["tool"] == "search_packets"
    assert res["evidence_file"] == "attack_scan_http.pcap"
    assert res["evidence_sha256"] == expected_sha
    assert res["truncated"] is False
    assert res["data"]["total_returned"] == 26
    assert len(res["data"]["packets"]) == 26

    first_pkt = res["data"]["packets"][0]
    assert first_pkt["frame.number"] == 24
    assert first_pkt["ip.src"] == "192.168.1.50"
    assert first_pkt["ip.dst"] == "10.0.0.10"
    assert first_pkt["_ws.col.Protocol"] == "HTTP"
    assert "GET /admin/login" in first_pkt["_ws.col.Info"]

    # Pagination check: offset=2, limit=5
    paged = search_packets(
        "attack_scan_http.pcap",
        display_filter="http",
        limit=5,
        offset=2,
        settings=settings,
    )
    assert paged["ok"] is True
    assert paged["truncated"] is True
    assert paged["data"]["total_returned"] == 5
    assert paged["data"]["offset"] == 2
    assert paged["data"]["limit"] == 5
    assert paged["data"]["packets"][0]["frame.number"] == res["data"]["packets"][2]["frame.number"]


def test_search_packets_redacts_http_authorization_by_default(
    triage_env: tuple[Settings, Path],
) -> None:
    settings, _ = triage_env

    # Default redact_sensitive=None -> uses settings.redact_default (True)
    redacted_res = search_packets(
        "attack_scan_http.pcap",
        display_filter="http.authorization",
        fields=["frame.number", "http.authorization"],
        settings=settings,
    )
    assert redacted_res["ok"] is True
    assert redacted_res["redacted"] is True
    assert redacted_res["data"]["total_returned"] == 1
    auth_val = redacted_res["data"]["packets"][0]["http.authorization"]
    assert "YWRtaW46U3VwZXJTZWNyZXQxMjM=" not in auth_val
    assert "[REDACTED_AUTH]" in auth_val

    # Explicit redact_sensitive=False reveals cleartext
    raw_res = search_packets(
        "attack_scan_http.pcap",
        display_filter="http.authorization",
        fields=["frame.number", "http.authorization"],
        redact_sensitive=False,
        settings=settings,
    )
    assert raw_res["ok"] is True
    assert raw_res["redacted"] is False
    assert raw_res["data"]["packets"][0]["http.authorization"] == (
        "Basic YWRtaW46U3VwZXJTZWNyZXQxMjM="
    )


def test_search_packets_blocks_invalid_fields_filter_and_path(
    triage_env: tuple[Settings, Path],
) -> None:
    settings, _ = triage_env

    bad_field = search_packets(
        "attack_scan_http.pcap",
        fields=["frame.number", "ip.src;whoami"],
        settings=settings,
    )
    assert bad_field["ok"] is False
    assert bad_field["error"]["code"] == "INVALID_FILTER"

    bad_filter = search_packets(
        "attack_scan_http.pcap",
        display_filter="http\n; rm -rf /",
        settings=settings,
    )
    assert bad_filter["ok"] is False
    assert bad_filter["error"]["code"] == "INVALID_FILTER"

    bad_path = search_packets("../outside.pcap", settings=settings)
    assert bad_path["ok"] is False
    assert bad_path["error"]["code"] == "INVALID_PATH"


def test_server_registered_triage_tools_end_to_end(
    triage_env: tuple[Settings, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings, _ = triage_env
    monkeypatch.setenv("PACKETTRACE_EVIDENCE_DIR", str(settings.evidence_dir))
    monkeypatch.setenv("PACKETTRACE_QUARANTINE_DIR", str(settings.quarantine_dir))
    monkeypatch.setenv("PACKETTRACE_AUDIT_LOG", str(settings.audit_log))
    monkeypatch.setenv("PACKETTRACE_TSHARK_PATH", settings.tshark_path)
    monkeypatch.setenv("PACKETTRACE_CAPINFOS_PATH", settings.capinfos_path)

    overview_res = server.pcap_overview("attack_scan_http.pcap", top_n=5)
    assert overview_res["ok"] is True
    assert overview_res["data"]["packet_count"] == 52

    search_res = server.search_packets(
        "attack_scan_http.pcap",
        display_filter="http.response.code == 500",
        limit=10,
    )
    assert search_res["ok"] is True
    assert search_res["data"]["total_returned"] == 4
