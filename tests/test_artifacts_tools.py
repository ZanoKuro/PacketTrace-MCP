"""Integration and unit tests for Tool 7 (carve_objects) and Tool 8 (build_timeline)."""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

import pytest

from packettrace_mcp import server
from packettrace_mcp.config import Settings
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.tools.artifacts import build_timeline, carve_objects, classify_magic_bytes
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
def artifact_settings(tmp_path: Path) -> Settings:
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
# Magic-Byte Classifier Unit Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "expected_type", "expected_exec"),
    [
        (b"MZ\x90\x00\x03\x00\x00\x00", "PE/MZ", True),
        (b"\x7fELF\x02\x01\x01\x00", "ELF", True),
        (b"#!/bin/sh\necho hi\n", "Script/Shebang", True),
        (b"%PDF-1.7\n%\xe2\xe3\xcf\xd3", "PDF", False),
        (b"PK\x03\x04\x14\x00\x00\x00", "ZIP", False),
        (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "PNG", False),
        (b"From: a@b.test\r\nSubject: Hi\r\n\r\nHello world\r\n", "ASCII/Text", False),
        (b"\x00\x01\x02\xff\xfe\xfd", "Binary/Unknown", False),
        (b"", "Empty", False),
    ],
)
def test_classify_magic_bytes(
    header: bytes,
    expected_type: str,
    expected_exec: bool,
) -> None:
    magic_type, is_exec = classify_magic_bytes(header)
    assert magic_type == expected_type
    assert is_exec is expected_exec


# ---------------------------------------------------------------------------
# Tool 7: carve_objects
# ---------------------------------------------------------------------------


def test_carve_objects_imf_attachment_on_phishing_smtp(artifact_settings: Settings) -> None:
    pcap_path = artifact_settings.resolved_evidence_dir() / "phishing_smtp.pcap"
    expected_sha = compute_sha256(pcap_path)

    res = carve_objects(
        "phishing_smtp.pcap",
        protocol="imf",
        max_files=10,
        settings=artifact_settings,
    )
    assert res["ok"] is True
    assert res["tool"] == "carve_objects"
    assert res["evidence_file"] == "phishing_smtp.pcap"
    assert res["evidence_sha256"] == expected_sha
    assert res["truncated"] is False

    data = res["data"]
    subdir_name = data["quarantine_subdir"]
    assert subdir_name.startswith("carve_imf_")
    assert "/" not in subdir_name and "\\" not in subdir_name

    artifacts = data["artifacts"]
    assert len(artifacts) == 1
    art = artifacts[0]
    assert art["size_bytes"] > 0
    assert len(art["sha256"]) == 64
    assert art["magic_type"] == "ASCII/Text"
    assert art["is_executable_header"] is False

    carved_file = artifact_settings.resolved_quarantine_dir() / subdir_name / art["filename"]
    assert carved_file.is_file()
    content = carved_file.read_text(encoding="utf-8", errors="replace")
    assert 'filename="invoice.txt"' in content
    assert "SYNTHETIC_PHISHING_ATTACHMENT_CONTENT_SAFE_FOR_TEST" in content
    if os.name != "nt":
        assert stat.S_IMODE(carved_file.stat().st_mode) == 0o600


def test_carve_objects_http_enforces_max_files_cap(artifact_settings: Settings) -> None:
    # attack_scan_http.pcap has 13 HTTP responses -> capping max_files=3 must truncate
    res = carve_objects(
        "attack_scan_http.pcap",
        protocol="http",
        max_files=3,
        settings=artifact_settings,
    )
    assert res["ok"] is True
    assert res["truncated"] is True
    assert len(res["data"]["artifacts"]) == 3

    subdir = artifact_settings.resolved_quarantine_dir() / res["data"]["quarantine_subdir"]
    assert len(list(subdir.iterdir())) == 3


def test_carve_objects_rejects_invalid_max_files(artifact_settings: Settings) -> None:
    res = carve_objects(
        "phishing_smtp.pcap",
        protocol="imf",
        max_files=100,
        settings=artifact_settings,
    )
    assert res["ok"] is False
    assert res["error"]["code"] == "INVALID_FILTER"


# ---------------------------------------------------------------------------
# Tool 8: build_timeline
# ---------------------------------------------------------------------------


def test_build_timeline_verifies_real_frames_and_rejects_nonexistent_frames(
    artifact_settings: Settings,
) -> None:
    pcap_path = artifact_settings.resolved_evidence_dir() / "attack_scan_http.pcap"
    expected_sha = compute_sha256(pcap_path)

    events = [
        {
            "timestamp_utc": "2023-11-14T22:13:20Z",
            "frame_number": 1,
            "phase": "Reconnaissance",
            "description": "TCP SYN port scan initiated against 10.0.0.10",
            "severity": "HIGH",
        },
        {
            "timestamp_utc": "2023-11-14T22:13:21Z",
            "frame_number": 24,
            "phase": "Credential Access",
            "description": "Cleartext HTTP Basic Auth sent to /admin/login",
            "severity": "CRITICAL",
        },
        {
            "timestamp_utc": "2023-11-14T22:13:25Z",
            "frame_number": 9999,
            "phase": "Exfiltration",
            "description": "Hallucinated event with nonexistent frame",
            "severity": "CRITICAL",
        },
        {
            "timestamp_utc": "2023-11-14T22:13:26Z",
            "frame_number": 777,
            "phase": "Impact",
            "description": "Another nonexistent frame",
            "severity": "HIGH",
        },
    ]

    res = build_timeline(
        "attack_scan_http.pcap",
        case_title="SOC Case #2026-001 — Scan & HTTP Basic Auth",
        events=events,
        settings=artifact_settings,
    )
    assert res["ok"] is True
    assert res["tool"] == "build_timeline"
    assert res["evidence_file"] == "attack_scan_http.pcap"
    assert res["evidence_sha256"] == expected_sha

    data = res["data"]
    assert data["case_title"] == "SOC Case #2026-001 — Scan & HTTP Basic Auth"
    assert data["verified_event_count"] == 2
    assert data["unverified_frames"] == [777, 9999]

    md = data["markdown_report"]
    assert "# Incident Timeline: SOC Case #2026-001 — Scan & HTTP Basic Auth" in md
    assert "[Frame #1]" in md
    assert "[Frame #24]" in md
    assert "[Frame #9999]" not in md
    assert "[Frame #777]" not in md
    assert "#777, #9999" in md


def test_build_timeline_rejects_empty_title_and_invalid_event_schema(
    artifact_settings: Settings,
) -> None:
    empty_title = build_timeline(
        "attack_scan_http.pcap",
        case_title="   ",
        events=[],
        settings=artifact_settings,
    )
    assert empty_title["ok"] is False
    assert empty_title["error"]["code"] == "INVALID_FILTER"

    bad_event = build_timeline(
        "attack_scan_http.pcap",
        case_title="Bad Frame Zero",
        events=[
            {
                "timestamp_utc": "2023-11-14T22:13:20Z",
                "frame_number": 0,
                "phase": "Recon",
                "description": "Invalid zero frame number",
                "severity": "INFO",
            }
        ],
        settings=artifact_settings,
    )
    assert bad_event["ok"] is False
    assert bad_event["error"]["code"] == "INVALID_FILTER"


def test_server_registered_artifact_tools_and_audit(
    artifact_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PACKETTRACE_EVIDENCE_DIR", str(artifact_settings.evidence_dir))
    monkeypatch.setenv("PACKETTRACE_QUARANTINE_DIR", str(artifact_settings.quarantine_dir))
    monkeypatch.setenv("PACKETTRACE_AUDIT_LOG", str(artifact_settings.audit_log))
    monkeypatch.setenv("PACKETTRACE_TSHARK_PATH", artifact_settings.tshark_path)
    monkeypatch.setenv("PACKETTRACE_CAPINFOS_PATH", artifact_settings.capinfos_path)

    carve_res = server.carve_objects("phishing_smtp.pcap", protocol="imf", max_files=5)
    assert carve_res["ok"] is True
    assert len(carve_res["data"]["artifacts"]) == 1

    tl_res = server.build_timeline(
        "phishing_smtp.pcap",
        case_title="Phishing SMTP Case",
        events=[
            {
                "timestamp_utc": "2023-11-14T22:30:02Z",
                "frame_number": 13,
                "phase": "Initial Access",
                "description": "Phishing email with invoice.txt delivered",
                "severity": "HIGH",
            }
        ],
    )
    assert tl_res["ok"] is True
    assert tl_res["data"]["verified_event_count"] == 1
    assert "[Frame #13]" in tl_res["data"]["markdown_report"]

    audit = ForensicAuditLogger(artifact_settings.resolved_audit_log())
    smtp_sha = compute_sha256(artifact_settings.resolved_evidence_dir() / "phishing_smtp.pcap")
    tools_logged = {e["tool"] for e in audit.read_for_sha256(smtp_sha)}
    assert {"carve_objects", "build_timeline"} <= tools_logged
