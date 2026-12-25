"""End-to-End MCP protocol tests using the official MCP Python SDK ClientSession."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from mcp.shared.memory import create_connected_server_and_client_session
from mcp.types import CallToolResult, TextContent, TextResourceContents
from pydantic import AnyUrl

from packettrace_mcp.security.audit import compute_sha256
from packettrace_mcp.server import mcp
from tests.fixtures.generate_pcaps import generate_all

EXPECTED_TOOL_NAMES = {
    "list_evidence",
    "pcap_overview",
    "search_packets",
    "follow_stream",
    "extract_iocs",
    "detect_anomalies",
    "carve_objects",
    "build_timeline",
}


def _resolve_wireshark_binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    if os.name == "nt":
        candidate = Path(r"C:\Program Files\Wireshark") / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
    pytest.fail(f"Required Wireshark CLI binary not found: {name}")


def _decode_tool_json(result: CallToolResult) -> dict[str, Any]:
    assert not result.isError
    if result.structuredContent is not None:
        return dict(result.structuredContent)
    assert result.content, "Expected non-empty MCP tool content"
    first = result.content[0]
    assert isinstance(first, TextContent)
    parsed = json.loads(first.text)
    assert isinstance(parsed, dict)
    return parsed


@pytest.fixture()
def mcp_sandbox_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    evidence_dir = tmp_path / "evidence"
    quarantine_dir = tmp_path / "quarantine"
    audit_log = tmp_path / "audit_log.jsonl"
    generate_all(evidence_dir)

    monkeypatch.setenv("PACKETTRACE_EVIDENCE_DIR", str(evidence_dir))
    monkeypatch.setenv("PACKETTRACE_QUARANTINE_DIR", str(quarantine_dir))
    monkeypatch.setenv("PACKETTRACE_AUDIT_LOG", str(audit_log))
    monkeypatch.setenv("PACKETTRACE_TSHARK_PATH", _resolve_wireshark_binary("tshark"))
    monkeypatch.setenv("PACKETTRACE_CAPINFOS_PATH", _resolve_wireshark_binary("capinfos"))
    monkeypatch.setenv("PACKETTRACE_REDACT_DEFAULT", "true")
    monkeypatch.setenv("PACKETTRACE_REDACT_PRIVATE_IPS", "false")
    return evidence_dir


async def test_mcp_list_tools_resources_and_prompts(mcp_sandbox_env: Path) -> None:
    _ = mcp_sandbox_env
    async with create_connected_server_and_client_session(mcp) as session:
        # 1. Exactly 8 tools matching MCP tools
        tools_res = await session.list_tools()
        tool_names = {tool.name for tool in tools_res.tools}
        assert len(tools_res.tools) == 8
        assert tool_names == EXPECTED_TOOL_NAMES

        # 2. Resource listing + audit resource template registration
        static_resources = await session.list_resources()
        templates = await session.list_resource_templates()
        template_uris = {tmpl.uriTemplate for tmpl in templates.resourceTemplates}
        assert isinstance(static_resources.resources, list)
        assert "dfir://case/{sha256}/audit" in template_uris

        # 3. Prompts listing and content verification
        prompts_res = await session.list_prompts()
        prompt_names = {prompt.name for prompt in prompts_res.prompts}
        assert prompt_names == {"soc_triage_playbook", "smtp_phishing_playbook"}

        soc_prompt = await session.get_prompt(
            "soc_triage_playbook",
            {"filename": "attack_scan_http.pcap"},
        )
        assert soc_prompt.messages
        soc_content = soc_prompt.messages[0].content
        assert isinstance(soc_content, TextContent)
        for token in (
            "attack_scan_http.pcap",
            "pcap_overview",
            "extract_iocs",
            "detect_anomalies",
            "follow_stream",
            "build_timeline",
        ):
            assert token in soc_content.text

        smtp_prompt = await session.get_prompt(
            "smtp_phishing_playbook",
            {"filename": "phishing_smtp.pcap"},
        )
        assert smtp_prompt.messages
        smtp_content = smtp_prompt.messages[0].content
        assert isinstance(smtp_content, TextContent)
        for token in (
            "phishing_smtp.pcap",
            "smtp or imf",
            "extract_iocs",
            "follow_stream",
            "carve_objects",
            "build_timeline",
        ):
            assert token in smtp_content.text


async def test_mcp_e2e_four_step_investigation_and_audit_resource(
    mcp_sandbox_env: Path,
) -> None:
    expected_sha = compute_sha256(mcp_sandbox_env / "attack_scan_http.pcap")

    async with create_connected_server_and_client_session(mcp) as session:
        # Step 1: High-level triage overview
        overview_raw = await session.call_tool(
            "pcap_overview",
            {"filename": "attack_scan_http.pcap", "top_n": 10},
        )
        overview = _decode_tool_json(overview_raw)
        assert overview["ok"] is True
        assert overview["evidence_file"] == "attack_scan_http.pcap"
        assert overview["evidence_sha256"] == expected_sha
        assert overview["data"]["packet_count"] == 52
        assert overview["data"]["top_ports"][0]["port"] == 80

        # Step 2: Deterministic anomaly detection
        anomalies_raw = await session.call_tool(
            "detect_anomalies",
            {"filename": "attack_scan_http.pcap"},
        )
        anomalies = _decode_tool_json(anomalies_raw)
        assert anomalies["ok"] is True
        by_rule = {f["rule_id"]: f for f in anomalies["data"]["findings"]}
        assert {"PORT_SCAN_SYN", "CLEARTEXT_CREDENTIALS", "HTTP_ERROR_SPIKE"} <= set(by_rule)
        scan_frame = by_rule["PORT_SCAN_SYN"]["evidence_frames"][0]
        cred_frame = by_rule["CLEARTEXT_CREDENTIALS"]["evidence_frames"][0]

        # Step 3: Deep-dive HTTP Basic Auth stream (redacted by default)
        stream_raw = await session.call_tool(
            "follow_stream",
            {
                "filename": "attack_scan_http.pcap",
                "protocol": "tcp",
                "stream_id": 20,
                "redact_sensitive": True,
            },
        )
        stream = _decode_tool_json(stream_raw)
        assert stream["ok"] is True
        assert stream["redacted"] is True
        assert "GET /admin/login HTTP/1.1" in stream["data"]["content"]
        assert "Authorization: Basic [REDACTED_AUTH]" in stream["data"]["content"]
        assert "YWRtaW46U3VwZXJTZWNyZXQxMjM=" not in stream["data"]["content"]

        # Step 4: Build verified incident timeline from real findings + reject fake frame
        timeline_raw = await session.call_tool(
            "build_timeline",
            {
                "filename": "attack_scan_http.pcap",
                "case_title": "MCP E2E Case — SYN Scan & Cleartext HTTP Auth",
                "events": [
                    {
                        "timestamp_utc": "2023-11-14T22:13:20Z",
                        "frame_number": scan_frame,
                        "phase": "Reconnaissance",
                        "description": "TCP SYN port scan detected across 20+ ports",
                        "severity": "HIGH",
                    },
                    {
                        "timestamp_utc": "2023-11-14T22:13:21Z",
                        "frame_number": cred_frame,
                        "phase": "Credential Access",
                        "description": "Cleartext HTTP Basic Auth sent to /admin/login",
                        "severity": "CRITICAL",
                    },
                    {
                        "timestamp_utc": "2023-11-14T22:13:30Z",
                        "frame_number": 9999,
                        "phase": "Exfiltration",
                        "description": "Unverified hallucinated frame should be rejected",
                        "severity": "HIGH",
                    },
                ],
            },
        )
        timeline = _decode_tool_json(timeline_raw)
        assert timeline["ok"] is True
        assert timeline["data"]["verified_event_count"] == 2
        assert timeline["data"]["unverified_frames"] == [9999]
        assert f"[Frame #{scan_frame}]" in timeline["data"]["markdown_report"]
        assert f"[Frame #{cred_frame}]" in timeline["data"]["markdown_report"]
        assert "[Frame #9999]" not in timeline["data"]["markdown_report"]

        # Verify forensic audit trail via MCP read_resource("dfir://case/{sha256}/audit")
        audit_uri = AnyUrl(f"dfir://case/{expected_sha}/audit")
        resource_res = await session.read_resource(audit_uri)
        assert resource_res.contents
        first_res = resource_res.contents[0]
        assert isinstance(first_res, TextResourceContents)

        audit_payload = json.loads(first_res.text)
        assert audit_payload["evidence_sha256"] == expected_sha
        logged_tools = [entry["tool"] for entry in audit_payload["entries"]]
        assert logged_tools == [
            "pcap_overview",
            "detect_anomalies",
            "follow_stream",
            "build_timeline",
        ]
        assert all(entry["status"] == "ok" for entry in audit_payload["entries"])
