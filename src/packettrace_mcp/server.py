"""PacketTrace-MCP FastMCP server entrypoint."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any

from mcp.server.fastmcp import FastMCP

from packettrace_mcp.config import get_settings
from packettrace_mcp.models import EvidenceFileInfo, ok_response
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.security.guards import SecurityGuardError, detect_pcap_format
from packettrace_mcp.tools.anomalies import (
    detect_anomalies as _detect_anomalies,
)
from packettrace_mcp.tools.artifacts import (
    CarveProtocol,
)
from packettrace_mcp.tools.artifacts import (
    build_timeline as _build_timeline,
)
from packettrace_mcp.tools.artifacts import (
    carve_objects as _carve_objects,
)
from packettrace_mcp.tools.investigation import (
    StreamProtocol,
)
from packettrace_mcp.tools.investigation import (
    extract_iocs as _extract_iocs,
)
from packettrace_mcp.tools.investigation import (
    follow_stream as _follow_stream,
)
from packettrace_mcp.tools.triage import (
    DEFAULT_SEARCH_FIELDS,
)
from packettrace_mcp.tools.triage import (
    pcap_overview as _pcap_overview,
)
from packettrace_mcp.tools.triage import (
    search_packets as _search_packets,
)

mcp = FastMCP("packettrace-mcp")


@mcp.tool()
def list_evidence() -> dict[str, Any]:
    """List valid .pcap and .pcapng files inside the read-only evidence sandbox."""
    start = time.perf_counter()
    settings = get_settings()
    audit = ForensicAuditLogger(settings.resolved_audit_log())
    jail = settings.resolved_evidence_dir()

    if not jail.exists():
        audit.record(
            tool="list_evidence",
            arguments={},
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
        )
        return ok_response("list_evidence", {"files": []})

    items: list[dict[str, Any]] = []
    for entry in sorted(jail.iterdir(), key=lambda p: p.name):
        if not entry.is_file() or entry.name.startswith(".") or entry.name.startswith("-"):
            continue
        try:
            resolved = entry.resolve()
            resolved.relative_to(jail)
            fmt = detect_pcap_format(resolved)
        except (ValueError, SecurityGuardError):
            continue

        stat = resolved.stat()
        info = EvidenceFileInfo(
            filename=entry.name,
            size_bytes=stat.st_size,
            modified_utc=datetime.fromtimestamp(stat.st_mtime, tz=UTC)
            .isoformat()
            .replace("+00:00", "Z"),
            sha256=compute_sha256(resolved),
            format=fmt,
        )
        items.append(info.model_dump())

    audit.record(
        tool="list_evidence",
        arguments={},
        status="ok",
        duration_ms=(time.perf_counter() - start) * 1000,
    )
    return ok_response("list_evidence", {"files": items})


@mcp.tool()
def pcap_overview(
    filename: str,
    top_n: int = 10,
    redact_sensitive: bool | None = None,
) -> dict[str, Any]:
    """Run high-level triage using capinfos and tshark statistics."""
    return _pcap_overview(
        filename=filename,
        top_n=top_n,
        redact_sensitive=redact_sensitive,
    )


@mcp.tool()
def search_packets(
    filename: str,
    display_filter: str = "",
    fields: list[str] | None = None,
    limit: int = 50,
    offset: int = 0,
    redact_sensitive: bool | None = None,
) -> dict[str, Any]:
    """Filter packets with a validated Wireshark display filter and return compact JSON rows."""
    return _search_packets(
        filename=filename,
        display_filter=display_filter,
        fields=DEFAULT_SEARCH_FIELDS if fields is None else fields,
        limit=limit,
        offset=offset,
        redact_sensitive=redact_sensitive,
    )


@mcp.tool()
def follow_stream(
    filename: str,
    protocol: StreamProtocol = "tcp",
    stream_id: int = 0,
    max_bytes: int = 16384,
    redact_sensitive: bool | None = None,
) -> dict[str, Any]:
    """Reassemble an application/transport stream (tcp, udp, http, smtp) by stream index."""
    return _follow_stream(
        filename=filename,
        protocol=protocol,
        stream_id=stream_id,
        max_bytes=max_bytes,
        redact_sensitive=redact_sensitive,
    )


@mcp.tool()
def extract_iocs(
    filename: str,
    include_private_ips: bool = False,
    max_items_per_category: int = 100,
    redact_sensitive: bool | None = None,
) -> dict[str, Any]:
    """Deterministically extract and deduplicate network IoCs with citing frame numbers."""
    return _extract_iocs(
        filename=filename,
        include_private_ips=include_private_ips,
        max_items_per_category=max_items_per_category,
        redact_sensitive=redact_sensitive,
    )


@mcp.tool()
def detect_anomalies(
    filename: str,
    port_scan_threshold: int = 15,
    dns_entropy_threshold: float = 3.5,
    dns_min_suspicious_queries: int = 10,
    http_error_spike_threshold: int = 10,
    redact_sensitive: bool | None = None,
) -> dict[str, Any]:
    """Run deterministic Python anomaly detection heuristics over extracted tshark fields."""
    return _detect_anomalies(
        filename=filename,
        port_scan_threshold=port_scan_threshold,
        dns_entropy_threshold=dns_entropy_threshold,
        dns_min_suspicious_queries=dns_min_suspicious_queries,
        http_error_spike_threshold=http_error_spike_threshold,
        redact_sensitive=redact_sensitive,
    )


@mcp.tool()
def carve_objects(
    filename: str,
    protocol: CarveProtocol = "http",
    max_files: int = 20,
) -> dict[str, Any]:
    """Export embedded files from HTTP, SMTP (imf), or SMB into isolated quarantine."""
    return _carve_objects(
        filename=filename,
        protocol=protocol,
        max_files=max_files,
    )


@mcp.tool()
def build_timeline(
    filename: str,
    case_title: str,
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Verify event frame numbers against the PCAP and render a Markdown incident timeline."""
    return _build_timeline(
        filename=filename,
        case_title=case_title,
        events=events,
    )


@mcp.resource("dfir://case/{sha256}/audit")
def get_case_audit_log(sha256: str) -> str:
    """Return forensic audit log entries for a specific evidence SHA-256."""
    settings = get_settings()
    audit = ForensicAuditLogger(settings.resolved_audit_log())
    entries = audit.read_for_sha256(sha256)
    return json.dumps({"evidence_sha256": sha256, "entries": entries}, indent=2)


@mcp.prompt()
def soc_triage_playbook(filename: str) -> str:
    """Standard 5-step SOC/DFIR triage workflow for a PCAP file."""
    return (
        f"Investigate `{filename}` using PacketTrace-MCP tools in this exact order:\n"
        "1. Call `pcap_overview` to inspect volume, duration, protocols, and top talkers.\n"
        "2. Call `extract_iocs` to collect IPs, DNS queries, HTTP URIs, TLS SNIs, "
        "and SMTP entities.\n"
        "3. Call `detect_anomalies` to surface deterministic detections with frame numbers.\n"
        "4. Deep-dive suspicious traffic with `search_packets` and `follow_stream` "
        "(keep redaction enabled unless authorized).\n"
        "5. Call `build_timeline` citing ONLY verified frame numbers returned by tools. "
        "Never invent frame numbers."
    )


@mcp.prompt()
def smtp_phishing_playbook(filename: str) -> str:
    """Focused DFIR workflow for investigating SMTP phishing & email attachments."""
    return (
        f"Investigate `{filename}` for SMTP phishing indicators:\n"
        "1. Call `search_packets` with display_filter=`smtp or imf`.\n"
        "2. Call `extract_iocs` to gather sender, recipient, subject, and related domains.\n"
        "3. Call `follow_stream` with protocol=`smtp` on suspicious streams.\n"
        "4. Call `carve_objects` with protocol=`imf` to isolate attachments in quarantine "
        "and inspect SHA-256 + magic bytes.\n"
        "5. Summarize findings via `build_timeline` with exact frame references."
    )


def main() -> None:
    """Run the MCP server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
