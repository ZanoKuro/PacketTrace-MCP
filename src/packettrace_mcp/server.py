"""PacketTrace-MCP FastMCP server entrypoint."""

from __future__ import annotations

import argparse
import json
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from mcp.server.fastmcp import FastMCP

from packettrace_mcp import __version__
from packettrace_mcp.config import get_settings
from packettrace_mcp.models import EvidenceFileInfo, error_response, ok_response
from packettrace_mcp.security.audit import (
    DEFAULT_MAX_AUDIT_ENTRIES,
    ForensicAuditLogger,
    compute_sha256,
)
from packettrace_mcp.security.guards import (
    SecurityGuardError,
    resolve_evidence_path,
    validate_sandbox_separation,
    validate_sha256,
)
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


def _sanitize_prompt_filename(filename: str) -> str:
    """Strip control chars and markdown backticks from prompt filename parameters."""
    cleaned = "".join(ch for ch in filename if 32 <= ord(ch) <= 126 and ch not in "`\r\n")
    return cleaned.strip()[:128] or "<invalid-filename>"


@mcp.tool()
def list_evidence() -> dict[str, Any]:
    """List valid .pcap and .pcapng files inside the read-only evidence sandbox."""
    start = time.perf_counter()
    settings = get_settings()
    jail = settings.resolved_evidence_dir()
    audit = ForensicAuditLogger(
        settings.resolved_audit_log(),
        forbidden_dirs=(jail,),
    )

    try:
        validate_sandbox_separation(
            jail,
            settings.resolved_quarantine_dir(),
            settings.resolved_audit_log(),
        )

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
            # Never follow symlinks before verifying containment and filename safety.
            if entry.name.startswith(".") or entry.name.startswith("-"):
                continue
            try:
                resolved, fmt = resolve_evidence_path(jail, entry.name)
                stat_res = resolved.stat()
                digest = compute_sha256(resolved)
            except (SecurityGuardError, OSError, ValueError):
                continue

            info = EvidenceFileInfo(
                filename=entry.name,
                size_bytes=stat_res.st_size,
                modified_utc=datetime.fromtimestamp(stat_res.st_mtime, tz=UTC)
                .isoformat()
                .replace("+00:00", "Z"),
                sha256=digest,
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
    except SecurityGuardError as exc:
        audit.record(
            tool="list_evidence",
            arguments={},
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
        )
        return error_response("list_evidence", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="list_evidence",
            arguments={},
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
        )
        return error_response(
            "list_evidence",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while listing evidence files.",
        )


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
    redact_sensitive: bool | None = None,
) -> dict[str, Any]:
    """Verify event frame numbers against the PCAP and render a Markdown incident timeline."""
    return _build_timeline(
        filename=filename,
        case_title=case_title,
        events=events,
        redact_sensitive=redact_sensitive,
    )


@mcp.resource("dfir://case/{sha256}/audit")
def get_case_audit_log(sha256: str) -> str:
    """Return forensic audit log entries for a specific evidence SHA-256."""
    try:
        valid_sha = validate_sha256(sha256)
    except SecurityGuardError as exc:
        return json.dumps(
            {
                "ok": False,
                "error": {"code": exc.code, "message": exc.message},
                "entries": [],
            },
            indent=2,
        )

    settings = get_settings()
    audit = ForensicAuditLogger(settings.resolved_audit_log())
    entries = audit.read_for_sha256(valid_sha, max_entries=DEFAULT_MAX_AUDIT_ENTRIES + 1)
    truncated = len(entries) > DEFAULT_MAX_AUDIT_ENTRIES
    if truncated:
        entries = entries[:DEFAULT_MAX_AUDIT_ENTRIES]
    return json.dumps(
        {
            "evidence_sha256": valid_sha,
            "truncated": truncated,
            "entries": entries,
        },
        indent=2,
    )


@mcp.prompt()
def soc_triage_playbook(filename: str) -> str:
    """Standard 5-step SOC/DFIR triage workflow for a PCAP file."""
    safe_name = _sanitize_prompt_filename(filename)
    return (
        f"Investigate `{safe_name}` using PacketTrace-MCP tools in this exact order:\n"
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
    safe_name = _sanitize_prompt_filename(filename)
    return (
        f"Investigate `{safe_name}` for SMTP phishing indicators:\n"
        "1. Call `search_packets` with display_filter=`smtp or imf`.\n"
        "2. Call `extract_iocs` to gather sender, recipient, subject, and related domains.\n"
        "3. Call `follow_stream` with protocol=`smtp` on suspicious streams.\n"
        "4. Call `carve_objects` with protocol=`imf` to isolate attachments in quarantine "
        "and inspect SHA-256 + magic bytes.\n"
        "5. Summarize findings via `build_timeline` with exact frame references."
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packettrace-mcp",
        description="Forensic-grade MCP Server for deterministic .pcap/.pcapng DFIR analysis.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Parse CLI arguments and run the MCP server over stdio."""
    _build_arg_parser().parse_args(argv)
    mcp.run()


if __name__ == "__main__":
    main()
