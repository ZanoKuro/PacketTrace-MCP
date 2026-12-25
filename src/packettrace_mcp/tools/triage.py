"""Triage MCP tools: pcap_overview (Tool 2) and search_packets (Tool 3)."""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import time
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from packettrace_mcp.config import Settings, get_settings
from packettrace_mcp.engines.tshark_runner import TsharkRunner
from packettrace_mcp.models import (
    PcapOverviewData,
    ProtocolStat,
    SearchPacketsData,
    TopPortStat,
    TopTalkerStat,
    error_response,
    ok_response,
)
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.security.guards import (
    SecurityGuardError,
    resolve_evidence_path,
    validate_display_filter,
    validate_sandbox_separation,
    validate_tshark_fields,
)
from packettrace_mcp.security.redactor import redact_payload

DEFAULT_SEARCH_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "_ws.col.Protocol",
    "frame.len",
    "_ws.col.Info",
]

_INT_FIELDS = frozenset({"frame.number", "frame.len"})

_PHS_LINE_RE = re.compile(r"^[ \t]*(\S+)[ \t]+frames:(\d+)[ \t]+bytes:(\d+)[ \t]*$")
# Linear-time regexes (bounded horizontal whitespace, no overlapping quantifiers) to prevent ReDoS.
_ENDPOINT_LINE_RE = re.compile(
    r"^[ \t]*(\S+)[ \t]+"
    r"([\d,]+)[ \t]+"
    r"([\d,.]+)(?:[ \t]{0,4}(bytes?|kB|MB|GB|TB))?(?=[ \t]|$)"
)
_CONV_LINE_RE = re.compile(
    r"^[ \t]*(\S+)[ \t]+<->[ \t]+(\S+)[ \t]+"
    r"[\d,]+[ \t]+[\d,.]+(?:[ \t]{0,4}(?:bytes?|kB|MB|GB|TB))?[ \t]+"
    r"[\d,]+[ \t]+[\d,.]+(?:[ \t]{0,4}(?:bytes?|kB|MB|GB|TB))?[ \t]+"
    r"([\d,]+)[ \t]+[\d,.]+(?:[ \t]{0,4}(?:bytes?|kB|MB|GB|TB))?(?=[ \t]|$)"
)

_UNIT_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "byte": 1,
    "bytes": 1,
    "kb": 1_000,
    "mb": 1_000_000,
    "gb": 1_000_000_000,
    "tb": 1_000_000_000_000,
}


def _parse_byte_value(raw_num: str, unit: str | None) -> int:
    cleaned = raw_num.replace(",", "").strip()
    multiplier = _UNIT_MULTIPLIERS.get((unit or "").lower(), 1)
    try:
        return int(round(float(cleaned) * multiplier))
    except ValueError:
        return 0


def _epoch_to_utc_iso(raw_value: str | None) -> str | None:
    if not raw_value:
        return None
    cleaned = raw_value.strip()
    if not cleaned or cleaned.lower() == "n/a":
        return None
    try:
        ts = float(cleaned)
    except ValueError:
        return cleaned
    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


def parse_capinfos_csv(stdout: str) -> dict[str, Any]:
    """Parse `capinfos -Tm -c -u -a -e -S` CSV output."""
    reader = csv.DictReader(io.StringIO(stdout.strip()))
    row = next(reader, None)
    if not row:
        return {
            "packet_count": 0,
            "duration_seconds": None,
            "first_packet_utc": None,
            "last_packet_utc": None,
        }

    normalized = {
        (k or "").strip().lower(): (v or "").strip() for k, v in row.items() if k is not None
    }

    packet_count = 0
    raw_packets = normalized.get("number of packets", "")
    if raw_packets and raw_packets.lower() != "n/a":
        try:
            packet_count = int(raw_packets.replace(",", ""))
        except ValueError:
            packet_count = 0

    duration_seconds: float | None = None
    raw_duration = normalized.get("capture duration (seconds)", "")
    if raw_duration and raw_duration.lower() != "n/a":
        try:
            duration_seconds = round(float(raw_duration), 6)
        except ValueError:
            duration_seconds = None

    first_utc = _epoch_to_utc_iso(normalized.get("start time"))
    last_utc = _epoch_to_utc_iso(normalized.get("end time"))

    return {
        "packet_count": packet_count,
        "duration_seconds": duration_seconds,
        "first_packet_utc": first_utc,
        "last_packet_utc": last_utc,
    }


def parse_io_phs(stdout: str) -> list[ProtocolStat]:
    """Parse `tshark -q -z io,phs` section into deduplicated protocol hierarchy stats."""
    totals: dict[str, list[int]] = {}
    in_phs = False
    for line in stdout.splitlines():
        if "Protocol Hierarchy Statistics" in line:
            in_phs = True
            continue
        if in_phs and line.startswith("==="):
            if totals:
                break
            continue
        if not in_phs:
            continue
        match = _PHS_LINE_RE.match(line)
        if not match:
            continue
        proto, frames_str, bytes_str = match.groups()
        bucket = totals.setdefault(proto, [0, 0])
        bucket[0] += int(frames_str)
        bucket[1] += int(bytes_str)

    return [
        ProtocolStat(protocol=proto, frames=counts[0], bytes=counts[1])
        for proto, counts in totals.items()
    ]


def parse_endpoints_ip(stdout: str, *, top_n: int) -> list[TopTalkerStat]:
    """Parse `tshark -q -z endpoints,ip` section into top talkers sorted by bytes/frames."""
    talkers: list[TopTalkerStat] = []
    in_section = False
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped in ("IPv4 Endpoints", "IPv6 Endpoints"):
            in_section = True
            continue
        if in_section and stripped.startswith("==="):
            in_section = False
            continue
        if not in_section:
            continue
        match = _ENDPOINT_LINE_RE.match(line)
        if not match:
            continue
        ip_addr, packets_str, bytes_num, bytes_unit = match.groups()
        try:
            ipaddress.ip_address(ip_addr)
        except ValueError:
            continue
        talkers.append(
            TopTalkerStat(
                ip=ip_addr,
                frames=int(packets_str.replace(",", "")),
                bytes=_parse_byte_value(bytes_num, bytes_unit),
            )
        )

    talkers.sort(key=lambda item: (item.bytes, item.frames, item.ip), reverse=True)
    return talkers[:top_n]


def _extract_port(endpoint: str) -> int | None:
    if ":" not in endpoint:
        return None
    _, port_str = endpoint.rsplit(":", 1)
    if not port_str.isdigit():
        return None
    port = int(port_str)
    if 0 <= port <= 65535:
        return port
    return None


def parse_conversations_top_ports(stdout: str, *, top_n: int) -> list[TopPortStat]:
    """Parse `conv,tcp` and `conv,udp` sections and aggregate frames by responder port."""
    port_frames: dict[tuple[str, int], int] = defaultdict(int)
    active_proto: str | None = None

    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped == "TCP Conversations":
            active_proto = "tcp"
            continue
        if stripped == "UDP Conversations":
            active_proto = "udp"
            continue
        if active_proto and stripped.startswith("==="):
            active_proto = None
            continue
        if not active_proto:
            continue

        match = _CONV_LINE_RE.match(line)
        if not match:
            continue
        _src_ep, dst_ep, total_frames_str = match.groups()
        port = _extract_port(dst_ep)
        if port is None:
            continue
        port_frames[(active_proto, port)] += int(total_frames_str.replace(",", ""))

    ranked = sorted(
        (
            TopPortStat(protocol=proto, port=port, frames=frames)
            for (proto, port), frames in port_frames.items()
        ),
        key=lambda item: (item.frames, -item.port, item.protocol),
        reverse=True,
    )
    return ranked[:top_n]


def parse_tshark_tsv(
    stdout: str,
    requested_fields: list[str],
    *,
    drop_incomplete_last_line: bool = False,
) -> list[dict[str, Any]]:
    """Parse `tshark -T fields -E header=y -E separator=/t` output into packet dicts."""
    raw_lines = stdout.splitlines()
    if drop_incomplete_last_line and raw_lines and not stdout.endswith(("\n", "\r")):
        raw_lines = raw_lines[:-1]
    lines = [line for line in raw_lines if line.strip()]
    if len(lines) <= 1:
        return []

    rows: list[dict[str, Any]] = []
    # Skip header line (line 0) and align columns to requested_fields names.
    for data_line in lines[1:]:
        cols = data_line.split("\t")
        record: dict[str, Any] = {}
        for idx, field_name in enumerate(requested_fields):
            raw_val = cols[idx].strip() if idx < len(cols) else ""
            if field_name in _INT_FIELDS and raw_val.isdigit():
                record[field_name] = int(raw_val)
            else:
                record[field_name] = raw_val
        rows.append(record)
    return rows


def pcap_overview(
    filename: str,
    top_n: int = 10,
    redact_sensitive: bool | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Run high-level PCAP triage via capinfos and tshark statistics."""
    start = time.perf_counter()
    cfg = settings or get_settings()
    audit = ForensicAuditLogger(
        cfg.resolved_audit_log(),
        forbidden_dirs=(cfg.resolved_evidence_dir(),),
    )
    should_redact = cfg.redact_default if redact_sensitive is None else redact_sensitive

    evidence_file: str | None = None
    evidence_sha256: str | None = None
    safe_args: dict[str, Any] = {
        "filename": filename,
        "top_n": top_n,
        "redact_sensitive": should_redact,
    }

    try:
        validate_sandbox_separation(
            cfg.resolved_evidence_dir(),
            cfg.resolved_quarantine_dir(),
            cfg.resolved_audit_log(),
        )
        if top_n < 1 or top_n > 50:
            raise SecurityGuardError("INVALID_FILTER", "top_n must be between 1 and 50.")

        resolved, _fmt = resolve_evidence_path(cfg.resolved_evidence_dir(), filename)
        evidence_file = resolved.name
        evidence_sha256 = compute_sha256(resolved)

        runner = TsharkRunner(cfg)
        capinfos_res = runner.run_capinfos(
            ["-Tm", "-c", "-u", "-a", "-e", "-S", "--", str(resolved)]
        )
        tshark_res = runner.run_tshark(
            [
                "-r",
                str(resolved),
                "-q",
                "-z",
                "io,phs",
                "-z",
                "endpoints,ip",
                "-z",
                "conv,tcp",
                "-z",
                "conv,udp",
            ]
        )

        meta = parse_capinfos_csv(capinfos_res.stdout)
        protocols = parse_io_phs(tshark_res.stdout)
        top_talkers = parse_endpoints_ip(tshark_res.stdout, top_n=top_n)
        top_ports = parse_conversations_top_ports(tshark_res.stdout, top_n=top_n)

        overview = PcapOverviewData(
            packet_count=meta["packet_count"],
            duration_seconds=meta["duration_seconds"],
            first_packet_utc=meta["first_packet_utc"],
            last_packet_utc=meta["last_packet_utc"],
            protocols=protocols,
            top_talkers=top_talkers,
            top_ports=top_ports,
        ).model_dump()

        if should_redact:
            overview, _ = redact_payload(overview, redact_private_ips=cfg.redact_private_ips)

        truncated = capinfos_res.truncated or tshark_res.truncated
        audit.record(
            tool="pcap_overview",
            arguments=safe_args,
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return ok_response(
            "pcap_overview",
            overview,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            truncated=truncated,
            redacted=should_redact,
        )
    except SecurityGuardError as exc:
        audit.record(
            tool="pcap_overview",
            arguments=safe_args,
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response("pcap_overview", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="pcap_overview",
            arguments=safe_args,
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response(
            "pcap_overview",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while analyzing PCAP overview.",
        )


def search_packets(
    filename: str,
    display_filter: str = "",
    fields: list[str] | None = None,
    limit: int = 50,
    offset: int = 0,
    redact_sensitive: bool | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Filter packets using a validated Wireshark display filter and return compact rows."""
    start = time.perf_counter()
    cfg = settings or get_settings()
    audit = ForensicAuditLogger(
        cfg.resolved_audit_log(),
        forbidden_dirs=(cfg.resolved_evidence_dir(),),
    )
    should_redact = cfg.redact_default if redact_sensitive is None else redact_sensitive
    requested_fields = list(DEFAULT_SEARCH_FIELDS) if fields is None else list(fields)

    evidence_file: str | None = None
    evidence_sha256: str | None = None
    safe_args: dict[str, Any] = {
        "filename": filename,
        "display_filter": display_filter,
        "fields": requested_fields,
        "limit": limit,
        "offset": offset,
        "redact_sensitive": should_redact,
    }

    try:
        validate_sandbox_separation(
            cfg.resolved_evidence_dir(),
            cfg.resolved_quarantine_dir(),
            cfg.resolved_audit_log(),
        )
        if limit < 1 or limit > 200:
            raise SecurityGuardError("INVALID_FILTER", "limit must be between 1 and 200.")
        if offset < 0:
            raise SecurityGuardError("INVALID_FILTER", "offset must be >= 0.")

        validated_filter = validate_display_filter(display_filter)
        validated_fields = validate_tshark_fields(requested_fields)

        resolved, _fmt = resolve_evidence_path(cfg.resolved_evidence_dir(), filename)
        evidence_file = resolved.name
        evidence_sha256 = compute_sha256(resolved)

        argv: list[str] = ["-r", str(resolved)]
        if validated_filter:
            argv.extend(["-Y", validated_filter])
        else:
            # Without a display filter, every packet matches: cap read count early to prevent
            # unnecessary work on multi-GB captures.
            argv.extend(["-c", str(offset + limit + 1)])
        argv.extend(["-T", "fields", "-E", "header=y", "-E", "separator=/t"])
        for field in validated_fields:
            argv.extend(["-e", field])

        runner = TsharkRunner(cfg)
        result = runner.run_tshark(argv)

        all_rows = parse_tshark_tsv(
            result.stdout,
            validated_fields,
            drop_incomplete_last_line=result.truncated,
        )
        page_rows = all_rows[offset : offset + limit]
        truncated = result.truncated or (len(all_rows) > offset + limit)

        data = SearchPacketsData(
            total_returned=len(page_rows),
            offset=offset,
            limit=limit,
            packets=page_rows,
        ).model_dump()

        if should_redact:
            data, _ = redact_payload(data, redact_private_ips=cfg.redact_private_ips)

        audit.record(
            tool="search_packets",
            arguments=safe_args,
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return ok_response(
            "search_packets",
            data,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            truncated=truncated,
            redacted=should_redact,
        )
    except SecurityGuardError as exc:
        audit.record(
            tool="search_packets",
            arguments=safe_args,
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response("search_packets", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="search_packets",
            arguments=safe_args,
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response(
            "search_packets",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while searching packets.",
        )
