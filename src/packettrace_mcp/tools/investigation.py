"""Investigation MCP tools: follow_stream (Tool 4) and extract_iocs (Tool 5)."""

from __future__ import annotations

import time
from typing import Any, Literal

from packettrace_mcp.config import Settings, get_settings
from packettrace_mcp.engines.ioc_extractor import IOC_TSHARK_FIELDS, extract_iocs_from_tsv
from packettrace_mcp.engines.tshark_runner import TsharkRunner
from packettrace_mcp.models import FollowStreamData, error_response, ok_response
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.security.guards import (
    SecurityGuardError,
    resolve_evidence_path,
    validate_sandbox_separation,
)
from packettrace_mcp.security.redactor import redact_payload, redact_text

StreamProtocol = Literal["tcp", "udp", "http", "smtp"]

# tshark does not expose `follow,smtp`; SMTP is carried over TCP streams.
_TSHARK_FOLLOW_PROTO_MAP: dict[str, str] = {
    "tcp": "tcp",
    "udp": "udp",
    "http": "http",
    "smtp": "tcp",
}


def _normalize_endpoint(raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned or cleaned in (":0", "0.0.0.0:0", "[::]:0"):
        return None
    return cleaned


def parse_follow_stream_output(stdout: str) -> tuple[str | None, str | None, str]:
    """Parse `tshark -q -z follow,<proto>,ascii,<stream_id>` output into endpoints and body."""
    client_endpoint: str | None = None
    server_endpoint: str | None = None
    body_lines: list[str] = []
    in_body = False

    for line in stdout.splitlines():
        if not in_body:
            if line.startswith("Node 0:"):
                client_endpoint = _normalize_endpoint(line.split(":", 1)[1])
                continue
            if line.startswith("Node 1:"):
                server_endpoint = _normalize_endpoint(line.split(":", 1)[1])
                in_body = True
                continue
            continue

        if line.startswith("==="):
            break
        body_lines.append(line)

    content = "\n".join(body_lines).strip("\n")
    return client_endpoint, server_endpoint, content


def follow_stream(
    filename: str,
    protocol: StreamProtocol = "tcp",
    stream_id: int = 0,
    max_bytes: int = 16384,
    redact_sensitive: bool | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Reassemble a TCP, UDP, HTTP, or SMTP stream by stream index with size cap & redaction."""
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
        "protocol": protocol,
        "stream_id": stream_id,
        "max_bytes": max_bytes,
        "redact_sensitive": should_redact,
    }

    try:
        validate_sandbox_separation(
            cfg.resolved_evidence_dir(),
            cfg.resolved_quarantine_dir(),
            cfg.resolved_audit_log(),
        )
        if protocol not in _TSHARK_FOLLOW_PROTO_MAP:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "protocol must be one of: tcp, udp, http, smtp.",
            )
        if stream_id < 0:
            raise SecurityGuardError("INVALID_FILTER", "stream_id must be >= 0.")
        if max_bytes < 256 or max_bytes > 65536:
            raise SecurityGuardError("INVALID_FILTER", "max_bytes must be between 256 and 65536.")

        resolved, _fmt = resolve_evidence_path(cfg.resolved_evidence_dir(), filename)
        evidence_file = resolved.name
        evidence_sha256 = compute_sha256(resolved)

        tshark_proto = _TSHARK_FOLLOW_PROTO_MAP[protocol]
        runner = TsharkRunner(cfg)
        result = runner.run_tshark(
            [
                "-r",
                str(resolved),
                "-q",
                "-z",
                f"follow,{tshark_proto},ascii,{stream_id}",
            ]
        )

        client_ep, server_ep, content = parse_follow_stream_output(result.stdout)
        if client_ep is None and server_ep is None and not content:
            raise SecurityGuardError(
                "NOT_FOUND",
                f"No {protocol} stream data found for stream_id={stream_id}.",
            )

        # Redact BEFORE slicing to max_bytes so secrets straddling the byte cap boundary
        # cannot leak partial cleartext tokens or evade multi-line auth redaction.
        if should_redact:
            content, _ = redact_text(content, redact_private_ips=cfg.redact_private_ips)
            if client_ep is not None and cfg.redact_private_ips:
                client_ep, _ = redact_text(client_ep, redact_private_ips=True)
            if server_ep is not None and cfg.redact_private_ips:
                server_ep, _ = redact_text(server_ep, redact_private_ips=True)

        raw_bytes = content.encode("utf-8")
        clipped = len(raw_bytes) > max_bytes
        if clipped:
            content = raw_bytes[:max_bytes].decode("utf-8", errors="ignore")

        data = FollowStreamData(
            protocol=protocol,
            stream_id=stream_id,
            client_endpoint=client_ep,
            server_endpoint=server_ep,
            content=content,
            byte_length=len(content.encode("utf-8")),
        ).model_dump()

        truncated = result.truncated or clipped
        audit.record(
            tool="follow_stream",
            arguments=safe_args,
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return ok_response(
            "follow_stream",
            data,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            truncated=truncated,
            redacted=should_redact,
        )
    except SecurityGuardError as exc:
        audit.record(
            tool="follow_stream",
            arguments=safe_args,
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response("follow_stream", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="follow_stream",
            arguments=safe_args,
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response(
            "follow_stream",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while reassembling stream.",
        )


def extract_iocs(
    filename: str,
    include_private_ips: bool = False,
    max_items_per_category: int = 100,
    redact_sensitive: bool | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Deterministically extract and deduplicate network IoCs with citing frame numbers."""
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
        "include_private_ips": include_private_ips,
        "max_items_per_category": max_items_per_category,
        "redact_sensitive": should_redact,
    }

    try:
        validate_sandbox_separation(
            cfg.resolved_evidence_dir(),
            cfg.resolved_quarantine_dir(),
            cfg.resolved_audit_log(),
        )
        if max_items_per_category < 1 or max_items_per_category > 500:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "max_items_per_category must be between 1 and 500.",
            )

        resolved, _fmt = resolve_evidence_path(cfg.resolved_evidence_dir(), filename)
        evidence_file = resolved.name
        evidence_sha256 = compute_sha256(resolved)

        argv: list[str] = [
            "-r",
            str(resolved),
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=/t",
        ]
        for field_name in IOC_TSHARK_FIELDS:
            argv.extend(["-e", field_name])

        runner = TsharkRunner(cfg)
        result = runner.run_tshark(argv)

        ioc_model, clipped = extract_iocs_from_tsv(
            result.stdout,
            include_private_ips=include_private_ips,
            max_items_per_category=max_items_per_category,
            drop_incomplete_last_line=result.truncated,
        )
        data = ioc_model.model_dump()

        if should_redact:
            data, _ = redact_payload(data, redact_private_ips=cfg.redact_private_ips)

        truncated = result.truncated or clipped
        audit.record(
            tool="extract_iocs",
            arguments=safe_args,
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return ok_response(
            "extract_iocs",
            data,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            truncated=truncated,
            redacted=should_redact,
        )
    except SecurityGuardError as exc:
        audit.record(
            tool="extract_iocs",
            arguments=safe_args,
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response("extract_iocs", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="extract_iocs",
            arguments=safe_args,
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response(
            "extract_iocs",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while extracting IoCs.",
        )
