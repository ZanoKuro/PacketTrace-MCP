"""Anomaly detection MCP tool: detect_anomalies (Tool 6)."""

from __future__ import annotations

import time
from typing import Any

from packettrace_mcp.config import Settings, get_settings
from packettrace_mcp.engines.anomaly_rules import (
    ANOMALY_TSHARK_FIELDS,
    run_anomaly_detectors_on_tsv,
)
from packettrace_mcp.engines.tshark_runner import TsharkRunner
from packettrace_mcp.models import error_response, ok_response
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.security.guards import (
    SecurityGuardError,
    resolve_evidence_path,
    validate_sandbox_separation,
)
from packettrace_mcp.security.redactor import redact_payload


def detect_anomalies(
    filename: str,
    port_scan_threshold: int = 15,
    dns_entropy_threshold: float = 3.5,
    dns_min_suspicious_queries: int = 10,
    http_error_spike_threshold: int = 10,
    redact_sensitive: bool | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Run deterministic Python anomaly detectors over extracted tshark packet fields."""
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
        "port_scan_threshold": port_scan_threshold,
        "dns_entropy_threshold": dns_entropy_threshold,
        "dns_min_suspicious_queries": dns_min_suspicious_queries,
        "http_error_spike_threshold": http_error_spike_threshold,
        "redact_sensitive": should_redact,
    }

    try:
        validate_sandbox_separation(
            cfg.resolved_evidence_dir(),
            cfg.resolved_quarantine_dir(),
            cfg.resolved_audit_log(),
        )
        if port_scan_threshold < 2 or port_scan_threshold > 65535:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "port_scan_threshold must be between 2 and 65535.",
            )
        if dns_entropy_threshold < 0.0 or dns_entropy_threshold > 8.0:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "dns_entropy_threshold must be between 0.0 and 8.0.",
            )
        if dns_min_suspicious_queries < 1 or dns_min_suspicious_queries > 10000:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "dns_min_suspicious_queries must be between 1 and 10000.",
            )
        if http_error_spike_threshold < 1 or http_error_spike_threshold > 10000:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "http_error_spike_threshold must be between 1 and 10000.",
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
        for field_name in ANOMALY_TSHARK_FIELDS:
            argv.extend(["-e", field_name])

        runner = TsharkRunner(cfg)
        result = runner.run_tshark(argv)

        findings = run_anomaly_detectors_on_tsv(
            result.stdout,
            port_scan_threshold=port_scan_threshold,
            dns_entropy_threshold=dns_entropy_threshold,
            dns_min_suspicious_queries=dns_min_suspicious_queries,
            http_error_spike_threshold=http_error_spike_threshold,
            drop_incomplete_last_line=result.truncated,
        )
        data: dict[str, Any] = {"findings": [f.model_dump() for f in findings]}

        if should_redact:
            data, _ = redact_payload(data, redact_private_ips=cfg.redact_private_ips)

        audit.record(
            tool="detect_anomalies",
            arguments=safe_args,
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return ok_response(
            "detect_anomalies",
            data,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            truncated=result.truncated,
            redacted=should_redact,
        )
    except SecurityGuardError as exc:
        audit.record(
            tool="detect_anomalies",
            arguments=safe_args,
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response("detect_anomalies", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="detect_anomalies",
            arguments=safe_args,
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response(
            "detect_anomalies",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while detecting anomalies.",
        )
