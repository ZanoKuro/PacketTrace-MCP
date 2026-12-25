"""Artifact carving and incident timeline MCP tools: Tool 7 & Tool 8."""

from __future__ import annotations

import os
import time
import uuid
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from packettrace_mcp.config import Settings, get_settings
from packettrace_mcp.engines.tshark_runner import TsharkRunner
from packettrace_mcp.models import (
    BuildTimelineData,
    CarvedArtifactInfo,
    CarveObjectsData,
    TimelineEvent,
    error_response,
    ok_response,
)
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.security.guards import SecurityGuardError, resolve_evidence_path

CarveProtocol = Literal["http", "imf", "smb"]
_VALID_CARVE_PROTOCOLS = frozenset({"http", "imf", "smb"})
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
MAX_TIMELINE_EVENTS = 200


def classify_magic_bytes(header: bytes) -> tuple[str, bool]:
    """Identify artifact file type from leading magic bytes only (never executes).

    Returns (magic_type, is_executable_header).
    """
    if not header:
        return "Empty", False
    if header.startswith(b"MZ"):
        return "PE/MZ", True
    if header.startswith(b"\x7fELF"):
        return "ELF", True
    if any(header.startswith(sig) for sig in _MACHO_MAGICS):
        return "Mach-O", True
    if header.startswith(b"#!"):
        return "Script/Shebang", True
    if header.startswith(b"%PDF-"):
        return "PDF", False
    if any(header.startswith(sig) for sig in _ZIP_MAGICS):
        return "ZIP", False
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG", False
    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG", False
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "GIF", False
    if header.startswith(b"\x1f\x8b"):
        return "GZIP", False

    # Check whether header consists predominantly of printable ASCII / whitespace
    sample = header[:512]
    if b"\x00" not in sample:
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
        if printable / len(sample) >= 0.9:
            return "ASCII/Text", False

    return "Binary/Unknown", False


def _enforce_non_exec_permissions(path: Path) -> None:
    """Restrict carved artifact permissions to 0o600 on POSIX systems (never executable)."""
    if os.name != "nt":
        path.chmod(0o600)


def carve_objects(
    filename: str,
    protocol: CarveProtocol = "http",
    max_files: int = 20,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Export embedded objects via tshark into an isolated UUID quarantine folder."""
    start = time.perf_counter()
    cfg = settings or get_settings()
    audit = ForensicAuditLogger(cfg.resolved_audit_log())

    evidence_file: str | None = None
    evidence_sha256: str | None = None
    safe_args: dict[str, Any] = {
        "filename": filename,
        "protocol": protocol,
        "max_files": max_files,
    }

    try:
        if protocol not in _VALID_CARVE_PROTOCOLS:
            raise SecurityGuardError("INVALID_FILTER", "protocol must be one of: http, imf, smb.")
        if max_files < 1 or max_files > 50:
            raise SecurityGuardError("INVALID_FILTER", "max_files must be between 1 and 50.")

        resolved, _fmt = resolve_evidence_path(cfg.resolved_evidence_dir(), filename)
        evidence_file = resolved.name
        evidence_sha256 = compute_sha256(resolved)

        quarantine_root = cfg.resolved_quarantine_dir()
        quarantine_root.mkdir(parents=True, exist_ok=True)

        subdir_name = f"carve_{protocol}_{uuid.uuid4().hex[:12]}"
        subdir = (quarantine_root / subdir_name).resolve()
        subdir.relative_to(quarantine_root)
        subdir.mkdir(parents=True, exist_ok=False)
        if os.name != "nt":
            subdir.chmod(0o700)

        runner = TsharkRunner(cfg)
        result = runner.run_tshark(
            [
                "-Q",
                "-r",
                str(resolved),
                "--export-objects",
                f"{protocol},{subdir}",
            ]
        )

        # Inspect only regular files strictly contained inside subdir (block symlinks/escapes)
        carved_files: list[Path] = []
        for entry in sorted(subdir.iterdir(), key=lambda p: p.name):
            if entry.is_symlink():
                entry.unlink(missing_ok=True)
                continue
            resolved_entry = entry.resolve()
            try:
                resolved_entry.relative_to(subdir)
            except ValueError:
                continue
            if not resolved_entry.is_file():
                continue
            carved_files.append(resolved_entry)

        clipped = len(carved_files) > max_files
        kept_files = carved_files[:max_files]
        for overflow in carved_files[max_files:]:
            overflow.unlink(missing_ok=True)

        artifacts: list[CarvedArtifactInfo] = []
        for artifact_path in kept_files:
            _enforce_non_exec_permissions(artifact_path)
            with artifact_path.open("rb") as fh:
                header = fh.read(512)
            magic_type, is_exec = classify_magic_bytes(header)
            artifacts.append(
                CarvedArtifactInfo(
                    filename=artifact_path.name,
                    size_bytes=artifact_path.stat().st_size,
                    sha256=compute_sha256(artifact_path),
                    magic_type=magic_type,
                    is_executable_header=is_exec,
                )
            )

        data = CarveObjectsData(
            quarantine_subdir=subdir_name,
            artifacts=artifacts,
        ).model_dump()

        truncated = result.truncated or clipped
        audit.record(
            tool="carve_objects",
            arguments=safe_args,
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return ok_response(
            "carve_objects",
            data,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            truncated=truncated,
            redacted=False,
        )
    except SecurityGuardError as exc:
        audit.record(
            tool="carve_objects",
            arguments=safe_args,
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response("carve_objects", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="carve_objects",
            arguments=safe_args,
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response(
            "carve_objects",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while carving objects.",
        )


def _escape_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _render_timeline_markdown(
    *,
    case_title: str,
    evidence_file: str,
    evidence_sha256: str,
    verified_events: list[TimelineEvent],
    unverified_frames: list[int],
) -> str:
    lines: list[str] = [
        f"# Incident Timeline: {case_title.strip()}",
        "",
        f"- **Evidence File:** `{evidence_file}`",
        f"- **Evidence SHA-256:** `{evidence_sha256}`",
        f"- **Verified Events:** {len(verified_events)}",
        f"- **Rejected Unverified Frames:** {len(unverified_frames)}",
        "",
        "| Timestamp (UTC) | Frame | Phase | Severity | Description |",
        "| :--- | :---: | :--- | :---: | :--- |",
    ]
    if verified_events:
        for ev in verified_events:
            lines.append(
                f"| `{_escape_md_cell(ev.timestamp_utc)}` "
                f"| [Frame #{ev.frame_number}] "
                f"| {_escape_md_cell(ev.phase)} "
                f"| **{ev.severity}** "
                f"| {_escape_md_cell(ev.description)} |"
            )
    else:
        lines.append("| - | - | - | - | *No verified events in timeline.* |")

    if unverified_frames:
        frame_list = ", ".join(f"#{n}" for n in unverified_frames)
        lines.extend(
            [
                "",
                f"> **Warning:** Rejected unverified frame references not present in "
                f"`{evidence_file}`: {frame_list}",
            ]
        )

    return "\n".join(lines) + "\n"


def build_timeline(
    filename: str,
    case_title: str,
    events: list[dict[str, Any]],
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Verify event frame numbers against the PCAP and render a Markdown incident timeline."""
    start = time.perf_counter()
    cfg = settings or get_settings()
    audit = ForensicAuditLogger(cfg.resolved_audit_log())

    evidence_file: str | None = None
    evidence_sha256: str | None = None
    safe_args: dict[str, Any] = {
        "filename": filename,
        "case_title": case_title[:120],
        "event_count": len(events),
    }

    try:
        cleaned_title = case_title.strip()
        if not cleaned_title or len(cleaned_title) > 200:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "case_title must be non-empty and at most 200 characters.",
            )
        if len(events) > MAX_TIMELINE_EVENTS:
            raise SecurityGuardError(
                "INVALID_FILTER",
                f"Maximum {MAX_TIMELINE_EVENTS} timeline events allowed per call.",
            )

        parsed_events: list[TimelineEvent] = []
        for idx, raw_event in enumerate(events):
            try:
                parsed_events.append(TimelineEvent.model_validate(raw_event))
            except ValidationError as exc:
                raise SecurityGuardError(
                    "INVALID_FILTER",
                    f"Invalid event at index {idx}: {exc.errors()[0]['msg']}",
                ) from exc

        resolved, _fmt = resolve_evidence_path(cfg.resolved_evidence_dir(), filename)
        evidence_file = resolved.name
        evidence_sha256 = compute_sha256(resolved)

        # Fetch all actual frame numbers present in the PCAP via tshark
        runner = TsharkRunner(cfg)
        result = runner.run_tshark(
            [
                "-r",
                str(resolved),
                "-T",
                "fields",
                "-e",
                "frame.number",
            ]
        )
        valid_frames = {
            int(line.strip()) for line in result.stdout.splitlines() if line.strip().isdigit()
        }

        verified_events: list[TimelineEvent] = []
        unverified_set: set[int] = set()
        for ev in parsed_events:
            if ev.frame_number in valid_frames:
                verified_events.append(ev)
            else:
                unverified_set.add(ev.frame_number)

        verified_events.sort(key=lambda item: (item.timestamp_utc, item.frame_number))
        unverified_frames = sorted(unverified_set)

        markdown_report = _render_timeline_markdown(
            case_title=cleaned_title,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            verified_events=verified_events,
            unverified_frames=unverified_frames,
        )

        data = BuildTimelineData(
            case_title=cleaned_title,
            verified_event_count=len(verified_events),
            unverified_frames=unverified_frames,
            markdown_report=markdown_report,
        ).model_dump()

        audit.record(
            tool="build_timeline",
            arguments=safe_args,
            status="ok",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return ok_response(
            "build_timeline",
            data,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            truncated=result.truncated,
            redacted=False,
        )
    except SecurityGuardError as exc:
        audit.record(
            tool="build_timeline",
            arguments=safe_args,
            status="error",
            error_code=exc.code,
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response("build_timeline", exc.code, exc.message)
    except Exception:
        audit.record(
            tool="build_timeline",
            arguments=safe_args,
            status="error",
            error_code="INTERNAL_ERROR",
            duration_ms=(time.perf_counter() - start) * 1000,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
        )
        return error_response(
            "build_timeline",
            "INTERNAL_ERROR",
            "An unexpected internal error occurred while building timeline.",
        )
