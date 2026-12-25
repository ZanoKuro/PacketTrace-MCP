"""Artifact carving and incident timeline MCP tools: Tool 7 & Tool 8."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import tempfile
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
from packettrace_mcp.security.guards import (
    SecurityGuardError,
    resolve_evidence_path,
    sanitize_carved_filename,
    validate_quarantine_target,
    validate_sandbox_separation,
)
from packettrace_mcp.security.redactor import redact_text
from packettrace_mcp.tools.triage import parse_capinfos_csv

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
MAX_CARVED_FILE_BYTES = 25 * 1024 * 1024  # 25 MiB per carved object
MAX_TOTAL_CARVED_BYTES = 50 * 1024 * 1024  # 50 MiB total per carve_objects call
_COPY_CHUNK_BYTES = 65_536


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


def _collect_safe_staged_files(staging_root: Path) -> list[tuple[Path, str]]:
    """Collect regular files strictly inside staging_root without following symlinks."""
    root_resolved = staging_root.resolve()
    collected: list[tuple[Path, str]] = []

    def _walk(directory: Path) -> None:
        for entry in sorted(directory.iterdir(), key=lambda p: p.name):
            if entry.is_symlink():
                entry.unlink(missing_ok=True)
                continue
            try:
                lstat_res = entry.lstat()
            except OSError:
                continue
            if stat.S_ISDIR(lstat_res.st_mode):
                resolved_dir = entry.resolve()
                try:
                    resolved_dir.relative_to(root_resolved)
                except ValueError:
                    continue
                _walk(resolved_dir)
                continue
            if not stat.S_ISREG(lstat_res.st_mode):
                continue
            resolved_file = entry.resolve()
            try:
                rel = resolved_file.relative_to(root_resolved)
            except ValueError:
                continue
            collected.append((resolved_file, rel.as_posix()))

    _walk(root_resolved)
    return collected


def _quarantine_copy_and_inspect(
    src: Path,
    dest: Path,
    *,
    max_file_bytes: int,
    remaining_total_bytes: int,
) -> tuple[int, str, bytes, bool]:
    """Copy a validated regular file into quarantine with 0o600/O_NOFOLLOW and byte caps.

    Returns (size_bytes, sha256_hex, header_512_bytes, was_size_capped).
    """
    byte_cap = min(max_file_bytes, remaining_total_bytes)
    digest = hashlib.sha256()
    header_buf = bytearray()
    total_written = 0
    was_capped = False

    with src.open("rb") as in_fh:
        in_stat = os.fstat(in_fh.fileno())
        if not stat.S_ISREG(in_stat.st_mode):
            raise SecurityGuardError("INVALID_PATH", "Staged carved entry is not a regular file.")

        open_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        if hasattr(os, "O_BINARY"):
            open_flags |= os.O_BINARY
        if os.name != "nt" and hasattr(os, "O_NOFOLLOW"):
            open_flags |= os.O_NOFOLLOW

        out_fd = os.open(dest, open_flags, 0o600)
        try:
            with os.fdopen(out_fd, "wb") as out_fh:
                while True:
                    chunk = in_fh.read(_COPY_CHUNK_BYTES)
                    if not chunk:
                        break
                    allowed = byte_cap - total_written
                    if allowed <= 0:
                        was_capped = True
                        break
                    if len(chunk) > allowed:
                        chunk = chunk[:allowed]
                        was_capped = True
                    out_fh.write(chunk)
                    digest.update(chunk)
                    if len(header_buf) < 512:
                        header_buf.extend(chunk[: 512 - len(header_buf)])
                    total_written += len(chunk)
                    if was_capped:
                        break
        except Exception:
            dest.unlink(missing_ok=True)
            raise

    _enforce_non_exec_permissions(dest)
    return total_written, digest.hexdigest(), bytes(header_buf), was_capped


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
    audit = ForensicAuditLogger(
        cfg.resolved_audit_log(),
        forbidden_dirs=(cfg.resolved_evidence_dir(),),
    )

    evidence_file: str | None = None
    evidence_sha256: str | None = None
    safe_args: dict[str, Any] = {
        "filename": filename,
        "protocol": protocol,
        "max_files": max_files,
    }
    created_subdir: Path | None = None

    try:
        validate_sandbox_separation(
            cfg.resolved_evidence_dir(),
            cfg.resolved_quarantine_dir(),
            cfg.resolved_audit_log(),
        )
        if protocol not in _VALID_CARVE_PROTOCOLS:
            raise SecurityGuardError("INVALID_FILTER", "protocol must be one of: http, imf, smb.")
        if max_files < 1 or max_files > 50:
            raise SecurityGuardError("INVALID_FILTER", "max_files must be between 1 and 50.")

        resolved, _fmt = resolve_evidence_path(cfg.resolved_evidence_dir(), filename)
        evidence_file = resolved.name
        evidence_sha256 = compute_sha256(resolved)

        quarantine_root = cfg.resolved_quarantine_dir()
        quarantine_root.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            quarantine_root.chmod(0o700)

        subdir_name = f"carve_{protocol}_{uuid.uuid4().hex[:12]}"
        subdir = (quarantine_root / subdir_name).resolve(strict=False)
        subdir.relative_to(quarantine_root)

        # Export first into an ephemeral 0o700 staging directory so untrusted tshark
        # filenames, symlinks, or partial files on timeout never touch QUARANTINE_DIR.
        with tempfile.TemporaryDirectory(prefix="packettrace_stage_") as stage_str:
            staging_dir = Path(stage_str).resolve()
            if os.name != "nt":
                staging_dir.chmod(0o700)
            if "," in str(staging_dir) or str(staging_dir).startswith("-"):
                raise SecurityGuardError(
                    "INVALID_PATH",
                    "Temporary staging directory path is incompatible with tshark export.",
                )

            runner = TsharkRunner(cfg)
            result = runner.run_tshark(
                [
                    "-Q",
                    "-r",
                    str(resolved),
                    "--export-objects",
                    f"{protocol},{staging_dir}",
                ]
            )

            staged_entries = _collect_safe_staged_files(staging_dir)
            subdir.mkdir(parents=True, exist_ok=False)
            created_subdir = subdir
            if os.name != "nt":
                subdir.chmod(0o700)

            clipped = len(staged_entries) > max_files
            kept_entries = staged_entries[:max_files]

            artifacts: list[CarvedArtifactInfo] = []
            used_names: set[str] = set()
            remaining_total = MAX_TOTAL_CARVED_BYTES

            for idx, (staged_path, rel_name) in enumerate(kept_entries, start=1):
                if remaining_total <= 0:
                    clipped = True
                    break
                safe_name = sanitize_carved_filename(rel_name, index=idx, used_names=used_names)
                dest_path = validate_quarantine_target(quarantine_root, subdir, safe_name)
                size_bytes, file_sha, header, size_capped = _quarantine_copy_and_inspect(
                    staged_path,
                    dest_path,
                    max_file_bytes=MAX_CARVED_FILE_BYTES,
                    remaining_total_bytes=remaining_total,
                )
                if size_capped:
                    clipped = True
                remaining_total -= size_bytes
                magic_type, is_exec = classify_magic_bytes(header)
                artifacts.append(
                    CarvedArtifactInfo(
                        filename=dest_path.name,
                        size_bytes=size_bytes,
                        sha256=file_sha,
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
        if created_subdir is not None and created_subdir.exists():
            shutil.rmtree(created_subdir, ignore_errors=True)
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
        if created_subdir is not None and created_subdir.exists():
            shutil.rmtree(created_subdir, ignore_errors=True)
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


def _verify_requested_frames(
    runner: TsharkRunner,
    resolved_pcap: Path,
    requested_frames: set[int],
) -> tuple[set[int], bool]:
    """Verify which requested frame numbers exist in the capture without unbounded stdout.

    Uses `capinfos -Tm -c` (O(1) stdout regardless of PCAP size) so large captures
    never suffer truncation-induced false frame rejections. Falls back to chunked
    targeted `tshark -Y` queries if capinfos cannot report a positive packet count.
    """
    capinfos_res = runner.run_capinfos(["-Tm", "-c", "--", str(resolved_pcap)])
    meta = parse_capinfos_csv(capinfos_res.stdout)
    packet_count = int(meta["packet_count"])
    if packet_count > 0:
        return (
            {frame for frame in requested_frames if 1 <= frame <= packet_count},
            capinfos_res.truncated,
        )

    if not requested_frames:
        return set(), capinfos_res.truncated

    # Fallback: query only the exact requested frame numbers in bounded display-filter chunks.
    verified: set[int] = set()
    any_truncated = capinfos_res.truncated
    sorted_frames = sorted(requested_frames)
    chunk: list[str] = []
    chunk_len = 0

    def _flush(expr_parts: list[str]) -> None:
        nonlocal any_truncated
        if not expr_parts:
            return
        display_expr = " || ".join(expr_parts)
        res = runner.run_tshark(
            [
                "-r",
                str(resolved_pcap),
                "-Y",
                display_expr,
                "-T",
                "fields",
                "-e",
                "frame.number",
            ]
        )
        any_truncated = any_truncated or res.truncated
        for line in res.stdout.splitlines():
            s = line.strip()
            if s.isdigit():
                verified.add(int(s))

    for frame_num in sorted_frames:
        clause = f"frame.number == {frame_num}"
        projected = chunk_len + (4 if chunk else 0) + len(clause)
        if chunk and projected > 450:
            _flush(chunk)
            chunk = [clause]
            chunk_len = len(clause)
        else:
            chunk.append(clause)
            chunk_len = projected
    _flush(chunk)
    return verified, any_truncated


def build_timeline(
    filename: str,
    case_title: str,
    events: list[dict[str, Any]],
    redact_sensitive: bool | None = None,
    *,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Verify event frame numbers against the PCAP and render a Markdown incident timeline."""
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
        "case_title": case_title[:120],
        "event_count": len(events),
        "redact_sensitive": should_redact,
    }

    try:
        validate_sandbox_separation(
            cfg.resolved_evidence_dir(),
            cfg.resolved_quarantine_dir(),
            cfg.resolved_audit_log(),
        )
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

        runner = TsharkRunner(cfg)
        requested_frames = {ev.frame_number for ev in parsed_events}
        valid_frames, truncated = _verify_requested_frames(runner, resolved, requested_frames)

        verified_events: list[TimelineEvent] = []
        unverified_set: set[int] = set()
        for ev in parsed_events:
            if ev.frame_number in valid_frames:
                verified_events.append(ev)
            else:
                unverified_set.add(ev.frame_number)

        verified_events.sort(key=lambda item: (item.timestamp_utc, item.frame_number))
        unverified_frames = sorted(unverified_set)

        render_title = cleaned_title
        render_events = verified_events
        if should_redact:
            render_title, _ = redact_text(cleaned_title, redact_private_ips=cfg.redact_private_ips)
            redacted_events: list[TimelineEvent] = []
            for ev in verified_events:
                r_ts, _ = redact_text(ev.timestamp_utc, redact_private_ips=cfg.redact_private_ips)
                r_phase, _ = redact_text(ev.phase, redact_private_ips=cfg.redact_private_ips)
                r_desc, _ = redact_text(ev.description, redact_private_ips=cfg.redact_private_ips)
                redacted_events.append(
                    TimelineEvent(
                        timestamp_utc=r_ts,
                        frame_number=ev.frame_number,
                        phase=r_phase,
                        description=r_desc,
                        severity=ev.severity,
                    )
                )
            render_events = redacted_events

        markdown_report = _render_timeline_markdown(
            case_title=render_title,
            evidence_file=evidence_file,
            evidence_sha256=evidence_sha256,
            verified_events=render_events,
            unverified_frames=unverified_frames,
        )

        data = BuildTimelineData(
            case_title=render_title,
            verified_event_count=len(render_events),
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
            truncated=truncated,
            redacted=should_redact,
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
