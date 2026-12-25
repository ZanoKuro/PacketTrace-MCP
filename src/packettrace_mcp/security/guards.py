"""Security boundary checks: path jail, quarantine guards, PCAP headers, and filter validation."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Literal

from packettrace_mcp.models import ErrorCode

# Standard PCAP (LE/BE, microsecond/nanosecond) and PCAPNG Section Header Block magic bytes
PCAP_MAGICS: dict[bytes, Literal["pcap", "pcapng"]] = {
    b"\xd4\xc3\xb2\xa1": "pcap",  # little-endian microsecond
    b"\xa1\xb2\xc3\xd4": "pcap",  # big-endian microsecond
    b"\x4d\x3c\xb2\xa1": "pcap",  # little-endian nanosecond
    b"\xa1\xb2\x3c\x4d": "pcap",  # big-endian nanosecond
    b"\x0a\x0d\x0d\x0a": "pcapng",  # PCAPNG Section Header Block
}

# Use \Z (not $) so trailing newlines can never bypass regex matching.
SAFE_FILENAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
SAFE_FIELD_RE = re.compile(r"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}\Z")
SHA256_HEX_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_CARVED_UNSAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
MAX_DISPLAY_FILTER_LEN = 512

# Reserved DOS/Windows device names that can hang or redirect I/O on Windows hosts.
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class SecurityGuardError(Exception):
    """Raised when an input fails a security policy check."""

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: ErrorCode = code
        self.message = message


def _is_windows_reserved_name(filename: str) -> bool:
    stem = filename.split(".", 1)[0].upper()
    return stem in _WINDOWS_RESERVED_NAMES


def detect_pcap_format(path: Path) -> Literal["pcap", "pcapng"]:
    """Validate that a regular file starts with a known PCAP or PCAPNG magic header."""
    try:
        with path.open("rb") as fh:
            # Verify regular file on the open descriptor to prevent FIFO/device TOCTOU hangs.
            fd_stat = os.fstat(fh.fileno())
            if not stat.S_ISREG(fd_stat.st_mode):
                raise SecurityGuardError("INVALID_PATH", "Target path is not a regular file.")
            magic = fh.read(4)
    except SecurityGuardError:
        raise
    except OSError as exc:
        raise SecurityGuardError(
            "INVALID_PCAP",
            "Unable to read evidence file header.",
        ) from exc

    fmt = PCAP_MAGICS.get(magic)
    if fmt is None:
        raise SecurityGuardError(
            "INVALID_PCAP",
            "File does not have a valid PCAP or PCAPNG magic header.",
        )
    return fmt


def resolve_evidence_path(
    evidence_dir: Path,
    filename: str,
) -> tuple[Path, Literal["pcap", "pcapng"]]:
    """Resolve a user-supplied evidence filename safely within evidence_dir.

    Blocks path traversal, absolute paths, leading-dash filenames (both raw and
    resolved), Windows reserved device names, symlinks escaping the jail
    (including dangling symlinks), and files without valid PCAP/PCAPNG magic bytes.
    """
    if not filename or "\x00" in filename:
        raise SecurityGuardError(
            "INVALID_PATH",
            "Filename is empty or contains invalid characters.",
        )

    if filename.startswith("-") or filename.lstrip().startswith("-"):
        raise SecurityGuardError("INVALID_PATH", "Filename must not start with '-'.")

    if "/" in filename or "\\" in filename or ".." in filename:
        raise SecurityGuardError("INVALID_PATH", "Subdirectories and path traversal are forbidden.")

    if filename.endswith(".") or _is_windows_reserved_name(filename):
        raise SecurityGuardError(
            "INVALID_PATH",
            "Filename uses a disallowed reserved name or trailing dot.",
        )

    if not SAFE_FILENAME_RE.fullmatch(filename):
        raise SecurityGuardError(
            "INVALID_PATH",
            "Filename contains disallowed characters (allowed: letters, digits, '.', '_', '-').",
        )

    jail = evidence_dir.expanduser().resolve()
    candidate = jail / filename

    # Resolve before checking existence so dangling symlinks pointing outside
    # the jail are rejected as INVALID_PATH instead of acting as an existence oracle.
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise SecurityGuardError(
            "INVALID_PATH",
            "Unable to resolve evidence path safely.",
        ) from exc

    try:
        resolved.relative_to(jail)
    except ValueError as exc:
        raise SecurityGuardError(
            "INVALID_PATH",
            "Resolved path escapes the configured evidence directory.",
        ) from exc

    if (
        resolved.name.startswith("-")
        or resolved.name.endswith(".")
        or _is_windows_reserved_name(resolved.name)
    ):
        raise SecurityGuardError(
            "INVALID_PATH",
            "Resolved evidence filename is disallowed.",
        )

    if not resolved.exists():
        raise SecurityGuardError("NOT_FOUND", f"Evidence file not found: {filename}")

    if not resolved.is_file():
        raise SecurityGuardError("INVALID_PATH", "Target path is not a regular file.")

    fmt = detect_pcap_format(resolved)
    return resolved, fmt


def sanitize_carved_filename(
    raw_name: str,
    *,
    index: int = 1,
    used_names: set[str] | None = None,
) -> str:
    """Sanitize an untrusted carved object filename into a flat, safe basename.

    Strips path traversal (`../`, `..\\`), drive prefixes, NUL/control bytes,
    leading dots/dashes, Windows reserved device names, and disallowed symbols.
    """
    cleaned = "".join(ch for ch in raw_name if ord(ch) >= 32 and ord(ch) != 127)
    # Split on both POSIX and Windows path separators and keep only the final segment.
    segments = [seg for seg in re.split(r"[/\\]+", cleaned) if seg and seg not in (".", "..")]
    basename = segments[-1] if segments else ""

    basename = _CARVED_UNSAFE_CHARS_RE.sub("_", basename)
    while ".." in basename:
        basename = basename.replace("..", "_")
    basename = basename.lstrip(".-_").rstrip(". ")

    if not basename or not basename[0].isalnum() or _is_windows_reserved_name(basename):
        suffix = f"_{basename}" if basename else ".bin"
        basename = f"artifact_{index:03d}{suffix}"

    # Enforce maximum length while preserving a short safe extension if present.
    max_len = 100
    if len(basename) > max_len:
        dot_idx = basename.rfind(".")
        if 0 < dot_idx < len(basename) - 1 and (len(basename) - dot_idx) <= 16:
            ext = basename[dot_idx:]
            basename = basename[: max_len - len(ext)].rstrip(".") + ext
        else:
            basename = basename[:max_len].rstrip(".")

    if not SAFE_FILENAME_RE.fullmatch(basename) or _is_windows_reserved_name(basename):
        basename = f"artifact_{index:03d}.bin"

    if used_names is not None:
        candidate = basename
        counter = 1
        while candidate.lower() in used_names:
            dot_idx = basename.rfind(".")
            if 0 < dot_idx < len(basename) - 1:
                stem = basename[:dot_idx][:88]
                ext = basename[dot_idx:]
                candidate = f"{stem}_{counter}{ext}"
            else:
                candidate = f"{basename[:88]}_{counter}"
            counter += 1
        used_names.add(candidate.lower())
        return candidate

    return basename


def validate_quarantine_target(quarantine_dir: Path, subdir: Path, filename: str) -> Path:
    """Validate that a carved artifact destination lies strictly inside quarantine subdir."""
    if not filename or "\x00" in filename:
        raise SecurityGuardError("INVALID_PATH", "Carved filename is empty or invalid.")
    if (
        "/" in filename
        or "\\" in filename
        or ".." in filename
        or filename.startswith("-")
        or filename.startswith(".")
        or filename.endswith(".")
        or _is_windows_reserved_name(filename)
        or not SAFE_FILENAME_RE.fullmatch(filename)
    ):
        raise SecurityGuardError("INVALID_PATH", "Carved filename failed safety validation.")

    q_root = quarantine_dir.expanduser().resolve()
    if subdir.is_symlink():
        raise SecurityGuardError("INVALID_PATH", "Quarantine subdirectory must not be a symlink.")
    sub_resolved = subdir.resolve(strict=False)
    try:
        sub_resolved.relative_to(q_root)
    except ValueError as exc:
        raise SecurityGuardError(
            "INVALID_PATH",
            "Quarantine subdirectory escapes configured quarantine directory.",
        ) from exc
    if sub_resolved == q_root:
        raise SecurityGuardError(
            "INVALID_PATH",
            "Carved artifacts must be isolated inside a dedicated quarantine subdirectory.",
        )

    target = sub_resolved / filename
    if target.is_symlink():
        raise SecurityGuardError("INVALID_PATH", "Quarantine target must not be a symlink.")
    target_resolved = target.resolve(strict=False)
    try:
        target_resolved.relative_to(sub_resolved)
        target_resolved.relative_to(q_root)
    except ValueError as exc:
        raise SecurityGuardError(
            "INVALID_PATH",
            "Quarantine target escapes isolated quarantine directory.",
        ) from exc
    return target_resolved


def validate_sandbox_separation(
    evidence_dir: Path,
    quarantine_dir: Path,
    audit_log: Path | None = None,
) -> None:
    """Ensure writable quarantine/audit paths never overlap read-only evidence storage."""
    ev_root = evidence_dir.expanduser().resolve()
    q_root = quarantine_dir.expanduser().resolve()

    if q_root == ev_root or q_root.is_relative_to(ev_root) or ev_root.is_relative_to(q_root):
        raise SecurityGuardError(
            "INVALID_PATH",
            "Quarantine directory must not overlap with the read-only evidence directory.",
        )

    if audit_log is not None:
        audit_resolved = audit_log.expanduser().resolve()
        if audit_resolved == ev_root or audit_resolved.is_relative_to(ev_root):
            raise SecurityGuardError(
                "INVALID_PATH",
                "Audit log path must not reside inside the read-only evidence directory.",
            )


def validate_sha256(value: str) -> str:
    """Validate that a string is a 64-character hexadecimal SHA-256 digest."""
    if not value or not SHA256_HEX_RE.fullmatch(value):
        raise SecurityGuardError(
            "INVALID_FILTER",
            "Expected a valid 64-character hexadecimal SHA-256 digest.",
        )
    return value.lower()


def validate_display_filter(display_filter: str) -> str:
    """Validate a Wireshark display filter string."""
    if not display_filter:
        return ""

    if len(display_filter) > MAX_DISPLAY_FILTER_LEN:
        raise SecurityGuardError(
            "INVALID_FILTER",
            f"Display filter exceeds maximum length of {MAX_DISPLAY_FILTER_LEN} characters.",
        )

    # Check every raw character BEFORE stripping so leading/trailing control chars
    # such as '\n', '\r', '\t', or '\x00' are strictly rejected.
    for ch in display_filter:
        code = ord(ch)
        if code < 32 or code > 126:
            raise SecurityGuardError(
                "INVALID_FILTER",
                "Display filter must contain printable ASCII characters only.",
            )

    return display_filter.strip(" ")


def validate_tshark_fields(fields: list[str]) -> list[str]:
    """Ensure requested tshark -e field names match safe identifier rules."""
    if not fields:
        raise SecurityGuardError("INVALID_FILTER", "At least one field must be specified.")
    if len(fields) > 25:
        raise SecurityGuardError("INVALID_FILTER", "Maximum 25 fields allowed per query.")

    validated: list[str] = []
    for field in fields:
        if (
            not field
            or "\x00" in field
            or field.startswith("-")
            or ".." in field
            or not SAFE_FIELD_RE.fullmatch(field)
        ):
            raise SecurityGuardError("INVALID_FILTER", f"Disallowed tshark field name: {field}")
        validated.append(field)
    return validated
