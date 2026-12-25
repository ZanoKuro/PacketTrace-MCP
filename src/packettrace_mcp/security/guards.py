"""Security boundary checks: path jail, PCAP magic bytes, and filter sanitization."""

from __future__ import annotations

import re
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
MAX_DISPLAY_FILTER_LEN = 512


class SecurityGuardError(Exception):
    """Raised when an input fails a security policy check."""

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code: ErrorCode = code
        self.message = message


def detect_pcap_format(path: Path) -> Literal["pcap", "pcapng"]:
    """Validate that a file starts with a known PCAP or PCAPNG magic header."""
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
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
    resolved), symlinks escaping the jail (including dangling symlinks), and
    files without valid PCAP/PCAPNG magic bytes.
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

    if resolved.name.startswith("-"):
        raise SecurityGuardError(
            "INVALID_PATH",
            "Resolved evidence filename must not start with '-'.",
        )

    if not resolved.exists():
        raise SecurityGuardError("NOT_FOUND", f"Evidence file not found: {filename}")

    if not resolved.is_file():
        raise SecurityGuardError("INVALID_PATH", "Target path is not a regular file.")

    fmt = detect_pcap_format(resolved)
    return resolved, fmt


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
