"""Forensic SHA-256 hashing and append-only JSONL audit logging."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packettrace_mcp.security.guards import SHA256_HEX_RE
from packettrace_mcp.security.redactor import redact_payload

DEFAULT_MAX_AUDIT_ENTRIES = 500


def compute_sha256(path: Path, chunk_size: int = 65_536) -> str:
    """Compute SHA-256 digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


class ForensicAuditLogger:
    """Append-only JSONL logger recording every MCP tool execution."""

    def __init__(
        self,
        log_path: Path,
        *,
        forbidden_dirs: tuple[Path, ...] = (),
    ) -> None:
        self.log_path = log_path
        self.forbidden_dirs = tuple(d.expanduser().resolve() for d in forbidden_dirs)

    def _is_forbidden_target(self) -> bool:
        resolved_log = self.log_path.expanduser().resolve(strict=False)
        return any(
            resolved_log == forbidden or resolved_log.is_relative_to(forbidden)
            for forbidden in self.forbidden_dirs
        )

    def record(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        status: str,
        duration_ms: float,
        evidence_file: str | None = None,
        evidence_sha256: str | None = None,
        error_code: str | None = None,
    ) -> None:
        if self._is_forbidden_target():
            return
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # Redact any secrets accidentally supplied inside arguments (e.g. display_filter).
        redacted_args, _ = redact_payload(arguments, redact_private_ips=False)
        entry = {
            "timestamp_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "tool": tool,
            "evidence_file": evidence_file,
            "evidence_sha256": evidence_sha256,
            "arguments": redacted_args,
            "status": status,
            "error_code": error_code,
            "duration_ms": round(duration_ms, 2),
        }
        payload_line = json.dumps(entry, ensure_ascii=False, default=str) + "\n"
        if os.name != "nt":
            flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.log_path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(payload_line)
        else:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(payload_line)

    def read_for_sha256(
        self,
        sha256: str,
        *,
        max_entries: int = DEFAULT_MAX_AUDIT_ENTRIES,
    ) -> list[dict[str, Any]]:
        if not sha256 or not SHA256_HEX_RE.fullmatch(sha256) or not self.log_path.exists():
            return []
        target_sha = sha256.lower()
        entries: list[dict[str, Any]] = []
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if (
                    isinstance(item, dict)
                    and str(item.get("evidence_sha256") or "").lower() == target_sha
                ):
                    entries.append(item)
                    if len(entries) >= max_entries:
                        break
        return entries
