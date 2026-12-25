"""Forensic SHA-256 hashing and append-only JSONL audit logging."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def compute_sha256(path: Path, chunk_size: int = 65_536) -> str:
    """Compute SHA-256 digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


class ForensicAuditLogger:
    """Append-only JSONL logger recording every MCP tool execution."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path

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
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {
            "timestamp_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "tool": tool,
            "evidence_file": evidence_file,
            "evidence_sha256": evidence_sha256,
            "arguments": arguments,
            "status": status,
            "error_code": error_code,
            "duration_ms": round(duration_ms, 2),
        }
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")

    def read_for_sha256(self, sha256: str) -> list[dict[str, Any]]:
        if not sha256 or not self.log_path.exists():
            return []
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
                if isinstance(item, dict) and item.get("evidence_sha256") == sha256:
                    entries.append(item)
        return entries
