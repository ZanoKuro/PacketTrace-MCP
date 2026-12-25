"""Runtime configuration for PacketTrace-MCP."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Environment-backed server settings."""

    model_config = SettingsConfigDict(
        env_prefix="PACKETTRACE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    evidence_dir: Path = Field(default=Path("./evidence"))
    quarantine_dir: Path = Field(default=Path("./quarantine"))
    audit_log: Path = Field(default=Path("./audit_log.jsonl"))
    tshark_path: str = Field(default="tshark")
    capinfos_path: str = Field(default="capinfos")
    redact_default: bool = Field(default=True)
    redact_private_ips: bool = Field(default=False)
    max_output_bytes: int = Field(default=262_144, ge=4_096, le=4_194_304)
    timeout_sec: int = Field(default=15, ge=2, le=120)

    def resolved_evidence_dir(self) -> Path:
        return self.evidence_dir.expanduser().resolve()

    def resolved_quarantine_dir(self) -> Path:
        return self.quarantine_dir.expanduser().resolve()

    def resolved_audit_log(self) -> Path:
        return self.audit_log.expanduser().resolve()


def get_settings() -> Settings:
    """Return a fresh Settings instance."""
    return Settings()
