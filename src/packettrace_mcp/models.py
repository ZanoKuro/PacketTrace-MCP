"""Shared Pydantic models for MCP tool responses and errors."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ErrorCode = Literal[
    "INVALID_PATH",
    "INVALID_PCAP",
    "INVALID_FILTER",
    "TSHARK_NOT_FOUND",
    "TSHARK_ERROR",
    "TIMEOUT",
    "NOT_FOUND",
    "INTERNAL_ERROR",
]


class ToolErrorDetail(BaseModel):
    code: ErrorCode
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class ToolErrorResponse(BaseModel):
    ok: Literal[False] = False
    tool: str
    error: ToolErrorDetail


class ToolSuccessResponse(BaseModel):
    ok: Literal[True] = True
    tool: str
    evidence_file: str | None = None
    evidence_sha256: str | None = None
    truncated: bool = False
    redacted: bool = False
    data: dict[str, Any]


class EvidenceFileInfo(BaseModel):
    filename: str
    size_bytes: int
    modified_utc: str
    sha256: str
    format: Literal["pcap", "pcapng"]


class ProtocolStat(BaseModel):
    protocol: str
    frames: int = Field(ge=0)
    bytes: int = Field(ge=0)


class TopTalkerStat(BaseModel):
    ip: str
    frames: int = Field(ge=0)
    bytes: int = Field(ge=0)


class TopPortStat(BaseModel):
    protocol: str
    port: int = Field(ge=0, le=65535)
    frames: int = Field(ge=0)


class PcapOverviewData(BaseModel):
    packet_count: int = Field(ge=0)
    duration_seconds: float | None = None
    first_packet_utc: str | None = None
    last_packet_utc: str | None = None
    protocols: list[ProtocolStat] = Field(default_factory=list)
    top_talkers: list[TopTalkerStat] = Field(default_factory=list)
    top_ports: list[TopPortStat] = Field(default_factory=list)


class SearchPacketsData(BaseModel):
    total_returned: int = Field(ge=0)
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    packets: list[dict[str, Any]] = Field(default_factory=list)


class FollowStreamData(BaseModel):
    protocol: Literal["tcp", "udp", "http", "smtp"]
    stream_id: int = Field(ge=0)
    client_endpoint: str | None = None
    server_endpoint: str | None = None
    content: str
    byte_length: int = Field(ge=0)


class IocCountItem(BaseModel):
    value: str
    count: int = Field(ge=1)
    sample_frames: list[int] = Field(default_factory=list)


class DnsQueryIoc(BaseModel):
    domain: str
    qtype: str
    count: int = Field(ge=1)
    max_label_entropy: float = Field(ge=0.0)
    sample_frames: list[int] = Field(default_factory=list)


class HttpHostIoc(BaseModel):
    host: str
    count: int = Field(ge=1)
    sample_frames: list[int] = Field(default_factory=list)


class HttpUriIoc(BaseModel):
    uri: str
    method: str
    count: int = Field(ge=1)
    sample_frames: list[int] = Field(default_factory=list)


class SmtpEntityIoc(BaseModel):
    sender: str | None = None
    recipient: str | None = None
    subject: str | None = None
    frame: int = Field(ge=1)


class ExtractIocsData(BaseModel):
    external_ips: list[IocCountItem] = Field(default_factory=list)
    private_ips: list[IocCountItem] = Field(default_factory=list)
    dns_queries: list[DnsQueryIoc] = Field(default_factory=list)
    http_hosts: list[HttpHostIoc] = Field(default_factory=list)
    http_uris: list[HttpUriIoc] = Field(default_factory=list)
    user_agents: list[IocCountItem] = Field(default_factory=list)
    tls_sni: list[IocCountItem] = Field(default_factory=list)
    smtp_entities: list[SmtpEntityIoc] = Field(default_factory=list)


class AnomalyFinding(BaseModel):
    rule_id: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    summary: str
    confidence: float = Field(ge=0.0, le=1.0)
    entities: dict[str, Any] = Field(default_factory=dict)
    evidence_frames: list[int] = Field(default_factory=list)


class TimelineEvent(BaseModel):
    timestamp_utc: str
    frame_number: int = Field(ge=1)
    phase: str
    description: str
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = "INFO"


class CarvedArtifactInfo(BaseModel):
    filename: str
    size_bytes: int = Field(ge=0)
    sha256: str
    magic_type: str
    is_executable_header: bool


class CarveObjectsData(BaseModel):
    quarantine_subdir: str
    artifacts: list[CarvedArtifactInfo] = Field(default_factory=list)


class BuildTimelineData(BaseModel):
    case_title: str
    verified_event_count: int = Field(ge=0)
    unverified_frames: list[int] = Field(default_factory=list)
    markdown_report: str


def ok_response(
    tool: str,
    data: dict[str, Any],
    *,
    evidence_file: str | None = None,
    evidence_sha256: str | None = None,
    truncated: bool = False,
    redacted: bool = False,
) -> dict[str, Any]:
    return ToolSuccessResponse(
        tool=tool,
        evidence_file=evidence_file,
        evidence_sha256=evidence_sha256,
        truncated=truncated,
        redacted=redacted,
        data=data,
    ).model_dump()


def error_response(
    tool: str,
    code: ErrorCode,
    message: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return ToolErrorResponse(
        tool=tool,
        error=ToolErrorDetail(code=code, message=message, details=details or {}),
    ).model_dump()
