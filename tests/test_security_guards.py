"""Unit tests for security boundaries, redaction, audit logging, and TsharkRunner."""

from __future__ import annotations

import io
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from packettrace_mcp.config import Settings
from packettrace_mcp.engines.anomaly_rules import detect_port_scan
from packettrace_mcp.engines.ioc_extractor import is_private_ip, shannon_entropy
from packettrace_mcp.engines.tshark_runner import TsharkRunner
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.security.guards import (
    MAX_DISPLAY_FILTER_LEN,
    SecurityGuardError,
    resolve_evidence_path,
    validate_display_filter,
    validate_tshark_fields,
)
from packettrace_mcp.security.redactor import redact_payload, redact_text

VALID_PCAP_HEADER = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20
VALID_PCAPNG_HEADER = b"\x0a\x0d\x0d\x0a" + b"\x00" * 20


# ---------------------------------------------------------------------------
# Path Jail & Argument Injection Guards
# ---------------------------------------------------------------------------


def test_resolve_evidence_path_accepts_valid_pcap_and_pcapng(tmp_path: Path) -> None:
    p1 = tmp_path / "case1.pcap"
    p1.write_bytes(VALID_PCAP_HEADER)
    resolved, fmt = resolve_evidence_path(tmp_path, "case1.pcap")
    assert resolved == p1.resolve()
    assert fmt == "pcap"

    p2 = tmp_path / "case2.pcapng"
    p2.write_bytes(VALID_PCAPNG_HEADER)
    _, fmt2 = resolve_evidence_path(tmp_path, "case2.pcapng")
    assert fmt2 == "pcapng"


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "../secret.pcap",
        "..\\secret.pcap",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "-r",
        "-o",
        "--version",
        "-evil.pcap",
        " -r",
        "sub/file.pcap",
        "file\x00.pcap",
        "\x00",
        "case.pcap\n",
        "bad;cmd.pcap",
    ],
)
def test_resolve_evidence_path_blocks_traversal_null_and_flags(
    tmp_path: Path,
    bad_name: str,
) -> None:
    with pytest.raises(SecurityGuardError) as exc:
        resolve_evidence_path(tmp_path, bad_name)
    assert exc.value.code == "INVALID_PATH"


def test_resolve_evidence_path_blocks_symlink_escape(tmp_path: Path) -> None:
    jail = tmp_path / "evidence"
    jail.mkdir()
    outside = tmp_path / "outside.pcap"
    outside.write_bytes(VALID_PCAP_HEADER)

    escape_link = jail / "escape.pcap"
    escape_link.symlink_to(outside)

    with pytest.raises(SecurityGuardError) as exc:
        resolve_evidence_path(jail, "escape.pcap")
    assert exc.value.code == "INVALID_PATH"

    # Broken/dangling symlink pointing outside jail must also fail with INVALID_PATH
    dangling_link = jail / "dangling.pcap"
    dangling_link.symlink_to(tmp_path / "nonexistent_secret.pcap")
    with pytest.raises(SecurityGuardError) as exc2:
        resolve_evidence_path(jail, "dangling.pcap")
    assert exc2.value.code == "INVALID_PATH"


def test_resolve_evidence_path_blocks_symlink_to_leading_dash_filename(tmp_path: Path) -> None:
    jail = tmp_path / "evidence"
    jail.mkdir()
    dash_target = jail / "-injected.pcap"
    dash_target.write_bytes(VALID_PCAP_HEADER)

    innocent_link = jail / "innocent.pcap"
    innocent_link.symlink_to(dash_target)

    with pytest.raises(SecurityGuardError) as exc:
        resolve_evidence_path(jail, "innocent.pcap")
    assert exc.value.code == "INVALID_PATH"


def test_resolve_evidence_path_blocks_non_pcap_magic(tmp_path: Path) -> None:
    fake = tmp_path / "fake.pcap"
    fake.write_text("not a pcap file - plain text masquerading as pcap", encoding="utf-8")
    with pytest.raises(SecurityGuardError) as exc:
        resolve_evidence_path(tmp_path, "fake.pcap")
    assert exc.value.code == "INVALID_PCAP"

    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(SecurityGuardError) as exc2:
        resolve_evidence_path(tmp_path, "empty.pcap")
    assert exc2.value.code == "INVALID_PCAP"


# ---------------------------------------------------------------------------
# Display Filter & Tshark Field Validation
# ---------------------------------------------------------------------------


def test_validate_display_filter_checks_length_and_control_chars() -> None:
    assert validate_display_filter("") == ""
    assert validate_display_filter("tcp.port == 80 && http") == "tcp.port == 80 && http"
    assert validate_display_filter("a" * MAX_DISPLAY_FILTER_LEN) == "a" * MAX_DISPLAY_FILTER_LEN

    for bad_filter in [
        "tcp\n; rm -rf /",
        "tcp\n",
        "\ntcp",
        "tcp\r\nhttp",
        "tcp\x00http",
        "tcp\thttp",
        "a" * (MAX_DISPLAY_FILTER_LEN + 1),
        "a" * 600,
    ]:
        with pytest.raises(SecurityGuardError) as exc:
            validate_display_filter(bad_filter)
        assert exc.value.code == "INVALID_FILTER"


def test_validate_tshark_fields() -> None:
    assert validate_tshark_fields(["frame.number", "_ws.col.Info", "ip.src"]) == [
        "frame.number",
        "_ws.col.Info",
        "ip.src",
    ]
    for bad_fields in [
        [],
        ["-r"],
        ["ip.src;whoami"],
        ["ip.src\n"],
        ["ip..src"],
        ["frame.number"] * 26,
    ]:
        with pytest.raises(SecurityGuardError) as exc:
            validate_tshark_fields(bad_fields)
        assert exc.value.code == "INVALID_FILTER"


# ---------------------------------------------------------------------------
# Redaction (Basic/Bearer Auth, Cookie, PASS, RFC1918 Private IPs)
# ---------------------------------------------------------------------------


def test_redactor_masks_auth_basic_bearer_cookies_pass_and_private_ips() -> None:
    sample = (
        "GET /admin HTTP/1.1\r\n"
        "Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=\r\n"
        "Proxy-Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig\r\n"
        "Cookie: session=abc123; csrf=xyz789\r\n"
        "Set-Cookie: sid=topsecret; HttpOnly\r\n"
        "PASS SuperSecretFtpPass!\r\n"
        "Request: PASS InlineFtpSecret99\r\n"
        "AUTH PLAIN AHVzZXIAcGFzcw==\r\n"
        "Src: 10.0.0.10 -> 172.16.5.4 -> 172.31.255.1 -> 192.168.1.50\r\n"
        "Public: 8.8.8.8 172.15.0.1 172.32.0.1 203.0.113.45\r\n"
    )

    redacted, changed = redact_text(sample, redact_private_ips=False)
    assert changed is True
    assert "YWRtaW46U3VwZXJTZWNyZXQxMjM=" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9.secret.sig" not in redacted
    assert "session=abc123" not in redacted
    assert "sid=topsecret" not in redacted
    assert "SuperSecretFtpPass!" not in redacted
    assert "InlineFtpSecret99" not in redacted
    assert "AHVzZXIAcGFzcw==" not in redacted
    assert "[REDACTED_AUTH]" in redacted
    assert "[REDACTED_COOKIE]" in redacted
    assert "[REDACTED_SECRET]" in redacted
    # Private IPs untouched when redact_private_ips=False
    assert "10.0.0.10" in redacted
    assert "172.16.5.4" in redacted
    assert "192.168.1.50" in redacted

    redacted_ip, changed_ip = redact_text(sample, redact_private_ips=True)
    assert changed_ip is True
    for priv in ("10.0.0.10", "172.16.5.4", "172.31.255.1", "192.168.1.50"):
        assert priv not in redacted_ip
    assert redacted_ip.count("[REDACTED_PRIVATE_IP]") == 4
    # Public / non-RFC1918 IPs must remain intact
    for pub in ("8.8.8.8", "172.15.0.1", "172.32.0.1", "203.0.113.45"):
        assert pub in redacted_ip


def test_redact_payload_recurses_nested_structures() -> None:
    payload = {
        "headers": ["Authorization: Bearer tok_12345", "Cookie: a=b"],
        "meta": {"ip": "192.168.10.20", "count": 3},
    }
    redacted, changed = redact_payload(payload, redact_private_ips=True)
    assert changed is True
    assert "tok_12345" not in redacted["headers"][0]
    assert "a=b" not in redacted["headers"][1]
    assert redacted["meta"]["ip"] == "[REDACTED_PRIVATE_IP]"
    assert redacted["meta"]["count"] == 3


# ---------------------------------------------------------------------------
# TsharkRunner Safety (Exit Code != 0, Timeout, Output Cap, Arg Injection)
# ---------------------------------------------------------------------------


class _FakePopen:
    """Minimal Popen double for testing TsharkRunner streaming and error paths."""

    def __init__(
        self,
        *,
        returncode: int = 0,
        stdout: bytes = b"",
        stderr: bytes = b"",
        hang: bool = False,
    ) -> None:
        self.returncode: int | None = None if hang else returncode
        self._final_rc = returncode
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self._hang = hang
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self._hang and not (self.terminated or self.killed):
            raise subprocess.TimeoutExpired(cmd=["tshark"], timeout=timeout or 0)
        if self.returncode is None:
            self.returncode = self._final_rc
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


def test_tshark_runner_handles_nonzero_exit_without_leaking_host_paths(tmp_path: Path) -> None:
    evidence_dir = tmp_path / "secret_host_evidence"
    evidence_dir.mkdir()
    settings = Settings(evidence_dir=evidence_dir, quarantine_dir=tmp_path / "q")
    runner = TsharkRunner(settings)

    fake_proc = _FakePopen(
        returncode=2,
        stdout=b"",
        stderr=f"tshark: File {evidence_dir / 'bad.pcap'} is corrupted".encode(),
    )
    with patch("subprocess.Popen", return_value=fake_proc):
        with pytest.raises(SecurityGuardError) as exc:
            runner.run_tshark(["-r", str(evidence_dir / "bad.pcap")])

    assert exc.value.code == "TSHARK_ERROR"
    assert "exit code 2" in exc.value.message
    assert str(evidence_dir) not in exc.value.message
    assert "<sandbox>" in exc.value.message


def test_tshark_runner_handles_timeout_expired(tmp_path: Path) -> None:
    settings = Settings(evidence_dir=tmp_path, timeout_sec=2)
    runner = TsharkRunner(settings)

    fake_proc = _FakePopen(hang=True)
    with patch("subprocess.Popen", return_value=fake_proc):
        with pytest.raises(SecurityGuardError) as exc:
            runner.run_tshark(["-r", str(tmp_path / "case.pcap")])

    assert exc.value.code == "TIMEOUT"
    assert "2s" in exc.value.message
    assert fake_proc.terminated is True


def test_tshark_runner_handles_missing_binary(tmp_path: Path) -> None:
    settings = Settings(evidence_dir=tmp_path, tshark_path="/nonexistent/bin/tshark")
    runner = TsharkRunner(settings)

    with patch("subprocess.Popen", side_effect=FileNotFoundError("not found")):
        with pytest.raises(SecurityGuardError) as exc:
            runner.run_tshark(["-r", str(tmp_path / "case.pcap")])

    assert exc.value.code == "TSHARK_NOT_FOUND"
    assert "/nonexistent/bin/" not in exc.value.message


def test_tshark_runner_truncates_stdout_exceeding_max_output_bytes(tmp_path: Path) -> None:
    cap = 4096
    settings = Settings(evidence_dir=tmp_path, max_output_bytes=cap)
    runner = TsharkRunner(settings)

    oversized = b"A" * (cap + 2048)
    fake_proc = _FakePopen(returncode=0, stdout=oversized, stderr=b"")

    def _fake_popen(argv: list[str], **_kwargs: Any) -> _FakePopen:
        assert "-n" in argv
        return fake_proc

    with patch("subprocess.Popen", side_effect=_fake_popen):
        result = runner.run_tshark(["-r", str(tmp_path / "big.pcap")])

    assert result.truncated is True
    assert len(result.stdout.encode("utf-8")) == cap
    assert result.returncode == 0


def test_tshark_runner_blocks_leading_dash_and_nul_argument_injection(tmp_path: Path) -> None:
    settings = Settings(evidence_dir=tmp_path)
    runner = TsharkRunner(settings)

    with pytest.raises(SecurityGuardError) as exc1:
        runner.run_tshark(["-r", "-evil.pcap"])
    assert exc1.value.code == "INVALID_PATH"

    with pytest.raises(SecurityGuardError) as exc2:
        runner.run_tshark(["-r", str(tmp_path / "-evil.pcap")])
    assert exc2.value.code == "INVALID_PATH"

    with pytest.raises(SecurityGuardError) as exc3:
        runner.run_capinfos(["-Tm", str(tmp_path / "-evil.pcap")])
    assert exc3.value.code == "INVALID_PATH"

    with pytest.raises(SecurityGuardError) as exc4:
        runner.run_tshark(["-r", "safe.pcap\x00.txt"])
    assert exc4.value.code == "INVALID_PATH"


# ---------------------------------------------------------------------------
# Forensic Audit Logger & Pure-Python Helper Checks
# ---------------------------------------------------------------------------


def test_audit_logger_and_sha256(tmp_path: Path) -> None:
    ev = tmp_path / "sample.pcap"
    ev.write_bytes(VALID_PCAP_HEADER)
    digest = compute_sha256(ev)
    assert len(digest) == 64

    log_path = tmp_path / "audit_log.jsonl"
    logger = ForensicAuditLogger(log_path)
    logger.record(
        tool="pcap_overview",
        arguments={"filename": "sample.pcap"},
        status="ok",
        duration_ms=12.34,
        evidence_file="sample.pcap",
        evidence_sha256=digest,
    )
    entries = logger.read_for_sha256(digest)
    assert len(entries) == 1
    assert entries[0]["tool"] == "pcap_overview"


def test_entropy_private_ip_and_port_scan_detector() -> None:
    assert shannon_entropy("aaaaaaaaaa") == 0.0
    assert shannon_entropy("a1b2c3d4e5f6g7h8i9j0k1l2m3n4") > 3.5
    assert is_private_ip("192.168.1.10") is True
    assert is_private_ip("8.8.8.8") is False

    records = [(i + 1, "192.168.1.50", "10.0.0.10", 20 + i) for i in range(20)]
    findings = detect_port_scan(records, threshold=15)
    assert len(findings) == 1
    assert findings[0].rule_id == "PORT_SCAN_SYN"
    assert len(findings[0].evidence_frames) == 20
