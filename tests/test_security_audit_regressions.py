"""Principal AppSec & DFIR audit regression tests reproducing and verifying all patched issues."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from packettrace_mcp import server
from packettrace_mcp.config import Settings
from packettrace_mcp.engines.anomaly_rules import run_anomaly_detectors_on_tsv
from packettrace_mcp.engines.ioc_extractor import extract_iocs_from_tsv
from packettrace_mcp.engines.tshark_runner import CommandResult, TsharkRunner
from packettrace_mcp.security.audit import ForensicAuditLogger, compute_sha256
from packettrace_mcp.security.guards import (
    SAFE_FILENAME_RE,
    SecurityGuardError,
    resolve_evidence_path,
    sanitize_carved_filename,
    validate_quarantine_target,
    validate_sandbox_separation,
)
from packettrace_mcp.security.redactor import redact_payload, redact_text
from packettrace_mcp.tools.artifacts import build_timeline, carve_objects
from packettrace_mcp.tools.investigation import follow_stream
from packettrace_mcp.tools.triage import (
    _CONV_LINE_RE,
    _ENDPOINT_LINE_RE,
    parse_tshark_tsv,
    pcap_overview,
    search_packets,
)
from tests.fixtures.generate_pcaps import generate_all

VALID_PCAP_HEADER = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20


def _resolve_wireshark_binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    if os.name == "nt":
        candidate = Path(r"C:\Program Files\Wireshark") / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
    pytest.fail(f"Required Wireshark CLI binary not found: {name}")


# ---------------------------------------------------------------------------
# Category 1: Command Injection / Argument Injection (tshark & capinfos)
# ---------------------------------------------------------------------------


def test_capinfos_blocks_raw_leading_dash_argument_injection(tmp_path: Path) -> None:
    """Reproduces the former `if not last.startswith('-')` bypass in run_capinfos."""
    settings = Settings(evidence_dir=tmp_path, quarantine_dir=tmp_path / "q")
    runner = TsharkRunner(settings)

    for bad_args in [
        ["-Tm", "-evil.pcap"],
        ["-Tm", "--help"],
        ["-Tm", "--", "-evil.pcap"],
        ["-Tm", str(tmp_path / "-evil.pcap")],
        ["-X", "lua_script:evil.lua", str(tmp_path / "case.pcap")],
        ["-Tm", str(tmp_path.parent / "outside.pcap")],
    ]:
        with pytest.raises(SecurityGuardError) as exc:
            runner.run_capinfos(bad_args)
        assert exc.value.code in ("INVALID_PATH", "INVALID_FILTER")


def test_capinfos_inserts_double_dash_and_tshark_enforces_flag_allowlist(tmp_path: Path) -> None:
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    sample = ev_dir / "case.pcap"
    sample.write_bytes(VALID_PCAP_HEADER)
    settings = Settings(evidence_dir=ev_dir, quarantine_dir=tmp_path / "q")
    runner = TsharkRunner(settings)

    # Dangerous tshark flags must be blocked at runner boundary
    for bad_tshark_args in [
        ["-r", str(sample), "-X", "lua_script:evil.lua"],
        ["-r", str(sample), "-w", str(tmp_path / "dump.pcap")],
        ["-i", "eth0", "-r", str(sample)],
        ["-r", str(sample), "-o", "lua.enable:TRUE"],
        ["-r", str(sample), "--export-objects", "http,-evil"],
        ["-r", str(sample), "--export-objects", "http,/tmp/a,b"],
        ["-r", str(sample), "--export-objects", "dicom,/tmp/out"],
        ["-r", str(tmp_path / "outside.pcap")],
        ["-q", "-z", "io,phs"],  # missing -r input file
    ]:
        with pytest.raises(SecurityGuardError) as exc:
            runner.run_tshark(bad_tshark_args)
        assert exc.value.code in ("INVALID_PATH", "INVALID_FILTER")

    # Verify -n is automatically injected for tshark and -- for capinfos
    captured_argvs: list[list[str]] = []

    class _RecordingPopen:
        def __init__(self, argv: list[str], **kwargs: Any) -> None:
            assert kwargs.get("shell") is False
            captured_argvs.append(argv)
            self.returncode = 0
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"")

        def poll(self) -> int:
            return 0

        def wait(self, timeout: float | None = None) -> int:
            _ = timeout
            return 0

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

    with patch("subprocess.Popen", side_effect=_RecordingPopen):
        runner.run_tshark(["-r", str(sample), "-q"])
        runner.run_capinfos(["-Tm", "-c", str(sample)])

    assert captured_argvs[0][1] == "-n"
    assert "--" in captured_argvs[1]
    assert captured_argvs[1][-2] == "--"
    assert captured_argvs[1][-1] == str(sample)


# ---------------------------------------------------------------------------
# Category 2: Path Traversal / Symlink Escape (EVIDENCE_DIR & QUARANTINE_DIR)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "malicious_name",
    [
        "../../evil.sh",
        "..\\..\\..\\Windows\\System32\\evil.exe",
        "/etc/cron.d/backdoor",
        "C:\\Users\\admin\\evil.bat",
        "-rf",
        "--version",
        ".bashrc",
        "foo..bar..sh",
        "CON.exe",
        "NUL",
        "evil.sh\x00.txt",
        "evil.sh.",
        "../../../audit_log.jsonl",
        "   ",
        "...",
    ],
)
def test_sanitize_carved_filename_neutralizes_malicious_names(malicious_name: str) -> None:
    safe = sanitize_carved_filename(malicious_name, index=7)
    assert SAFE_FILENAME_RE.fullmatch(safe) is not None
    assert "/" not in safe and "\\" not in safe and ".." not in safe
    assert not safe.startswith("-")
    assert not safe.startswith(".")
    assert not safe.endswith(".")
    assert "\x00" not in safe


def test_validate_quarantine_target_blocks_escapes_and_symlinks(tmp_path: Path) -> None:
    q_dir = tmp_path / "quarantine"
    q_dir.mkdir()
    sub = q_dir / "carve_http_abc123"
    sub.mkdir()

    for bad_name in ["../../evil.sh", "..\\evil.sh", "-rf", ".hidden", "CON.sh", "a/b.txt"]:
        with pytest.raises(SecurityGuardError) as exc:
            validate_quarantine_target(q_dir, sub, bad_name)
        assert exc.value.code == "INVALID_PATH"

    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    symlink_sub = q_dir / "sym_sub"
    symlink_sub.symlink_to(tmp_path)
    with pytest.raises(SecurityGuardError) as exc2:
        validate_quarantine_target(q_dir, symlink_sub, "safe.txt")
    assert exc2.value.code == "INVALID_PATH"


def test_carve_objects_isolates_malicious_staged_files_and_symlinks(tmp_path: Path) -> None:
    """Simulate a malicious/quirky tshark export containing nested dirs, symlinks, and -flags."""
    ev_dir = tmp_path / "evidence"
    q_dir = tmp_path / "quarantine"
    audit_log = tmp_path / "audit" / "audit_log.jsonl"
    ev_dir.mkdir()
    pcap = ev_dir / "case.pcap"
    pcap.write_bytes(VALID_PCAP_HEADER)

    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET_HOST_FILE", encoding="utf-8")

    settings = Settings(evidence_dir=ev_dir, quarantine_dir=q_dir, audit_log=audit_log)

    def _fake_export(self: TsharkRunner, args: list[str]) -> CommandResult:
        _ = self
        export_spec = args[args.index("--export-objects") + 1]
        _, stage_str = export_spec.split(",", 1)
        stage_dir = Path(stage_str)
        # Write malicious staged entries: nested dir, leading-dash file, dotfile, symlink escape
        nested = stage_dir / "nested" / "sub"
        nested.mkdir(parents=True)
        (nested / "evil.sh").write_bytes(b"#!/bin/sh\nrm -rf /\n")
        (stage_dir / "-rf").write_bytes(b"MZ\x90\x00fakepe")
        (stage_dir / ".bashrc").write_bytes(b"echo pwned\n")
        (stage_dir / "escape.txt").symlink_to(outside_secret)
        return CommandResult(stdout="", stderr="", returncode=0, truncated=False)

    with patch.object(TsharkRunner, "run_tshark", _fake_export):
        res = carve_objects("case.pcap", protocol="http", max_files=10, settings=settings)

    assert res["ok"] is True
    subdir = q_dir / res["data"]["quarantine_subdir"]
    artifacts = res["data"]["artifacts"]
    assert len(artifacts) == 3  # escape.txt symlink must be dropped!

    for art in artifacts:
        assert SAFE_FILENAME_RE.fullmatch(art["filename"]) is not None
        assert not art["filename"].startswith(("-", "."))
        dest = subdir / art["filename"]
        assert dest.is_file() and not dest.is_symlink()
        dest.resolve().relative_to(subdir.resolve())
        if os.name != "nt":
            assert stat.S_IMODE(dest.stat().st_mode) == 0o600

    # Ensure host file outside quarantine was never touched or copied
    assert outside_secret.read_text(encoding="utf-8") == "TOP_SECRET_HOST_FILE"
    assert not any((q_dir / "evil.sh").exists() or (tmp_path / "evil.sh").exists() for _ in [0])
    # Executable headers must be accurately flagged
    exec_types = {a["magic_type"] for a in artifacts if a["is_executable_header"]}
    assert {"Script/Shebang", "PE/MZ"} <= exec_types


def test_carve_objects_cleans_up_on_tshark_failure(tmp_path: Path) -> None:
    ev_dir = tmp_path / "evidence"
    q_dir = tmp_path / "quarantine"
    ev_dir.mkdir()
    (ev_dir / "case.pcap").write_bytes(VALID_PCAP_HEADER)
    settings = Settings(
        evidence_dir=ev_dir,
        quarantine_dir=q_dir,
        audit_log=tmp_path / "audit_log.jsonl",
    )

    with patch.object(
        TsharkRunner,
        "run_tshark",
        side_effect=SecurityGuardError("TIMEOUT", "Command exceeded timeout of 5s."),
    ):
        res = carve_objects("case.pcap", protocol="http", settings=settings)

    assert res["ok"] is False
    assert res["error"]["code"] == "TIMEOUT"
    # No empty/partial quarantine subdirectories leaked on failure
    assert list(q_dir.iterdir()) == []


def test_evidence_guards_block_reserved_names_and_list_evidence_hardening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ev_dir = tmp_path / "evidence"
    q_dir = tmp_path / "quarantine"
    ev_dir.mkdir()

    for bad_name in ["CON", "NUL.pcap", "AUX.pcap", "COM1.pcap", "LPT9.pcapng", "case.pcap."]:
        with pytest.raises(SecurityGuardError) as exc:
            resolve_evidence_path(ev_dir, bad_name)
        assert exc.value.code == "INVALID_PATH"

    # Populate evidence dir with valid pcap, escaping symlink, and symlink to leading-dash pcap
    valid_pcap = ev_dir / "legit.pcap"
    valid_pcap.write_bytes(VALID_PCAP_HEADER)
    dash_pcap = ev_dir / "-dash.pcap"
    dash_pcap.write_bytes(VALID_PCAP_HEADER)
    (ev_dir / "alias_dash.pcap").symlink_to(dash_pcap)
    outside = tmp_path / "outside.pcap"
    outside.write_bytes(VALID_PCAP_HEADER)
    (ev_dir / "escape.pcap").symlink_to(outside)

    monkeypatch.setenv("PACKETTRACE_EVIDENCE_DIR", str(ev_dir))
    monkeypatch.setenv("PACKETTRACE_QUARANTINE_DIR", str(q_dir))
    monkeypatch.setenv("PACKETTRACE_AUDIT_LOG", str(tmp_path / "audit_log.jsonl"))

    listed = server.list_evidence()
    assert listed["ok"] is True
    names = [item["filename"] for item in listed["data"]["files"]]
    assert names == ["legit.pcap"]


def test_sandbox_separation_prevents_writing_into_readonly_evidence_dir(tmp_path: Path) -> None:
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    (ev_dir / "case.pcap").write_bytes(VALID_PCAP_HEADER)

    # Quarantine inside evidence dir must be rejected
    with pytest.raises(SecurityGuardError) as exc1:
        validate_sandbox_separation(ev_dir, ev_dir / "quarantine")
    assert exc1.value.code == "INVALID_PATH"

    # Audit log inside evidence dir must be rejected AND never written
    bad_audit = ev_dir / "audit_log.jsonl"
    bad_settings = Settings(
        evidence_dir=ev_dir,
        quarantine_dir=tmp_path / "quarantine",
        audit_log=bad_audit,
    )
    res = pcap_overview("case.pcap", settings=bad_settings)
    assert res["ok"] is False
    assert res["error"]["code"] == "INVALID_PATH"
    assert not bad_audit.exists()


# ---------------------------------------------------------------------------
# Category 3: ReDoS & Streaming OOM / Subprocess Hang Protection
# ---------------------------------------------------------------------------


def test_regexes_in_triage_and_redactor_are_linear_time_no_redos() -> None:
    """Reproduces former >1.5s quadratic ReDoS in _ENDPOINT_LINE_RE and _CONV_LINE_RE."""
    cases = [
        ("endpoint_colons", lambda: _ENDPOINT_LINE_RE.match(":" * 25_000 + "!")),
        ("conv_spaces", lambda: _CONV_LINE_RE.match("a <-> b 1 1" + " " * 25_000 + "x")),
        ("redactor_auth", lambda: redact_text("Authorization: Basic" + " " * 50_000 + "\n")),
        ("redactor_pass", lambda: redact_text("PASS" + " " * 50_000 + "\n")),
        ("redactor_cookie", lambda: redact_text("Cookie:" + " " * 50_000 + "\n")),
    ]
    for label, fn in cases:
        t0 = time.perf_counter()
        fn()
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert elapsed_ms < 250.0, f"{label} took {elapsed_ms:.1f}ms (suspected ReDoS)"


def test_tshark_runner_streaming_cap_kills_oversized_stdout_without_oom_or_deadlock(
    tmp_path: Path,
) -> None:
    """Spawn a real Python child streaming >20 MiB stdout + >128 KiB stderr; cap at 4 KiB."""
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    sample = ev_dir / "case.pcap"
    sample.write_bytes(VALID_PCAP_HEADER)

    cap = 4096
    settings = Settings(
        evidence_dir=ev_dir,
        quarantine_dir=tmp_path / "q",
        tshark_path=sys.executable,
        max_output_bytes=cap,
        timeout_sec=10,
    )
    runner = TsharkRunner(settings)

    # Stream large stderr AND stdout continuously; without streaming cap + dual readers,
    # subprocess.run would buffer megabytes in RAM or deadlock on stderr pipe.
    script = (
        "import sys; "
        "sys.stderr.buffer.write(b'E' * 131072); sys.stderr.buffer.flush(); "
        "chunk = b'X' * 16384\n"
        "for _ in range(2048):\n"
        "    sys.stdout.buffer.write(chunk)\n"
        "    sys.stdout.buffer.flush()\n"
    )
    t0 = time.perf_counter()
    res = runner._run([sys.executable, "-c", script])
    elapsed = time.perf_counter() - t0

    assert res.truncated is True
    assert res.returncode == 0
    assert len(res.stdout.encode("utf-8")) == cap
    assert elapsed < 5.0


def test_tshark_runner_kills_hung_subprocess_on_timeout(tmp_path: Path) -> None:
    settings = Settings(
        evidence_dir=tmp_path,
        quarantine_dir=tmp_path / "q",
        tshark_path=sys.executable,
        timeout_sec=2,
    )
    runner = TsharkRunner(settings)

    t0 = time.perf_counter()
    with pytest.raises(SecurityGuardError) as exc:
        runner._run([sys.executable, "-c", "import time; time.sleep(30)"])
    elapsed = time.perf_counter() - t0

    assert exc.value.code == "TIMEOUT"
    assert elapsed < 6.0


# ---------------------------------------------------------------------------
# Category 4: Forensic Integrity & Sensitive Data Redaction Leaks
# ---------------------------------------------------------------------------


def test_search_packets_redacts_http_authbasic_decoded_password_on_real_pcap(
    tmp_path: Path,
) -> None:
    """Reproduces the concrete plaintext leak via tshark's decoded http.authbasic field."""
    ev_dir = tmp_path / "evidence"
    generate_all(ev_dir)
    settings = Settings(
        evidence_dir=ev_dir,
        quarantine_dir=tmp_path / "quarantine",
        audit_log=tmp_path / "audit_log.jsonl",
        tshark_path=_resolve_wireshark_binary("tshark"),
        capinfos_path=_resolve_wireshark_binary("capinfos"),
        redact_default=True,
    )

    res = search_packets(
        "attack_scan_http.pcap",
        display_filter="http.authorization",
        fields=["frame.number", "http.authbasic"],
        redact_sensitive=True,
        settings=settings,
    )
    assert res["ok"] is True
    assert res["data"]["total_returned"] == 1
    row = res["data"]["packets"][0]
    assert "SuperSecret123" not in str(row)
    assert "admin:" not in str(row)
    assert row["http.authbasic"] == "[REDACTED_SECRET]"


def test_redactor_masks_multiline_smtp_auth_custom_headers_urls_and_context_rows() -> None:
    smtp_stream = (
        "EHLO client.local\r\n"
        "250-AUTH LOGIN PLAIN\r\n"
        "AUTH LOGIN\r\n"
        "334 VXNlcm5hbWU6\r\n"
        "dXNlckBleGFtcGxlLmNvbQ==\r\n"
        "334 UGFzc3dvcmQ6\r\n"
        "U3VwZXJTZWNyZXRQYXNzMTIz\r\n"
        "235 Authentication succeeded\r\n"
    )
    redacted_smtp, changed = redact_text(smtp_stream)
    assert changed is True
    # Server 334 challenges remain for DFIR visibility; client base64 creds are masked!
    assert "334 VXNlcm5hbWU6" in redacted_smtp
    assert "334 UGFzc3dvcmQ6" in redacted_smtp
    assert "dXNlckBleGFtcGxlLmNvbQ==" not in redacted_smtp
    assert "U3VwZXJTZWNyZXRQYXNzMTIz" not in redacted_smtp
    assert redacted_smtp.count("[REDACTED_SECRET]") == 2

    # Custom Authorization schemes, API keys, URL userinfo, query params, IPv6 private
    mixed = (
        "Authorization: Token ghp_SecretGitHubToken123\r\n"
        "Authorization: CustomScheme raw_secret_val\r\n"
        "X-API-Key: sk_live_987654321\r\n"
        "GET https://admin:MyPass99@api.example.test/v1?access_token=jwt_abc&api_key=k_99 "
        "HTTP/1.1\r\n"
        "Cookie:\r\n"
        "X-Normal-Header: keep-me-intact\r\n"
        "IPv6 internal: fd12:3456:789a::1 and fe80::1ff:fe23:4567:890a\r\n"
    )
    redacted_mixed, changed_mixed = redact_text(mixed, redact_private_ips=True)
    assert changed_mixed is True
    for leaked in (
        "ghp_SecretGitHubToken123",
        "raw_secret_val",
        "sk_live_987654321",
        "MyPass99",
        "jwt_abc",
        "k_99",
        "fd12:3456:789a::1",
        "fe80::1ff:fe23:4567:890a",
    ):
        assert leaked not in redacted_mixed
    # Empty Cookie: line must NOT eat CRLF and redact X-Normal-Header!
    assert "X-Normal-Header: keep-me-intact" in redacted_mixed

    # Context-dependent tshark row fields (FTP PASS, SMTP AUTH, LDAP simple)
    rows = [
        {"ftp.request.command": "PASS", "ftp.request.arg": "FtpSecretPass!"},
        {"ftp.request.command": "RETR", "ftp.request.arg": "public_report.pdf"},
        {"smtp.req.command": "AUTH", "smtp.req.parameter": "PLAIN AHVzZXIAcGFzcw=="},
        {"ldap.simple": "LdapBindSecret99", "http.cookie_pair": "sid=abc123"},
    ]
    redacted_rows, rows_changed = redact_payload(rows)
    assert rows_changed is True
    assert redacted_rows[0]["ftp.request.arg"] == "[REDACTED_SECRET]"
    assert redacted_rows[1]["ftp.request.arg"] == "public_report.pdf"
    assert redacted_rows[2]["smtp.req.parameter"] == "PLAIN [REDACTED_SECRET]"
    assert redacted_rows[3]["ldap.simple"] == "[REDACTED_SECRET]"
    assert redacted_rows[3]["http.cookie_pair"] == "[REDACTED_COOKIE]"


def test_follow_stream_redacts_before_max_bytes_boundary_clipping(tmp_path: Path) -> None:
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    (ev_dir / "case.pcap").write_bytes(VALID_PCAP_HEADER)
    settings = Settings(
        evidence_dir=ev_dir,
        quarantine_dir=tmp_path / "q",
        audit_log=tmp_path / "audit_log.jsonl",
        redact_default=True,
    )

    padding = "A" * 230
    fake_stream = (
        "Node 0: 192.168.1.50:50000\n"
        "Node 1: 10.0.0.10:80\n"
        f"{padding}\r\n"
        "Authorization: Bearer VERY_SECRET_BOUNDARY_TOKEN_1234567890\r\n"
        "===================================================================\n"
    )
    with patch.object(
        TsharkRunner,
        "run_tshark",
        return_value=CommandResult(stdout=fake_stream, stderr="", returncode=0, truncated=False),
    ):
        res = follow_stream(
            "case.pcap",
            protocol="tcp",
            stream_id=0,
            max_bytes=256,
            redact_sensitive=True,
            settings=settings,
        )

    assert res["ok"] is True
    assert "VERY_SECRET" not in res["data"]["content"]
    assert res["data"]["byte_length"] <= 256


def test_tsv_parsers_drop_incomplete_last_line_on_truncation() -> None:
    """Prevent fabricated IPs/frame numbers when stdout is truncated mid-line."""
    truncated_ioc_tsv = (
        "frame.number\tip.src\tip.dst\tipv6.src\tipv6.dst\tdns.qry.name\tdns.qry.type\t"
        "http.host\thttp.request.method\thttp.request.uri\thttp.user_agent\t"
        "tls.handshake.extensions_server_name\timf.from\timf.to\timf.subject\t"
        "smtp.req.command\tsmtp.req.parameter\n"
        "1\t10.0.0.1\t203.0.113.10\t\t\t\t\t\t\t\t\t\t\t\t\t\t\n"
        "2\t10.0.0.1\t203.0.113.4"  # cut mid-IP!
    )
    ioc_data, _ = extract_iocs_from_tsv(
        truncated_ioc_tsv,
        include_private_ips=False,
        drop_incomplete_last_line=True,
    )
    ext_ips = [item.value for item in ioc_data.external_ips]
    assert ext_ips == ["203.0.113.10"]
    assert "203.0.113.4" not in ext_ips

    truncated_search_tsv = "frame.number\tip.dst\n1\t203.0.113.10\n2\t203.0.113.4"
    rows = parse_tshark_tsv(
        truncated_search_tsv,
        ["frame.number", "ip.dst"],
        drop_incomplete_last_line=True,
    )
    assert len(rows) == 1
    assert rows[0]["ip.dst"] == "203.0.113.10"

    truncated_anom_tsv = (
        "frame.number\tframe.time_epoch\tip.src\tip.dst\ttcp.dstport\ttcp.flags.syn\t"
        "tcp.flags.ack\tdns.qry.name\thttp.authorization\thttp.response.code\t"
        "ftp.request.command\tsmtp.req.command\tsmtp.req.parameter\n"
        "50\t1700000000\t10.0.0.1\t10.0.0.2\t80\t0\t1\t\tBasic dXNlcjpwYXNz\t\t\t\t"  # no newline
    )
    assert run_anomaly_detectors_on_tsv(truncated_anom_tsv, drop_incomplete_last_line=True) == []


def test_build_timeline_verifies_high_frames_via_capinfos_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    """Prevent false unverified-frame rejection on large PCAPs and redact timeline secrets."""
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    (ev_dir / "huge.pcap").write_bytes(VALID_PCAP_HEADER)
    settings = Settings(
        evidence_dir=ev_dir,
        quarantine_dir=tmp_path / "q",
        audit_log=tmp_path / "audit_log.jsonl",
        redact_default=True,
    )

    fake_capinfos = CommandResult(
        stdout="File name,Number of packets\nhuge.pcap,100000\n",
        stderr="",
        returncode=0,
        truncated=False,
    )
    events = [
        {
            "timestamp_utc": "2026-01-01T00:00:01Z",
            "frame_number": 95000,
            "phase": "Credential Access",
            "description": "Saw Authorization: Bearer TopSecretTimelineToken in HTTP request",
            "severity": "CRITICAL",
        },
        {
            "timestamp_utc": "2026-01-01T00:00:02Z",
            "frame_number": 100001,
            "phase": "Impact",
            "description": "Out-of-range hallucinated frame",
            "severity": "HIGH",
        },
    ]
    with patch.object(TsharkRunner, "run_capinfos", return_value=fake_capinfos):
        res = build_timeline(
            "huge.pcap",
            case_title="Case with Cookie: sid=SecretTitleCookie",
            events=events,
            settings=settings,
        )

    assert res["ok"] is True
    assert res["redacted"] is True
    assert res["data"]["verified_event_count"] == 1
    assert res["data"]["unverified_frames"] == [100001]
    assert "TopSecretTimelineToken" not in res["data"]["markdown_report"]
    assert "SecretTitleCookie" not in res["data"]["markdown_report"]
    assert "[Frame #95000]" in res["data"]["markdown_report"]


def test_audit_log_redacts_args_and_resource_rejects_invalid_sha256(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    log_path = tmp_path / "audit_log.jsonl"
    ev = tmp_path / "sample.pcap"
    ev.write_bytes(VALID_PCAP_HEADER)
    sha = compute_sha256(ev)

    logger = ForensicAuditLogger(log_path)
    logger.record(
        tool="search_packets",
        arguments={"display_filter": 'Authorization: Bearer SecretFilterToken123'},
        status="ok",
        duration_ms=5.0,
        evidence_file="sample.pcap",
        evidence_sha256=sha,
    )
    raw_log = log_path.read_text(encoding="utf-8")
    assert "SecretFilterToken123" not in raw_log
    assert "[REDACTED_AUTH]" in raw_log

    monkeypatch.setenv("PACKETTRACE_AUDIT_LOG", str(log_path))
    bad_res = json.loads(server.get_case_audit_log("not-a-valid-sha256"))
    assert bad_res["ok"] is False
    assert bad_res["error"]["code"] == "INVALID_FILTER"


def test_dockerfile_security_hardening_invariants() -> None:
    dockerfile = Path(__file__).resolve().parents[1] / "Dockerfile"
    content = dockerfile.read_text(encoding="utf-8")

    # Audit log must NOT live inside quarantine directory
    assert "PACKETTRACE_AUDIT_LOG=/app/audit/audit_log.jsonl" in content
    assert "/app/quarantine/audit_log.jsonl" not in content
    # Evidence directory must be read-only (0550) for forensic user, not chown -R forensic /app
    assert "chown -R forensic:forensic /app" not in content
    assert "chmod 0550 /app/evidence" in content
    assert "chmod -R a-w /app/src" in content
    assert "chmod 0700 /app/quarantine /app/audit" in content
    assert "chmod 0000 /usr/bin/dumpcap" in content
    assert "apt-get install -y --no-install-recommends tshark" in content
    assert "USER forensic" in content
    assert "HEALTHCHECK" in content
    assert '["packettrace-mcp", "--help"]' in content


def test_ci_workflow_runs_required_verification_steps() -> None:
    ci_file = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
    content = ci_file.read_text(encoding="utf-8")

    assert "DEBIAN_FRONTEND=noninteractive" in content
    assert "tshark" in content
    assert "generate_pcaps.py" in content
    assert "ruff check src tests" in content
    assert "mypy src" in content
    assert "pytest -v" in content


def test_cli_help_and_version_exit_cleanly_without_blocking(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch.object(server.mcp, "run") as mock_run:
        with pytest.raises(SystemExit) as help_exc:
            server.main(["--help"])
        assert help_exc.value.code == 0
        help_out = capsys.readouterr().out
        assert "packettrace-mcp" in help_out

        with pytest.raises(SystemExit) as ver_exc:
            server.main(["--version"])
        assert ver_exc.value.code == 0
        ver_out = capsys.readouterr().out
        assert "packettrace-mcp" in ver_out

        mock_run.assert_not_called()
