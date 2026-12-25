"""Verification tests for synthetic DFIR PCAP fixtures using tshark."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from packettrace_mcp.config import get_settings
from packettrace_mcp.engines.ioc_extractor import shannon_entropy
from packettrace_mcp.security.guards import detect_pcap_format
from tests.fixtures.generate_pcaps import generate_all

MAX_FIXTURE_BYTES = 100 * 1024
EXPECTED_FIXTURES = (
    "attack_scan_http.pcap",
    "phishing_smtp.pcap",
    "dns_tunnel.pcap",
)
BASE32_OR_HEX_RE = re.compile(r"^[a-z0-9]+$")


def _find_tshark() -> str:
    """Resolve tshark executable from settings, PATH, or standard Windows install location."""
    configured = get_settings().tshark_path
    if configured and Path(configured).is_file():
        return configured
    found = shutil.which(configured or "tshark")
    if found:
        return found
    if os.name == "nt":
        win_default = Path(r"C:\Program Files\Wireshark\tshark.exe")
        if win_default.is_file():
            return str(win_default)
    pytest.fail("tshark executable not found on PATH or standard install location.")


def _run_tshark(tshark_bin: str, args: list[str]) -> str:
    completed = subprocess.run(
        [tshark_bin, *args],
        shell=False,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert completed.returncode == 0, f"tshark failed ({completed.returncode}): {completed.stderr}"
    return completed.stdout


@pytest.fixture(scope="module")
def generated_pcaps(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    out_dir = tmp_path_factory.mktemp("pcap_fixtures")
    paths = generate_all(out_dir)
    return {p.name: p for p in paths}


@pytest.mark.parametrize("filename", EXPECTED_FIXTURES)
def test_fixture_exists_under_100kb_and_no_malformed_packets(
    generated_pcaps: dict[str, Path],
    filename: str,
) -> None:
    tshark_bin = _find_tshark()
    pcap_path = generated_pcaps[filename]

    assert pcap_path.is_file()
    assert 0 < pcap_path.stat().st_size < MAX_FIXTURE_BYTES
    assert detect_pcap_format(pcap_path) == "pcap"

    # tshark reads the entire PCAP cleanly
    summary_out = _run_tshark(tshark_bin, ["-r", str(pcap_path)])
    packet_lines = [line for line in summary_out.splitlines() if line.strip()]
    assert len(packet_lines) > 0

    # Zero malformed packets reported by Wireshark dissectors
    malformed_out = _run_tshark(tshark_bin, ["-r", str(pcap_path), "-Y", "_ws.malformed"])
    assert malformed_out.strip() == "", f"Malformed packets found in {filename}:\n{malformed_out}"


def test_attack_scan_http_fixture_contents(generated_pcaps: dict[str, Path]) -> None:
    tshark_bin = _find_tshark()
    pcap = str(generated_pcaps["attack_scan_http.pcap"])

    # 20 SYN packets to 20 distinct ports from 192.168.1.50 -> 10.0.0.10 (excluding HTTP port 80)
    syn_out = _run_tshark(
        tshark_bin,
        [
            "-r",
            pcap,
            "-Y",
            "tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.src == 192.168.1.50 "
            "&& ip.dst == 10.0.0.10 && tcp.dstport != 80",
            "-T",
            "fields",
            "-e",
            "tcp.dstport",
        ],
    )
    ports = [int(p.strip()) for p in syn_out.splitlines() if p.strip()]
    assert len(ports) == 20
    assert len(set(ports)) == 20

    # HTTP session with exact Authorization: Basic header
    auth_out = _run_tshark(
        tshark_bin,
        ["-r", pcap, "-Y", "http.authorization", "-T", "fields", "-e", "http.authorization"],
    )
    assert "Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=" in auth_out

    # 12 HTTP 404/500 responses
    err_out = _run_tshark(
        tshark_bin,
        [
            "-r",
            pcap,
            "-Y",
            "http.response.code == 404 || http.response.code == 500",
            "-T",
            "fields",
            "-e",
            "http.response.code",
        ],
    )
    codes = [int(c.strip()) for c in err_out.splitlines() if c.strip()]
    assert len(codes) == 12
    assert 404 in codes
    assert 500 in codes


def test_phishing_smtp_fixture_contents(generated_pcaps: dict[str, Path]) -> None:
    tshark_bin = _find_tshark()
    pcap = str(generated_pcaps["phishing_smtp.pcap"])

    # Complete SMTP command sequence
    cmd_out = _run_tshark(
        tshark_bin,
        ["-r", pcap, "-Y", "smtp.req.command", "-T", "fields", "-e", "smtp.req.command"],
    )
    commands = [line.strip().upper() for line in cmd_out.splitlines() if line.strip()]
    for expected in ("EHLO", "MAIL", "RCPT", "DATA", "QUIT"):
        assert expected in commands

    # IMF headers parsed properly
    imf_out = _run_tshark(
        tshark_bin,
        [
            "-r",
            pcap,
            "-Y",
            "imf",
            "-T",
            "fields",
            "-e",
            "imf.from",
            "-e",
            "imf.to",
            "-e",
            "imf.subject",
        ],
    )
    assert "billing@fake-invoice.test" in imf_out
    assert "finance@victim.local" in imf_out
    assert "Urgent Overdue Invoice #8821" in imf_out

    # Stream contains MIME attachment invoice.txt
    stream_out = _run_tshark(tshark_bin, ["-r", pcap, "-q", "-z", "follow,tcp,ascii,0"])
    assert 'filename="invoice.txt"' in stream_out
    assert "SYNTHETIC_PHISHING_ATTACHMENT_CONTENT_SAFE_FOR_TEST" in stream_out


def test_dns_tunnel_fixture_contents(generated_pcaps: dict[str, Path]) -> None:
    tshark_bin = _find_tshark()
    pcap = str(generated_pcaps["dns_tunnel.pcap"])

    # 20 high-entropy DNS TXT/A queries to exfil.evil-example.test
    dns_out = _run_tshark(
        tshark_bin,
        [
            "-r",
            pcap,
            "-Y",
            "dns.qry.name",
            "-T",
            "fields",
            "-e",
            "dns.qry.name",
            "-e",
            "dns.qry.type",
        ],
    )
    rows = [line.split("\t") for line in dns_out.splitlines() if line.strip()]
    assert len(rows) == 20

    labels: set[str] = set()
    qtypes: set[str] = set()
    for qname, qtype in rows:
        assert qname.endswith(".exfil.evil-example.test")
        label = qname.split(".", 1)[0]
        assert len(label) >= 20
        assert BASE32_OR_HEX_RE.match(label)
        assert shannon_entropy(label) >= 3.5, f"Low entropy label {label}: {shannon_entropy(label)}"
        labels.add(label)
        qtypes.add(qtype)

    assert len(labels) == 20
    # DNS qtype 16 = TXT, 1 = A
    assert "16" in qtypes
    assert "1" in qtypes

    # 10 periodic TCP SYN beacons spaced exactly 5.0s apart
    beacon_out = _run_tshark(
        tshark_bin,
        [
            "-r",
            pcap,
            "-Y",
            "tcp.flags.syn == 1 && tcp.flags.ack == 0 && ip.dst == 198.51.100.77",
            "-T",
            "fields",
            "-e",
            "frame.time_epoch",
        ],
    )
    timestamps = [float(ts.strip()) for ts in beacon_out.splitlines() if ts.strip()]
    assert len(timestamps) == 10
    deltas = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]
    assert all(abs(delta - 5.0) < 1e-6 for delta in deltas)
