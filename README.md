# PacketTrace-MCP

[![CI](https://github.com/ZanoKuro/PacketTrace-MCP/actions/workflows/ci.yml/badge.svg)](https://github.com/ZanoKuro/PacketTrace-MCP/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ZanoKuro/PacketTrace-MCP)](https://github.com/ZanoKuro/PacketTrace-MCP/releases)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![MCP](https://img.shields.io/badge/Protocol-MCP%20%28stdio%29-black.svg)
![Typing: Mypy Strict](https://img.shields.io/badge/mypy-strict-blue.svg)

**PacketTrace-MCP** is a security-hardened, forensic-grade **Model Context Protocol (MCP) Server** for deterministic `.pcap` / `.pcapng` network forensics and SOC/DFIR triage.

Instead of letting an LLM hallucinate over raw packet dumps, PacketTrace-MCP enforces a **Tool-First & Forensic Integrity** design:
- **Deterministic extraction:** Packet parsing, stream reassembly, object carving, and 5-rule anomaly detection run exclusively through `tshark` / `capinfos` (`shell=False`) and pure-Python analyzers.
- **Grounded evidence:** Every tool response includes `evidence_file` (basename only), `evidence_sha256`, concrete `evidence_frames`, UTC timestamps, and explicit `truncated` / `redacted` flags.
- **AppSec-hardened MCP boundary:** Read-only evidence path jail, PCAP/PCAPNG magic-byte verification, flag allowlists, display-filter sanitization, streaming output/timeout caps, non-executable quarantine (`0o600`), and default-on secret redaction.
- **Chain of custody:** Every tool invocation appends a structured, redacted JSONL entry to an isolated audit trail exposed via the MCP Resource `dfir://case/{sha256}/audit`.

**Stack:** Python 3.11+ · Official MCP SDK (`FastMCP`) · Pydantic v2 · Wireshark CLI (`tshark` / `capinfos`) · Docker (non-root `forensic`) · GitHub Actions CI (`ruff`, `mypy --strict`, `pytest` — 107 passing tests).

---

## Architecture

```text
[MCP Client: Claude Desktop / VS Code / Gemini CLI / Codex]
                    | (JSON-RPC 2.0 over stdio)
                    v
      +---------------------------------------------+
      |          PacketTrace-MCP Server             |  (Python 3.11+ / FastMCP)
      +---------------------------------------------+
      | 1. Security & Policy Gate (security/)       |
      |    -> Path Jail (RO), Filter/Field Guards,  |
      |       Default Redactor, Sandbox Separation  |
      | 2. Forensic Audit Logger (security/audit)   |
      |    -> Append-only JSONL + SHA-256 Binding   |
      | 3. Deterministic Engines (engines/)         |
      |    -> Streaming TsharkRunner (shell=False), |
      |       IoC Extractor, 5 Anomaly Heuristics   |
      +---------------------------------------------+
            |                                 |
            v                                 v
  [./evidence/*.pcap (RO, 0550)]   [./quarantine/ (0700, no-exec 0600)]
                                   [./audit/audit_log.jsonl (0700)]
```

---

## MCP Capabilities

### Tools (8)

| # | Tool | Phase | Key Parameters | Forensic Output & Guarantees |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `list_evidence` | Intake | *(none)* | Lists valid `.pcap`/`.pcapng` files in the read-only sandbox with size, UTC mtime, magic-verified format, and SHA-256 (skips dotfiles, leading-dash names, and escaping symlinks). |
| 2 | `pcap_overview` | Triage | `filename`, `top_n=10`, `redact_sensitive` | High-level summary via `capinfos` + `tshark` (`io,phs`, `endpoints,ip`, `conv,tcp`, `conv,udp`): packet count, duration, UTC window, protocol hierarchy, top talkers, and top ports. |
| 3 | `search_packets` | Triage / Hunt | `filename`, `display_filter=""`, `fields`, `limit=50`, `offset=0`, `redact_sensitive` | Filters packets with a sanitized Wireshark display filter (`<= 512` printable ASCII) and validated field allowlist; returns paginated compact JSON rows with automatic secret redaction. |
| 4 | `follow_stream` | Deep Dive | `filename`, `protocol="tcp"`, `stream_id=0`, `max_bytes=16384`, `redact_sensitive` | Reassembles `tcp`, `udp`, `http`, or `smtp` streams by stream index; redacts credentials/cookies/tokens *before* byte-boundary truncation. |
| 5 | `extract_iocs` | Enrichment | `filename`, `include_private_ips=False`, `max_items_per_category=100`, `redact_sensitive` | Deterministically extracts and deduplicates external/private IPs, DNS queries (with Shannon entropy), HTTP hosts/URIs/User-Agents, TLS SNIs, and SMTP/IMF entities, each citing exact frame numbers. |
| 6 | `detect_anomalies` | Detection | `filename`, `port_scan_threshold=15`, `dns_entropy_threshold=3.5`, `dns_min_suspicious_queries=10`, `http_error_spike_threshold=10`, `redact_sensitive` | Pure-Python deterministic rules over extracted `tshark` TSV: `PORT_SCAN_SYN`, `DNS_TUNNELING`, `CLEARTEXT_CREDENTIALS`, `HTTP_ERROR_SPIKE`, and `C2_BEACON_PERIODIC` — each citing concrete `evidence_frames`. |
| 7 | `carve_objects` | Forensics | `filename`, `protocol="http"`, `max_files=20` | Exports embedded objects from `http`, `imf` (SMTP MIME), or `smb` into an isolated quarantine subdirectory with sanitized filenames, `0o600` non-executable permissions, SHA-256, and magic-byte classification (PE/MZ, ELF, Shebang, PDF, ZIP, PNG). Never executes carved files. |
| 8 | `build_timeline` | Reporting | `filename`, `case_title`, `events`, `redact_sensitive` | Verifies every cited `frame_number` against the capture's actual packet count (rejecting out-of-range hallucinated frames), redacts sensitive strings, and renders a structured Markdown incident timeline. |

### Resource (1)

| URI Template | Description |
| :--- | :--- |
| `dfir://case/{sha256}/audit` | Returns the bounded JSON forensic audit trail (timestamps, tools, redacted arguments, status, duration) for a validated 64-hex-character evidence SHA-256. |

### Playbook Prompts (2)

| Prompt | Arguments | Workflow |
| :--- | :--- | :--- |
| `soc_triage_playbook` | `filename` | Standard 5-step SOC/DFIR workflow: `pcap_overview` -> `extract_iocs` -> `detect_anomalies` -> `search_packets` / `follow_stream` -> frame-verified `build_timeline`. |
| `smtp_phishing_playbook` | `filename` | Focused email phishing triage: filter `smtp or imf` -> `extract_iocs` -> `follow_stream(protocol="smtp")` -> `carve_objects(protocol="imf")` -> `build_timeline`. |

---

## Sample Investigation Transcript

Below is a real execution trace captured directly from PacketTrace-MCP against the synthetic DFIR fixture `attack_scan_http.pcap` (generated via `python tests/fixtures/generate_pcaps.py --out evidence/`).

### Step 1 — `pcap_overview(filename="attack_scan_http.pcap", top_n=5)`

```json
{
  "ok": true,
  "tool": "pcap_overview",
  "evidence_file": "attack_scan_http.pcap",
  "evidence_sha256": "bbd6c3a3888e27a767a68aaed4f5c78903ae4d4e1e8826c12b435aa896b9b569",
  "truncated": false,
  "redacted": true,
  "data": {
    "packet_count": 52,
    "duration_seconds": 4.019999,
    "first_packet_utc": "2023-11-14T22:13:20Z",
    "last_packet_utc": "2023-11-14T22:13:24.019999Z",
    "protocols": [
      { "protocol": "eth", "frames": 52, "bytes": 4355 },
      { "protocol": "ip", "frames": 52, "bytes": 4355 },
      { "protocol": "tcp", "frames": 52, "bytes": 4355 },
      { "protocol": "http", "frames": 26, "bytes": 2951 }
    ],
    "top_talkers": [
      { "ip": "192.168.1.50", "frames": 52, "bytes": 4355 },
      { "ip": "10.0.0.10", "frames": 52, "bytes": 4355 }
    ],
    "top_ports": [
      { "protocol": "tcp", "port": 80, "frames": 32 },
      { "protocol": "tcp", "port": 20, "frames": 1 },
      { "protocol": "tcp", "port": 21, "frames": 1 }
    ]
  }
}
```

### Step 2 — `detect_anomalies(filename="attack_scan_http.pcap")`

```json
{
  "ok": true,
  "tool": "detect_anomalies",
  "evidence_file": "attack_scan_http.pcap",
  "evidence_sha256": "bbd6c3a3888e27a767a68aaed4f5c78903ae4d4e1e8826c12b435aa896b9b569",
  "truncated": false,
  "redacted": true,
  "data": {
    "findings": [
      {
        "rule_id": "PORT_SCAN_SYN",
        "severity": "HIGH",
        "summary": "TCP SYN scan detected from 192.168.1.50 to 10.0.0.10 across 21 ports.",
        "confidence": 0.92,
        "entities": { "src_ip": "192.168.1.50", "dst_ip": "10.0.0.10", "distinct_ports": 21 },
        "evidence_frames": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]
      },
      {
        "rule_id": "CLEARTEXT_CREDENTIALS",
        "severity": "CRITICAL",
        "summary": "Cleartext HTTP credentials (Authorization: [REDACTED_AUTH]",
        "confidence": 0.98,
        "entities": { "protocol": "HTTP", "src_ip": "192.168.1.50", "dst_ip": "10.0.0.10", "occurrences": 1 },
        "evidence_frames": [24]
      },
      {
        "rule_id": "HTTP_ERROR_SPIKE",
        "severity": "MEDIUM",
        "summary": "HTTP 4xx/5xx error spike triggered by 192.168.1.50 against 10.0.0.10 (12 error responses).",
        "confidence": 0.85,
        "entities": { "error_count": 12, "status_codes": { "404": 8, "500": 4 } },
        "evidence_frames": [30, 32, 34, 36, 38, 40, 42, 44, 46, 48, 50, 52]
      }
    ]
  }
}
```

### Step 3 — `follow_stream(filename="attack_scan_http.pcap", protocol="tcp", stream_id=20)`

Notice that `Authorization: Basic ...` is automatically masked before reaching the LLM:

```json
{
  "ok": true,
  "tool": "follow_stream",
  "evidence_file": "attack_scan_http.pcap",
  "evidence_sha256": "bbd6c3a3888e27a767a68aaed4f5c78903ae4d4e1e8826c12b435aa896b9b569",
  "truncated": false,
  "redacted": true,
  "data": {
    "protocol": "tcp",
    "stream_id": 20,
    "client_endpoint": "192.168.1.50:51000",
    "server_endpoint": "10.0.0.10:80",
    "content": "131\nGET /admin/login HTTP/1.1\n\nHost: intranet.corp.local\n\nUser-Agent: curl/8.5.0\n\nAuthorization: Basic [REDACTED_AUTH]\n\n\n\n\n\t66\nHTTP/1.1 200 OK\n\nContent-Type: text/plain\n\nContent-Length: 2\n\n\n\nOK",
    "byte_length": 193
  }
}
```

### Step 4 — `build_timeline(...)` (Verified Markdown Output)

```markdown
# Incident Timeline: SOC Triage — TCP SYN Scan, Cleartext HTTP Auth & 4xx/5xx Spike

- **Evidence File:** `attack_scan_http.pcap`
- **Evidence SHA-256:** `bbd6c3a3888e27a767a68aaed4f5c78903ae4d4e1e8826c12b435aa896b9b569`
- **Verified Events:** 3
- **Rejected Unverified Frames:** 0

| Timestamp (UTC) | Frame | Phase | Severity | Description |
| :--- | :---: | :--- | :---: | :--- |
| `2023-11-14T22:13:20Z` | [Frame #1] | Reconnaissance | **HIGH** | TCP SYN port scan from 192.168.1.50 targeting 20 distinct ports on 10.0.0.10 (ports 20-39). |
| `2023-11-14T22:13:21.299999Z` | [Frame #24] | Credential Access | **CRITICAL** | Cleartext HTTP Basic Authorization sent to intranet.corp.local/admin/login (secret automatically redacted). |
| `2023-11-14T22:13:21.819998Z` | [Frame #30] | Discovery | **MEDIUM** | HTTP 404/500 error spike (12 error responses) indicating probing of /secret_* endpoints. |
```

---

## Security Architecture & Threat Model

PacketTrace-MCP is designed assuming untrusted, attacker-controlled `.pcap` inputs and prompt-injection risks against the calling LLM client. Every control below is backed by automated unit and regression tests:

| # | Threat Vector | Implemented Defense | Automated Test Coverage |
| :-: | :--- | :--- | :--- |
| 1 | **Command & Argument Injection (`tshark` / `capinfos`)** | Zero `shell=True` anywhere; strict flag allowlists in `TsharkRunner`; automatic `-n` (no DNS lookups) and `--` option terminator; blocks `-X` (Lua scripts), `-w`, `-i`, `-o`, and leading-dash filenames; empty `WIRESHARK_CONFIG_DIR`; `/usr/bin/dumpcap` disabled (`chmod 0000`) in Docker. | `test_tshark_runner_blocks_leading_dash_and_nul_argument_injection`, `test_capinfos_blocks_raw_leading_dash_argument_injection`, `test_capinfos_inserts_double_dash_and_tshark_enforces_flag_allowlist` |
| 2 | **Path Traversal, Symlink Escape & Evidence Tampering** | Strict read-only path jail (`resolve_evidence_path`); PCAP/PCAPNG magic-byte validation; blocks `..`, NUL bytes, Windows reserved device names (`CON`, `NUL`, `COM1`), and escaping symlinks; `validate_sandbox_separation` prevents writing quarantine/audit logs inside `EVIDENCE_DIR`; carved files sanitized via `sanitize_carved_filename` and isolated with non-executable `0o600` permissions; container runs as non-root `forensic` with `/app/evidence` (`0550`) and `/app/src` (`a-w`). | `test_resolve_evidence_path_blocks_traversal_null_and_flags`, `test_resolve_evidence_path_blocks_symlink_escape`, `test_resolve_evidence_path_blocks_non_pcap_magic`, `test_carve_objects_isolates_malicious_staged_files_and_symlinks`, `test_sandbox_separation_prevents_writing_into_readonly_evidence_dir`, `test_dockerfile_security_hardening_invariants` |
| 3 | **Secret & PII Leakage to Cloud LLMs** | Default-on recursive redaction (`PACKETTRACE_REDACT_DEFAULT=true`) masking `Authorization` (Basic/Bearer/Token/custom), `http.authbasic`, `Cookie`/`Set-Cookie`, `X-API-Key`, URL userinfo/query tokens, FTP `PASS`, multi-line SMTP `AUTH`, LDAP binds, and optional RFC1918/IPv6 ULA addresses (`PACKETTRACE_REDACT_PRIVATE_IPS`). Redaction executes *before* byte-boundary clipping in `follow_stream` and across audit log arguments. | `test_redactor_masks_auth_basic_bearer_cookies_pass_and_private_ips`, `test_search_packets_redacts_http_authbasic_decoded_password_on_real_pcap`, `test_redactor_masks_multiline_smtp_auth_custom_headers_urls_and_context_rows`, `test_follow_stream_redacts_before_max_bytes_boundary_clipping`, `test_audit_log_redacts_args_and_resource_rejects_invalid_sha256` |
| 4 | **Resource Exhaustion (OOM, Subprocess Hangs & ReDoS)** | Streaming dual-pipe reader in `TsharkRunner` enforces hard `max_output_bytes` and `timeout_sec` termination/kill without pipe deadlock; pagination (`limit`/`offset`) and early `-c` read caps; display filters capped at `<= 512` printable ASCII; linear-time regexes prevent catastrophic backtracking. | `test_tshark_runner_streaming_cap_kills_oversized_stdout_without_oom_or_deadlock`, `test_tshark_runner_kills_hung_subprocess_on_timeout`, `test_regexes_in_triage_and_redactor_are_linear_time_no_redos`, `test_validate_display_filter_checks_length_and_control_chars` |
| 5 | **LLM Hallucination, Truncated-Data Artifacts & Host Path Disclosure** | Every response binds basename `evidence_file` + `evidence_sha256`; `build_timeline` rejects frame numbers outside `1..packet_count`; truncated TSV tails are dropped (`drop_incomplete_last_line`) so partial lines never fabricate IPs/frames; append-only JSONL audit trail exposed via `dfir://case/{sha256}/audit`; structured errors scrub host paths (`<sandbox>`). | `test_mcp_e2e_four_step_investigation_and_audit_resource`, `test_build_timeline_verifies_high_frames_via_capinfos_and_redacts_secrets`, `test_tsv_parsers_drop_incomplete_last_line_on_truncation`, `test_tshark_runner_handles_nonzero_exit_without_leaking_host_paths` |

---

## Quickstart

### Prerequisites
- Python 3.11+
- Wireshark CLI (`tshark` and `capinfos`) on `PATH` (or configured via `PACKETTRACE_TSHARK_PATH` / `PACKETTRACE_CAPINFOS_PATH`).
  - **Ubuntu/Debian:** `sudo apt-get update && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark`
  - **Windows:** Install Wireshark and add `C:\Program Files\Wireshark` to `PATH`.

### Local Setup & Verification
```bash
# Create virtual environment and install with dev dependencies
uv venv
uv pip install -e ".[dev]"

# Copy environment template
cp .env.example .env

# Generate synthetic DFIR test fixtures (attack_scan_http, phishing_smtp, dns_tunnel)
python tests/fixtures/generate_pcaps.py --out evidence/

# Verify CLI, linting, strict typing, and full test suite
packettrace-mcp --help
ruff check src tests
mypy src
pytest -v

# Start MCP server over stdio
packettrace-mcp
```

### Docker (Hardened Non-Root Container)
The container image runs as non-root user `forensic`, pre-installs `tshark` / `capinfos` with `dumpcap` disabled (`0000`), keeps `/app/evidence` read-only (`0550`), isolates `/app/quarantine` and `/app/audit` (`0700`), and defines a `HEALTHCHECK` using `packettrace-mcp --help`.

```bash
docker build -t packettrace-mcp:latest .

docker run --rm -i \
  -v "$(pwd)/evidence:/app/evidence:ro" \
  -v "$(pwd)/quarantine:/app/quarantine" \
  -v "$(pwd)/audit:/app/audit" \
  packettrace-mcp:latest
```

### MCP Client Configuration
Ready-to-use client templates are included in `mcp_client_configs/`:
- `mcp_client_configs/claude_desktop_config.example.json`
- `mcp_client_configs/vscode_mcp.example.json`

---

## CI & Test Verification
GitHub Actions (`.github/workflows/ci.yml`) runs on Ubuntu with `tshark` installed:
1. `packettrace-mcp --help` CLI entrypoint check
2. `python tests/fixtures/generate_pcaps.py --out evidence/` (Scapy fixture generation)
3. `ruff check src tests`
4. `mypy src` (`strict = true`)
5. `pytest -v` (107 unit, security-regression, integration, and MCP SDK ClientSession E2E tests — verified both locally and inside the Linux Docker container as non-root `forensic`).

## License
MIT
