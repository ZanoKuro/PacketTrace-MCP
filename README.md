# PacketTrace-MCP

**PacketTrace-MCP** is a security-hardened **Model Context Protocol (MCP) Server** for deterministic `.pcap` / `.pcapng` network forensics and DFIR triage.

Instead of letting an LLM hallucinate over raw packet dumps, PacketTrace-MCP follows a **Tool-First & Forensic Integrity** architecture:
- **Deterministic extraction:** All packet parsing, stream reassembly, object carving, and anomaly scoring run through `tshark` (`shell=False`) and pure-Python analyzers.
- **Grounded evidence:** Every tool response includes file `sha256`, `frame_number` citations, UTC timestamps, and explicit truncation flags.
- **Forensic & AppSec guards:** Read-only evidence path jail, PCAP/PCAPNG magic-byte validation, display-filter sanitization, subprocess timeouts, output caps, and optional PII/secret redaction.
- **Chain of custody:** Every tool invocation is logged to an append-only `audit_log.jsonl` accessible via an MCP Resource (`dfir://case/{sha256}/audit`).

## Architecture

```text
[MCP Client: VS Code / Claude / Gemini CLI / Codex]
                    | (JSON-RPC over stdio)
                    v
      +-------------------------------+
      |      PacketTrace-MCP Server   |  (Python 3.11+ / FastMCP)
      +-------------------------------+
      | 1. Security & Policy Gate     | -> Path Jail (RO), Filter Sanitizer, Redactor
      | 2. Forensic Audit Logger      | -> Append-only JSONL + SHA-256 Integrity
      | 3. Deterministic Engines      | -> tshark/capinfos (shell=False) + Python Rules
      +-------------------------------+
                    |
                    v
  [./evidence/*.pcap (Read-Only)]   [./quarantine/ (Carved Artifacts, No-Exec)]
```

## Quickstart (Local)

### Prerequisites
- Python 3.11+
- Wireshark CLI (`tshark` and `capinfos`) installed and available on `PATH` (or configured via `PACKETTRACE_TSHARK_PATH`).
  - **Windows:** Install Wireshark and add `C:\Program Files\Wireshark` to `PATH`.
  - **Ubuntu/Debian:** `sudo apt update && sudo apt install -y tshark`

### Install & Run
```bash
# Using uv (recommended)
uv venv
uv pip install -e ".[dev]"

# Copy environment template
cp .env.example .env

# Generate synthetic DFIR test fixtures
python tests/fixtures/generate_pcaps.py --out evidence/

# Run test suite & static checks
pytest
ruff check src tests
mypy src

# Start MCP server (stdio)
packettrace-mcp
```

## Quickstart (Docker)

```bash
docker build -t packettrace-mcp:latest .
docker run --rm -i \
  -v "$(pwd)/evidence:/app/evidence:ro" \
  -v "$(pwd)/quarantine:/app/quarantine" \
  packettrace-mcp:latest
```

## MCP Client Configuration
See sample configurations in `mcp_client_configs/`:
- `mcp_client_configs/claude_desktop_config.example.json`
- `mcp_client_configs/vscode_mcp.example.json`

## Implementation Status & Roadmap

### Completed
- **Core Security & Forensic Engine:** Read-only evidence path jail, PCAP/PCAPNG magic-byte validation, leading-dash argument-injection blocking, display-filter & field allowlist sanitization, bounded `tshark`/`capinfos` subprocess runner (`shell=False`, timeout & output byte caps), credential/cookie/RFC1918 redaction, and append-only JSONL forensic audit logging.
- **MCP Capabilities (Live):**
  - Tools: `list_evidence`, `pcap_overview`, `search_packets`
  - Resource: `dfir://case/{sha256}/audit`
  - Playbook Prompts: `soc_triage_playbook`, `smtp_phishing_playbook`
- **Synthetic DFIR Test Fixtures & CI:** Automated Scapy PCAP generators (`attack_scan_http.pcap`, `phishing_smtp.pcap`, `dns_tunnel.pcap`), `tshark` verification tests, security boundary test suite, and GitHub Actions CI (`ruff`, `mypy --strict`, `pytest`).

### Planned Next Milestones
- **Deep Investigation Tools:** `follow_stream` (`tcp`/`udp`/`http`/`smtp`) and deterministic `extract_iocs` (IPs, DNS queries with Shannon entropy, HTTP URIs/hosts/User-Agents, TLS SNI, SMTP entities).
- **Deterministic Anomaly Detection:** `detect_anomalies` covering TCP SYN port scanning, high-entropy DNS tunneling, cleartext credentials, HTTP 4xx/5xx error spikes, and periodic C2 beaconing.
- **Artifact Carving & Incident Timeline:** `carve_objects` (isolated non-executable quarantine with SHA-256 & magic inspection) and `build_timeline` (frame-verified Markdown/JSON reporting).
- **End-to-End MCP Protocol Verification & Container Hardening:** Full stdio client-server E2E tests and production Docker image validation.
