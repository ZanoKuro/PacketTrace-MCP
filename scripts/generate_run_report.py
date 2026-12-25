"""Generate a standalone offline HTML execution & verification report for PacketTrace-MCP.

Runs real live checks (environment, ruff, mypy, pytest, MCP introspection, live tool calls,
security guard matrix, MCP stdio JSON-RPC handshake, and forensic audit log) without hardcoding
or fabricating any results.
"""

from __future__ import annotations

import asyncio
import html
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "reports" / "execution_report.html"

# Ensure `src/` is importable when executed directly as `python scripts/generate_run_report.py`
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def _resolve_binary(name: str, env_var: str) -> str:
    """Resolve CLI binary from env var, PATH, or standard Windows Wireshark directory."""
    configured = os.environ.get(env_var, "").strip()
    if configured:
        if Path(configured).is_file():
            return configured
        found_cfg = shutil.which(configured)
        if found_cfg:
            return found_cfg

    found = shutil.which(name)
    if found:
        return found

    if os.name == "nt":
        candidate = Path(r"C:\Program Files\Wireshark") / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)

    return name


def _run_cmd(
    argv: list[str],
    *,
    timeout: int = 120,
    stdin_text: str | None = None,
    cwd: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Execute a subprocess safely with shell=False and capture timing + output."""
    start = time.perf_counter()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            shell=False,
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        duration_s = round(time.perf_counter() - start, 3)
        return {
            "ok": completed.returncode == 0,
            "returncode": completed.returncode,
            "stdout": completed.stdout or "",
            "stderr": completed.stderr or "",
            "duration_s": duration_s,
            "command": " ".join(argv),
        }
    except FileNotFoundError as exc:
        return {
            "ok": False,
            "returncode": 127,
            "stdout": "",
            "stderr": f"Executable not found: {Path(argv[0]).name} ({exc.strerror or 'missing'})",
            "duration_s": round(time.perf_counter() - start, 3),
            "command": " ".join(argv),
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "returncode": 124,
            "stdout": "",
            "stderr": f"Command timed out after {timeout}s.",
            "duration_s": round(time.perf_counter() - start, 3),
            "command": " ".join(argv),
        }


def collect_environment(tshark_bin: str, capinfos_bin: str) -> dict[str, Any]:
    """Collect real runtime environment and CLI versions."""
    tshark_res = _run_cmd([tshark_bin, "--version"], timeout=15)
    capinfos_res = _run_cmd([capinfos_bin, "--version"], timeout=15)

    tshark_ver = (
        tshark_res["stdout"].splitlines()[0].strip()
        if tshark_res["ok"] and tshark_res["stdout"].strip()
        else f"Unavailable ({tshark_res['stderr'].strip()[:120]})"
    )
    capinfos_ver = (
        capinfos_res["stdout"].splitlines()[0].strip()
        if capinfos_res["ok"] and capinfos_res["stdout"].strip()
        else f"Unavailable ({capinfos_res['stderr'].strip()[:120]})"
    )

    return {
        "generated_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "python_version": platform.python_version(),
        "os_info": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "tshark_version": tshark_ver,
        "capinfos_version": capinfos_ver,
        "tshark_on_path": shutil.which("tshark") is not None,
        "capinfos_on_path": shutil.which("capinfos") is not None,
    }


_PYTEST_CASE_RE = re.compile(
    r"^(tests/[^\s]+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)(?:\s+\[.*\])?\s*$"
)
_PYTEST_SUMMARY_COUNT_RE = re.compile(r"(\d+)\s+(passed|failed|skipped|error|errors)\b")


def collect_quality_gates() -> dict[str, Any]:
    """Run ruff, mypy, and pytest -vv -rs live and parse real results."""
    ruff_res = _run_cmd([sys.executable, "-m", "ruff", "check", "src", "tests"], timeout=60)
    mypy_res = _run_cmd([sys.executable, "-m", "mypy", "src"], timeout=90)
    pytest_res = _run_cmd([sys.executable, "-m", "pytest", "-vv", "-rs"], timeout=120)

    cases: list[dict[str, str]] = []
    for raw_line in pytest_res["stdout"].splitlines():
        line = raw_line.strip()
        match = _PYTEST_CASE_RE.match(line)
        if match:
            node_id, status = match.groups()
            cases.append({"node_id": node_id, "status": status})

    counts = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0}
    summary_line = ""
    for raw_line in reversed(pytest_res["stdout"].splitlines()):
        if " in " in raw_line and (
            "passed" in raw_line or "failed" in raw_line or "skipped" in raw_line
        ):
            summary_line = raw_line.strip("= ").strip()
            for num_str, kind in _PYTEST_SUMMARY_COUNT_RE.findall(summary_line):
                key = "errors" if kind.startswith("error") else kind
                counts[key] = int(num_str)
            break

    if sum(counts.values()) == 0 and cases:
        for case in cases:
            st = case["status"].lower()
            if st == "passed":
                counts["passed"] += 1
            elif st == "failed":
                counts["failed"] += 1
            elif st == "skipped":
                counts["skipped"] += 1
            else:
                counts["errors"] += 1

    return {
        "ruff": ruff_res,
        "mypy": mypy_res,
        "pytest": {
            **pytest_res,
            "counts": counts,
            "summary_line": summary_line,
            "cases": cases,
        },
    }


def collect_mcp_capabilities() -> dict[str, Any]:
    """Introspect live FastMCP server registrations (tools, resources, prompts)."""
    from packettrace_mcp.server import mcp

    async def _gather() -> tuple[list[Any], list[Any], list[Any], list[Any]]:
        tools = await mcp.list_tools()
        resources = await mcp.list_resources()
        templates = await mcp.list_resource_templates()
        prompts = await mcp.list_prompts()
        return list(tools), list(resources), list(templates), list(prompts)

    tools, resources, templates, prompts = asyncio.run(_gather())

    tool_items = [
        {
            "name": t.name,
            "description": (t.description or "").strip(),
            "params": list((t.inputSchema or {}).get("properties", {}).keys()),
            "required": list((t.inputSchema or {}).get("required", [])),
        }
        for t in tools
    ]
    resource_items = [
        {
            "name": getattr(r, "name", ""),
            "uri": str(getattr(r, "uri", "")),
            "description": (getattr(r, "description", "") or "").strip(),
            "kind": "static",
        }
        for r in resources
    ] + [
        {
            "name": getattr(rt, "name", ""),
            "uri": str(getattr(rt, "uriTemplate", "")),
            "description": (getattr(rt, "description", "") or "").strip(),
            "kind": "template",
        }
        for rt in templates
    ]
    prompt_items = [
        {
            "name": p.name,
            "description": (p.description or "").strip(),
            "arguments": [a.name for a in (p.arguments or [])],
        }
        for p in prompts
    ]

    return {
        "tools": tool_items,
        "resources": resource_items,
        "prompts": prompt_items,
    }


def _invoke_tool_step(
    step_no: int,
    label: str,
    tool_name: str,
    fn: Any,
    kwargs: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Call a registered tool function live and capture timing + structured trace."""
    start = time.perf_counter()
    try:
        response = fn(**kwargs)
    except Exception as exc:
        response = {
            "ok": False,
            "tool": tool_name,
            "error": {"code": "INTERNAL_ERROR", "message": f"{type(exc).__name__}: {exc}"},
        }
    duration_ms = round((time.perf_counter() - start) * 1000, 2)

    step = {
        "step": step_no,
        "label": label,
        "tool": tool_name,
        "arguments": kwargs,
        "duration_ms": duration_ms,
        "ok": bool(response.get("ok", False)),
        "status": "ok" if response.get("ok") else "error",
        "evidence_file": response.get("evidence_file"),
        "evidence_sha256": response.get("evidence_sha256"),
        "redacted": bool(response.get("redacted", False)),
        "truncated": bool(response.get("truncated", False)),
        "response": response,
    }
    return step, response


def run_live_pipeline(
    capabilities: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Execute list_evidence and auto-detected registered tools against evidence/ PCAPs."""
    from packettrace_mcp import server

    registered_names = {t["name"] for t in capabilities["tools"]}
    trace: list[dict[str, Any]] = []
    step_no = 1

    # Step 1: Always run list_evidence first
    step, list_resp = _invoke_tool_step(
        step_no,
        "Discover PCAP evidence files",
        "list_evidence",
        server.list_evidence,
        {},
    )
    trace.append(step)
    step_no += 1

    evidence_files: list[dict[str, Any]] = []
    if list_resp.get("ok") and isinstance(list_resp.get("data"), dict):
        evidence_files = list(list_resp["data"].get("files", []))

    filenames = [f["filename"] for f in evidence_files if "filename" in f]
    primary_file = (
        "attack_scan_http.pcap"
        if "attack_scan_http.pcap" in filenames
        else (filenames[0] if filenames else None)
    )
    smtp_file = "phishing_smtp.pcap" if "phishing_smtp.pcap" in filenames else None
    dns_file = "dns_tunnel.pcap" if "dns_tunnel.pcap" in filenames else None

    # Step 2+: pcap_overview on all discovered PCAP files
    if "pcap_overview" in registered_names and hasattr(server, "pcap_overview"):
        for fname in filenames:
            step, _ = _invoke_tool_step(
                step_no,
                f"Triage overview for {fname}",
                "pcap_overview",
                server.pcap_overview,
                {"filename": fname, "top_n": 10},
            )
            trace.append(step)
            step_no += 1

    # search_packets on attack_scan_http.pcap and dns_tunnel.pcap
    if "search_packets" in registered_names and hasattr(server, "search_packets"):
        if primary_file:
            step, _ = _invoke_tool_step(
                step_no,
                f"Search HTTP Authorization header (redacted) in {primary_file}",
                "search_packets",
                server.search_packets,
                {
                    "filename": primary_file,
                    "display_filter": "http.authorization",
                    "fields": ["frame.number", "ip.src", "ip.dst", "http.authorization"],
                    "limit": 10,
                    "redact_sensitive": True,
                },
            )
            trace.append(step)
            step_no += 1

            step, _ = _invoke_tool_step(
                step_no,
                f"Search HTTP 4xx/5xx error spike in {primary_file}",
                "search_packets",
                server.search_packets,
                {
                    "filename": primary_file,
                    "display_filter": "http.response.code >= 400",
                    "limit": 10,
                    "offset": 0,
                },
            )
            trace.append(step)
            step_no += 1

        if dns_file:
            step, _ = _invoke_tool_step(
                step_no,
                f"Sample high-entropy DNS queries in {dns_file}",
                "search_packets",
                server.search_packets,
                {
                    "filename": dns_file,
                    "display_filter": "dns.qry.name",
                    "fields": ["frame.number", "ip.src", "dns.qry.name", "dns.qry.type"],
                    "limit": 5,
                },
            )
            trace.append(step)
            step_no += 1

    # Auto-detect future tools (Prompts 4-6) if already registered on server
    if "extract_iocs" in registered_names and hasattr(server, "extract_iocs"):
        for fname in [f for f in (primary_file, dns_file, smtp_file) if f]:
            step, _ = _invoke_tool_step(
                step_no,
                f"Extract IOCs from {fname}",
                "extract_iocs",
                server.extract_iocs,
                {"filename": fname, "include_private_ips": True, "max_items_per_category": 25},
            )
            trace.append(step)
            step_no += 1

    if "detect_anomalies" in registered_names and hasattr(server, "detect_anomalies"):
        for fname in [f for f in (primary_file, dns_file) if f]:
            step, _ = _invoke_tool_step(
                step_no,
                f"Run anomaly detection on {fname}",
                "detect_anomalies",
                server.detect_anomalies,
                {"filename": fname},
            )
            trace.append(step)
            step_no += 1

    if "follow_stream" in registered_names and hasattr(server, "follow_stream"):
        if smtp_file:
            step, _ = _invoke_tool_step(
                step_no,
                f"Reassemble SMTP/TCP stream #0 in {smtp_file}",
                "follow_stream",
                server.follow_stream,
                {"filename": smtp_file, "protocol": "smtp", "stream_id": 0, "max_bytes": 4096},
            )
            trace.append(step)
            step_no += 1

    if "carve_objects" in registered_names and hasattr(server, "carve_objects"):
        if smtp_file:
            step, _ = _invoke_tool_step(
                step_no,
                f"Carve IMF email artifacts from {smtp_file}",
                "carve_objects",
                server.carve_objects,
                {"filename": smtp_file, "protocol": "imf", "max_files": 10},
            )
            trace.append(step)
            step_no += 1

    return evidence_files, trace


def run_security_matrix() -> dict[str, Any]:
    """Execute live security checks (path jail, arg injection, magic, filter, redaction, MCP)."""
    from packettrace_mcp.config import get_settings
    from packettrace_mcp.security.guards import (
        SecurityGuardError,
        resolve_evidence_path,
        validate_display_filter,
    )
    from packettrace_mcp.security.redactor import redact_text

    settings = get_settings()
    evidence_dir = settings.resolved_evidence_dir()
    checks: list[dict[str, Any]] = []

    # 1. Path traversal ../secret.pcap
    try:
        resolve_evidence_path(evidence_dir, "../secret.pcap")
        checks.append(
            {
                "id": "SEC-01",
                "category": "Path Jail",
                "payload": "../secret.pcap",
                "expected": "Blocked with INVALID_PATH",
                "actual": "ALLOWED (unexpected)",
                "passed": False,
            }
        )
    except SecurityGuardError as exc:
        checks.append(
            {
                "id": "SEC-01",
                "category": "Path Jail",
                "payload": "../secret.pcap",
                "expected": "Blocked with INVALID_PATH",
                "actual": f"{exc.code}: {exc.message}",
                "passed": exc.code == "INVALID_PATH",
            }
        )

    # 2. Argument injection -r
    try:
        resolve_evidence_path(evidence_dir, "-r")
        checks.append(
            {
                "id": "SEC-02",
                "category": "Arg Injection",
                "payload": "-r",
                "expected": "Blocked with INVALID_PATH",
                "actual": "ALLOWED (unexpected)",
                "passed": False,
            }
        )
    except SecurityGuardError as exc:
        checks.append(
            {
                "id": "SEC-02",
                "category": "Arg Injection",
                "payload": "-r",
                "expected": "Blocked with INVALID_PATH",
                "actual": f"{exc.code}: {exc.message}",
                "passed": exc.code == "INVALID_PATH",
            }
        )

    # 3. Fake PCAP magic bytes in an isolated temp dir (never touches evidence/)
    with tempfile.TemporaryDirectory(prefix="packettrace_sec_") as tmp_dir:
        fake_path = Path(tmp_dir) / "fake.pcap"
        fake_path.write_text("This is plain text masquerading as a PCAP file.", encoding="utf-8")
        try:
            resolve_evidence_path(Path(tmp_dir), "fake.pcap")
            checks.append(
                {
                    "id": "SEC-03",
                    "category": "Magic Bytes",
                    "payload": "fake.pcap (plain ASCII text)",
                    "expected": "Blocked with INVALID_PCAP",
                    "actual": "ALLOWED (unexpected)",
                    "passed": False,
                }
            )
        except SecurityGuardError as exc:
            checks.append(
                {
                    "id": "SEC-03",
                    "category": "Magic Bytes",
                    "payload": "fake.pcap (plain ASCII text)",
                    "expected": "Blocked with INVALID_PCAP",
                    "actual": f"{exc.code}: {exc.message}",
                    "passed": exc.code == "INVALID_PCAP",
                }
            )

    # 4. Display filter containing newline
    bad_filter = "tcp\n; rm -rf /"
    try:
        validate_display_filter(bad_filter)
        checks.append(
            {
                "id": "SEC-04",
                "category": "Filter Sanitizer",
                "payload": repr(bad_filter),
                "expected": "Blocked with INVALID_FILTER",
                "actual": "ALLOWED (unexpected)",
                "passed": False,
            }
        )
    except SecurityGuardError as exc:
        checks.append(
            {
                "id": "SEC-04",
                "category": "Filter Sanitizer",
                "payload": repr(bad_filter),
                "expected": "Blocked with INVALID_FILTER",
                "actual": f"{exc.code}: {exc.message}",
                "passed": exc.code == "INVALID_FILTER",
            }
        )

    # 5. Redaction of Authorization: Basic & Cookie
    sample_http_payload = (
        "GET /admin/login HTTP/1.1\r\n"
        "Host: intranet.corp.local\r\n"
        "Authorization: Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=\r\n"
        "Cookie: session=abc123secret; csrftoken=xyz987\r\n"
        "X-Forwarded-For: 192.168.1.50\r\n"
    )
    redacted_http_payload, changed = redact_text(sample_http_payload, redact_private_ips=False)
    redaction_ok = (
        changed
        and "YWRtaW46U3VwZXJTZWNyZXQxMjM=" not in redacted_http_payload
        and "session=abc123secret" not in redacted_http_payload
        and "[REDACTED_AUTH]" in redacted_http_payload
        and "[REDACTED_COOKIE]" in redacted_http_payload
    )
    checks.append(
        {
            "id": "SEC-05",
            "category": "Secret Redaction",
            "payload": "Authorization: Basic ... & Cookie: session=...",
            "expected": "Masked with [REDACTED_AUTH] & [REDACTED_COOKIE]",
            "actual": (
                "Both secrets masked cleanly (private IP preserved by default)"
                if redaction_ok
                else "Secret leaked in output"
            ),
            "passed": redaction_ok,
        }
    )

    # 6. Optional RFC1918 Private IP redaction
    redacted_with_ips, ip_changed = redact_text(sample_http_payload, redact_private_ips=True)
    ip_redaction_ok = (
        ip_changed
        and "192.168.1.50" not in redacted_with_ips
        and "[REDACTED_PRIVATE_IP]" in redacted_with_ips
    )
    checks.append(
        {
            "id": "SEC-06",
            "category": "RFC1918 Redaction",
            "payload": "X-Forwarded-For: 192.168.1.50 (redact_private_ips=True)",
            "expected": "Masked with [REDACTED_PRIVATE_IP]",
            "actual": (
                "RFC1918 IP masked cleanly" if ip_redaction_ok else "Private IP leaked in output"
            ),
            "passed": ip_redaction_ok,
        }
    )

    # 7. MCP stdio JSON-RPC initialize handshake
    init_request = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "packettrace-report", "version": "0.1.0"},
                },
            }
        )
        + "\n"
    )
    mcp_res = _run_cmd(
        [sys.executable, "-m", "packettrace_mcp.server"],
        timeout=15,
        stdin_text=init_request,
    )
    mcp_passed = False
    mcp_actual = ""
    mcp_stdout_preview = mcp_res["stdout"].strip()
    try:
        first_line = mcp_stdout_preview.splitlines()[0] if mcp_stdout_preview else ""
        parsed = json.loads(first_line)
        server_info = parsed.get("result", {}).get("serverInfo", {})
        mcp_passed = (
            mcp_res["returncode"] == 0
            and parsed.get("jsonrpc") == "2.0"
            and parsed.get("id") == 1
            and server_info.get("name") == "packettrace-mcp"
            and not mcp_res["stderr"].strip()
        )
        mcp_actual = (
            f"Valid JSON-RPC 2.0 response (server={server_info.get('name')}, "
            f"protocol={parsed.get('result', {}).get('protocolVersion')}, stderr=empty)"
        )
    except Exception as exc:
        mcp_actual = f"Invalid JSON-RPC stdout (rc={mcp_res['returncode']}): {exc}"

    checks.append(
        {
            "id": "SEC-07",
            "category": "MCP Stdio Protocol",
            "payload": 'JSON-RPC {"method":"initialize","id":1}',
            "expected": "Clean JSON-RPC 2.0 initialize response on stdout, empty stderr",
            "actual": mcp_actual,
            "passed": mcp_passed,
        }
    )

    return {
        "checks": checks,
        "redaction_demo": {
            "before": sample_http_payload,
            "after_default": redacted_http_payload,
            "after_private_ip": redacted_with_ips,
        },
        "mcp_initialize_raw": mcp_stdout_preview,
    }


def collect_audit_log(limit: int = 20) -> dict[str, Any]:
    """Read the latest `limit` JSONL lines from the real audit_log.jsonl."""
    from packettrace_mcp.config import get_settings

    log_path = get_settings().resolved_audit_log()
    if not log_path.exists():
        return {"log_filename": log_path.name, "total_lines": 0, "entries": [], "raw_lines": []}

    raw_all = [
        line.strip()
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    recent_raw = raw_all[-limit:]
    parsed_entries: list[dict[str, Any]] = []
    for line in reversed(recent_raw):
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                parsed_entries.append(item)
        except json.JSONDecodeError:
            parsed_entries.append({"raw": line, "status": "parse_error"})

    return {
        "log_filename": log_path.name,
        "total_lines": len(raw_all),
        "entries": parsed_entries,
        "raw_lines": list(reversed(recent_raw)),
    }


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _fmt_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    return f"{num_bytes / 1024:.2f} KB ({num_bytes:,} B)"


def _pretty_json(obj: Any, max_chars: int = 12_000) -> str:
    text = json.dumps(obj, indent=2, ensure_ascii=False, default=str)
    if len(text) > max_chars:
        return text[:max_chars] + "\n... [truncated for report display]"
    return text


def render_html(report: dict[str, Any]) -> str:
    """Render a standalone, offline-ready SOC / Engineering Dashboard HTML report."""
    env = report["environment"]
    gates = report["quality_gates"]
    caps = report["capabilities"]
    evidence = report["evidence"]
    trace = report["trace"]
    sec = report["security"]
    audit = report["audit"]

    sec_checks = sec["checks"]
    sec_passed = sum(1 for c in sec_checks if c["passed"])
    sec_total = len(sec_checks)

    pytest_counts = gates["pytest"]["counts"]
    trace_ok = sum(1 for s in trace if s["ok"])

    overall_pass = (
        gates["ruff"]["ok"]
        and gates["mypy"]["ok"]
        and gates["pytest"]["ok"]
        and sec_passed == sec_total
        and len(evidence) > 0
        and trace_ok == len(trace)
    )
    overall_label = "ALL CHECKS PASSED" if overall_pass else "ATTENTION REQUIRED"
    overall_cls = "pill-pass" if overall_pass else "pill-fail"

    # Build Pytest test rows
    pytest_rows_html: list[str] = []
    for case in gates["pytest"]["cases"]:
        st = case["status"].upper()
        badge_cls = (
            "pill-pass"
            if st == "PASSED"
            else ("pill-warn" if st == "SKIPPED" else "pill-fail")
        )
        pytest_rows_html.append(
            f'<tr class="pytest-row" data-status="{_esc(st)}">'
            f'<td><code>{_esc(case["node_id"])}</code></td>'
            f'<td><span class="pill {badge_cls}">{_esc(st)}</span></td>'
            f"</tr>"
        )
    if not pytest_rows_html:
        pytest_rows_html.append(
            '<tr><td colspan="2" class="muted">No individual pytest cases parsed.</td></tr>'
        )

    # Build MCP Capabilities cards
    tools_list_html = "".join(
        f"<li><strong><code>{_esc(t['name'])}</code></strong>"
        f"<span class='muted'> ({_esc(', '.join(t['params']) or 'no args')})</span>"
        f"<div class='cap-desc'>{_esc(t['description'])}</div></li>"
        for t in caps["tools"]
    )
    resources_list_html = "".join(
        f"<li><strong><code>{_esc(r['uri'])}</code></strong>"
        f"<span class='pill pill-info'>{_esc(r['kind'])}</span>"
        f"<div class='cap-desc'>{_esc(r['description'])}</div></li>"
        for r in caps["resources"]
    )
    prompts_list_html = "".join(
        f"<li><strong><code>{_esc(p['name'])}</code></strong>"
        f"<span class='muted'> ({_esc(', '.join(p['arguments']) or 'no args')})</span>"
        f"<div class='cap-desc'>{_esc(p['description'])}</div></li>"
        for p in caps["prompts"]
    )

    # Build Evidence Inventory Table rows
    evidence_rows_html: list[str] = []
    for item in evidence:
        sha = str(item.get("sha256", ""))
        short_sha = f"{sha[:16]}...{sha[-12:]}" if len(sha) > 32 else sha
        fmt_upper = str(item.get("format", "")).upper()
        evidence_rows_html.append(
            "<tr>"
            f"<td><strong><code>{_esc(item.get('filename', ''))}</code></strong></td>"
            f'<td><span class="pill pill-info">{_esc(fmt_upper)}</span></td>'
            f"<td>{_esc(_fmt_bytes(int(item.get('size_bytes', 0))))}</td>"
            f"<td><code>{_esc(item.get('modified_utc', ''))}</code></td>"
            f'<td class="sha-cell">'
            f'<code title="{_esc(sha)}">{_esc(short_sha)}</code> '
            f'<button type="button" class="copy-btn" data-copy="{_esc(sha)}">Copy SHA-256</button>'
            f"</td>"
            "</tr>"
        )
    if not evidence_rows_html:
        evidence_rows_html.append(
            '<tr><td colspan="5" class="muted">'
            "No valid PCAP files discovered in evidence/."
            "</td></tr>"
        )

    # Build Pipeline Execution Trace timeline
    trace_cards_html: list[str] = []
    for s in trace:
        st_cls = "pill-pass" if s["ok"] else "pill-fail"
        redacted_pill = (
            '<span class="pill pill-info">redacted: true</span>'
            if s["redacted"]
            else '<span class="pill pill-muted">redacted: false</span>'
        )
        trunc_pill = (
            '<span class="pill pill-warn">truncated: true</span>'
            if s["truncated"]
            else '<span class="pill pill-muted">truncated: false</span>'
        )
        ev_badge = (
            f'<span class="pill pill-muted">{_esc(s["evidence_file"])}</span>'
            if s.get("evidence_file")
            else ""
        )
        args_json = _pretty_json(s["arguments"], max_chars=2000)
        resp_json = _pretty_json(s["response"], max_chars=12000)
        trace_cards_html.append(
            '<div class="trace-item">'
            f'<div class="trace-step">#{_esc(s["step"])}</div>'
            '<div class="trace-body">'
            '<div class="trace-header">'
            f'<div><strong><code>{_esc(s["tool"])}</code></strong> &mdash; {_esc(s["label"])}</div>'
            '<div class="pill-group">'
            f'<span class="pill {st_cls}">{_esc(s["status"].upper())}</span>'
            f'<span class="pill pill-muted">{_esc(s["duration_ms"])} ms</span>'
            f"{ev_badge}{redacted_pill}{trunc_pill}"
            "</div>"
            "</div>"
            f'<div class="trace-args"><span class="label-sm">Input:</span> '
            f'<code>{_esc(json.dumps(s["arguments"], ensure_ascii=False))}</code></div>'
            "<details>"
            "<summary>View JSON response payload &amp; formatted input</summary>"
            '<div class="json-grid">'
            '<div><div class="label-sm">Arguments</div>'
            f'<pre class="code-box">{_esc(args_json)}</pre></div>'
            '<div><div class="label-sm">Response Envelope</div>'
            f'<pre class="code-box">{_esc(resp_json)}</pre></div>'
            "</div>"
            "</details>"
            "</div>"
            "</div>"
        )

    # Build Security Matrix rows
    sec_rows_html: list[str] = []
    for chk in sec_checks:
        p_cls = "pill-pass" if chk["passed"] else "pill-fail"
        p_txt = "PASS" if chk["passed"] else "FAIL"
        sec_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(chk['id'])}</code></td>"
            f"<td><strong>{_esc(chk['category'])}</strong></td>"
            f"<td><code>{_esc(chk['payload'])}</code></td>"
            f"<td>{_esc(chk['expected'])}</td>"
            f"<td><code>{_esc(chk['actual'])}</code></td>"
            f'<td><span class="pill {p_cls}">{p_txt}</span></td>'
            "</tr>"
        )

    # Build Audit Log rows
    audit_rows_html: list[str] = []
    for entry in audit["entries"]:
        st = str(entry.get("status", "unknown"))
        st_cls = "pill-pass" if st == "ok" else "pill-fail"
        sha = str(entry.get("evidence_sha256") or "")
        sha_display = f"{sha[:12]}..." if len(sha) > 12 else (sha or "-")
        err_code = entry.get("error_code") or "-"
        args_str = json.dumps(entry.get("arguments", {}), ensure_ascii=False)
        audit_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(entry.get('timestamp_utc', '-'))}</code></td>"
            f"<td><strong><code>{_esc(entry.get('tool', '-'))}</code></strong></td>"
            f"<td><code>{_esc(entry.get('evidence_file') or '-')}</code></td>"
            f'<td title="{_esc(sha)}"><code>{_esc(sha_display)}</code></td>'
            f'<td><span class="pill {st_cls}">{_esc(st.upper())}</span></td>'
            f"<td><code>{_esc(err_code)}</code></td>"
            f"<td>{_esc(entry.get('duration_ms', '-'))} ms</td>"
            f'<td><code class="args-cell">{_esc(args_str)}</code></td>'
            "</tr>"
        )
    if not audit_rows_html:
        audit_rows_html.append(
            '<tr><td colspan="8" class="muted">No audit log entries recorded yet.</td></tr>'
        )

    def _gate_card(title: str, res: dict[str, Any], subtitle: str) -> str:
        status_cls = "pill-pass" if res["ok"] else "pill-fail"
        status_txt = "PASS" if res["ok"] else f"FAIL (rc={res['returncode']})"
        combined = (res["stdout"] + ("\n" + res["stderr"] if res["stderr"].strip() else "")).strip()
        if len(combined) > 12_000:
            combined = combined[:12_000] + "\n... [output truncated]"
        return (
            '<div class="gate-card">'
            '<div class="gate-top">'
            f"<div><h3>{_esc(title)}</h3><div class='muted'>{_esc(subtitle)}</div></div>"
            f'<span class="pill {status_cls}">{_esc(status_txt)}</span>'
            "</div>"
            f'<div class="gate-meta">Exit code: <code>{_esc(res["returncode"])}</code> &middot; '
            f'Duration: <code>{_esc(res["duration_s"])}s</code></div>'
            "<details>"
            "<summary>Inspect command output</summary>"
            f'<pre class="code-box">{_esc(combined or "(no output)")}</pre>'
            "</details>"
            "</div>"
        )

    ruff_card = _gate_card(
        "Ruff Linter",
        gates["ruff"],
        "ruff check src tests",
    )
    mypy_card = _gate_card(
        "Mypy Strict Typecheck",
        gates["mypy"],
        "mypy src (Python 3.11 strict)",
    )
    pytest_card = _gate_card(
        "Pytest Suite",
        gates["pytest"],
        gates["pytest"]["summary_line"] or "pytest -vv -rs",
    )

    redaction_demo = sec["redaction_demo"]
    raw_audit_jsonl = "\n".join(audit["raw_lines"])

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PacketTrace-MCP &mdash; Verification &amp; Execution Report</title>
<style>
  :root {{
    --bg: #f4f6fa;
    --surface: #ffffff;
    --surface-alt: #f8fafc;
    --border: #dde3ee;
    --text: #0f172a;
    --muted: #526075;
    --navy: #0b1526;
    --navy-soft: #16243d;
    --accent: #2563eb;
    --pass-bg: #dcfce7;
    --pass-fg: #166534;
    --fail-bg: #fee2e2;
    --fail-fg: #991b1b;
    --warn-bg: #fef3c7;
    --warn-fg: #92400e;
    --info-bg: #dbeafe;
    --info-fg: #1e40af;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  html {{ scroll-behavior: smooth; }}
  body {{
    margin: 0;
    font-family: var(--sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    font-size: 14px;
  }}
  header {{
    background: linear-gradient(135deg, var(--navy) 0%, var(--navy-soft) 100%);
    color: #f8fafc;
    padding: 24px 28px 18px;
    border-bottom: 3px solid var(--accent);
  }}
  .header-inner {{
    max-width: 1280px;
    margin: 0 auto;
  }}
  .header-top {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 14px;
  }}
  .brand h1 {{
    margin: 0;
    font-size: 22px;
    letter-spacing: -0.02em;
  }}
  .brand p {{
    margin: 4px 0 0;
    color: #94a3b8;
    font-size: 13px;
  }}
  .env-strip {{
    margin-top: 16px;
    padding-top: 12px;
    border-top: 1px solid rgba(148, 163, 184, 0.25);
    display: flex;
    flex-wrap: wrap;
    gap: 10px 20px;
    font-size: 12px;
    color: #cbd5e1;
  }}
  .env-strip strong {{ color: #ffffff; }}
  nav.top-nav {{
    position: sticky;
    top: 0;
    z-index: 50;
    background: rgba(255, 255, 255, 0.96);
    backdrop-filter: blur(6px);
    border-bottom: 1px solid var(--border);
  }}
  .nav-inner {{
    max-width: 1280px;
    margin: 0 auto;
    padding: 8px 28px;
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }}
  .nav-inner a {{
    text-decoration: none;
    color: var(--muted);
    font-weight: 600;
    font-size: 12.5px;
    padding: 6px 11px;
    border-radius: 6px;
    transition: background 0.15s, color 0.15s;
  }}
  .nav-inner a:hover {{
    background: var(--info-bg);
    color: var(--info-fg);
  }}
  main {{
    max-width: 1280px;
    margin: 22px auto 48px;
    padding: 0 28px;
    display: flex;
    flex-direction: column;
    gap: 24px;
  }}
  section {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 20px 22px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    scroll-margin-top: 56px;
  }}
  .sec-head {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 10px;
    margin-bottom: 14px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }}
  .sec-head h2 {{
    margin: 0;
    font-size: 17px;
    letter-spacing: -0.01em;
  }}
  .sec-sub {{ color: var(--muted); font-size: 12.5px; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px;
  }}
  .kpi-card {{
    background: var(--surface-alt);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
  }}
  .kpi-label {{
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--muted);
    font-weight: 700;
  }}
  .kpi-val {{
    margin-top: 6px;
    font-size: 24px;
    font-weight: 800;
    letter-spacing: -0.02em;
  }}
  .kpi-meta {{
    margin-top: 4px;
    font-size: 12px;
    color: var(--muted);
  }}
  .cap-grid {{
    margin-top: 16px;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
    gap: 14px;
  }}
  .cap-box {{
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    background: var(--surface-alt);
  }}
  .cap-box h3 {{
    margin: 0 0 8px;
    font-size: 13.5px;
  }}
  .cap-box ul {{
    margin: 0;
    padding-left: 16px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }}
  .cap-desc {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .pill {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.03em;
    white-space: nowrap;
  }}
  .pill-pass {{ background: var(--pass-bg); color: var(--pass-fg); }}
  .pill-fail {{ background: var(--fail-bg); color: var(--fail-fg); }}
  .pill-warn {{ background: var(--warn-bg); color: var(--warn-fg); }}
  .pill-info {{ background: var(--info-bg); color: var(--info-fg); }}
  .pill-muted {{ background: #e2e8f0; color: #334155; }}
  .pill-group {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
  .gate-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 14px;
    margin-bottom: 16px;
  }}
  .gate-card {{
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px;
    background: var(--surface-alt);
  }}
  .gate-top {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
  }}
  .gate-top h3 {{ margin: 0; font-size: 14.5px; }}
  .gate-meta {{ margin: 8px 0 6px; font-size: 12px; color: var(--muted); }}
  .filter-bar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin: 12px 0;
  }}
  .filter-btns {{ display: flex; gap: 6px; flex-wrap: wrap; }}
  .filter-btn {{
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    padding: 5px 11px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }}
  .filter-btn.active {{
    background: var(--navy);
    color: #ffffff;
    border-color: var(--navy);
  }}
  .search-input {{
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 12.5px;
    min-width: 240px;
  }}
  .table-wrap {{ overflow-x: auto; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }}
  th, td {{
    text-align: left;
    padding: 9px 10px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  th {{
    background: var(--surface-alt);
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
  }}
  tr:hover td {{ background: #f8fafc; }}
  code {{
    font-family: var(--mono);
    font-size: 12px;
    background: #eef2f7;
    padding: 1px 5px;
    border-radius: 4px;
    word-break: break-word;
  }}
  pre.code-box {{
    margin: 6px 0 0;
    background: #0f172a;
    color: #e2e8f0;
    padding: 12px;
    border-radius: 6px;
    font-family: var(--mono);
    font-size: 11.8px;
    overflow-x: auto;
    max-height: 340px;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  details {{ margin-top: 8px; }}
  details summary {{
    cursor: pointer;
    font-size: 12px;
    font-weight: 600;
    color: var(--accent);
    user-select: none;
  }}
  .copy-btn {{
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    padding: 3px 8px;
    border-radius: 5px;
    font-size: 11.5px;
    font-weight: 600;
    cursor: pointer;
  }}
  .copy-btn:hover {{ background: var(--info-bg); color: var(--info-fg); }}
  .trace-list {{
    display: flex;
    flex-direction: column;
    gap: 12px;
  }}
  .trace-item {{
    display: flex;
    gap: 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    background: var(--surface-alt);
  }}
  .trace-step {{
    flex: 0 0 38px;
    height: 38px;
    border-radius: 8px;
    background: var(--navy);
    color: #ffffff;
    font-weight: 800;
    font-family: var(--mono);
    font-size: 12.5px;
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  .trace-body {{ flex: 1; min-width: 0; }}
  .trace-header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }}
  .trace-args {{ margin-top: 6px; font-size: 12px; }}
  .label-sm {{
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
  }}
  .json-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 12px;
    margin-top: 8px;
  }}
  .redaction-grid {{
    margin-top: 16px;
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 12px;
  }}
  .args-cell {{ font-size: 11.5px; max-width: 280px; display: inline-block; }}
  .muted {{ color: var(--muted); }}
  footer {{
    text-align: center;
    color: var(--muted);
    font-size: 12px;
    padding: 8px 16px 28px;
  }}
</style>
</head>
<body>
<header>
  <div class="header-inner">
    <div class="header-top">
      <div class="brand">
        <h1>PacketTrace-MCP &mdash; Forensic Verification &amp; Execution Report</h1>
        <p>
          Live automated validation of quality gates, MCP capabilities,
          PCAP triage pipeline, security boundaries, and audit trail.
        </p>
      </div>
      <div>
        <span class="pill {overall_cls}" style="font-size:12.5px; padding:6px 14px;">
          {_esc(overall_label)}
        </span>
      </div>
    </div>
    <div class="env-strip">
      <span><strong>UTC Run:</strong> {_esc(env["generated_utc"])}</span>
      <span><strong>Python:</strong> {_esc(env["python_version"])}</span>
      <span><strong>OS:</strong> {_esc(env["os_info"])}</span>
      <span><strong>TShark:</strong> {_esc(env["tshark_version"])}</span>
      <span><strong>Capinfos:</strong> {_esc(env["capinfos_version"])}</span>
    </div>
  </div>
</header>

<nav class="top-nav">
  <div class="nav-inner">
    <a href="#overview">1. KPI Summary</a>
    <a href="#quality">2. Quality Gates &amp; Pytest</a>
    <a href="#evidence">3. Evidence Inventory</a>
    <a href="#trace">4. Execution Trace</a>
    <a href="#security">5. Security Matrix</a>
    <a href="#audit">6. Forensic Audit Log</a>
  </div>
</nav>

<main>
  <!-- 1. KPI Summary Cards -->
  <section id="overview">
    <div class="sec-head">
      <h2>1. KPI Summary &amp; Registered MCP Capabilities</h2>
      <span class="sec-sub">Collected live from local runtime &amp; FastMCP server instance</span>
    </div>
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Overall Status</div>
        <div class="kpi-val">{_esc("PASS" if overall_pass else "FAIL")}</div>
        <div class="kpi-meta">All gates + live pipeline + security checks</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Quality Gates</div>
        <div class="kpi-val">{_esc(pytest_counts["passed"])} Passed</div>
        <div class="kpi-meta">
          Ruff: {_esc("PASS" if gates["ruff"]["ok"] else "FAIL")} &middot;
          Mypy: {_esc("PASS" if gates["mypy"]["ok"] else "FAIL")} &middot;
          Failed: {_esc(pytest_counts["failed"])}, Skipped: {_esc(pytest_counts["skipped"])}
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Registered MCP Capabilities</div>
        <div class="kpi-val">
          {len(caps["tools"])}T / {len(caps["resources"])}R / {len(caps["prompts"])}P
        </div>
        <div class="kpi-meta">
          {len(caps["tools"])} Tools &middot; {len(caps["resources"])} Resource(s) &middot;
          {len(caps["prompts"])} Playbook Prompts
        </div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Security Matrix</div>
        <div class="kpi-val">{sec_passed} / {sec_total} Passed</div>
        <div class="kpi-meta">Path jail, arg injection, magic, filter, redaction, JSON-RPC</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Live Pipeline Trace</div>
        <div class="kpi-val">{trace_ok} / {len(trace)} OK</div>
        <div class="kpi-meta">
          {len(evidence)} PCAP evidence file(s) &middot; {audit["total_lines"]} audit log entries
        </div>
      </div>
    </div>

    <div class="cap-grid">
      <div class="cap-box">
        <h3>MCP Tools ({len(caps["tools"])})</h3>
        <ul>{tools_list_html}</ul>
      </div>
      <div class="cap-box">
        <h3>MCP Resources ({len(caps["resources"])})</h3>
        <ul>{resources_list_html}</ul>
      </div>
      <div class="cap-box">
        <h3>MCP Playbook Prompts ({len(caps["prompts"])})</h3>
        <ul>{prompts_list_html}</ul>
      </div>
    </div>
  </section>

  <!-- 2. Quality Gates & Pytest Execution Log -->
  <section id="quality">
    <div class="sec-head">
      <h2>2. Quality Gates &amp; Pytest Execution Log</h2>
      <span class="sec-sub">Live subprocess execution: ruff, mypy strict, pytest -vv -rs</span>
    </div>
    <div class="gate-grid">
      {ruff_card}
      {mypy_card}
      {pytest_card}
    </div>
    <div class="filter-bar">
      <div class="filter-btns">
        <button type="button" class="filter-btn active" data-filter="ALL">
          All ({len(gates["pytest"]["cases"])})
        </button>
        <button type="button" class="filter-btn" data-filter="PASSED">
          Passed ({pytest_counts["passed"]})
        </button>
        <button type="button" class="filter-btn" data-filter="FAILED">
          Failed ({pytest_counts["failed"]})
        </button>
        <button type="button" class="filter-btn" data-filter="SKIPPED">
          Skipped ({pytest_counts["skipped"]})
        </button>
      </div>
      <input
        type="search"
        id="pytestSearch"
        class="search-input"
        placeholder="Filter test node id..."
        aria-label="Filter test cases"
      >
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Pytest Case Node ID</th><th style="width:120px;">Result</th></tr>
        </thead>
        <tbody id="pytestTbody">
          {"".join(pytest_rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <!-- 3. Evidence Inventory Table -->
  <section id="evidence">
    <div class="sec-head">
      <h2>3. Evidence Inventory (Read-Only Sandbox)</h2>
      <span class="sec-sub">
        Returned live by <code>list_evidence()</code> on <code>evidence/</code>
      </span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Filename</th>
            <th>Format</th>
            <th>Size</th>
            <th>Modified (UTC)</th>
            <th>SHA-256 Digest</th>
          </tr>
        </thead>
        <tbody>
          {"".join(evidence_rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <!-- 4. Step-by-Step Pipeline Execution Trace -->
  <section id="trace">
    <div class="sec-head">
      <h2>4. Step-by-Step Pipeline Execution Trace</h2>
      <span class="sec-sub">
        Auto-discovered registered tools executed live on <code>evidence/</code>
      </span>
    </div>
    <div class="trace-list">
      {"".join(trace_cards_html)}
    </div>
  </section>

  <!-- 5. Security Guards & Redaction Matrix -->
  <section id="security">
    <div class="sec-head">
      <h2>5. Security Guards &amp; Redaction Matrix</h2>
      <span class="sec-sub">
        Direct live policy enforcement verification ({sec_passed}/{sec_total} PASS)
      </span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Control</th>
            <th>Test Payload</th>
            <th>Expected</th>
            <th>Actual Result</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {"".join(sec_rows_html)}
        </tbody>
      </table>
    </div>
    <div class="redaction-grid">
      <div>
        <div class="label-sm">Before Redaction (Raw Input)</div>
        <pre class="code-box">{_esc(redaction_demo["before"])}</pre>
      </div>
      <div>
        <div class="label-sm">After Redaction (Default: Auth + Cookie)</div>
        <pre class="code-box">{_esc(redaction_demo["after_default"])}</pre>
      </div>
      <div>
        <div class="label-sm">After Redaction (redact_private_ips=True)</div>
        <pre class="code-box">{_esc(redaction_demo["after_private_ip"])}</pre>
      </div>
    </div>
    <details>
      <summary>Inspect live MCP stdio JSON-RPC <code>initialize</code> stdout response</summary>
      <pre class="code-box">{_esc(sec["mcp_initialize_raw"] or "(empty)")}</pre>
    </details>
  </section>

  <!-- 6. Forensic Audit Log Viewer -->
  <section id="audit">
    <div class="sec-head">
      <h2>6. Forensic Audit Trail (<code>{_esc(audit["log_filename"])}</code>)</h2>
      <span class="sec-sub">
        Latest {len(audit["entries"])} of {audit["total_lines"]}
        append-only JSONL records (newest first)
      </span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Timestamp (UTC)</th>
            <th>Tool</th>
            <th>Evidence</th>
            <th>SHA-256</th>
            <th>Status</th>
            <th>Error</th>
            <th>Duration</th>
            <th>Arguments</th>
          </tr>
        </thead>
        <tbody>
          {"".join(audit_rows_html)}
        </tbody>
      </table>
    </div>
    <details>
      <summary>Inspect raw JSONL lines (latest {len(audit["raw_lines"])})</summary>
      <pre class="code-box">{_esc(raw_audit_jsonl or "(no audit log lines)")}</pre>
    </details>
  </section>
</main>

<footer>
  Generated by <code>scripts/generate_run_report.py</code> at {_esc(env["generated_utc"])}
  &middot; Offline self-contained report (zero external CDN dependencies).
</footer>

<script>
(function () {{
  // 1. Copy SHA-256 button handler
  document.querySelectorAll('.copy-btn').forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      var val = btn.dataset.copy || '';
      if (!val) return;
      var done = function () {{
        var prev = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(function () {{ btn.textContent = prev; }}, 1400);
      }};
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(val).then(done).catch(function () {{
          fallbackCopy(val, done);
        }});
      }} else {{
        fallbackCopy(val, done);
      }}
    }});
  }});

  function fallbackCopy(text, cb) {{
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {{ document.execCommand('copy'); }} catch (e) {{}}
    document.body.removeChild(ta);
    cb();
  }}

  // 2. Pytest table filter (PASS / FAIL / SKIP + search)
  var activeFilter = 'ALL';
  var searchInput = document.getElementById('pytestSearch');
  var rows = Array.prototype.slice.call(document.querySelectorAll('.pytest-row'));

  function applyPytestFilters() {{
    var q = (searchInput ? searchInput.value : '').trim().toLowerCase();
    rows.forEach(function (row) {{
      var st = row.dataset.status || '';
      var text = row.textContent.toLowerCase();
      var matchStatus = (activeFilter === 'ALL') || (st === activeFilter);
      var matchQuery = !q || text.indexOf(q) !== -1;
      row.style.display = (matchStatus && matchQuery) ? '' : 'none';
    }});
  }}

  document.querySelectorAll('.filter-btn').forEach(function (btn) {{
    btn.addEventListener('click', function () {{
      document.querySelectorAll('.filter-btn').forEach(function (b) {{
        b.classList.remove('active');
      }});
      btn.classList.add('active');
      activeFilter = btn.dataset.filter || 'ALL';
      applyPytestFilters();
    }});
  }});

  if (searchInput) {{
    searchInput.addEventListener('input', applyPytestFilters);
  }}
}})();
</script>
</body>
</html>
"""


def main() -> None:
    tshark_bin = _resolve_binary("tshark", "PACKETTRACE_TSHARK_PATH")
    capinfos_bin = _resolve_binary("capinfos", "PACKETTRACE_CAPINFOS_PATH")

    # Ensure live tool invocations via server.py find Wireshark CLI binaries
    os.environ.setdefault("PACKETTRACE_TSHARK_PATH", tshark_bin)
    os.environ.setdefault("PACKETTRACE_CAPINFOS_PATH", capinfos_bin)
    os.environ.setdefault("PACKETTRACE_EVIDENCE_DIR", str(REPO_ROOT / "evidence"))
    os.environ.setdefault("PACKETTRACE_QUARANTINE_DIR", str(REPO_ROOT / "quarantine"))
    os.environ.setdefault("PACKETTRACE_AUDIT_LOG", str(REPO_ROOT / "audit_log.jsonl"))

    env_info = collect_environment(tshark_bin, capinfos_bin)
    quality_gates = collect_quality_gates()
    capabilities = collect_mcp_capabilities()
    evidence_files, pipeline_trace = run_live_pipeline(capabilities)
    security_matrix = run_security_matrix()
    audit_trail = collect_audit_log(limit=20)

    report_data = {
        "environment": env_info,
        "quality_gates": quality_gates,
        "capabilities": capabilities,
        "evidence": evidence_files,
        "trace": pipeline_trace,
        "security": security_matrix,
        "audit": audit_trail,
    }

    DEFAULT_OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    html_output = render_html(report_data)
    DEFAULT_OUTPUT.write_text(html_output, encoding="utf-8")

    print(
        f"Generated {DEFAULT_OUTPUT} ({DEFAULT_OUTPUT.stat().st_size:,} bytes) | "
        f"ruff={'PASS' if quality_gates['ruff']['ok'] else 'FAIL'} | "
        f"mypy={'PASS' if quality_gates['mypy']['ok'] else 'FAIL'} | "
        f"pytest={quality_gates['pytest']['counts']} | "
        f"trace={sum(1 for s in pipeline_trace if s['ok'])}/{len(pipeline_trace)} ok | "
        f"security={sum(1 for c in security_matrix['checks'] if c['passed'])}/"
        f"{len(security_matrix['checks'])} pass"
    )


if __name__ == "__main__":
    main()
