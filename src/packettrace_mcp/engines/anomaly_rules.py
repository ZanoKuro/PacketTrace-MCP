"""Pure-Python deterministic DFIR anomaly detection heuristics."""

from __future__ import annotations

import statistics
from collections import Counter

from packettrace_mcp.engines.ioc_extractor import shannon_entropy
from packettrace_mcp.models import AnomalyFinding

MAX_EVIDENCE_FRAMES = 25

ANOMALY_TSHARK_FIELDS: list[str] = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "tcp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "dns.qry.name",
    "http.authorization",
    "http.response.code",
    "ftp.request.command",
    "smtp.req.command",
    "smtp.req.parameter",
]


def detect_port_scan(
    syn_records: list[tuple[int, str, str, int]],
    *,
    threshold: int = 15,
) -> list[AnomalyFinding]:
    """Detect TCP SYN scans from (frame_number, src_ip, dst_ip, dst_port) tuples."""
    pairs: dict[tuple[str, str], dict[int, int]] = {}
    for frame, src, dst, port in syn_records:
        bucket = pairs.setdefault((src, dst), {})
        bucket.setdefault(port, frame)

    findings: list[AnomalyFinding] = []
    for (src, dst), port_map in sorted(pairs.items()):
        if len(port_map) >= threshold:
            frames = sorted(port_map.values())[:MAX_EVIDENCE_FRAMES]
            findings.append(
                AnomalyFinding(
                    rule_id="PORT_SCAN_SYN",
                    severity="HIGH",
                    summary=(
                        f"TCP SYN scan detected from {src} to {dst} across {len(port_map)} ports."
                    ),
                    confidence=0.92,
                    entities={
                        "src_ip": src,
                        "dst_ip": dst,
                        "distinct_ports": len(port_map),
                        "sample_ports": sorted(port_map.keys())[:20],
                    },
                    evidence_frames=frames,
                )
            )
    return findings


def detect_dns_tunneling(
    dns_records: list[tuple[int, str, str]],
    *,
    entropy_threshold: float = 3.5,
    min_suspicious_queries: int = 10,
    min_label_length: int = 12,
) -> list[AnomalyFinding]:
    """Detect high-entropy DNS tunneling from (frame_number, src_ip, qname) tuples."""
    # Group by (src_ip, base_domain) -> {leftmost_label: (frame_number, entropy)}
    grouped: dict[tuple[str, str], dict[str, tuple[int, float]]] = {}

    for frame, src_ip, qname in dns_records:
        cleaned = qname.strip().rstrip(".").lower()
        parts = [p for p in cleaned.split(".") if p]
        if len(parts) < 3:
            continue
        leftmost = parts[0]
        if len(leftmost) < min_label_length:
            continue
        entropy = shannon_entropy(leftmost)
        if entropy < entropy_threshold:
            continue
        base_domain = ".".join(parts[1:])
        bucket = grouped.setdefault((src_ip, base_domain), {})
        bucket.setdefault(leftmost, (frame, entropy))

    findings: list[AnomalyFinding] = []
    for (src_ip, base_domain), label_map in sorted(grouped.items()):
        if len(label_map) >= min_suspicious_queries:
            frames = sorted(val[0] for val in label_map.values())[:MAX_EVIDENCE_FRAMES]
            entropies = [val[1] for val in label_map.values()]
            max_ent = round(max(entropies), 4)
            avg_ent = round(sum(entropies) / len(entropies), 4)
            findings.append(
                AnomalyFinding(
                    rule_id="DNS_TUNNELING",
                    severity="HIGH",
                    summary=(
                        f"High-entropy DNS tunneling suspected from {src_ip} to {base_domain} "
                        f"({len(label_map)} unique subdomains, max entropy {max_ent})."
                    ),
                    confidence=0.90,
                    entities={
                        "src_ip": src_ip,
                        "base_domain": base_domain,
                        "unique_suspicious_subdomains": len(label_map),
                        "max_entropy": max_ent,
                        "avg_entropy": avg_ent,
                    },
                    evidence_frames=frames,
                )
            )
    return findings


def detect_cleartext_credentials(
    cred_records: list[tuple[int, str, str, str, str]],
) -> list[AnomalyFinding]:
    """Detect cleartext credentials from (frame, src_ip, dst_ip, protocol, mechanism) tuples.

    Expected protocols/mechanisms:
      - HTTP: "Authorization: Basic"
      - FTP: "USER" / "PASS"
      - SMTP: "AUTH LOGIN" / "AUTH PLAIN"
    """
    grouped: dict[tuple[str, str, str], tuple[set[str], list[int]]] = {}
    for frame, src_ip, dst_ip, protocol, mechanism in cred_records:
        key = (protocol.upper(), src_ip, dst_ip)
        mechs, frames = grouped.setdefault(key, (set(), []))
        mechs.add(mechanism)
        if frame not in frames:
            frames.append(frame)

    findings: list[AnomalyFinding] = []
    for (protocol, src_ip, dst_ip), (mechs, frames) in sorted(grouped.items()):
        sorted_mechs = sorted(mechs)
        sorted_frames = sorted(frames)[:MAX_EVIDENCE_FRAMES]
        findings.append(
            AnomalyFinding(
                rule_id="CLEARTEXT_CREDENTIALS",
                severity="CRITICAL",
                summary=(
                    f"Cleartext {protocol} credentials ({', '.join(sorted_mechs)}) observed "
                    f"from {src_ip} to {dst_ip}."
                ),
                confidence=0.98,
                entities={
                    "protocol": protocol,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "mechanisms": sorted_mechs,
                    "occurrences": len(frames),
                },
                evidence_frames=sorted_frames,
            )
        )
    return findings


def detect_http_error_spike(
    error_records: list[tuple[int, str, str, int]],
    *,
    threshold: int = 10,
) -> list[AnomalyFinding]:
    """Detect HTTP 4xx/5xx error spikes from (frame, client_ip, server_ip, status_code) tuples."""
    grouped: dict[tuple[str, str], tuple[Counter[str], list[int]]] = {}
    for frame, client_ip, server_ip, status_code in error_records:
        if status_code < 400 or status_code > 599:
            continue
        counts, frames = grouped.setdefault((client_ip, server_ip), (Counter(), []))
        counts[str(status_code)] += 1
        frames.append(frame)

    findings: list[AnomalyFinding] = []
    for (client_ip, server_ip), (counts, frames) in sorted(grouped.items()):
        if len(frames) >= threshold:
            sorted_frames = sorted(set(frames))[:MAX_EVIDENCE_FRAMES]
            findings.append(
                AnomalyFinding(
                    rule_id="HTTP_ERROR_SPIKE",
                    severity="MEDIUM",
                    summary=(
                        f"HTTP 4xx/5xx error spike triggered by {client_ip} against {server_ip} "
                        f"({len(frames)} error responses)."
                    ),
                    confidence=0.85,
                    entities={
                        "src_ip": client_ip,
                        "dst_ip": server_ip,
                        "error_count": len(frames),
                        "status_codes": dict(sorted(counts.items())),
                    },
                    evidence_frames=sorted_frames,
                )
            )
    return findings


def detect_beaconing(
    conn_records: list[tuple[int, float, str, str, int]],
    *,
    min_connections: int = 8,
    max_cv: float = 0.15,
    min_interval_sec: float = 0.5,
) -> list[AnomalyFinding]:
    """Detect periodic beaconing from (frame, timestamp_epoch, src_ip, dst_ip, dst_port) tuples."""
    grouped: dict[tuple[str, str, int], list[tuple[float, int]]] = {}
    for frame, ts, src_ip, dst_ip, dst_port in conn_records:
        grouped.setdefault((src_ip, dst_ip, dst_port), []).append((ts, frame))

    findings: list[AnomalyFinding] = []
    for (src_ip, dst_ip, dst_port), events in sorted(grouped.items()):
        if len(events) < min_connections:
            continue
        events.sort(key=lambda item: (item[0], item[1]))
        deltas = [events[i + 1][0] - events[i][0] for i in range(len(events) - 1)]
        if not deltas:
            continue
        mean_interval = statistics.fmean(deltas)
        if mean_interval < min_interval_sec:
            continue
        stdev = statistics.pstdev(deltas)
        cv = stdev / mean_interval
        if cv < max_cv:
            frames = [frame for _ts, frame in events][:MAX_EVIDENCE_FRAMES]
            findings.append(
                AnomalyFinding(
                    rule_id="BEACONING_PERIODIC",
                    severity="HIGH",
                    summary=(
                        f"Periodic TCP beaconing detected from {src_ip} to {dst_ip}:{dst_port} "
                        f"({len(events)} connections, mean interval {mean_interval:.2f}s, "
                        f"CV {cv:.4f})."
                    ),
                    confidence=0.88,
                    entities={
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "connection_count": len(events),
                        "mean_interval_sec": round(mean_interval, 4),
                        "coefficient_of_variation": round(cv, 4),
                    },
                    evidence_frames=frames,
                )
            )
    return findings


def _is_truthy_flag(raw: str) -> bool:
    return raw.strip().lower() in ("1", "true")


def _is_falsy_flag(raw: str) -> bool:
    return raw.strip().lower() in ("0", "false", "")


def run_anomaly_detectors_on_tsv(
    stdout: str,
    *,
    port_scan_threshold: int = 15,
    dns_entropy_threshold: float = 3.5,
    dns_min_suspicious_queries: int = 10,
    http_error_spike_threshold: int = 10,
    drop_incomplete_last_line: bool = False,
) -> list[AnomalyFinding]:
    """Parse tshark anomaly fields TSV output and execute all 5 deterministic detectors."""
    syn_records: list[tuple[int, str, str, int]] = []
    beacon_records: list[tuple[int, float, str, str, int]] = []
    dns_records: list[tuple[int, str, str]] = []
    cred_records: list[tuple[int, str, str, str, str]] = []
    http_error_records: list[tuple[int, str, str, int]] = []

    raw_lines = stdout.splitlines()
    if drop_incomplete_last_line and raw_lines and not stdout.endswith(("\n", "\r")):
        raw_lines = raw_lines[:-1]
    lines = [line for line in raw_lines if line.strip()]
    start_idx = 1 if lines and lines[0].lower().startswith("frame.number") else 0

    for line in lines[start_idx:]:
        cols = line.split("\t")
        if len(cols) < len(ANOMALY_TSHARK_FIELDS):
            cols.extend([""] * (len(ANOMALY_TSHARK_FIELDS) - len(cols)))
        row = dict(zip(ANOMALY_TSHARK_FIELDS, cols, strict=False))

        raw_frame = row["frame.number"].strip()
        if not raw_frame.isdigit():
            continue
        frame_num = int(raw_frame)

        src_ip = row["ip.src"].split(",", 1)[0].strip()
        dst_ip = row["ip.dst"].split(",", 1)[0].strip()

        # 1 & 5: TCP SYN (no ACK) -> Port scan + Beaconing
        if (
            src_ip
            and dst_ip
            and _is_truthy_flag(row["tcp.flags.syn"])
            and _is_falsy_flag(row["tcp.flags.ack"])
        ):
            raw_port = row["tcp.dstport"].split(",", 1)[0].strip()
            if raw_port.isdigit():
                dst_port = int(raw_port)
                syn_records.append((frame_num, src_ip, dst_ip, dst_port))
                raw_ts = row["frame.time_epoch"].strip()
                try:
                    ts = float(raw_ts)
                except ValueError:
                    ts = -1.0
                if ts >= 0.0:
                    beacon_records.append((frame_num, ts, src_ip, dst_ip, dst_port))

        # 2: DNS queries -> DNS tunneling
        raw_dns = row["dns.qry.name"].strip()
        if raw_dns and src_ip:
            for qname in (q.strip() for q in raw_dns.split(",") if q.strip()):
                dns_records.append((frame_num, src_ip, qname))

        # 3: Cleartext credentials (HTTP Basic, FTP USER/PASS, SMTP AUTH LOGIN/PLAIN)
        raw_auth = row["http.authorization"].strip()
        if raw_auth and raw_auth.lower().startswith("basic ") and src_ip and dst_ip:
            cred_records.append((frame_num, src_ip, dst_ip, "HTTP", "Authorization: Basic"))

        raw_ftp_cmd = row["ftp.request.command"].strip().upper()
        if raw_ftp_cmd in ("USER", "PASS") and src_ip and dst_ip:
            cred_records.append((frame_num, src_ip, dst_ip, "FTP", f"FTP {raw_ftp_cmd}"))

        raw_smtp_cmd = row["smtp.req.command"].strip().upper()
        raw_smtp_param = row["smtp.req.parameter"].strip().upper()
        if raw_smtp_cmd == "AUTH" and src_ip and dst_ip:
            if raw_smtp_param.startswith("LOGIN"):
                cred_records.append((frame_num, src_ip, dst_ip, "SMTP", "SMTP AUTH LOGIN"))
            elif raw_smtp_param.startswith("PLAIN"):
                cred_records.append((frame_num, src_ip, dst_ip, "SMTP", "SMTP AUTH PLAIN"))

        # 4: HTTP 4xx/5xx responses (response dst_ip is the triggering client, src_ip is server)
        raw_http_code = row["http.response.code"].split(",", 1)[0].strip()
        if raw_http_code.isdigit() and src_ip and dst_ip:
            code = int(raw_http_code)
            if 400 <= code <= 599:
                http_error_records.append((frame_num, dst_ip, src_ip, code))

    findings: list[AnomalyFinding] = []
    findings.extend(detect_port_scan(syn_records, threshold=port_scan_threshold))
    findings.extend(
        detect_dns_tunneling(
            dns_records,
            entropy_threshold=dns_entropy_threshold,
            min_suspicious_queries=dns_min_suspicious_queries,
        )
    )
    findings.extend(detect_cleartext_credentials(cred_records))
    findings.extend(
        detect_http_error_spike(http_error_records, threshold=http_error_spike_threshold)
    )
    findings.extend(detect_beaconing(beacon_records))
    return findings
