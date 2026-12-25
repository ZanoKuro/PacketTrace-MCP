"""Pure-Python DFIR anomaly detection heuristics (completed in Prompt 5)."""

from __future__ import annotations

from packettrace_mcp.models import AnomalyFinding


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
    for (src, dst), port_map in pairs.items():
        if len(port_map) >= threshold:
            frames = sorted(port_map.values())[:25]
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
                    },
                    evidence_frames=frames,
                )
            )
    return findings
