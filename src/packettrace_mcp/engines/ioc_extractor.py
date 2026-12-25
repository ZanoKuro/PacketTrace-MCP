"""Deterministic IoC extraction and Shannon entropy utilities."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from packettrace_mcp.models import (
    DnsQueryIoc,
    ExtractIocsData,
    HttpHostIoc,
    HttpUriIoc,
    IocCountItem,
    SmtpEntityIoc,
)

# RFC 5737 documentation/test-net ranges represent external hosts in synthetic DFIR captures.
_RFC5737_EXTERNAL_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

DNS_QTYPE_MAP: dict[str, str] = {
    "1": "A",
    "2": "NS",
    "5": "CNAME",
    "6": "SOA",
    "12": "PTR",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
    "33": "SRV",
    "65": "HTTPS",
    "255": "ANY",
}

IOC_TSHARK_FIELDS: list[str] = [
    "frame.number",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "dns.qry.name",
    "dns.qry.type",
    "http.host",
    "http.request.method",
    "http.request.uri",
    "http.user_agent",
    "tls.handshake.extensions_server_name",
    "imf.from",
    "imf.to",
    "imf.subject",
    "smtp.req.command",
    "smtp.req.parameter",
]

MAX_SAMPLE_FRAMES = 10
_SMTP_ANGLE_ADDR_RE = re.compile(r"<([^<>\s]+)>")


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits/char) for a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def longest_label_entropy(domain: str) -> float:
    """Calculate Shannon entropy of the longest dot-separated label in a domain name."""
    labels = [part for part in domain.strip(".").split(".") if part]
    if not labels:
        return 0.0
    longest = max(labels, key=len)
    return round(shannon_entropy(longest), 4)


def is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is a private/local IP (excluding RFC 5737 external test nets)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address) and any(
        addr in net for net in _RFC5737_EXTERNAL_TEST_NETS
    ):
        return False
    return not addr.is_global


def _is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return True


def _normalize_qtype(raw_qtype: str) -> str:
    cleaned = raw_qtype.strip().upper()
    if not cleaned:
        return "UNKNOWN"
    return DNS_QTYPE_MAP.get(cleaned, cleaned)


def _extract_smtp_address(raw_param: str) -> str | None:
    match = _SMTP_ANGLE_ADDR_RE.search(raw_param)
    if match:
        return match.group(1).strip()
    if ":" in raw_param:
        tail = raw_param.split(":", 1)[1].strip()
        return tail or None
    return raw_param.strip() or None


@dataclass
class _AggBucket:
    count: int = 0
    frames: list[int] = field(default_factory=list)
    seen_frames: set[int] = field(default_factory=set)

    def add(self, frame_num: int) -> None:
        self.count += 1
        if frame_num not in self.seen_frames and len(self.frames) < MAX_SAMPLE_FRAMES:
            self.seen_frames.add(frame_num)
            self.frames.append(frame_num)


def extract_iocs_from_tsv(
    stdout: str,
    *,
    include_private_ips: bool = False,
    max_items_per_category: int = 100,
    drop_incomplete_last_line: bool = False,
) -> tuple[ExtractIocsData, bool]:
    """Parse tshark IOC fields TSV output into deduplicated, frame-cited IoC collections.

    Returns (ExtractIocsData, any_category_truncated).
    """
    external_ips: dict[str, _AggBucket] = {}
    private_ips: dict[str, _AggBucket] = {}
    dns_queries: dict[tuple[str, str], _AggBucket] = {}
    http_hosts: dict[str, _AggBucket] = {}
    http_uris: dict[tuple[str, str], _AggBucket] = {}
    user_agents: dict[str, _AggBucket] = {}
    tls_sni: dict[str, _AggBucket] = {}
    imf_entities: list[SmtpEntityIoc] = []
    smtp_envelope_entities: list[SmtpEntityIoc] = []

    raw_lines = stdout.splitlines()
    if drop_incomplete_last_line and raw_lines and not stdout.endswith(("\n", "\r")):
        raw_lines = raw_lines[:-1]
    lines = [line for line in raw_lines if line.strip()]
    # Skip header line if present
    start_idx = 1 if lines and lines[0].lower().startswith("frame.number") else 0

    for line in lines[start_idx:]:
        cols = line.split("\t")
        if len(cols) < len(IOC_TSHARK_FIELDS):
            cols.extend([""] * (len(IOC_TSHARK_FIELDS) - len(cols)))

        row = dict(zip(IOC_TSHARK_FIELDS, cols, strict=False))
        raw_frame = row["frame.number"].strip()
        if not raw_frame.isdigit():
            continue
        frame_num = int(raw_frame)

        # 1. IPv4 / IPv6 addresses (split comma-separated multi-values)
        for ip_field in ("ip.src", "ip.dst", "ipv6.src", "ipv6.dst"):
            raw_ips = row[ip_field].strip()
            if not raw_ips:
                continue
            for ip_val in (part.strip() for part in raw_ips.split(",") if part.strip()):
                if not _is_valid_ip(ip_val):
                    continue
                if is_private_ip(ip_val):
                    if include_private_ips:
                        private_ips.setdefault(ip_val, _AggBucket()).add(frame_num)
                else:
                    external_ips.setdefault(ip_val, _AggBucket()).add(frame_num)

        # 2. DNS queries
        raw_dns = row["dns.qry.name"].strip()
        if raw_dns:
            domains = [d.strip().rstrip(".").lower() for d in raw_dns.split(",") if d.strip()]
            qtypes = [q.strip() for q in row["dns.qry.type"].split(",")]
            for idx, domain in enumerate(domains):
                raw_qt = qtypes[idx] if idx < len(qtypes) else (qtypes[0] if qtypes else "")
                qtype = _normalize_qtype(raw_qt)
                dns_queries.setdefault((domain, qtype), _AggBucket()).add(frame_num)

        # 3. HTTP hosts, URIs, User-Agents
        raw_host = row["http.host"].strip()
        if raw_host:
            for host in (h.strip() for h in raw_host.split(",") if h.strip()):
                http_hosts.setdefault(host, _AggBucket()).add(frame_num)

        raw_uri = row["http.request.uri"].strip()
        if raw_uri:
            method = row["http.request.method"].strip().upper() or "UNKNOWN"
            http_uris.setdefault((raw_uri, method), _AggBucket()).add(frame_num)

        raw_ua = row["http.user_agent"].strip()
        if raw_ua:
            user_agents.setdefault(raw_ua, _AggBucket()).add(frame_num)

        # 4. TLS SNI
        raw_sni = row["tls.handshake.extensions_server_name"].strip()
        if raw_sni:
            for sni in (s.strip().lower() for s in raw_sni.split(",") if s.strip()):
                tls_sni.setdefault(sni, _AggBucket()).add(frame_num)

        # 5. SMTP / IMF entities
        imf_from = row["imf.from"].strip() or None
        imf_to = row["imf.to"].strip() or None
        imf_subject = row["imf.subject"].strip() or None
        if imf_from or imf_to or imf_subject:
            imf_entities.append(
                SmtpEntityIoc(
                    sender=imf_from,
                    recipient=imf_to,
                    subject=imf_subject,
                    frame=frame_num,
                )
            )
        else:
            smtp_cmd = row["smtp.req.command"].strip().upper()
            smtp_param = row["smtp.req.parameter"].strip()
            if smtp_cmd == "MAIL" and smtp_param:
                smtp_envelope_entities.append(
                    SmtpEntityIoc(
                        sender=_extract_smtp_address(smtp_param),
                        recipient=None,
                        subject=None,
                        frame=frame_num,
                    )
                )
            elif smtp_cmd == "RCPT" and smtp_param:
                smtp_envelope_entities.append(
                    SmtpEntityIoc(
                        sender=None,
                        recipient=_extract_smtp_address(smtp_param),
                        subject=None,
                        frame=frame_num,
                    )
                )

    smtp_entities = imf_entities if imf_entities else smtp_envelope_entities

    truncated = False

    def _cap_count_items(buckets: dict[str, _AggBucket]) -> list[IocCountItem]:
        nonlocal truncated
        ordered = sorted(buckets.items(), key=lambda kv: (-kv[1].count, kv[0]))
        if len(ordered) > max_items_per_category:
            truncated = True
            ordered = ordered[:max_items_per_category]
        return [
            IocCountItem(value=val, count=b.count, sample_frames=sorted(b.frames))
            for val, b in ordered
        ]

    dns_ordered = sorted(dns_queries.items(), key=lambda kv: (-kv[1].count, kv[0][0], kv[0][1]))
    if len(dns_ordered) > max_items_per_category:
        truncated = True
        dns_ordered = dns_ordered[:max_items_per_category]
    dns_items = [
        DnsQueryIoc(
            domain=domain,
            qtype=qtype,
            count=bucket.count,
            max_label_entropy=longest_label_entropy(domain),
            sample_frames=sorted(bucket.frames),
        )
        for (domain, qtype), bucket in dns_ordered
    ]

    host_ordered = sorted(http_hosts.items(), key=lambda kv: (-kv[1].count, kv[0]))
    if len(host_ordered) > max_items_per_category:
        truncated = True
        host_ordered = host_ordered[:max_items_per_category]
    http_host_items = [
        HttpHostIoc(host=host, count=b.count, sample_frames=sorted(b.frames))
        for host, b in host_ordered
    ]

    uri_ordered = sorted(http_uris.items(), key=lambda kv: (-kv[1].count, kv[0][0], kv[0][1]))
    if len(uri_ordered) > max_items_per_category:
        truncated = True
        uri_ordered = uri_ordered[:max_items_per_category]
    http_uri_items = [
        HttpUriIoc(uri=uri, method=method, count=b.count, sample_frames=sorted(b.frames))
        for (uri, method), b in uri_ordered
    ]

    smtp_sorted = sorted(smtp_entities, key=lambda item: item.frame)
    if len(smtp_sorted) > max_items_per_category:
        truncated = True
        smtp_sorted = smtp_sorted[:max_items_per_category]

    data = ExtractIocsData(
        external_ips=_cap_count_items(external_ips),
        private_ips=_cap_count_items(private_ips) if include_private_ips else [],
        dns_queries=dns_items,
        http_hosts=http_host_items,
        http_uris=http_uri_items,
        user_agents=_cap_count_items(user_agents),
        tls_sni=_cap_count_items(tls_sni),
        smtp_entities=smtp_sorted,
    )
    return data, truncated
