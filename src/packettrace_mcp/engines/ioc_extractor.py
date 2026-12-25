"""Deterministic IoC extraction and Shannon entropy utilities (completed in Prompt 4)."""

from __future__ import annotations

import ipaddress
import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits/char) for a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_private_ip(ip_str: str) -> bool:
    """Return True if ip_str is a non-global/private IP address."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not addr.is_global
