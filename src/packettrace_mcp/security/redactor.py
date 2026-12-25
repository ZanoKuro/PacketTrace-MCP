"""Redaction helpers for sensitive secrets and optional internal IPs."""

from __future__ import annotations

import re
from typing import Any

# Linear-time regexes (no nested quantifiers) to avoid ReDoS on large stream payloads.
AUTH_HEADER_RE = re.compile(
    r"(?i)((?:Proxy-)?Authorization\s*:\s*(?:Basic|Bearer|Digest)\s+)([^\r\n]+)"
)
COOKIE_HEADER_RE = re.compile(r"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)")
SMTP_FTP_LINE_PASS_RE = re.compile(
    r"(?im)^((?:PASS|AUTH\s+PLAIN|AUTH\s+LOGIN)\s+)([^\r\n]+)"
)
SMTP_FTP_INLINE_PASS_RE = re.compile(
    r"(?m)((?:\bPASS|\bAUTH\s+PLAIN)\s+)([^\r\n]+)"
)

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
PRIVATE_IPV4_RE = re.compile(
    rf"\b(?:10\.{_OCTET}\.{_OCTET}\.{_OCTET}"
    rf"|172\.(?:1[6-9]|2\d|3[0-1])\.{_OCTET}\.{_OCTET}"
    rf"|192\.168\.{_OCTET}\.{_OCTET})\b"
)


def redact_text(text: str, *, redact_private_ips: bool = False) -> tuple[str, bool]:
    """Redact known credential patterns (and optionally RFC1918 IPs) from text."""
    original = text
    result = AUTH_HEADER_RE.sub(r"\1[REDACTED_AUTH]", text)
    result = COOKIE_HEADER_RE.sub(r"\1[REDACTED_COOKIE]", result)
    result = SMTP_FTP_LINE_PASS_RE.sub(r"\1[REDACTED_SECRET]", result)
    result = SMTP_FTP_INLINE_PASS_RE.sub(r"\1[REDACTED_SECRET]", result)
    if redact_private_ips:
        result = PRIVATE_IPV4_RE.sub("[REDACTED_PRIVATE_IP]", result)
    return result, (result != original)


_AUTH_FIELD_KEYS = frozenset(
    {
        "http.authorization",
        "http.proxy_authorization",
        "authorization",
        "proxy-authorization",
    }
)
_COOKIE_FIELD_KEYS = frozenset(
    {
        "http.cookie",
        "http.set_cookie",
        "cookie",
        "set-cookie",
    }
)
_AUTH_SCHEME_RE = re.compile(r"(?i)^((?:Basic|Bearer|Digest)\s+)([^\r\n]+)$")


def _redact_sensitive_field_value(key: str, value: str) -> tuple[str, bool]:
    """Redact credential field values extracted directly by tshark (without header name)."""
    lowered = key.lower()
    if lowered in _AUTH_FIELD_KEYS and value.strip():
        if _AUTH_SCHEME_RE.match(value):
            return _AUTH_SCHEME_RE.sub(r"\1[REDACTED_AUTH]", value), True
        return "[REDACTED_AUTH]", True
    if lowered in _COOKIE_FIELD_KEYS and value.strip():
        return "[REDACTED_COOKIE]", True
    return value, False


def redact_payload(value: Any, *, redact_private_ips: bool = False) -> tuple[Any, bool]:
    """Recursively redact strings inside JSON-like structures."""
    if isinstance(value, str):
        return redact_text(value, redact_private_ips=redact_private_ips)
    if isinstance(value, list):
        changed = False
        out_list = []
        for item in value:
            new_item, item_changed = redact_payload(item, redact_private_ips=redact_private_ips)
            changed = changed or item_changed
            out_list.append(new_item)
        return out_list, changed
    if isinstance(value, dict):
        changed = False
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and isinstance(v, str):
                field_val, field_changed = _redact_sensitive_field_value(k, v)
                if field_changed:
                    new_v, text_changed = redact_text(
                        field_val,
                        redact_private_ips=redact_private_ips,
                    )
                    changed = True or text_changed
                    out_dict[k] = new_v
                    continue
            new_v, v_changed = redact_payload(v, redact_private_ips=redact_private_ips)
            changed = changed or v_changed
            out_dict[k] = new_v
        return out_dict, changed
    return value, False
