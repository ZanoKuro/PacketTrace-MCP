"""Redaction helpers for sensitive secrets and optional internal IPs."""

from __future__ import annotations

import re
from typing import Any

# Linear-time regexes using horizontal whitespace ([ \t]) only so patterns never
# backtrack catastrophically or bleed across CRLF/LF header boundaries.
AUTH_HEADER_RE = re.compile(
    r"(?i)((?:Proxy-)?Authorization[ \t]*:[ \t]*)"
    r"(?:((?:Basic|Bearer|Digest|Token|ApiKey|NTLM|Negotiate|OAuth|AWS4-HMAC-SHA256)[ \t]+))?"
    r"([^\r\n]+)"
)
API_KEY_HEADER_RE = re.compile(
    r"(?i)((?:X-API-Key|Api-Key|X-Auth-Token|X-Access-Token|X-Session-Token)[ \t]*:[ \t]*)"
    r"([^\r\n]+)"
)
COOKIE_HEADER_RE = re.compile(r"(?i)((?:Set-)?Cookie[ \t]*:[ \t]*)([^\r\n]+)")
SMTP_FTP_LINE_PASS_RE = re.compile(
    r"(?im)^((?:PASS|AUTH[ \t]+PLAIN|AUTH[ \t]+LOGIN)[ \t]+)([^\r\n]+)"
)
SMTP_FTP_INLINE_PASS_RE = re.compile(
    r"(?m)((?:\bPASS|(?<!250-)(?<!250 )\bAUTH[ \t]+PLAIN|(?<!250-)(?<!250 )\bAUTH[ \t]+LOGIN)"
    r"[ \t]+)([^\r\n]+)"
)
IMAP_LOGIN_RE = re.compile(
    r"(?im)^([A-Za-z0-9._-]{1,32}[ \t]+LOGIN[ \t]+[^ \t\r\n]+[ \t]+)([^\r\n]+)"
)
URL_USERINFO_RE = re.compile(
    r"(?i)(\b(?:https?|ftp|ftps|smtp|smtps|imap|pop3|ldap|ldaps)://[^/\s:@]{1,128}:)"
    r"([^/\s@]{1,256})(@)"
)
SENSITIVE_KV_RE = re.compile(
    r"(?i)((?:^|[?&;\s])"
    r"(?:password|passwd|pwd|passphrase|secret|client_secret|token|access_token|"
    r"refresh_token|id_token|api_key|apikey|auth_token|session_id)=)"
    r"([^&\s;#\r\n]+)"
)

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
PRIVATE_IPV4_RE = re.compile(
    rf"\b(?:10\.{_OCTET}\.{_OCTET}\.{_OCTET}"
    rf"|172\.(?:1[6-9]|2\d|3[0-1])\.{_OCTET}\.{_OCTET}"
    rf"|192\.168\.{_OCTET}\.{_OCTET})\b"
)
# RFC 4193 IPv6 ULA (fc00::/7) and RFC 4291 Link-Local (fe80::/10)
PRIVATE_IPV6_RE = re.compile(
    r"(?i)\b(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]{2,39}\b"
)

_SMTP_AUTH_START_RE = re.compile(r"(?i)\AAUTH[ \t]+(LOGIN|PLAIN)(?:[ \t]+(.*))?\Z")
_SMTP_CHALLENGE_RE = re.compile(r"\A334(?:[ \t].*)?\Z")
_SMTP_TERMINAL_RE = re.compile(r"(?i)\A(?:235|454|500|501|504|530|535|RSET|QUIT)\b")


def _replace_auth_header(match: re.Match[str]) -> str:
    prefix, scheme, value = match.groups()
    if value.strip() == "[REDACTED_AUTH]":
        return match.group(0)
    return f"{prefix}{scheme or ''}[REDACTED_AUTH]"


def _redact_multiline_smtp_auth(text: str) -> str:
    """Redact multi-step SMTP AUTH LOGIN / AUTH PLAIN Base64 challenge responses.

    Linear single-pass state machine over lines so server `334` prompts remain
    readable for DFIR while client-sent Base64 usernames/passwords are masked.
    """
    if "334" not in text and "AUTH" not in text.upper():
        return text

    lines = text.splitlines(keepends=True)
    out: list[str] = []
    remaining_client_steps = 0
    expect_client_secret = False

    for line in lines:
        stripped = line.rstrip("\r\n")
        eol = line[len(stripped) :]
        body = stripped.strip()

        start_match = _SMTP_AUTH_START_RE.fullmatch(body)
        if start_match:
            mech = start_match.group(1).upper()
            inline_arg = (start_match.group(2) or "").strip()
            if mech == "LOGIN":
                # Without inline username: 2 client steps (user + pass); with inline: 1 (pass).
                remaining_client_steps = 1 if inline_arg else 2
                expect_client_secret = False
            else:
                # 2-step AUTH PLAIN has no inline token -> 1 client step after 334.
                remaining_client_steps = 0 if inline_arg else 1
                expect_client_secret = False
            out.append(line)
            continue

        if remaining_client_steps > 0:
            if _SMTP_CHALLENGE_RE.fullmatch(body):
                expect_client_secret = True
                out.append(line)
                continue
            if _SMTP_TERMINAL_RE.match(body):
                remaining_client_steps = 0
                expect_client_secret = False
                out.append(line)
                continue
            if expect_client_secret and body and body != "*":
                out.append(f"[REDACTED_SECRET]{eol}")
                remaining_client_steps -= 1
                expect_client_secret = False
                continue

        out.append(line)

    return "".join(out)


def redact_text(text: str, *, redact_private_ips: bool = False) -> tuple[str, bool]:
    """Redact known credential patterns (and optionally private IPs) from text."""
    original = text
    result = _redact_multiline_smtp_auth(text)
    result = AUTH_HEADER_RE.sub(_replace_auth_header, result)
    result = API_KEY_HEADER_RE.sub(r"\1[REDACTED_AUTH]", result)
    result = COOKIE_HEADER_RE.sub(r"\1[REDACTED_COOKIE]", result)
    result = SMTP_FTP_LINE_PASS_RE.sub(r"\1[REDACTED_SECRET]", result)
    result = SMTP_FTP_INLINE_PASS_RE.sub(r"\1[REDACTED_SECRET]", result)
    result = IMAP_LOGIN_RE.sub(r"\1[REDACTED_SECRET]", result)
    result = URL_USERINFO_RE.sub(r"\1[REDACTED_SECRET]\3", result)
    result = SENSITIVE_KV_RE.sub(r"\1[REDACTED_SECRET]", result)
    if redact_private_ips:
        result = PRIVATE_IPV4_RE.sub("[REDACTED_PRIVATE_IP]", result)
        result = PRIVATE_IPV6_RE.sub("[REDACTED_PRIVATE_IP]", result)
    return result, (result != original)


_AUTH_FIELD_KEYS = frozenset(
    {
        "http.authorization",
        "http.proxy_authorization",
        "http.header.authorization",
        "http.header.proxy_authorization",
        "http.header.x_api_key",
        "http.header.x_auth_token",
        "http.header.x_access_token",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
    }
)
_COOKIE_FIELD_KEYS = frozenset(
    {
        "http.cookie",
        "http.cookie_pair",
        "http.set_cookie",
        "http.header.cookie",
        "http.header.set_cookie",
        "cookie",
        "set-cookie",
    }
)
_SECRET_FIELD_KEYS = frozenset(
    {
        "http.authbasic",
        "http.authbasic.password",
        "http.authbasic.user",
        "smtp.auth.password",
        "smtp.auth.username",
        "smtp.auth.plain",
        "ldap.simple",
        "mysql.passwd",
        "pgsql.password",
        "radius.user_password",
    }
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\A((?:Basic|Bearer|Digest|Token|ApiKey|NTLM|Negotiate|OAuth|AWS4-HMAC-SHA256)[ \t]+)"
    r"([^\r\n]+)\Z"
)
_SMTP_PARAM_AUTH_RE = re.compile(r"(?i)\A((?:PLAIN|LOGIN)[ \t]+)([^\r\n]+)\Z")


def _redact_sensitive_field_value(key: str, value: str) -> tuple[str, bool]:
    """Redact credential field values extracted directly by tshark (without header name)."""
    lowered = key.lower()
    if not value.strip():
        return value, False
    if lowered in _AUTH_FIELD_KEYS:
        if _AUTH_SCHEME_RE.match(value):
            return _AUTH_SCHEME_RE.sub(r"\1[REDACTED_AUTH]", value), True
        return "[REDACTED_AUTH]", True
    if lowered in _COOKIE_FIELD_KEYS:
        return "[REDACTED_COOKIE]", True
    if lowered in _SECRET_FIELD_KEYS:
        return "[REDACTED_SECRET]", True
    return value, False


def _redact_context_dependent_row(row: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Mask protocol argument fields whose sensitivity depends on sibling command fields."""
    changed = False
    ftp_cmd = str(row.get("ftp.request.command", "")).strip().upper()
    smtp_cmd = str(row.get("smtp.req.command", "")).strip().upper()
    pop_cmd = str(row.get("pop.request.command", "")).strip().upper()

    out = dict(row)
    if ftp_cmd == "PASS" and isinstance(out.get("ftp.request.arg"), str):
        if out["ftp.request.arg"].strip():
            out["ftp.request.arg"] = "[REDACTED_SECRET]"
            changed = True

    if pop_cmd == "PASS" and isinstance(out.get("pop.request.parameter"), str):
        if out["pop.request.parameter"].strip():
            out["pop.request.parameter"] = "[REDACTED_SECRET]"
            changed = True

    if smtp_cmd == "AUTH" and isinstance(out.get("smtp.req.parameter"), str):
        raw_param = out["smtp.req.parameter"]
        if raw_param.strip() and _SMTP_PARAM_AUTH_RE.match(raw_param.strip()):
            out["smtp.req.parameter"] = _SMTP_PARAM_AUTH_RE.sub(
                r"\1[REDACTED_SECRET]",
                raw_param.strip(),
            )
            changed = True

    return out, changed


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
        working, changed = _redact_context_dependent_row(value)
        out_dict: dict[str, Any] = {}
        for k, v in working.items():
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
            if isinstance(k, str) and isinstance(v, list):
                lowered_k = k.lower()
                if (
                    lowered_k in _AUTH_FIELD_KEYS
                    or lowered_k in _COOKIE_FIELD_KEYS
                    or lowered_k in _SECRET_FIELD_KEYS
                ):
                    redacted_items: list[Any] = []
                    for elem in v:
                        if isinstance(elem, str):
                            fv, fc = _redact_sensitive_field_value(k, elem)
                            nv, tc = redact_text(fv, redact_private_ips=redact_private_ips)
                            changed = changed or fc or tc
                            redacted_items.append(nv)
                        else:
                            nv, tc = redact_payload(elem, redact_private_ips=redact_private_ips)
                            changed = changed or tc
                            redacted_items.append(nv)
                    out_dict[k] = redacted_items
                    continue
            new_v, v_changed = redact_payload(v, redact_private_ips=redact_private_ips)
            changed = changed or v_changed
            out_dict[k] = new_v
        return out_dict, changed
    return value, False
