"""Secret redaction utilities so plaintext credentials never appear in reports."""

from __future__ import annotations

import re
from typing import Iterable, Optional


# Supports empty username (e.g. redis://:pass@host) and passwords containing '@'
_URI_CRED_RE = re.compile(
    r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|http|https)://[^/\s:@\"'`]*:)([^\s\"'`]{2,})(@[A-Za-z0-9._\-\[\]:]+(?:/[^\s\"'`]*)?)"
)
_PRIVATE_KEY_HEADER_RE = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----).*", re.DOTALL
)
# High-confidence token prefixes swept globally across every evidence line
_GLOBAL_SECRET_TOKEN_RE = re.compile(
    r"""(?:\b(?:sk-(?:proj|svcacct)-[A-Za-z0-9_-]{12,}|sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{12,}|sk-(?!ant-|live_|test_)[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk_live_|rk_live_|sk_test_|rk_test_)[0-9a-zA-Z]{16,}|(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}|LTAI[A-Za-z0-9]{16,24}|AKID[A-Za-z0-9]{30,}|SK[0-9a-fA-F]{32})\b|https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+|https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]{30,})"""
)
_BEARER_TOKEN_RE = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]{16,})")
_QUERY_SECRET_RE = re.compile(
    r"""(?i)([?&](?:api_?key|access_?token|auth_?token|refresh_?token|id_?token|token|secret|password|passwd|pwd|client_?secret|key|sig|signature)=)([^&#\s"'`]+)"""
)
_KV_TRIPLE_SECRET_RE = re.compile(
    r"""(?i)(\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|private_?key|client_?secret|jwt_?secret|stripe_?key|bot_?token|token)\b\s*(?:[:=]|===?)\s*(\"\"\"|'''))([^\n]{4,}?)(\2)"""
)
_KV_QUOTED_SECRET_RE = re.compile(
    r"""(?i)(\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|private_?key|client_?secret|jwt_?secret|stripe_?key|bot_?token|token)\b\s*(?:[:=]|===?)\s*)(?:"((?:\\.|[^"\\\n]){4,})"|'((?:\\.|[^'\\\n]){4,})')"""
)
_KV_UNQUOTED_SECRET_RE = re.compile(
    r"""(?i)(\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|private_?key|client_?secret|jwt_?secret|stripe_?key|bot_?token|token)\b\s*[:=]\s*)([^\s"'`#&;,)\]}]{4,})"""
)

_SAFE_UNQUOTED_VALUES = {
    "true",
    "false",
    "null",
    "none",
    "undefined",
    "empty",
    "changeme",
    "placeholder",
    "example",
    "dummy",
    "your_api_key",
    "your_api_key_here",
    "your_password",
    "your_secret",
    "your_token",
    "<redacted>",
    "[redacted]",
}


def redact_secret(value: str) -> str:
    """Mask a secret string preserving only minimal prefix/suffix context.

    - Length >= 14: first 6 chars + '****' + last 4 chars
    - Length 10..13: first 3 chars + '****' + last 2 chars
    - Length 5..9: first 2 chars + '****'
    - Length < 5: '****'
    """
    if not value:
        return "****"
    cleaned = value.strip()
    if "****" in cleaned or "[REDACTED]" in cleaned:
        return cleaned
    n = len(cleaned)
    if n >= 14:
        return cleaned[:6] + "****" + cleaned[-4:]
    if n >= 10:
        return cleaned[:3] + "****" + cleaned[-2:]
    if n >= 5:
        return cleaned[:2] + "****"
    return "****"


def redact_uri(uri: str) -> str:
    """Mask password inside a connection URI while preserving scheme and host."""

    def _replace(match: re.Match) -> str:
        return match.group(1) + redact_secret(match.group(2)) + match.group(3)

    return _URI_CRED_RE.sub(_replace, uri)


def _should_skip_unquoted_redaction(val: str) -> bool:
    if not val or "****" in val or "[REDACTED]" in val:
        return True
    if val.startswith(("$", "${", "{{", "<", "(", "[")):
        return True
    if "(" in val or ")" in val:
        return True
    low = val.lower()
    if low in _SAFE_UNQUOTED_VALUES:
        return True
    # Common code references like os.environ / process.env / req.body
    if low.startswith(("os.", "process.", "env.", "req.", "request.", "config.", "settings.", "self.", "this.")):
        return True
    return False


def redact_line(
    line: str,
    secrets: Optional[Iterable[str]] = None,
    max_len: int = 160,
) -> str:
    """Redact explicit secrets PLUS global sweeps for prefixes, URIs, query params, and assignments."""
    text = line.strip()
    pk_match = _PRIVATE_KEY_HEADER_RE.search(text)
    if pk_match:
        return pk_match.group(1) + " [REDACTED]"

    # 1. Explicit caller-provided secrets (longest first)
    if secrets:
        unique_secrets = sorted(
            {s for s in secrets if s and len(s.strip()) >= 3},
            key=len,
            reverse=True,
        )
        for secret in unique_secrets:
            if "://" in secret and "@" in secret:
                masked = redact_uri(secret)
            else:
                masked = redact_secret(secret)
            text = text.replace(secret, masked)

    # 2. Database/HTTP URI embedded credentials
    text = redact_uri(text)

    # 3. URL Query string sensitive parameters (?api_key=...&token=...)
    def _query_replace(match: re.Match) -> str:
        val = match.group(2)
        if _should_skip_unquoted_redaction(val):
            return match.group(0)
        return match.group(1) + redact_secret(val)

    text = _QUERY_SECRET_RE.sub(_query_replace, text)

    # 4. Global sweep for any other known high-confidence API key/token on the same line
    text = _GLOBAL_SECRET_TOKEN_RE.sub(lambda m: redact_secret(m.group(0)), text)

    # 5. Global sweep for Bearer tokens
    text = _BEARER_TOKEN_RE.sub(lambda m: m.group(1) + redact_secret(m.group(2)), text)

    # 6. Triple-quoted & quoted secret assignments / comparisons (handles escaped quotes like \")
    def _kv_triple_replace(match: re.Match) -> str:
        val = match.group(3)
        if "****" in val or "[REDACTED]" in val or val.lower() in _SAFE_UNQUOTED_VALUES:
            return match.group(0)
        return match.group(1) + redact_secret(val) + match.group(4)

    text = _KV_TRIPLE_SECRET_RE.sub(_kv_triple_replace, text)

    def _kv_quoted_replace(match: re.Match) -> str:
        prefix = match.group(1)
        if match.group(2) is not None:
            quote = '"'
            val = match.group(2)
        else:
            quote = "'"
            val = match.group(3) or ""
        if "****" in val or "[REDACTED]" in val or val.lower() in _SAFE_UNQUOTED_VALUES:
            return match.group(0)
        return prefix + quote + redact_secret(val) + quote

    text = _KV_QUOTED_SECRET_RE.sub(_kv_quoted_replace, text)

    # 7. Unquoted secret assignments (YAML / .env / Shell export)
    def _kv_unquoted_replace(match: re.Match) -> str:
        val = match.group(2)
        if _should_skip_unquoted_redaction(val):
            return match.group(0)
        return match.group(1) + redact_secret(val)

    text = _KV_UNQUOTED_SECRET_RE.sub(_kv_unquoted_replace, text)

    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text
