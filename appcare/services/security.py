"""Shared detection for credential-shaped values at trust boundaries."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from itertools import product

# One vocabulary for JSON key redaction and source-content key recognition.
# Secret fragments also classify compound identifiers such as service_password
# and token_count, consistently with structured-data redaction.
_SECRET_KEY_NAMES = (
    b"passphrase",
    b"password",
    b"pass",
    b"secret",
    b"token",
    b"api_key",
    b"authorization",
    b"cookie",
    b"credential",
    b"private_key",
    b"access_token",
    b"refresh_token",
    b"session_token",
)
# Shared source-content credential vocabulary. The P03 mirror and P04
# filesystem source must exclude the same named secrets.
_SECRET_SOURCE_NAMES = (
    b"password",
    b"passphrase",
    b"secret_key",
    b"secret",
    b"token",
    b"api_key",
    b"client_secret",
    b"private_key",
    b"private_token",
    b"access_key",
    b"refresh_key",
    b"session_key",
    b"auth_key",
    b"security_key",
    b"encryption_key",
    b"signing_key",
    b"cookie_key",
    b"aws_access_key_id",
    b"aws_secret_access_key",
    b"database_url",
    b"connection_string",
    b"dsn",
)


def _name_pattern(names: tuple[bytes, ...]) -> bytes:
    return rb"(?:" + b"|".join(rb"[_-]?".join(name.split(b"_")) for name in names) + rb")"


def _name_variants(names: tuple[bytes, ...]) -> set[bytes]:
    variants: set[bytes] = set()
    for name in names:
        parts = name.split(b"_")
        for separators in product((b"", b"_", b"-"), repeat=len(parts) - 1):
            value = parts[0]
            for separator, part in zip(separators, parts[1:], strict=True):
                value += separator + part
            variants.add(value)
    return variants


SECRET_KEY_PATTERN_BYTES = _name_pattern(_SECRET_KEY_NAMES)
_SECRET_SOURCE_NAMES_BYTES = rb"(?:db[_-]?)?" + _name_pattern(_SECRET_SOURCE_NAMES)
_source_name_variants = _name_variants(_SECRET_SOURCE_NAMES)
SECRET_IDENTIFIER_CORE_WORDS = frozenset(
    _name_variants(_SECRET_KEY_NAMES)
    | {prefix + name for prefix in (b"", b"db", b"db_", b"db-") for name in _source_name_variants}
    | {b"passwd", b"dbpasswd", b"db_passwd", b"db-passwd"}
)
SECRET_IDENTIFIER_PATTERN_BYTES = (
    rb"(?:"
    + _SECRET_SOURCE_NAMES_BYTES
    + rb"|(?<![a-z0-9_-])[a-z0-9_-]*"
    + SECRET_KEY_PATTERN_BYTES
    + rb"[a-z0-9_-]*)"
)
SECRET_PROVIDER_TOKEN_PATTERN_BYTES = (
    rb"(?i)(?:(?:sk|rk)_(?:live|test)_[a-z0-9]{16,}|"
    rb"(?<![a-z0-9_-])(?:gh[oprus]_|github_pat_|xox[baprs]-)[a-z0-9_-]{8,}|"
    rb"(?<![a-z0-9_-])sk-[a-z0-9_-]{20,})"
)

_REFERENCE = re.compile(
    r"^(?:vault|secret|appcare-secret)://[a-z0-9][a-z0-9._/-]{2,240}$",
    re.IGNORECASE,
)
CREDENTIAL_IDENTIFIER_BYTES = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
CREDENTIAL_TOKEN_PREFIXES_BYTES = (
    b"gho_",
    b"ghp_",
    b"ghr_",
    b"ghu_",
    b"ghs_",
    b"github_pat_",
    b"xoxb-",
    b"xoxa-",
    b"xoxp-",
    b"xoxr-",
    b"xoxs-",
    b"sk-",
)
CREDENTIAL_JWT_PATTERN_BYTES = rb"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
CREDENTIAL_TOKEN_PATTERN_BYTES = (
    rb"(?:" + b"|".join(CREDENTIAL_TOKEN_PREFIXES_BYTES) + rb")[A-Za-z0-9_-]{8,}"
)
CREDENTIAL_VALUE_PATTERN_BYTES = (
    rb"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|https?://[^\s/:]+:[^\s@]+@|"
    + CREDENTIAL_TOKEN_PATTERN_BYTES
    + rb"|\bAKIA[0-9A-Z]{16}\b|\bBearer\s+[A-Za-z0-9._~-]{20,})"
)
_JWT = re.compile(r"^(?:" + CREDENTIAL_JWT_PATTERN_BYTES.decode("ascii") + r")$")
_JWT_LIKE = re.compile(CREDENTIAL_JWT_PATTERN_BYTES.decode("ascii"))
_TOKEN_PREFIX = re.compile(CREDENTIAL_TOKEN_PATTERN_BYTES.decode("ascii"), re.IGNORECASE)
_CREDENTIAL_VALUE = re.compile(
    CREDENTIAL_VALUE_PATTERN_BYTES.decode("ascii"),
    re.IGNORECASE,
)
_SECRET_KEY = re.compile(
    SECRET_KEY_PATTERN_BYTES.decode("ascii"),
    re.IGNORECASE,
)
_SECRET_SEGMENT = re.compile(
    r"(?:^|[/_.:-])(?:access[_-]?token|api[_-]?key|apikey|authorization|bearer|"
    r"client[_-]?secret|credential|jwt|password|private[_-]?key|refresh[_-]?token|"
    r"secret|session[_-]?token|signature|sig|token)(?:[/_.:-]|$)",
    re.IGNORECASE,
)
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


def contains_credential_like(value: object) -> bool:
    """Detect raw, wrapped, embedded, or JWT-shaped credential values."""

    if not isinstance(value, str):
        return False
    return any(
        pattern.search(value) is not None
        for pattern in (_CREDENTIAL_VALUE, _JWT_LIKE, _TOKEN_PREFIX)
    )


def contains_credential_like_data(value: object) -> bool:
    """Detect credential-shaped strings or secret-named keys in JSON-like data."""

    if isinstance(value, Mapping):
        return any(
            _SECRET_KEY.search(str(key)) is not None or contains_credential_like_data(item)
            for key, item in value.items()
        )
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return any(contains_credential_like_data(item) for item in value)
    return contains_credential_like(value)


def is_secret_key(value: object) -> bool:
    """Return whether a JSON key names a field that must be redacted."""

    return isinstance(value, str) and _SECRET_KEY.search(value) is not None


def is_safe_credential_reference(value: object) -> bool:
    """Accept only opaque custody references, never wrapped raw tokens."""

    if not isinstance(value, str):
        return False
    normalized = value.strip()
    if _REFERENCE.fullmatch(normalized) is None:
        return False
    opaque = normalized.split("://", 1)[1]
    if _JWT.fullmatch(opaque) is not None or contains_credential_like(opaque):
        return False
    return _SECRET_SEGMENT.search(opaque) is None


def is_safe_credential_fingerprint(value: object) -> bool:
    """Accept only a non-secret SHA-256 fingerprint."""

    return isinstance(value, str) and _FINGERPRINT.fullmatch(value.strip()) is not None
