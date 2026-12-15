"""Bounded, read-only Linux filesystem backup source.

The legacy :class:`~appcare.backups.contracts.BackupSource` interface returns
in-memory components and remains available for small controlled fixtures.  The
source in this module also exposes metadata and chunk iterators so a later
artifact writer can process a large application without loading the tree into
memory.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
import stat
from _thread import LockType
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from enum import StrEnum
from pathlib import Path, PurePosixPath
from threading import Lock
from typing import Final

from ..revision import CapturedApplicationRevision, EvidenceClass, is_secret_path_name
from ..services.security import (
    CREDENTIAL_IDENTIFIER_BYTES,
    CREDENTIAL_TOKEN_PREFIXES_BYTES,
    SECRET_IDENTIFIER_CORE_WORDS,
    SECRET_IDENTIFIER_PATTERN_BYTES,
    contains_credential_like,
)
from .contracts import BackupBoundaryError, BackupTarget, validate_path_segment
from .models import BackupComponent
from .paths import validate_read_only_source
from .policy import (
    CONTENT_DATA_CLASSES,
    FILESYSTEM_DATA_CLASSES,
    FilesystemContentPolicy,
    FilesystemPolicyError,
)


class FilesystemSourceError(BackupBoundaryError):
    """A filesystem source could not be captured safely."""


class FilesystemEntryType(StrEnum):
    DIRECTORY = "directory"
    FILE = "file"
    SYMLINK = "symlink"
    SPECIAL = "special"


class FilesystemEntryClass(StrEnum):
    SAFE_DIRECTORY = "safe_directory"
    SAFE_FILE = "safe_file"
    SECRET_EXCLUDED = "secret_excluded"  # noqa: S105
    CONFIG_METADATA_ONLY = "config_metadata_only"
    SYMLINK_DENIED = "symlink_denied"
    SPECIAL_FILE_DENIED = "special_file_denied"
    HARDLINK_DENIED = "hardlink_denied"
    OVERSIZED_DENIED = "oversized_denied"
    UNKNOWN_UNAPPROVED = "unknown_unapproved"
    POLICY_EXCLUDED = "policy_excluded"


_MAX_ENTRIES: Final = 100_000
_MAX_FILE_BYTES: Final = 1 * 1024 * 1024 * 1024
_MAX_TOTAL_BYTES: Final = 2 * 1024 * 1024 * 1024
_MAX_CHUNK_BYTES: Final = 8 * 1024 * 1024
_MAX_SYMLINK_BYTES: Final = 4096
_SECRET_DIRECTORY_NAMES: Final = frozenset({".ssh", "secrets", "credentials"})
# Unapproved config and script-like names retain metadata only. Explicitly
# admitted paths are still subject to the complete-file secret deny scan.
_CONFIG_SUFFIXES: Final = (
    ".cfg",
    ".conf",
    ".ini",
    ".json",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".html",
    ".htm",
    ".shtml",
    ".shtm",
    ".xhtml",
    ".xht",
    ".mhtml",
    ".mht",
    ".svg",
    ".svgz",
    ".vue",
    ".svelte",
    ".astro",
    ".mdx",
    ".map",
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".php6",
    ".php7",
    ".php8",
    ".phtml",
    ".pht",
    ".phps",
    ".phar",
    ".inc",
    ".tpl",
    ".twig",
    ".hbs",
    ".handlebars",
    ".mustache",
    ".ejs",
    ".pug",
    ".jade",
    ".njk",
    ".erb",
    ".liquid",
    ".jsp",
    ".asp",
    ".aspx",
    ".cshtml",
    ".jinja",
    ".jinja2",
    ".j2",
    ".properties",
    ".toml",
    ".xml",
    ".yaml",
    ".yml",
)
# Shared raw vocabulary; PHP is classified conservatively, never parsed.
_SECRET_NAME: Final = rb"(?:" + SECRET_IDENTIFIER_PATTERN_BYTES + rb"|(?:db[_-]?)?passwd)"
_SECRET_NAME_PATTERN: Final = re.compile(_SECRET_NAME, re.IGNORECASE)
_WRITE_OPERATOR: Final = rb"(?<![=!<>])(?:(?:\?\?|\*\*|<<|>>|[.+*/%&|^?-])?=(?![=>]))"
_NAMED_PREFIX: Final = _SECRET_NAME + rb"[\"']?\s*(?:\]\s*)?"
_NAMED_VALUE_PATTERN: Final = re.compile(
    _NAMED_PREFIX
    + rb"(?:"
    + _WRITE_OPERATOR
    + rb"|:(?![/=])|=>)\s*(?:[\"'][^\"']|[^\s\"';,}\])/>&=])",
    re.IGNORECASE,
)
# A comment can separate a name/operator/value by arbitrarily many bytes.
# Exclude at its opening marker instead of buffering or interpreting its body.
_NAMED_COMMENT_PATTERN: Final = re.compile(
    _NAMED_PREFIX + rb"(?:(?:" + _WRITE_OPERATOR + rb"|:(?![/=])|=>)\s*)?(?:/\*|//|\#)",
    re.IGNORECASE,
)
_LONG_SECRET_NAME_PATTERN: Final = re.compile(_SECRET_NAME + rb"[a-z0-9_-]{256}", re.IGNORECASE)
# The only PHP exception is a short, complete public constant definition.
# Shared secret identifiers are checked independently, including in its value.
_PHP_PUBLIC_LITERAL: Final = rb"(?:'[^'\\$]{0,128}'|\"[^\"\\$]{0,128}\")"
_PHP_PUBLIC_DEFINE_PATTERN: Final = re.compile(
    rb"\bdefine\s*\(\s*(?:"
    + _PHP_PUBLIC_LITERAL
    + rb"\s*,\s*"
    + _PHP_PUBLIC_LITERAL
    + rb"\s*(?:,\s*(?:true|false)\s*)?"
    + rb"|(?:strtolower|strtoupper)\s*\(\s*"
    + _PHP_PUBLIC_LITERAL
    + rb"\s*\)\s*,\s*(?:''|\"\")\s*)\)",
    re.IGNORECASE,
)
# Match dangerous names even as quoted callbacks or imports. There is no list
# of callback consumers: register_shutdown_function/ob_start/etc. need no rules.
_PHP_RISK_PATTERN: Final = re.compile(
    rb"\b(?:define|eval|assert|chr|implode|join|base64_decode|hex2bin|rawurldecode|urldecode|"
    rb"str_rot13|strrev|unserialize|parse_str|extract|call_user_func(?:_array)?|"
    rb"forward_static_call(?:_array)?|create_function|fromcallable|"
    rb"[a-z0-9_]*callback[a-z0-9_]*|reflection[a-z0-9_]*)\b"
    rb"|\$\s*(?:\$|\{)|->\s*(?:\$|\{)|\$[a-z_][a-z0-9_]*\s*(?:\(|::)"
    rb"|[\]\)]\s*\(|['\"]\s*\(|<<<|`|\#\["
    rb"|['\"]\s*(?:\.|/[/*]|\#)|\.=|\\(?:x[0-9a-f]|u\{|[0-7])"
    rb"|\[\s*(?:\$|\(|/\*|[a-z_\\][a-z0-9_\\]*\s*\()"
    rb"|(?<![$a-z0-9_])(?!(?:php)\b)[a-z_][a-z0-9_]*\s*//"
    rb"|\)\s*=>|\b(?:name|key)\s*:\s*\$"
    rb"|[^\s]{256}",
    re.IGNORECASE,
)
_WHITESPACE_PATTERN: Final = re.compile(rb"\s+")
# File extensions cannot identify every script or inline-script container.
# Treat these content markers as ambiguous in any file, including examples and
# comments; the fixed rolling window handles split chunks without parsing.
_EXECUTABLE_CONTENT: Final = re.compile(
    rb"(?:\#\!|<\s*script\b|\bon[a-z0-9_-]{2,64}\s*=|"
    rb"javascript\s*:|<\?(?:php\b|=|\s|/\*|//|\#)|<%)",
    re.IGNORECASE,
)
# These are bounded ambiguity markers, not a language parser. A long call is
# excluded before its opening can roll out of the fixed scan window.
_PHP_DYNAMIC_CALL: Final = re.compile(
    rb"(?:\b(?!(?:foreach|if|while|switch|for|catch|isset|empty|unset|array)\b)"
    rb"[a-z_\\][a-z0-9_\\]*\s*|\*/\s*)"
    rb"\([^)]{0,256}(?:\$|[^)]{256})",
    re.IGNORECASE,
)
_COMPUTED_PROPERTY: Final = re.compile(
    rb"(?:\{\s*(?:\[|/\*|//)|\[\s*[a-z_][a-z0-9_]*\s*\[|"
    rb"\[[^\]]{0,256}(?:\]\s*:|/\*|//|[^\]]{256}))",
    re.IGNORECASE,
)
# After an obvious member receiver, allow only bounded plain quoted keys or
# numeric indexes. Other member expressions are ambiguous irrespective of use.
# Defer inspection until the rolling suffix is complete, so a chunk ending in
# the middle of a safe literal cannot cause a false exclusion.
_DYNAMIC_MEMBER: Final = re.compile(
    rb"(?:(?<![a-z0-9_$\x80-\xff])[a-z_$\x80-\xff][a-z0-9_$\x80-\xff]*|"
    rb"[\]\)]|\?\.|\*/)\s*"
    rb"\[(?!\s*(?:'[^'\\\]]{0,256}'|\"[^\"\\\]]{0,256}\"|"
    rb"0x[0-9a-f]+|0o[0-7]+|0b[01]+|[0-9]+)\s*\])|"
    rb"(?<![a-z0-9_$\x80-\xff])(?!(?:php)\b)[a-z_$\x80-\xff]"
    rb"[a-z0-9_$\x80-\xff]*\s*//|(?:[\]\)]|\?\.)\s*//",
    re.IGNORECASE,
)
# Reflective writes can assemble a key without exposing a secret word. Treat
# these write primitives and ambiguous comments near their receivers as risky;
# a small literal Reflect.set call is the sole bounded public exception.
_DYNAMIC_WRITE_PRIMITIVE: Final = re.compile(
    rb"\b(?:reflect\s*\.\s*set\b|object\s*\.\s*defineproperty\b|"
    rb"reflect\s*\[\s*['\"]set['\"]\s*\]|"
    rb"object\s*\[\s*['\"]defineproperty['\"]\s*\]|"
    rb"(?:reflect|object)\s*(?:\.\s*)?(?:/\*|//))",
    re.IGNORECASE,
)
# Destructuring can hide a reflective write behind an arbitrary alias. Exclude
# a bounded binding from these providers, plus comments or overflow around an
# ambiguous declaration, without tracking bindings or parsing expressions.
_DESTRUCTURED_WRITE_PRIMITIVE: Final = re.compile(
    rb"(?:\{[^{}]{0,256}\}\s*=\s*(?:reflect|object)\b|"
    rb"\b(?:const|let|var)\s*\{[^{}]{0,256}"
    rb"(?:\}\s*(?:/\*|//)|\}\s*=\s*(?:/\*|//)|[^{}]{256}))",
    re.IGNORECASE,
)
# Shared credential names assembled from quoted literals are ambiguous. The
# finite prefix set is derived from the same vocabulary used by security.py.
_SECRET_FRAGMENT_PREFIXES: Final = frozenset(
    word[:index] for word in SECRET_IDENTIFIER_CORE_WORDS for index in range(1, len(word))
)
_LITERAL_NAME_FRAGMENT: Final = re.compile(rb"(['\"])([a-z0-9_-]{1,64})\1", re.IGNORECASE)
_LONG_LITERAL_NAME_FRAGMENT: Final = re.compile(rb"['\"][a-z0-9_-]{65}", re.IGNORECASE)
_MAX_LITERAL_PREFIXES: Final = 256
# Without interpreting a programming language, escaped characters, templates,
# and common string transformations cannot be proven to construct public
# names. Deny the complete file when these bounded markers appear.
_ENCODED_NAME_AMBIGUITY: Final = re.compile(rb"(?:`|\\(?:x|u|[0-7]))", re.IGNORECASE)
# These platform decoders can produce credential names without recognizable
# literal fragments. Exclude their uses, including aliases, whole-file.
_DECODING_PRIMITIVE: Final = re.compile(
    rb"(?<![a-zA-Z0-9_$])(?:Buffer|ArrayBuffer|SharedArrayBuffer|TextDecoder|"
    rb"DataView|Uint8Array|Uint8ClampedArray|URLSearchParams|URL|querystring|"
    rb"decodeURIComponent|decodeURI|unescape)(?![a-zA-Z0-9_$])"
)
_TRANSFORM_NAMES: Final = (
    rb"(?:replaceall|replace|normalize|charcodeat|charat|concat|substring|substr|slice|"
    rb"tolowercase|touppercase|fromcharcode|fromcodepoint|decodeuricomponent|decodeuri|"
    rb"unescape|escape|atob|btoa|base64_decode|hex2bin|split|join|parseint)"
)
_STRING_TRANSFORM_PRIMITIVE: Final = re.compile(
    rb"(?:\.\s*"
    + _TRANSFORM_NAMES
    + rb"\b|\*/\s*"
    + _TRANSFORM_NAMES
    + rb"\b|\b"
    + _TRANSFORM_NAMES
    + rb"\s*(?:['\"]\s*\]\s*)?\()",
    re.IGNORECASE,
)
# Numeric toString(radix) can synthesize names without literal fragments.
# Permit only an unambiguous no-argument call; references and other calls fail
# closed, including computed literal access and aliases.
_TOSTRING_ACCESS: Final = re.compile(
    rb"(?:\.\s*tostring\b|\[\s*['\"]tostring['\"]\s*\]|\*/\s*tostring\b)",
    re.IGNORECASE,
)
_TOSTRING_EMPTY_CALL: Final = re.compile(
    rb"(?:\.\s*tostring\b|\[\s*['\"]tostring['\"]\s*\])\s*\(\s*\)",
    re.IGNORECASE,
)
# RegExp.source can extract a secret-shaped key without any quoted fragments.
# Exclude ambiguous source-property access without identifying receiver types.
_SOURCE_ACCESS: Final = re.compile(
    rb"(?:\.\s*source\b|\[\s*['\"]source['\"]\s*\]|\*/\s*source\b)",
    re.IGNORECASE,
)
# Regex/string extraction can materialize a credential name from source text.
# Treat extraction method access as ambiguous, irrespective of receiver type.
_REGEX_EXTRACTION: Final = re.compile(
    rb"(?:\.\s*(?:exec|matchall|match)\b|"
    rb"\[\s*['\"](?:exec|matchall|match)['\"]\s*\]|"
    rb"\*/\s*(?:exec|matchall|match)\b)",
    re.IGNORECASE,
)
_REFLECT_PUBLIC_CALL: Final = re.compile(
    rb"\breflect\s*\.\s*set\s*\(\s*[a-z_$][a-z0-9_$]{0,63}\s*,\s*"
    rb"(?P<kq>['\"])(?P<key>[a-z0-9_-]{1,64})(?P=kq)\s*,\s*"
    rb"(?P<vq>['\"])[a-z0-9_ -]{0,128}(?P=vq)\s*\)",
    re.IGNORECASE,
)
_STREAM_VALIDATION_BYTES: Final = 64 * 1024
_SCAN_WINDOW_BYTES: Final = 1024
_SCAN_BLOCK_BYTES: Final = 4096


class _CredentialValueScanner:
    """Constant-space automata for the shared helper's raw credential language.

    Counts saturate at the acceptance threshold; no candidate is truncated or
    discarded. ASCII byte classes conservatively also exclude ambiguous binary
    and Unicode contexts. AKIA's trailing boundary is deliberately conservative.
    Every shared-helper match must be excluded, even in comments or examples.
    """

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._prefix = b""
        self._word_bits = 0
        self._url: set[int] = set()
        self._jwt_dots = 0
        self._jwt_run = 0
        self._tokens: set[tuple[int, int]] = set()
        self._bearers: set[int] = set()
        self._pem: set[int] = set()

    def feed(self, chunk: bytes) -> bool:
        identifiers = CREDENTIAL_IDENTIFIER_BYTES
        for character in self._decoder.decode(chunk):
            # Python's shared string regexes use Unicode whitespace and case
            # folding. Decode incrementally (at most three pending UTF-8
            # bytes). The four extra Unicode IGNORECASE letters are the same
            # ones admitted by Python's shared [A-Z] string regexes.
            folded = {"İ": "i", "ı": "i", "ſ": "s", "K": "k"}.get(character, character)
            byte = ord(folded) if ord(folded) < 128 else 255
            lower = bytes((byte,)).lower()
            self._prefix = (self._prefix + lower)[-12:]
            self._word_bits = (
                (self._word_bits << 1) | int(character.isalnum() or character == "_")
            ) & 0xFFF
            whitespace = character.isspace()
            # URL: username (one or more), ':', password (one or more), '@'.
            url: set[int] = set()
            for state in self._url:
                if state <= 1:
                    if state == 1 and byte == 58:
                        url.add(2)
                    if not whitespace and byte not in b"/:":
                        url.add(1)
                elif byte == 64:
                    if state == 3:
                        return True
                elif not whitespace:
                    url.add(3)
            if self._prefix.endswith((b"http://", b"https://")):
                url.add(0)
            self._url = url

            # JWT's shared regex is case-sensitive and admits ASCII only.
            if ord(character) < 128 and ord(character) in identifiers:
                self._jwt_run = min(8, self._jwt_run + 1)
                if self._jwt_dots == 2 and self._jwt_run == 8:
                    return True
            elif byte == 46:
                self._jwt_dots = min(2, self._jwt_dots + 1) if self._jwt_run == 8 else 0
                self._jwt_run = 0
            else:
                self._jwt_dots = self._jwt_run = 0

            tokens: set[tuple[int, int]] = set()
            for threshold, count in self._tokens:
                allowed = (
                    byte in identifiers
                    if threshold == 8
                    else lower in b"abcdefghijklmnopqrstuvwxyz0123456789"
                )
                if allowed:
                    if count + 1 == threshold:
                        return True
                    tokens.add((threshold, count + 1))
            if self._prefix.endswith(CREDENTIAL_TOKEN_PREFIXES_BYTES):
                tokens.add((8, 0))
            if self._prefix.endswith((b"sk_live_", b"sk_test_", b"rk_live_", b"rk_test_")):
                tokens.add((16, 0))
            if self._prefix.endswith(b"akia") and not self._word_bits & (1 << 4):
                # The trailing boundary is conservatively omitted: no EOF
                # finalization call is needed to exclude an AKIA candidate.
                tokens.add((16, 0))
            self._tokens = tokens

            bearers: set[int] = set()
            for state in self._bearers:
                if state == 0:
                    if whitespace:
                        bearers.add(1)
                elif state == 1 and whitespace:
                    bearers.add(1)
                elif byte in identifiers or byte in b".~":
                    if state + 1 == 21:
                        return True
                    bearers.add(state + 1)
            if self._prefix.endswith(b"bearer") and not self._word_bits & (1 << 6):
                bearers.add(0)
            self._bearers = bearers

            suffix = b"private key-----"
            pem: set[int] = set()
            for state in self._pem:
                if state == 0 and (lower in b"abcdefghijklmnopqrstuvwxyz0123456789 "):
                    pem.add(0)
                if lower == suffix[state : state + 1]:
                    if state + 1 == len(suffix):
                        return True
                    pem.add(state + 1)
            if self._prefix.endswith(b"-----begin "):
                pem.add(0)
            self._pem = pem
        return False


class _SecretContentScanner:
    """Fixed-window raw detection plus a conservative whole-file PHP policy.

    PHP tags and risk markers are sticky independent flags, in either order.
    No statements, strings, comments, calls, arrays, or bindings are parsed.
    Harmless malformed source is not a secret by itself. Public computed forms
    can be omitted when they share an ambiguity marker with credential writes.
    """

    def __init__(self) -> None:
        self._credentials = _CredentialValueScanner()
        self._raw_decoder = codecs.getincrementaldecoder("utf-8")("surrogateescape")
        self._raw_tail = b""
        self._php = False
        self._php_risk = False
        self._literal_prefixes: set[bytes] = set()
        self._detected = False

    def feed(self, chunk: bytes) -> bool:
        if self._detected:
            return True
        for offset in range(0, len(chunk), _SCAN_BLOCK_BYTES):
            block = chunk[offset : offset + _SCAN_BLOCK_BYTES]
            self._detected |= self._credentials.feed(block)
            # Incremental decoding preserves split Unicode spaces, including
            # ECMAScript FEFF. Collapsing gaps keeps pending raw names in view.
            normalized = "".join(
                " " if character.isspace() or character == "\ufeff" else character
                for character in self._raw_decoder.decode(block)
            ).encode("utf-8", "surrogateescape")
            self._inspect_window(normalized)
            if self._detected:
                return True
        return False

    def _inspect_window(self, content: bytes, *, final: bool = False) -> None:
        window = _WHITESPACE_PATTERN.sub(b" ", self._raw_tail + content)
        self._detected |= bool(
            contains_credential_like(window.decode("utf-8", "replace"))
            or _NAMED_VALUE_PATTERN.search(window)
            or _NAMED_COMMENT_PATTERN.search(window)
            or _LONG_SECRET_NAME_PATTERN.search(window)
            or _EXECUTABLE_CONTENT.search(window)
            or _LONG_LITERAL_NAME_FRAGMENT.search(window)
            or _ENCODED_NAME_AMBIGUITY.search(window)
        )
        self._php |= b"<?" in window
        self._detected |= bool(_COMPUTED_PROPERTY.search(window))
        self._detected |= bool(_DESTRUCTURED_WRITE_PRIMITIVE.search(window))
        self._php_risk |= bool(_SECRET_NAME_PATTERN.search(window))
        # Defer the rolling suffix until its bounded public-define exception
        # is complete. Mask only its keyword; unsafe values remain visible.
        masked = _PHP_PUBLIC_DEFINE_PATTERN.sub(lambda m: b" " * 6 + m.group()[6:], window)
        stable = len(window) if final else max(0, len(window) - _SCAN_WINDOW_BYTES)
        self._scan_literal_fragments(window, stable)
        masked_reflect = _REFLECT_PUBLIC_CALL.sub(
            lambda m: (
                m.group() if _SECRET_NAME_PATTERN.search(m.group("key")) else b" " * len(m.group())
            ),
            window,
        )
        self._detected |= any(
            m.start() < stable for m in _DYNAMIC_WRITE_PRIMITIVE.finditer(masked_reflect)
        )
        self._detected |= any(
            m.start() < stable for m in _STRING_TRANSFORM_PRIMITIVE.finditer(window)
        )
        self._detected |= any(m.start() < stable for m in _DECODING_PRIMITIVE.finditer(window))
        masked_tostring = _TOSTRING_EMPTY_CALL.sub(lambda m: b" " * len(m.group()), window)
        self._detected |= any(
            m.start() < stable for m in _TOSTRING_ACCESS.finditer(masked_tostring)
        )
        self._detected |= any(m.start() < stable for m in _SOURCE_ACCESS.finditer(window))
        self._detected |= any(m.start() < stable for m in _REGEX_EXTRACTION.finditer(window))
        self._detected |= any(m.start() < stable for m in _DYNAMIC_MEMBER.finditer(window))
        self._php_risk |= any(m.start() < stable for m in _PHP_RISK_PATTERN.finditer(masked))
        self._php_risk |= any(m.start() < stable for m in _PHP_DYNAMIC_CALL.finditer(masked))
        self._raw_tail = window[-_SCAN_WINDOW_BYTES:]
        self._detected |= self._php and self._php_risk

    def _scan_literal_fragments(self, window: bytes, stable: int) -> None:
        """Recognize split shared names with fixed memory, without parsing code."""
        for match in _LITERAL_NAME_FRAGMENT.finditer(window):
            if match.start() >= stable:
                break
            fragment = match.group(2).lower()
            candidates: set[bytes] = set()
            for prefix in self._literal_prefixes:
                current = prefix
                for byte in fragment:
                    current += bytes((byte,))
                    if current in SECRET_IDENTIFIER_CORE_WORDS:
                        self._detected = True
                        return
                    if current not in _SECRET_FRAGMENT_PREFIXES:
                        break
                else:
                    candidates.add(current)
            candidates.update(
                fragment[index:]
                for index in range(len(fragment))
                if fragment[index:] in _SECRET_FRAGMENT_PREFIXES
            )
            if len(self._literal_prefixes | candidates) > _MAX_LITERAL_PREFIXES:
                self._detected = True
                return
            self._literal_prefixes.update(candidates)

    def finish(self) -> bool:
        """Flush all pending risk checks before any classification or release."""
        pending = self._raw_decoder.decode(b"", final=True).encode("utf-8", "surrogateescape")
        self._inspect_window(pending, final=True)
        return self._detected


@dataclass(frozen=True, slots=True)
class FilesystemSourceLimits:
    """Hard limits; callers may lower them but may not raise them."""

    max_entries: int = _MAX_ENTRIES
    max_file_bytes: int = _MAX_FILE_BYTES
    max_total_bytes: int = _MAX_TOTAL_BYTES
    chunk_bytes: int = 1024 * 1024

    def __post_init__(self) -> None:
        for name, value, upper in (
            ("max_entries", self.max_entries, _MAX_ENTRIES),
            ("max_file_bytes", self.max_file_bytes, _MAX_FILE_BYTES),
            ("max_total_bytes", self.max_total_bytes, _MAX_TOTAL_BYTES),
            ("chunk_bytes", self.chunk_bytes, _MAX_CHUNK_BYTES),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
                raise FilesystemSourceError(f"{name} is outside bounds")
        if self.max_file_bytes > self.max_total_bytes:
            raise FilesystemSourceError("max_file_bytes exceeds max_total_bytes")


@dataclass(frozen=True, slots=True)
class FilesystemEntry:
    """Sanitized metadata for one source-tree entry."""

    relative_path: str
    entry_type: FilesystemEntryType
    classification: FilesystemEntryClass
    size_bytes: int
    mode: int
    device: int
    inode: int
    nlink: int
    uid: int | None = None
    gid: int | None = None
    mtime_ns: int = 0
    ctime_ns: int = 0
    sha256: str | None = None
    symlink_target: str | None = None
    policy_class: str = "UNKNOWN_UNAPPROVED"

    def __post_init__(self) -> None:
        _validate_relative_path(self.relative_path)
        if not isinstance(self.entry_type, FilesystemEntryType):
            object.__setattr__(self, "entry_type", FilesystemEntryType(self.entry_type))
        if not isinstance(self.classification, FilesystemEntryClass):
            object.__setattr__(self, "classification", FilesystemEntryClass(self.classification))
        if (
            not isinstance(self.policy_class, str)
            or self.policy_class not in FILESYSTEM_DATA_CLASSES
        ):
            raise FilesystemSourceError("filesystem entry policy classification is invalid")
        for name in (
            "size_bytes",
            "mode",
            "device",
            "inode",
            "nlink",
            "mtime_ns",
            "ctime_ns",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise FilesystemSourceError(f"filesystem entry {name} is invalid")
        if self.sha256 is not None and (
            len(self.sha256) != 64
            or any(character not in "0123456789abcdef" for character in self.sha256)
        ):
            raise FilesystemSourceError("filesystem entry digest is invalid")
        if self.symlink_target is not None:
            if len(self.symlink_target) > _MAX_SYMLINK_BYTES or any(
                ord(character) < 32 for character in self.symlink_target
            ):
                raise FilesystemSourceError("filesystem symlink metadata is invalid")

    @property
    def included(self) -> bool:
        return self.classification in {
            FilesystemEntryClass.SAFE_FILE,
            FilesystemEntryClass.SAFE_DIRECTORY,
        }

    def as_dict(self) -> dict[str, object]:
        return {
            "relative_path": (
                "<credential-name-redacted>"
                if contains_credential_like(self.relative_path)
                else self.relative_path
            ),
            "entry_type": self.entry_type.value,
            "classification": self.classification.value,
            "reason": self.classification.value,
            "policy_class": self.policy_class,
            "size_bytes": self.size_bytes,
            "mode": self.mode,
            "device": self.device,
            "inode": self.inode,
            "nlink": self.nlink,
            "uid": self.uid,
            "gid": self.gid,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
            "sha256": self.sha256,
            # Links are never followed or restored. Their target may itself
            # contain credential material and is unnecessary in evidence.
            "symlink_target": None,
        }


@dataclass(frozen=True, slots=True)
class FilesystemCapture:
    """Metadata-only capture result with a deterministic manifest digest.

    Included and excluded file counts partition regular files. Unknown count
    covers every entry type, matching the UNKNOWN_UNAPPROVED data-class count.
    """

    root: str
    root_device: int
    root_inode: int
    entries: tuple[FilesystemEntry, ...]
    included_bytes: int
    manifest_digest: str
    policy_version: str | None = None
    policy_digest: str | None = None
    classification_counts: tuple[tuple[str, int], ...] = ()
    data_class_counts: tuple[tuple[str, int], ...] = ()
    included_file_count: int = 0
    excluded_file_count: int = 0
    unknown_unapproved_count: int = 0
    required_file_excluded: int = 0
    required_files_complete: bool = False

    def as_dict(self) -> dict[str, object]:
        """Return sanitized capture evidence for an eventual artifact writer."""

        return {
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "entries": [entry.as_dict() for entry in self.entries],
            "classification_counts": dict(self.classification_counts),
            "data_class_counts": dict(self.data_class_counts),
            "included_file_count": self.included_file_count,
            "excluded_file_count": self.excluded_file_count,
            "required_file_excluded_count": self.required_file_excluded,
            "unknown_unapproved_count": self.unknown_unapproved_count,
            "included_bytes": self.included_bytes,
            "required_files_complete": self.required_files_complete,
        }

    def canonical_manifest_bytes(self) -> bytes:
        return json.dumps(
            self.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")


@dataclass(slots=True)
class _CaptureByteBudget:
    """Account every byte read while one capture classifies and digests files."""

    max_bytes: int
    consumed_bytes: int = 0
    _lock: LockType = dataclass_field(default_factory=Lock, repr=False)

    def account(self, amount: int) -> None:
        with self._lock:
            if amount < 0 or amount > self.max_bytes - self.consumed_bytes:
                raise FilesystemSourceError("filesystem capture exceeds total size limit")
            self.consumed_bytes += amount


def _validate_relative_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise FilesystemSourceError("filesystem relative path is invalid")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        if value != ".":
            raise FilesystemSourceError("filesystem relative path escapes source root")
    return value


def filesystem_source_reference(
    root: Path,
    *,
    tenant_id: str,
    application_id: str,
    target_reference: str,
) -> str:
    """Return a safe opaque reference bound to one approved source root.

    ``BackupTarget.source_reference`` is deliberately not a raw filesystem
    path: its contract rejects absolute paths and credential-like material.
    The source root remains bound by the captured revision and root identity;
    this reference adds a deterministic, non-disclosing path binding for the
    target contract without putting the path itself into a serialized target.
    """

    for value, field in (
        (tenant_id, "filesystem source tenant_id"),
        (application_id, "filesystem source application_id"),
        (target_reference, "filesystem source target_reference"),
    ):
        validate_path_segment(value, field=field)
    canonical_root = validate_read_only_source(root)
    root_digest = hashlib.sha256(canonical_root.as_posix().encode("utf-8")).hexdigest()[:32]
    return f"filesystem://{tenant_id}/{application_id}/{target_reference}/{root_digest}"


def _is_secret_path(relative_path: str) -> bool:
    parts = PurePosixPath(relative_path).parts
    lowered = tuple(part.casefold() for part in parts)
    return any(is_secret_path_name(part) for part in lowered) or any(
        part in _SECRET_DIRECTORY_NAMES for part in lowered[:-1]
    )


def _is_config_path(relative_path: str) -> bool:
    name = PurePosixPath(relative_path).name.casefold()
    return (
        name.startswith("config")
        or name.startswith("settings")
        or name.startswith("database")
        or any(name.endswith(suffix) for suffix in _CONFIG_SUFFIXES)
    )


def _entry_from_stat(
    relative_path: str,
    metadata: os.stat_result,
    *,
    entry_type: FilesystemEntryType,
    classification: FilesystemEntryClass,
    symlink_target: str | None = None,
    policy_class: str = "UNKNOWN_UNAPPROVED",
) -> FilesystemEntry:
    return FilesystemEntry(
        relative_path=relative_path,
        entry_type=entry_type,
        classification=classification,
        size_bytes=0 if entry_type is FilesystemEntryType.SYMLINK else metadata.st_size,
        mode=stat.S_IMODE(metadata.st_mode),
        device=metadata.st_dev,
        inode=metadata.st_ino,
        nlink=metadata.st_nlink,
        uid=getattr(metadata, "st_uid", None),
        gid=getattr(metadata, "st_gid", None),
        mtime_ns=getattr(metadata, "st_mtime_ns", 0),
        ctime_ns=getattr(metadata, "st_ctime_ns", 0),
        symlink_target=symlink_target,
        policy_class=policy_class,
    )


class LinuxFilesystemBackupSource:
    """Read one approved Linux/POSIX filesystem root without write access.

    This source is explicitly streaming-required. The snapshot method remains
    only as a bounded compatibility adapter for legacy fixture callers; the
    normal backup coordinator rejects this source until the chunked artifact
    writer is selected.
    """

    requires_streaming = True

    def __init__(
        self,
        revision: CapturedApplicationRevision,
        *,
        limits: FilesystemSourceLimits | None = None,
        policy: FilesystemContentPolicy | None = None,
    ) -> None:
        if not isinstance(revision, CapturedApplicationRevision):
            raise FilesystemSourceError("captured application revision is required")
        if revision.evidence_class is not EvidenceClass.REAL_TARGET:
            raise FilesystemSourceError("live filesystem revision is required")
        self._initialize(revision, limits=limits, policy=policy, fixture_policy=False)

    @classmethod
    def for_fixture(
        cls,
        revision: CapturedApplicationRevision,
        *,
        limits: FilesystemSourceLimits | None = None,
        policy: FilesystemContentPolicy | None = None,
    ) -> LinuxFilesystemBackupSource:
        """Build an explicitly fixture-scoped source for repository tests only."""

        if not isinstance(revision, CapturedApplicationRevision):
            raise FilesystemSourceError("captured application revision is required")
        if revision.evidence_class is EvidenceClass.REAL_TARGET:
            raise FilesystemSourceError("fixture source cannot carry real-target evidence")
        instance = cls.__new__(cls)
        instance._initialize(revision, limits=limits, policy=policy, fixture_policy=True)
        return instance

    def _initialize(
        self,
        revision: CapturedApplicationRevision,
        *,
        limits: FilesystemSourceLimits | None,
        policy: FilesystemContentPolicy | None,
        fixture_policy: bool,
    ) -> None:
        if revision.source_type != "direct-filesystem":
            raise FilesystemSourceError("filesystem source requires a direct-filesystem revision")
        if revision.snapshot_semantics != "observed-tree-merkle-race-checked":
            raise FilesystemSourceError("filesystem revision is not race-checked")
        if revision._source_root_identity is None:
            raise FilesystemSourceError("filesystem revision lacks root identity")
        self.revision = revision
        if policy is not None:
            if type(policy) is not FilesystemContentPolicy:
                raise FilesystemSourceError("filesystem content policy is invalid")
            try:
                policy = policy.validated_snapshot(revision)
            except FilesystemPolicyError as exc:
                raise FilesystemSourceError("filesystem content policy binding is invalid") from exc
        self._policy = policy
        self._policy_bound = policy
        self._policy_identity = (policy.version, policy.digest) if policy is not None else None
        # A self-hashed caller record is not approval authority. Until an
        # authoritative policy verifier exists, real-target content is denied.
        self._fixture_policy = fixture_policy
        if policy is not None:
            paths = [entry.relative_path.casefold() for entry in revision.manifest]
            if len(paths) != len(set(paths)):
                raise FilesystemSourceError("filesystem revision paths are case ambiguous")
        self._revision_entries = {entry.relative_path: entry for entry in revision.manifest}
        if os.name != "posix" or not all(
            hasattr(os, name) for name in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")
        ):
            raise FilesystemSourceError("Linux/POSIX descriptor-relative source is required")
        self.root = validate_read_only_source(Path(revision.approved_root))
        if self.root.is_symlink():
            raise FilesystemSourceError("filesystem source root cannot be a symlink")
        self.limits = limits or FilesystemSourceLimits()
        # One source instance represents one streaming operation. Per-file budgets
        # would allow a multi-file tree to exceed the aggregate capture limit.
        self._stream_budget = _CaptureByteBudget(self.limits.max_total_bytes)
        try:
            metadata = self.root.lstat()
        except OSError as exc:
            raise FilesystemSourceError("filesystem source root is unavailable") from exc
        if not stat.S_ISDIR(metadata.st_mode):
            raise FilesystemSourceError("filesystem source root is not a directory")
        self._root_identity = (metadata.st_dev, metadata.st_ino)
        if self._root_identity != revision._source_root_identity:
            raise FilesystemSourceError("filesystem root does not match the captured revision")
        try:
            self._root_fd = os.open(
                self.root,
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0),
            )
            held = os.fstat(self._root_fd)
        except OSError as exc:
            if hasattr(self, "_root_fd"):
                self.close()
            raise FilesystemSourceError("filesystem source root cannot be held safely") from exc
        if not stat.S_ISDIR(held.st_mode) or (held.st_dev, held.st_ino) != self._root_identity:
            self.close()
            raise FilesystemSourceError("filesystem source root identity is unstable")

    def close(self) -> None:
        descriptor = getattr(self, "_root_fd", -1)
        if descriptor >= 0:
            self._root_fd = -1
            os.close(descriptor)

    def __enter__(self) -> LinuxFilesystemBackupSource:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except OSError:
            pass

    def _validate_target(self, target: BackupTarget) -> None:
        if not isinstance(target, BackupTarget):
            raise FilesystemSourceError("backup target is invalid")
        self._validate_policy()
        expected_source_reference = filesystem_source_reference(
            self.root,
            tenant_id=self.revision.tenant_id,
            application_id=self.revision.application_id,
            target_reference=self.revision.target_reference,
        )
        if (
            target.tenant_id != self.revision.tenant_id
            or target.application_id != self.revision.application_id
            or target.target_reference != self.revision.target_reference
            or target.source_reference != expected_source_reference
        ):
            raise FilesystemSourceError("backup target is not bound to the filesystem root")

    def _validate_policy(self) -> None:
        identity = (self._policy.version, self._policy.digest) if self._policy is not None else None
        if self._policy is not self._policy_bound or identity != self._policy_identity:
            raise FilesystemSourceError("filesystem content policy changed during capture")
        if self._policy is not None:
            try:
                self._policy.validate_scope(self.revision)
            except FilesystemPolicyError as exc:
                raise FilesystemSourceError("filesystem content policy binding is invalid") from exc

    def _policy_classification_for(self, relative_path: str) -> str:
        self._validate_policy()
        if self._policy is None or not self._fixture_policy or relative_path == ".":
            return "UNKNOWN_UNAPPROVED"
        return self._policy.classification_for(relative_path)

    def _policy_permits(self, relative_path: str) -> bool:
        classification = self._policy_classification_for(relative_path)
        return (
            self._policy is not None
            and classification in CONTENT_DATA_CLASSES
            and classification in self._policy._allowed_index
        )

    def _check_root_identity(self) -> None:
        try:
            metadata = self.root.lstat()
            held = os.fstat(self._root_fd)
        except OSError as exc:
            raise FilesystemSourceError("filesystem source root changed") from exc
        if (
            (metadata.st_dev, metadata.st_ino) != self._root_identity
            or (held.st_dev, held.st_ino) != self._root_identity
            or not stat.S_ISDIR(metadata.st_mode)
            or not stat.S_ISDIR(held.st_mode)
        ):
            raise FilesystemSourceError("filesystem source root identity changed")

    def iter_entries(self, target: BackupTarget) -> Iterator[FilesystemEntry]:
        """Yield deterministic metadata, including safe exclusion records."""

        self._validate_target(target)
        self._check_root_identity()
        yielded = 0
        root_metadata = self.root.lstat()
        root_entry = _entry_from_stat(
            ".",
            root_metadata,
            entry_type=FilesystemEntryType.DIRECTORY,
            classification=FilesystemEntryClass.SAFE_DIRECTORY,
            policy_class="MANIFEST_METADATA",
        )
        self._validate_revision_entry(root_entry)
        seen_paths = {root_entry.relative_path}
        yield root_entry
        yielded += 1
        for entry in self._iter_posix_entries():
            self._validate_revision_entry(entry)
            seen_paths.add(entry.relative_path)
            yielded += 1
            if yielded > self.limits.max_entries:
                raise FilesystemSourceError("filesystem entry limit exceeded")
            yield entry
        self._check_root_identity()
        if seen_paths != set(self._revision_entries):
            raise FilesystemSourceError("filesystem tree differs from captured revision")

    def _validate_revision_entry(self, entry: FilesystemEntry) -> None:
        baseline = self._revision_entries.get(entry.relative_path)
        if baseline is None:
            raise FilesystemSourceError("filesystem entry is absent from captured revision")
        if (
            entry.entry_type.value != baseline.entry_type
            or entry.size_bytes != baseline.size_bytes
            or entry.mode != baseline.mode
            or entry.uid != baseline.uid
            or entry.gid != baseline.gid
            or entry.symlink_target != baseline.symlink_target
        ):
            raise FilesystemSourceError("filesystem metadata differs from captured revision")

    def _iter_posix_entries(self) -> Iterator[FilesystemEntry]:
        # Reserve the global entry budget as names arrive, before sorting or
        # materializing a directory. fwalk/scandir sorting alone is unbounded.
        pending: list[tuple[str, FilesystemEntry | None]] = [(".", None)]
        discovered = 1
        while pending:
            directory, expected = pending.pop()
            directory_fd = _open_relative_directory(self._root_fd, directory)
            try:
                before = os.fstat(directory_fd)
                if (
                    expected is not None
                    and _entry_from_stat(
                        directory,
                        before,
                        entry_type=FilesystemEntryType.DIRECTORY,
                        classification=FilesystemEntryClass.SAFE_DIRECTORY,
                        policy_class=expected.policy_class,
                    )
                    != expected
                ):
                    raise FilesystemSourceError("filesystem directory changed during capture")
                names: list[str] = []
                with os.scandir(directory_fd) as children:
                    for child in children:
                        if discovered >= self.limits.max_entries:
                            raise FilesystemSourceError("filesystem entry limit exceeded")
                        discovered += 1
                        names.append(child.name)
                names.sort(key=os.fsencode)
                for name in names:
                    relative_path = name if directory == "." else f"{directory}/{name}"
                    metadata = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    if stat.S_ISLNK(metadata.st_mode):
                        yield _entry_from_stat(
                            relative_path,
                            metadata,
                            entry_type=FilesystemEntryType.SYMLINK,
                            classification=FilesystemEntryClass.SYMLINK_DENIED,
                            symlink_target=_readlink_at(directory_fd, name),
                            policy_class="PROHIBITED",
                        )
                    elif stat.S_ISDIR(metadata.st_mode):
                        excluded = _is_secret_path(relative_path) or self._baseline_excludes_secret(
                            relative_path
                        )
                        entry = _entry_from_stat(
                            relative_path,
                            metadata,
                            entry_type=FilesystemEntryType.DIRECTORY,
                            classification=(
                                FilesystemEntryClass.SECRET_EXCLUDED
                                if excluded
                                else FilesystemEntryClass.SAFE_DIRECTORY
                            ),
                            policy_class=(
                                "SECRET_EXCLUDED"
                                if excluded
                                else self._policy_classification_for(relative_path)
                            ),
                        )
                        if not excluded:
                            pending.append((relative_path, entry))
                        yield entry
                    else:
                        yield self._classify_metadata(relative_path, metadata)
                if _stat_identity(before) != _stat_identity(os.fstat(directory_fd)):
                    raise FilesystemSourceError("filesystem directory changed during capture")
            except OSError as exc:
                raise FilesystemSourceError("filesystem directory cannot be read safely") from exc
            finally:
                os.close(directory_fd)

    def _baseline_excludes_secret(self, relative_path: str) -> bool:
        baseline = self._revision_entries.get(relative_path)
        return baseline is not None and baseline.classification in {
            "excluded-secret",
            "excluded-secret-tree",
        }

    def _classify_metadata(
        self,
        relative_path: str,
        metadata: os.stat_result,
    ) -> FilesystemEntry:
        if not stat.S_ISREG(metadata.st_mode):
            return _entry_from_stat(
                relative_path,
                metadata,
                entry_type=FilesystemEntryType.SPECIAL,
                classification=FilesystemEntryClass.SPECIAL_FILE_DENIED,
                policy_class="PROHIBITED",
            )
        policy_class = self._policy_classification_for(relative_path)
        if os.name == "posix" and metadata.st_nlink > 1:
            classification = FilesystemEntryClass.HARDLINK_DENIED
            policy_class = "PROHIBITED"
        elif _is_secret_path(relative_path) or self._baseline_excludes_secret(relative_path):
            classification = FilesystemEntryClass.SECRET_EXCLUDED
            policy_class = "SECRET_EXCLUDED"
        elif _is_config_path(relative_path) and not self._policy_permits(relative_path):
            classification = FilesystemEntryClass.CONFIG_METADATA_ONLY
        elif metadata.st_size > self.limits.max_file_bytes:
            classification = FilesystemEntryClass.OVERSIZED_DENIED
            policy_class = "PROHIBITED"
        else:
            classification = (
                FilesystemEntryClass.SAFE_FILE
                if self._policy_permits(relative_path)
                else (
                    FilesystemEntryClass.UNKNOWN_UNAPPROVED
                    if policy_class == "UNKNOWN_UNAPPROVED"
                    else FilesystemEntryClass.POLICY_EXCLUDED
                )
            )
        return _entry_from_stat(
            relative_path,
            metadata,
            entry_type=FilesystemEntryType.FILE,
            classification=classification,
            policy_class=policy_class,
        )

    def _validate_readable_entry(self, target: BackupTarget, entry: FilesystemEntry) -> None:
        self._validate_target(target)
        self._check_root_identity()
        self._validate_revision_entry(entry)
        if self._baseline_excludes_secret(entry.relative_path):
            raise FilesystemSourceError("filesystem file contains excluded secret material")
        baseline = self._revision_entries[entry.relative_path]
        if (
            entry.entry_type is not FilesystemEntryType.FILE
            or entry.classification is not FilesystemEntryClass.SAFE_FILE
            or baseline.classification != "included"
            or baseline.sha256 is None
            or _is_secret_path(entry.relative_path)
            or not self._policy_permits(entry.relative_path)
        ):
            raise FilesystemSourceError("filesystem entry is not readable")
        if entry.sha256 is not None and entry.sha256 != baseline.sha256:
            raise FilesystemSourceError("filesystem digest differs from captured revision")

    def _scan_open_file(
        self,
        descriptor: int,
        entry: FilesystemEntry,
        budget: _CaptureByteBudget,
        *,
        consume: Callable[[bytes], object] | None = None,
        block_bytes: int | None = None,
    ) -> tuple[bool, int, str]:
        """Check exactly the bytes hashed, scanned, and optionally buffered."""

        before = os.fstat(descriptor)
        _validate_file_identity(entry, before)
        if before.st_size > self.limits.max_file_bytes:
            raise FilesystemSourceError("filesystem file exceeds size limit")
        digest = hashlib.sha256()
        total = 0
        scanner = _SecretContentScanner()
        contains_secret = False
        while chunk := _read_block(
            descriptor, block_bytes or self.limits.chunk_bytes, self.limits.chunk_bytes
        ):
            self._validate_policy()
            budget.account(len(chunk))
            total += len(chunk)
            if total > self.limits.max_file_bytes:
                raise FilesystemSourceError("filesystem file exceeds size limit")
            digest.update(chunk)
            contains_secret = scanner.feed(chunk) or contains_secret
            if consume is not None:
                consume(chunk)
        contains_secret = scanner.finish() or contains_secret
        _validate_file_identity(entry, os.fstat(descriptor))
        self._check_root_identity()
        self._validate_policy()
        if total != before.st_size:
            raise FilesystemSourceError("filesystem file changed during capture")
        hexdigest = digest.hexdigest()
        if hexdigest != self._revision_entries[entry.relative_path].sha256:
            raise FilesystemSourceError("filesystem content differs from captured revision")
        return contains_secret, total, hexdigest

    def _read_file_once(
        self,
        target: BackupTarget,
        entry: FilesystemEntry,
        budget: _CaptureByteBudget,
    ) -> tuple[bytes, bool]:
        """Read one bounded file while classifying its content in one pass."""

        self._validate_readable_entry(target, entry)
        descriptor = _open_relative_regular_file(self._root_fd, entry.relative_path)
        try:
            content = bytearray()
            contains_secret, _, _ = self._scan_open_file(
                descriptor, entry, budget, consume=content.extend
            )
            return bytes(content), contains_secret
        finally:
            os.close(descriptor)

    def _capture_file(
        self,
        target: BackupTarget,
        entry: FilesystemEntry,
        budget: _CaptureByteBudget,
    ) -> tuple[bool, int, str]:
        """Classify and digest one file in one bounded read pass."""

        self._validate_readable_entry(target, entry)
        descriptor = _open_relative_regular_file(self._root_fd, entry.relative_path)
        try:
            return self._scan_open_file(descriptor, entry, budget)
        finally:
            os.close(descriptor)

    def read_file(self, target: BackupTarget, entry: FilesystemEntry) -> bytes:
        """Read one safe file with a bounded allocation and identity check."""

        self._validate_target(target)
        if entry.classification is not FilesystemEntryClass.SAFE_FILE:
            raise FilesystemSourceError("filesystem entry is not readable")
        content, contains_secret = self._read_file_once(
            target,
            entry,
            _CaptureByteBudget(self.limits.max_total_bytes),
        )
        if contains_secret:
            raise FilesystemSourceError("filesystem file contains excluded secret material")
        return content

    def iter_file_chunks(self, target: BackupTarget, entry: FilesystemEntry) -> Iterator[bytes]:
        """Yield only blocks verified against a complete baseline-bound scan.

        Hold one descriptor across both passes. Store only SHA-256 block hashes
        (at most 512 KiB at the file cap), then verify each bounded reread before
        releasing any of it. A late mutation can never leak unchecked bytes.
        """

        self._validate_readable_entry(target, entry)
        descriptor = _open_relative_regular_file(self._root_fd, entry.relative_path)
        try:
            block_digests = bytearray()
            contains_secret, total, _ = self._scan_open_file(
                descriptor,
                entry,
                self._stream_budget,
                consume=lambda chunk: block_digests.extend(hashlib.sha256(chunk).digest()),
                block_bytes=_STREAM_VALIDATION_BYTES,
            )
            if contains_secret:
                raise FilesystemSourceError("filesystem file contains excluded secret material")
            os.lseek(descriptor, 0, os.SEEK_SET)
            remaining = total
            for offset in range(0, len(block_digests), 32):
                self._validate_policy()
                self._check_root_identity()
                _validate_file_identity(entry, os.fstat(descriptor))
                block = _read_block(
                    descriptor, min(remaining, _STREAM_VALIDATION_BYTES), self.limits.chunk_bytes
                )
                _validate_file_identity(entry, os.fstat(descriptor))
                if hashlib.sha256(block).digest() != block_digests[offset : offset + 32]:
                    raise FilesystemSourceError("filesystem content changed during streaming")
                remaining -= len(block)
                for start in range(0, len(block), self.limits.chunk_bytes):
                    self._validate_policy()
                    yield block[start : start + self.limits.chunk_bytes]
            if remaining or os.read(descriptor, 1):
                raise FilesystemSourceError("filesystem file changed during capture")
            _validate_file_identity(entry, os.fstat(descriptor))
            self._check_root_identity()
        finally:
            os.close(descriptor)

    def capture(self, target: BackupTarget) -> FilesystemCapture:
        """Capture a deterministic metadata manifest and per-file digests."""

        self._validate_target(target)
        entries: list[FilesystemEntry] = []
        included_bytes = 0
        budget = _CaptureByteBudget(self.limits.max_total_bytes)
        for entry in self.iter_entries(target):
            if entry.classification is FilesystemEntryClass.SAFE_FILE:
                contains_secret, size, digest = self._capture_file(target, entry, budget)
                if contains_secret:
                    entries.append(
                        replace(
                            entry,
                            classification=FilesystemEntryClass.SECRET_EXCLUDED,
                            policy_class="SECRET_EXCLUDED",
                        )
                    )
                    continue
                entry = replace(entry, size_bytes=size, sha256=digest)
                baseline = self._revision_entries[entry.relative_path]
                if baseline.sha256 is not None and entry.sha256 != baseline.sha256:
                    raise FilesystemSourceError("filesystem content differs from captured revision")
                included_bytes += size
            entries.append(entry)
        self._validate_target(target)
        required = self._policy._required_paths if self._policy is not None else frozenset()
        included = {
            entry.relative_path
            for entry in entries
            if entry.entry_type is FilesystemEntryType.FILE
            and entry.classification is FilesystemEntryClass.SAFE_FILE
            and entry.sha256 is not None
        }
        required_file_excluded = len(required - included)
        files = [entry for entry in entries if entry.entry_type is FilesystemEntryType.FILE]
        included_file_count = len(included)
        excluded_file_count = len(files) - included_file_count
        unknown_unapproved_count = sum(
            entry.policy_class == "UNKNOWN_UNAPPROVED" for entry in entries
        )
        counts = tuple(
            sorted(
                (
                    classification.value,
                    sum(entry.classification is classification for entry in entries),
                )
                for classification in FilesystemEntryClass
            )
        )
        data_class_counts = tuple(
            (data_class, sum(entry.policy_class == data_class for entry in entries))
            for data_class in sorted(FILESYSTEM_DATA_CLASSES)
        )
        capture = FilesystemCapture(
            root=self.root.as_posix(),
            root_device=self._root_identity[0],
            root_inode=self._root_identity[1],
            entries=tuple(entries),
            included_bytes=included_bytes,
            manifest_digest="",
            policy_version=self._policy.version if self._policy is not None else None,
            policy_digest=self._policy.digest if self._policy is not None else None,
            classification_counts=counts,
            data_class_counts=data_class_counts,
            included_file_count=included_file_count,
            excluded_file_count=excluded_file_count,
            unknown_unapproved_count=unknown_unapproved_count,
            required_file_excluded=required_file_excluded,
            required_files_complete=(
                self._policy is not None
                and self._fixture_policy
                and bool(required)
                and required_file_excluded == 0
            ),
        )
        return replace(
            capture, manifest_digest=hashlib.sha256(capture.canonical_manifest_bytes()).hexdigest()
        )

    def snapshot(self, target: BackupTarget) -> tuple[BackupComponent, ...]:
        """Compatibility snapshot for small fixtures; never use for large sites."""

        self._validate_target(target)
        components: list[BackupComponent] = []
        included_paths: set[str] = set()
        index = 0
        budget = _CaptureByteBudget(self.limits.max_total_bytes)
        for entry in self.iter_entries(target):
            if entry.classification is not FilesystemEntryClass.SAFE_FILE:
                continue
            payload, contains_secret = self._read_file_once(target, entry, budget)
            if contains_secret:
                continue
            components.append(
                BackupComponent(
                    name=f"file-{index:06d}",
                    kind="filesystem-file",
                    source_reference=(
                        f"filesystem://{target.tenant_id}/{target.application_id}/"
                        f"{entry.relative_path}"
                    ),
                    payload=payload,
                )
            )
            included_paths.add(entry.relative_path)
            index += 1
        if self._policy is not None and not self._policy._required_paths <= included_paths:
            raise FilesystemSourceError("required filesystem content was excluded")
        if not components:
            raise FilesystemSourceError("filesystem source contains no safe files")
        return tuple(components)


def _readlink_at(directory_fd: int, name: str) -> str:
    target = os.readlink(name, dir_fd=directory_fd)
    if len(target) > _MAX_SYMLINK_BYTES or any(ord(character) < 32 for character in target):
        raise FilesystemSourceError("filesystem symlink metadata is unsafe")
    return target


def _read_block(descriptor: int, size: int, read_size: int) -> bytes:
    """Keep verification framing stable even when read() returns short reads."""

    block = bytearray()
    while len(block) < size:
        chunk = os.read(descriptor, min(read_size, size - len(block)))
        if not chunk:
            break
        block.extend(chunk)
    return bytes(block)


def _stat_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _open_relative_directory(root_fd: int, relative_path: str) -> int:
    _validate_relative_path(relative_path)
    descriptor = os.dup(root_fd)
    try:
        for part in PurePosixPath(relative_path).parts:
            child_fd = os.open(
                part,
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0),
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = child_fd
        return descriptor
    except OSError as exc:
        os.close(descriptor)
        raise FilesystemSourceError("filesystem directory cannot be opened safely") from exc


def _open_relative_regular_file(root_fd: int, relative_path: str) -> int:
    _validate_relative_path(relative_path)
    parts = PurePosixPath(relative_path).parts
    if not parts or parts == (".",):
        raise FilesystemSourceError("filesystem file path is invalid")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    parent_fd = os.dup(root_fd)
    descriptor = -1
    try:
        for part in parts[:-1]:
            child_fd = os.open(
                part,
                flags | getattr(os, "O_DIRECTORY", 0),
                dir_fd=parent_fd,
            )
            os.close(parent_fd)
            parent_fd = child_fd
        descriptor = os.open(parts[-1], flags, dir_fd=parent_fd)
        metadata = os.fstat(descriptor)
    except OSError as exc:
        if descriptor >= 0:
            os.close(descriptor)
        raise FilesystemSourceError("filesystem file cannot be opened safely") from exc
    finally:
        os.close(parent_fd)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        os.close(descriptor)
        raise FilesystemSourceError("filesystem file is not a stable regular file")
    return descriptor


def _validate_file_identity(entry: FilesystemEntry, metadata: os.stat_result) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or (entry.device > 0 and metadata.st_dev != entry.device)
        or (entry.inode > 0 and metadata.st_ino != entry.inode)
        or (entry.nlink > 0 and metadata.st_nlink != entry.nlink)
        or (entry.size_bytes != metadata.st_size)
        or (entry.mtime_ns > 0 and metadata.st_mtime_ns != entry.mtime_ns)
        or (entry.ctime_ns > 0 and metadata.st_ctime_ns != entry.ctime_ns)
    ):
        raise FilesystemSourceError("filesystem file identity changed during capture")


def _canonical_entry_bytes(entry: FilesystemEntry) -> bytes:
    return json.dumps(
        entry.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


__all__ = [
    "FilesystemCapture",
    "FilesystemEntry",
    "FilesystemEntryClass",
    "FilesystemEntryType",
    "FilesystemSourceError",
    "FilesystemSourceLimits",
    "LinuxFilesystemBackupSource",
    "filesystem_source_reference",
]
