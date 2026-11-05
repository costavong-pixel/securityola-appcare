"""Bounded, read-only Linux filesystem backup source.

The legacy :class:`~appcare.backups.contracts.BackupSource` interface returns
in-memory components and remains available for small controlled fixtures.  The
source in this module also exposes metadata and chunk iterators so a later
artifact writer can process a large application without loading the tree into
memory.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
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
    SECRET_IDENTIFIER_PATTERN_BYTES,
    SECRET_KEY_PATTERN_BYTES,
    contains_credential_like,
)
from .contracts import BackupBoundaryError, BackupTarget, validate_path_segment
from .models import BackupComponent
from .paths import validate_read_only_source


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


_MAX_ENTRIES: Final = 100_000
_MAX_FILE_BYTES: Final = 1 * 1024 * 1024 * 1024
_MAX_TOTAL_BYTES: Final = 2 * 1024 * 1024 * 1024
_MAX_CHUNK_BYTES: Final = 8 * 1024 * 1024
_MAX_SYMLINK_BYTES: Final = 4096
_SECRET_DIRECTORY_NAMES: Final = frozenset({".ssh", "secrets", "credentials"})
_CONFIG_SUFFIXES: Final = (
    ".cfg",
    ".conf",
    ".ini",
    ".json",
    ".properties",
    ".toml",
    ".xml",
    ".yaml",
    ".yml",
)
_DEFINE_SECRET_IDENTIFIER_PATTERN: Final = re.compile(
    rb"(?i)(?:" + SECRET_IDENTIFIER_PATTERN_BYTES + rb"|(?:db[_-]?)?passwd|authorization)"
)
_SECRET_KEY_FRAGMENT_PATTERN: Final = re.compile(SECRET_KEY_PATTERN_BYTES, re.IGNORECASE)
_SECRET_KEY_VALUE_PATTERN: Final = re.compile(
    rb"(?i)(?:"
    + SECRET_IDENTIFIER_PATTERN_BYTES
    + rb")[\"']?\s*(?:\]\s*)?(?::|=(?![=>]))\s*[\"']?[^&\s\"';,)}\]>/]+"
)
_SECRET_JSON_VALUE_PATTERN: Final = re.compile(
    rb"(?i)(?:" + SECRET_IDENTIFIER_PATTERN_BYTES + rb")[\"']?\s*:\s*([\"'])(?=[^\"'])[^\"']{1,128}"
)
_SECRET_ARGUMENT_VALUE_PATTERN: Final = re.compile(
    rb"(?i)(?:" + SECRET_IDENTIFIER_PATTERN_BYTES + rb")[\"']?\s*,\s*([\"'])(?=[^\"'])[^\"']{1,128}"
)
_SECRET_NAMED_ARGUMENT_VALUE_PATTERN: Final = re.compile(
    rb"(?is)\bvalue\s*:\s*([\"'])(?=[^\"'])[^\"']{1,128}[\"']\s*,\s*name\s*:\s*[\"']?(?:"
    + SECRET_IDENTIFIER_PATTERN_BYTES
    + rb")"
)
_SECRET_ARROW_VALUE_PATTERN: Final = re.compile(
    rb"(?i)(?:"
    + SECRET_IDENTIFIER_PATTERN_BYTES
    + rb")[\"']?\s*\)*\s*=>\s*([\"'])(?=[^\"'])[^\"']{1,128}"
)
_SECRET_SERIALIZED_VALUE_PATTERN: Final = re.compile(
    rb"(?is)s:\d+:[\"'](?:"
    + SECRET_IDENTIFIER_PATTERN_BYTES
    + rb")[\"'];\s*s:\d+:[\"'](?=[^\"'])[^\"']{1,128}"
)
_XML_ATTRIBUTE_PATTERN: Final = re.compile(
    rb"([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')"
)
_BASE64_CANDIDATE_PATTERN: Final = re.compile(
    rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])"
)
_ASCII_WHITESPACE_RUN_PATTERN: Final = re.compile(rb"\s+")
_TRANSFORMED_CREDENTIAL_SYNTAX_PATTERN: Final = re.compile(
    rb"(?i)(?:[=:@._/;,\"-]|akia|aika|nxvn|bearer|reraeb|ornere)"
)
_HEX_CANDIDATE_PATTERN: Final = re.compile(rb"(?i)(?<![0-9a-f])(?:[0-9a-f]{2}){8,}(?![0-9a-f])")
_PHP_LITERAL_CONCAT_PATTERN: Final = re.compile(rb"(['\"])(?:\s*\)\s*\.\s*\(\s*|\s*\.\s*)(['\"])")
_DEFINE_SECRET_TAIL_BYTES: Final = 128
_LITERAL_DETECTION_TAIL_BYTES: Final = 512


def _decode_ascii_unicode_escapes(content: bytes) -> bytes:
    return re.sub(
        rb"(?<!\\)\\u([0-9a-fA-F]{4})",
        lambda match: (
            bytes((int(match.group(1), 16),)) if int(match.group(1), 16) < 128 else match.group()
        ),
        content,
    )


_IDENTIFIER_BYTES: Final = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)
_WHITESPACE_BYTES: Final = frozenset(b" \t\r\n\f\v")
_VALUE_TERMINATORS: Final = frozenset(b"'\"\r\n,})")
_STREAM_VALIDATION_BYTES: Final = 64 * 1024
_PHP_COMPOUND_ASSIGNMENTS: Final = frozenset(
    (b".=", b"??=", b"+=", b"-=", b"*=", b"/=", b"%=", b"**=", b"&=", b"|=", b"^=", b"<<=", b">>=")
)
_PHP_ASSIGNMENT_PREFIXES: Final = frozenset(
    operator[:length]
    for operator in _PHP_COMPOUND_ASSIGNMENTS
    for length in range(1, len(operator))
)
_UNICODE_CASE_TRANSLATION: Final = str.maketrans("\u0130\u0131\u017f\u212a", "iisk")
_PHP_PROPERTY_BYTES: Final = _IDENTIFIER_BYTES - {ord("-")}
_PHP_ASSIGNMENT_STARTS: Final = frozenset(operator[0] for operator in _PHP_COMPOUND_ASSIGNMENTS)
_OPAQUE_PHP_CALLS: Final = frozenset(
    {
        b"assert",
        b"call_user_func",
        b"call_user_func_array",
        b"eval",
        b"forward_static_call",
        b"forward_static_call_array",
        b"hex2bin",
        b"unserialize",
    }
)
_OPAQUE_SECRET_DECODERS: Final = frozenset(
    {b"base64_decode", b"hex2bin", b"rawurldecode", b"str_rot13", b"urldecode"}
)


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


class _PhpBase64DecodeScanner:
    """Inspect bounded literal arguments passed to PHP's permissive decoder."""

    _MAX_LITERAL_BYTES = 4096
    _MAX_ALIASES = 32
    _MAX_VARIABLE_BYTES = 128

    def __init__(self) -> None:
        self._phase = "search"
        self._word = bytearray()
        self._word_overflow = False
        self._word_is_variable = False
        self._word_is_variable_variable = False
        self._previous_byte: int | None = None
        self._previous_previous_byte: int | None = None
        self._quote: int | None = None
        self._literal = bytearray()
        self._aliases: set[bytes] = set()
        self._maybe_aliases: set[bytes] = set()
        self._dynamic_expression_depth = 0
        self._dynamic_expression_quote: int | None = None
        self._dynamic_expression_escape = False
        self._dynamic_comment = 0
        self._dynamic_comment_star = False
        self._dynamic_slash_pending = False
        self._dynamic_wrapper_closes = 0
        self._literal_callable_quote: int | None = None
        self._literal_callable_quote_role: str | None = None
        self._literal_callable_value = bytearray()
        self._literal_callable_escape = False
        self._literal_callable_overflow = False
        self._literal_callable_state = "search"
        self._literal_callable_closes = 0
        self._literal_callable_array_depth = 0
        self._literal_php_mode = False
        self._literal_php_tag_tail = bytearray()
        self._literal_php_comment = 0
        self._literal_php_comment_star = False
        self._literal_php_comment_slash_pending = False
        self._literal_php_comment_hash_pending = False
        self._literal_php_comment_question_pending = False
        self._literal_php_close_question_pending = False
        self._alias_state = "search"
        self._alias_name = bytearray()
        self._alias_name_overflow = False
        self._alias_value = bytearray()
        self._alias_literal = bytearray()
        self._alias_quote: int | None = None
        self._alias_depth = 0
        self._alias_dynamic = False
        self._alias_comment = 0
        self._alias_comment_star = False
        self._alias_comment_return = "search"
        self._alias_slash_pending = False
        self._alias_tracking_overflow = False

    def feed(self, chunk: bytes) -> bool:
        for byte in chunk:
            if self._observe_alias(byte):
                return True
            found, consumed = self._observe_literal_callable(byte)
            if found:
                return True
            if not consumed and self._observe_call(byte):
                return True
            self._previous_previous_byte = self._previous_byte
            self._previous_byte = byte
        return False

    def _observe_literal_callable(self, byte: int) -> tuple[bool, bool]:
        """Recognize bounded literal callables such as ``['base64_decode'][0]()``."""

        if self._literal_callable_quote is not None:
            if self._literal_callable_escape:
                self._literal_callable_escape = False
            elif byte == ord("\\"):
                self._literal_callable_escape = True
            elif byte == self._literal_callable_quote:
                quote = self._literal_callable_quote
                role = self._literal_callable_quote_role
                decoded = None
                if role == "candidate" and not self._literal_callable_overflow:
                    decoded = self._decode_php_alias_literal(
                        bytes(self._literal_callable_value), quote
                    )
                self._literal_callable_quote = None
                self._literal_callable_quote_role = None
                self._literal_callable_value.clear()
                self._literal_callable_escape = False
                if self._literal_callable_overflow:
                    return True, role == "candidate"
                self._literal_callable_overflow = False
                if role == "sibling":
                    return False, False
                if decoded is not None and decoded.replace(b"\\", b"").lower() == b"base64_decode":
                    self._literal_callable_state = "after_literal"
                    self._literal_callable_closes = 0
                return False, role == "candidate"
            if len(self._literal_callable_value) < self._MAX_LITERAL_BYTES:
                self._literal_callable_value.append(byte)
            else:
                self._literal_callable_overflow = True
            return False, self._literal_callable_quote_role == "candidate"

        if self._phase == "search" and self._observe_php_comment(byte):
            return False, True

        if self._literal_callable_state == "search":
            if self._phase == "search" and self._literal_php_mode and byte in (ord("'"), ord('"')):
                self._literal_callable_quote = byte
                self._literal_callable_quote_role = "candidate"
                self._literal_callable_value.clear()
                self._literal_callable_escape = False
                self._literal_callable_overflow = False
                return False, True
            return False, False

        slash_pending = self._dynamic_slash_pending
        if self._dynamic_comment or self._dynamic_slash_pending or byte in (ord("/"), ord("#")):
            if self._consume_dynamic_comment(byte):
                return False, True
            if slash_pending:
                self._literal_callable_state = "search"
                self._literal_callable_closes = 0

        if byte in _WHITESPACE_BYTES:
            return False, True
        if self._literal_callable_state == "after_literal":
            if byte == ord("("):
                self._phase = "after_name"
                self._literal_callable_state = "search"
                return False, False
            if byte == ord(","):
                self._literal_callable_state = "array_elements"
                self._literal_callable_array_depth = 0
                return False, False
            if byte in (ord("]"), ord(")")):
                self._literal_callable_state = "after_close"
                self._literal_callable_closes = 1
                return False, True
            if byte == ord("["):
                self._phase = "after_callable_expression"
                self._dynamic_wrapper_closes = 0
                self._literal_callable_state = "search"
                return False, False
            self._literal_callable_state = "search"
            return False, False

        if self._literal_callable_state == "array_elements":
            if byte in (ord("'"), ord('"')):
                self._literal_callable_quote = byte
                self._literal_callable_quote_role = "sibling"
                self._literal_callable_value.clear()
                self._literal_callable_escape = False
                self._literal_callable_overflow = False
                return False, False
            if byte in (ord("["), ord("("), ord("{")):
                self._literal_callable_array_depth += 1
                if self._literal_callable_array_depth > 32:
                    return True, False
                return False, False
            if byte in (ord("]"), ord(")"), ord("}")):
                if self._literal_callable_array_depth:
                    self._literal_callable_array_depth -= 1
                    return False, False
                if byte in (ord("]"), ord(")")):
                    self._literal_callable_state = "after_close"
                    self._literal_callable_closes = 1
                    return False, False
                return True, False
            return False, False

        if self._literal_callable_state == "after_close":
            if byte in (ord("]"), ord(")")):
                self._literal_callable_closes += 1
                if self._literal_callable_closes > 32:
                    return True, True
                return False, True
            if byte == ord("["):
                self._phase = "after_callable_expression"
                self._dynamic_wrapper_closes = 0
                self._literal_callable_state = "search"
                return False, False
            if byte == ord("("):
                self._phase = "after_name"
                self._literal_callable_state = "search"
                return False, False
            self._literal_callable_state = "search"
            self._literal_callable_closes = 0
        return False, False

    def _observe_php_comment(self, byte: int) -> bool:
        """Skip PHP comments before the literal-callable recognizer sees quotes."""

        if self._literal_php_comment == 1:
            if self._literal_php_comment_question_pending and byte == ord(">"):
                self._literal_php_comment = 0
                self._literal_php_mode = False
                self._literal_php_comment_question_pending = False
                return True
            self._literal_php_comment_question_pending = byte == ord("?")
            if byte in (ord("\r"), ord("\n")):
                self._literal_php_comment = 0
                self._literal_php_comment_question_pending = False
            return True
        if self._literal_php_comment == 2:
            if self._literal_php_comment_question_pending and byte == ord(">"):
                self._literal_php_comment = 0
                self._literal_php_mode = False
                self._literal_php_comment_question_pending = False
                self._literal_php_comment_star = False
                return True
            self._literal_php_comment_question_pending = byte == ord("?")
            if self._literal_php_comment_star and byte == ord("/"):
                self._literal_php_comment = 0
                self._literal_php_comment_star = False
                return True
            self._literal_php_comment_star = byte == ord("*")
            return True

        if not self._literal_php_mode:
            self._literal_php_tag_tail.append(byte)
            if len(self._literal_php_tag_tail) > 5:
                del self._literal_php_tag_tail[0]
            tag_tail = bytes(self._literal_php_tag_tail).lower()
            if tag_tail.endswith((b"<?php", b"<?=")):
                self._literal_php_mode = True
                self._literal_php_tag_tail.clear()
                self._literal_php_close_question_pending = False
            return False

        if self._literal_php_close_question_pending:
            self._literal_php_close_question_pending = False
            if byte == ord(">"):
                self._literal_php_mode = False
                self._literal_php_tag_tail.clear()
                return False

        if self._literal_php_comment_slash_pending:
            self._literal_php_comment_slash_pending = False
            if byte == ord("/"):
                self._literal_php_comment = 1
                self._literal_php_comment_question_pending = False
                return True
            if byte == ord("*"):
                self._literal_php_comment = 2
                self._literal_php_comment_star = False
                self._literal_php_comment_question_pending = False
                return True

        if self._literal_php_comment_hash_pending:
            self._literal_php_comment_hash_pending = False
            if byte != ord("["):
                if byte in (ord("\r"), ord("\n")):
                    return False
                self._literal_php_comment = 1
                self._literal_php_comment_question_pending = byte == ord("?")
                return True

        if byte == ord("/"):
            self._literal_php_comment_slash_pending = True
        elif byte == ord("#"):
            self._literal_php_comment_hash_pending = True
        self._literal_php_close_question_pending = byte == ord("?")
        return False

    def _observe_alias(self, byte: int) -> bool:
        if self._alias_tracking_overflow:
            return True
        if self._alias_comment:
            if self._alias_comment == 1:
                if byte in (ord("\r"), ord("\n")):
                    self._alias_comment = 0
                else:
                    return False
            elif self._alias_comment_star and byte == ord("/"):
                self._alias_comment = 0
                self._alias_comment_star = False
            else:
                self._alias_comment_star = byte == ord("*")
            if self._alias_comment:
                return False

        if self._alias_slash_pending:
            self._alias_slash_pending = False
            if byte == ord("/"):
                self._alias_comment = 1
                return False
            if byte == ord("*"):
                self._alias_comment = 2
                self._alias_comment_star = False
                return False
            if self._alias_comment_return != "search":
                self._alias_mark_unknown()
                self._alias_state = "ignore"
                if byte == ord(";"):
                    self._alias_reset()
                return False

        if self._alias_state == "ignore":
            if byte == ord(";"):
                self._alias_reset()
            return False

        if self._alias_state in {
            "after_variable",
            "equals_pending",
            "equals",
            "value_end",
            "rhs",
        }:
            if byte == ord("#"):
                self._alias_comment = 1
                return False
            if byte == ord("/"):
                self._alias_slash_pending = True
                self._alias_comment_return = self._alias_state
                return False

        if self._alias_state == "variable":
            if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                if len(self._alias_name) >= self._MAX_VARIABLE_BYTES:
                    self._alias_name_overflow = True
                    return False
                # PHP variable names are case-sensitive even though function
                # names are not; preserve the original variable spelling.
                self._alias_name.append(byte)
                return False
            if self._alias_name:
                self._alias_state = "after_variable"
            else:
                self._alias_state = "search"

        if self._alias_state == "after_variable":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte == ord("="):
                self._alias_state = "equals_pending"
                return False
            self._alias_state = "search"

        if self._alias_state == "equals_pending":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte in (ord("="), ord(">")):
                # Comparisons and array arrows do not change an existing alias.
                self._alias_state = "search"
                self._alias_clear_name()
                return False
            if self._alias_name_overflow:
                return True
            self._alias_value.clear()
            self._alias_depth = 0
            self._alias_dynamic = False
            self._alias_state = "equals"

        if self._alias_state == "equals":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte == ord("("):
                self._alias_depth += 1
                if self._alias_depth > 32:
                    return True
                self._alias_state = "rhs"
                return False
            if byte in (ord("'"), ord('"')):
                self._alias_quote = byte
                self._alias_literal.clear()
                self._alias_state = "literal"
                return False
            self._alias_mark_unknown()
            self._alias_state = "ignore"
            if byte == ord(";"):
                self._alias_reset()
            return False

        if self._alias_state == "rhs":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte == ord("("):
                self._alias_depth += 1
                if self._alias_depth > 32:
                    return True
                return False
            if byte == ord(")") and self._alias_depth:
                self._alias_depth -= 1
                if self._alias_depth == 0:
                    self._alias_state = "value_end"
                return False
            if byte in (ord("'"), ord('"')):
                self._alias_quote = byte
                self._alias_literal.clear()
                self._alias_state = "literal"
                return False
            self._alias_mark_unknown()
            self._alias_state = "ignore"
            if byte == ord(";"):
                self._alias_reset()
            return False

        if self._alias_state == "literal":
            if byte == self._alias_quote:
                decoded = self._decode_php_alias_literal(
                    bytes(self._alias_literal), self._alias_quote
                )
                if decoded is None:
                    self._alias_dynamic = True
                else:
                    if len(self._alias_value) + len(decoded) > 64:
                        self._alias_dynamic = True
                    else:
                        self._alias_value.extend(decoded)
                self._alias_quote = None
                self._alias_state = "value_end"
                return False
            if self._alias_quote == ord('"') and byte == ord("$"):
                self._alias_dynamic = True
            if len(self._alias_literal) >= 64:
                self._alias_dynamic = True
            else:
                self._alias_literal.append(byte)
            return False

        if self._alias_state == "value_end":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte == ord("."):
                self._alias_state = "rhs"
                return False
            if byte == ord(")") and self._alias_depth:
                self._alias_depth -= 1
                return False
            if byte in (ord(";"), ord(",")) and self._alias_depth == 0:
                self._alias_finalize()
                return False
            # Assignment expressions can end at a closing PHP tag or before
            # another statement without an ordinary semicolon. Finalize the
            # static name, then let the call recognizer consume this byte.
            if byte == ord("?") or byte == ord("$"):
                self._alias_finalize()
                if byte == ord("$"):
                    self._alias_state = "variable"
                    self._alias_name.clear()
                    self._alias_name_overflow = False
                return False
            self._alias_mark_unknown()
            self._alias_state = "ignore"
            return False

        if byte == ord("$"):
            self._alias_state = "variable"
            self._alias_name.clear()
            self._alias_name_overflow = False
        return False

    def _alias_clear_name(self) -> None:
        self._alias_name.clear()
        self._alias_name_overflow = False

    def _alias_reset(self) -> None:
        self._alias_state = "search"
        self._alias_clear_name()
        self._alias_value.clear()
        self._alias_literal.clear()
        self._alias_depth = 0
        self._alias_dynamic = False

    def _alias_mark_unknown(self) -> None:
        if self._alias_name_overflow:
            return
        name = bytes(self._alias_name)
        if not name:
            return
        if len(self._maybe_aliases) >= self._MAX_ALIASES and name not in self._maybe_aliases:
            self._alias_tracking_overflow = True
            return
        self._maybe_aliases.add(name)

    def _alias_finalize(self) -> None:
        name = bytes(self._alias_name)
        value = bytes(self._alias_value).replace(b"\\", b"").lower()
        if self._alias_dynamic:
            self._alias_mark_unknown()
        elif value in {b"base64_decode", b"\\base64_decode"}:
            if len(self._aliases) >= self._MAX_ALIASES and name not in self._aliases:
                self._alias_mark_unknown()
            else:
                self._aliases.add(name)
                self._maybe_aliases.discard(name)
        else:
            # Do not remove a decoder alias on a later assignment. A static
            # source scan cannot prove that assignment is unconditional or
            # that a different spelling refers to the same PHP variable.
            pass
        self._alias_reset()

    @staticmethod
    def _decode_php_alias_literal(raw: bytes, quote: int) -> bytes | None:
        decoded = bytearray()
        index = 0
        while index < len(raw):
            byte = raw[index]
            index += 1
            if byte == ord("$") and quote == ord('"'):
                return None
            if byte != ord("\\") or index == len(raw):
                decoded.append(byte)
                continue
            escaped = raw[index]
            if quote == ord("'"):
                if escaped in (ord("\\"), ord("'")):
                    decoded.append(escaped)
                    index += 1
                else:
                    decoded.append(byte)
                continue
            index += 1
            simple = {
                ord("n"): 10,
                ord("r"): 13,
                ord("t"): 9,
                ord("v"): 11,
                ord("e"): 27,
                ord("f"): 12,
                ord("\\"): ord("\\"),
                ord("$"): ord("$"),
                ord('"'): ord('"'),
            }
            if escaped in simple:
                decoded.append(simple[escaped])
            elif escaped == ord("x"):
                start = index
                while (
                    index < len(raw)
                    and index - start < 2
                    and raw[index] in b"0123456789abcdefABCDEF"
                ):
                    index += 1
                if index == start:
                    decoded.extend((ord("\\"), escaped))
                else:
                    decoded.append(int(raw[start:index], 16))
            elif escaped == ord("u") and index < len(raw) and raw[index] == ord("{"):
                index += 1
                start = index
                while (
                    index < len(raw)
                    and index - start < 7
                    and raw[index] in b"0123456789abcdefABCDEF"
                ):
                    index += 1
                if (
                    index == start
                    or index - start > 6
                    or index >= len(raw)
                    or raw[index] != ord("}")
                ):
                    return None
                codepoint = int(raw[start:index], 16)
                index += 1
                if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                    return None
                decoded.extend(chr(codepoint).encode("utf-8"))
            elif escaped in b"01234567":
                start = index - 1
                while index < len(raw) and index - start < 3 and raw[index] in b"01234567":
                    index += 1
                decoded.append(int(raw[start:index], 8) & 0xFF)
            else:
                decoded.extend((ord("\\"), escaped))
        return bytes(decoded)

    def _observe_call(self, byte: int) -> bool:
        if self._phase == "literal":
            if byte == ord("\\"):
                return True
            if self._quote == ord('"') and byte == ord("$"):
                return True
            if byte == self._quote:
                try:
                    candidate = re.sub(rb"[^A-Za-z0-9+/=]", b"", self._literal)
                    if (
                        b"=" in candidate.rstrip(b"=")
                        or len(candidate) - len(candidate.rstrip(b"=")) > 2
                    ):
                        return True
                    if len(candidate) % 4 == 1:
                        return True
                    candidate += b"=" * ((-len(candidate)) % 4)
                    decoded = base64.b64decode(candidate, validate=True) if candidate else b""
                except (ValueError, binascii.Error):
                    return True
                if _SecretContentScanner._contains_transformed_secret_value(decoded):
                    return True
                self._literal.clear()
                self._quote = None
                self._phase = "after_literal"
                return False
            if len(self._literal) >= self._MAX_LITERAL_BYTES:
                return True
            self._literal.append(byte)
            return False

        if self._phase == "after_name":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte == ord("("):
                self._phase = "first_argument"
                return False
            if byte in (ord("/"), ord("#")):
                return True
            self._phase = "search"

        if self._phase == "first_argument":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte in (ord("'"), ord('"')):
                self._quote = byte
                self._literal.clear()
                self._phase = "literal"
                return False
            if byte == ord(")"):
                self._phase = "search"
                return False
            return True

        if self._phase == "after_literal":
            if byte in _WHITESPACE_BYTES:
                return False
            if byte in (ord(","), ord(")")):
                self._phase = "search"
                return False
            # Concatenation and computed first arguments are outside the
            # bounded literal recognizer, so fail closed.
            return True

        if self._phase == "callable_index" or self._phase == "callable_brace":
            if self._dynamic_expression_quote is not None:
                if self._dynamic_expression_escape:
                    self._dynamic_expression_escape = False
                elif byte == ord("\\"):
                    self._dynamic_expression_escape = True
                elif byte == self._dynamic_expression_quote:
                    self._dynamic_expression_quote = None
                return False
            if self._consume_dynamic_comment(byte):
                return False
            if byte in (ord("'"), ord('"')):
                self._dynamic_expression_quote = byte
                return False
            opening, closing = (
                (ord("["), ord("]")) if self._phase == "callable_index" else (ord("{"), ord("}"))
            )
            if byte == opening:
                self._dynamic_expression_depth += 1
                if self._dynamic_expression_depth > 32:
                    return True
            elif byte == closing:
                self._dynamic_expression_depth -= 1
                if self._dynamic_expression_depth == 0:
                    self._phase = "after_callable_expression"
                    self._dynamic_wrapper_closes = 0
            return False

        if self._phase == "after_callable_expression":
            if self._consume_dynamic_comment(byte):
                return False
            if byte in _WHITESPACE_BYTES:
                return False
            if byte == ord("("):
                self._phase = "first_argument"
                return False
            if byte == ord(")"):
                self._dynamic_wrapper_closes += 1
                if self._dynamic_wrapper_closes > 32:
                    return True
                return False
            if byte == ord("["):
                self._phase = "callable_index"
                self._dynamic_expression_depth = 1
                self._dynamic_expression_quote = None
                self._dynamic_expression_escape = False
                return False
            self._phase = "search"
            self._dynamic_wrapper_closes = 0

        if byte == ord("{") and self._previous_byte == ord("$"):
            # Braced variable variables can resolve to a decoder callable
            # without a statically visible variable name.
            self._phase = "callable_brace"
            self._dynamic_expression_depth = 1
            self._dynamic_expression_quote = None
            self._dynamic_expression_escape = False
            return False

        identifier = byte in _PHP_PROPERTY_BYTES or byte >= 128
        if identifier:
            if not self._word:
                self._word_is_variable = self._previous_byte == ord("$")
                self._word_is_variable_variable = (
                    self._word_is_variable and self._previous_previous_byte == ord("$")
                )
            if len(self._word) < self._MAX_VARIABLE_BYTES:
                normalized = (
                    byte + 0x20
                    if not self._word_is_variable and ord("A") <= byte <= ord("Z")
                    else byte
                )
                self._word.append(normalized)
            else:
                self._word_overflow = True
            return False

        if self._word:
            word = bytes(self._word)
            variable_callable = not self._word_overflow and self._word_is_variable
            variable_variable_callable = variable_callable and self._word_is_variable_variable
            if (
                variable_callable
                and byte == ord("[")
                and (word in self._aliases or word in self._maybe_aliases)
            ):
                self._word.clear()
                self._word_overflow = False
                self._word_is_variable = False
                self._word_is_variable_variable = False
                self._phase = "callable_index"
                self._dynamic_expression_depth = 1
                self._dynamic_expression_quote = None
                self._dynamic_expression_escape = False
                return False
            is_decoder = not self._word_overflow and (
                (not self._word_is_variable and word == b"base64_decode")
                or (
                    self._word_is_variable
                    and (word in self._aliases or word in self._maybe_aliases)
                )
                or variable_variable_callable
            )
            self._word.clear()
            self._word_overflow = False
            self._word_is_variable = False
            self._word_is_variable_variable = False
            if is_decoder:
                self._phase = "after_name"
                return self._observe_call(byte)
        return False

    def _consume_dynamic_comment(self, byte: int) -> bool:
        """Skip PHP comments while tracking an indirect callable expression."""

        if self._dynamic_comment == 1:
            if byte in (ord("\r"), ord("\n")):
                self._dynamic_comment = 0
            return True
        if self._dynamic_comment == 2:
            if self._dynamic_comment_star and byte == ord("/"):
                self._dynamic_comment = 0
                self._dynamic_comment_star = False
            else:
                self._dynamic_comment_star = byte == ord("*")
            return True
        if self._dynamic_slash_pending:
            self._dynamic_slash_pending = False
            if byte == ord("/"):
                self._dynamic_comment = 1
                return True
            if byte == ord("*"):
                self._dynamic_comment = 2
                self._dynamic_comment_star = False
                return True
        if byte == ord("#"):
            self._dynamic_comment = 1
            return True
        if byte == ord("/"):
            self._dynamic_slash_pending = True
            return True
        return False


class _ComputedKeyAssignmentScanner:
    """Exclude writes through keys whose names cannot be established statically.

    This recognizer does not evaluate PHP. A single string or integer index is
    static; concatenation, calls, interpolation and variable keys are unknown.
    Unknown names become sensitive only on assignment, so reads remain usable.
    Delimiter storage is capped, and no expression or value bytes are retained.
    Literal array/property credential names remain with the other scanners;
    literal define names are classified here before their value is consumed.
    """

    def __init__(self) -> None:
        self._state = "search"
        self._unknown = False
        self._stack = bytearray()
        self._literal = "start"
        self._quote: int | None = None
        self._escape = False
        self._comment = 0
        self._star = False
        self._operator = b""
        self._returned = False
        self._heredoc_candidate = 0
        self._in_php: bool | None = None
        self._opening = False
        self._closing = False
        self._destructures: list[tuple[int, bool]] = []
        self._search_word = b""
        self._search_gap = False
        self._key_define = False
        self._define_name = bytearray()
        self._define_secret = False
        self._define_dot_run = 0
        self._key_name = bytearray()
        self._key_secret = False
        self._use_function_state = 0
        self._use_function_token = bytearray()
        self._use_function_previous = b""
        self._destructure_property_pending = False
        self._destructure_property_active = False
        self._destructure_property_name = bytearray()
        self._parse_str_active = False
        self._json_decode_active = False
        self._parse_str_depth = 0
        self._json_decode_depth = 0
        self._parser_first_arg_pending = False
        self._parser_first_arg_literal_seen = False
        self._parser_first_arg_after_literal = False
        self._parser_first_arg_literal_quote: int | None = None
        self._parser_first_arg_group_depth = 0
        self._callable_variable = False
        self._foreach_as_pending = False
        self._foreach_target_active = False
        self._lex_word = bytearray()
        self._function_word = bytearray()
        self._function_word_overflow = False
        self._function_gap = False
        self._foreach_target_name = bytearray()
        self._destructure_variable = False
        self._destructure_name = bytearray()

    def feed(self, chunk: bytes) -> bool:
        for byte in chunk:
            if self._consume(byte):
                return True
        return False

    def _consume(self, byte: int) -> bool:
        if byte != ord("<"):
            self._heredoc_candidate = 0
        # Before an explicit opening tag, tolerate tagless PHP fixtures but do
        # not let HTML URL/comment punctuation conceal the first PHP section.
        opening_allowed = self._in_php is not True
        if opening_allowed and self._opening and byte == ord("?"):
            self._in_php = True
            self._state = "search"
            self._comment = 0
            self._quote = None
            self._escape = self._star = self._returned = False
            self._heredoc_candidate = 0
            self._destructures.clear()
            self._search_word = b""
            self._callable_variable = False
            self._foreach_as_pending = False
            self._foreach_target_active = False
            self._foreach_target_name.clear()
            self._destructure_variable = False
            self._destructure_name.clear()
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
        self._opening = opening_allowed and byte == ord("<")
        if self._in_php is False:
            return False
        if self._observe_foreach_target_name(byte):
            return True
        closing_allowed = self._quote is None and self._comment != 3
        if closing_allowed and self._closing and byte == ord(">"):
            self._in_php = False
            self._state = "search"
            self._comment = 0
            self._heredoc_candidate = 0
            self._destructures.clear()
            self._search_word = b""
            self._callable_variable = False
            self._foreach_as_pending = False
            self._foreach_target_active = False
            self._foreach_target_name.clear()
            self._destructure_variable = False
            self._destructure_name.clear()
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
            self._closing = False
            return False
        self._closing = closing_allowed and byte == ord("?")
        # Block comments are gaps even when they contain closing delimiters or
        # tag-shaped bytes. A line comment's real closing tag was handled above.
        if self._comment == 1:
            self._comment = 0
            if byte in b"/*":
                self._comment = 2 if byte == ord("/") else 3
                return False
            return self._advance(ord("/")) or self._consume(byte)
        if self._comment == 2:
            if byte in b"\r\n":
                self._comment = 0
            return False
        if self._comment == 3:
            if self._star and byte == ord("/"):
                self._comment = 0
                self._star = False
            else:
                self._star = byte == ord("*")
            return False
        if self._comment == 4:
            if byte == ord("["):
                self._comment = 0
                if self._advance_php_token_context(byte):
                    return True
                return self._advance(byte)
            self._comment = 0 if byte in b"\r\n" else 2
            return False
        if self._quote is not None:
            if self._parser_first_arg_literal_quote is not None:
                # Interpolation and escapes change the runtime parser input;
                # this recognizer only reasons about literal source bytes.
                if byte == ord("\\") or (
                    self._parser_first_arg_literal_quote == ord('"') and byte == ord("$")
                ):
                    return True
            if self._parse_str_active and byte == ord("%"):
                # parse_str URL-decodes quoted input, so even a credential
                # name split across percent escapes must fail closed.
                return True
            if self._state == "key" and self._key_define:
                if byte == ord("\\"):
                    # An escaped constant name needs runtime decoding; do not
                    # treat it as an established public literal.
                    self._literal = "unknown"
                if byte != self._quote:
                    self._define_name.append(byte)
                    del self._define_name[:-_DEFINE_SECRET_TAIL_BYTES]
                    if byte not in _WHITESPACE_BYTES:
                        self._define_secret |= bool(
                            _SECRET_KEY_FRAGMENT_PATTERN.search(self._define_name)
                            or _DEFINE_SECRET_IDENTIFIER_PATTERN.fullmatch(self._define_name)
                        )
            elif self._state == "key" and not self._key_define and byte != self._quote:
                if byte == ord("\\"):
                    self._key_secret = True
                else:
                    normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    self._key_name.append(normalized)
                    del self._key_name[:-_DEFINE_SECRET_TAIL_BYTES]
                    if byte not in _WHITESPACE_BYTES:
                        self._key_secret |= bool(
                            _SECRET_KEY_FRAGMENT_PATTERN.search(self._key_name)
                        )
            if self._state == "value-quoted":
                if byte != self._quote:
                    return True
                self._quote = None
                self._state = "empty-tail"
            elif self._escape:
                self._escape = False
            elif byte == ord("\\"):
                self._escape = True
            elif byte == self._quote:
                if self._parser_first_arg_literal_quote == self._quote:
                    self._parser_first_arg_literal_quote = None
                    self._parser_first_arg_after_literal = True
                self._quote = None
                if self._state == "key" and self._literal == "quoted":
                    self._literal = "done"
            elif self._state == "key" and self._quote == ord('"') and byte == ord("$"):
                self._literal = "unknown"
            elif self._state == "search" and byte in b"\r\n":
                self._quote = None
            return False
        if self._in_php is True and byte == ord("`"):
            # PHP backticks execute a shell command. Their interpolation and
            # delimiter rules are outside this bounded source recognizer.
            return True
        if self._advance_php_token_context(byte):
            return True
        if byte == ord("/"):
            self._comment = 1
            return False
        if byte == ord("#"):
            # PHP 8 attributes begin with #[; a hash comment starts only when
            # the following byte proves this is not an attribute introducer.
            self._comment = 4
            return False
        if byte == ord("<"):
            self._heredoc_candidate += 1
            if self._heredoc_candidate == 3:
                # Heredoc/nowdoc bodies have their own lexical rules. Refuse
                # this source before release instead of letting body bytes
                # spoof comments, strings, or PHP close tags.
                return True
        return self._advance(byte)

    def _advance_php_token_context(self, byte: int) -> bool:
        """Track foreach targets and reject opaque dynamic code execution."""

        if self._observe_define_function_import(byte):
            return True

        if byte == ord(";"):
            self._parse_str_active = False
            self._json_decode_active = False
            self._parse_str_depth = 0
            self._json_decode_depth = 0
            self._parser_first_arg_pending = False
            self._parser_first_arg_literal_seen = False
            self._parser_first_arg_after_literal = False
            self._parser_first_arg_literal_quote = None
            self._parser_first_arg_group_depth = 0
        if self._parse_str_active and byte == ord("%"):
            # parse_str URL-decodes its input. Do not allow percent-escaped
            # credential names to bypass the literal recognizer.
            return True

        parser_active = self._parse_str_active or self._json_decode_active
        if parser_active and self._parser_first_arg_after_literal:
            if byte in _WHITESPACE_BYTES or byte in (ord("/"), ord("#")):
                pass
            elif byte == ord(")") and self._parser_first_arg_group_depth:
                self._parser_first_arg_group_depth -= 1
            elif byte == ord(")"):
                self._parser_first_arg_after_literal = False
                self._parser_first_arg_pending = False
            elif byte == ord(",") and not self._parser_first_arg_group_depth:
                self._parser_first_arg_after_literal = False
                self._parser_first_arg_pending = False
            else:
                # A parser input may contain exactly one literal (optionally
                # parenthesized). Concatenation or any other expression can
                # synthesize a credential key outside source-visible text.
                return True
        elif parser_active and self._parser_first_arg_pending:
            if byte in _WHITESPACE_BYTES or byte in (ord("/"), ord("#")):
                pass
            elif byte in (ord("'"), ord('"')):
                self._parser_first_arg_pending = False
                self._parser_first_arg_literal_seen = True
                self._parser_first_arg_literal_quote = byte
            elif byte == ord("("):
                self._parser_first_arg_group_depth += 1
                if self._parser_first_arg_group_depth > 128:
                    return True
            elif byte == ord(")") and self._parser_first_arg_group_depth:
                self._parser_first_arg_group_depth -= 1
            elif byte == ord(","):
                if not self._parser_first_arg_literal_seen or self._parser_first_arg_group_depth:
                    return True
                self._parser_first_arg_pending = False
            else:
                # The first argument must be source-literal data. Variables,
                # constants, decoder calls, and other expressions can hide a
                # credential before the shared content recognizer sees it.
                return True
        elif parser_active and byte == ord("(") and self._function_word:
            # Any nested call may rewrite parser input; a decoder allowlist
            # cannot account for project-specific or aliased transforms.
            return True

        if parser_active and byte == ord("("):
            if self._parse_str_active:
                self._parse_str_depth += 1
            if self._json_decode_active:
                self._json_decode_depth += 1
        elif parser_active and byte == ord(")"):
            if self._parse_str_active:
                self._parse_str_depth -= 1
                if self._parse_str_depth <= 0:
                    self._parse_str_active = False
                    self._parser_first_arg_after_literal = False
                    self._parser_first_arg_literal_quote = None
            if self._json_decode_active:
                self._json_decode_depth -= 1
                if self._json_decode_depth <= 0:
                    self._json_decode_active = False
                    self._parser_first_arg_after_literal = False
                    self._parser_first_arg_literal_quote = None

        # Destructuring writes can target a secret-named variable without an
        # ordinary assignment token (for example, ``[$password] = $values``).
        # Retain only a bounded identifier tail while a destructuring target is
        # open, then carry its classification to the closing delimiter.
        if self._destructures:
            property_operator_byte = False
            if self._destructure_property_pending:
                if byte == ord(">"):
                    self._destructure_property_active = True
                    self._destructure_property_name.clear()
                    property_operator_byte = True
                self._destructure_property_pending = False
            if self._destructure_property_active and not property_operator_byte:
                if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                    normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    self._destructure_property_name.append(normalized)
                    del self._destructure_property_name[:-_DEFINE_SECRET_TAIL_BYTES]
                    if byte not in _WHITESPACE_BYTES and _SECRET_KEY_FRAGMENT_PATTERN.search(
                        self._destructure_property_name
                    ):
                        close, _ = self._destructures[-1]
                        self._destructures[-1] = (close, True)
                elif byte in _WHITESPACE_BYTES:
                    pass
                else:
                    self._destructure_property_active = False
                    self._destructure_property_name.clear()
                    if byte == ord("-"):
                        self._destructure_property_pending = True
            elif not self._destructure_property_active and byte == ord("-"):
                self._destructure_property_pending = True

            if byte == ord("$"):
                self._finish_destructure_variable()
                self._destructure_variable = True
                self._destructure_name.clear()
            elif self._destructure_variable and byte in _PHP_PROPERTY_BYTES:
                normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                self._destructure_name.append(normalized)
                del self._destructure_name[:-_DEFINE_SECRET_TAIL_BYTES]
            else:
                self._finish_destructure_variable()

        if byte in _PHP_PROPERTY_BYTES or byte >= 128:
            if self._function_gap:
                self._function_word.clear()
                self._function_word_overflow = False
                self._function_gap = False
            normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
            if len(self._function_word) < 26:
                self._function_word.append(normalized)
            else:
                self._function_word_overflow = True
            if self._foreach_as_pending:
                self._lex_word.append(normalized)
                del self._lex_word[:-4]
                if not b"list".startswith(self._lex_word):
                    self._foreach_as_pending = False
            else:
                self._lex_word.append(normalized)
                del self._lex_word[:-3]
        elif byte in _WHITESPACE_BYTES:
            if self._lex_word == b"as":
                self._foreach_as_pending = True
            self._lex_word.clear()
            self._function_gap = bool(self._function_word)
        elif byte == ord("$"):
            if self._foreach_as_pending or self._lex_word == b"as":
                self._foreach_target_active = True
                self._foreach_target_name.clear()
            self._foreach_as_pending = False
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
        elif byte == ord("&"):
            if self._foreach_as_pending or self._lex_word == b"as":
                self._foreach_as_pending = True
            self._lex_word.clear()
            self._function_gap = bool(self._function_word)
        elif byte == ord("[") and self._foreach_as_pending:
            self._foreach_target_active = True
            self._foreach_target_name.clear()
            self._foreach_as_pending = False
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
        elif byte == ord("(") and self._foreach_as_pending and self._lex_word == b"list":
            self._foreach_target_active = True
            self._foreach_target_name.clear()
            self._foreach_as_pending = False
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
        elif byte == ord("("):
            function_word = bytes(self._function_word)
            if not self._function_word_overflow and function_word in _OPAQUE_PHP_CALLS:
                return True
            if not self._function_word_overflow and function_word == b"parse_str":
                self._parse_str_active = True
                self._parse_str_depth = 1
                self._parser_first_arg_pending = True
                self._parser_first_arg_literal_seen = False
                self._parser_first_arg_after_literal = False
                self._parser_first_arg_literal_quote = None
                self._parser_first_arg_group_depth = 0
            if not self._function_word_overflow and function_word == b"json_decode":
                self._json_decode_active = True
                self._json_decode_depth = 1
                self._parser_first_arg_pending = True
                self._parser_first_arg_literal_seen = False
                self._parser_first_arg_after_literal = False
                self._parser_first_arg_literal_quote = None
                self._parser_first_arg_group_depth = 0
            if (
                (self._parse_str_active or self._json_decode_active)
                and not self._function_word_overflow
                and function_word in _OPAQUE_SECRET_DECODERS
            ):
                return True
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
        elif byte in (ord("/"), ord("#")):
            if self._lex_word == b"as":
                self._foreach_as_pending = True
            self._lex_word.clear()
            self._function_gap = bool(self._function_word)
        elif byte == ord(">") and self._foreach_as_pending:
            # Preserve the second foreach destination after the key/value
            # separator (``foreach (...) as $key => $value``).
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
        else:
            self._foreach_as_pending = False
            self._lex_word.clear()
            self._function_word.clear()
            self._function_word_overflow = False
            self._function_gap = False
        return False

    def _observe_define_function_import(self, byte: int) -> bool:
        """Reject imports that alias PHP's constant-writing ``define`` call."""

        identifier = byte in _PHP_PROPERTY_BYTES or byte >= 128
        if byte == ord("\\") and self._use_function_state >= 2:
            self._use_function_token.append(byte)
            del self._use_function_token[:-_DEFINE_SECRET_TAIL_BYTES]
            return False
        if identifier:
            normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
            self._use_function_token.append(normalized)
            del self._use_function_token[:-_DEFINE_SECRET_TAIL_BYTES]
            return False
        token = bytes(self._use_function_token)
        self._use_function_token.clear()
        if token:
            if self._use_function_state == 0:
                self._use_function_state = 1 if token == b"use" else 0
            elif self._use_function_state == 1:
                self._use_function_state = 2 if token == b"function" else 0
                self._use_function_previous = b""
            elif self._use_function_state == 2:
                normalized_name = token.rsplit(b"\\", 1)[-1]
                if self._use_function_previous == b"define" and token == b"as":
                    return True
                if normalized_name in {b"base64_decode", b"json_decode", b"parse_str"}:
                    # A function import can rename a sensitive parser beyond
                    # the bounded call recognizer's vocabulary.
                    return True
                self._use_function_previous = normalized_name
        if byte == ord(";"):
            self._use_function_state = 0
            self._use_function_previous = b""
        return False

    def _observe_foreach_target_name(self, byte: int) -> bool:
        """Classify credential-like names anywhere in a foreach write target."""

        if not self._foreach_target_active:
            return False
        if byte in _PHP_PROPERTY_BYTES or byte >= 128:
            normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
            self._foreach_target_name.append(normalized)
            del self._foreach_target_name[:-_DEFINE_SECRET_TAIL_BYTES]
            return byte not in _WHITESPACE_BYTES and bool(
                _SECRET_KEY_FRAGMENT_PATTERN.search(self._foreach_target_name)
            )
        if byte not in (ord("$"), ord("{"), ord("}")):
            self._foreach_target_name.clear()
        return False

    def _begin_key(self, close: int) -> None:
        self._state = "key"
        self._stack = bytearray((close,))
        self._literal = "start"
        self._key_define = False
        self._define_name.clear()
        self._define_secret = False
        self._define_dot_run = 0
        self._key_name.clear()
        self._key_secret = False
        self._callable_variable = False

    def _finish_destructure_variable(self) -> None:
        if self._destructure_variable and self._destructures:
            if _SECRET_KEY_FRAGMENT_PATTERN.search(self._destructure_name):
                close, _ = self._destructures[-1]
                self._destructures[-1] = (close, True)
        self._destructure_variable = False
        self._destructure_name.clear()

    def _advance(self, byte: int) -> bool:
        if self._state == "key":
            if self._key_define:
                if byte == ord("."):
                    self._define_dot_run += 1
                    if self._define_dot_run == 3:
                        # Argument unpacking can supply both define arguments
                        # without a source-level comma. Reject the opaque call.
                        return True
                elif byte not in _WHITESPACE_BYTES:
                    self._define_dot_run = 0
            if byte == ord(",") and self._key_define and len(self._stack) == 1:
                # A computed define name is an unknown destination, just like
                # a computed lvalue. Wait for its nonempty second argument.
                self._unknown = self._literal == "unknown" or self._define_secret
                self._stack.clear()
                self._state = "value" if self._unknown else "search"
                self._key_define = False
            elif byte in (ord("'"), ord('"'), ord("`")):
                self._quote = byte
                self._literal = (
                    "quoted" if self._literal == "start" and byte != ord("`") else "unknown"
                )
            elif byte in b"[({":
                if len(self._stack) == 128:
                    return True
                self._stack.append(
                    {ord("["): ord("]"), ord("("): ord(")"), ord("{"): ord("}")}[byte]
                )
                self._literal = "unknown"
            elif byte == self._stack[-1]:
                self._stack.pop()
                if not self._stack:
                    self._unknown |= self._literal == "unknown"
                    if self._key_secret and self._destructures:
                        close, _ = self._destructures[-1]
                        self._destructures[-1] = (close, True)
                    self._state = "after"
            elif byte not in _WHITESPACE_BYTES:
                if byte in b"0123456789" and self._literal in ("start", "number"):
                    self._literal = "number"
                else:
                    self._literal = "unknown"
            return False
        if byte in _WHITESPACE_BYTES:
            if self._state == "search" and self._search_word:
                self._search_gap = True
            return False
        if self._state == "search":
            if byte in _PHP_PROPERTY_BYTES:
                if self._search_gap:
                    self._search_word = b""
                self._search_gap = False
                # Keep one more byte than the longest keyword (define). An
                # overlong identifier's retained suffix can never equal it.
                self._search_word = (self._search_word + bytes((byte,)))[-7:]
                return False
            if byte == ord("(") and self._search_word.lower() == b"define":
                self._unknown = False
                self._begin_key(ord(")"))
                self._key_define = True
            elif byte == ord("(") and self._returned:
                # Parenthesized and returned callables can invoke define (or
                # another writer) without an identifier for the call scanner
                # to recognize. Reject immediate invocation conservatively.
                return True
            elif (byte == ord("[") and not self._returned) or (
                byte == ord("(") and self._search_word.lower() == b"list"
            ):
                if len(self._destructures) == 128:
                    return True
                self._destructures.append((ord("]") if byte == ord("[") else ord(")"), False))
            elif self._destructures and byte == self._destructures[-1][0]:
                _, self._unknown = self._destructures.pop()
                self._state = "after"
            elif byte == ord("$"):
                self._state = "variable"
                self._unknown = False
            elif byte == ord("[") and self._returned:
                # Returned arrays can be writable too: factory()[computed].
                self._unknown = False
                self._begin_key(ord("]"))
            elif byte == ord("-"):
                # A returned object need not have a variable-shaped base.
                self._unknown = False
                self._operator = b"-"
                self._state = "operator"
            elif byte in (ord("'"), ord('"'), ord("`")):
                self._quote = byte
            self._search_word = b""
            self._search_gap = False
            self._returned = byte == ord(")")
            return False
        if self._state == "variable":
            if byte == ord("$"):
                self._unknown = True
                self._callable_variable = False
                return False
            if byte == ord("{"):
                self._begin_key(ord("}"))
                return False
            if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                self._state = "name"
                self._callable_variable = True
                return False
        elif self._state == "name":
            if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                return False
            self._state = "after"
            return self._advance(byte)
        elif self._state == "property":
            if byte == ord("{"):
                self._begin_key(ord("}"))
                return False
            if byte == ord("$"):
                self._unknown = True
                self._state = "variable"
                return False
            if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                self._state = "name"
                return False
        elif self._state == "after":
            if self._foreach_target_active and byte == ord("="):
                if self._unknown:
                    return True
                self._foreach_target_active = False
                self._foreach_as_pending = True
                self._state = "search"
                self._operator = b""
                return False
            if self._foreach_target_active and byte in b",):":
                if self._unknown:
                    return True
                self._foreach_target_active = False
            if byte == ord("(") and self._callable_variable:
                self._begin_key(ord(")"))
                self._key_define = True
                return False
            self._callable_variable = False
            if self._destructures and byte in b",])":
                close, unknown = self._destructures[-1]
                self._destructures[-1] = (close, unknown or self._unknown)
                self._state = "search"
                return self._advance(byte)
            if byte == ord("["):
                self._begin_key(ord("]"))
                return False
            if byte == ord("=") and self._unknown:
                self._state = "equal"
                return False
            if byte in _PHP_ASSIGNMENT_STARTS:
                self._operator = bytes((byte,))
                self._state = "operator"
                return False
        elif self._state == "operator":
            operator = self._operator + bytes((byte,))
            if operator in (b"->", b"?->"):
                self._state = "property"
                self._operator = b""
                return False
            if operator in _PHP_COMPOUND_ASSIGNMENTS:
                self._state = "value" if self._unknown else "search"
                self._operator = b""
                return False
            if operator in _PHP_ASSIGNMENT_PREFIXES or operator == b"?-":
                self._operator = operator
                return False
        elif self._state == "equal":
            if byte not in b"=>":
                self._state = "value"
                return self._advance(byte)
        elif self._state == "value":
            if byte in (ord("'"), ord('"')):
                self._quote = byte
                self._state = "value-quoted"
                return False
            return True
        elif self._state == "empty-tail":
            if byte == ord("?"):
                self._state = "empty-close"
                return False
            if byte not in b";,)}]":
                return True
        elif self._state == "empty-close" and byte != ord(">"):
            return True
        self._state = "search"
        self._operator = b""
        return self._advance(byte)


@dataclass(slots=True)
class _ArrayKeyFrame:
    depth: int
    closing: int = ord("]")
    tracks_keys: bool = True
    dynamic_call: bool = False
    key_phase: bool = True


class _PhpArrayKeyCallScanner:
    """Reject opaque calls used to compute PHP array literal keys."""

    def __init__(self) -> None:
        self._delimiters = bytearray()
        self._frames: list[_ArrayKeyFrame] = []
        self._identifier = bytearray()
        self._identifier_overflow = False
        self._identifier_variable = False
        self._variable_prefix_pending = False
        self._previous_variable = False
        self._previous_expression_close = False
        self._pending_function_call = False
        self._pending_array_construct = False
        self._call_scopes: list[tuple[int, bool] | None] = []
        self._pending_call_accessor: tuple[int, bool] | None = None
        self._quote: int | None = None
        self._escape = False
        self._comment = 0
        self._comment_star = False
        self._slash_pending = False
        self._equals_depth: int | None = None

    def feed(self, chunk: bytes) -> bool:
        for byte in chunk:
            if self._comment == 1:
                self._comment = 0
                if byte == ord("*"):
                    self._comment = 2
                    self._comment_star = False
                    continue
                if byte == ord("/"):
                    self._comment = 3
                    continue
            elif self._comment == 2:
                if self._comment_star and byte == ord("/"):
                    self._comment = 0
                    self._comment_star = False
                else:
                    self._comment_star = byte == ord("*")
                continue
            elif self._comment == 3:
                if byte in (ord("\r"), ord("\n")):
                    self._comment = 0
                continue

            if self._quote is not None:
                if self._escape:
                    self._escape = False
                elif byte == ord("\\"):
                    self._escape = True
                elif byte == self._quote:
                    self._quote = None
                continue

            if self._slash_pending:
                self._slash_pending = False
                if byte in (ord("/"), ord("*")):
                    if self._identifier:
                        self._previous_variable = self._identifier_variable
                        self._previous_expression_close = False
                    self._pending_array_construct |= (
                        bytes(self._identifier) == b"array" and not self._identifier_overflow
                    )
                    self._comment = 3 if byte == ord("/") else 2
                    self._comment_star = False
                    self._identifier.clear()
                    self._identifier_overflow = False
                    continue

            if self._pending_call_accessor is not None and byte not in _WHITESPACE_BYTES:
                if byte == ord("["):
                    frame_index, prior_dynamic = self._pending_call_accessor
                    if frame_index < len(self._frames) and self._frames[frame_index].key_phase:
                        self._frames[frame_index].dynamic_call = prior_dynamic
                    self._pending_call_accessor = None
                elif byte not in (ord("-"), ord(">"), ord("{"), ord(")")):
                    self._pending_call_accessor = None
                elif byte == ord("{"):
                    frame_index, prior_dynamic = self._pending_call_accessor
                    if frame_index < len(self._frames) and self._frames[frame_index].key_phase:
                        self._frames[frame_index].dynamic_call = prior_dynamic
                    self._pending_call_accessor = None

            if byte == ord("/"):
                self._slash_pending = True
                self._pending_function_call |= bool(self._identifier)
                if self._identifier:
                    self._previous_variable = self._identifier_variable
                    self._previous_expression_close = False
                self._finish_identifier()
                continue
            if byte == ord("#"):
                self._comment = 3
                self._pending_function_call |= bool(self._identifier)
                if self._identifier:
                    self._previous_variable = self._identifier_variable
                    self._previous_expression_close = False
                self._pending_array_construct |= (
                    bytes(self._identifier) == b"array" and not self._identifier_overflow
                )
                self._finish_identifier()
                continue
            if byte == ord("$"):
                self._finish_identifier()
                self._identifier_variable = False
                self._variable_prefix_pending = True
                self._previous_variable = False
                self._previous_expression_close = False
                self._pending_function_call = False
                self._pending_array_construct = False
                continue
            if byte in (ord("'"), ord('"'), ord("`")):
                self._finish_identifier()
                self._pending_function_call = False
                self._pending_array_construct = False
                self._quote = byte
                self._escape = False
                continue

            if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                self._pending_function_call = False
                self._pending_array_construct = False
                if not self._identifier:
                    self._identifier_variable = self._variable_prefix_pending
                self._variable_prefix_pending = False
                if len(self._identifier) < 64:
                    normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    self._identifier.append(normalized)
                else:
                    self._identifier_overflow = True
                self._equals_depth = None
                continue

            token = bytes(self._identifier)
            overflow = self._identifier_overflow
            identifier_variable = self._identifier_variable
            self._identifier.clear()
            self._identifier_overflow = False
            self._identifier_variable = False

            if byte in _WHITESPACE_BYTES:
                self._pending_function_call |= bool(token)
                self._pending_array_construct |= token == b"array" and not overflow
                if token:
                    self._previous_variable = identifier_variable
                    self._previous_expression_close = False
                self._equals_depth = None
                continue
            if byte == ord("("):
                array_construct = (
                    token == b"array" and not overflow
                ) or self._pending_array_construct
                call_scope: tuple[int, bool] | None = None
                if (
                    self._frames
                    and self._frames[-1].tracks_keys
                    and self._frames[-1].key_phase
                    and (token or self._pending_function_call)
                ):
                    call_scope = (len(self._frames) - 1, self._frames[-1].dynamic_call)
                    self._frames[-1].dynamic_call = True
                self._pending_function_call = False
                self._pending_array_construct = False
                self._previous_variable = False
                self._previous_expression_close = False
                if len(self._delimiters) >= 128:
                    return True
                if array_construct:
                    if len(self._frames) >= 128:
                        return True
                    self._frames.append(
                        _ArrayKeyFrame(depth=len(self._delimiters), closing=ord(")"))
                    )
                self._delimiters.append(ord(")"))
                self._call_scopes.append(call_scope)
                self._equals_depth = None
                continue
            self._pending_function_call = False
            self._pending_array_construct = False
            if byte == ord("["):
                if len(self._delimiters) >= 128 or len(self._frames) >= 128:
                    return True
                offset_access = (
                    identifier_variable
                    or self._previous_variable
                    or self._previous_expression_close
                )
                self._frames.append(
                    _ArrayKeyFrame(
                        depth=len(self._delimiters),
                        tracks_keys=not offset_access,
                    )
                )
                self._delimiters.append(ord("]"))
                self._previous_variable = False
                self._previous_expression_close = False
                self._equals_depth = None
                continue
            if byte == ord("{"):
                if len(self._delimiters) >= 128 or len(self._frames) >= 128:
                    return True
                self._frames.append(
                    _ArrayKeyFrame(
                        depth=len(self._delimiters),
                        closing=ord("}"),
                        tracks_keys=False,
                    )
                )
                self._delimiters.append(ord("}"))
                self._equals_depth = None
                continue
            if byte in (ord(")"), ord("]"), ord("}")):
                if self._delimiters and self._delimiters[-1] == byte:
                    if byte == ord(")") and self._call_scopes:
                        call_scope = self._call_scopes[-1]
                        if call_scope is not None:
                            self._pending_call_accessor = call_scope
                    if byte == ord(")") and self._call_scopes:
                        self._call_scopes.pop()
                    if self._frames:
                        frame = self._frames[-1]
                        if frame.depth == len(self._delimiters) - 1 and frame.closing == byte:
                            self._frames.pop()
                            if (
                                frame.tracks_keys
                                and self._frames
                                and self._frames[-1].tracks_keys
                                and frame.dynamic_call
                                and self._frames[-1].key_phase
                            ):
                                self._frames[-1].dynamic_call = True
                    self._delimiters.pop()
                self._previous_variable = False
                self._previous_expression_close = True
                self._equals_depth = None
                continue

            if byte == ord("="):
                self._pending_call_accessor = None
                self._previous_variable = False
                self._previous_expression_close = False
                self._equals_depth = len(self._delimiters)
                continue
            if byte == ord(">") and self._equals_depth == len(self._delimiters):
                if self._frames:
                    frame = self._frames[-1]
                    if (
                        frame.tracks_keys
                        and frame.depth == len(self._delimiters) - 1
                        and frame.key_phase
                    ):
                        if frame.dynamic_call:
                            return True
                        frame.key_phase = False
                        frame.dynamic_call = False
                self._equals_depth = None
                self._previous_variable = False
                self._previous_expression_close = False
                continue
            if byte == ord(",") and self._frames:
                frame = self._frames[-1]
                if frame.tracks_keys and frame.depth == len(self._delimiters) - 1:
                    frame.key_phase = True
                    frame.dynamic_call = False
            self._previous_variable = False
            self._previous_expression_close = False
            self._equals_depth = None
            if overflow:
                self._identifier_overflow = False
        return False

    def _finish_identifier(self) -> None:
        self._identifier.clear()
        self._identifier_overflow = False
        self._identifier_variable = False
        self._variable_prefix_pending = False


class _NamedCredentialArgumentScanner:
    """Find credential names following nonempty PHP ``value:`` arguments."""

    def __init__(self) -> None:
        self._state = "search"
        self._token = bytearray()
        self._name_value = bytearray()
        self._value_nonempty = False
        self._depth = bytearray()
        self._quote: int | None = None
        self._quote_return_state = "search"
        self._escape = False
        self._comment = 0
        self._comment_star = False
        self._slash_pending = False

    def feed(self, chunk: bytes) -> bool:
        for byte in chunk:
            if self._quote is not None:
                if self._state == "name_string" and self._value_nonempty:
                    # The PHP name may be escaped or interpolated; this scanner
                    # only trusts a directly spelled source literal.
                    if byte == ord("\\") or (self._quote == ord('"') and byte == ord("$")):
                        return True
                if self._escape:
                    self._escape = False
                elif byte == ord("\\"):
                    self._escape = True
                elif byte == self._quote:
                    self._quote = None
                    if self._state == "value_string":
                        self._state = "value_after"
                    elif self._state == "name_string":
                        self._state = "name_value_after_literal"
                        self._token.clear()
                        self._name_value.clear()
                elif self._state == "value_string":
                    self._value_nonempty = True
                elif self._state == "value_expr" and self._quote_return_state == "value_expr":
                    self._value_nonempty = True
                elif self._state == "name_string":
                    normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    self._name_value.append(normalized)
                    del self._name_value[:-_DEFINE_SECRET_TAIL_BYTES]
                    if self._value_nonempty and _SECRET_KEY_FRAGMENT_PATTERN.search(
                        self._name_value
                    ):
                        return True
                continue

            if self._comment == 1:
                if byte in (ord("\r"), ord("\n")):
                    self._comment = 0
                else:
                    continue
            elif self._comment == 2:
                if self._comment_star and byte == ord("/"):
                    self._comment = 0
                    self._comment_star = False
                else:
                    self._comment_star = byte == ord("*")
                continue

            if self._slash_pending:
                self._slash_pending = False
                if byte == ord("/"):
                    self._comment = 1
                    continue
                if byte == ord("*"):
                    self._comment = 2
                    self._comment_star = False
                    continue
            if byte == ord("/"):
                self._slash_pending = True
                continue
            if byte == ord("#"):
                self._comment = 1
                continue

            if self._state == "search":
                if byte in _PHP_PROPERTY_BYTES:
                    normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    if len(self._token) < 16:
                        self._token.append(normalized)
                    continue
                if self._token == b"value":
                    self._state = "after_value_word"
                self._token.clear()
                if self._state == "search":
                    continue

            if self._state == "after_value_word":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord(":"):
                    self._state = "value_start"
                    self._value_nonempty = False
                    self._depth.clear()
                    continue
                self._state = "search"
                if byte in _PHP_PROPERTY_BYTES:
                    normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    self._token.append(normalized)
                continue

            if self._state == "value_start":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord("("):
                    if len(self._depth) >= 128:
                        return True
                    self._depth.append(ord(")"))
                    continue
                if byte == ord(","):
                    self._state = "search"
                    continue
                if byte == ord(")") and self._depth and self._depth[-1] == byte:
                    self._depth.pop()
                    continue
                if byte in (ord("'"), ord('"')):
                    self._quote = byte
                    self._escape = False
                    self._state = "value_string"
                    continue
                self._value_nonempty = True
                self._state = "value_expr"

            if self._state == "value_string":
                continue

            if self._state == "value_expr":
                if byte in (ord("'"), ord('"')):
                    self._quote = byte
                    self._escape = False
                    self._quote_return_state = "value_expr"
                    continue
                if byte in (ord("("), ord("["), ord("{")):
                    if len(self._depth) >= 128:
                        return True
                    self._depth.append(
                        {ord("("): ord(")"), ord("["): ord("]"), ord("{"): ord("}")}[byte]
                    )
                    continue
                if byte in (ord(")"), ord("]"), ord("}")) and self._depth:
                    if byte == self._depth[-1]:
                        self._depth.pop()
                    continue
                if byte == ord(",") and not self._depth:
                    self._state = "name_gap"
                    self._token.clear()
                    continue
                if byte == ord(")") and not self._depth:
                    self._state = "search"
                    self._token.clear()
                    self._value_nonempty = False
                    continue
                if byte == ord(";") and not self._depth:
                    self._state = "search"
                    self._token.clear()
                    self._value_nonempty = False
                elif byte in _PHP_PROPERTY_BYTES or byte == ord("$") or byte >= 128:
                    # Computed concatenation fragments can be nonempty even
                    # when no quoted string follows (for example 123 or
                    # chr(102)); retain that fact for the later name argument.
                    self._value_nonempty = True
                continue

            if self._state == "value_after":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord(")") and self._depth and self._depth[-1] == byte:
                    self._depth.pop()
                    continue
                if byte == ord(",") and not self._depth:
                    self._state = "name_gap"
                    self._token.clear()
                    continue
                if byte == ord(")") and not self._depth:
                    self._state = "search"
                    self._token.clear()
                    self._value_nonempty = False
                    continue
                if byte in (ord("'"), ord('"')):
                    self._quote = byte
                    self._escape = False
                    self._state = "value_expr"
                    continue
                self._state = "value_expr"
                # Reprocess this byte as part of an expression.
                if byte in (ord("("), ord("["), ord("{")):
                    self._depth.append(
                        {ord("("): ord(")"), ord("["): ord("]"), ord("{"): ord("}")}[byte]
                    )
                continue

            if self._state == "name_gap":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte in _PHP_PROPERTY_BYTES:
                    normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    self._token.append(normalized)
                    self._state = "name_token"
                    continue
                if byte in (ord("("), ord("'"), ord('"')):
                    self._state = "other_arg"
                    self._depth.clear()
                    self._quote_return_state = "other_arg"
                    if byte == ord("("):
                        self._depth.append(ord(")"))
                    else:
                        self._quote = byte
                        self._escape = False
                    continue
                if byte == ord(")"):
                    self._state = "search"
                    self._token.clear()
                    self._value_nonempty = False
                    continue
                self._state = "other_arg"
                self._depth.clear()
                continue

            if self._state == "name_token":
                if byte in _PHP_PROPERTY_BYTES:
                    if len(self._token) < 16:
                        normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                        self._token.append(normalized)
                    continue
                if byte == ord(","):
                    self._state = "name_gap"
                    self._token.clear()
                    continue
                if byte == ord(")"):
                    self._state = "search"
                    self._token.clear()
                    self._value_nonempty = False
                    continue
                if byte in _WHITESPACE_BYTES:
                    self._state = "name_colon_gap" if self._token == b"name" else "other_colon_gap"
                    continue
                if byte == ord(":"):
                    if self._token == b"name":
                        self._state = "name_value_start"
                        self._name_value.clear()
                        self._depth.clear()
                    else:
                        self._state = "other_arg"
                        self._depth.clear()
                    continue
                if self._token == b"name":
                    self._state = "search"
                    self._token.clear()
                else:
                    self._state = "other_arg"
                    self._depth.clear()
                continue

            if self._state == "name_colon_gap":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord(":"):
                    self._state = "name_value_start"
                    self._name_value.clear()
                    self._depth.clear()
                    continue
                self._state = "search"
                self._token.clear()
                continue

            if self._state == "other_colon_gap":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord(","):
                    self._state = "name_gap"
                    self._token.clear()
                    continue
                if byte == ord(")"):
                    self._state = "search"
                    self._token.clear()
                    self._value_nonempty = False
                    continue
                if byte == ord(":"):
                    self._state = "other_arg"
                    self._depth.clear()
                    continue
                self._state = "other_arg"
                self._depth.clear()

            if self._state == "other_arg":
                if byte in (ord("'"), ord('"')):
                    self._quote = byte
                    self._escape = False
                    self._quote_return_state = "other_arg"
                    continue
                if byte in (ord("("), ord("["), ord("{")):
                    if len(self._depth) >= 128:
                        return True
                    self._depth.append(
                        {ord("("): ord(")"), ord("["): ord("]"), ord("{"): ord("}")}[byte]
                    )
                    continue
                if byte in (ord(")"), ord("]"), ord("}")):
                    if self._depth and self._depth[-1] == byte:
                        self._depth.pop()
                        continue
                    if byte == ord(")") and not self._depth:
                        self._state = "search"
                        self._token.clear()
                        self._value_nonempty = False
                    continue
                if byte == ord(",") and not self._depth:
                    self._state = "name_gap"
                    self._token.clear()
                    continue
                continue

            if self._state == "name_value_after_literal":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord(")") and self._depth and self._depth[-1] == byte:
                    self._depth.pop()
                    continue
                if byte == ord(",") and not self._depth:
                    self._state = "search"
                    self._token.clear()
                    continue
                if byte == ord(")") and not self._depth:
                    self._state = "search"
                    self._token.clear()
                    continue
                if self._value_nonempty:
                    # Concatenation, interpolation, escapes, and other
                    # computed names can spell a credential after the first
                    # visible literal fragment.
                    return True
                self._state = "search"
                self._token.clear()
                continue

            if self._state == "name_value_start":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord("("):
                    if len(self._depth) >= 128:
                        return True
                    self._depth.append(ord(")"))
                    continue
                if byte == ord(")") and self._depth and self._depth[-1] == byte:
                    self._depth.pop()
                    continue
                if byte in (ord("'"), ord('"')):
                    self._quote = byte
                    self._escape = False
                    self._state = "name_string"
                    continue
                if self._value_nonempty:
                    return True
                self._state = "search"
                self._token.clear()
        return False


class _XmlSecretValueScanner:
    """Fail closed on credential-like XML elements and attribute mappings."""

    def __init__(self, *, scan_comments: bool = True) -> None:
        self._scan_comments = scan_comments
        self._comment_scanner: _XmlSecretValueScanner | None = None
        self._state = "text"
        self._tag_name = bytearray()
        self._tag_buffer = bytearray()
        self._tag_name_secret = False
        self._tag_content_secret = False
        self._tag_closing = False
        self._tag_quote: int | None = None
        self._tag_attribute_bytes = 0
        self._active_name = b""
        self._close_expected = b""
        self._close_progress = 0
        self._skip_tail = bytearray()
        self._bang_prefix = bytearray()
        self._declaration_keyword_tail = bytearray()

    def feed(self, chunk: bytes) -> bool:
        for byte in chunk:
            if self._state in {
                "tag_start",
                "tag_name",
                "secret_attributes",
                "secret_self_close",
                "generic_tag",
            } and (byte != ord(">") or self._tag_quote is not None):
                if len(self._tag_buffer) >= 4096:
                    return True
                self._tag_buffer.append(byte)
            if self._state == "text":
                if byte == ord("<"):
                    self._state = "tag_start"
                    self._tag_name.clear()
                    self._tag_buffer.clear()
                    self._tag_name_secret = False
                    self._tag_content_secret = False
                    self._tag_closing = False
                    self._tag_quote = None
                    self._declaration_keyword_tail.clear()
            elif self._state == "tag_start":
                if byte == ord("/"):
                    self._tag_closing = True
                    self._state = "tag_name"
                elif byte == ord("!"):
                    self._state = "declaration_start"
                    self._bang_prefix.clear()
                    self._declaration_keyword_tail.clear()
                elif byte == ord("?"):
                    # Do not let a PHP opening tag hide XML literals later in
                    # the PHP source. Resuming at text also remains safe for
                    # ordinary XML processing instructions.
                    self._state = "text"
                    self._tag_buffer.clear()
                elif byte in _WHITESPACE_BYTES:
                    continue
                elif byte in _PHP_PROPERTY_BYTES or byte in b":." or byte >= 128:
                    if self._append_xml_tag_name(byte):
                        return True
                    self._state = "tag_name"
                else:
                    self._state = "text"
            elif self._state == "tag_name":
                if byte in _PHP_PROPERTY_BYTES or byte in b":." or byte >= 128:
                    if self._append_xml_tag_name(byte):
                        return True
                    continue
                if self._tag_name_secret and not self._tag_closing:
                    self._active_name = bytes(self._tag_name)
                    if byte == ord(">"):
                        if self._finish_xml_open_tag():
                            return True
                        self._state = "secret_value" if self._tag_content_secret else "text"
                    elif byte in _WHITESPACE_BYTES:
                        self._state = "secret_attributes"
                        self._tag_attribute_bytes = 0
                        self._tag_quote = None
                    elif byte == ord("/"):
                        self._state = "secret_self_close"
                    else:
                        self._state = "generic_tag"
                        self._tag_quote = None
                elif byte == ord(">"):
                    if self._finish_xml_open_tag():
                        return True
                    self._state = "secret_value" if self._tag_content_secret else "text"
                else:
                    self._state = "generic_tag"
                    self._tag_quote = byte if byte in (ord("'"), ord('"')) else None
            elif self._state == "secret_attributes":
                self._tag_attribute_bytes += 1
                if self._tag_attribute_bytes > 4096:
                    return True
                if self._tag_quote is not None:
                    if byte == self._tag_quote:
                        self._tag_quote = None
                elif byte in (ord("'"), ord('"')):
                    self._tag_quote = byte
                elif byte == ord(">"):
                    if self._finish_xml_open_tag():
                        return True
                    self._state = "secret_value" if self._tag_content_secret else "text"
                elif byte == ord("/"):
                    self._state = "secret_self_close"
            elif self._state == "secret_self_close":
                if byte == ord(">"):
                    if self._finish_xml_open_tag(self_closing=True):
                        return True
                    self._active_name = b""
                    self._tag_content_secret = False
                    self._state = "text"
                elif byte not in _WHITESPACE_BYTES:
                    return True
            elif self._state == "generic_tag":
                if self._tag_quote is not None:
                    if byte == self._tag_quote:
                        self._tag_quote = None
                elif byte in (ord("'"), ord('"')):
                    self._tag_quote = byte
                elif byte == ord(">"):
                    if self._finish_xml_open_tag():
                        return True
                    self._state = "secret_value" if self._tag_content_secret else "text"
            elif self._state == "secret_value":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte != ord("<"):
                    return True
                self._close_expected = b"</" + self._active_name.lower()
                self._close_progress = 1
                self._state = "secret_close"
            elif self._state == "secret_close":
                if self._close_progress >= len(self._close_expected):
                    if byte in _WHITESPACE_BYTES:
                        self._state = "secret_close_end"
                    elif byte == ord(">"):
                        self._active_name = b""
                        self._state = "text"
                    else:
                        return True
                else:
                    expected = self._close_expected[self._close_progress]
                    actual = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                    if actual != expected:
                        return True
                    self._close_progress += 1
            elif self._state == "secret_close_end":
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte != ord(">"):
                    return True
                self._active_name = b""
                self._state = "text"
            elif self._state == "declaration_start":
                self._bang_prefix.append(byte)
                if bytes(self._bang_prefix) == b"--":
                    if self._scan_comments:
                        # Comments are ordinary backup bytes. Parse their XML
                        # structure with a bounded non-recursive scanner so
                        # credentials cannot be hidden inside comment syntax.
                        self._comment_scanner = _XmlSecretValueScanner(scan_comments=False)
                        self._state = "comment"
                        self._skip_tail.clear()
                    else:
                        # While scanning another comment, treat nested markup
                        # as ordinary text and keep looking for credential tags.
                        self._state = "text"
                elif not b"--".startswith(self._bang_prefix):
                    self._state = "declaration"
                    self._declaration_keyword_tail.extend(self._bang_prefix)
                    del self._declaration_keyword_tail[:-16]
                    declaration_tail = bytes(self._declaration_keyword_tail).lower()
                    if b"doctype" in declaration_tail or b"entity" in declaration_tail:
                        return True
                    if byte == ord(">"):
                        self._state = "text"
                        self._declaration_keyword_tail.clear()
            elif self._state == "comment":
                if self._comment_scanner is not None and self._comment_scanner.feed(bytes((byte,))):
                    return True
                self._skip_tail.append(byte)
                del self._skip_tail[:-3]
                if self._skip_tail.endswith(b"-->"):
                    self._state = "text"
                    self._skip_tail.clear()
                    self._comment_scanner = None
            elif self._state == "declaration":
                self._declaration_keyword_tail.append(byte)
                del self._declaration_keyword_tail[:-16]
                declaration_tail = bytes(self._declaration_keyword_tail).lower()
                if b"doctype" in declaration_tail or b"entity" in declaration_tail:
                    # DTD and entity semantics are outside this bounded XML
                    # recognizer. Refuse them before they can synthesize data.
                    return True
                if byte == ord(">"):
                    self._state = "text"
                    self._declaration_keyword_tail.clear()
            elif self._state == "processing_instruction":
                self._skip_tail.append(byte)
                del self._skip_tail[:-2]
                if self._skip_tail.endswith(b"?>"):
                    self._state = "text"
                    self._skip_tail.clear()
        return False

    def _append_xml_tag_name(self, byte: int) -> bool:
        if len(self._tag_name) >= 256:
            return True
        normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
        self._tag_name.append(normalized)
        self._tag_name_secret |= bool(_SECRET_KEY_FRAGMENT_PATTERN.search(self._tag_name))
        # Tag names have no credential-safe maximum suffix. Refuse to retain
        # or classify any name that exceeds this bounded parsing limit.
        return len(self._tag_name) == 256

    def _finish_xml_open_tag(self, *, self_closing: bool = False) -> bool:
        if self._tag_closing:
            self._tag_content_secret = False
            return False
        raw = bytes(self._tag_buffer)
        if raw.startswith(b"/"):
            return False
        if raw.rstrip().endswith(b"/"):
            self_closing = True
        attributes: list[tuple[bytes, bytes]] = []
        name_end = len(self._tag_name)
        for match in _XML_ATTRIBUTE_PATTERN.finditer(raw[name_end:]):
            name = match.group(1).lower()
            value = match.group(2) if match.group(2) is not None else match.group(3)
            attributes.append((name, value or b""))

        if any(
            _SECRET_KEY_FRAGMENT_PATTERN.search(name) and value.strip()
            for name, value in attributes
        ):
            return True
        secret_named_key = any(
            name in {b"key", b"name"}
            and (b"&" in value or bool(_SECRET_KEY_FRAGMENT_PATTERN.search(value)))
            for name, value in attributes
        )
        if secret_named_key and any(
            name == b"value" and value.strip() for name, value in attributes
        ):
            return True
        if self._tag_name_secret and any(value.strip() for _, value in attributes):
            return True

        self._tag_content_secret = self._tag_name_secret or secret_named_key
        if self._tag_content_secret:
            self._active_name = bytes(self._tag_name)
        elif self_closing:
            self._active_name = b""
        return False


class _SecretContentScanner:
    """Scan bounded chunks, including long PHP ``define`` expressions.

    Assignments and PHP define calls retain constant parser state, including
    across arbitrarily long whitespace. Raw credentials use finite automata.
    """

    def __init__(self) -> None:
        self._credentials = _CredentialValueScanner()
        self._xml_secrets = _XmlSecretValueScanner()
        self._array_key_calls = _PhpArrayKeyCallScanner()
        self._named_arguments = _NamedCredentialArgumentScanner()
        self._computed_keys = _ComputedKeyAssignmentScanner()
        self._php_base64_calls = _PhpBase64DecodeScanner()
        self._source_decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._found = False
        self._assignment_state = 0
        self._assignment_operator = b""
        self._assignment_index_depth = 0
        self._assignment_index_open = ord("[")
        self._assignment_index_close = ord("]")
        self._assignment_index_quote: int | None = None
        self._assignment_index_escape = False
        self._assignment_arrow_possible = False
        self._assignment_php_expression = False
        self._assignment_in_php = False
        self._php_closing = False
        self._assignment_quote: int | None = None
        self._assignment_search_quote: int | None = None
        self._assignment_search_escape = False
        self._assignment_search_comment = 0
        self._assignment_search_comment_star = False
        self._assignment_token = bytearray()
        self._assignment_token_overflow = False
        self._assignment_token_secret = False
        self._assignment_comment = 0
        self._assignment_comment_star = False
        self._php_tag_match = 0
        self._quoted_key_state = 0
        self._quoted_key_parenthesis_depth = 0
        self._quoted_key_operator = b""
        self._quoted_key_quote = 0
        self._quoted_key_token = bytearray()
        self._quoted_key_token_secret = False
        self._quoted_key_index_depth = 0
        self._quoted_key_index_open = ord("[")
        self._quoted_key_index_close = ord("]")
        self._quoted_key_escape = bytearray()
        self._quoted_key_decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._quoted_key_index_quote: int | None = None
        self._quoted_key_index_escape = False
        self._quoted_key_comment = 0
        self._quoted_key_comment_star = False
        self._quoted_key_line_context = False
        self._quoted_key_previous_slash = False
        self._quoted_key_concat_stack = bytearray()
        self._quoted_key_concat_quote: int | None = None
        self._quoted_key_concat_escape = False
        self._quoted_key_concat_equal = False
        self._quoted_key_concat_token = bytearray()
        self._quoted_key_concat_secret = False
        self._quoted_key_concat_unknown = False
        self._literal_detection_tail = bytearray()
        self._literal_detection_php_seen = False

    def feed(self, chunk: bytes) -> bool:
        """Consume one bounded chunk and report whether it contains a secret."""

        if self._found:
            return True
        if self._credentials.feed(chunk):
            self._found = True
            return True
        # Match the shared string helper's Unicode IGNORECASE equivalents.
        # Incremental decoding keeps partial UTF-8 input bounded between chunks.
        source = (
            self._source_decoder.decode(chunk).translate(_UNICODE_CASE_TRANSLATION).encode("utf-8")
        )
        if self._php_base64_calls.feed(source):
            self._found = True
            return True
        if self._xml_secrets.feed(source):
            self._found = True
            return True
        if self._array_key_calls.feed(source):
            self._found = True
            return True
        if self._named_arguments.feed(source):
            self._found = True
            return True
        self._found = (
            self._computed_keys.feed(source)
            or self._scan_assignments(source)
            or self._scan_quoted_keys(source)
            or self._scan_concatenated_secret_values(source)
        )
        return self._found

    def _scan_concatenated_secret_values(self, chunk: bytes) -> bool:
        """Catch credential-bearing literals across PHP concatenation syntax.

        The rolling window is deliberately bounded for streaming scans. The
        main state machines retain unbounded expression context where needed;
        this supplemental pass covers short literal joins, including grouped
        fragments, without trusting PHP quote/comment state from another
        recognizer.
        """

        window = bytes(self._literal_detection_tail) + chunk
        self._literal_detection_php_seen |= b"<?" in window
        if not self._literal_detection_php_seen:
            if b"\\u" in window:
                unicode_escaped = _decode_ascii_unicode_escapes(window)
                if any(
                    pattern.search(unicode_escaped)
                    for pattern in (
                        _SECRET_KEY_VALUE_PATTERN,
                        _SECRET_JSON_VALUE_PATTERN,
                        _SECRET_ARGUMENT_VALUE_PATTERN,
                        _SECRET_NAMED_ARGUMENT_VALUE_PATTERN,
                        _SECRET_ARROW_VALUE_PATTERN,
                        _SECRET_SERIALIZED_VALUE_PATTERN,
                    )
                ):
                    return True
            self._literal_detection_tail = bytearray(window[-_LITERAL_DETECTION_TAIL_BYTES:])
            return False
        joined = _PHP_LITERAL_CONCAT_PATTERN.sub(b"", window)
        # All source detectors allow whitespace only at explicit separators.
        # Keeping one ASCII whitespace byte preserves those matches while
        # preventing pathological regex work on attacker-sized padding.
        joined = _ASCII_WHITESPACE_RUN_PATTERN.sub(b" ", joined)
        self._literal_detection_tail = bytearray(window[-_LITERAL_DETECTION_TAIL_BYTES:])
        if any(
            pattern.search(joined)
            for pattern in (
                _SECRET_KEY_VALUE_PATTERN,
                _SECRET_JSON_VALUE_PATTERN,
                _SECRET_ARGUMENT_VALUE_PATTERN,
                _SECRET_NAMED_ARGUMENT_VALUE_PATTERN,
                _SECRET_ARROW_VALUE_PATTERN,
                _SECRET_SERIALIZED_VALUE_PATTERN,
            )
        ):
            return True
        return self._contains_transformed_secret_value(joined, check_raw=False)

    @staticmethod
    def _contains_transformed_secret_value(content: bytes, *, check_raw: bool = True) -> bool:
        """Check common source encodings without trusting PHP call names."""

        def contains_secret(data: bytes) -> bool:
            return any(
                pattern.search(data)
                for pattern in (
                    _SECRET_KEY_VALUE_PATTERN,
                    _SECRET_JSON_VALUE_PATTERN,
                    _SECRET_ARGUMENT_VALUE_PATTERN,
                    _SECRET_NAMED_ARGUMENT_VALUE_PATTERN,
                    _SECRET_ARROW_VALUE_PATTERN,
                    _SECRET_SERIALIZED_VALUE_PATTERN,
                )
            ) or contains_credential_like(data.decode("utf-8", "replace"))

        # PHP's base64_decode path calls this with already-decoded bytes. Check
        # those bytes as source content too, before trying secondary encodings.
        # The concatenation scanner has already performed this raw check.
        if check_raw and contains_secret(content):
            return True

        if b"\\u" in content:
            unicode_escaped = _decode_ascii_unicode_escapes(content)
            if contains_secret(unicode_escaped):
                return True

        if b"%" in content:
            percent_decoded = re.sub(
                rb"%([0-9a-fA-F]{2})",
                lambda match: bytes((int(match.group(1), 16),)),
                content,
            )
            if contains_secret(percent_decoded):
                return True
        # Reversal and ROT13 preserve punctuation. Skip their full-buffer
        # regex passes when no delimiter or token prefix used by the shared
        # credential vocabulary can exist; this matters for large plain-text
        # gaps that the bounded parser state machines inspect separately.
        if _TRANSFORMED_CREDENTIAL_SYNTAX_PATTERN.search(content):
            if contains_secret(content[::-1]):
                return True
            rot13 = codecs.decode(content.decode("latin-1"), "rot_13").encode("latin-1")
            if contains_secret(rot13):
                return True

        for match in _BASE64_CANDIDATE_PATTERN.finditer(content):
            candidate = match.group()
            if len(candidate) % 4 == 1:
                # PHP's non-strict decoder accepts unpadded base64 values. A
                # length congruent to one cannot be repaired by padding.
                continue
            candidate += b"=" * ((-len(candidate)) % 4)
            try:
                decoded = base64.b64decode(candidate, validate=True)
            except (ValueError, binascii.Error):
                continue
            if contains_secret(decoded):
                return True
        for match in _HEX_CANDIDATE_PATTERN.finditer(content):
            try:
                decoded = bytes.fromhex(match.group().decode("ascii"))
            except ValueError:
                continue
            if contains_secret(decoded):
                return True
        return False

    def _scan_assignments(self, chunk: bytes) -> bool:
        index = 0
        while index < len(chunk):
            byte = chunk[index]
            self._advance_php_tag(byte)
            if self._assignment_state == 0:
                self._advance_assignment_search_comment(byte)
                if self._assignment_search_quote is not None:
                    if byte in (ord("\r"), ord("\n")) and not self._assignment_token_may_be_key():
                        self._assignment_search_quote = None
                        self._assignment_search_escape = False
                        self._assignment_token.clear()
                        self._assignment_token_overflow = False
                        self._assignment_token_secret = False
                        index += 1
                        continue
                    if self._assignment_search_escape:
                        self._assignment_search_escape = False
                        self._assignment_token_overflow = True
                    elif byte == ord("\\"):
                        self._assignment_search_escape = True
                    elif byte == self._assignment_search_quote:
                        self._assignment_search_quote = None
                        self._finish_assignment_token(quoted=True)
                    else:
                        self._append_assignment_token(byte, quoted=True)
                    index += 1
                    continue
                if byte in _IDENTIFIER_BYTES or byte == ord("$"):
                    self._append_assignment_token(byte, quoted=False)
                    index += 1
                    continue
                # Hyphens are allowed in configuration identifiers, so an
                # adjacent PHP arrow has consumed its '-' into the token.
                if byte == ord(">") and self._assignment_token.endswith(b"-"):
                    self._assignment_token.pop()
                    self._finish_assignment_token(quoted=False)
                    if self._assignment_state == 1:
                        self._assignment_state = 8
                        index += 1
                        continue
                self._finish_assignment_token(quoted=False)
                if self._assignment_state == 0:
                    if self._assignment_search_comment == 0 and byte in (ord("'"), ord('"')):
                        self._assignment_search_quote = byte
                    index += 1
                    continue
            if self._assignment_state == 4:
                # Whitespace inside a quoted secret value is content, not a
                # parser gap. A truly empty literal still needs a safe tail.
                if byte != self._assignment_quote:
                    return True
                self._assignment_state = 5
                self._assignment_quote = None
                index += 1
                continue
            if self._assignment_state == 6:
                if byte != ord(">"):
                    return True
                self._assignment_state = 0
                self._assignment_in_php = False
                index += 1
                continue
            if self._assignment_state == 2:
                operator = self._assignment_operator + bytes((byte,))
                if operator in (b"->", b"?->"):
                    self._assignment_state = 8
                    self._assignment_operator = b""
                elif operator in _PHP_COMPOUND_ASSIGNMENTS:
                    self._assignment_state = 3
                    self._assignment_arrow_possible = False
                    self._assignment_operator = b""
                elif operator in _PHP_ASSIGNMENT_PREFIXES or operator == b"?-":
                    self._assignment_operator = operator
                else:
                    self._assignment_state = 0
                    self._assignment_operator = b""
                    continue
                index += 1
                continue
            if self._assignment_comment:
                if self._assignment_comment == 1:
                    if byte == ord("*"):
                        self._assignment_comment = 3
                    elif byte == ord("/"):
                        self._assignment_comment = 2
                    elif byte == ord("=") and self._assignment_state == 1:
                        # The same slash lookahead distinguishes /= from PHP
                        # comments without losing a pending credential key.
                        self._assignment_comment = 0
                        self._assignment_state = 3
                        self._assignment_arrow_possible = False
                    else:
                        if self._assignment_state in (3, 5):
                            return True
                        if self._assignment_state not in (7, 8):
                            self._assignment_state = 0
                        self._assignment_comment = 0
                        continue
                elif self._assignment_comment == 2:
                    if byte in (ord("\r"), ord("\n")):
                        self._assignment_comment = 0
                elif self._assignment_comment_star and byte == ord("/"):
                    self._assignment_comment = 0
                    self._assignment_comment_star = False
                else:
                    self._assignment_comment_star = byte == ord("*")
                index += 1
                continue
            if self._assignment_state == 8:
                if byte in _WHITESPACE_BYTES:
                    index += 1
                    continue
                if byte == ord("{"):
                    self._assignment_state = 7
                    self._assignment_index_depth = 1
                    self._assignment_index_open = ord("{")
                    self._assignment_index_close = ord("}")
                    self._assignment_index_quote = None
                    self._assignment_index_escape = False
                elif byte in _PHP_PROPERTY_BYTES or byte == ord("$") or byte >= 128:
                    self._assignment_state = 9
                elif byte == ord("/"):
                    self._assignment_comment = 1
                elif byte == ord("#"):
                    self._assignment_comment = 2
                else:
                    self._assignment_state = 0
                    continue
                index += 1
                continue
            if self._assignment_state == 9:
                if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                    index += 1
                    continue
                self._assignment_state = 1
                continue
            if self._assignment_state == 7:
                if self._assignment_index_quote is not None:
                    if self._assignment_index_escape:
                        self._assignment_index_escape = False
                    elif byte == ord("\\"):
                        self._assignment_index_escape = True
                    elif byte == self._assignment_index_quote:
                        self._assignment_index_quote = None
                elif byte in (ord("'"), ord('"')):
                    self._assignment_index_quote = byte
                elif byte == ord("/"):
                    self._assignment_comment = 1
                elif byte == ord("#"):
                    self._assignment_comment = 2
                elif byte == self._assignment_index_open:
                    if self._assignment_index_depth == 128:
                        return True
                    self._assignment_index_depth += 1
                elif byte == self._assignment_index_close:
                    self._assignment_index_depth -= 1
                    if self._assignment_index_depth == 0:
                        self._assignment_state = 1
                index += 1
                continue
            if byte in _WHITESPACE_BYTES:
                if (
                    self._assignment_state == 5
                    and not self._assignment_php_expression
                    and byte in (ord("\r"), ord("\n"))
                ):
                    self._assignment_state = 0
                if self._assignment_search_comment == 2 and byte in (ord("\r"), ord("\n")):
                    self._assignment_search_comment = 0
                index += 1
                continue
            if self._assignment_state == 1 and byte == ord("/"):
                if self._assignment_search_comment in (2, 3):
                    self._assignment_state = 0
                    continue
                self._assignment_comment = 1
                index += 1
                continue
            if self._assignment_state == 1 and byte == ord("#"):
                if self._assignment_search_comment in (2, 3):
                    self._assignment_state = 0
                    continue
                self._assignment_comment = 2
                index += 1
                continue
            if self._assignment_state in (3, 5) and byte == ord("/"):
                self._assignment_comment = 1
                index += 1
                continue
            if self._assignment_state in (3, 5) and byte == ord("#"):
                self._assignment_comment = 2
                index += 1
                continue
            if self._assignment_state == 5:
                if byte == ord("?"):
                    self._assignment_state = 6
                elif byte in b";,)}]":
                    self._assignment_state = 0
                else:
                    return True
            elif self._assignment_state == 1 and byte == ord("}"):
                # A secret-named dynamic variable/property can be braced.
                pass
            elif self._assignment_state == 1 and byte == ord("["):
                self._assignment_state = 7
                self._assignment_index_depth = 1
                self._assignment_index_open = ord("[")
                self._assignment_index_close = ord("]")
                self._assignment_index_quote = None
                self._assignment_index_escape = False
            elif self._assignment_state == 1 and byte in _PHP_ASSIGNMENT_STARTS:
                self._assignment_state = 2
                self._assignment_operator = bytes((byte,))
            elif self._assignment_state == 1 and byte in (ord(":"), ord("=")):
                self._assignment_state = 3
                self._assignment_arrow_possible = byte == ord("=")
            elif (
                self._assignment_state == 3 and byte == ord(">") and self._assignment_arrow_possible
            ):
                self._assignment_arrow_possible = False
                self._assignment_php_expression = True
            elif self._assignment_state == 3 and byte in (ord("'"), ord('"')):
                self._assignment_state = 4
                self._assignment_quote = byte
                self._assignment_arrow_possible = False
            elif self._assignment_state == 3 and byte not in _VALUE_TERMINATORS:
                return True
            else:
                self._assignment_state = 0
                self._assignment_arrow_possible = False
                self._assignment_quote = None
                continue
            index += 1
        return False

    def _advance_php_tag(self, byte: int) -> None:
        """Begin a fresh PHP expression after an HTML text apostrophe."""

        # Tag-shaped bytes in a pending key or value (including comments) must
        # never clear the expression before its safe terminator. State 6
        # handles a real closing tag after an empty literal itself.
        if self._assignment_state in (1, 2, 3, 4, 5, 6, 7, 8, 9):
            self._php_tag_match = 0
            self._php_closing = False
            return
        marker = b"<?"
        if self._php_closing and byte == ord(">"):
            self._assignment_in_php = False
        self._php_closing = byte == ord("?")
        if byte == marker[self._php_tag_match]:
            self._php_tag_match += 1
            if self._php_tag_match == len(marker):
                self._php_tag_match = 0
                self._assignment_state = 0
                self._assignment_in_php = True
                self._assignment_search_quote = None
                self._assignment_search_escape = False
                self._assignment_search_comment = 0
                self._assignment_token.clear()
                self._assignment_token_overflow = False
                self._assignment_token_secret = False
        else:
            self._php_tag_match = 1 if byte == marker[0] else 0

    def _scan_quoted_keys(self, chunk: bytes) -> bool:
        """Catch quoted credential keys even inside comments and long gaps."""

        for byte in chunk:
            was_line_context = self._quoted_key_line_context
            if byte in (ord("\r"), ord("\n")):
                self._quoted_key_line_context = False
                self._quoted_key_previous_slash = False
            elif self._quoted_key_state == 0 and self._quoted_key_comment == 0:
                if self._quoted_key_previous_slash and byte == ord("/"):
                    self._quoted_key_line_context = True
                self._quoted_key_previous_slash = byte == ord("/")
            if self._quoted_key_comment == 1:
                self._quoted_key_comment = 0
                if byte == ord("*"):
                    self._quoted_key_comment = 3
                    continue
                if byte == ord("/"):
                    self._quoted_key_comment = 2
                    continue
                if byte == ord("=") and self._quoted_key_state in (2, 6):
                    self._quoted_key_state = 3
                    continue
                if self._quoted_key_state in (3, 5):
                    return True
                if self._quoted_key_state not in (7, 10, 15, 17):
                    self._quoted_key_state = 0
            elif self._quoted_key_comment == 2:
                if byte in (ord("\r"), ord("\n")):
                    self._quoted_key_comment = 0
                continue
            elif self._quoted_key_comment == 3:
                if was_line_context and byte in (ord("\r"), ord("\n")):
                    self._quoted_key_comment = 0
                    self._quoted_key_comment_star = False
                    if self._quoted_key_state not in (15, 17):
                        self._quoted_key_state = 0
                    continue
                if self._quoted_key_comment_star and byte == ord("/"):
                    self._quoted_key_comment = 0
                    self._quoted_key_comment_star = False
                else:
                    self._quoted_key_comment_star = byte == ord("*")
                continue
            if self._quoted_key_state == 12:
                if self._quoted_key_concat_quote is not None:
                    if self._quoted_key_concat_escape:
                        self._quoted_key_concat_escape = False
                    elif byte == ord("\\"):
                        self._quoted_key_concat_unknown = True
                        self._quoted_key_concat_escape = True
                    elif byte == self._quoted_key_concat_quote:
                        self._quoted_key_concat_quote = None
                    elif byte == ord("$") and self._quoted_key_concat_quote == ord('"'):
                        self._quoted_key_concat_unknown = True
                    else:
                        normalized = byte + 0x20 if ord("A") <= byte <= ord("Z") else byte
                        self._quoted_key_concat_token.append(normalized)
                        del self._quoted_key_concat_token[:-_DEFINE_SECRET_TAIL_BYTES]
                        # These patterns can only become newly true when a
                        # non-whitespace byte arrives; retain whitespace for
                        # cross-chunk matching without rescanning it repeatedly.
                        if byte not in _WHITESPACE_BYTES:
                            self._quoted_key_concat_secret |= bool(
                                _SECRET_KEY_FRAGMENT_PATTERN.search(self._quoted_key_concat_token)
                            )
                            if _SECRET_KEY_VALUE_PATTERN.search(
                                self._quoted_key_concat_token
                            ) or _SECRET_JSON_VALUE_PATTERN.search(self._quoted_key_concat_token):
                                return True
                    continue
                if self._quoted_key_concat_equal:
                    self._quoted_key_concat_equal = False
                    if byte == ord(">"):
                        if self._quoted_key_concat_secret or self._quoted_key_concat_unknown:
                            return True
                        self._quoted_key_state = 0
                        continue
                if byte in (ord("'"), ord('"'), ord("`")):
                    self._quoted_key_concat_quote = byte
                    self._quoted_key_concat_unknown |= byte == ord("`")
                    continue
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord("/"):
                    self._quoted_key_comment = 1
                    continue
                if byte == ord("#"):
                    # Hash comments and PHP attributes share a prefix; refuse
                    # this already-sensitive computed key expression rather
                    # than let either spelling hide its terminating arrow.
                    return True
                if byte in (ord("("), ord("["), ord("{")):
                    if len(self._quoted_key_concat_stack) == 128:
                        return True
                    self._quoted_key_concat_unknown |= byte != ord("(")
                    self._quoted_key_concat_stack.append(
                        {ord("("): ord(")"), ord("["): ord("]"), ord("{"): ord("}")}[byte]
                    )
                    continue
                if byte in (ord(")"), ord("]"), ord("}")):
                    if self._quoted_key_concat_stack:
                        if byte == self._quoted_key_concat_stack[-1]:
                            self._quoted_key_concat_stack.pop()
                        continue
                    if byte == ord(")"):
                        # Parentheses may group an otherwise static key
                        # concatenation: ``('pass' . 'word') => value``.
                        continue
                    self._quoted_key_state = 0
                    continue
                if not self._quoted_key_concat_stack and byte == ord(","):
                    self._quoted_key_state = 15 if self._quoted_key_concat_secret else 0
                    continue
                if not self._quoted_key_concat_stack and byte == ord(";"):
                    self._quoted_key_state = 0
                    continue
                if byte == ord("=") and not self._quoted_key_concat_stack:
                    self._quoted_key_concat_equal = True
                elif byte not in b".+0123456789" and byte not in _WHITESPACE_BYTES:
                    self._quoted_key_concat_unknown = True
                continue
            if self._quoted_key_state == 0:
                if byte in (ord("'"), ord('"')):
                    self._quoted_key_quote = byte
                    self._quoted_key_token.clear()
                    self._quoted_key_escape.clear()
                    self._quoted_key_decoder.reset()
                    self._quoted_key_token_secret = False
                    self._quoted_key_state = 1
            elif self._quoted_key_state == 1:
                decoded, consumed = self._decode_key_escape(byte)
                self._append_quoted_key_token(decoded)
                if any(value not in _WHITESPACE_BYTES for value in decoded) and (
                    _SECRET_KEY_VALUE_PATTERN.search(self._quoted_key_token)
                ):
                    return True
                if consumed:
                    continue
                if byte in (ord("'"), ord('"')):
                    if self._quoted_key_token_secret or _DEFINE_SECRET_IDENTIFIER_PATTERN.fullmatch(
                        self._quoted_key_token
                    ):
                        self._quoted_key_state = 2
                    elif byte == self._quoted_key_quote:
                        self._quoted_key_state = 14
                    else:
                        # Quoted examples inside comments must not conceal a
                        # second key quoting convention.
                        self._quoted_key_quote = byte
                        self._quoted_key_token.clear()
                        self._quoted_key_escape.clear()
                        self._quoted_key_decoder.reset()
                        self._quoted_key_token_secret = False
                else:
                    # Shared redaction searches anywhere in arbitrary JSON key
                    # text. A rolling tail and sticky classification prevent
                    # punctuation and long compound keys from hiding secrets.
                    self._append_quoted_key_token(bytes((byte,)))
                    if byte not in _WHITESPACE_BYTES and _SECRET_KEY_VALUE_PATTERN.search(
                        self._quoted_key_token
                    ):
                        return True
            elif self._quoted_key_state == 14:
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord(")"):
                    # Keep grouped string literals eligible for a later
                    # concatenation operator.
                    continue
                if byte == ord(",") and self._quoted_key_token_secret:
                    self._quoted_key_state = 15
                    continue
                if byte == ord("."):
                    self._quoted_key_concat_stack.clear()
                    self._quoted_key_concat_quote = None
                    self._quoted_key_concat_escape = False
                    self._quoted_key_concat_equal = False
                    self._quoted_key_concat_token = self._quoted_key_token.copy()
                    self._quoted_key_concat_secret = self._quoted_key_token_secret or bool(
                        _DEFINE_SECRET_IDENTIFIER_PATTERN.fullmatch(self._quoted_key_token)
                    )
                    self._quoted_key_concat_unknown = False
                    self._quoted_key_state = 12
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                elif byte in (ord("'"), ord('"')):
                    self._quoted_key_quote = byte
                    self._quoted_key_token.clear()
                    self._quoted_key_escape.clear()
                    self._quoted_key_decoder.reset()
                    self._quoted_key_token_secret = False
                    self._quoted_key_state = 1
                else:
                    self._quoted_key_state = 0
            elif self._quoted_key_state == 15:
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte in (ord("'"), ord('"')):
                    self._quoted_key_quote = byte
                    self._quoted_key_state = 16
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                elif byte in b");]}":
                    self._quoted_key_state = 0
                else:
                    return True
            elif self._quoted_key_state == 16:
                if byte == self._quoted_key_quote:
                    self._quoted_key_state = 0
                elif byte not in _WHITESPACE_BYTES:
                    return True
            elif self._quoted_key_state == 17:
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord(")"):
                    if self._quoted_key_parenthesis_depth == 128:
                        return True
                    self._quoted_key_parenthesis_depth += 1
                elif byte == ord(","):
                    self._quoted_key_state = 15
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                elif byte == ord("."):
                    self._quoted_key_concat_stack.clear()
                    self._quoted_key_concat_quote = None
                    self._quoted_key_concat_escape = False
                    self._quoted_key_concat_equal = False
                    self._quoted_key_concat_token = self._quoted_key_token.copy()
                    self._quoted_key_concat_secret = self._quoted_key_token_secret or bool(
                        _DEFINE_SECRET_IDENTIFIER_PATTERN.fullmatch(self._quoted_key_token)
                    )
                    self._quoted_key_concat_unknown = False
                    self._quoted_key_state = 12
                elif byte == ord("'") or byte == ord('"'):
                    self._quoted_key_state = 0
                    self._quoted_key_quote = byte
                    self._quoted_key_token.clear()
                    self._quoted_key_escape.clear()
                    self._quoted_key_decoder.reset()
                    self._quoted_key_token_secret = False
                    self._quoted_key_state = 1
                else:
                    self._quoted_key_state = 0
            elif self._quoted_key_state in (2, 6):
                if byte in _WHITESPACE_BYTES:
                    continue
                elif byte == ord(")") and self._quoted_key_state == 2:
                    self._quoted_key_parenthesis_depth = 1
                    self._quoted_key_state = 17
                    continue
                elif byte == ord(",") and self._quoted_key_state == 2:
                    # Setter calls may pass the credential name and value as
                    # separate arguments across an arbitrarily long gap.
                    self._quoted_key_state = 15
                    continue
                elif byte == ord(".") and self._quoted_key_state == 2:
                    # A credential fragment can be assembled from adjacent
                    # PHP string literals (for example, "pass" . "word").
                    # Keep a bounded expression context until its array-key
                    # arrow; values and unrelated expressions reset safely.
                    self._quoted_key_concat_stack.clear()
                    self._quoted_key_concat_quote = None
                    self._quoted_key_concat_escape = False
                    self._quoted_key_concat_equal = False
                    self._quoted_key_concat_token = self._quoted_key_token.copy()
                    self._quoted_key_concat_secret = self._quoted_key_token_secret or bool(
                        _DEFINE_SECRET_IDENTIFIER_PATTERN.fullmatch(self._quoted_key_token)
                    )
                    self._quoted_key_concat_unknown = False
                    self._quoted_key_state = 12
                    continue
                if byte in (ord("]"), ord("}")):
                    # Retain array keys, braced properties and variable-variable
                    # names through their closing delimiters.
                    self._quoted_key_state = 6
                elif byte == ord("[") and self._quoted_key_state == 6:
                    self._quoted_key_state = 7
                    self._quoted_key_index_depth = 1
                    self._quoted_key_index_open = ord("[")
                    self._quoted_key_index_close = ord("]")
                    self._quoted_key_index_quote = None
                    self._quoted_key_index_escape = False
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte in _PHP_ASSIGNMENT_STARTS:
                    self._quoted_key_state = 8
                    self._quoted_key_operator = bytes((byte,))
                elif byte in (ord(":"), ord("=")):
                    self._quoted_key_state = 3
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                else:
                    self._quoted_key_state = 0
                    if byte in (ord("'"), ord('"')):
                        self._quoted_key_quote = byte
                        self._quoted_key_token.clear()
                        self._quoted_key_escape.clear()
                        self._quoted_key_decoder.reset()
                        self._quoted_key_token_secret = False
                        self._quoted_key_state = 1
            elif self._quoted_key_state == 8:
                operator = self._quoted_key_operator + bytes((byte,))
                if operator in (b"->", b"?->"):
                    self._quoted_key_state = 10
                    self._quoted_key_operator = b""
                elif operator in _PHP_COMPOUND_ASSIGNMENTS:
                    self._quoted_key_state = 3
                    self._quoted_key_operator = b""
                elif operator in _PHP_ASSIGNMENT_PREFIXES or operator == b"?-":
                    self._quoted_key_operator = operator
                else:
                    self._quoted_key_state = 0
                    self._quoted_key_operator = b""
                    if byte in (ord("'"), ord('"')):
                        self._quoted_key_quote = byte
                        self._quoted_key_token.clear()
                        self._quoted_key_escape.clear()
                        self._quoted_key_decoder.reset()
                        self._quoted_key_token_secret = False
                        self._quoted_key_state = 1
            elif self._quoted_key_state == 10:
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord("{"):
                    self._quoted_key_state = 7
                    self._quoted_key_index_depth = 1
                    self._quoted_key_index_open = ord("{")
                    self._quoted_key_index_close = ord("}")
                    self._quoted_key_index_quote = None
                    self._quoted_key_index_escape = False
                elif byte in _PHP_PROPERTY_BYTES or byte == ord("$") or byte >= 128:
                    self._quoted_key_state = 11
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                else:
                    self._quoted_key_state = 0
            elif self._quoted_key_state == 11:
                if byte in _PHP_PROPERTY_BYTES or byte >= 128:
                    continue
                # Process the delimiter as a suffix of the same secret parent.
                self._quoted_key_state = 6
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord("["):
                    self._quoted_key_state = 7
                    self._quoted_key_index_depth = 1
                    self._quoted_key_index_open = ord("[")
                    self._quoted_key_index_close = ord("]")
                    self._quoted_key_index_quote = None
                    self._quoted_key_index_escape = False
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                elif byte in _PHP_ASSIGNMENT_STARTS:
                    self._quoted_key_state = 8
                    self._quoted_key_operator = bytes((byte,))
                elif byte == ord("="):
                    self._quoted_key_state = 3
                else:
                    self._quoted_key_state = 0
            elif self._quoted_key_state == 7:
                # Secret parents retain classification through subsequent PHP
                # indexes, including dynamic and nested index expressions.
                if self._quoted_key_index_quote is not None:
                    if self._quoted_key_index_escape:
                        self._quoted_key_index_escape = False
                    elif byte == ord("\\"):
                        self._quoted_key_index_escape = True
                    elif byte == self._quoted_key_index_quote:
                        self._quoted_key_index_quote = None
                elif byte in (ord("'"), ord('"')):
                    self._quoted_key_index_quote = byte
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                elif byte == self._quoted_key_index_open:
                    if self._quoted_key_index_depth == 128:
                        return True
                    self._quoted_key_index_depth += 1
                elif byte == self._quoted_key_index_close:
                    self._quoted_key_index_depth -= 1
                    if self._quoted_key_index_depth == 0:
                        self._quoted_key_state = 6
            elif self._quoted_key_state == 3:
                if byte in _WHITESPACE_BYTES or byte == ord(">"):
                    continue
                if byte in (ord("'"), ord('"')):
                    self._quoted_key_quote = byte
                    self._quoted_key_state = 4
                elif byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                elif byte in _VALUE_TERMINATORS:
                    self._quoted_key_state = 0
                else:
                    return True
            elif self._quoted_key_state == 4:
                if byte == self._quoted_key_quote:
                    self._quoted_key_state = 5
                else:
                    return True
            else:
                if byte in _WHITESPACE_BYTES:
                    continue
                if byte == ord("/"):
                    self._quoted_key_comment = 1
                elif byte == ord("#"):
                    self._quoted_key_comment = 2
                elif byte in b";,)}]":
                    self._quoted_key_state = 0
                else:
                    return True
        return False

    def _append_quoted_key_token(self, payload: bytes) -> None:
        if not payload:
            return
        # Hex/octal escapes can also assemble UTF-8 across separate escapes.
        # Normalize those with the same bounded decoder/case equivalents as
        # literal source text, before applying the shared key vocabulary.
        normalized = (
            self._quoted_key_decoder.decode(payload)
            .translate(_UNICODE_CASE_TRANSLATION)
            .encode("utf-8")
        )
        self._quoted_key_token.extend(normalized)
        del self._quoted_key_token[:-_DEFINE_SECRET_TAIL_BYTES]
        if any(byte not in _WHITESPACE_BYTES for byte in normalized):
            self._quoted_key_token_secret |= bool(
                _SECRET_KEY_FRAGMENT_PATTERN.search(self._quoted_key_token)
            )

    def _decode_key_escape(self, byte: int) -> tuple[bytes, bool]:
        """Incrementally decode PHP literal-key escapes without retaining keys.

        A false second result means the current byte still needs normal quote
        parsing after a shorter numeric escape has been emitted.
        """
        pending = self._quoted_key_escape
        if not pending:
            if byte == ord("\\"):
                pending.append(byte)
                return b"", True
            return b"", False
        if len(pending) == 1:
            if self._quoted_key_quote == ord("'"):
                pending.clear()
                return (bytes((byte,)) if byte in b"\\'" else b"\\" + bytes((byte,))), True
            if byte in b"xXu" or byte in b"01234567":
                pending.append(byte)
                return b"", True
            pending.clear()
            escapes = {
                ord("n"): b"\n",
                ord("r"): b"\r",
                ord("t"): b"\t",
                ord("v"): b"\v",
                ord("e"): b"\x1b",
                ord("f"): b"\f",
            }
            return escapes.get(
                byte, bytes((byte,)) if byte in b'\\$"' else b"\\" + bytes((byte,))
            ), True
        if pending[1] in b"01234567":
            if byte in b"01234567" and len(pending) < 4:
                pending.append(byte)
                if len(pending) < 4:
                    return b"", True
                output = bytes((int(pending[1:], 8) & 255,))
                pending.clear()
                return output, True
            output = bytes((int(pending[1:], 8) & 255,))
            pending.clear()
            return output, False
        if pending[1] in b"xX":
            if byte in b"0123456789abcdefABCDEF" and len(pending) < 4:
                pending.append(byte)
                if len(pending) < 4:
                    return b"", True
                output = bytes((int(pending[2:], 16),))
                pending.clear()
                return output, True
            output = bytes((int(pending[2:], 16),)) if len(pending) > 2 else bytes(pending)
            pending.clear()
            return output, False
        if pending[1] == ord("u") and len(pending) == 2 and byte == ord("{"):
            pending.append(byte)
            return b"", True
        if pending[1] == ord("u") and (len(pending) == 2 or pending[2] != ord("{")):
            if byte in b"0123456789abcdefABCDEF" and len(pending) < 6:
                pending.append(byte)
                if len(pending) < 6:
                    return b"", True
                try:
                    output = chr(int(pending[2:], 16)).encode("utf-8")
                except (ValueError, UnicodeError):
                    output = bytes(pending)
                pending.clear()
                return output, True
            output = bytes(pending)
            pending.clear()
            return output, False
        if len(pending) >= 3 and pending[2] == ord("{"):
            if byte in b"0123456789abcdefABCDEF" and len(pending) < 9:
                pending.append(byte)
                return b"", True
            if byte == ord("}") and len(pending) > 3:
                try:
                    output = (
                        chr(int(pending[3:], 16))
                        .translate(_UNICODE_CASE_TRANSLATION)
                        .encode("utf-8")
                    )
                except (ValueError, UnicodeError):
                    output = bytes(pending) + b"}"
                pending.clear()
                return output, True
        output = bytes(pending)
        pending.clear()
        return output, False

    def _assignment_token_may_be_key(self) -> bool:
        token = bytes(self._assignment_token).strip()
        return not self._assignment_token_overflow and (
            self._assignment_token_secret
            or bool(_DEFINE_SECRET_IDENTIFIER_PATTERN.fullmatch(token))
        )

    def _advance_assignment_search_comment(self, byte: int) -> None:
        """Keep comment quotes from suppressing subsequent real assignments."""

        if self._assignment_search_quote is not None:
            return
        if self._assignment_search_comment == 2:
            if byte in (ord("\r"), ord("\n")):
                self._assignment_search_comment = 0
            return
        if self._assignment_search_comment == 3:
            if self._assignment_search_comment_star and byte == ord("/"):
                self._assignment_search_comment = 0
                self._assignment_search_comment_star = False
            else:
                self._assignment_search_comment_star = byte == ord("*")
            return
        if self._assignment_search_comment == 1:
            self._assignment_search_comment = 0
            if byte == ord("/"):
                self._assignment_search_comment = 2
                return
            if byte == ord("*"):
                self._assignment_search_comment = 3
                return
        if byte == ord("/"):
            self._assignment_search_comment = 1
        elif byte == ord("#"):
            self._assignment_search_comment = 2

    def _append_assignment_token(self, byte: int, *, quoted: bool) -> None:
        if quoted and byte in _WHITESPACE_BYTES and not self._assignment_token:
            return
        self._assignment_token.append(byte)
        del self._assignment_token[:-_DEFINE_SECRET_TAIL_BYTES]
        if byte not in _WHITESPACE_BYTES:
            self._assignment_token_secret |= bool(
                _SECRET_KEY_FRAGMENT_PATTERN.search(self._assignment_token)
            )

    def _finish_assignment_token(self, *, quoted: bool) -> None:
        token = bytes(self._assignment_token).strip() if quoted else bytes(self._assignment_token)
        php_expression = token.startswith(b"$") or self._assignment_in_php
        if token.startswith(b"$"):
            token = token[1:]
        if not self._assignment_token_overflow and (
            self._assignment_token_secret or _DEFINE_SECRET_IDENTIFIER_PATTERN.fullmatch(token)
        ):
            self._assignment_state = 1
            self._assignment_php_expression = php_expression
        self._assignment_token.clear()
        self._assignment_token_overflow = False
        self._assignment_token_secret = False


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

    def __post_init__(self) -> None:
        _validate_relative_path(self.relative_path)
        if not isinstance(self.entry_type, FilesystemEntryType):
            object.__setattr__(self, "entry_type", FilesystemEntryType(self.entry_type))
        if not isinstance(self.classification, FilesystemEntryClass):
            object.__setattr__(self, "classification", FilesystemEntryClass(self.classification))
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
            "relative_path": self.relative_path,
            "entry_type": self.entry_type.value,
            "classification": self.classification.value,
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
            "symlink_target": self.symlink_target,
        }


@dataclass(frozen=True, slots=True)
class FilesystemCapture:
    """Metadata-only capture result with a deterministic manifest digest."""

    root: str
    root_device: int
    root_inode: int
    entries: tuple[FilesystemEntry, ...]
    included_bytes: int
    manifest_digest: str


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
    ) -> None:
        if not isinstance(revision, CapturedApplicationRevision):
            raise FilesystemSourceError("captured application revision is required")
        if revision.evidence_class is not EvidenceClass.REAL_TARGET:
            raise FilesystemSourceError("live filesystem revision is required")
        self._initialize(revision, limits=limits)

    @classmethod
    def for_fixture(
        cls,
        revision: CapturedApplicationRevision,
        *,
        limits: FilesystemSourceLimits | None = None,
    ) -> LinuxFilesystemBackupSource:
        """Build an explicitly fixture-scoped source for repository tests only."""

        if not isinstance(revision, CapturedApplicationRevision):
            raise FilesystemSourceError("captured application revision is required")
        if revision.evidence_class is EvidenceClass.REAL_TARGET:
            raise FilesystemSourceError("fixture source cannot carry real-target evidence")
        instance = cls.__new__(cls)
        instance._initialize(revision, limits=limits)
        return instance

    def _initialize(
        self,
        revision: CapturedApplicationRevision,
        *,
        limits: FilesystemSourceLimits | None,
    ) -> None:
        if revision.source_type != "direct-filesystem":
            raise FilesystemSourceError("filesystem source requires a direct-filesystem revision")
        if revision.snapshot_semantics != "observed-tree-merkle-race-checked":
            raise FilesystemSourceError("filesystem revision is not race-checked")
        if revision._source_root_identity is None:
            raise FilesystemSourceError("filesystem revision lacks root identity")
        self.revision = revision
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
            )
        if os.name == "posix" and metadata.st_nlink > 1:
            classification = FilesystemEntryClass.HARDLINK_DENIED
        elif _is_secret_path(relative_path) or self._baseline_excludes_secret(relative_path):
            classification = FilesystemEntryClass.SECRET_EXCLUDED
        elif _is_config_path(relative_path):
            classification = FilesystemEntryClass.CONFIG_METADATA_ONLY
        elif metadata.st_size > self.limits.max_file_bytes:
            classification = FilesystemEntryClass.OVERSIZED_DENIED
        else:
            classification = FilesystemEntryClass.SAFE_FILE
        return _entry_from_stat(
            relative_path,
            metadata,
            entry_type=FilesystemEntryType.FILE,
            classification=classification,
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
            or _is_config_path(entry.relative_path)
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
            budget.account(len(chunk))
            total += len(chunk)
            if total > self.limits.max_file_bytes:
                raise FilesystemSourceError("filesystem file exceeds size limit")
            digest.update(chunk)
            contains_secret = scanner.feed(chunk) or contains_secret
            if consume is not None:
                consume(chunk)
        _validate_file_identity(entry, os.fstat(descriptor))
        self._check_root_identity()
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
                    yield block[start : start + self.limits.chunk_bytes]
            if remaining or os.read(descriptor, 1):
                raise FilesystemSourceError("filesystem file changed during capture")
            _validate_file_identity(entry, os.fstat(descriptor))
            self._check_root_identity()
        finally:
            os.close(descriptor)

    def capture(self, target: BackupTarget) -> FilesystemCapture:
        """Capture a deterministic metadata manifest and per-file digests."""

        entries: list[FilesystemEntry] = []
        included_bytes = 0
        budget = _CaptureByteBudget(self.limits.max_total_bytes)
        for entry in self.iter_entries(target):
            if entry.classification is FilesystemEntryClass.SAFE_FILE:
                contains_secret, size, digest = self._capture_file(target, entry, budget)
                if contains_secret:
                    entries.append(
                        replace(entry, classification=FilesystemEntryClass.SECRET_EXCLUDED)
                    )
                    continue
                entry = replace(entry, size_bytes=size, sha256=digest)
                baseline = self._revision_entries[entry.relative_path]
                if baseline.sha256 is not None and entry.sha256 != baseline.sha256:
                    raise FilesystemSourceError("filesystem content differs from captured revision")
                included_bytes += size
            entries.append(entry)
        payload = "\n".join(
            _canonical_entry_bytes(entry).decode("utf-8") for entry in entries
        ).encode("utf-8")
        return FilesystemCapture(
            root=self.root.as_posix(),
            root_device=self._root_identity[0],
            root_inode=self._root_identity[1],
            entries=tuple(entries),
            included_bytes=included_bytes,
            manifest_digest=hashlib.sha256(payload).hexdigest(),
        )

    def snapshot(self, target: BackupTarget) -> tuple[BackupComponent, ...]:
        """Compatibility snapshot for small fixtures; never use for large sites."""

        components: list[BackupComponent] = []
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
            index += 1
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
    import json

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
