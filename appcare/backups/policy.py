"""Versioned, revision-bound filesystem content policy records.

This record is not approval authority. Real-target admission additionally needs
an independently authenticated approval receipt for its exact digest.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import MappingProxyType

from ..revision import CapturedApplicationRevision
from ..services.security import contains_credential_like


class FilesystemPolicyError(ValueError):
    """A filesystem content policy is invalid or does not match its binding."""


FILESYSTEM_DATA_CLASSES = frozenset(
    {
        "DURABLE_APPLICATION",
        "DURABLE_UPLOAD",
        "APPROVED_CONFIGURATION",
        "MANIFEST_METADATA",
        "REGENERABLE",
        "TEMPORARY",
        "SECRET_EXCLUDED",
        "PROHIBITED",
        "UNKNOWN_UNAPPROVED",
    }
)
CONTENT_DATA_CLASSES = frozenset(
    {"DURABLE_APPLICATION", "DURABLE_UPLOAD", "APPROVED_CONFIGURATION"}
)
_ALLOWED_DATA_CLASSES = CONTENT_DATA_CLASSES | {"MANIFEST_METADATA"}
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _path(value: str, *, pattern: bool = False) -> str:
    if not isinstance(value, str) or not value or len(value) > 1024 or "\\" in value:
        raise FilesystemPolicyError("invalid policy path")
    candidate = value[:-2] if pattern and value.endswith("/*") else value
    if (
        not candidate
        or candidate.startswith("/")
        or any(part in {"", ".", ".."} for part in candidate.split("/"))
        or any(character in candidate for character in "*?[]:")
        or unicodedata.normalize("NFC", candidate) != candidate
        or any(ord(character) < 32 or ord(character) == 127 for character in candidate)
        or contains_credential_like(candidate)
    ):
        raise FilesystemPolicyError("unsafe policy path")
    return value


@dataclass(frozen=True, slots=True)
class FilesystemPolicyRule:
    """An exact path or a single-level ``directory/*`` classification."""

    path: str
    data_class: str
    required: bool = False

    def __post_init__(self) -> None:
        _path(self.path, pattern=True)
        if not isinstance(self.data_class, str) or self.data_class not in FILESYSTEM_DATA_CLASSES:
            raise FilesystemPolicyError("invalid policy classification")
        if type(self.required) is not bool or (self.required and self.path.endswith("/*")):
            raise FilesystemPolicyError("required policy rules must name an exact path")

    def matches(self, path: str) -> bool:
        if self.path.endswith("/*"):
            prefix = self.path[:-1]
            return path.startswith(prefix) and "/" not in path[len(prefix) :]
        return self.path == path


@dataclass(frozen=True, slots=True)
class FilesystemContentPolicy:
    """Canonical policy data bound to a single captured revision.

    Rules are explicit, sorted and case-unambiguous.  A policy digest protects
    the canonical record's identity but is not a signature or an approval.
    """

    tenant_id: str
    application_id: str
    target_reference: str
    host_identity: str
    approved_root: str
    baseline_digest: str
    manifest_digest: str
    source_revision: str | None
    version: str
    approved_at: datetime
    allowed_classes: tuple[str, ...]
    rules: tuple[FilesystemPolicyRule, ...]
    excludes: tuple[str, ...] = ()
    digest: str = field(init=False)
    _exact_rules: Mapping[str, str] = field(init=False, repr=False, compare=False)
    _parent_rules: Mapping[str, str] = field(init=False, repr=False, compare=False)
    _exact_excludes: frozenset[str] = field(init=False, repr=False, compare=False)
    _parent_excludes: frozenset[str] = field(init=False, repr=False, compare=False)
    _allowed_index: frozenset[str] = field(init=False, repr=False, compare=False)
    _required_paths: frozenset[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or _VERSION.fullmatch(self.version) is None:
            raise FilesystemPolicyError("invalid policy version")
        if (
            not isinstance(self.approved_at, datetime)
            or self.approved_at.tzinfo is None
            or self.approved_at.utcoffset() is None
        ):
            raise FilesystemPolicyError("policy approval time must be timezone-aware")
        if not isinstance(self.allowed_classes, tuple):
            raise FilesystemPolicyError("allowed classes must be an immutable tuple")
        if any(
            not isinstance(x, str) or x not in _ALLOWED_DATA_CLASSES for x in self.allowed_classes
        ):
            raise FilesystemPolicyError("invalid allowed class")
        if self.allowed_classes != tuple(sorted(set(self.allowed_classes))):
            raise FilesystemPolicyError("allowed classes must be sorted and unique")
        if not isinstance(self.rules, tuple) or not isinstance(self.excludes, tuple):
            raise FilesystemPolicyError("policy rules and excludes must be immutable tuples")
        if len(self.rules) + len(self.excludes) > 1024:
            raise FilesystemPolicyError("policy rule count exceeds limit")
        if not all(isinstance(rule, FilesystemPolicyRule) for rule in self.rules):
            raise FilesystemPolicyError("invalid policy rule")
        paths = tuple(rule.path for rule in self.rules)
        if paths != tuple(sorted(paths)) or self.excludes != tuple(sorted(self.excludes)):
            raise FilesystemPolicyError("policy paths must be sorted")
        for path in self.excludes:
            _path(path, pattern=True)
        all_paths = (*paths, *self.excludes)
        if len({path.casefold() for path in all_paths}) != len(all_paths):
            raise FilesystemPolicyError("duplicate or case-ambiguous policy path")
        # Reject overlapping patterns, including allow/exclude conflicts.
        for index, left in enumerate(all_paths):
            for right in all_paths[index + 1 :]:
                if left.endswith("/*") and right.casefold().startswith(left[:-1].casefold()):
                    raise FilesystemPolicyError("overlapping policy paths")
                if right.endswith("/*") and left.casefold().startswith(right[:-1].casefold()):
                    raise FilesystemPolicyError("overlapping policy paths")
        # The sole supported wildcard is one direct child, so a lookup needs
        # only the exact path and its parent. Freeze the derived indexes so
        # callers cannot mutate a policy's matching behavior through a map.
        object.__setattr__(
            self,
            "_exact_rules",
            MappingProxyType(
                {r.path: r.data_class for r in self.rules if not r.path.endswith("/*")}
            ),
        )
        object.__setattr__(
            self,
            "_parent_rules",
            MappingProxyType(
                {r.path[:-2]: r.data_class for r in self.rules if r.path.endswith("/*")}
            ),
        )
        object.__setattr__(
            self, "_exact_excludes", frozenset(p for p in self.excludes if not p.endswith("/*"))
        )
        object.__setattr__(
            self, "_parent_excludes", frozenset(p[:-2] for p in self.excludes if p.endswith("/*"))
        )
        object.__setattr__(self, "_allowed_index", frozenset(self.allowed_classes))
        object.__setattr__(
            self, "_required_paths", frozenset(r.path for r in self.rules if r.required)
        )
        object.__setattr__(self, "digest", self._digest())

    @classmethod
    def for_revision(
        cls,
        revision: CapturedApplicationRevision,
        *,
        version: str,
        approved_at: datetime,
        allowed_classes: tuple[str, ...],
        rules: tuple[FilesystemPolicyRule, ...],
        excludes: tuple[str, ...] = (),
    ) -> FilesystemContentPolicy:
        if not isinstance(revision, CapturedApplicationRevision):
            raise FilesystemPolicyError("captured revision is required")
        return cls(
            revision.tenant_id,
            revision.application_id,
            revision.target_reference,
            revision.host_identity,
            revision.approved_root,
            revision.baseline_digest,
            revision.manifest_digest,
            revision.source_revision,
            version,
            approved_at,
            allowed_classes,
            rules,
            excludes,
        )

    def _digest(self) -> str:
        payload = {
            "tenant_id": self.tenant_id,
            "application_id": self.application_id,
            "target_reference": self.target_reference,
            "host_identity": self.host_identity,
            "approved_root": self.approved_root,
            "baseline_digest": self.baseline_digest,
            "manifest_digest": self.manifest_digest,
            "version": self.version,
            "source_revision": self.source_revision,
            "approved_at": self.approved_at.astimezone(UTC).isoformat(),
            "allowed_classes": self.allowed_classes,
            "rules": [
                {"path": rule.path, "class": rule.data_class, "required": rule.required}
                for rule in self.rules
            ],
            "excludes": self.excludes,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
                "ascii"
            )
        ).hexdigest()

    def validate_scope(self, revision: CapturedApplicationRevision) -> None:
        """Compare fixed-size target and revision bindings."""
        if (
            self.tenant_id,
            self.application_id,
            self.target_reference,
            self.host_identity,
            self.approved_root,
            self.baseline_digest,
            self.manifest_digest,
            self.source_revision,
        ) != (
            revision.tenant_id,
            revision.application_id,
            revision.target_reference,
            revision.host_identity,
            revision.approved_root,
            revision.baseline_digest,
            revision.manifest_digest,
            revision.source_revision,
        ):
            raise FilesystemPolicyError("policy digest or revision binding mismatch")

    def validate_revision(self, revision: CapturedApplicationRevision) -> None:
        if self.digest != self._digest():
            raise FilesystemPolicyError("policy digest or revision binding mismatch")
        self.validate_scope(revision)

    def validated_snapshot(self, revision: CapturedApplicationRevision) -> FilesystemContentPolicy:
        """Detach validated admission rules from caller-owned policy objects."""
        expected_digest = self.digest
        self.validate_revision(revision)
        snapshot = FilesystemContentPolicy(
            self.tenant_id,
            self.application_id,
            self.target_reference,
            self.host_identity,
            self.approved_root,
            self.baseline_digest,
            self.manifest_digest,
            self.source_revision,
            self.version,
            self.approved_at,
            tuple(value for value in self.allowed_classes),
            tuple(FilesystemPolicyRule(r.path, r.data_class, r.required) for r in self.rules),
            tuple(value for value in self.excludes),
        )
        if snapshot.digest != expected_digest:
            raise FilesystemPolicyError("policy changed while creating its snapshot")
        snapshot.validate_scope(revision)
        return snapshot

    def classification_for(self, path: str) -> str:
        try:
            _path(path)
        except FilesystemPolicyError:
            # An observed name that is not expressible as a policy rule is
            # never content-authorized. Traversal and absolute names remain
            # errors rather than becoming policy lookups.
            if (
                not isinstance(path, str)
                or not path
                or path.startswith("/")
                or "\\" in path
                or any(part in {"", ".", ".."} for part in path.split("/"))
                or re.match(r"^[A-Za-z]:", path)
            ):
                raise
            return "UNKNOWN_UNAPPROVED"
        parent, separator, _ = path.rpartition("/")
        if path in self._exact_excludes or (separator and parent in self._parent_excludes):
            return "PROHIBITED"
        match = self._exact_rules.get(path)
        if match is None and separator:
            match = self._parent_rules.get(parent)
        return match if match is not None else "UNKNOWN_UNAPPROVED"
