from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

import appcare.backups.filesystem as filesystem
from appcare.backups.contracts import BackupTarget
from appcare.backups.policy import (
    FILESYSTEM_DATA_CLASSES,
    FilesystemContentPolicy,
    FilesystemPolicyError,
    FilesystemPolicyRule,
)
from appcare.revision import (
    BaselineEntry,
    BaselinePolicy,
    CapturedApplicationRevision,
    FilesystemBaseline,
)

NOW = datetime(2026, 9, 3, tzinfo=UTC)


def _revision(
    *, tenant_id: str = "tenant-a", payload: bytes = b"safe", path: str = "safe.txt"
) -> CapturedApplicationRevision:
    baseline = FilesystemBaseline(
        root="/fixture/application",
        entries=(
            BaselineEntry(".", "directory", 0, 0o755, 0, 0),
            BaselineEntry(
                path, "file", len(payload), 0o644, 0, 0, sha256=hashlib.sha256(payload).hexdigest()
            ),
        ),
        policy=BaselinePolicy(),
        root_identity=(1, 2),
    )
    return CapturedApplicationRevision.from_filesystem_baseline(
        baseline,
        tenant_id=tenant_id,
        application_id="application-a",
        target_reference="target-a",
        host_identity="fixture-host",
        captured_at=NOW,
    )


def _policy(revision: CapturedApplicationRevision | None = None) -> FilesystemContentPolicy:
    return FilesystemContentPolicy.for_revision(
        revision or _revision(),
        version="v1",
        approved_at=NOW,
        allowed_classes=("DURABLE_APPLICATION",),
        rules=(FilesystemPolicyRule("safe.txt", "DURABLE_APPLICATION", required=True),),
    )


def test_policy_classes_are_closed_and_policy_is_revision_bound() -> None:
    assert len(FILESYSTEM_DATA_CLASSES) == 9
    policy = _policy()
    assert policy.classification_for("safe.txt") == "DURABLE_APPLICATION"
    assert policy.classification_for("other.txt") == "UNKNOWN_UNAPPROVED"
    policy.validate_revision(_revision())
    with pytest.raises(FilesystemPolicyError, match="classification"):
        FilesystemPolicyRule("safe.txt", "attacker-defined")
    with pytest.raises(FilesystemPolicyError, match="binding"):
        policy.validate_revision(_revision(tenant_id="tenant-b"))


def test_source_rejects_policy_subclass_before_snapshot_dispatch() -> None:
    class ForgedPolicy(FilesystemContentPolicy):
        def validated_snapshot(
            self, revision: CapturedApplicationRevision
        ) -> FilesystemContentPolicy:
            pytest.fail("untrusted subclass method was invoked")

    forged = object.__new__(ForgedPolicy)
    with pytest.raises(filesystem.FilesystemSourceError, match="content policy is invalid"):
        filesystem.LinuxFilesystemBackupSource.for_fixture(_revision(), policy=forged)


@pytest.mark.parametrize(
    "policy",
    [
        replace(_policy(), tenant_id="tenant-b"),
        replace(_policy(), application_id="application-b"),
        replace(_policy(), target_reference="target-b"),
        replace(_policy(), host_identity="other-host"),
        replace(_policy(), approved_root="/fixture/other"),
        replace(_policy(), baseline_digest="a" * 64),
        replace(_policy(), manifest_digest="b" * 64),
        replace(_policy(), source_revision="c" * 40),
    ],
)
def test_policy_cannot_be_replayed_across_revision_scope(policy: FilesystemContentPolicy) -> None:
    with pytest.raises(FilesystemPolicyError, match="binding"):
        policy.validate_revision(_revision())


def test_policy_version_digest_and_mutation_are_bound() -> None:
    original = _policy()
    changed = replace(original, version="v2")
    assert original.digest != changed.digest
    assert original.digest == _policy().digest
    with pytest.raises(FrozenInstanceError):
        original.version = "v3"  # type: ignore[misc]
    object.__setattr__(original, "version", "v3")
    with pytest.raises(FilesystemPolicyError, match="binding"):
        original.validate_revision(_revision())


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "C:/folder/file",
        "../file",
        "a/../file",
        "a//file",
        r"a\file",
        "a/**",
        "a/*.txt",
        "a/[xy]",
    ],
)
def test_unsafe_policy_paths_fail_closed(path: str) -> None:
    with pytest.raises(FilesystemPolicyError):
        FilesystemPolicyRule(path, "DURABLE_APPLICATION")


def test_narrow_pattern_and_rule_conflicts() -> None:
    policy = FilesystemContentPolicy.for_revision(
        _revision(),
        version="v1",
        approved_at=NOW,
        allowed_classes=("DURABLE_APPLICATION",),
        rules=(FilesystemPolicyRule("assets/*", "DURABLE_APPLICATION"),),
        excludes=("private/*",),
    )
    assert policy.classification_for("assets/logo.bin") == "DURABLE_APPLICATION"
    assert policy.classification_for("assets/nested/logo.bin") == "UNKNOWN_UNAPPROVED"
    assert policy.classification_for("private/value") == "PROHIBITED"
    assert policy.classification_for("assets/image[1].png") == "UNKNOWN_UNAPPROVED"
    with pytest.raises(FilesystemPolicyError):
        policy.classification_for("../escape")
    with pytest.raises(FilesystemPolicyError, match="overlapping"):
        replace(policy, excludes=("ASSETS/logo.bin",))
    with pytest.raises(FilesystemPolicyError, match="duplicate"):
        replace(policy, excludes=("ASSETS/*",))
    with pytest.raises(FilesystemPolicyError, match="exact"):
        FilesystemPolicyRule("assets/*", "DURABLE_APPLICATION", required=True)


def test_large_policy_uses_precompiled_immutable_path_indexes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules = tuple(
        FilesystemPolicyRule(f"docs/item-{index:04d}", "DURABLE_APPLICATION")
        for index in range(511)
    ) + (FilesystemPolicyRule("public/*", "DURABLE_UPLOAD"),)
    excludes = tuple(f"locked/item-{index:04d}" for index in range(511)) + ("private/*",)
    policy = FilesystemContentPolicy.for_revision(
        _revision(),
        version="large-v1",
        approved_at=NOW,
        allowed_classes=("DURABLE_APPLICATION", "DURABLE_UPLOAD"),
        rules=rules,
        excludes=excludes,
    )
    with pytest.raises(TypeError):
        policy._exact_rules["other"] = "DURABLE_APPLICATION"  # type: ignore[index]

    def unexpected_rule_work(*args: object, **kwargs: object) -> None:
        pytest.fail("matching must not reconstruct or linearly walk policy rules")

    monkeypatch.setattr(FilesystemPolicyRule, "__post_init__", unexpected_rule_work)
    monkeypatch.setattr(FilesystemPolicyRule, "matches", unexpected_rule_work)
    for index in range(511):
        assert policy.classification_for(f"docs/item-{index:04d}") == "DURABLE_APPLICATION"
        assert policy.classification_for(f"locked/item-{index:04d}") == "PROHIBITED"
    assert policy.classification_for("public/image.png") == "DURABLE_UPLOAD"
    assert policy.classification_for("public/nested/image.png") == "UNKNOWN_UNAPPROVED"
    assert policy.classification_for("private/value") == "PROHIBITED"
    assert policy.classification_for("private/nested/value") == "UNKNOWN_UNAPPROVED"
    assert policy.classification_for("unlisted") == "UNKNOWN_UNAPPROVED"


def _policy_source(
    monkeypatch: pytest.MonkeyPatch,
    policy: FilesystemContentPolicy | None,
    revision: CapturedApplicationRevision | None = None,
) -> tuple[filesystem.LinuxFilesystemBackupSource, BackupTarget, filesystem.FilesystemEntry]:
    revision = revision or _revision()
    source = filesystem.LinuxFilesystemBackupSource.__new__(filesystem.LinuxFilesystemBackupSource)
    source._root_fd = -1
    source.root = Path("/fixture/application")
    source._root_identity = (1, 2)
    source.revision = revision
    source._policy = policy.validated_snapshot(revision) if policy is not None else None
    source._policy_bound = source._policy
    source._policy_identity = (
        (source._policy.version, source._policy.digest) if source._policy is not None else None
    )
    source._fixture_policy = True
    source._revision_entries = {item.relative_path: item for item in revision.manifest}
    source.limits = filesystem.FilesystemSourceLimits()
    source._stream_budget = filesystem._CaptureByteBudget(source.limits.max_total_bytes)
    metadata = cast(
        os.stat_result,
        SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=revision.manifest[1].size_bytes,
            st_dev=1,
            st_ino=2,
            st_nlink=1,
            st_uid=0,
            st_gid=0,
            st_mtime_ns=0,
            st_ctime_ns=0,
        ),
    )
    monkeypatch.setattr(source, "_check_root_identity", lambda: None)
    monkeypatch.setattr(
        filesystem, "filesystem_source_reference", lambda *args, **kwargs: "filesystem://fixture"
    )
    entry = source._classify_metadata(revision.manifest[1].relative_path, metadata)
    monkeypatch.setattr(source, "iter_entries", lambda target: iter([entry]))
    target = BackupTarget(
        "tenant-a",
        "application-a",
        "test",
        "filesystem://fixture",
        "target-a",
    )
    return source, target, entry


@pytest.mark.parametrize("path", [".custom", "extensionless", "unknown.txt"])
@pytest.mark.parametrize(
    "payload", [b"ordinary content", b"Reflect.set(config, 'pass'+'word', 'fixture');"]
)
def test_unapproved_unknown_content_is_never_opened(
    monkeypatch: pytest.MonkeyPatch, path: str, payload: bytes
) -> None:
    revision = _revision(path=path, payload=payload)
    policy = FilesystemContentPolicy.for_revision(
        revision, version="v1", approved_at=NOW, allowed_classes=("DURABLE_APPLICATION",), rules=()
    )
    source, target, entry = _policy_source(monkeypatch, policy, revision)
    assert entry.policy_class == "UNKNOWN_UNAPPROVED"
    assert entry.classification is filesystem.FilesystemEntryClass.UNKNOWN_UNAPPROVED

    def reject_open(*args: object) -> int:
        raise AssertionError("unapproved content was opened")

    monkeypatch.setattr(filesystem, "_open_relative_regular_file", reject_open)
    capture = source.capture(target)
    assert capture.entries[0].sha256 is None
    assert capture.included_file_count == 0
    assert capture.excluded_file_count == 1
    assert capture.unknown_unapproved_count == 1
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        source.read_file(
            target, replace(entry, classification=filesystem.FilesystemEntryClass.SAFE_FILE)
        )


@pytest.mark.parametrize(
    "path,data_class,payload,denied",
    [
        ("app.txt", "DURABLE_APPLICATION", b"ordinary application content", False),
        ("app.json", "APPROVED_CONFIGURATION", b'{"mode":"safe"}', False),
        ("app.json", "APPROVED_CONFIGURATION", b'{"password":"fixture"}', True),
        ("app.json", "APPROVED_CONFIGURATION", b"<?php $cfg[$key] = 'fixture';", True),
    ],
)
def test_admitted_file_is_scanned_before_capture(
    monkeypatch: pytest.MonkeyPatch, path: str, data_class: str, payload: bytes, denied: bool
) -> None:
    revision = _revision(path=path, payload=payload)
    policy = FilesystemContentPolicy.for_revision(
        revision,
        version="v1",
        approved_at=NOW,
        allowed_classes=(data_class,),
        rules=(FilesystemPolicyRule(path, data_class, required=True),),
    )
    source, target, entry = _policy_source(monkeypatch, policy, revision)
    assert entry.classification is filesystem.FilesystemEntryClass.SAFE_FILE
    metadata = os.stat_result((stat.S_IFREG | 0o644, 2, 1, 1, 0, 0, len(payload), 0, 0, 0))
    position = 0

    def read_fake(descriptor: int, size: int) -> bytes:
        nonlocal position
        part = payload[position : position + size]
        position += len(part)
        return part

    monkeypatch.setattr(filesystem, "_open_relative_regular_file", lambda *args: 102)
    monkeypatch.setattr(os, "fstat", lambda descriptor: metadata)
    monkeypatch.setattr(os, "read", read_fake)
    monkeypatch.setattr(os, "close", lambda descriptor: None)
    capture = source.capture(target)
    assert capture.policy_version == "v1"
    assert capture.policy_digest == policy.digest
    assert capture.included_file_count == (0 if denied else 1)
    assert capture.excluded_file_count == (1 if denied else 0)
    assert capture.required_file_excluded == int(denied)
    assert capture.required_files_complete is not denied
    assert capture.manifest_digest == hashlib.sha256(capture.canonical_manifest_bytes()).hexdigest()
    if denied:
        assert capture.entries[0].policy_class == "SECRET_EXCLUDED"
        assert capture.entries[0].sha256 is None
        assert payload.decode() not in str(capture.entries[0].as_dict())


def test_excluded_config_is_not_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    revision = _revision(path="app.json")
    policy = FilesystemContentPolicy.for_revision(
        revision,
        version="v1",
        approved_at=NOW,
        allowed_classes=(),
        rules=(),
        excludes=("app.json",),
    )
    source, target, entry = _policy_source(monkeypatch, policy, revision)
    assert entry.policy_class == "PROHIBITED"
    monkeypatch.setattr(
        filesystem,
        "_open_relative_regular_file",
        lambda *args: pytest.fail("excluded config opened"),
    )
    assert source.capture(target).excluded_file_count == 1


def test_exclusion_evidence_redacts_credential_shaped_paths_and_link_targets() -> None:
    synthetic = "ghp_" + "f" * 24
    entry = filesystem.FilesystemEntry(
        relative_path=synthetic,
        entry_type=filesystem.FilesystemEntryType.SYMLINK,
        classification=filesystem.FilesystemEntryClass.SYMLINK_DENIED,
        size_bytes=0,
        mode=0o777,
        device=1,
        inode=2,
        nlink=1,
        symlink_target=synthetic,
        policy_class="PROHIBITED",
    )
    assert synthetic not in str(entry.as_dict())
    assert entry.as_dict()["relative_path"] == "<credential-name-redacted>"
    assert entry.as_dict()["symlink_target"] is None


def test_optional_exclusion_does_not_change_required_file_completeness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = _policy()
    source, target, entry = _policy_source(monkeypatch, policy)
    optional = replace(
        entry,
        relative_path="optional.txt",
        classification=filesystem.FilesystemEntryClass.UNKNOWN_UNAPPROVED,
        policy_class="UNKNOWN_UNAPPROVED",
    )
    monkeypatch.setattr(source, "iter_entries", lambda target: iter((entry, optional)))
    monkeypatch.setattr(
        source,
        "_capture_file",
        lambda *args: (False, 4, hashlib.sha256(b"safe").hexdigest()),
    )
    capture = source.capture(target)
    assert capture.required_files_complete
    assert capture.required_file_excluded == 0
    assert capture.included_file_count == 1
    assert capture.excluded_file_count == 1
    assert capture.unknown_unapproved_count == 1
    assert capture.as_dict()["policy_digest"] == policy.digest
    recorded = capture.canonical_manifest_bytes()
    object.__setattr__(policy, "version", "tampered")
    assert capture.canonical_manifest_bytes() == recorded
    assert source.capture(target).canonical_manifest_bytes() == recorded


def test_capture_counts_regular_files_and_unknown_entries_consistently(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, target, included = _policy_source(monkeypatch, _policy())
    unknown_file = replace(
        included,
        relative_path="unknown.txt",
        classification=filesystem.FilesystemEntryClass.UNKNOWN_UNAPPROVED,
        policy_class="UNKNOWN_UNAPPROVED",
    )
    unknown_directory = replace(
        included,
        relative_path="unknown-dir",
        entry_type=filesystem.FilesystemEntryType.DIRECTORY,
        classification=filesystem.FilesystemEntryClass.SAFE_DIRECTORY,
        policy_class="UNKNOWN_UNAPPROVED",
    )
    symlink = replace(
        included,
        relative_path="link",
        entry_type=filesystem.FilesystemEntryType.SYMLINK,
        classification=filesystem.FilesystemEntryClass.SYMLINK_DENIED,
        policy_class="PROHIBITED",
        size_bytes=0,
        symlink_target="target",
    )
    special = replace(
        included,
        relative_path="special",
        entry_type=filesystem.FilesystemEntryType.SPECIAL,
        classification=filesystem.FilesystemEntryClass.SPECIAL_FILE_DENIED,
        policy_class="PROHIBITED",
    )
    monkeypatch.setattr(
        source,
        "iter_entries",
        lambda target: iter((included, unknown_file, unknown_directory, symlink, special)),
    )
    monkeypatch.setattr(
        source,
        "_capture_file",
        lambda *args: (False, 4, hashlib.sha256(b"safe").hexdigest()),
    )
    capture = source.capture(target)
    assert capture.included_file_count == 1
    assert capture.excluded_file_count == 1
    assert capture.unknown_unapproved_count == 2
    assert dict(capture.data_class_counts)["UNKNOWN_UNAPPROVED"] == 2
    assert dict(capture.data_class_counts)["PROHIBITED"] == 2
    assert capture.as_dict()["included_file_count"] == 1
    assert capture.as_dict()["excluded_file_count"] == 1
    assert capture.as_dict()["unknown_unapproved_count"] == 2


def test_missing_policy_defaults_unknown_and_forgeries_never_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, target, entry = _policy_source(monkeypatch, None)
    assert entry.classification is filesystem.FilesystemEntryClass.UNKNOWN_UNAPPROVED
    assert entry.policy_class == "UNKNOWN_UNAPPROVED"
    assert not source.capture(target).required_files_complete
    assert dict(source.capture(target).classification_counts)["unknown_unapproved"] == 1

    def reject_open(*args: object) -> int:
        raise AssertionError("unapproved content was opened")

    monkeypatch.setattr(filesystem, "_open_relative_regular_file", reject_open)
    forged = replace(entry, classification=filesystem.FilesystemEntryClass.SAFE_FILE)
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        source.read_file(target, forged)
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        tuple(source.iter_file_chunks(target, forged))
    monkeypatch.setattr(source, "iter_entries", lambda target: iter([forged]))
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        source.snapshot(target)
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        source.capture(target)


def test_required_exclusion_records_policy_identity_and_blocks_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = _policy()
    source, target, entry = _policy_source(monkeypatch, policy)
    assert entry.classification is filesystem.FilesystemEntryClass.SAFE_FILE
    assert entry.policy_class == "DURABLE_APPLICATION"
    monkeypatch.setattr(source, "_capture_file", lambda *args: (True, 4, "0" * 64))
    result = source.capture(target)
    assert result.policy_version == policy.version
    assert result.policy_digest == policy.digest
    assert result.required_file_excluded == 1
    assert not result.required_files_complete
    assert result.entries[0].policy_class == "SECRET_EXCLUDED"
    assert dict(result.classification_counts)["secret_excluded"] == 1
    assert dict(result.data_class_counts)["SECRET_EXCLUDED"] == 1
    monkeypatch.setattr(source, "_read_file_once", lambda *args: (b"", True))
    with pytest.raises(filesystem.FilesystemSourceError, match="required filesystem content"):
        source.snapshot(target)


def test_policy_replacement_and_mutation_are_rejected_before_content(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = _policy()
    source, target, entry = _policy_source(monkeypatch, policy)
    source._policy = replace(policy, version="v2")
    with pytest.raises(filesystem.FilesystemSourceError, match="policy changed"):
        source.read_file(target, entry)
    source._policy = source._policy_bound
    object.__setattr__(source._policy, "version", "tampered")
    with pytest.raises(filesystem.FilesystemSourceError, match="policy changed|binding"):
        tuple(source.iter_file_chunks(target, entry))


def test_caller_policy_mutation_cannot_widen_the_bound_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = _policy()
    source, target, _ = _policy_source(monkeypatch, policy)
    assert source._policy is not policy
    bound_digest = policy.digest
    object.__setattr__(policy.rules[0], "path", "unknown.txt")
    object.__setattr__(policy.rules[0], "required", False)
    object.__setattr__(policy, "allowed_classes", ())
    object.__setattr__(policy, "version", "changed")
    assert source._policy_classification_for("safe.txt") == "DURABLE_APPLICATION"
    assert source._policy_classification_for("unknown.txt") == "UNKNOWN_UNAPPROVED"
    assert source._policy_permits("safe.txt")
    assert source._policy is not None and source._policy._required_paths == frozenset({"safe.txt"})
    assert source._policy.digest == bound_digest
    source._validate_target(target)


def test_snapshot_checks_do_not_rehash_rules_per_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    source, target, _ = _policy_source(monkeypatch, _policy())

    def unexpected_hash(*args: object) -> str:
        pytest.fail("policy rules were rehashed in a capture hot path")

    monkeypatch.setattr(FilesystemContentPolicy, "_digest", unexpected_hash)
    for _ in range(100):
        source._validate_target(target)
        assert source._policy_classification_for("safe.txt") == "DURABLE_APPLICATION"
        assert not source._policy_permits("unlisted.txt")


def test_revision_scope_mutation_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    source, target, _ = _policy_source(monkeypatch, _policy())
    object.__setattr__(source.revision, "target_reference", "other-target")
    with pytest.raises(filesystem.FilesystemSourceError, match="binding"):
        source._validate_target(target)


def test_live_target_content_has_no_implicit_policy_authority(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, _, _ = _policy_source(monkeypatch, _policy())
    source._fixture_policy = False
    assert source._policy_classification_for("safe.txt") == "UNKNOWN_UNAPPROVED"
    assert not source._policy_permits("safe.txt")


@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
@pytest.mark.parametrize(
    "path,payload",
    [
        ("safe.txt", b"password=fixture"),
        ("assets/app.js", b"Reflect.set(config, 'pass'+'word', 'fixture');"),
        ("assets/app.js", b"Reflect.set(config, ['pass','word'].join(''), 'fixture');"),
        ("assets/app.js", b"const a='pass', b='word'; setValue(config, a+b, 'fixture');"),
        (
            "assets/app.js",
            b"const a='pass', b='word'; setValue(config, [a,b].join(''), 'fixture');",
        ),
        ("assets/app.js", b"const writer = config.set; writer('pass'+'word','fixture');"),
        ("assets/app.js", b"config.set('pass'+'word','fixture');"),
        ("assets/app.js", b"new Map([['pass'+'word','fixture']]);"),
        ("assets/app.js", b"const m=new Map(); m.set('sec'+'ret','fixture');"),
        ("assets/app.js", b"const m=new Map(); m.set(/secret/.exec('secret')[0],'fixture');"),
        ("assets/app.js", b"const m=new Map(); m.set(/api_key/.exec('api_key')[0],'fixture');"),
        ("assets/app.js", b"const m=new Map(); m.set('token'.match(/token/)[0],'fixture');"),
        ("assets/app.js", b"const m=new Map(); m.set(/secret/.source,'fixture');"),
        ("assets/app.js", b"const k=RegExp('secret').source; helper(k,'fixture');"),
        ("assets/app.js", b"const k=/secret/['source']; helper(k,'fixture');"),
        (
            "assets/app.js",
            b"const m=new Map(); m.set((1717162949).toString(36),'fixture');",
        ),
        ("assets/app.js", b"helper((1717162949)['toString'](36),'fixture');"),
        (
            "assets/app.js",
            b"const m=new Map(); "
            b"m.set(new URLSearchParams('k=%73%65%63%72%65%74').get('k'),'fixture');",
        ),
        (
            "assets/app.js",
            b"const q=new URL('https://example.invalid/?k=%73%65%63%72%65%74'); "
            b"helper(q.searchParams.get('k'));",
        ),
        (
            "assets/app.js",
            b"const decode=decodeURIComponent; helper(decode('%73%65%63%72%65%74'),'fixture');",
        ),
        (
            "assets/app.js",
            b"const m=new Map(); m.set(Buffer.from('c2VjcmV0','base64').toString(),'fixture');",
        ),
        (
            "assets/app.js",
            b"helper(new TextDecoder().decode(new Uint8Array([115,101,99,114,101,116])),"
            b"'fixture');",
        ),
        (
            "assets/app.js",
            b"const bytes=Uint8Array.from([115,101,99,114,101,116]); helper(bytes,'fixture');",
        ),
        ("assets/app.js", rb"m.set('\x73ec'+'ret','fixture');"),
        ("assets/app.js", rb"m.set('\u0073ec'+'ret','fixture');"),
        ("assets/app.js", b"m.set(`sec`+`ret`,'fixture');"),
        ("assets/app.js", b"m.set('sec-ret'.replace('-', ''),'fixture');"),
        ("assets/app.js", b"m.set('sec'+String.fromCharCode(114,101,116),'fixture');"),
        ("assets/app.js", b"helper('sec-ret'.replace('-', ''),'fixture');"),
        (
            "assets/app.js",
            b"const k='sec-ret';"
            + b" let filler='neutral';" * 400
            + b"helper(k.replace('-', ''));",
        ),
        ("assets/app.js", b"helper('api'+'key','fixture');"),
        ("assets/app.js", b"helper('to'+'ken','fixture');"),
        ("assets/app.js", b"helper('creden'+'tial','fixture');"),
        ("assets/app.js", b"helper('author'+'ization','fixture');"),
        ("assets/app.js", b"helper('private_'+'key','fixture');"),
        ("assets/app.js", b"helper('access_'+'key','fixture');"),
        ("assets/app.js", b"helper('refresh_'+'token','fixture');"),
        ("assets/app.js", b"helper('session_'+'token','fixture');"),
        (
            "assets/app.js",
            b"const a='sec';" + b" let filler='neutral';" * 400 + b"const b='ret'; helper(a,b);",
        ),
        ("assets/app.js", b"const {set} = Reflect; set(config, 'pass'+'word', 'fixture');"),
        (
            "assets/app.js",
            b"const {defineProperty: write} = Object; "
            b"write(config, 'pass'+'word', {value:'fixture'});",
        ),
        ("assets/app.js", b"Object.defineProperty(config, 'password', {value:'fixture'});"),
        ("assets/app.js", b"Object.defineProperty(config, 'pass'+'word', {value:'fixture'});"),
    ],
)
def test_allowlisted_content_still_passes_the_secret_deny_layer(
    monkeypatch: pytest.MonkeyPatch, operation: str, path: str, payload: bytes
) -> None:
    revision = _revision(payload=payload, path=path)
    policy = FilesystemContentPolicy.for_revision(
        revision,
        version="v1",
        approved_at=NOW,
        allowed_classes=("DURABLE_APPLICATION",),
        rules=(FilesystemPolicyRule(path, "DURABLE_APPLICATION", required=True),),
    )
    source, target, entry = _policy_source(monkeypatch, policy, revision)
    assert entry.classification is filesystem.FilesystemEntryClass.SAFE_FILE
    metadata = cast(
        os.stat_result,
        SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=len(payload),
            st_dev=1,
            st_ino=2,
            st_nlink=1,
            st_uid=0,
            st_gid=0,
            st_mtime_ns=0,
            st_ctime_ns=0,
        ),
    )
    position = 0

    def read_fake(descriptor: int, size: int) -> bytes:
        nonlocal position
        assert descriptor == 102
        part = payload[position : position + size]
        position += len(part)
        return part

    monkeypatch.setattr(filesystem, "_open_relative_regular_file", lambda *args: 102)
    monkeypatch.setattr(os, "fstat", lambda descriptor: metadata)
    monkeypatch.setattr(os, "read", read_fake)
    monkeypatch.setattr(os, "close", lambda descriptor: None)
    if operation == "capture":
        result = source.capture(target)
        assert result.entries[0].classification is filesystem.FilesystemEntryClass.SECRET_EXCLUDED
        assert result.required_file_excluded == 1
        assert not result.required_files_complete
    elif operation == "snapshot":
        with pytest.raises(filesystem.FilesystemSourceError, match="required filesystem content"):
            source.snapshot(target)
    elif operation == "read":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            source.read_file(target, entry)
    else:
        emitted: list[bytes] = []
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            for chunk in source.iter_file_chunks(target, entry):
                emitted.append(chunk)
        assert emitted == []


@pytest.mark.parametrize(
    "payload",
    [
        b"Reflect.set(config, 'public', 'label');",
        b"const greeting = 'hello' + 'world';",
        b"const greeting = 'hello' /* ordinary comment */;",
        b"const m = new Map(); m.set('public', 'label');",
        b"render('public', 'label');",
        b"Reflect.get(config, 'public');",
        b"const display = value.toString();",
        b"const matched = /hello/.test(value);",
    ],
)
def test_allowlisted_safe_source_is_readable(
    monkeypatch: pytest.MonkeyPatch,
    payload: bytes,
) -> None:
    path = "assets/app.js"
    revision = _revision(path=path, payload=payload)
    policy = FilesystemContentPolicy.for_revision(
        revision,
        version="v1",
        approved_at=NOW,
        allowed_classes=("DURABLE_APPLICATION",),
        rules=(FilesystemPolicyRule(path, "DURABLE_APPLICATION"),),
    )
    source, target, entry = _policy_source(monkeypatch, policy, revision)
    metadata = cast(
        os.stat_result,
        SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=len(payload),
            st_dev=1,
            st_ino=2,
            st_nlink=1,
            st_uid=0,
            st_gid=0,
            st_mtime_ns=0,
            st_ctime_ns=0,
        ),
    )
    chunks = iter((payload, b""))
    monkeypatch.setattr(filesystem, "_open_relative_regular_file", lambda *args: 102)
    monkeypatch.setattr(os, "fstat", lambda descriptor: metadata)
    monkeypatch.setattr(os, "read", lambda descriptor, size: next(chunks, b""))
    monkeypatch.setattr(os, "close", lambda descriptor: None)
    assert source.read_file(target, entry) == payload
