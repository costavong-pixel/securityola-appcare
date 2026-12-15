"""Controlled synthetic AppCare backup, restore, and failure rehearsals."""

from __future__ import annotations

import json
import multiprocessing
import os
import stat
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

import appcare.backups.stores as stores
from appcare.backups import (
    AesGcmEnvelopeEncryptor,
    BackupComponent,
    BackupCoordinator,
    BackupDestination,
    BackupFilesystemBoundary,
    BackupRequest,
    BackupTarget,
    FilesystemImmutableVault,
    InMemoryImmutableVault,
    RestoreTarget,
    UnavailableCloudVault,
)
from appcare.backups.models import BackupArtifact, EncryptedEnvelope, VaultReceipt
from appcare.backups.pipeline import BackupError
from appcare.backups.stores import RetentionLockedError, VaultError

NOW = datetime(2026, 8, 17, 10, 0, tzinfo=UTC)


class SyntheticAppSource:
    def __init__(self, *, large_database: bool = False) -> None:
        database = b"synthetic database fixture\n" * (40_000 if large_database else 2)
        self.components = (
            BackupComponent("config", "config", "synthetic://appcare/config", b"mode=test"),
            BackupComponent("database", "database", "synthetic://appcare/database", database),
            BackupComponent("git", "source", "synthetic://appcare/git", b"revision=fixture"),
            BackupComponent("storage", "storage", "synthetic://appcare/storage", b"asset=fixture"),
        )
        self.calls = 0

    def snapshot(self, target: BackupTarget) -> tuple[BackupComponent, ...]:
        assert target.application_id == "appcare-test-app"
        self.calls += 1
        return self.components


def _target() -> BackupTarget:
    return BackupTarget(
        "tenant-appcare-1",
        "appcare-test-app",
        "test",
        "synthetic://appcare/test-app",
        "target-appcare-test",
    )


def _destination(retention_until: datetime | None = None) -> BackupDestination:
    return BackupDestination(
        "isolated-test-vault",
        "appcare-test-vault",
        "local-test",
        retention_until or NOW + timedelta(days=7),
    )


def _request(
    *,
    backup_id: str = "backup-beta04-1",
    idempotency_key: str = "job-beta04-1",
    destination: BackupDestination | None = None,
) -> BackupRequest:
    return BackupRequest(
        _target(),
        destination or _destination(),
        backup_id,
        idempotency_key,
        NOW - timedelta(hours=1),
    )


def _encryptor() -> AesGcmEnvelopeEncryptor:
    return AesGcmEnvelopeEncryptor(b"c" * 32, key_reference="vault://appcare-test-key")


@pytest.mark.parametrize("reference", ["filesystem://fixture", "  Filesystem://fixture  "])
def test_filesystem_target_rejected_before_unmarked_source_snapshot(reference: str) -> None:
    class UnexpectedSnapshot(SyntheticAppSource):
        def snapshot(self, target: BackupTarget) -> tuple[BackupComponent, ...]:
            self.calls += 1
            raise AssertionError("filesystem snapshot must not be invoked")

    source = UnexpectedSnapshot()
    request = _request()
    request = replace(request, target=replace(request.target, source_reference=reference))
    with pytest.raises(BackupError, match="policy-bound streaming"):
        BackupCoordinator().create_backup(
            request,
            source=source,
            vault=InMemoryImmutableVault(request.destination),
            encryptor=_encryptor(),
            now=NOW,
        )
    assert source.calls == 0


def _restore_target(
    tmp_path: Path,
    isolation_id: str,
    *,
    target_reference: str = "target-appcare-test",
) -> tuple[RestoreTarget, BackupFilesystemBoundary]:
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / f"boundary-{isolation_id}")
    root = filesystem.restore_rehearsal_path(
        "tenant-appcare-1",
        "appcare-test-app",
        isolation_id,
    )
    return (
        RestoreTarget(
            "tenant-appcare-1",
            "appcare-test-app",
            "test",
            root,
            isolation_id,
            target_reference=target_reference,
            filesystem=filesystem,
        ),
        filesystem,
    )


@pytest.mark.parametrize(
    "expected", [("v1", "a" * 64), ("v1", "b" * 64), ("v2", "a" * 64), (None, None)]
)
def test_restore_requires_exact_filesystem_policy_binding(
    tmp_path: Path, expected: tuple[str | None, str | None]
) -> None:
    destination = _destination()
    original_vault = InMemoryImmutableVault(destination)
    encryptor = _encryptor()
    coordinator = BackupCoordinator()
    outcome = coordinator.create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=original_vault,
        encryptor=encryptor,
        now=NOW,
    )
    assert outcome.healthy
    original = original_vault.get(
        "backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    plaintext = encryptor.decrypt(original.envelope, associated_data=original.manifest_bytes)
    manifest = replace(
        original.manifest,
        target=replace(original.manifest.target, source_reference="filesystem://fixture"),
        filesystem_policy_version="v1",
        filesystem_policy_digest="a" * 64,
    )
    envelope = encryptor.encrypt(plaintext, associated_data=manifest.canonical_bytes())
    artifact = BackupArtifact.build(manifest, envelope)
    decoder = FilesystemImmutableVault.__new__(FilesystemImmutableVault)
    decoder.destination = destination
    decoded = decoder._decode_artifact(
        artifact.manifest_bytes,
        envelope.canonical_bytes(),
        artifact.artifact_digest.encode("ascii"),
        backup_id="backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    assert decoded.manifest == manifest
    vault = InMemoryImmutableVault(destination)
    vault.put(artifact, idempotency_key="policy-fixture")
    target, _ = _restore_target(tmp_path, "p")
    target = replace(
        target, expected_policy_version=expected[0], expected_policy_digest=expected[1]
    )
    evidence = coordinator.restore_backup(
        backup_id="backup-beta04-1",
        vault=vault,
        encryptor=encryptor,
        target=target,
        now=NOW,
    )
    if expected == ("v1", "a" * 64):
        assert evidence.status == "restore_verified"
    else:
        assert evidence.status == "restore_failed"
        assert not (target.root / "restored").exists()


@pytest.mark.parametrize("marker", ["target", "component_kind", "component_source"])
@pytest.mark.parametrize("reference", ["filesystem://fixture", "  Filesystem://fixture  "])
def test_filesystem_manifest_requires_policy_on_construction_and_decode(
    marker: str, reference: str
) -> None:
    destination = _destination()
    vault = InMemoryImmutableVault(destination)
    outcome = BackupCoordinator().create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy
    artifact = vault.get(
        "backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    manifest = artifact.manifest
    if marker == "target":
        target = replace(manifest.target, source_reference=reference)
        components = manifest.components
    else:
        target = manifest.target
        first = manifest.components[0]
        if marker == "component_kind":
            first = replace(first, kind="filesystem-file")
        else:
            first = replace(first, source_reference=reference)
        components = (first, *manifest.components[1:])
    with pytest.raises(ValueError, match="requires a policy"):
        replace(manifest, target=target, components=components)
    bound = replace(
        manifest,
        target=target,
        components=components,
        filesystem_policy_version="v1",
        filesystem_policy_digest="a" * 64,
    )
    raw = bound.as_dict()
    del raw["filesystem_policy"]
    decoder = FilesystemImmutableVault.__new__(FilesystemImmutableVault)
    decoder.destination = destination
    with pytest.raises(VaultError, match="malformed"):
        decoder._decode_artifact(
            json.dumps(raw).encode(),
            artifact.envelope.canonical_bytes(),
            artifact.artifact_digest.encode(),
            backup_id="backup-beta04-1",
            tenant_id="tenant-appcare-1",
            application_id="appcare-test-app",
            target_reference="target-appcare-test",
        )


@pytest.mark.parametrize("target_has_policy", [False, True])
def test_restore_rejects_filesystem_manifest_missing_binding_even_if_mutated(
    tmp_path: Path,
    target_has_policy: bool,
) -> None:
    destination = _destination()
    vault = InMemoryImmutableVault(destination)
    encryptor = _encryptor()
    coordinator = BackupCoordinator()
    assert coordinator.create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=encryptor,
        now=NOW,
    ).healthy
    artifact = vault.get(
        "backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    # Simulate an untrusted/corrupted object bypassing frozen dataclass construction.
    object.__setattr__(
        artifact.manifest,
        "target",
        replace(artifact.manifest.target, source_reference="filesystem://fixture"),
    )
    target, _ = _restore_target(tmp_path, "missing-policy")
    if target_has_policy:
        target = replace(target, expected_policy_version="v1", expected_policy_digest="a" * 64)
    evidence = coordinator.restore_backup(
        backup_id="backup-beta04-1",
        vault=vault,
        encryptor=encryptor,
        target=target,
        now=NOW,
    )
    assert evidence.status == "restore_failed"
    assert not (target.root / "restored").exists()


def test_complete_controlled_test_app_backup_and_isolated_restore(tmp_path: Path) -> None:
    source = SyntheticAppSource()
    destination = _destination()
    vault = InMemoryImmutableVault(destination)
    coordinator = BackupCoordinator()
    outcome = coordinator.create_backup(
        _request(destination=destination),
        source=source,
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )

    assert outcome.healthy is True
    assert outcome.status == "verified"
    assert outcome.evidence is not None
    assert outcome.evidence.controlled_test_only is True
    assert outcome.receipt is not None
    assert outcome.receipt.object_reference.startswith("memory://")

    restore_target, _ = _restore_target(tmp_path, "rehearsal-1")
    restore_root = restore_target.root
    evidence = coordinator.restore_backup(
        backup_id="backup-beta04-1",
        vault=vault,
        encryptor=_encryptor(),
        target=restore_target,
        now=NOW + timedelta(minutes=2),
    )

    assert evidence.status == "restore_verified"
    assert set(evidence.restored_component_names) == {"config", "database", "git", "storage"}
    assert evidence.rpo_observed_seconds == 3_720
    assert evidence.rto_observed_seconds is not None
    assert (
        restore_root / "restored" / "backup-beta04-1" / "components" / "database.bin"
    ).read_bytes() == source.components[1].payload
    assert not (restore_root / "restore-staging" / "backup-beta04-1").exists()


def test_failed_upload_is_unhealthy_and_not_a_verified_backup() -> None:
    class InterruptedVault(InMemoryImmutableVault):
        def put(self, artifact: BackupArtifact, *, idempotency_key: str) -> VaultReceipt:
            del artifact, idempotency_key
            raise TimeoutError("synthetic interruption")

    destination = _destination()
    outcome = BackupCoordinator().create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=InterruptedVault(destination),
        encryptor=_encryptor(),
        now=NOW,
    )

    assert outcome.healthy is False
    assert outcome.status == "failed"
    assert outcome.failure_code == "upload_interrupted"


def test_revoked_cloud_credentials_are_explicitly_unhealthy() -> None:
    destination = BackupDestination(
        "backblaze-b2",
        "appcare-b2-vault",
        "us-west-001",
        NOW + timedelta(days=30),
        credential_reference="vault://appcare-b2-custody",
    )
    outcome = BackupCoordinator().create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=UnavailableCloudVault(destination, failure_code="credentials_revoked"),
        encryptor=_encryptor(),
        now=NOW,
    )

    assert outcome.healthy is False
    assert outcome.failure_code == "credentials_revoked"


def test_duplicate_job_does_not_run_source_twice() -> None:
    source = SyntheticAppSource()
    destination = _destination()
    coordinator = BackupCoordinator()
    first = coordinator.create_backup(
        _request(destination=destination),
        source=source,
        vault=InMemoryImmutableVault(destination),
        encryptor=_encryptor(),
        now=NOW,
    )
    second = coordinator.create_backup(
        _request(destination=destination),
        source=source,
        vault=InMemoryImmutableVault(destination),
        encryptor=_encryptor(),
        now=NOW,
    )

    assert first.healthy is True
    assert second.healthy is False
    assert second.failure_code == "duplicate_job"
    assert source.calls == 1


@pytest.mark.parametrize("changed_field", ["target", "tenant", "backup_id", "source"])
def test_idempotency_key_cannot_return_a_foreign_backup_receipt(changed_field: str) -> None:
    source = SyntheticAppSource()
    destination = _destination()
    vault = InMemoryImmutableVault(destination)
    coordinator = BackupCoordinator()
    original = _request(destination=destination)
    first = coordinator.create_backup(
        original, source=source, vault=vault, encryptor=_encryptor(), now=NOW
    )
    assert first.healthy and first.receipt is not None
    target = original.target
    if changed_field == "target":
        target = BackupTarget(
            target.tenant_id,
            target.application_id,
            target.environment,
            target.source_reference,
            "target-appcare-other",
        )
    elif changed_field == "tenant":
        target = BackupTarget(
            "tenant-appcare-other",
            target.application_id,
            target.environment,
            target.source_reference,
            target.target_reference,
        )
    elif changed_field == "source":
        target = BackupTarget(
            target.tenant_id,
            target.application_id,
            target.environment,
            "synthetic://appcare/other",
            target.target_reference,
        )
    attempted = BackupRequest(
        target,
        destination,
        "backup-other" if changed_field == "backup_id" else original.backup_id,
        original.idempotency_key,
        original.source_captured_at,
    )
    with pytest.raises(BackupError, match="idempotency key belongs to another backup request"):
        coordinator.create_backup(
            attempted, source=source, vault=vault, encryptor=_encryptor(), now=NOW
        )
    assert source.calls == 1


def test_large_database_component_is_verified() -> None:
    source = SyntheticAppSource(large_database=True)
    destination = _destination()
    outcome = BackupCoordinator().create_backup(
        _request(destination=destination),
        source=source,
        vault=InMemoryImmutableVault(destination),
        encryptor=_encryptor(),
        now=NOW,
    )

    assert outcome.healthy is True
    assert outcome.evidence is not None
    assert "database" in outcome.evidence.component_names


def test_retention_lock_rejects_delete_until_expiry() -> None:
    destination = _destination(NOW + timedelta(days=1))
    vault = InMemoryImmutableVault(destination)
    outcome = BackupCoordinator().create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy is True

    with pytest.raises(RetentionLockedError):
        vault.delete(
            "backup-beta04-1",
            tenant_id="tenant-appcare-1",
            application_id="appcare-test-app",
            target_reference="target-appcare-test",
            now=NOW + timedelta(hours=1),
        )
    vault.delete(
        "backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
        now=NOW + timedelta(days=2),
    )
    with pytest.raises(VaultError):
        vault.get(
            "backup-beta04-1",
            tenant_id="tenant-appcare-1",
            application_id="appcare-test-app",
            target_reference="target-appcare-test",
        )


def test_restore_integrity_failure_never_promotes_partial_content(tmp_path: Path) -> None:
    destination = _destination()
    vault = InMemoryImmutableVault(destination)
    coordinator = BackupCoordinator()
    outcome = coordinator.create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy is True
    original = vault.get(
        "backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    corrupted = EncryptedEnvelope(
        original.envelope.algorithm,
        original.envelope.key_reference,
        original.envelope.nonce,
        bytes([original.envelope.ciphertext[0] ^ 1]) + original.envelope.ciphertext[1:],
    )
    vault._artifacts[
        ("tenant-appcare-1", "appcare-test-app", "backup-beta04-1", "target-appcare-test")
    ] = BackupArtifact(
        original.manifest,
        original.manifest_bytes,
        corrupted,
        original.artifact_digest,
    )

    restore_target, _ = _restore_target(tmp_path, "rehearsal-2")
    evidence = coordinator.restore_backup(
        backup_id="backup-beta04-1",
        vault=vault,
        encryptor=_encryptor(),
        target=restore_target,
        now=NOW + timedelta(minutes=2),
    )

    assert evidence.status == "restore_failed"
    assert evidence.failure_code == "checksum_mismatch"
    assert not (restore_target.root / "restored" / "backup-beta04-1").exists()


def test_restore_rejects_path_traversal_before_vault_access(tmp_path: Path) -> None:
    destination = _destination()
    vault = InMemoryImmutableVault(destination)
    restore_target, _ = _restore_target(tmp_path, "rehearsal-path")
    evidence = BackupCoordinator().restore_backup(
        backup_id="../outside",
        vault=vault,
        encryptor=_encryptor(),
        target=restore_target,
        now=NOW,
    )

    assert evidence.status == "restore_failed"
    assert evidence.failure_code == "boundary_error"
    assert not (tmp_path / "outside").exists()


@pytest.mark.skipif(sys.platform != "linux", reason="durable vault requires Linux renameat2")
def test_filesystem_vault_reads_persisted_artifact_after_reopen(tmp_path: Path) -> None:
    destination = _destination()
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "filesystem-boundary")
    first_vault = FilesystemImmutableVault(filesystem, destination)
    outcome = BackupCoordinator().create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=first_vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy is True
    assert outcome.evidence is not None

    reopened_vault = FilesystemImmutableVault(filesystem, destination)
    restored = reopened_vault.get(
        "backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    assert filesystem.snapshot_path(
        "tenant-appcare-1",
        "appcare-test-app",
        "backup-beta04-1",
        target_reference="target-appcare-test",
    ).is_dir()
    assert filesystem.manifest_path(
        "tenant-appcare-1",
        "appcare-test-app",
        "backup-beta04-1",
        target_reference="target-appcare-test",
    ).is_file()
    assert restored.artifact_digest == outcome.evidence.artifact_digest
    assert restored.manifest_bytes == restored.manifest.canonical_bytes()


@pytest.mark.skipif(sys.platform != "linux", reason="durable vault requires Linux renameat2")
def test_filesystem_vault_preserves_target_reference_in_manifest(tmp_path: Path) -> None:
    destination = _destination()
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "target-reference-boundary")
    target = BackupTarget(
        "tenant-appcare-1",
        "appcare-test-app",
        "test",
        "synthetic://appcare/test-app",
        "target-reference-1",
    )
    request = BackupRequest(
        target,
        destination,
        "backup-target-reference-1",
        "job-target-reference-1",
        NOW - timedelta(hours=1),
    )
    vault = FilesystemImmutableVault(filesystem, destination)
    outcome = BackupCoordinator().create_backup(
        request,
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )

    assert outcome.healthy is True
    restored = vault.get(
        "backup-target-reference-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-reference-1",
    )
    assert restored.manifest.target.target_reference == "target-reference-1"
    assert restored.manifest_bytes == restored.manifest.canonical_bytes()


@pytest.mark.skipif(sys.platform != "linux", reason="durable vault requires Linux renameat2")
def test_filesystem_vault_rejects_foreign_tenant_scope(tmp_path: Path) -> None:
    destination = _destination()
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "tenant-boundary")
    vault = FilesystemImmutableVault(filesystem, destination)
    outcome = BackupCoordinator().create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy is True

    with pytest.raises(VaultError):
        vault.get(
            "backup-beta04-1",
            tenant_id="tenant-foreign",
            application_id="appcare-test-app",
            target_reference="target-appcare-test",
        )
    with pytest.raises(VaultError):
        vault.get(
            "backup-beta04-1",
            tenant_id="tenant-appcare-1",
            application_id="foreign-app",
            target_reference="target-appcare-test",
        )


@pytest.mark.skipif(sys.platform != "linux", reason="durable vault requires Linux renameat2")
def test_filesystem_vault_namespaces_same_backup_id_by_target(tmp_path: Path) -> None:
    destination = _destination()
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "target-namespace-boundary")
    vault = FilesystemImmutableVault(filesystem, destination)
    coordinator = BackupCoordinator()
    targets = (
        "target-appcare-test",
        "target-appcare-other",
    )

    for target_reference in targets:
        target = BackupTarget(
            "tenant-appcare-1",
            "appcare-test-app",
            "test",
            "synthetic://appcare/test-app",
            target_reference,
        )
        outcome = coordinator.create_backup(
            BackupRequest(
                target,
                destination,
                "backup-shared-id",
                f"job-{target_reference}",
                NOW - timedelta(hours=1),
            ),
            source=SyntheticAppSource(),
            vault=vault,
            encryptor=_encryptor(),
            now=NOW,
        )
        assert outcome.healthy is True

    first_path = filesystem.snapshot_path(
        "tenant-appcare-1",
        "appcare-test-app",
        "backup-shared-id",
        target_reference=targets[0],
    )
    second_path = filesystem.snapshot_path(
        "tenant-appcare-1",
        "appcare-test-app",
        "backup-shared-id",
        target_reference=targets[1],
    )
    assert first_path.is_dir()
    assert second_path.is_dir()
    assert first_path != second_path
    assert (
        vault.get(
            "backup-shared-id",
            tenant_id="tenant-appcare-1",
            application_id="appcare-test-app",
            target_reference=targets[0],
        ).manifest.target.target_reference
        == targets[0]
    )
    assert (
        vault.get(
            "backup-shared-id",
            tenant_id="tenant-appcare-1",
            application_id="appcare-test-app",
            target_reference=targets[1],
        ).manifest.target.target_reference
        == targets[1]
    )


@pytest.mark.skipif(sys.platform != "linux", reason="durable vault requires Linux renameat2")
def test_vault_target_scope_rejects_cross_target_retrieval_and_restore(
    tmp_path: Path,
) -> None:
    destination = _destination()
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "cross-target-boundary")
    vault = FilesystemImmutableVault(filesystem, destination)
    coordinator = BackupCoordinator()
    outcome = coordinator.create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy is True

    with pytest.raises(VaultError):
        vault.get(
            "backup-beta04-1",
            tenant_id="tenant-appcare-1",
            application_id="appcare-test-app",
            target_reference="target-foreign",
        )

    restore_target, _ = _restore_target(
        tmp_path,
        "rehearsal-cross-target",
        target_reference="target-foreign",
    )
    evidence = coordinator.restore_backup(
        backup_id="backup-beta04-1",
        vault=vault,
        encryptor=_encryptor(),
        target=restore_target,
        now=NOW,
    )

    assert evidence.status == "restore_failed"
    assert evidence.failure_code == "vault_failed"
    assert not (restore_target.root / "restored" / "backup-beta04-1").exists()


def test_restore_rejects_legacy_manifest_without_target_reference(tmp_path: Path) -> None:
    destination = _destination()
    legacy_target = BackupTarget(
        "tenant-appcare-1",
        "appcare-test-app",
        "test",
        "synthetic://appcare/test-app",
    )
    request = BackupRequest(
        legacy_target,
        destination,
        "backup-legacy-target-reference",
        "job-legacy-target-reference",
        NOW - timedelta(hours=1),
    )
    vault = InMemoryImmutableVault(destination)
    coordinator = BackupCoordinator()
    outcome = coordinator.create_backup(
        request,
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy is True

    restore_target, _ = _restore_target(tmp_path, "rehearsal-legacy-target")
    evidence = coordinator.restore_backup(
        backup_id="backup-legacy-target-reference",
        vault=vault,
        encryptor=_encryptor(),
        target=restore_target,
        now=NOW,
    )

    assert evidence.status == "restore_failed"
    assert evidence.failure_code == "vault_failed"


def test_restore_does_not_delete_preexisting_staging_on_mkdir_failure(tmp_path: Path) -> None:
    destination = _destination()
    vault = InMemoryImmutableVault(destination)
    coordinator = BackupCoordinator()
    outcome = coordinator.create_backup(
        _request(destination=destination),
        source=SyntheticAppSource(),
        vault=vault,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy is True
    restore_target, _ = _restore_target(tmp_path, "existing")
    restore_root = restore_target.root
    staging = restore_root / "restore-staging" / "backup-beta04-1"
    staging.mkdir(parents=True)
    marker = staging / "must-survive.txt"
    marker.write_text("pre-existing", encoding="utf-8")

    evidence = coordinator.restore_backup(
        backup_id="backup-beta04-1",
        vault=vault,
        encryptor=_encryptor(),
        target=restore_target,
        now=NOW,
    )

    assert evidence.status == "restore_failed"
    assert marker.read_text(encoding="utf-8") == "pre-existing"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX descriptor-relative IO")
@pytest.mark.parametrize("operation", ["put", "get", "delete"])
def test_vault_parent_swap_at_artifact_io_stays_on_pinned_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    destination = _destination()
    memory = InMemoryImmutableVault(destination)
    assert (
        BackupCoordinator()
        .create_backup(
            _request(destination=destination),
            source=SyntheticAppSource(),
            vault=memory,
            encryptor=_encryptor(),
            now=NOW,
        )
        .healthy
    )
    scope = dict(
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    artifact = memory.get("backup-beta04-1", **scope)
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(filesystem, destination)
    manifest = filesystem.manifest_path(
        "tenant-appcare-1",
        "appcare-test-app",
        "backup-beta04-1",
        target_reference="target-appcare-test",
    )
    if operation != "put":
        vault.put(artifact, idempotency_key="fixture")
    else:
        manifest.parent.mkdir(parents=True, mode=0o700)
        # pathlib creates intermediate parents using the default mode.
        for parent in manifest.parents:
            if parent == filesystem.backup_root:
                break
            parent.chmod(0o700)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    sentinel = outside / manifest.name
    sentinel.write_bytes(b"outside sentinel")
    swapped = False
    original_open = os.open
    original_unlink = os.unlink

    def swap() -> None:
        nonlocal swapped
        if not swapped:
            swapped = True
            manifest.parent.rename(manifest.parent.with_name("held-original"))
            manifest.parent.symlink_to(outside, target_is_directory=True)

    def racing_open(
        path: object, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
    ) -> int:
        if path == manifest.name and dir_fd is not None:
            swap()
        return original_open(path, flags, mode, dir_fd=dir_fd)  # type: ignore[arg-type]

    def racing_unlink(path: object, *, dir_fd: int | None = None) -> None:
        if path == manifest.name and dir_fd is not None:
            swap()
        original_unlink(path, dir_fd=dir_fd)  # type: ignore[arg-type]

    if operation == "delete":
        monkeypatch.setattr(os, "unlink", racing_unlink)
        vault.delete("backup-beta04-1", **scope, now=NOW + timedelta(days=8))
    else:
        monkeypatch.setattr(os, "open", racing_open)
        if operation == "put":
            with pytest.raises(VaultError):
                vault.put(artifact, idempotency_key="fixture")
        else:
            assert vault.get("backup-beta04-1", **scope).manifest_bytes == artifact.manifest_bytes
    assert swapped
    assert sentinel.read_bytes() == b"outside sentinel"
    assert list(outside.iterdir()) == [sentinel]


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX permissions and symlinks")
def test_vault_put_rejects_parent_swap_during_mkdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = _destination()
    memory = InMemoryImmutableVault(destination)
    assert (
        BackupCoordinator()
        .create_backup(
            _request(destination=destination),
            source=SyntheticAppSource(),
            vault=memory,
            encryptor=_encryptor(),
            now=NOW,
        )
        .healthy
    )
    artifact = memory.get(
        "backup-beta04-1",
        tenant_id="tenant-appcare-1",
        application_id="appcare-test-app",
        target_reference="target-appcare-test",
    )
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(filesystem, destination)
    snapshots = filesystem.backup_root / "snapshots"
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    original_mkdir = os.mkdir
    swapped = False

    def racing_mkdir(path: object, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
        nonlocal swapped
        if path == "snapshots" and dir_fd is not None and not swapped:
            swapped = True
            snapshots.rename(snapshots.with_name("held-snapshots"))
            snapshots.symlink_to(outside, target_is_directory=True)
        original_mkdir(path, mode, dir_fd=dir_fd)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "mkdir", racing_mkdir)
    with pytest.raises(VaultError):
        vault.put(artifact, idempotency_key="fixture")
    assert swapped
    assert not list(outside.iterdir())


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX permissions and symlinks")
@pytest.mark.parametrize("unsafe", ["symlink", "permissions"])
def test_vault_rejects_unsafe_parent(tmp_path: Path, unsafe: str) -> None:
    filesystem = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(filesystem, _destination())
    parent = filesystem.backup_root / "snapshots" / "tenant-appcare-1"
    if unsafe == "symlink":
        outside = tmp_path / "outside"
        outside.mkdir(mode=0o700)
        parent.symlink_to(outside, target_is_directory=True)
    else:
        parent.mkdir(mode=0o700)
        parent.chmod(0o777)
    with pytest.raises(VaultError):
        vault.get(
            "backup-beta04-1",
            tenant_id="tenant-appcare-1",
            application_id="appcare-test-app",
            target_reference="target-appcare-test",
        )


_LINUX_VAULT = pytest.mark.skipif(
    sys.platform != "linux", reason="requires Linux renameat2 and fsync"
)
_VAULT_SCOPE = dict(
    tenant_id="tenant-appcare-1",
    application_id="appcare-test-app",
    target_reference="target-appcare-test",
)


def _fixture_artifact() -> BackupArtifact:
    memory = InMemoryImmutableVault(_destination())
    outcome = BackupCoordinator().create_backup(
        _request(),
        source=SyntheticAppSource(),
        vault=memory,
        encryptor=_encryptor(),
        now=NOW,
    )
    assert outcome.healthy
    return memory.get("backup-beta04-1", **_VAULT_SCOPE)


def _snapshot_path(boundary: BackupFilesystemBoundary) -> Path:
    return boundary.snapshot_path(
        "tenant-appcare-1",
        "appcare-test-app",
        "backup-beta04-1",
        target_reference="target-appcare-test",
    )


def _marker_path(boundary: BackupFilesystemBoundary) -> Path:
    return boundary.manifest_path(
        "tenant-appcare-1",
        "appcare-test-app",
        "backup-beta04-1",
        target_reference="target-appcare-test",
    )


@pytest.mark.skipif(sys.platform == "linux", reason="non-Linux fail-closed behavior")
def test_vault_non_linux_has_no_durability_fallback(tmp_path: Path) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    with pytest.raises(VaultError, match="require Linux"):
        vault.put(_fixture_artifact(), idempotency_key="fixture")
    assert not list((boundary.backup_root / "snapshots").iterdir())


@_LINUX_VAULT
@pytest.mark.parametrize("timing", ["before", "after"])
@pytest.mark.parametrize("write_number", range(1, 7))
def test_vault_each_staged_write_failure_is_retryable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timing: str,
    write_number: int,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    original = stores._write_private
    calls = 0

    def fail(path: Path | stores._DescriptorPath, payload: bytes) -> None:
        nonlocal calls
        calls += 1
        if calls == write_number and timing == "before":
            raise OSError("synthetic staged write interruption")
        original(path, payload)
        if calls == write_number and timing == "after":
            raise OSError("synthetic staged write interruption")

    with monkeypatch.context() as patch:
        patch.setattr(stores, "_write_private", fail)
        with pytest.raises(VaultError):
            vault.put(artifact, idempotency_key="fixture")
    assert not _snapshot_path(boundary).exists()
    assert not _marker_path(boundary).exists()
    reopened = FilesystemImmutableVault(boundary, _destination())
    assert not reopened.put(artifact, idempotency_key="fixture").idempotent
    assert reopened.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
@pytest.mark.parametrize("timing", ["before", "after"])
@pytest.mark.parametrize("rename_number", [1, 2, 3])
def test_vault_rename_interruption_orphan_adoption_requires_exact_binding(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timing: str,
    rename_number: int,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    original = stores._rename_noreplace
    calls = 0

    def fail(source: int, name: str, destination: int, final: str) -> None:
        nonlocal calls
        calls += 1
        if calls == rename_number and timing == "before":
            raise OSError("synthetic rename interruption")
        original(source, name, destination, final)
        if calls == rename_number and timing == "after":
            raise OSError("synthetic rename interruption")

    with monkeypatch.context() as patch:
        patch.setattr(stores, "_rename_noreplace", fail)
        with pytest.raises(VaultError):
            vault.put(artifact, idempotency_key="fixture")
    orphan = _snapshot_path(boundary).exists()
    if not _marker_path(boundary).exists():
        with pytest.raises(VaultError):
            vault.get("backup-beta04-1", **_VAULT_SCOPE)
        with pytest.raises(VaultError):
            vault.delete("backup-beta04-1", **_VAULT_SCOPE, now=NOW + timedelta(days=8))
    if orphan:
        reopened = FilesystemImmutableVault(boundary, _destination())
        with pytest.raises(stores.DuplicateArtifactError):
            reopened.put(artifact, idempotency_key="different-job")
        changed = BackupArtifact.build(
            artifact.manifest, replace(artifact.envelope, ciphertext=b"synthetic")
        )
        with pytest.raises(stores.DuplicateArtifactError):
            reopened.put(changed, idempotency_key="fixture")
    reopened = FilesystemImmutableVault(boundary, _destination())
    assert reopened.put(artifact, idempotency_key="fixture").idempotent is orphan
    assert reopened.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
@pytest.mark.parametrize("timing", ["before", "after"])
def test_vault_every_fsync_failure_denies_receipt_and_allows_exact_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    timing: str,
) -> None:
    artifact = _fixture_artifact()
    reference = BackupFilesystemBoundary.for_test(tmp_path / "reference")
    vault = FilesystemImmutableVault(reference, _destination())
    original = os.fsync
    count = 0

    def count_sync(descriptor: int) -> None:
        nonlocal count
        count += 1
        original(descriptor)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", count_sync)
        vault.put(artifact, idempotency_key="fixture")
    # Includes every directory ancestor, each file, the seal, both rename
    # parents, marker file/parent and stage cleanup. Cleanup fsync errors are
    # permitted only after the durable marker; they do not affect the receipt.
    for fail_at in range(1, count + 1):
        boundary = BackupFilesystemBoundary.for_test(tmp_path / f"failure-{fail_at}")
        vault = FilesystemImmutableVault(boundary, _destination())
        calls = 0
        failed = False
        receipt: VaultReceipt | None = None

        def fail(descriptor: int, step: int = fail_at) -> None:
            nonlocal calls, failed
            calls += 1
            if calls == step and timing == "before":
                failed = True
                raise OSError("synthetic fsync interruption")
            original(descriptor)
            if calls == step and timing == "after":
                failed = True
                raise OSError("synthetic fsync interruption")

        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", fail)
            try:
                receipt = vault.put(artifact, idempotency_key="fixture")
            except VaultError:
                pass
        assert failed
        if receipt is not None:
            # Only the final, nonessential stage cleanup sync is best effort.
            assert calls == count
            assert vault.get("backup-beta04-1", **_VAULT_SCOPE) == artifact
        reopened = FilesystemImmutableVault(boundary, _destination())
        reopened.put(artifact, idempotency_key="fixture")
        assert reopened.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
@pytest.mark.parametrize(
    "unsafe", ["empty", "digest", "manifest", "envelope", "binding", "symlink", "hardlink"]
)
def test_vault_malformed_final_is_never_replaced(
    tmp_path: Path,
    unsafe: str,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    vault.put(artifact, idempotency_key="fixture")
    snapshot = _snapshot_path(boundary)
    if unsafe == "empty":
        for path in snapshot.iterdir():
            path.unlink()
    elif unsafe in {"symlink", "hardlink"}:
        path = snapshot / "envelope.json"
        path.unlink()
        outside = tmp_path / "outside"
        outside.write_bytes(artifact.envelope.canonical_bytes())
        outside.chmod(0o600)
        if unsafe == "symlink":
            path.symlink_to(outside)
        else:
            os.link(outside, path)
    else:
        name = {
            "digest": "artifact.sha256",
            "manifest": "manifest.json",
            "envelope": "envelope.json",
            "binding": "binding.json",
        }[unsafe]
        (snapshot / name).write_bytes(b"malformed synthetic artifact")
    before = snapshot.stat()
    with pytest.raises(VaultError):
        vault.put(artifact, idempotency_key="fixture")
    with pytest.raises(VaultError):
        vault.get("backup-beta04-1", **_VAULT_SCOPE)
    assert snapshot.stat().st_ino == before.st_ino


@_LINUX_VAULT
def test_vault_abandoned_stage_and_missing_atomic_primitive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    active = boundary.backup_root / "staging" / "put-abandoned"
    active.mkdir(mode=0o700)
    sentinel = active / "owned-by-another-writer"
    sentinel.write_bytes(b"synthetic active state")

    def unavailable(*args: object) -> None:
        raise OSError("synthetic unsupported renameat2")

    with monkeypatch.context() as patch:
        patch.setattr(stores, "_rename_noreplace", unavailable)
        with pytest.raises(VaultError):
            vault.put(_fixture_artifact(), idempotency_key="fixture")
    assert sentinel.read_bytes() == b"synthetic active state"
    assert not _snapshot_path(boundary).exists()
    with pytest.raises(VaultError):
        vault.get("backup-beta04-1", **_VAULT_SCOPE)
    vault.put(_fixture_artifact(), idempotency_key="fixture")
    assert sentinel.read_bytes() == b"synthetic active state"


@_LINUX_VAULT
def test_vault_reaps_private_uuid_named_crash_abandoned_stage(tmp_path: Path) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    stale = boundary.backup_root / "staging" / ("put-" + "a" * 32)
    snapshot = stale / "snapshot"
    snapshot.mkdir(mode=0o700, parents=True)
    partial = snapshot / "manifest.json"
    partial.write_bytes(b"synthetic interrupted manifest")
    partial.chmod(0o600)

    artifact = _fixture_artifact()
    vault.put(artifact, idempotency_key="fixture")

    assert not stale.exists()
    assert vault.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
def test_vault_does_not_follow_symlink_abandoned_stage(tmp_path: Path) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    sentinel = outside / "owned-by-another-writer"
    sentinel.write_bytes(b"synthetic external state")
    stale = boundary.backup_root / "staging" / ("put-" + "b" * 32)
    stale.symlink_to(outside, target_is_directory=True)

    with pytest.raises(VaultError, match="not a directory"):
        vault.put(_fixture_artifact(), idempotency_key="fixture")

    assert stale.is_symlink()
    assert sentinel.read_bytes() == b"synthetic external state"


def _process_put(root: Path, artifact: BackupArtifact, key: str = "fixture") -> str:
    vault = FilesystemImmutableVault(BackupFilesystemBoundary.for_test(root), _destination())
    try:
        return "duplicate" if vault.put(artifact, idempotency_key=key).idempotent else "created"
    except stores.DuplicateArtifactError:
        return "conflict"


@_LINUX_VAULT
@pytest.mark.parametrize("different", [False, True])
def test_vault_concurrent_process_puts_never_replace_final(tmp_path: Path, different: bool) -> None:
    root = tmp_path / "vault"
    boundary = BackupFilesystemBoundary.for_test(root)
    FilesystemImmutableVault(boundary, _destination())
    first = _fixture_artifact()
    second = (
        BackupArtifact.build(first.manifest, replace(first.envelope, ciphertext=b"synthetic"))
        if different
        else first
    )
    with multiprocessing.get_context("fork").Pool(2) as pool:
        results = pool.starmap(_process_put, [(root, first), (root, second)])
    assert sorted(results) == (["conflict", "created"] if different else ["created", "duplicate"])
    saved = FilesystemImmutableVault(boundary, _destination()).get(
        "backup-beta04-1", **_VAULT_SCOPE
    )
    assert saved in (first, second)


@_LINUX_VAULT
def test_vault_reader_delete_race_is_serialized(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    reader = FilesystemImmutableVault(boundary, _destination())
    deleter = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    reader.put(artifact, idempotency_key="fixture")
    entered, release, deleting = Event(), Event(), Event()
    original = reader._read_snapshot

    def held_read(fd: int, scope: tuple[str, str, str, str | None]) -> tuple[BackupArtifact, bytes]:
        entered.set()
        assert release.wait(5)
        return original(fd, scope)

    def delete() -> None:
        deleting.set()
        deleter.delete("backup-beta04-1", **_VAULT_SCOPE, now=NOW + timedelta(days=8))

    monkeypatch.setattr(reader, "_read_snapshot", held_read)
    with ThreadPoolExecutor(2) as pool:
        read = pool.submit(reader.get, "backup-beta04-1", **_VAULT_SCOPE)
        assert entered.wait(5)
        removal = pool.submit(delete)
        try:
            assert deleting.wait(5)
            assert not removal.done()
        finally:
            release.set()
        assert read.result(timeout=5) == artifact
        removal.result(timeout=5)
    with pytest.raises(VaultError):
        deleter.get("backup-beta04-1", **_VAULT_SCOPE)


@_LINUX_VAULT
def test_atomic_primitive_cannot_replace_even_an_empty_final_directory(tmp_path: Path) -> None:
    source = tmp_path / "source"
    final = tmp_path / "final"
    source.mkdir(mode=0o700)
    final.mkdir(mode=0o700)
    (source / "fixture").write_bytes(b"synthetic sealed state")
    identity = final.stat().st_ino
    parent = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(FileExistsError):
            stores._rename_noreplace(parent, "source", parent, "final")
    finally:
        os.close(parent)
    assert final.stat().st_ino == identity
    assert not list(final.iterdir())
    assert (source / "fixture").read_bytes() == b"synthetic sealed state"


@_LINUX_VAULT
def test_publication_sync_order_and_private_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    events: list[tuple[str, str]] = []
    sync, rename = os.fsync, stores._rename_noreplace

    def trace_sync(fd: int) -> None:
        path = os.readlink(f"/proc/self/fd/{fd}")
        events.append(("sync", path))
        sync(fd)

    def trace_rename(source: int, name: str, destination: int, final: str) -> None:
        events.append(("rename", name))
        rename(source, name, destination, final)

    monkeypatch.setattr(os, "fsync", trace_sync)
    monkeypatch.setattr(stores, "_rename_noreplace", trace_rename)
    artifact = _fixture_artifact()
    vault.put(artifact, idempotency_key="fixture")
    reservation_commit = events.index(("rename", "reservation.json"))
    snapshot_commit = events.index(("rename", "snapshot"))
    assert reservation_commit < snapshot_commit
    reservations = boundary.backup_root.joinpath(*stores._KEY_RESERVATION_PARTS)
    assert ("sync", str(reservations)) in events[reservation_commit:snapshot_commit]
    marker_commit = events.index(("rename", "marker.json"))
    for name in vault._SNAPSHOT_FILES:
        assert any(
            kind == "sync" and path.endswith("/snapshot/" + name)
            for kind, path in events[:snapshot_commit]
        )
    assert any(
        kind == "sync" and path.endswith("/snapshot") for kind, path in events[:snapshot_commit]
    )
    assert ("sync", str(_snapshot_path(boundary).parent)) in events[snapshot_commit:marker_commit]
    assert ("sync", str(_marker_path(boundary).parent)) in events[marker_commit:]
    for path in _snapshot_path(boundary).iterdir():
        info = path.stat()
        assert stat.S_IMODE(info.st_mode) == 0o600
        assert info.st_uid == os.geteuid() and info.st_nlink == 1
    binding = (_snapshot_path(boundary) / "binding.json").read_bytes()
    assert b"fixture" not in binding
    assert stat.S_IMODE(_snapshot_path(boundary).stat().st_mode) == 0o700
    with pytest.raises(RetentionLockedError):
        vault.delete("backup-beta04-1", **_VAULT_SCOPE, now=NOW)


@_LINUX_VAULT
@pytest.mark.parametrize("parent", ["staging", "snapshots"])
def test_parent_swap_during_rename_cannot_redirect_publication(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    parent: str,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    original = stores._rename_noreplace
    swapped = False

    def swap(source: int, name: str, destination: int, final: str) -> None:
        nonlocal swapped
        if name == "snapshot" and not swapped:
            swapped = True
            if parent == "staging":
                directory = boundary.backup_root / "staging"
            else:
                directory = _snapshot_path(boundary).parent
            directory.rename(directory.with_name("held-original"))
            directory.symlink_to(outside, target_is_directory=True)
        original(source, name, destination, final)

    monkeypatch.setattr(stores, "_rename_noreplace", swap)
    if parent == "snapshots":
        with pytest.raises(VaultError):
            vault.put(artifact, idempotency_key="fixture")
    else:
        # The staging pathname is never used again once its fd is held.
        vault.put(artifact, idempotency_key="fixture")
        assert vault.get("backup-beta04-1", **_VAULT_SCOPE) == artifact
    assert swapped
    assert not list(outside.iterdir())


@_LINUX_VAULT
@pytest.mark.parametrize("field", ["tenant_id", "application_id", "target_reference"])
def test_vault_cross_scope_delete_never_modifies_original(tmp_path: Path, field: str) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    vault.put(artifact, idempotency_key="fixture")
    foreign = {**_VAULT_SCOPE, field: "foreign-scope"}
    with pytest.raises(VaultError):
        vault.delete("backup-beta04-1", **foreign, now=NOW + timedelta(days=8))
    assert vault.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@pytest.mark.parametrize(
    "advertised,payload,accepted", [(8, b"a" * 8, True), (9, b"a" * 9, False), (1, b"a" * 9, False)]
)
def test_descriptor_reads_reject_oversize_and_growth_with_a_bounded_read(
    monkeypatch: pytest.MonkeyPatch,
    advertised: int,
    payload: bytes,
    accepted: bool,
) -> None:
    reads: list[int] = []

    @contextmanager
    def directory(*args: object, **kwargs: object) -> Iterator[int]:
        yield 101

    def read(size: int) -> bytes:
        reads.append(size)
        assert size == 9
        return payload[:size]

    @contextmanager
    def stream(*args: object, **kwargs: object) -> Iterator[SimpleNamespace]:
        yield SimpleNamespace(fileno=lambda: 102, read=read)

    monkeypatch.setattr(stores, "_directory_descriptor", directory)
    monkeypatch.setattr(os, "open", lambda *args, **kwargs: 102)
    monkeypatch.setattr(os, "fdopen", stream)
    monkeypatch.setattr(
        os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=0,
            st_nlink=1,
            st_size=advertised,
        ),
    )
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(os, "O_NOFOLLOW", 0, raising=False)
    monkeypatch.setattr(os, "O_NONBLOCK", 0, raising=False)
    path = stores._DescriptorPath(101, ("manifest.json",))
    if accepted:
        assert path.read_bytes(max_bytes=8) == payload
    else:
        with pytest.raises(VaultError, match="size limit"):
            path.read_bytes(max_bytes=8)
    assert reads == ([] if advertised > 8 else [9])


def test_descriptor_missing_marker_raises_vault_error(monkeypatch: pytest.MonkeyPatch) -> None:
    @contextmanager
    def directory(*args: object, **kwargs: object) -> Iterator[int]:
        yield 101

    def missing(*args: object, **kwargs: object) -> int:
        raise FileNotFoundError("synthetic absent marker")

    monkeypatch.setattr(stores, "_directory_descriptor", directory)
    monkeypatch.setattr(os, "open", missing)
    monkeypatch.setattr(os, "O_NOFOLLOW", 0, raising=False)
    monkeypatch.setattr(os, "O_NONBLOCK", 0, raising=False)
    with pytest.raises(VaultError, match="file is missing") as caught:
        stores._DescriptorPath(101, ("backup-fixture.json",)).read_bytes()
    assert isinstance(caught.value.__cause__, FileNotFoundError)


@pytest.mark.parametrize("limit_name", ["_MAX_MANIFEST_BYTES", "_MAX_ENVELOPE_BYTES"])
def test_vault_oversized_input_is_rejected_before_staging(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    limit_name: str,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    monkeypatch.setattr(stores, limit_name, 16)
    with pytest.raises(VaultError, match="size limit"):
        vault.put(artifact, idempotency_key="fixture")
    assert not list((boundary.backup_root / "staging").iterdir())
    assert not list((boundary.backup_root / "snapshots").iterdir())


@_LINUX_VAULT
@pytest.mark.parametrize(
    "name", ["manifest.json", "envelope.json", "artifact.sha256", "binding.json", "marker"]
)
def test_persisted_file_caps_fail_closed_without_replacement(tmp_path: Path, name: str) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    vault.put(artifact, idempotency_key="fixture")
    limits = {
        "manifest.json": stores._MAX_MANIFEST_BYTES,
        "envelope.json": stores._MAX_ENVELOPE_BYTES,
        "artifact.sha256": 64,
        "binding.json": stores._MAX_BINDING_BYTES,
        "marker": stores._MAX_MANIFEST_BYTES,
    }
    path = _marker_path(boundary) if name == "marker" else _snapshot_path(boundary) / name
    identity = path.stat().st_ino
    with path.open("r+b") as stream:
        stream.truncate(limits[name] + 1)  # sparse synthetic oversized artifact
    with pytest.raises(VaultError, match="size limit"):
        vault.get("backup-beta04-1", **_VAULT_SCOPE)
    with pytest.raises(VaultError):
        vault.put(artifact, idempotency_key="fixture")
    assert path.stat().st_ino == identity


def _other_scope_artifact(artifact: BackupArtifact, field: str) -> BackupArtifact:
    if field == "backup_id":
        manifest = replace(artifact.manifest, backup_id="backup-other-id")
    else:
        current = artifact.manifest.target
        target = replace(
            current,
            tenant_id="other-scope" if field == "tenant_id" else current.tenant_id,
            application_id="other-scope" if field == "application_id" else current.application_id,
            target_reference="other-scope"
            if field == "target_reference"
            else current.target_reference,
        )
        manifest = replace(artifact.manifest, target=target)
    return BackupArtifact.build(manifest, artifact.envelope)


@_LINUX_VAULT
@pytest.mark.parametrize("field", ["backup_id", "target_reference", "tenant_id", "application_id"])
@pytest.mark.parametrize("deleted", [False, True])
def test_key_reservation_rejects_cross_scope_reopen_and_survives_delete(
    tmp_path: Path,
    field: str,
    deleted: bool,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    artifact = _fixture_artifact()
    vault = FilesystemImmutableVault(boundary, _destination())
    vault.put(artifact, idempotency_key="fixture")
    if deleted:
        vault.delete("backup-beta04-1", **_VAULT_SCOPE, now=NOW + timedelta(days=8))
    reopened = FilesystemImmutableVault(boundary, _destination())
    with pytest.raises(stores.DuplicateArtifactError):
        reopened.put(_other_scope_artifact(artifact, field), idempotency_key="fixture")
    if not deleted:
        assert reopened.put(artifact, idempotency_key="fixture").idempotent
        assert reopened.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
@pytest.mark.parametrize("field", ["backup_id", "target_reference"])
def test_key_reservation_serializes_cross_scope_processes(tmp_path: Path, field: str) -> None:
    root = tmp_path / "vault"
    FilesystemImmutableVault(BackupFilesystemBoundary.for_test(root), _destination())
    artifact = _fixture_artifact()
    other = _other_scope_artifact(artifact, field)
    with multiprocessing.get_context("fork").Pool(2) as pool:
        results = pool.starmap(_process_put, [(root, artifact), (root, other)])
    assert sorted(results) == ["conflict", "created"]


@_LINUX_VAULT
@pytest.mark.parametrize("field", ["backup_id", "target_reference"])
def test_existing_unindexed_snapshot_binding_cannot_be_bypassed_after_reopen(
    tmp_path: Path,
    field: str,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    artifact = _fixture_artifact()
    vault = FilesystemImmutableVault(boundary, _destination())
    vault.put(artifact, idempotency_key="fixture")
    # Model the previous candidate, which persisted the snapshot binding but
    # had no global key reservations. Never silently start a fresh key index.
    reservation = boundary.backup_root.joinpath(*stores._KEY_RESERVATION_PARTS)
    for path in reservation.iterdir():
        path.unlink()
    reopened = FilesystemImmutableVault(boundary, _destination())
    with pytest.raises(stores.DuplicateArtifactError):
        reopened.put(_other_scope_artifact(artifact, field), idempotency_key="fixture")
    assert reopened.put(artifact, idempotency_key="fixture").idempotent


@_LINUX_VAULT
def test_orphan_reservation_is_exact_retry_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    artifact = _fixture_artifact()
    vault = FilesystemImmutableVault(boundary, _destination())
    original = stores._rename_noreplace

    def stop(source: int, name: str, destination: int, final: str) -> None:
        if name == "snapshot":
            raise OSError("synthetic interruption after durable key reservation")
        original(source, name, destination, final)

    with monkeypatch.context() as patch:
        patch.setattr(stores, "_rename_noreplace", stop)
        with pytest.raises(VaultError):
            vault.put(artifact, idempotency_key="fixture")
    assert not _snapshot_path(boundary).exists()
    reopened = FilesystemImmutableVault(boundary, _destination())
    changed = BackupArtifact.build(
        artifact.manifest, replace(artifact.envelope, ciphertext=b"synthetic")
    )
    conflicts = [
        _other_scope_artifact(artifact, field)
        for field in ("backup_id", "target_reference", "tenant_id", "application_id")
    ]
    for conflict in (*conflicts, changed):
        with pytest.raises(stores.DuplicateArtifactError):
            reopened.put(conflict, idempotency_key="fixture")
    # The original reservation owns this scope before a snapshot exists.
    for conflict in (artifact, changed):
        with pytest.raises(stores.DuplicateArtifactError):
            reopened.put(conflict, idempotency_key="different-key")
    # A different target and key are independent; the old key is still pinned.
    other = _other_scope_artifact(artifact, "target_reference")
    assert not reopened.put(other, idempotency_key="different-key").idempotent
    assert not reopened.put(artifact, idempotency_key="fixture").idempotent
    assert reopened.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
@pytest.mark.parametrize("unsafe", ["malformed", "oversize", "symlink", "hardlink"])
def test_key_reservation_corruption_is_not_replaced(tmp_path: Path, unsafe: str) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    artifact = _fixture_artifact()
    vault = FilesystemImmutableVault(boundary, _destination())
    vault.put(artifact, idempotency_key="fixture")
    vault.delete("backup-beta04-1", **_VAULT_SCOPE, now=NOW + timedelta(days=8))
    reservation = next(boundary.backup_root.joinpath(*stores._KEY_RESERVATION_PARTS).iterdir())
    if unsafe in {"malformed", "oversize"}:
        reservation.write_bytes(
            b"x" * (stores._MAX_BINDING_BYTES + 1) if unsafe == "oversize" else b"{"
        )
    else:
        outside = tmp_path / "outside"
        outside.write_bytes(reservation.read_bytes())
        outside.chmod(0o600)
        reservation.unlink()
        if unsafe == "symlink":
            reservation.symlink_to(outside)
        else:
            os.link(outside, reservation)
    identity = reservation.lstat().st_ino
    with pytest.raises(VaultError):
        FilesystemImmutableVault(boundary, _destination()).put(
            _other_scope_artifact(artifact, "backup_id"), idempotency_key="fixture"
        )
    assert reservation.lstat().st_ino == identity
    assert not _snapshot_path(boundary).exists()


@_LINUX_VAULT
def test_key_collision_scan_exhaustion_is_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    artifact = _fixture_artifact()
    vault = FilesystemImmutableVault(boundary, _destination())
    vault.put(artifact, idempotency_key="fixture")
    monkeypatch.setattr(stores, "_MAX_KEY_SCAN_ENTRIES", 2)
    with pytest.raises(VaultError, match="entry limit"):
        vault.put(_other_scope_artifact(artifact, "backup_id"), idempotency_key="other-key")
    assert vault.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
@pytest.mark.parametrize("orphan", [False, True])
def test_scope_reservation_serializes_different_key_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, orphan: bool
) -> None:
    root = tmp_path / "vault"
    boundary = BackupFilesystemBoundary.for_test(root)
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    if orphan:
        original = stores._rename_noreplace

        def stop(source: int, name: str, destination: int, final: str) -> None:
            if name == "snapshot":
                # Model a process dying without context-manager cleanup.
                os._exit(23)
            original(source, name, destination, final)

        with monkeypatch.context() as patch:
            patch.setattr(stores, "_rename_noreplace", stop)
            process = multiprocessing.get_context("fork").Process(
                target=_process_put, args=(root, artifact)
            )
            process.start()
            process.join(20)
            assert process.exitcode == 23
        assert not _snapshot_path(boundary).exists()
    with multiprocessing.get_context("fork").Pool(2) as pool:
        results = pool.starmap(
            _process_put, [(root, artifact, "fixture"), (root, artifact, "different-key")]
        )
    assert sorted(results) == ["conflict", "created"]
    assert vault.get("backup-beta04-1", **_VAULT_SCOPE) == artifact


@_LINUX_VAULT
@pytest.mark.parametrize(
    "point", ["tombstone", "marker", "artifact.sha256", "envelope.json", "rmdir"]
)
@pytest.mark.parametrize("crash", [False, True])
def test_delete_interruption_is_scope_bound_and_retryable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, point: str, crash: bool
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    vault.put(artifact, idempotency_key="fixture")
    other = _other_scope_artifact(artifact, "target_reference")
    vault.put(other, idempotency_key="other-key")
    snapshot = _snapshot_path(boundary)
    marker = _marker_path(boundary)
    original_unlink, original_rmdir = os.unlink, os.rmdir
    original_rename = stores._rename_noreplace
    expired = NOW + timedelta(days=8)

    def stop() -> None:
        if crash:
            os._exit(24)
        raise OSError("synthetic delete interruption")

    def unlink(path: str, *, dir_fd: int | None = None) -> None:
        original_unlink(path, dir_fd=dir_fd)
        if path == (marker.name if point == "marker" else point):
            stop()

    def rmdir(path: str, *, dir_fd: int | None = None) -> None:
        original_rmdir(path, dir_fd=dir_fd)
        if point == "rmdir" and path == artifact.manifest.backup_id:
            stop()

    def rename(source: int, name: str, destination: int, final: str) -> None:
        original_rename(source, name, destination, final)
        if point == "tombstone" and name == "deletion.json":
            stop()

    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", unlink)
        patch.setattr(os, "rmdir", rmdir)
        patch.setattr(stores, "_rename_noreplace", rename)
        if crash:
            process = multiprocessing.get_context("fork").Process(
                target=vault.delete,
                args=(artifact.manifest.backup_id,),
                kwargs={**_VAULT_SCOPE, "now": expired},
            )
            process.start()
            process.join(20)
            assert process.exitcode == 24
        else:
            with pytest.raises(VaultError):
                vault.delete("backup-beta04-1", **_VAULT_SCOPE, now=expired)
    assert marker.exists() is (point == "tombstone")
    reopened = FilesystemImmutableVault(boundary, _destination())
    with pytest.raises(VaultError):
        reopened.get("backup-beta04-1", **_VAULT_SCOPE)
    # A retry cannot bypass the original retention deadline or change scope.
    with pytest.raises(RetentionLockedError):
        reopened.delete("backup-beta04-1", **_VAULT_SCOPE, now=NOW)
    for field in ("tenant_id", "application_id", "target_reference"):
        with pytest.raises(VaultError):
            reopened.delete("backup-beta04-1", **{**_VAULT_SCOPE, field: "foreign"}, now=expired)
    assert (
        reopened.get("backup-beta04-1", **{**_VAULT_SCOPE, "target_reference": "other-scope"})
        == other
    )
    for _ in range(2):
        reopened.delete("backup-beta04-1", **_VAULT_SCOPE, now=expired)
    assert not snapshot.exists()
    with pytest.raises(VaultError, match="deleted"):
        reopened.put(artifact, idempotency_key="fixture")
    assert (
        reopened.get("backup-beta04-1", **{**_VAULT_SCOPE, "target_reference": "other-scope"})
        == other
    )


@_LINUX_VAULT
@pytest.mark.parametrize(
    "unsafe", ["replacement", "extra-file", "wrong-scope", "malformed", "symlink", "hardlink"]
)
def test_delete_recovery_never_collects_unrelated_or_unsafe_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, unsafe: str
) -> None:
    boundary = BackupFilesystemBoundary.for_test(tmp_path / "vault")
    vault = FilesystemImmutableVault(boundary, _destination())
    artifact = _fixture_artifact()
    vault.put(artifact, idempotency_key="fixture")
    snapshot, marker = _snapshot_path(boundary), _marker_path(boundary)
    original = os.unlink

    def stop(path: str, *, dir_fd: int | None = None) -> None:
        original(path, dir_fd=dir_fd)
        if path == marker.name:
            raise OSError("synthetic interruption after marker removal")

    with monkeypatch.context() as patch:
        patch.setattr(os, "unlink", stop)
        with pytest.raises(VaultError):
            vault.delete("backup-beta04-1", **_VAULT_SCOPE, now=NOW + timedelta(days=8))
    tombstone = marker.with_name(marker.name + ".deleted")
    sentinel = tmp_path / "unrelated"
    sentinel.write_bytes(b"public sentinel")
    sentinel.chmod(0o600)
    if unsafe == "replacement":
        snapshot.rename(snapshot.with_name("held-original"))
        snapshot.mkdir(mode=0o700)
        (snapshot / "manifest.json").write_bytes(b"public sentinel")
        (snapshot / "manifest.json").chmod(0o600)
    elif unsafe == "extra-file":
        (snapshot / "unrelated").write_bytes(b"public sentinel")
    elif unsafe == "wrong-scope":
        other = _other_scope_artifact(artifact, "target_reference")
        vault.put(other, idempotency_key="other-key")
        vault.delete(
            "backup-beta04-1",
            **{**_VAULT_SCOPE, "target_reference": "other-scope"},
            now=NOW + timedelta(days=8),
        )
        other_marker = boundary.manifest_path(
            "tenant-appcare-1",
            "appcare-test-app",
            "backup-beta04-1",
            target_reference="other-scope",
        )
        tombstone.write_bytes(other_marker.with_name(other_marker.name + ".deleted").read_bytes())
    elif unsafe == "malformed":
        tombstone.write_bytes(b"{")
    else:
        candidate = snapshot / "envelope.json"
        candidate.unlink()
        if unsafe == "symlink":
            candidate.symlink_to(sentinel)
        else:
            os.link(sentinel, candidate)
    before = sorted(path.name for path in snapshot.iterdir())
    with pytest.raises(VaultError):
        FilesystemImmutableVault(boundary, _destination()).delete(
            "backup-beta04-1", **_VAULT_SCOPE, now=NOW + timedelta(days=8)
        )
    assert sorted(path.name for path in snapshot.iterdir()) == before
    assert sentinel.read_bytes() == b"public sentinel"
