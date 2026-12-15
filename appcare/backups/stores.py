"""Safe AppCare vault implementations and explicit cloud boundaries."""

from __future__ import annotations

import base64
import ctypes
import errno
import hashlib
import json
import os
import stat
import sys
import uuid
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from .contracts import (
    BackupBoundaryError,
    BackupDestination,
    BackupTarget,
    _safe_reference,
    utc,
    validate_backup_id,
    validate_path_segment,
)
from .models import (
    BackupArtifact,
    BackupManifest,
    ComponentDigest,
    EncryptedEnvelope,
    VaultReceipt,
)
from .paths import BackupFilesystemBoundary

if os.name == "posix":
    import fcntl

_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_ENVELOPE_BYTES = 64 * 1024 * 1024
_MAX_BINDING_BYTES = 4096
_MAX_KEY_SCAN_ENTRIES = 10_000
# Leading dot cannot collide with a public job ID (validated path segment).
_KEY_RESERVATION_PARTS = ("jobs", ".vault-idempotency")


def _rename_noreplace(source: int, name: str, destination: int, final: str) -> None:
    """Linux atomic publication; never fall back to a clobbering rename."""
    if sys.platform != "linux":
        raise VaultError("durable vault publication requires Linux renameat2")
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as exc:
        raise VaultError("atomic no-replace publication is unavailable") from exc
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(source, os.fsencode(name), destination, os.fsencode(final), 1) != 0:
        code = ctypes.get_errno()
        if code == errno.EEXIST:
            raise FileExistsError(code, "vault entry already exists")
        raise OSError(code, "atomic no-replace publication failed")


class VaultError(RuntimeError):
    """A backup vault could not complete a requested operation."""


class RetentionLockedError(VaultError):
    """Deletion was attempted before the immutable retention deadline."""


class DuplicateArtifactError(VaultError):
    """An idempotency key or backup ID already represents another artifact."""


class VaultUnavailableError(VaultError):
    """The external vault is intentionally unavailable or not configured."""


def _now(value: datetime | None) -> datetime:
    return utc(value or datetime.now(UTC))


def _scope(
    backup_id: str,
    tenant_id: str,
    application_id: str,
    target_reference: str | None,
) -> tuple[str, str, str, str | None]:
    try:
        if target_reference is not None:
            _safe_reference(target_reference, field="vault target_reference")
        return (
            validate_path_segment(tenant_id, field="vault tenant_id"),
            validate_path_segment(application_id, field="vault application_id"),
            validate_backup_id(backup_id),
            target_reference,
        )
    except BackupBoundaryError as exc:
        raise VaultError(str(exc)) from exc


@contextmanager
def _directory_descriptor(
    root: int, parts: tuple[str, ...], *, create: bool = False, ancestry: bool = False
) -> Iterator[int]:
    """Walk from an already trusted descriptor, never resolving a symlink."""
    descriptor = os.dup(root)
    try:
        root_info = os.fstat(descriptor)
        if not ancestry and (root_info.st_uid != os.geteuid() or root_info.st_mode & 0o077):
            raise VaultError("vault root requires private owner permissions")
        for part in parts:
            if part in {"", ".", ".."} or "/" in part:
                raise VaultError("invalid vault directory segment")
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                # Persist every new ancestor, including on a retry following
                # an earlier interrupted mkdir/fsync. File fsync is insufficient.
                os.fsync(descriptor)
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            if ancestry:
                # Root-owned sticky temporary ancestors are safe for private test roots.
                trusted = info.st_uid in {0, os.geteuid()}
                writable = info.st_mode & 0o022
                sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
                if not trusted or (writable and not sticky):
                    raise VaultError("untrusted vault ancestry")
            elif info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise VaultError("vault directories require private owner permissions")
        if create:
            os.fsync(descriptor)
        yield descriptor
    except OSError as exc:
        raise VaultError("unsafe or unavailable vault directory") from exc
    finally:
        os.close(descriptor)


class _DescriptorPath:
    """Small internal path interface whose IO is relative to the pinned vault root."""

    def __init__(self, root: int, parts: tuple[str, ...]) -> None:
        self.root = root
        self.parts = parts

    @property
    def parent(self) -> _DescriptorPath:
        return _DescriptorPath(self.root, self.parts[:-1])

    def mkdir(self, *, parents: bool, exist_ok: bool, mode: int) -> None:
        del parents, exist_ok, mode
        with _directory_descriptor(self.root, self.parts, create=True):
            pass

    def _stat(self) -> os.stat_result | None:
        with _directory_descriptor(self.root, self.parts[:-1]) as parent:
            try:
                info = os.stat(self.parts[-1], dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return None
            if stat.S_ISLNK(info.st_mode):
                raise VaultError("vault entry is a symlink")
            return info

    def exists(self) -> bool:
        # Missing parents also mean absence; unsafe parents must still fail closed.
        try:
            return self._stat() is not None
        except VaultError as exc:
            if isinstance(exc.__cause__, FileNotFoundError):
                return False
            raise

    def is_dir(self) -> bool:
        info = self._stat()
        return info is not None and stat.S_ISDIR(info.st_mode)

    def is_file(self) -> bool:
        info = self._stat()
        return info is not None and stat.S_ISREG(info.st_mode)

    def read_bytes(self, *, max_bytes: int = _MAX_MANIFEST_BYTES) -> bytes:
        with _directory_descriptor(self.root, self.parts[:-1]) as parent:
            try:
                descriptor = os.open(
                    self.parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
                )
            except FileNotFoundError as exc:
                raise VaultError("backup artifact file is missing") from exc
            with os.fdopen(descriptor, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077
                    or info.st_nlink != 1
                ):
                    raise VaultError("unsafe vault artifact file")
                if not 0 <= info.st_size <= max_bytes:
                    raise VaultError("persisted backup artifact exceeds size limit")
                # fstat is only an early rejection. A file growing after it
                # must never turn a corrupt artifact into an unbounded read.
                payload = stream.read(max_bytes + 1)
                if len(payload) > max_bytes:
                    raise VaultError("persisted backup artifact exceeds size limit")
                return payload

    def read_text(self, *, encoding: str) -> str:
        return self.read_bytes().decode(encoding)

    def write_private(self, payload: bytes) -> None:
        with _directory_descriptor(self.root, self.parts[:-1]) as parent:
            descriptor = os.open(
                self.parts[-1],
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=parent,
            )
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())

    def unlink(self) -> None:
        with _directory_descriptor(self.root, self.parts[:-1]) as parent:
            os.unlink(self.parts[-1], dir_fd=parent)

    def rmdir(self) -> None:
        with _directory_descriptor(self.root, self.parts[:-1]) as parent:
            os.rmdir(self.parts[-1], dir_fd=parent)


def _write_private(path: Path | _DescriptorPath, payload: bytes) -> None:
    """Create one sensitive artifact file without following an existing path."""

    if isinstance(path, _DescriptorPath):
        try:
            path.write_private(payload)
        except OSError as exc:
            raise VaultError("backup artifact file cannot be created") from exc
        return
    file_path = os.fspath(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        descriptor = os.open(file_path, flags, 0o600)
    except FileExistsError as exc:
        raise VaultError("backup artifact file already exists") from exc
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


class InMemoryImmutableVault:
    """Deterministic, non-external vault used only by controlled tests."""

    def __init__(self, destination: BackupDestination) -> None:
        if destination.provider != "isolated-test-vault":
            raise ValueError("in-memory vault is only for the isolated test provider")
        self.destination = destination
        self._artifacts: dict[tuple[str, str, str, str | None], BackupArtifact] = {}
        self._idempotency: dict[str, tuple[str, str, str, str | None]] = {}

    def put(self, artifact: BackupArtifact, *, idempotency_key: str) -> VaultReceipt:
        scope = _scope(
            artifact.manifest.backup_id,
            artifact.manifest.target.tenant_id,
            artifact.manifest.target.application_id,
            artifact.manifest.target.target_reference,
        )
        existing_scope = self._idempotency.get(idempotency_key)
        if existing_scope is not None and existing_scope != scope:
            raise DuplicateArtifactError("idempotency key already belongs to another backup")
        existing = self._artifacts.get(scope)
        if existing is not None:
            if (
                existing.manifest.target.target_reference
                != artifact.manifest.target.target_reference
            ):
                raise DuplicateArtifactError("backup ID already belongs to another target")
            if existing.artifact_digest != artifact.artifact_digest:
                raise DuplicateArtifactError("backup ID already belongs to another artifact")
            return VaultReceipt(
                artifact.manifest.backup_id,
                self.destination.provider,
                f"memory://{self.destination.namespace}/{artifact.manifest.backup_id}",
                existing.artifact_digest,
                existing.manifest.destination.retention_until,
                idempotent=True,
            )
        self._artifacts[scope] = artifact
        self._idempotency[idempotency_key] = scope
        return VaultReceipt(
            artifact.manifest.backup_id,
            self.destination.provider,
            f"memory://{self.destination.namespace}/{artifact.manifest.backup_id}",
            artifact.artifact_digest,
            artifact.manifest.destination.retention_until,
        )

    def get(
        self,
        backup_id: str,
        *,
        tenant_id: str,
        application_id: str,
        target_reference: str | None,
    ) -> BackupArtifact:
        scope = _scope(backup_id, tenant_id, application_id, target_reference)
        try:
            artifact = self._artifacts[scope]
        except KeyError as exc:
            raise VaultError("backup artifact not found in tenant scope") from exc
        if artifact.manifest.target.target_reference != target_reference:
            raise VaultError("backup artifact target scope mismatch")
        return artifact

    def delete(
        self,
        backup_id: str,
        *,
        tenant_id: str,
        application_id: str,
        target_reference: str | None,
        now: datetime,
    ) -> None:
        scope = _scope(backup_id, tenant_id, application_id, target_reference)
        artifact = self.get(
            backup_id,
            tenant_id=tenant_id,
            application_id=application_id,
            target_reference=target_reference,
        )
        if _now(now) < _now(artifact.manifest.destination.retention_until):
            raise RetentionLockedError("backup retention is still locked")
        del self._artifacts[scope]


class UnavailableCloudVault:
    """Fail-closed placeholder for B2/Glacier until credentials are authorized."""

    def __init__(self, destination: BackupDestination, *, failure_code: str) -> None:
        if not destination.external:
            raise ValueError("unavailable cloud vault requires an external destination")
        if failure_code not in {
            "credentials_missing",
            "credentials_revoked",
            "provider_unavailable",
        }:
            raise ValueError("unsupported cloud vault failure code")
        self.destination = destination
        self.failure_code = failure_code

    def put(self, _artifact: BackupArtifact, *, idempotency_key: str) -> VaultReceipt:
        del idempotency_key
        raise VaultUnavailableError(self.failure_code)

    def get(
        self,
        _backup_id: str,
        *,
        tenant_id: str,
        application_id: str,
        target_reference: str | None,
    ) -> BackupArtifact:
        del tenant_id, application_id, target_reference
        raise VaultUnavailableError(self.failure_code)

    def delete(
        self,
        _backup_id: str,
        *,
        tenant_id: str,
        application_id: str,
        target_reference: str | None,
        now: datetime,
    ) -> None:
        del tenant_id, application_id, target_reference, now
        raise VaultUnavailableError(self.failure_code)


class FilesystemImmutableVault:
    """Immutable test-vault persistence inside an explicit AppCare boundary.

    This class is intentionally limited to the isolated test provider. It
    models local retention and tenant paths without claiming local disk is
    authoritative off-site storage.
    """

    _SNAPSHOT_FILES = frozenset(
        {"manifest.json", "envelope.json", "artifact.sha256", "binding.json"}
    )

    def __init__(
        self,
        filesystem: BackupFilesystemBoundary,
        destination: BackupDestination,
    ) -> None:
        if destination.provider != "isolated-test-vault":
            raise ValueError("filesystem vault is only for the isolated test provider")
        self.destination = destination
        self.filesystem = filesystem
        self._idempotency: dict[str, tuple[str, str, str, str | None]] = {}
        self._root_descriptor: int | None = None
        if os.name == "posix":
            anchor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                with _directory_descriptor(
                    anchor, filesystem.backup_root.parts[1:], create=True, ancestry=True
                ) as root:
                    info = os.fstat(root)
                    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                        raise VaultError("vault root requires private owner permissions")
                    self._root_descriptor = os.dup(root)
            finally:
                os.close(anchor)
            weakref.finalize(self, os.close, self._root_descriptor)
            for name in (
                "staging",
                "snapshots",
                "manifests",
                "restore-rehearsal",
                "jobs",
                "failed",
            ):
                with _directory_descriptor(self._root_descriptor, (name,), create=True):
                    pass
        else:
            self.filesystem.ensure_data_dirs()

    def _vault_path(self, path: Path) -> Path | _DescriptorPath:
        if self._root_descriptor is None:
            return path
        return _DescriptorPath(
            self._root_descriptor, path.relative_to(self.filesystem.backup_root).parts
        )

    @staticmethod
    def _require_target_reference(target_reference: str | None) -> str:
        if target_reference is None:
            raise VaultError("filesystem vault requires target_reference")
        return target_reference

    def _artifact_dir(
        self,
        backup_id: str,
        tenant_id: str,
        application_id: str,
        target_reference: str,
    ) -> Path | _DescriptorPath:
        try:
            return self._vault_path(
                self.filesystem.snapshot_path(
                    tenant_id,
                    application_id,
                    backup_id,
                    target_reference=target_reference,
                )
            )
        except BackupBoundaryError as exc:
            raise VaultError(str(exc)) from exc

    def _artifact_file(
        self,
        backup_id: str,
        tenant_id: str,
        application_id: str,
        filename: str,
        target_reference: str,
    ) -> Path | _DescriptorPath:
        if filename not in self._SNAPSHOT_FILES:
            raise VaultError("unsupported backup artifact filename")
        try:
            return self._vault_path(
                self.filesystem.snapshot_file(
                    tenant_id,
                    application_id,
                    backup_id,
                    filename,
                    target_reference=target_reference,
                )
            )
        except BackupBoundaryError as exc:
            raise VaultError(str(exc)) from exc

    def _manifest_path(
        self,
        backup_id: str,
        tenant_id: str,
        application_id: str,
        target_reference: str,
    ) -> Path | _DescriptorPath:
        try:
            return self._vault_path(
                self.filesystem.manifest_path(
                    tenant_id,
                    application_id,
                    backup_id,
                    target_reference=target_reference,
                )
            )
        except BackupBoundaryError as exc:
            raise VaultError(str(exc)) from exc

    def _decode_artifact(
        self,
        manifest_bytes: bytes,
        envelope_bytes: bytes,
        digest_bytes: bytes,
        *,
        backup_id: str,
        tenant_id: str,
        application_id: str,
        target_reference: str,
    ) -> BackupArtifact:
        try:
            manifest_data = json.loads(manifest_bytes.decode("utf-8"))
            target_data = manifest_data["target"]
            destination_data = manifest_data["destination"]
            target = BackupTarget(
                target_data["tenant_id"],
                target_data["application_id"],
                target_data["environment"],
                target_data["source_reference"],
                target_data.get("target_reference"),
            )
            if target.tenant_id != tenant_id or target.application_id != application_id:
                raise VaultError("backup artifact tenant scope mismatch")
            if target.target_reference != target_reference:
                raise VaultError("backup artifact target scope mismatch")
            destination = BackupDestination(
                destination_data["provider"],
                destination_data["namespace"],
                destination_data["region"],
                datetime.fromisoformat(destination_data["retention_until"]),
                destination_data["immutable"],
                destination_data.get("credential_reference"),
            )
            components = tuple(
                ComponentDigest(
                    component["name"],
                    component["kind"],
                    component["source_reference"],
                    component["size_bytes"],
                    component["sha256"],
                )
                for component in manifest_data["components"]
            )
            policy_data = manifest_data.get("filesystem_policy")
            if "filesystem_policy" in manifest_data and (
                not isinstance(policy_data, dict) or set(policy_data) != {"version", "digest"}
            ):
                raise VaultError("persisted filesystem policy binding is malformed")
            manifest = BackupManifest(
                manifest_data["backup_id"],
                target,
                destination,
                components,
                manifest_data["key_reference"],
                manifest_data["encryption_algorithm"],
                datetime.fromisoformat(manifest_data["created_at"]),
                datetime.fromisoformat(manifest_data["source_captured_at"]),
                manifest_data["rpo_target_seconds"],
                manifest_data["rto_target_seconds"],
                filesystem_policy_version=(
                    policy_data["version"] if policy_data is not None else None
                ),
                filesystem_policy_digest=(
                    policy_data["digest"] if policy_data is not None else None
                ),
            )
            envelope_data = json.loads(envelope_bytes.decode("utf-8"))
            envelope = EncryptedEnvelope(
                envelope_data["algorithm"],
                envelope_data["key_reference"],
                base64.b64decode(envelope_data["nonce"], validate=True),
                base64.b64decode(envelope_data["ciphertext"], validate=True),
            )
            artifact_digest = digest_bytes.decode("ascii")
            artifact = BackupArtifact(manifest, manifest_bytes, envelope, artifact_digest)
            if manifest.backup_id != backup_id:
                raise VaultError("backup artifact ID mismatch")
            self._validate_artifact(artifact)
            if envelope.canonical_bytes() != envelope_bytes:
                raise VaultError("backup envelope is not canonical")
            return artifact
        except VaultError:
            raise
        except (
            AttributeError,
            BackupBoundaryError,
            KeyError,
            TypeError,
            ValueError,
            OSError,
        ) as exc:
            raise VaultError("persisted backup artifact is malformed") from exc

    def _validate_artifact(self, artifact: BackupArtifact) -> None:
        manifest = artifact.manifest
        if (
            len(artifact.manifest_bytes) > _MAX_MANIFEST_BYTES
            or len(artifact.envelope.ciphertext) > _MAX_ENVELOPE_BYTES
            or len(artifact.envelope.canonical_bytes()) > _MAX_ENVELOPE_BYTES
        ):
            raise VaultError("backup artifact exceeds size limit")
        if (
            artifact.manifest_bytes != manifest.canonical_bytes()
            or artifact.artifact_digest != artifact.computed_digest
            or manifest.key_reference != artifact.envelope.key_reference
            or manifest.encryption_algorithm != artifact.envelope.algorithm
            or (
                manifest.destination.provider,
                manifest.destination.namespace,
                manifest.destination.region,
            )
            != (self.destination.provider, self.destination.namespace, self.destination.region)
        ):
            raise VaultError("backup artifact integrity or destination mismatch")

    @contextmanager
    def _locked(self) -> Iterator[int]:
        # Windows has no implementation of this durability/descriptor contract.
        # Keep reads/writes explicit and fail closed, rather than claiming that
        # the legacy Path fallback provides Linux publication guarantees.
        if self._root_descriptor is None or sys.platform != "linux":
            raise VaultError("durable vault operations require Linux renameat2")
        # An independent open description is essential: dup() would share flock
        # ownership and allow threads using this instance to bypass exclusion.
        descriptor = os.open(
            ".",
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=self._root_descriptor,
        )
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            with _directory_descriptor(descriptor, ()):
                yield descriptor
        except OSError as exc:
            raise VaultError("vault operation could not be durably completed") from exc
        finally:
            os.close(descriptor)

    @contextmanager
    def _locations(
        self,
        root: int,
        scope: tuple[str, str, str, str | None],
        *,
        create: bool = False,
    ) -> Iterator[tuple[int, int, str]]:
        tenant, application, backup, target = scope
        required_target = self._require_target_reference(target)
        snapshot = self._artifact_dir(backup, tenant, application, required_target)
        marker = self._manifest_path(backup, tenant, application, required_target)
        if not isinstance(snapshot, _DescriptorPath) or not isinstance(marker, _DescriptorPath):
            raise VaultError("descriptor-relative vault is required")
        with (
            _directory_descriptor(root, snapshot.parts[:-1], create=create) as snapshots,
            _directory_descriptor(root, marker.parts[:-1], create=create) as manifests,
        ):
            yield snapshots, manifests, marker.parts[-1]

    @staticmethod
    def _binding(artifact: BackupArtifact, key_digest: str) -> bytes:
        target = artifact.manifest.target
        return json.dumps(
            {
                "version": 1,
                "scope": [
                    target.tenant_id,
                    target.application_id,
                    artifact.manifest.backup_id,
                    target.target_reference,
                ],
                "artifact_digest": artifact.artifact_digest,
                "idempotency_sha256": key_digest,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("ascii")

    @staticmethod
    def _decode_binding(
        binding: bytes,
    ) -> tuple[tuple[str, str, str, str | None], str, str]:
        try:
            data = json.loads(binding)
            if (
                not isinstance(data, dict)
                or set(data) != {"version", "scope", "artifact_digest", "idempotency_sha256"}
                or type(data["version"]) is not int
                or data["version"] != 1
                or not isinstance(data["scope"], list)
                or len(data["scope"]) != 4
                or not all(isinstance(value, str) for value in data["scope"])
            ):
                raise ValueError("invalid binding fields")
            tenant, application, backup, target = data["scope"]
            scope = _scope(backup, tenant, application, target)
            for name in ("artifact_digest", "idempotency_sha256"):
                value = data[name]
                if (
                    not isinstance(value, str)
                    or len(value) != 64
                    or any(byte not in "0123456789abcdef" for byte in value)
                ):
                    raise ValueError("invalid binding digest")
            if binding != json.dumps(
                data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("ascii"):
                raise ValueError("noncanonical binding")
            return scope, data["artifact_digest"], data["idempotency_sha256"]
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultError("persisted backup binding is malformed") from exc

    def _check_key_collisions(self, root: int, key_digest: str, binding: bytes) -> None:
        """Bootstrap older final snapshots without trusting a new empty index.

        Walk exactly the four namespace levels, lazily and with a hard global
        entry budget. Only bounded binding metadata is read. Unsafe, malformed
        or over-budget state denies the put; stages never claim keys here.
        """
        remaining = _MAX_KEY_SCAN_ENTRIES
        requested_scope, _, _ = self._decode_binding(binding)

        # The root flock serializes this scan with reservation publication.
        # A durable key claim ALSO owns its scope, even before a snapshot exists
        # or after deletion. This closes the crash gap without a second index
        # whose publication could itself be interrupted between the two claims.
        with _directory_descriptor(root, _KEY_RESERVATION_PARTS, create=True) as reservations:
            with os.scandir(reservations) as entries:
                for entry in entries:
                    remaining -= 1
                    if remaining < 0:
                        raise VaultError("vault key collision scan exceeds entry limit")
                    if (
                        len(entry.name) != 69
                        or not entry.name.endswith(".json")
                        or any(byte not in "0123456789abcdef" for byte in entry.name[:-5])
                    ):
                        raise VaultError("unsafe vault key reservation entry")
                    saved = _DescriptorPath(reservations, (entry.name,)).read_bytes(
                        max_bytes=_MAX_BINDING_BYTES
                    )
                    saved_scope, _, saved_key = self._decode_binding(saved)
                    if entry.name != saved_key + ".json":
                        raise VaultError("persisted key reservation name mismatch")
                    if (
                        saved_key == key_digest or saved_scope == requested_scope
                    ) and saved != binding:
                        raise DuplicateArtifactError(
                            "idempotency key or scope already belongs to another artifact"
                        )

        def visit(directory: int, parts: tuple[str, ...]) -> None:
            nonlocal remaining
            with os.scandir(directory) as entries:
                for entry in entries:
                    remaining -= 1
                    if remaining < 0:
                        raise VaultError("vault key collision scan exceeds entry limit")
                    try:
                        validate_path_segment(entry.name, field="vault key scan entry")
                    except BackupBoundaryError as exc:
                        raise VaultError("unsafe vault key scan entry") from exc
                    child_parts = (*parts, entry.name)
                    with _directory_descriptor(directory, (entry.name,)) as child:
                        if len(child_parts) < 4:
                            visit(child, child_parts)
                            continue
                        saved = _DescriptorPath(child, ("binding.json",)).read_bytes(
                            max_bytes=_MAX_BINDING_BYTES
                        )
                        scope, _, saved_key = self._decode_binding(saved)
                        expected = self._artifact_dir(
                            scope[2], scope[0], scope[1], self._require_target_reference(scope[3])
                        )
                        if not isinstance(expected, _DescriptorPath) or expected.parts != (
                            "snapshots",
                            *child_parts,
                        ):
                            raise VaultError("persisted backup binding scope mismatch")
                        if (
                            saved_key == key_digest or scope == requested_scope
                        ) and saved != binding:
                            raise DuplicateArtifactError(
                                "idempotency key already belongs to another artifact or scope"
                            )

        with _directory_descriptor(root, ("snapshots",)) as snapshots:
            visit(snapshots, ())

    def _reserve_key(self, root: int, stage: int, key_digest: str, binding: bytes) -> None:
        # Publish a full fsynced record atomically. Direct writes to the final
        # O_EXCL filename could leave an unreadable partial reservation after a
        # crash. Claims persist even after deletion and are never rolled back.
        with _directory_descriptor(root, _KEY_RESERVATION_PARTS, create=True) as reservations:
            name = key_digest + ".json"
            _write_private(_DescriptorPath(stage, ("reservation.json",)), binding)
            os.fsync(stage)
            try:
                _rename_noreplace(stage, "reservation.json", reservations, name)
            except FileExistsError:
                saved = _DescriptorPath(reservations, (name,)).read_bytes(
                    max_bytes=_MAX_BINDING_BYTES
                )
                self._decode_binding(saved)
                if saved != binding:
                    raise DuplicateArtifactError(
                        "idempotency key reservation conflicts with artifact or scope"
                    ) from None
            self._sync_private_file(reservations, name)
            os.fsync(reservations)
            os.fsync(stage)
            with _directory_descriptor(root, _KEY_RESERVATION_PARTS) as current:
                left, right = os.fstat(reservations), os.fstat(current)
                if (left.st_dev, left.st_ino) != (right.st_dev, right.st_ino):
                    raise VaultError("vault key reservation parent changed")

    def _read_snapshot(
        self,
        descriptor: int,
        scope: tuple[str, str, str, str | None],
    ) -> tuple[BackupArtifact, bytes]:
        if set(os.listdir(descriptor)) != self._SNAPSHOT_FILES:
            raise VaultError("persisted backup snapshot is incomplete or malformed")
        tenant, application, backup, target = scope
        artifact = self._decode_artifact(
            _DescriptorPath(descriptor, ("manifest.json",)).read_bytes(),
            _DescriptorPath(descriptor, ("envelope.json",)).read_bytes(
                max_bytes=_MAX_ENVELOPE_BYTES
            ),
            _DescriptorPath(descriptor, ("artifact.sha256",)).read_bytes(max_bytes=64),
            backup_id=backup,
            tenant_id=tenant,
            application_id=application,
            target_reference=self._require_target_reference(target),
        )
        binding = _DescriptorPath(descriptor, ("binding.json",)).read_bytes(
            max_bytes=_MAX_BINDING_BYTES
        )
        _, _, key_digest = self._decode_binding(binding)
        if binding != self._binding(artifact, key_digest):
            raise VaultError("persisted backup binding scope or digest mismatch")
        return artifact, binding

    @staticmethod
    def _sync_private_file(directory: int, name: str) -> None:
        file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            info = os.fstat(file)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
            ):
                raise VaultError("unsafe vault artifact file")
            os.fsync(file)
        finally:
            os.close(file)

    @staticmethod
    def _sync_snapshot(descriptor: int) -> None:
        for name in FilesystemImmutableVault._SNAPSHOT_FILES:
            FilesystemImmutableVault._sync_private_file(descriptor, name)
        os.fsync(descriptor)

    @staticmethod
    def _unlink_stale_stage_file(directory: int, name: str) -> None:
        before = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_uid != os.geteuid()
            or before.st_mode & 0o077
        ):
            raise VaultError("unsafe abandoned vault stage file")
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
        try:
            opened = os.fstat(descriptor)
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_nlink != 1
                or opened.st_uid != os.geteuid()
                or opened.st_mode & 0o077
                or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)
            ):
                raise VaultError("abandoned vault stage file changed during cleanup")
        finally:
            os.close(descriptor)
        os.unlink(name, dir_fd=directory)

    def _reap_abandoned_stages(self, staging: int) -> None:
        """Remove only recognized private stages while the vault lock is held."""

        changed = False
        for name in sorted(os.listdir(staging)):
            if (
                not name.startswith("put-")
                or len(name) != 36
                or any(byte not in "0123456789abcdef" for byte in name[4:])
            ):
                continue
            before = os.stat(name, dir_fd=staging, follow_symlinks=False)
            if not stat.S_ISDIR(before.st_mode):
                raise VaultError("abandoned vault stage is not a directory")
            stage = os.open(
                name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=staging,
            )
            try:
                opened = os.fstat(stage)
                current = os.stat(name, dir_fd=staging, follow_symlinks=False)
                if (
                    opened.st_uid != os.geteuid()
                    or opened.st_mode & 0o077
                    or not stat.S_ISDIR(opened.st_mode)
                    or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
                    or (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino)
                ):
                    raise VaultError("abandoned vault stage changed during cleanup")
                children = set(os.listdir(stage))
                allowed_stage_files = {"marker.json", "reservation.json", "deletion.json"}
                if not children <= (allowed_stage_files | {"snapshot"}):
                    raise VaultError("abandoned vault stage contains unexpected entries")
                if "snapshot" in children:
                    snapshot_info = os.stat("snapshot", dir_fd=stage, follow_symlinks=False)
                    if not stat.S_ISDIR(snapshot_info.st_mode):
                        raise VaultError("abandoned vault snapshot is not a directory")
                    snapshot = os.open(
                        "snapshot",
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                        dir_fd=stage,
                    )
                    try:
                        opened_snapshot = os.fstat(snapshot)
                        current_snapshot = os.stat("snapshot", dir_fd=stage, follow_symlinks=False)
                        if (
                            opened_snapshot.st_uid != os.geteuid()
                            or opened_snapshot.st_mode & 0o077
                            or not stat.S_ISDIR(opened_snapshot.st_mode)
                            or (opened_snapshot.st_dev, opened_snapshot.st_ino)
                            != (snapshot_info.st_dev, snapshot_info.st_ino)
                            or (current_snapshot.st_dev, current_snapshot.st_ino)
                            != (snapshot_info.st_dev, snapshot_info.st_ino)
                        ):
                            raise VaultError("abandoned vault snapshot changed during cleanup")
                        snapshot_files = set(os.listdir(snapshot))
                        if not snapshot_files <= self._SNAPSHOT_FILES:
                            raise VaultError("abandoned vault snapshot contains unexpected entries")
                        for child in sorted(snapshot_files):
                            self._unlink_stale_stage_file(snapshot, child)
                    finally:
                        os.close(snapshot)
                    os.rmdir("snapshot", dir_fd=stage)
                for child in sorted(children & allowed_stage_files):
                    self._unlink_stale_stage_file(stage, child)
            finally:
                os.close(stage)
            current = os.stat(name, dir_fd=staging, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (before.st_dev, before.st_ino):
                raise VaultError("abandoned vault stage was replaced during cleanup")
            os.rmdir(name, dir_fd=staging)
            changed = True
        if changed:
            os.fsync(staging)

    @contextmanager
    def _stage(self, root: int) -> Iterator[int]:
        with _directory_descriptor(root, ("staging",), create=True) as staging:
            # Every stage writer holds the root flock. Any UUID-named stage
            # already present here is therefore abandoned, while arbitrary
            # names and unsafe entries remain untouched and fail closed.
            self._reap_abandoned_stages(staging)
            name = "put-" + uuid.uuid4().hex
            os.mkdir(name, 0o700, dir_fd=staging)
            with _directory_descriptor(staging, (name,)) as stage:
                identity = os.fstat(stage)
                snapshot_identity: tuple[int, int] | None = None
                try:
                    os.mkdir("snapshot", 0o700, dir_fd=stage)
                    with _directory_descriptor(stage, ("snapshot",)) as snapshot:
                        info = os.fstat(snapshot)
                        snapshot_identity = (info.st_dev, info.st_ino)
                    yield stage
                finally:
                    # Only remove this writer's still-attached stage. In
                    # particular an exception immediately AFTER rename must
                    # never clean the now-published snapshot through its fd.
                    try:
                        current = os.stat(name, dir_fd=staging, follow_symlinks=False)
                        if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino):
                            raise VaultError("stage identity changed")
                        with _directory_descriptor(stage, ("snapshot",)) as snapshot:
                            info = os.fstat(snapshot)
                            if (info.st_dev, info.st_ino) != snapshot_identity:
                                raise VaultError("staged snapshot identity changed")
                            for child in self._SNAPSHOT_FILES:
                                try:
                                    os.unlink(child, dir_fd=snapshot)
                                except FileNotFoundError:
                                    pass
                        os.rmdir("snapshot", dir_fd=stage)
                    except (OSError, VaultError):
                        pass
                    for child in ("marker.json", "reservation.json", "deletion.json"):
                        try:
                            os.unlink(child, dir_fd=stage)
                        except FileNotFoundError:
                            pass
                    try:
                        current = os.stat(name, dir_fd=staging, follow_symlinks=False)
                        if (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino):
                            os.rmdir(name, dir_fd=staging)
                            os.fsync(staging)
                    except OSError:
                        pass

    def put(self, artifact: BackupArtifact, *, idempotency_key: str) -> VaultReceipt:
        self._validate_artifact(artifact)
        scope = _scope(
            artifact.manifest.backup_id,
            artifact.manifest.target.tenant_id,
            artifact.manifest.target.application_id,
            artifact.manifest.target.target_reference,
        )
        self._require_target_reference(scope[3])
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 200:
            raise VaultError("idempotency key is invalid")
        key_digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()
        binding = self._binding(artifact, key_digest)
        with self._locked() as root, self._locations(root, scope, create=True) as locations:
            if _DescriptorPath(locations[1], (locations[2] + ".deleted",)).exists():
                raise VaultError("backup scope has been deleted")
            self._check_key_collisions(root, key_digest, binding)
            if key_digest in self._idempotency and self._idempotency[key_digest] != scope:
                raise DuplicateArtifactError("idempotency key already belongs to another backup")
            snapshots, manifests, marker_name = locations
            # A marker without its snapshot is corruption, not permission to
            # replace anything. Presence is only a diagnostic; publication
            # itself ALWAYS uses the kernel's no-replace operation.
            try:
                os.stat(marker_name, dir_fd=manifests, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                with _directory_descriptor(snapshots, (scope[2],)) as existing:
                    saved, saved_binding = self._read_snapshot(existing, scope)
                    if (
                        saved != artifact
                        or saved_binding != binding
                        or _DescriptorPath(manifests, (marker_name,)).read_bytes()
                        != saved.manifest_bytes
                    ):
                        raise DuplicateArtifactError("backup ID or idempotency binding conflicts")
            with self._stage(root) as stage:
                with _directory_descriptor(stage, ("snapshot",), create=True) as snapshot:
                    for name, payload in (
                        ("manifest.json", artifact.manifest_bytes),
                        ("envelope.json", artifact.envelope.canonical_bytes()),
                        ("artifact.sha256", artifact.artifact_digest.encode("ascii")),
                        ("binding.json", binding),
                    ):
                        _write_private(_DescriptorPath(snapshot, (name,)), payload)
                    os.fsync(snapshot)
                    staged, staged_binding = self._read_snapshot(snapshot, scope)
                    if staged != artifact or staged_binding != binding:
                        raise VaultError("staged backup verification failed")
                _write_private(_DescriptorPath(stage, ("marker.json",)), artifact.manifest_bytes)
                os.fsync(stage)
                self._reserve_key(root, stage, key_digest, binding)
                idempotent = False
                try:
                    _rename_noreplace(stage, "snapshot", snapshots, scope[2])
                except FileExistsError:
                    idempotent = True
                with _directory_descriptor(snapshots, (scope[2],)) as snapshot:
                    saved, saved_binding = self._read_snapshot(snapshot, scope)
                    if saved != artifact or saved_binding != binding:
                        raise DuplicateArtifactError("backup ID or idempotency binding conflicts")
                    self._sync_snapshot(snapshot)
                # Durable snapshot before a marker can make it readable.
                os.fsync(snapshots)
                os.fsync(stage)
                try:
                    _rename_noreplace(stage, "marker.json", manifests, marker_name)
                except FileExistsError:
                    if (
                        _DescriptorPath(manifests, (marker_name,)).read_bytes()
                        != artifact.manifest_bytes
                    ):
                        raise DuplicateArtifactError("backup commit marker conflicts") from None
                marker_fd = os.open(
                    marker_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=manifests
                )
                try:
                    info = os.fstat(marker_fd)
                    if (
                        not stat.S_ISREG(info.st_mode)
                        or info.st_nlink != 1
                        or info.st_uid != os.geteuid()
                        or info.st_mode & 0o077
                    ):
                        raise VaultError("unsafe backup commit marker")
                    os.fsync(marker_fd)
                finally:
                    os.close(marker_fd)
                os.fsync(manifests)
                os.fsync(stage)
                # Pinning prevents a swapped parent from redirecting IO. It
                # must also still be attached at its canonical namespace
                # before returning a receipt for that namespace.
                with self._locations(root, scope) as current:
                    for held, attached in zip(locations[:2], current[:2], strict=True):
                        left, right = os.fstat(held), os.fstat(attached)
                        if (left.st_dev, left.st_ino) != (right.st_dev, right.st_ino):
                            raise VaultError("vault publication parent changed")
            self._idempotency[key_digest] = scope
            return VaultReceipt(
                scope[2],
                self.destination.provider,
                f"filesystem://{self.destination.namespace}/{scope[0]}/{scope[1]}/{scope[3]}/{scope[2]}",
                artifact.artifact_digest,
                artifact.manifest.destination.retention_until,
                idempotent=idempotent,
            )

    def _read_committed(
        self,
        snapshots: int,
        manifests: int,
        marker_name: str,
        scope: tuple[str, str, str, str | None],
    ) -> BackupArtifact:
        if _DescriptorPath(manifests, (marker_name + ".deleted",)).exists():
            raise VaultError("backup scope has been deleted")
        with _directory_descriptor(snapshots, (scope[2],)) as snapshot:
            artifact, _ = self._read_snapshot(snapshot, scope)
            if _DescriptorPath(manifests, (marker_name,)).read_bytes() != artifact.manifest_bytes:
                raise VaultError("backup commit marker mismatch")
            return artifact

    def _read_deletion(
        self,
        path: _DescriptorPath,
        scope: tuple[str, str, str, str | None],
    ) -> tuple[datetime, tuple[int, int], str]:
        """Read only bounded, private, scope-bound cleanup authorization."""
        payload = path.read_bytes(max_bytes=_MAX_BINDING_BYTES)
        try:
            data = json.loads(payload)
            if (
                not isinstance(data, dict)
                or set(data)
                != {"version", "binding", "retention_until", "snapshot_identity", "manifest_sha256"}
                or type(data["version"]) is not int
                or data["version"] != 1
                or not isinstance(data["binding"], str)
                or not isinstance(data["retention_until"], str)
                or not isinstance(data["snapshot_identity"], list)
                or len(data["snapshot_identity"]) != 2
                or any(type(value) is not int or value < 0 for value in data["snapshot_identity"])
                or not isinstance(data["manifest_sha256"], str)
                or len(data["manifest_sha256"]) != 64
                or any(byte not in "0123456789abcdef" for byte in data["manifest_sha256"])
            ):
                raise ValueError("invalid deletion fields")
            saved_scope, _, _ = self._decode_binding(data["binding"].encode("ascii"))
            deadline = datetime.fromisoformat(data["retention_until"])
            if (
                saved_scope != scope
                or _now(deadline).isoformat() != data["retention_until"]
                or payload
                != json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
            ):
                raise ValueError("noncanonical or wrong-scope deletion")
            device, inode = data["snapshot_identity"]
            return deadline, (device, inode), data["manifest_sha256"]
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            raise VaultError("persisted backup deletion is malformed") from exc

    def get(
        self,
        backup_id: str,
        *,
        tenant_id: str,
        application_id: str,
        target_reference: str | None,
    ) -> BackupArtifact:
        scope = _scope(backup_id, tenant_id, application_id, target_reference)
        self._require_target_reference(scope[3])
        with self._locked() as root, self._locations(root, scope) as locations:
            return self._read_committed(*locations, scope)

    def delete(
        self,
        backup_id: str,
        *,
        tenant_id: str,
        application_id: str,
        target_reference: str | None,
        now: datetime,
    ) -> None:
        scope = _scope(backup_id, tenant_id, application_id, target_reference)
        self._require_target_reference(scope[3])
        with self._locked() as root, self._locations(root, scope) as locations:
            snapshots, manifests, marker_name = locations
            deletion_name = marker_name + ".deleted"
            deletion = _DescriptorPath(manifests, (deletion_name,))
            if not deletion.exists():
                artifact = self._read_committed(*locations, scope)
                if _now(now) < _now(artifact.manifest.destination.retention_until):
                    raise RetentionLockedError("backup retention is still locked")
                with _directory_descriptor(snapshots, (scope[2],)) as snapshot:
                    info = os.fstat(snapshot)
                    binding = _DescriptorPath(snapshot, ("binding.json",)).read_bytes(
                        max_bytes=_MAX_BINDING_BYTES
                    )
                payload = json.dumps(
                    {
                        "version": 1,
                        "binding": binding.decode("ascii"),
                        "retention_until": _now(
                            artifact.manifest.destination.retention_until
                        ).isoformat(),
                        "snapshot_identity": [info.st_dev, info.st_ino],
                        "manifest_sha256": hashlib.sha256(artifact.manifest_bytes).hexdigest(),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("ascii")
                # The durable tombstone precedes ALL destructive operations.
                # Retain it permanently to deny resurrection and make repeated
                # cleanup safe even after the final directory was removed.
                with self._stage(root) as stage:
                    _write_private(_DescriptorPath(stage, ("deletion.json",)), payload)
                    os.fsync(stage)
                    _rename_noreplace(stage, "deletion.json", manifests, deletion_name)
                    self._sync_private_file(manifests, deletion_name)
                    os.fsync(manifests)
                    os.fsync(stage)
            deadline, identity, manifest_digest = self._read_deletion(deletion, scope)
            if _now(now) < deadline:
                raise RetentionLockedError("backup retention is still locked")
            # Re-sync on retry: a previous interruption may have occurred just
            # after publication but before its directory fsync completed.
            self._sync_private_file(manifests, deletion_name)
            os.fsync(manifests)
            snapshot_path = _DescriptorPath(snapshots, (scope[2],))
            marker_path = _DescriptorPath(manifests, (marker_name,))
            if not snapshot_path.exists():
                if marker_path.exists():
                    raise VaultError("deleted snapshot is missing but its marker remains")
                os.fsync(snapshots)
                return
            with _directory_descriptor(snapshots, (scope[2],)) as snapshot:
                info = os.fstat(snapshot)
                if (info.st_dev, info.st_ino) != identity:
                    raise VaultError("backup deletion snapshot identity changed")
                remaining = set(os.listdir(snapshot))
                if not remaining <= self._SNAPSHOT_FILES:
                    raise VaultError("unexpected backup deletion entry")
                # Validate everything that remains before deleting anything.
                for name in remaining:
                    self._sync_private_file(snapshot, name)
                if marker_path.exists():
                    if hashlib.sha256(marker_path.read_bytes()).hexdigest() != manifest_digest:
                        raise VaultError("backup deletion commit marker mismatch")
                    os.unlink(marker_name, dir_fd=manifests)
                os.fsync(manifests)
                for name in sorted(remaining):
                    os.unlink(name, dir_fd=snapshot)
                os.fsync(snapshot)
            os.rmdir(scope[2], dir_fd=snapshots)
            os.fsync(snapshots)
