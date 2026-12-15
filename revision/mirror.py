"""Source-only immutable mirror storage for AppCare P03."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
import threading
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from .capture import FilesystemBaselineCapturer
from .contracts import (
    BaselineCaptureError,
    BaselineEntry,
    CapturedApplicationRevision,
    MirrorCaptureError,
    MirrorCaptureOutcome,
    MirrorPolicy,
    MirrorReceipt,
    validate_identifier,
    validate_root,
)

INTERNAL_MIRROR_ROOT = Path("/var/lib/securityola/appcare/revisions")
_SEAL_MARKER = b"SECURITYOLA_APPCARE_MIRROR_SEALED_V1\n"
_LOCKS_GUARD = threading.Lock()
_LOCKS: dict[str, threading.RLock] = {}
_SECRET_CONTENT_MARKERS = (
    b"-----begin ",
    b"aws_access_key_id",
    b"authorization: bearer ",
    b"private_key",
    b"password=",
    b"password:",
    b"secret_key",
    b"api_key=",
    b"api-key=",
)


class ImmutableSourceMirror:
    """Seal a bounded source-only mirror in a tenant/application namespace."""

    def __init__(self, root: Path = INTERNAL_MIRROR_ROOT, *, policy: MirrorPolicy | None = None) -> None:
        if not isinstance(root, Path) or not root.is_absolute():
            raise MirrorCaptureError("mirror root must be absolute")
        if root == Path(root.anchor):
            raise MirrorCaptureError("mirror root is too broad")
        self.root = root
        self.policy = policy or MirrorPolicy()
        with _LOCKS_GUARD:
            self._lock = _LOCKS.setdefault(root.as_posix(), threading.RLock())

    @classmethod
    def for_test(cls, root: Path, *, policy: MirrorPolicy | None = None) -> ImmutableSourceMirror:
        return cls(root, policy=policy)

    def capture(
        self,
        revision: CapturedApplicationRevision,
        source_root: Path,
        *,
        capturer: FilesystemBaselineCapturer | None = None,
    ) -> MirrorCaptureOutcome:
        if revision.source_type != "direct-filesystem":
            raise MirrorCaptureError("only direct filesystem revisions use this mirror")
        source = self._canonical_source(source_root, revision.approved_root)
        baseline = (capturer or FilesystemBaselineCapturer()).capture(source)
        if baseline.manifest_digest != revision.manifest_digest:
            raise MirrorCaptureError("source manifest does not match revision")
        final = self._scope_path(revision)
        with self._lock:
            if final.exists() or final.is_symlink():
                raise MirrorCaptureError("mirror replay or overwrite is forbidden")
            parent = final.parent
            self._mkdir_secure(parent)
            staging = parent / f".{revision.baseline_id}.staging-{uuid.uuid4().hex}"
            if staging.exists() or staging.is_symlink():
                raise MirrorCaptureError("mirror staging collision")
            staging.mkdir(mode=0o700)
            committed = False
            try:
                copied: list[dict[str, object]] = []
                bytes_copied = 0
                excluded_files = 0
                for entry in revision.manifest:
                    if entry.entry_type == "directory":
                        if entry.relative_path != "." and entry.classification == "included":
                            self._mkdir_secure(self._destination_path(staging, entry.relative_path))
                        continue
                    if entry.entry_type != "file" or entry.classification != "included":
                        if entry.entry_type == "file":
                            excluded_files += 1
                        continue
                    if not self.policy.allows(entry.relative_path):
                        excluded_files += 1
                        continue
                    copied_entry = self._copy_file(
                        source,
                        staging,
                        entry,
                        bytes_already_copied=bytes_copied,
                    )
                    if copied_entry is None:
                        excluded_files += 1
                        continue
                    copied.append(copied_entry)
                    bytes_copied += entry.size_bytes
                    if bytes_copied > self.policy.max_mirror_bytes:
                        raise MirrorCaptureError("mirror exceeds byte limit")
                copied.sort(key=lambda item: str(item["relative_path"]))
                mirror_digest = self._mirror_digest(revision, copied)
                manifest_payload = {
                    "schema_version": 1,
                    "baseline_id": revision.baseline_id,
                    "source_manifest_digest": revision.manifest_digest,
                    "baseline_digest": revision.baseline_digest,
                    "entries": copied,
                    "excluded_file_count": excluded_files,
                    "bytes_copied": bytes_copied,
                    "mirror_digest": mirror_digest,
                }
                self._write_json(staging / "manifest.json", manifest_payload)
                receipt = MirrorReceipt(
                    tenant_id=revision.tenant_id,
                    application_id=revision.application_id,
                    target_reference=revision.target_reference,
                    baseline_id=revision.baseline_id,
                    mirror_identity=self._mirror_identity(revision),
                    mirror_path=final.as_posix(),
                    source_manifest_digest=revision.manifest_digest,
                    mirror_digest=mirror_digest,
                    file_count=len(copied),
                    bytes_copied=bytes_copied,
                    excluded_file_count=excluded_files,
                    sealed=True,
                    sealed_at=datetime.now(UTC),
                    evidence_class=revision.evidence_class,
                )
                self._write_json(staging / "receipt.json", receipt.as_dict())
                self._write_marker(staging / "SEALED")
                self._seal_permissions(staging)
                os.replace(staging, final)
                committed = True
                post = (capturer or FilesystemBaselineCapturer()).capture(source)
                if post.manifest_digest != revision.manifest_digest:
                    self._remove_tree(final)
                    committed = False
                    raise MirrorCaptureError("source changed while mirror was being captured")
                return MirrorCaptureOutcome(
                    revision=revision.with_mirror(
                        mirror_identity=receipt.mirror_identity,
                        mirror_digest=receipt.mirror_digest,
                    ),
                    receipt=receipt,
                )
            except (MirrorCaptureError, BaselineCaptureError):
                raise
            except (OSError, ValueError, TypeError, UnicodeError) as exc:
                raise MirrorCaptureError("mirror capture failed") from exc
            finally:
                if not committed and staging.exists():
                    try:
                        self._remove_tree(staging)
                    except OSError as exc:
                        raise MirrorCaptureError("mirror cleanup failed") from exc

    def verify(self, receipt: MirrorReceipt) -> bool:
        """Verify a sealed mirror without trusting a caller-supplied path."""

        final = self._scope_path_from_receipt(receipt)
        if final.as_posix() != receipt.mirror_path or not final.is_dir() or final.is_symlink():
            return False
        try:
            marker = self._read_bounded(final / "SEALED", len(_SEAL_MARKER))
            raw = self._read_bounded(final / "receipt.json", 32_768)
            payload = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError, TypeError, UnicodeError):
            return False
        return marker == _SEAL_MARKER and payload == receipt.as_dict()

    def _copy_file(
        self,
        source_root: Path,
        staging: Path,
        entry: BaselineEntry,
        *,
        bytes_already_copied: int,
    ) -> dict[str, object] | None:
        source_path = self._source_path(source_root, entry.relative_path)
        destination = self._destination_path(staging, entry.relative_path)
        if entry.sha256 is None:
            raise MirrorCaptureError("included mirror file has no source digest")
        try:
            source_metadata = source_path.lstat()
        except OSError as exc:
            raise MirrorCaptureError("source file disappeared") from exc
        if not stat.S_ISREG(source_metadata.st_mode) or source_metadata.st_nlink != 1:
            raise MirrorCaptureError("source file is no longer a safe regular file")
        if source_metadata.st_size != entry.size_bytes or source_metadata.st_size > self.policy.max_file_bytes:
            raise MirrorCaptureError("source file metadata changed")
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        partial = destination.with_name(f".{destination.name}.partial")
        if partial.exists() or partial.is_symlink() or destination.exists() or destination.is_symlink():
            raise MirrorCaptureError("mirror destination collision")
        digest = hashlib.sha256()
        read_bytes = 0
        secret_window = b""
        try:
            source_handle = self._open_source(source_path)
            try:
                with partial.open("xb") as output:
                    while True:
                        chunk = source_handle.read(self.policy.chunk_bytes)
                        if not chunk:
                            break
                        read_bytes += len(chunk)
                        if bytes_already_copied + read_bytes > self.policy.max_mirror_bytes:
                            raise MirrorCaptureError("mirror exceeds byte limit")
                        digest.update(chunk)
                        secret_window = (secret_window + chunk.lower())[-8192:]
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            finally:
                source_handle.close()
            after = source_path.lstat()
        except MirrorCaptureError:
            raise
        except (OSError, UnicodeError) as exc:
            raise MirrorCaptureError("source file copy failed") from exc
        finally:
            if partial.exists() or partial.is_symlink():
                if "secret_window" in locals() and _looks_secret(secret_window):
                    partial.unlink(missing_ok=True)
        if _looks_secret(secret_window):
            return None
        if (
            read_bytes != entry.size_bytes
            or digest.hexdigest() != entry.sha256
            or _source_stat_tuple(source_metadata) != _source_stat_tuple(after)
        ):
            raise MirrorCaptureError("source file changed while mirroring")
        os.chmod(partial, 0o400)
        os.replace(partial, destination)
        return {
            "relative_path": entry.relative_path,
            "size_bytes": entry.size_bytes,
            "sha256": entry.sha256,
        }

    @staticmethod
    def _open_source(path: Path):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        return os.fdopen(descriptor, "rb", closefd=True)

    def _scope_path(self, revision: CapturedApplicationRevision) -> Path:
        return self._scope_path_values(
            revision.tenant_id,
            revision.application_id,
            revision.target_reference,
            revision.baseline_id,
        )

    def _scope_path_from_receipt(self, receipt: MirrorReceipt) -> Path:
        return self._scope_path_values(
            receipt.tenant_id,
            receipt.application_id,
            receipt.target_reference,
            receipt.baseline_id,
        )

    def _scope_path_values(
        self,
        tenant_id: str,
        application_id: str,
        target_reference: str,
        baseline_id: str,
    ) -> Path:
        parts = tuple(
            validate_identifier(value, field_name=name)
            for value, name in (
                (tenant_id, "tenant_id"),
                (application_id, "application_id"),
                (target_reference, "target_reference"),
                (baseline_id, "baseline_id"),
            )
        )
        candidate = self.root.joinpath(*parts)
        if candidate != self.root and self.root not in candidate.parents:
            raise MirrorCaptureError("mirror scope escaped root")
        return candidate

    def _canonical_source(self, source_root: Path, approved_root: str) -> Path:
        if not isinstance(source_root, Path) or not source_root.is_absolute():
            raise MirrorCaptureError("source root must be absolute")
        try:
            source = source_root.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise MirrorCaptureError("source root is unavailable") from exc
        if source.as_posix() != validate_root(approved_root):
            raise MirrorCaptureError("source root does not match revision")
        if source == self.root or self.root in source.parents:
            raise MirrorCaptureError("source and mirror namespaces overlap")
        if not source.is_dir() or source.is_symlink():
            raise MirrorCaptureError("source root is not a real directory")
        return source

    @staticmethod
    def _source_path(root: Path, relative: str) -> Path:
        if relative == ".":
            raise MirrorCaptureError("root cannot be copied as a file")
        path = PurePosixPath(relative)
        if any(part in {"", ".", ".."} for part in path.parts) or "\\" in relative:
            raise MirrorCaptureError("source path is unsafe")
        candidate = root.joinpath(*path.parts)
        if root not in candidate.parents:
            raise MirrorCaptureError("source path escaped root")
        return candidate

    @staticmethod
    def _destination_path(root: Path, relative: str) -> Path:
        if relative == ".":
            return root
        path = PurePosixPath(relative)
        if any(part in {"", ".", ".."} for part in path.parts) or "\\" in relative:
            raise MirrorCaptureError("destination path is unsafe")
        candidate = root.joinpath(*path.parts)
        if root not in candidate.parents:
            raise MirrorCaptureError("destination path escaped mirror")
        return candidate

    def _mkdir_secure(self, path: Path) -> None:
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not path.is_dir():
                raise MirrorCaptureError("mirror directory is unsafe")
            return
        parent = path.parent
        if parent != path:
            self._mkdir_secure(parent)
        path.mkdir(mode=0o700)

    @staticmethod
    def _write_json(path: Path, payload: dict[str, object]) -> None:
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
        if len(encoded) > 64 * 1024:
            raise MirrorCaptureError("mirror metadata is too large")
        with path.open("xb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o400)

    @staticmethod
    def _write_marker(path: Path) -> None:
        with path.open("xb") as handle:
            handle.write(_SEAL_MARKER)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o400)

    @staticmethod
    def _mirror_identity(revision: CapturedApplicationRevision) -> str:
        return (
            f"mirror://{revision.tenant_id}/{revision.application_id}/"
            f"{revision.target_reference}/{revision.baseline_id}"
        )

    @staticmethod
    def _mirror_digest(
        revision: CapturedApplicationRevision, copied: Iterable[dict[str, object]]
    ) -> str:
        payload = {
            "baseline_digest": revision.baseline_digest,
            "source_manifest_digest": revision.manifest_digest,
            "entries": list(copied),
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    @staticmethod
    def _seal_permissions(root: Path) -> None:
        for current, directories, files in os.walk(root, topdown=False, followlinks=False):
            current_path = Path(current)
            for name in files:
                path = current_path / name
                if path.is_symlink():
                    raise MirrorCaptureError("mirror contains a symlink")
                os.chmod(path, 0o400)
            for name in directories:
                path = current_path / name
                if path.is_symlink():
                    raise MirrorCaptureError("mirror contains a symlink")
                os.chmod(path, 0o500)
        os.chmod(root, 0o500)

    @staticmethod
    def _remove_tree(path: Path) -> None:
        if path.is_symlink() or not path.exists():
            if path.is_symlink():
                path.unlink()
            return
        shutil.rmtree(path)

    @staticmethod
    def _read_bounded(path: Path, maximum: int) -> bytes:
        if path.is_symlink():
            raise OSError("mirror metadata is a symlink")
        with path.open("rb") as handle:
            raw = handle.read(maximum + 1)
        if len(raw) > maximum:
            raise OSError("mirror metadata is too large")
        return raw


def _source_stat_tuple(metadata: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
    )


def _looks_secret(window: bytes) -> bool:
    return any(marker in window for marker in _SECRET_CONTENT_MARKERS)


__all__ = ["INTERNAL_MIRROR_ROOT", "ImmutableSourceMirror"]
