"""Embeddable SIMD Gear-hash FastCDC content-addressed packfile engine."""

from __future__ import annotations

import os
from collections.abc import Iterable, Sequence
from os import PathLike
from types import TracebackType
from typing import Any

from fastcdc_cas_pack._native import (
    CorruptionError,
    DictionaryError,
    FastCdcError,
    InvalidConfigError,
    NativeCasStore,
    PathTraversalError,
    SnapshotNotFoundError,
    StreamChunker,
    _buffer_mode,
    active_simd_backend,
    chunk_bytes,
    chunk_bytes_batch,
)

DEFAULT_MAX_IMPORT_BYTES = 4 * 1024 * 1024 * 1024

__all__ = [
    "CasStore",
    "CorruptionError",
    "DEFAULT_MAX_IMPORT_BYTES",
    "DictionaryError",
    "FastCdcError",
    "InvalidConfigError",
    "PathTraversalError",
    "SnapshotNotFoundError",
    "StreamChunker",
    "active_simd_backend",
    "chunk_bytes",
    "chunk_bytes_batch",
]


def _fspath_str(path: str | PathLike[str]) -> str:
    return os.fspath(path)


class CasStore:
    """Crash-safe FastCDC content-addressed packfile repository.

    Supports both direct calls and use as a context manager (`with CasStore(path) as store:`).
    All heavy chunking, compression, I/O, scrub, and compaction calls release the Python GIL.
    """

    def __init__(
        self,
        path: str | PathLike[str],
        *,
        min_size: int = 4096,
        avg_size: int = 16384,
        max_size: int = 65536,
        normalization: int = 2,
        compression_level: int = 3,
        pack_target_bytes: int = 16 * 1024 * 1024,
    ) -> None:
        self._native = NativeCasStore(
            _fspath_str(path),
            min_size=min_size,
            avg_size=avg_size,
            max_size=max_size,
            normalization=normalization,
            compression_level=compression_level,
            pack_target_bytes=pack_target_bytes,
        )

    def __enter__(self) -> CasStore:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._native.close()

    def put_bytes(self, data: Any, *, tags: dict[str, str] | None = None) -> str:
        return self._native.put_bytes(data, tags=tags)

    def put_bytes_batch(
        self,
        items: Iterable[Any],
        *,
        tags: dict[str, str] | None = None,
    ) -> list[str]:
        return self._native.put_bytes_batch(items, tags=tags)

    def get_bytes(self, snapshot_id: str) -> bytes:
        return self._native.get_bytes(snapshot_id)

    def get_bytes_batch(self, snapshot_ids: Sequence[str]) -> list[bytes]:
        return self._native.get_bytes_batch(list(snapshot_ids))

    def put_stream(
        self,
        reader: Any,
        *,
        read_size: int = 262144,
        tags: dict[str, str] | None = None,
    ) -> str:
        return self._native.put_stream(reader, read_size=read_size, tags=tags)

    def get_stream(self, snapshot_id: str, writer: Any) -> int:
        return self._native.get_stream(snapshot_id, writer)

    def put_directory(
        self,
        path: str | PathLike[str],
        *,
        tags: dict[str, str] | None = None,
    ) -> str:
        return self._native.put_directory(_fspath_str(path), tags=tags)

    def restore_directory(self, snapshot_id: str, dest: str | PathLike[str]) -> dict[str, Any]:
        return self._native.restore_directory(snapshot_id, _fspath_str(dest))

    def train_dictionary(
        self,
        *,
        max_samples: int = 1000,
        dict_size: int = 65536,
    ) -> dict[str, Any]:
        return self._native.train_dictionary(max_samples=max_samples, dict_size=dict_size)

    def list_snapshots(self) -> list[dict[str, Any]]:
        return self._native.list_snapshots()

    def delete_snapshot(self, snapshot_id: str) -> None:
        self._native.delete_snapshot(snapshot_id)

    def gc(self, *, repack_threshold: float = 0.25) -> dict[str, Any]:
        return self._native.gc(repack_threshold=repack_threshold)

    def plan_gc(self, *, repack_threshold: float = 0.25) -> dict[str, Any]:
        return self._native.plan_gc(repack_threshold=repack_threshold)

    def plan_repack(
        self,
        *,
        target_pack_bytes: int | None = None,
        min_pack_fill_ratio: float = 0.50,
        repack_threshold: float = 0.25,
        recompress_with_active_dict: bool = False,
        max_bytes_budget: int | None = None,
        sweep_orphans: bool = True,
    ) -> dict[str, Any]:
        return self._native.plan_repack(
            target_pack_bytes=target_pack_bytes,
            min_pack_fill_ratio=min_pack_fill_ratio,
            repack_threshold=repack_threshold,
            recompress_with_active_dict=recompress_with_active_dict,
            max_bytes_budget=max_bytes_budget,
            sweep_orphans=sweep_orphans,
        )

    def repack(
        self,
        *,
        target_pack_bytes: int | None = None,
        min_pack_fill_ratio: float = 0.50,
        repack_threshold: float = 0.25,
        recompress_with_active_dict: bool = False,
        max_bytes_budget: int | None = None,
        sweep_orphans: bool = True,
    ) -> dict[str, Any]:
        return self._native.repack(
            target_pack_bytes=target_pack_bytes,
            min_pack_fill_ratio=min_pack_fill_ratio,
            repack_threshold=repack_threshold,
            recompress_with_active_dict=recompress_with_active_dict,
            max_bytes_budget=max_bytes_budget,
            sweep_orphans=sweep_orphans,
        )

    def merkle_root(self, snapshot_id: str) -> str:
        return self._native.merkle_root(snapshot_id)

    def diff_snapshots(self, base_snapshot_id: str, target_snapshot_id: str) -> dict[str, Any]:
        return self._native.diff_snapshots(base_snapshot_id, target_snapshot_id)

    def export_snapshot(
        self,
        snapshot_id: str,
        dest_path: str | PathLike[str],
        *,
        base_snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        return self._native.export_snapshot(
            snapshot_id,
            _fspath_str(dest_path),
            base_snapshot_id=base_snapshot_id,
        )

    def import_snapshot(
        self,
        src_path: str | PathLike[str],
        *,
        expected_snapshot_id: str | None = None,
        max_total_bytes: int | None = DEFAULT_MAX_IMPORT_BYTES,
    ) -> dict[str, Any]:
        return self._native.import_snapshot(
            _fspath_str(src_path),
            expected_snapshot_id=expected_snapshot_id,
            max_total_bytes=max_total_bytes,
        )

    def scrub(
        self,
        *,
        deep: bool = True,
        threads: int = 0,
        check_orphans: bool = True,
        max_findings: int = 1024,
    ) -> dict[str, Any]:
        return self._native.scrub(
            deep=deep,
            threads=threads,
            check_orphans=check_orphans,
            max_findings=max_findings,
        )

    def verify(self, *, deep: bool = True) -> dict[str, Any]:
        return self._native.verify(deep=deep)

    def stats(self) -> dict[str, Any]:
        return self._native.stats()


# Expose internal buffer classification helper for tests without polluting __all__.
_ = _buffer_mode
