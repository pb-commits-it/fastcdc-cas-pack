"""Embeddable SIMD Gear-hash FastCDC content-addressed packfile engine."""

from __future__ import annotations

import os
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
    active_simd_backend,
    chunk_bytes,
)

__all__ = [
    "CasStore",
    "CorruptionError",
    "DictionaryError",
    "FastCdcError",
    "InvalidConfigError",
    "PathTraversalError",
    "SnapshotNotFoundError",
    "active_simd_backend",
    "chunk_bytes",
]


def _fspath_str(path: str | PathLike[str]) -> str:
    return os.fspath(path)


class CasStore:
    """Crash-safe FastCDC content-addressed packfile repository.

    Supports both direct calls and use as a context manager (`with CasStore(path) as store:`).
    All heavy chunking, compression, I/O, and GC calls release the Python GIL.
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

    def put_bytes(self, data: bytes | bytearray, *, tags: dict[str, str] | None = None) -> str:
        return self._native.put_bytes(data, tags=tags)

    def get_bytes(self, snapshot_id: str) -> bytes:
        return self._native.get_bytes(snapshot_id)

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

    def verify(self, *, deep: bool = True) -> dict[str, Any]:
        return self._native.verify(deep=deep)

    def stats(self) -> dict[str, Any]:
        return self._native.stats()
