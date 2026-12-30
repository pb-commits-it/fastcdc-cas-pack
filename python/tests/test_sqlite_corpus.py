"""Real 50-version SQLite 3 deduplication and bit-exact restore test via Python stdlib sqlite3."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import fastcdc_cas_pack as fcdc


def test_real_50_version_sqlite3_dedup_and_restore(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    repo_path = tmp_path / "repo"

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("PRAGMA journal_mode = DELETE")
    conn.execute(
        "CREATE TABLE records ("
        "id INTEGER PRIMARY KEY, "
        "tenant TEXT NOT NULL, "
        "payload TEXT NOT NULL, "
        "rev INTEGER NOT NULL)"
    )
    conn.execute("CREATE INDEX idx_records_tenant ON records(tenant, rev)")
    rows = [
        (i, f"tenant-{i % 16:02d}", f"payload-body-{i:06d}-" + ("x" * 160), 0)
        for i in range(1, 2001)
    ]
    conn.executemany("INSERT INTO records VALUES (?, ?, ?, ?)", rows)
    conn.commit()
    conn.close()

    logical_total = 0
    snap_ids: list[str] = []
    v0_bytes = b""
    v49_bytes = b""

    with fcdc.CasStore(
        repo_path,
        min_size=2048,
        avg_size=8192,
        max_size=32768,
        normalization=2,
        pack_target_bytes=2 * 1024 * 1024,
    ) as store:
        for v in range(50):
            if v > 0:
                conn = sqlite3.connect(db_path)
                base_id = 2000 + v * 15
                new_rows = [
                    (
                        base_id + k,
                        f"tenant-{(base_id + k) % 16:02d}",
                        f"incremental-v{v:02d}-row-{k:03d}-" + ("y" * 140),
                        v,
                    )
                    for k in range(15)
                ]
                conn.executemany("INSERT INTO records VALUES (?, ?, ?, ?)", new_rows)
                conn.execute(
                    "UPDATE records SET rev = ?, payload = payload || '-u' WHERE id % 97 = ?",
                    (v, v % 97),
                )
                conn.commit()
                if v % 10 == 0:
                    conn.execute("VACUUM")
                check = conn.execute("PRAGMA integrity_check").fetchone()
                assert check == ("ok",)
                conn.close()

            raw = db_path.read_bytes()
            assert raw.startswith(b"SQLite format 3\x00")
            logical_total += len(raw)
            if v == 0:
                v0_bytes = raw
            if v == 49:
                v49_bytes = raw

            sid = store.put_bytes(raw, tags={"version": f"v{v:02d}"})
            snap_ids.append(sid)

        stats = store.stats()
        assert stats["snapshot_count"] == 50
        # 50 incremental versions of a real SQLite 3 DB must achieve > 8x reduction vs raw logical
        assert stats["total_disk_bytes"] < logical_total / 8, (
            f"expected >8x dedup on 50 real SQLite versions: "
            f"logical={logical_total}, disk={stats['total_disk_bytes']}"
        )

        # Bit-exact restore of version 0 and version 49
        assert store.get_bytes(snap_ids[0]) == v0_bytes
        assert store.get_bytes(snap_ids[49]) == v49_bytes

        # Delete first 25 versions, GC, verify remaining 25 intact
        for sid in snap_ids[:25]:
            store.delete_snapshot(sid)
        gc_stats = store.gc(repack_threshold=0.0)
        assert gc_stats["bytes_reclaimed"] > 0
        assert store.get_bytes(snap_ids[49]) == v49_bytes
        assert store.verify(deep=True)["ok"] is True
