use fastcdc_cas_core::manifest::{
    encode_envelope, CurrentPointer, SnapshotFileEntry, SnapshotKind, SnapshotRecipe,
    MANIFEST_ENVELOPE_MAGIC, SNAPSHOT_ENVELOPE_MAGIC,
};
use fastcdc_cas_core::store::{CasStore, StoreConfig};
use fastcdc_cas_core::{ChunkerConfig, Error, SnapshotId};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = vec![0u8; len];
    let mut i = 0;
    while i < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let b = z.to_le_bytes();
        let take = (len - i).min(8);
        out[i..i + take].copy_from_slice(&b[..take]);
        i += take;
    }
    out
}

#[test]
fn blob_and_reader_snapshot_roundtrip_and_shift_dedup() {
    let repo_dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(1024, 4096, 16384, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 128 * 1024,
    };
    let mut store = CasStore::create(repo_dir.path(), cfg).unwrap();

    let v1 = prng_bytes(0xaaaa_bbbb_cccc_dddd, 512 * 1024);
    let mut v2 = Vec::with_capacity(v1.len() + 41);
    v2.extend_from_slice(&v1[..97]);
    v2.extend_from_slice(&[0x33u8; 41]);
    v2.extend_from_slice(&v1[97..]);

    let mut tags1 = BTreeMap::new();
    tags1.insert("version".into(), "v1".into());
    let snap1 = store.put_bytes(&v1, tags1).unwrap();

    let mut tags2 = BTreeMap::new();
    tags2.insert("version".into(), "v2".into());
    let snap2 = store.put_reader(std::io::Cursor::new(&v2), tags2).unwrap();

    assert_ne!(snap1, snap2);
    assert_eq!(store.get_bytes(&snap1).unwrap(), v1);
    assert_eq!(store.get_bytes(&snap2).unwrap(), v2);

    let stats = store.stats().unwrap();
    assert_eq!(stats.snapshot_count, 2);
    // Logical bytes = ~1 MiB, stored pack bytes should be ~512 KiB thanks to CDC shift dedup!
    assert!(
        stats.total_pack_bytes < (v1.len() as u64 + 96 * 1024),
        "expected strong CDC shift dedup: pack_bytes={}, v1={}",
        stats.total_pack_bytes,
        v1.len()
    );

    let report = store.verify(true).unwrap();
    assert!(report.ok);
    assert_eq!(report.snapshots_verified, 2);
    assert_eq!(report.chunks_deep_verified, stats.unique_chunk_count);
}

#[test]
fn directory_snapshot_restore_and_reopen_consistency() {
    let repo_dir = TempDir::new().unwrap();
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();

    fs::create_dir_all(src_dir.path().join("src/net")).unwrap();
    fs::create_dir_all(src_dir.path().join("docs")).unwrap();
    let f1 = b"int main(void) { return 0; }\n".repeat(400);
    let f2 = prng_bytes(77, 48 * 1024);
    let f3 = b"{\"status\":\"healthy\"}\n".repeat(200);
    fs::write(src_dir.path().join("src/main.c"), &f1).unwrap();
    fs::write(src_dir.path().join("src/net/pkt.bin"), &f2).unwrap();
    fs::write(src_dir.path().join("docs/manifest.json"), &f3).unwrap();

    let snap_id = {
        let mut store = CasStore::create(repo_dir.path(), StoreConfig::default()).unwrap();
        let mut tags = BTreeMap::new();
        tags.insert("tree".into(), "release-1".into());
        store.put_directory(src_dir.path(), tags).unwrap()
    };

    // Reopen fresh handle from disk and restore.
    let mut reopened = CasStore::open(repo_dir.path()).unwrap();
    let listed = reopened.list_snapshots().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, snap_id);

    let rstats = reopened
        .restore_directory(&snap_id, dst_dir.path())
        .unwrap();
    assert_eq!(rstats.files_restored, 3);
    assert_eq!(fs::read(dst_dir.path().join("src/main.c")).unwrap(), f1);
    assert_eq!(
        fs::read(dst_dir.path().join("src/net/pkt.bin")).unwrap(),
        f2
    );
    assert_eq!(
        fs::read(dst_dir.path().join("docs/manifest.json")).unwrap(),
        f3
    );

    // Delete snapshot removes it from manifest; get/restore fails with SnapshotNotFound.
    reopened.delete_snapshot(&snap_id).unwrap();
    assert!(reopened.list_snapshots().unwrap().is_empty());
    assert!(matches!(
        reopened.restore_directory(&snap_id, dst_dir.path()),
        Err(Error::SnapshotNotFound(_))
    ));
}

#[test]
fn path_traversal_and_symlink_escape_rejected_on_ingest_and_restore() {
    let repo_dir = TempDir::new().unwrap();
    let mut store = CasStore::create(repo_dir.path(), StoreConfig::default()).unwrap();

    // 1. Ingest rejects symlinks inside source directory.
    let bad_src = TempDir::new().unwrap();
    fs::write(bad_src.path().join("ok.txt"), b"ok").unwrap();
    symlink("/etc/hosts", bad_src.path().join("escape_link")).unwrap();
    let err = store
        .put_directory(bad_src.path(), BTreeMap::new())
        .unwrap_err();
    assert!(
        matches!(err, Error::PathTraversal(_)),
        "expected PathTraversal on symlink ingest, got {err:?}"
    );

    // 2. Malicious recipe paths (../, /abs, NUL, duplicates, file/dir conflict) fail validation.
    for bad_path in [
        "../escape.txt",
        "a/../../escape.txt",
        "/etc/passwd",
        "foo\\bar.txt",
        "foo\0bar.txt",
        "C:evil.txt",
        "./rel.txt",
    ] {
        let recipe = SnapshotRecipe {
            version: 1,
            kind: SnapshotKind::Directory,
            total_bytes: 0,
            content_blake3: "0".repeat(64),
            entries: vec![SnapshotFileEntry {
                rel_path: bad_path.to_string(),
                size: 0,
                mode: 0o644,
                file_blake3: blake3::hash(b"").to_hex().to_string(),
                chunks: vec![],
            }],
            created_at_epoch_ms: 0,
            tags: BTreeMap::new(),
            merkle_root: None,
        };
        assert!(
            matches!(recipe.validate(), Err(Error::PathTraversal(_))),
            "expected PathTraversal for {bad_path:?}"
        );
    }

    // Duplicate & file/dir prefix conflict rejected
    let conflict_recipe = SnapshotRecipe {
        version: 1,
        kind: SnapshotKind::Directory,
        total_bytes: 0,
        content_blake3: "0".repeat(64),
        entries: vec![
            SnapshotFileEntry {
                rel_path: "sub".into(),
                size: 0,
                mode: 0o644,
                file_blake3: blake3::hash(b"").to_hex().to_string(),
                chunks: vec![],
            },
            SnapshotFileEntry {
                rel_path: "sub/child.txt".into(),
                size: 0,
                mode: 0o644,
                file_blake3: blake3::hash(b"").to_hex().to_string(),
                chunks: vec![],
            },
        ],
        created_at_epoch_ms: 0,
        tags: BTreeMap::new(),
        merkle_root: None,
    };
    assert!(matches!(
        conflict_recipe.validate(),
        Err(Error::PathTraversal(_))
    ));

    // 3. Restore rejects pre-existing symlink inside dest_dir (TOCTOU / symlink escape defense).
    let good_src = TempDir::new().unwrap();
    fs::create_dir_all(good_src.path().join("sub")).unwrap();
    fs::write(good_src.path().join("sub/file.txt"), b"sensitive").unwrap();
    let snap = store
        .put_directory(good_src.path(), BTreeMap::new())
        .unwrap();

    let evil_dst = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    symlink(outside.path(), evil_dst.path().join("sub")).unwrap();
    let err = store.restore_directory(&snap, evil_dst.path()).unwrap_err();
    assert!(
        matches!(err, Error::PathTraversal(_)),
        "expected PathTraversal when restoring through pre-existing symlink dir, got {err:?}"
    );
    assert!(!outside.path().join("file.txt").exists());
}

#[test]
fn current_and_manifest_envelope_tamper_rejected() {
    let repo_dir = TempDir::new().unwrap();
    let mut store = CasStore::create(repo_dir.path(), StoreConfig::default()).unwrap();
    let _snap = store.put_bytes(b"payload-data", BTreeMap::new()).unwrap();
    drop(store);

    // Tamper CURRENT with invalid nonce (path traversal attempt).
    let current_path = repo_dir.path().join("CURRENT");
    let orig_current = fs::read(&current_path).unwrap();
    let bad_ptr = CurrentPointer {
        version: 1,
        generation: 1,
        manifest_nonce: "../../etc/passwd".into(),
        manifest_blake3: "0".repeat(64),
    };
    fs::write(&current_path, serde_json::to_vec(&bad_ptr).unwrap()).unwrap();
    assert!(matches!(
        CasStore::open(repo_dir.path()),
        Err(Error::Corruption(_))
    ));

    // Restore CURRENT, then flip 1 byte in manifest JSON payload -> BLAKE3 mismatch before parse!
    fs::write(&current_path, &orig_current).unwrap();
    let ptr: CurrentPointer = serde_json::from_slice(&orig_current).unwrap();
    let manifest_path = repo_dir.path().join("manifests").join(format!(
        "manifest-{:016x}-{}.json",
        ptr.generation, ptr.manifest_nonce
    ));
    let mut mbytes = fs::read(&manifest_path).unwrap();
    let last = mbytes.len() - 2;
    mbytes[last] ^= 0x01;
    fs::write(&manifest_path, &mbytes).unwrap();
    assert!(matches!(
        CasStore::open(repo_dir.path()),
        Err(Error::Corruption(_))
    ));

    // Verify envelope helpers reject mismatched magic.
    let env = encode_envelope(MANIFEST_ENVELOPE_MAGIC, b"{}");
    assert!(
        fastcdc_cas_core::manifest::decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &env, None).is_err()
    );
}

#[test]
fn concurrent_handle_reloads_latest_manifest_under_flock() {
    let repo_dir = TempDir::new().unwrap();
    let mut writer = CasStore::create(repo_dir.path(), StoreConfig::default()).unwrap();
    let mut reader = CasStore::open(repo_dir.path()).unwrap();

    assert!(reader.list_snapshots().unwrap().is_empty());

    let snap1 = writer.put_bytes(b"first-commit", BTreeMap::new()).unwrap();
    // Reader handle opened BEFORE commit must observe new generation via mandatory reload under LOCK_SH.
    assert_eq!(reader.list_snapshots().unwrap().len(), 1);
    assert_eq!(reader.get_bytes(&snap1).unwrap(), b"first-commit");

    // Second writer handle committing does not roll back snap1!
    let mut writer2 = CasStore::open(repo_dir.path()).unwrap();
    let snap2 = writer2
        .put_bytes(b"second-commit", BTreeMap::new())
        .unwrap();
    let snaps = writer.list_snapshots().unwrap();
    assert_eq!(snaps.len(), 2);
    assert_eq!(writer.get_bytes(&snap1).unwrap(), b"first-commit");
    assert_eq!(writer.get_bytes(&snap2).unwrap(), b"second-commit");

    // Suppress unused import check in case SnapshotId isn't named explicitly
    let _: SnapshotId = snap2;
}

#[test]
fn store_train_dictionary_persists_and_verifies() {
    let repo_dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 1024, 4096, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 256 * 1024,
    };
    let mut store = CasStore::create(repo_dir.path(), cfg).unwrap();

    let mut payload = Vec::new();
    for i in 0..80 {
        payload.extend_from_slice(
            format!(
                "{{\"schema\":\"telemetry-v4\",\"service\":\"cas-pack\",\"region\":\"us-west-2\",\"seq\":{i},\"endpoint\":\"/v2/packs/verify\",\"latency_us\":{},\"status\":\"ok\"}}\n",
                100 + (i * 17) % 500
            )
            .as_bytes(),
        );
    }
    let s1 = store.put_bytes(&payload, BTreeMap::new()).unwrap();
    let dmeta = store.train_dictionary(128, 16 * 1024).unwrap();
    assert_eq!(dmeta.id, 1);

    // Subsequent snapshot compresses with the active trained dictionary!
    let mut payload2 = payload.clone();
    payload2.extend_from_slice(b"{\"schema\":\"telemetry-v4\",\"seq\":999}\n");
    let s2 = store.put_bytes(&payload2, BTreeMap::new()).unwrap();

    // Reopen fresh from disk -> verifies dict BLAKE3 and decompresses dict-encoded chunks!
    let mut reopened = CasStore::open(repo_dir.path()).unwrap();
    assert_eq!(reopened.get_bytes(&s1).unwrap(), payload);
    assert_eq!(reopened.get_bytes(&s2).unwrap(), payload2);
    let vr = reopened.verify(true).unwrap();
    assert!(vr.ok);
    assert_eq!(vr.dicts_verified, 1);
}

#[test]
fn restore_fd_anchored_rejects_root_and_leaf_symlinks_and_preserves_exec_mode() {
    use std::os::unix::fs::PermissionsExt;

    let repo_dir = TempDir::new().unwrap();
    let mut store = CasStore::create(repo_dir.path(), StoreConfig::default()).unwrap();

    let src = TempDir::new().unwrap();
    fs::create_dir_all(src.path().join("bin")).unwrap();
    let script = src.path().join("bin/run.sh");
    fs::write(&script, b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let snap = store.put_directory(src.path(), BTreeMap::new()).unwrap();

    // Root dest_dir is a symlink -> PathTraversal
    let real_out = TempDir::new().unwrap();
    let link_root = TempDir::new().unwrap();
    let root_symlink = link_root.path().join("dst_link");
    symlink(real_out.path(), &root_symlink).unwrap();
    assert!(matches!(
        store.restore_directory(&snap, &root_symlink),
        Err(Error::PathTraversal(_))
    ));

    // Pre-existing leaf symlink -> PathTraversal
    let leaf_dst = TempDir::new().unwrap();
    fs::create_dir_all(leaf_dst.path().join("bin")).unwrap();
    let victim = real_out.path().join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, leaf_dst.path().join("bin/run.sh")).unwrap();
    assert!(matches!(
        store.restore_directory(&snap, leaf_dst.path()),
        Err(Error::PathTraversal(_))
    ));
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");

    // Clean restore preserves executable mode 0755 via fchmod
    let clean_dst = TempDir::new().unwrap();
    store.restore_directory(&snap, clean_dst.path()).unwrap();
    let mode = fs::metadata(clean_dst.path().join("bin/run.sh"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755);
}

#[test]
fn ingest_rejects_fifo_without_blocking_and_concurrent_open_or_create_succeeds() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::Arc;

    // 1. FIFO in source dir rejected immediately (never blocks on open).
    let repo_dir = TempDir::new().unwrap();
    let mut store = CasStore::create(repo_dir.path(), StoreConfig::default()).unwrap();
    let fifo_src = TempDir::new().unwrap();
    let fifo_path = fifo_src.path().join("pipe.fifo");
    let cpath = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path passed to mkfifo.
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
    assert!(matches!(
        store.put_directory(fifo_src.path(), BTreeMap::new()),
        Err(Error::PathTraversal(_))
    ));

    // 2. Concurrent open_or_create across 8 threads succeeds with zero spurious errors.
    let race_dir = TempDir::new().unwrap();
    let shared_path = Arc::new(race_dir.path().join("shared-repo"));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let p = Arc::clone(&shared_path);
            std::thread::spawn(move || {
                CasStore::open_or_create(&p, StoreConfig::default()).unwrap();
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    // 3. Direct find_cut_scalar with min_size = 0 does not underflow/panic.
    assert_eq!(
        fastcdc_cas_core::chunker::scalar::find_cut_scalar(&[1, 2, 3], 0, 1, 4, 0, 0),
        3
    );
}

#[test]
fn put_bytes_batch_commits_single_generation_and_roundtrips_via_get_bytes_batch() {
    let repo_dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 256 * 1024,
    };
    let mut store = CasStore::create(repo_dir.path(), cfg).unwrap();
    let gen0 = store.stats().unwrap().generation;

    // Empty batch is a no-op without bumping generation.
    let empty: Vec<Vec<u8>> = Vec::new();
    assert!(store
        .put_bytes_batch(&empty, BTreeMap::new())
        .unwrap()
        .is_empty());
    assert_eq!(store.stats().unwrap().generation, gen0);

    let shared = prng_bytes(0xb000, 12 * 1024);
    let items: Vec<Vec<u8>> = (0..16u64)
        .map(|i| {
            let mut b = shared.clone();
            b.extend_from_slice(&prng_bytes(0xb100 + i, 4096));
            b
        })
        .collect();

    let mut tags = BTreeMap::new();
    tags.insert("batch".into(), "true".into());
    let ids = store.put_bytes_batch(&items, tags).unwrap();
    assert_eq!(ids.len(), 16);
    assert_eq!(store.stats().unwrap().generation, gen0 + 1);
    assert_eq!(store.list_snapshots().unwrap().len(), 16);

    let got = store.get_bytes_batch(&ids).unwrap();
    assert_eq!(got, items);
    assert!(store.verify(true).unwrap().ok);
}
