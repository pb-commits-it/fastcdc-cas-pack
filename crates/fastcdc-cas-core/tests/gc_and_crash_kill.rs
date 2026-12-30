use fastcdc_cas_core::fsync::{CrashHook, CrashPoint};
use fastcdc_cas_core::gc::GcPolicy;
use fastcdc_cas_core::{CasStore, ChunkerConfig, Error, SnapshotId, StoreConfig};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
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

struct AbortAtHook {
    target: CrashPoint,
    fired: AtomicBool,
}

impl AbortAtHook {
    fn new(target: CrashPoint) -> Self {
        Self {
            target,
            fired: AtomicBool::new(false),
        }
    }
}

impl CrashHook for AbortAtHook {
    fn on_point(&self, point: CrashPoint) -> fastcdc_cas_core::Result<()> {
        if point == self.target {
            self.fired.store(true, Ordering::SeqCst);
            return Err(Error::Io(std::io::Error::other(format!(
                "simulated crash at {point:?}"
            ))));
        }
        Ok(())
    }
}

fn populate_multi_pack_repo(root: &Path) -> (Vec<(SnapshotId, Vec<u8>)>, Vec<SnapshotId>) {
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 96 * 1024,
    };
    let mut store = CasStore::create(root, cfg).unwrap();

    // Commit v1 with (keep_a + drop_a) in a single pack, then commit v2 with
    // (keep_a + keep_b), then delete v1 -> Pack 1 is ~50% live / 50% dead
    // (guaranteed to trigger verbatim pack compaction!).
    let keep_a = prng_bytes(0x0001_0002_0003_0004, 24 * 1024);
    let drop_a = prng_bytes(0x0005_0006_0007_0008, 24 * 1024);
    let mut v1_blob = keep_a.clone();
    v1_blob.extend_from_slice(&drop_a);
    let v1_id = store.put_bytes(&v1_blob, BTreeMap::new()).unwrap();

    let mut live_snaps = Vec::new();
    let mut dead_snaps = vec![v1_id];

    let keep_b = prng_bytes(0x0009_000a_000b_000c, 24 * 1024);
    let mut v2_blob = keep_a.clone();
    v2_blob.extend_from_slice(&keep_b);
    let v2_id = store.put_bytes(&v2_blob, BTreeMap::new()).unwrap();
    live_snaps.push((v2_id, v2_blob));

    // Also add fully-live and fully-dead packs so GC exercises keep + compact + delete together.
    for i in 0..6u64 {
        let blob = prng_bytes(200 + i, 36 * 1024);
        let id = store.put_bytes(&blob, BTreeMap::new()).unwrap();
        if i % 2 == 0 {
            live_snaps.push((id, blob));
        } else {
            dead_snaps.push(id);
        }
    }
    for dead in &dead_snaps {
        store.delete_snapshot(dead).unwrap();
    }
    (live_snaps, dead_snaps)
}

fn assert_all_live_intact(root: &Path, live: &[(SnapshotId, Vec<u8>)]) {
    let mut store = CasStore::open(root).unwrap();
    let vr = store.verify(true).unwrap();
    assert!(vr.ok);
    for (id, expected) in live {
        let got = store.get_bytes(id).unwrap();
        assert_eq!(&got, expected, "snapshot {id} corrupted after crash/GC");
    }
}

fn count_tmp_files(root: &Path) -> usize {
    let mut count = 0usize;
    for dir in [
        root.to_path_buf(),
        root.join("packs"),
        root.join("dicts"),
        root.join("snapshots"),
        root.join("manifests"),
    ] {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with(".tmp-") {
                    count += 1;
                }
            }
        }
    }
    count
}

#[test]
fn roaring_gc_reclaims_over_90_percent_of_dead_pack_bytes_after_deleting_half() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(1024, 4096, 16384, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 64 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    // 50 snapshots (25 live, 25 deleted) with incompressible unique payloads so dead pack bytes are huge.
    let mut live = Vec::new();
    let mut to_delete = Vec::new();
    let shared_base = prng_bytes(0x5555_6666, 16 * 1024);

    for v in 0..50u64 {
        let mut payload = shared_base.clone();
        payload.extend_from_slice(&prng_bytes(1000 + v, 24 * 1024));
        let id = store.put_bytes(&payload, BTreeMap::new()).unwrap();
        if v < 25 {
            live.push((id, payload));
        } else {
            to_delete.push(id);
        }
    }

    let bytes_live_only = {
        let tmp = TempDir::new().unwrap();
        let mut ref_store = CasStore::create(tmp.path(), cfg).unwrap();
        for (_, p) in &live {
            ref_store.put_bytes(p, BTreeMap::new()).unwrap();
        }
        ref_store.stats().unwrap().total_pack_bytes
    };

    let bytes_before = store.stats().unwrap().total_pack_bytes;
    let dead_pack_bytes = bytes_before.saturating_sub(bytes_live_only);
    assert!(dead_pack_bytes > 200 * 1024);

    for id in &to_delete {
        store.delete_snapshot(id).unwrap();
    }

    let gc_stats = store
        .gc(GcPolicy {
            repack_threshold: 0.0,
        })
        .unwrap();
    let bytes_after = store.stats().unwrap().total_pack_bytes;
    let reclaimed_pack_bytes = bytes_before.saturating_sub(bytes_after);
    let reclaim_frac = reclaimed_pack_bytes as f64 / dead_pack_bytes as f64;

    assert!(
        reclaim_frac >= 0.90,
        "expected >= 90% dead pack bytes reclaimed, got {:.1}% (before={bytes_before}, after={bytes_after}, live_ref={bytes_live_only})",
        reclaim_frac * 100.0
    );
    assert!(gc_stats.dead_chunks > 0);
    assert!(gc_stats.packs_deleted > 0);
    assert_eq!(count_tmp_files(dir.path()), 0);
    assert_all_live_intact(dir.path(), &live);
}

#[test]
fn gc_retains_newly_trained_active_dictionary_and_sweeps_orphaned_dicts() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 1024, 4096, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 64 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    let mut json_blob = Vec::new();
    for i in 0..80 {
        json_blob.extend_from_slice(
            format!("{{\"service\":\"gc-dict-test\",\"seq\":{i},\"region\":\"us-west-2\",\"status\":\"ok\"}}\n")
                .as_bytes(),
        );
    }
    let s1 = store.put_bytes(&json_blob, BTreeMap::new()).unwrap();

    // Train dict 1 (active, 0 chunks reference it yet) -> GC MUST keep dict 1!
    let d1 = store.train_dictionary(128, 16 * 1024).unwrap();
    let gc1 = store.gc(GcPolicy::default()).unwrap();
    assert_eq!(gc1.dicts_deleted, 0);
    assert!(dir.path().join("dicts").join(&d1.filename).exists());

    // Now write s2 (uses dict 1), then train dict 2 (active).
    let mut json_blob2 = json_blob.clone();
    json_blob2.extend_from_slice(b"{\"extra\":\"uses-dict-1\"}\n");
    let s2 = store.put_bytes(&json_blob2, BTreeMap::new()).unwrap();
    let d2 = store.train_dictionary(128, 16 * 1024).unwrap();

    // Delete s2 and run full-compaction GC: dict 1 is now unreferenced AND not active -> swept!
    // dict 2 IS active -> retained!
    store.delete_snapshot(&s2).unwrap();
    let gc2 = store
        .gc(GcPolicy {
            repack_threshold: 0.0,
        })
        .unwrap();
    assert_eq!(gc2.dicts_deleted, 1);
    assert!(!dir.path().join("dicts").join(&d1.filename).exists());
    assert!(dir.path().join("dicts").join(&d2.filename).exists());

    assert_eq!(store.get_bytes(&s1).unwrap(), json_blob);
    assert!(store.verify(true).unwrap().ok);
}

#[test]
fn gc_unconditionally_sweeps_orphans_and_stale_tmp_even_when_no_packs_change() {
    let dir = TempDir::new().unwrap();
    let mut store = CasStore::create(dir.path(), StoreConfig::default()).unwrap();
    let s1 = store.put_bytes(b"alive-data", BTreeMap::new()).unwrap();

    // Plant simulated mid-sweep orphan files and stale .tmp-* files in every directory.
    fs::write(
        dir.path().join(".tmp-current-99999-0123456789abcdef"),
        b"partial",
    )
    .unwrap();
    fs::write(
        dir.path()
            .join("packs/pack-0000000000009999-0123456789abcdef.pack"),
        b"orphan-pack",
    )
    .unwrap();
    fs::write(
        dir.path().join("packs/.tmp-pack-99999-fedcba9876543210"),
        b"tmp",
    )
    .unwrap();
    fs::write(
        dir.path().join(
            "snapshots/snap-0000000000000000000000000000000000000000000000000000000000000000.snap",
        ),
        b"orphan-snap",
    )
    .unwrap();
    fs::write(
        dir.path()
            .join("dicts/dict-00009999-0123456789abcdef.zdict"),
        b"orphan-dict",
    )
    .unwrap();

    let stats = store.gc(GcPolicy::default()).unwrap();
    assert_eq!(stats.packs_repacked, 0);
    assert!(stats.packs_deleted >= 1);
    assert!(stats.snapshots_orphaned_deleted >= 1);
    assert!(stats.dicts_deleted >= 1);
    assert!(stats.temp_files_cleaned >= 2);
    assert_eq!(count_tmp_files(dir.path()), 0);
    assert_eq!(store.get_bytes(&s1).unwrap(), b"alive-data");
    assert!(store.verify(true).unwrap().ok);
}

#[test]
fn deterministic_failpoint_matrix_commit_and_gc_zero_corruption() {
    let commit_points = [
        CrashPoint::AfterPackWriteBeforeFsync,
        CrashPoint::AfterPackFsyncBeforeRename,
        CrashPoint::AfterPackRenameBeforeDirFsync,
        CrashPoint::AfterSnapshotFsyncBeforeRename,
        CrashPoint::AfterManifestWriteBeforeFsync,
        CrashPoint::AfterManifestFsyncBeforeRename,
        CrashPoint::AfterCurrentFsyncBeforeRename,
        CrashPoint::AfterCurrentRenameBeforeDirFsync,
    ];

    for cp in commit_points {
        let dir = TempDir::new().unwrap();
        let cfg = StoreConfig {
            chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
            compression_level: 1,
            pack_target_bytes: 32 * 1024,
        };
        let mut store = CasStore::create(dir.path(), cfg).unwrap();
        let base_blob = prng_bytes(11, 20 * 1024);
        let base_id = store.put_bytes(&base_blob, BTreeMap::new()).unwrap();

        let next_blob = prng_bytes(22, 48 * 1024);
        let hook = AbortAtHook::new(cp);
        let res = store.put_bytes_with_hook(&next_blob, BTreeMap::new(), &hook);
        assert!(res.is_err(), "failpoint {cp:?} must abort");
        assert!(
            hook.fired.load(Ordering::SeqCst),
            "failpoint {cp:?} never fired"
        );

        // Reopen fresh: committed base_id MUST be 100% intact and verify(true) MUST pass!
        assert_all_live_intact(dir.path(), &[(base_id, base_blob.clone())]);

        // Follow-up GC sweeps any pre-swap orphans cleanly.
        let mut recovered = CasStore::open(dir.path()).unwrap();
        recovered
            .gc(GcPolicy {
                repack_threshold: 0.0,
            })
            .unwrap();
        assert_eq!(count_tmp_files(dir.path()), 0);
        assert_all_live_intact(dir.path(), &[(base_id, base_blob)]);
    }

    let gc_points = [
        CrashPoint::AfterPackWriteBeforeFsync,
        CrashPoint::AfterPackFsyncBeforeRename,
        CrashPoint::AfterPackRenameBeforeDirFsync,
        CrashPoint::AfterManifestWriteBeforeFsync,
        CrashPoint::AfterManifestFsyncBeforeRename,
        CrashPoint::AfterCurrentFsyncBeforeRename,
        CrashPoint::AfterCurrentRenameBeforeDirFsync,
        CrashPoint::BeforeUnlinkRetired(0),
        CrashPoint::AfterUnlinkRetired(0),
        CrashPoint::BeforeUnlinkRetired(1),
    ];

    for cp in gc_points {
        let dir = TempDir::new().unwrap();
        let (live, _) = populate_multi_pack_repo(dir.path());
        let mut store = CasStore::open(dir.path()).unwrap();

        let hook = AbortAtHook::new(cp);
        let res = store.gc_with_hook(
            GcPolicy {
                repack_threshold: 0.0,
            },
            &hook,
        );
        assert!(res.is_err(), "GC failpoint {cp:?} must abort");
        assert!(
            hook.fired.load(Ordering::SeqCst),
            "GC failpoint {cp:?} never fired"
        );

        // Immediately after crash, every live snapshot MUST verify bit-exact!
        assert_all_live_intact(dir.path(), &live);

        // Follow-up GC completes cleanly and leaves zero orphans or temp files.
        let mut recovered = CasStore::open(dir.path()).unwrap();
        recovered
            .gc(GcPolicy {
                repack_threshold: 0.0,
            })
            .unwrap();
        assert_eq!(count_tmp_files(dir.path()), 0);
        assert_all_live_intact(dir.path(), &live);
    }
}

fn parse_crash_point(name: &str) -> CrashPoint {
    match name {
        "AfterPackWriteBeforeFsync" => CrashPoint::AfterPackWriteBeforeFsync,
        "AfterPackFsyncBeforeRename" => CrashPoint::AfterPackFsyncBeforeRename,
        "AfterPackRenameBeforeDirFsync" => CrashPoint::AfterPackRenameBeforeDirFsync,
        "AfterManifestWriteBeforeFsync" => CrashPoint::AfterManifestWriteBeforeFsync,
        "AfterManifestFsyncBeforeRename" => CrashPoint::AfterManifestFsyncBeforeRename,
        "AfterCurrentFsyncBeforeRename" => CrashPoint::AfterCurrentFsyncBeforeRename,
        "AfterCurrentRenameBeforeDirFsync" => CrashPoint::AfterCurrentRenameBeforeDirFsync,
        "BeforeUnlinkRetired0" => CrashPoint::BeforeUnlinkRetired(0),
        "AfterUnlinkRetired0" => CrashPoint::AfterUnlinkRetired(0),
        "BeforeUnlinkRetired1" => CrashPoint::BeforeUnlinkRetired(1),
        other => panic!("unknown crash point {other}"),
    }
}

struct PipeSyncHook {
    target: CrashPoint,
}

impl CrashHook for PipeSyncHook {
    fn on_point(&self, point: CrashPoint) -> fastcdc_cas_core::Result<()> {
        if point == self.target {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "READY_FOR_SIGKILL").unwrap();
            stdout.flush().unwrap();
            // Block on stdin until parent sends SIGKILL.
            let mut buf = [0u8; 16];
            let _ = std::io::stdin().read(&mut buf);
        }
        Ok(())
    }
}

/// Child-process worker entry for real OS `SIGKILL` tests (no-op unless env vars are set).
#[test]
fn sigkill_worker_entry() {
    let Ok(repo) = std::env::var("FASTCDC_SIGKILL_REPO") else {
        return;
    };
    let mut store = CasStore::open(Path::new(&repo)).unwrap();
    if let Ok(point_name) = std::env::var("FASTCDC_SIGKILL_POINT") {
        let hook = PipeSyncHook {
            target: parse_crash_point(&point_name),
        };
        let _ = store.gc_with_hook(
            GcPolicy {
                repack_threshold: 0.0,
            },
            &hook,
        );
    } else if std::env::var("FASTCDC_SIGKILL_JITTER").is_ok() {
        let _ = store.gc(GcPolicy {
            repack_threshold: 0.0,
        });
    }
}

#[test]
fn real_os_sigkill_gc_synchronized_every_boundary_and_jitter_stress() {
    let exe = std::env::current_exe().unwrap();

    // Phase 1: Pipe-synchronized OS SIGKILL at EVERY GC durability boundary,
    // asserting WTERMSIG == SIGKILL (zero false-positive passes).
    let boundaries = [
        "AfterPackWriteBeforeFsync",
        "AfterPackFsyncBeforeRename",
        "AfterPackRenameBeforeDirFsync",
        "AfterManifestWriteBeforeFsync",
        "AfterManifestFsyncBeforeRename",
        "AfterCurrentFsyncBeforeRename",
        "AfterCurrentRenameBeforeDirFsync",
        "BeforeUnlinkRetired0",
        "AfterUnlinkRetired0",
        "BeforeUnlinkRetired1",
    ];

    for point in boundaries {
        let dir = TempDir::new().unwrap();
        let (live, _) = populate_multi_pack_repo(dir.path());

        let mut child = Command::new(&exe)
            .args(["--exact", "sigkill_worker_entry", "--nocapture"])
            .env("FASTCDC_SIGKILL_REPO", dir.path())
            .env("FASTCDC_SIGKILL_POINT", point)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut ready = false;
        while reader.read_line(&mut line).unwrap() > 0 {
            if line.trim() == "READY_FOR_SIGKILL" {
                ready = true;
                break;
            }
            line.clear();
        }
        assert!(ready, "worker did not reach READY_FOR_SIGKILL for {point}");

        // Send genuine OS SIGKILL (kill -9).
        let pid = child.id() as libc::pid_t;
        // SAFETY: `pid` is our live child process not yet waited on.
        let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!(rc, 0, "kill(SIGKILL) failed for {point}");

        let status = child.wait().unwrap();
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "expected child terminated by SIGKILL at {point}, got {status:?}"
        );

        // Immediately verify every surviving snapshot & run full follow-up GC recovery!
        assert_all_live_intact(dir.path(), &live);
        let mut recovered = CasStore::open(dir.path()).unwrap();
        recovered
            .gc(GcPolicy {
                repack_threshold: 0.0,
            })
            .unwrap();
        assert_eq!(count_tmp_files(dir.path()), 0);
        assert_all_live_intact(dir.path(), &live);
    }

    // Phase 2: Randomized jitter OS SIGKILL stress across 6 independent runs.
    for iter in 0..6u64 {
        let dir = TempDir::new().unwrap();
        let (live, _) = populate_multi_pack_repo(dir.path());
        let mut child = Command::new(&exe)
            .args(["--exact", "sigkill_worker_entry", "--nocapture"])
            .env("FASTCDC_SIGKILL_REPO", dir.path())
            .env("FASTCDC_SIGKILL_JITTER", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        std::thread::sleep(std::time::Duration::from_millis((iter % 4) + 1));
        let pid = child.id() as libc::pid_t;
        // SAFETY: child has not been waited yet; ESRCH if already exited is harmless.
        unsafe {
            let _ = libc::kill(pid, libc::SIGKILL);
        }
        let _ = child.wait().unwrap();

        assert_all_live_intact(dir.path(), &live);
        let mut recovered = CasStore::open(dir.path()).unwrap();
        recovered
            .gc(GcPolicy {
                repack_threshold: 0.0,
            })
            .unwrap();
        assert_eq!(count_tmp_files(dir.path()), 0);
        assert_all_live_intact(dir.path(), &live);
    }
}
