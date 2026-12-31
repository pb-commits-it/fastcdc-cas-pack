use fastcdc_cas_core::fsync::{CrashHook, CrashPoint};
use fastcdc_cas_core::gc::GcPolicy;
use fastcdc_cas_core::{
    CasStore, ChunkerConfig, Error, PackPlanAction, RepackPolicy, ScrubConfig, SnapshotId,
    StoreConfig,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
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

fn dir_snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == "LOCK" {
                    continue;
                }
                if p.is_dir() {
                    walk(base, &p, out);
                } else if let Ok(bytes) = fs::read(&p) {
                    out.insert(rel, bytes);
                }
            }
        }
    }
    walk(root, root, &mut out);
    out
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

fn assert_all_live_intact(root: &Path, live: &[(SnapshotId, Vec<u8>)]) {
    let mut store = CasStore::open(root).unwrap();
    let vr = store.verify(true).unwrap();
    assert!(vr.ok);
    for (id, expected) in live {
        let got = store.get_bytes(id).unwrap();
        assert_eq!(&got, expected, "snapshot {id} corrupted after crash/repack");
    }
}

fn populate_repack_crash_repo(root: &Path) -> Vec<(SnapshotId, Vec<u8>)> {
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 128 * 1024,
    };
    let mut store = CasStore::create(root, cfg).unwrap();

    // Partially-dead pack + fully-dead pack + multiple small live packs so repack
    // exercises dead delete, partial compaction, and small-pack coalescing together.
    let keep_a = prng_bytes(0x1001, 20 * 1024);
    let drop_a = prng_bytes(0x1002, 20 * 1024);
    let mut v1 = keep_a.clone();
    v1.extend_from_slice(&drop_a);
    let v1_id = store.put_bytes(&v1, BTreeMap::new()).unwrap();

    let mut live = Vec::new();
    let mut dead = vec![v1_id];

    let mut v2 = keep_a;
    v2.extend_from_slice(&prng_bytes(0x1003, 18 * 1024));
    let v2_id = store.put_bytes(&v2, BTreeMap::new()).unwrap();
    live.push((v2_id, v2));

    for i in 0..6u64 {
        let blob = prng_bytes(300 + i, 16 * 1024);
        let id = store.put_bytes(&blob, BTreeMap::new()).unwrap();
        if i % 2 == 0 {
            live.push((id, blob));
        } else {
            dead.push(id);
        }
    }
    for d in &dead {
        store.delete_snapshot(d).unwrap();
    }
    live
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
                "simulated repack crash at {point:?}"
            ))));
        }
        Ok(())
    }
}

struct TraceHook {
    events: Mutex<Vec<CrashPoint>>,
}

impl TraceHook {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }
}

impl CrashHook for TraceHook {
    fn on_point(&self, point: CrashPoint) -> fastcdc_cas_core::Result<()> {
        self.events.lock().unwrap().push(point);
        Ok(())
    }
}

#[test]
fn plan_gc_is_read_only_and_matches_actual_gc_execution() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 1024, 4096, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 64 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    // Seed structured data, train dict 1, write dict-1 snapshot, train dict 2,
    // delete dict-1 snapshot + another pack so keep/compact/delete/dict-delete all fire.
    let mut json_base = Vec::new();
    for i in 0..400u64 {
        let salt = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        json_base.extend_from_slice(
            format!(
                "{{\"service\":\"plan-gc\",\"seq\":{i},\"region\":\"us-west-2\",\"status\":\"ok\",\"salt\":\"{salt:016x}\"}}\n"
            )
            .as_bytes(),
        );
    }
    let s1 = store.put_bytes(&json_base, BTreeMap::new()).unwrap();
    let _d1 = store.train_dictionary(128, 16 * 1024).unwrap();

    let mut json_v2 = json_base.clone();
    json_v2.extend_from_slice(b"{\"extra\":\"dict1-only-payload-0123456789\"}\n");
    let s2 = store.put_bytes(&json_v2, BTreeMap::new()).unwrap();
    let _d2 = store.train_dictionary(128, 16 * 1024).unwrap();

    let keep_blob = prng_bytes(41, 16 * 1024);
    let drop_blob = prng_bytes(42, 16 * 1024);
    let mut mixed = keep_blob.clone();
    mixed.extend_from_slice(&drop_blob);
    let s_mixed = store.put_bytes(&mixed, BTreeMap::new()).unwrap();
    let mut mixed_keep = keep_blob;
    mixed_keep.extend_from_slice(&prng_bytes(43, 12 * 1024));
    let s_keep = store.put_bytes(&mixed_keep, BTreeMap::new()).unwrap();

    let s_dead = store
        .put_bytes(&prng_bytes(44, 24 * 1024), BTreeMap::new())
        .unwrap();

    store.delete_snapshot(&s2).unwrap();
    store.delete_snapshot(&s_mixed).unwrap();
    store.delete_snapshot(&s_dead).unwrap();

    // Plant an unrelated orphan and stale temp file to verify read-only inventory.
    fs::write(
        dir.path()
            .join("packs/pack-0000000000007777-0123456789abcdef.pack"),
        b"orphan-pack",
    )
    .unwrap();
    fs::write(
        dir.path().join("packs/.tmp-pack-12345-abcdef0123456789"),
        b"stale-tmp",
    )
    .unwrap();

    let before_fs = dir_snapshot(dir.path());
    let policy = GcPolicy {
        repack_threshold: 0.0,
    };
    let plan = store.plan_gc(policy).unwrap();
    let after_plan_fs = dir_snapshot(dir.path());

    // Zero filesystem mutation during plan_gc!
    assert_eq!(
        before_fs, after_plan_fs,
        "plan_gc must be strictly read-only"
    );
    assert!(plan.packs_to_compact >= 1);
    assert!(plan.packs_to_delete >= 1);
    assert!(plan.packs_to_keep >= 1);
    assert_eq!(plan.dicts_to_delete, 1);
    // 3 deleted snapshot recipes + 1 planted orphan pack = 4 orphaned files.
    assert_eq!(plan.orphaned_files, 4);
    assert_eq!(plan.stale_temp_files, 1);
    assert!(plan.estimated_reclaimable_bytes > 0);
    assert_eq!(
        plan.packs_to_keep + plan.packs_to_compact + plan.packs_to_delete,
        plan.packs.len()
    );

    let stats = store.gc(policy).unwrap();
    assert_eq!(plan.live_chunks, stats.live_chunks);
    assert_eq!(plan.dead_chunks, stats.dead_chunks);
    assert_eq!(plan.packs_to_keep, stats.packs_kept);
    assert_eq!(plan.packs_to_compact, stats.packs_repacked);
    assert_eq!(plan.dicts_to_delete, stats.dicts_deleted);
    assert_eq!(store.get_bytes(&s1).unwrap(), json_base);
    assert_eq!(store.get_bytes(&s_keep).unwrap(), mixed_keep);
    assert!(store.verify(true).unwrap().ok);
}

#[test]
fn repack_coalesces_small_live_packs_and_enforces_incremental_budget() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 256 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    // Create 16 small 100%-live packs (~12 KiB each -> << 50% of 256 KiB target).
    let mut live = Vec::new();
    for i in 0..16u64 {
        let blob = prng_bytes(700 + i, 12 * 1024);
        let id = store.put_bytes(&blob, BTreeMap::new()).unwrap();
        live.push((id, blob));
    }
    let initial_packs = store.list_packs().unwrap();
    assert_eq!(initial_packs.len(), 16);

    // Plant an unrelated orphan to also verify sweep_orphans = false skips unrelated orphans
    // while still unlinking retired input packs.
    let unrelated_orphan = dir
        .path()
        .join("packs/pack-0000000000008888-0123456789abcdef.pack");
    fs::write(&unrelated_orphan, b"unrelated-orphan").unwrap();

    // Budgeted repack fitting roughly 5 small packs (~65 KiB).
    let avg_pack_bytes = initial_packs[0].file_bytes;
    let budget = avg_pack_bytes * 5 + avg_pack_bytes / 2;
    let budgeted_policy = RepackPolicy {
        target_pack_bytes: None,
        min_pack_fill_ratio: 0.50,
        repack_threshold: 0.25,
        recompress_with_active_dict: false,
        max_bytes_budget: Some(budget),
        sweep_orphans: false,
    };

    let before_plan = dir_snapshot(dir.path());
    let plan1 = store.plan_repack(budgeted_policy).unwrap();
    assert_eq!(
        before_plan,
        dir_snapshot(dir.path()),
        "plan_repack must be strictly read-only"
    );
    assert!(plan1.budget_capped);
    assert!(plan1.planned_input_bytes <= budget);
    assert!(plan1.packs_to_coalesce >= 4 && plan1.packs_to_coalesce < 16);
    assert_eq!(plan1.packs_to_delete, 0);
    assert_eq!(
        plan1
            .packs
            .iter()
            .filter(|p| p.action == PackPlanAction::Compact)
            .count(),
        plan1.packs_to_compact
    );

    let stats1 = store.repack(budgeted_policy).unwrap();
    assert_eq!(stats1.packs_repacked, plan1.packs_to_compact);
    assert_eq!(stats1.packs_coalesced, plan1.packs_to_coalesce);
    assert_eq!(stats1.packs_created, 1);
    // Retired inputs were unlinked even with sweep_orphans = false, while unrelated orphan stayed!
    assert_eq!(stats1.packs_deleted, plan1.packs_to_compact);
    assert!(
        unrelated_orphan.exists(),
        "sweep_orphans=false must preserve unrelated pre-existing orphans"
    );
    let mid_packs = store.list_packs().unwrap().len();
    assert!(
        mid_packs < 16 && mid_packs > 2,
        "expected partial bounded progress, got {mid_packs} packs"
    );

    // Tiny budget smaller than a single pack still makes strict forward progress (no infinite loop).
    let tiny_policy = RepackPolicy {
        max_bytes_budget: Some(1),
        sweep_orphans: false,
        ..RepackPolicy::default()
    };
    let tiny_plan = store.plan_repack(tiny_policy).unwrap();
    assert!(tiny_plan.budget_capped);
    assert!(tiny_plan.packs_to_compact >= 2);
    let tiny_stats = store.repack(tiny_policy).unwrap();
    assert!(tiny_stats.packs_repacked >= 2);
    let after_tiny_packs = store.list_packs().unwrap().len();
    assert!(
        after_tiny_packs < mid_packs,
        "tiny budget must still strictly reduce pack count ({after_tiny_packs} < {mid_packs})"
    );

    // Unbounded repack coalesces all remaining small packs down to <= 2 packs and sweeps orphans.
    let full_policy = RepackPolicy::default();
    let full_plan = store.plan_repack(full_policy).unwrap();
    assert!(!full_plan.budget_capped);
    let stats2 = store.repack(full_policy).unwrap();
    assert!(
        !unrelated_orphan.exists(),
        "sweep_orphans=true must sweep orphan"
    );
    assert!(stats2.packs_created >= 1);
    let final_packs = store.list_packs().unwrap().len();
    assert!(
        final_packs <= 2,
        "expected <= 2 coalesced packs, got {final_packs}"
    );
    assert_all_live_intact(dir.path(), &live);
}

#[test]
fn repack_with_active_dict_recompresses_legacy_chunks_and_reclaims_bytes() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 1024, 4096, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 256 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    // Ingest structured JSON snapshots WITHOUT a dictionary first.
    let mut live = Vec::new();
    for s in 0..8usize {
        let mut doc = Vec::new();
        for seq in 0..45usize {
            doc.extend_from_slice(
                format!(
                    "{{\"schema\":\"v2-repack-telemetry\",\"service\":\"storage-compactor\",\
\"region\":\"us-west-2\",\"availability_zone\":\"us-west-2a\",\"shard\":{s},\
\"sequence\":{seq},\"endpoint\":\"/api/v2/packs/repack\",\"status\":\"ok\",\
\"payload_digest\":\"{:016x}\"}}\n",
                    (s as u64 * 1000 + seq as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                )
                .as_bytes(),
            );
        }
        let id = store.put_bytes(&doc, BTreeMap::new()).unwrap();
        live.push((id, doc));
    }

    // Train dictionary 1 (activated in manifest).
    let d1 = store.train_dictionary(256, 16 * 1024).unwrap();
    assert_eq!(d1.id, 1);

    let pack_bytes_before = store.stats().unwrap().total_pack_bytes;
    let policy = RepackPolicy {
        min_pack_fill_ratio: 0.0,
        repack_threshold: 1.0,
        recompress_with_active_dict: true,
        ..RepackPolicy::default()
    };
    let plan = store.plan_repack(policy).unwrap();
    assert!(plan.chunks_to_reencode > 0);
    assert_eq!(plan.packs_to_compact, 8);

    let stats = store.repack(policy).unwrap();
    assert_eq!(stats.chunks_reencoded, plan.chunks_to_reencode);
    assert!(stats.chunks_reencoded > 0);
    assert!(
        stats.bytes_after < stats.bytes_before,
        "expected active-dict repack to shrink repo ({} -> {})",
        stats.bytes_before,
        stats.bytes_after
    );
    let pack_bytes_after = store.stats().unwrap().total_pack_bytes;
    assert!(
        pack_bytes_after < pack_bytes_before,
        "expected pack bytes to shrink ({pack_bytes_before} -> {pack_bytes_after})"
    );
    assert_eq!(stats.packs_deleted, 8);
    assert_all_live_intact(dir.path(), &live);

    // Train dictionary 2 and repack again -> old dict 1 has zero surviving references and is deleted!
    let d2 = store.train_dictionary(256, 16 * 1024).unwrap();
    assert_eq!(d2.id, 2);
    let plan2 = store.plan_repack(policy).unwrap();
    assert_eq!(plan2.dicts_to_delete, 1);
    let stats2 = store.repack(policy).unwrap();
    assert_eq!(stats2.dicts_deleted, 1);
    assert!(!dir.path().join("dicts").join(&d1.filename).exists());
    assert!(dir.path().join("dicts").join(&d2.filename).exists());
    assert_all_live_intact(dir.path(), &live);
}

#[test]
fn repack_policy_validation_rejects_invalid_inputs() {
    let dir = TempDir::new().unwrap();
    let mut store = CasStore::create(dir.path(), StoreConfig::default()).unwrap();

    let bad_policies = [
        RepackPolicy {
            min_pack_fill_ratio: f64::NAN,
            ..RepackPolicy::default()
        },
        RepackPolicy {
            min_pack_fill_ratio: -0.1,
            ..RepackPolicy::default()
        },
        RepackPolicy {
            min_pack_fill_ratio: 1.1,
            ..RepackPolicy::default()
        },
        RepackPolicy {
            repack_threshold: f64::NAN,
            ..RepackPolicy::default()
        },
        RepackPolicy {
            repack_threshold: -0.1,
            ..RepackPolicy::default()
        },
        RepackPolicy {
            repack_threshold: 1.1,
            ..RepackPolicy::default()
        },
        RepackPolicy {
            target_pack_bytes: Some(512),
            ..RepackPolicy::default()
        },
        RepackPolicy {
            max_bytes_budget: Some(0),
            ..RepackPolicy::default()
        },
    ];

    for policy in bad_policies {
        assert!(
            matches!(store.plan_repack(policy), Err(Error::InvalidConfig(_))),
            "expected InvalidConfig from plan_repack for {policy:?}"
        );
        assert!(
            matches!(store.repack(policy), Err(Error::InvalidConfig(_))),
            "expected InvalidConfig from repack for {policy:?}"
        );
    }
}

#[test]
fn repack_deterministic_failpoint_matrix_and_trace_order_zero_corruption() {
    // 1. Verify exact 2PC durability trace ordering via recording hook.
    {
        let dir = TempDir::new().unwrap();
        let live = populate_repack_crash_repo(dir.path());
        let mut store = CasStore::open(dir.path()).unwrap();
        let trace = TraceHook::new();
        let policy = RepackPolicy {
            min_pack_fill_ratio: 0.90,
            repack_threshold: 0.0,
            ..RepackPolicy::default()
        };
        let stats = store.repack_with_hook(policy, &trace).unwrap();
        assert!(stats.packs_created >= 1);
        assert!(stats.packs_deleted >= 2);

        let events = trace.events.lock().unwrap();
        let commit_idx = events
            .iter()
            .position(|&p| p == CrashPoint::AfterCurrentRenameBeforeDirFsync)
            .expect("AfterCurrentRenameBeforeDirFsync must fire");

        let mut saw_pack_point = false;
        let mut saw_manifest_point = false;
        let mut saw_unlink_point = false;
        for (idx, &cp) in events.iter().enumerate() {
            match cp {
                CrashPoint::AfterPackWriteBeforeFsync
                | CrashPoint::AfterPackFsyncBeforeRename
                | CrashPoint::AfterPackRenameBeforeDirFsync => {
                    saw_pack_point = true;
                    assert!(
                        idx < commit_idx,
                        "pack durability point {cp:?} fired at {idx} >= commit {commit_idx}"
                    );
                }
                CrashPoint::AfterManifestWriteBeforeFsync
                | CrashPoint::AfterManifestFsyncBeforeRename
                | CrashPoint::AfterCurrentFsyncBeforeRename => {
                    saw_manifest_point = true;
                    assert!(
                        idx < commit_idx,
                        "manifest/CURRENT pre-commit point {cp:?} fired at {idx} >= commit {commit_idx}"
                    );
                }
                CrashPoint::BeforeUnlinkRetired(_) | CrashPoint::AfterUnlinkRetired(_) => {
                    saw_unlink_point = true;
                    assert!(
                        idx > commit_idx,
                        "unlink point {cp:?} fired at {idx} <= commit {commit_idx}"
                    );
                }
                _ => {}
            }
        }
        assert!(saw_pack_point && saw_manifest_point && saw_unlink_point);
        assert_all_live_intact(dir.path(), &live);
    }

    // 2. Abort at all 10 repack CrashPoint boundaries and verify zero loss & clean GC recovery.
    let points = [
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

    let policy = RepackPolicy {
        min_pack_fill_ratio: 0.90,
        repack_threshold: 0.0,
        ..RepackPolicy::default()
    };

    for cp in points {
        let dir = TempDir::new().unwrap();
        let live = populate_repack_crash_repo(dir.path());
        let mut store = CasStore::open(dir.path()).unwrap();

        let hook = AbortAtHook::new(cp);
        let res = store.repack_with_hook(policy, &hook);
        assert!(res.is_err(), "repack failpoint {cp:?} must abort");
        assert!(
            hook.fired.load(Ordering::SeqCst),
            "repack failpoint {cp:?} never fired"
        );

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
        other => panic!("unknown repack crash point {other}"),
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
            let mut buf = [0u8; 16];
            let _ = std::io::stdin().read(&mut buf);
        }
        Ok(())
    }
}

/// Child-process worker entry for real OS `SIGKILL` repack tests (no-op unless env vars are set).
#[test]
fn repack_sigkill_worker_entry() {
    let Ok(repo) = std::env::var("FASTCDC_REPACK_SIGKILL_REPO") else {
        return;
    };
    let Ok(point_name) = std::env::var("FASTCDC_REPACK_SIGKILL_POINT") else {
        return;
    };
    let mut store = CasStore::open(Path::new(&repo)).unwrap();
    let hook = PipeSyncHook {
        target: parse_crash_point(&point_name),
    };
    let _ = store.repack_with_hook(
        RepackPolicy {
            min_pack_fill_ratio: 0.90,
            repack_threshold: 0.0,
            ..RepackPolicy::default()
        },
        &hook,
    );
}

#[test]
fn real_os_sigkill_repack_synchronized_every_boundary() {
    let exe = std::env::current_exe().unwrap();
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
        let live = populate_repack_crash_repo(dir.path());

        let mut child = Command::new(&exe)
            .args(["--exact", "repack_sigkill_worker_entry", "--nocapture"])
            .env("FASTCDC_REPACK_SIGKILL_REPO", dir.path())
            .env("FASTCDC_REPACK_SIGKILL_POINT", point)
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
        assert!(
            ready,
            "repack worker did not reach READY_FOR_SIGKILL for {point}"
        );

        let pid = child.id() as libc::pid_t;
        // SAFETY: `pid` is our live child process not yet waited on.
        let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!(rc, 0, "kill(SIGKILL) failed for {point}");

        let status = child.wait().unwrap();
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "expected repack child terminated by SIGKILL at {point}, got {status:?}"
        );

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

fn json_telemetry_doc(seed_base: u64, records: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..records {
        let salt = (seed_base * 10_000 + i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        out.extend_from_slice(
            format!(
                "{{\"service\":\"storage-node\",\"env\":\"prod\",\"region\":\"us-east-1\",\"seq\":{i},\"status\":\"ok\",\"digest\":\"{salt:016x}\"}}\n"
            )
            .as_bytes(),
        );
    }
    out
}

/// Build a repository with a mixed kept pack containing mostly live `Raw` chunks
/// plus a minority of dead `ZstdDict(1)` chunks after rotating to dictionary 2,
/// and optionally an additional fully-dead pack.
fn setup_mixed_pack_after_dict_rotation(
    repo_dir: &Path,
    add_fully_dead_pack: bool,
) -> (CasStore, Vec<u8>, Vec<u8>, String, SnapshotId) {
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(1024, 2048, 8192, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 512 * 1024,
    };
    let mut store = CasStore::create(repo_dir, cfg).unwrap();

    // Seed training corpus so dictionary 1 achieves strong compression on JSON chunks.
    let seed_json = json_telemetry_doc(1, 500);
    let s_seed = store.put_bytes(&seed_json, BTreeMap::new()).unwrap();
    let d1 = store.train_dictionary(256, 16 * 1024).unwrap();
    assert_eq!(d1.id, 1);

    // One directory put creates a single mixed pack: mostly Raw chunks (incompressible)
    // plus ZstdDict(1) chunks (JSON), so dead fraction after dropping JSON is < 0.25.
    let a_json = json_telemetry_doc(2, 160);
    let b_bin = prng_bytes(0x5eed_b10b, 140 * 1024);
    let src_dir = TempDir::new().unwrap();
    fs::write(src_dir.path().join("a.json"), &a_json).unwrap();
    fs::write(src_dir.path().join("b.bin"), &b_bin).unwrap();
    let s_mixed = store
        .put_directory(src_dir.path(), BTreeMap::new())
        .unwrap();

    // Confirm the newly created mixed pack contains BOTH Raw and ZstdDict(1) entries!
    let packs_after_mixed = store.list_packs().unwrap();
    let mixed_pack = packs_after_mixed.last().unwrap();
    let mixed_ins = store.inspect_pack(mixed_pack.pack_id, None).unwrap();
    assert!(
        mixed_ins.codec_counts.raw > mixed_ins.codec_counts.zstd_dict * 3,
        "expected mixed pack dominated by Raw entries (<25% dead when JSON deleted): {:?}",
        mixed_ins.codec_counts
    );
    assert!(
        mixed_ins.codec_counts.zstd_dict > 0,
        "expected mixed pack to contain ZstdDict(1) entries: {:?}",
        mixed_ins.codec_counts
    );

    // Keep b.bin alive via a second snapshot.
    let s_keep_b = store.put_bytes(&b_bin, BTreeMap::new()).unwrap();

    // Rotate to dictionary 2 (active).
    let d2 = store.train_dictionary(256, 16 * 1024).unwrap();
    assert_eq!(d2.id, 2);

    // Optional fully-dead pack that sorts ahead of the mixed pack under budget limits.
    if add_fully_dead_pack {
        let dead_snap = store
            .put_bytes(&prng_bytes(0xdead_beef, 32 * 1024), BTreeMap::new())
            .unwrap();
        store.delete_snapshot(&dead_snap).unwrap();
    }

    // Delete the mixed snapshot and seed snapshot so only `s_keep_b` remains live:
    // the mixed pack now holds live Raw chunks + dead ZstdDict(1) chunks (< 25% dead).
    store.delete_snapshot(&s_mixed).unwrap();
    store.delete_snapshot(&s_seed).unwrap();

    (store, a_json, b_bin, d1.filename, s_keep_b)
}

#[test]
fn kept_pack_dead_dict_entries_retain_dictionary_across_gc_and_repack_modes() {
    // Scenario 1: Default GC (`repack_threshold = 0.25`) keeps the mixed pack.
    {
        let dir = TempDir::new().unwrap();
        let (mut store, a_json, b_bin, d1_file, s_keep_b) =
            setup_mixed_pack_after_dict_rotation(dir.path(), false);

        let plan = store.plan_gc(GcPolicy::default()).unwrap();
        assert_eq!(
            plan.dicts_to_delete, 0,
            "plan_gc must retain dict 1 while kept pack still contains dead dict-1 entries"
        );
        let stats = store.gc(GcPolicy::default()).unwrap();
        assert_eq!(stats.dicts_deleted, 0);
        assert!(dir.path().join("dicts").join(&d1_file).exists());
        assert!(store.verify(true).unwrap().ok);
        assert!(store.scrub(ScrubConfig::default()).unwrap().ok);

        // Re-putting a.json deduplicates against the dead-but-indexed entries in the kept pack;
        // it MUST remain readable both immediately and after reopening the store!
        let s_reput = store.put_bytes(&a_json, BTreeMap::new()).unwrap();
        assert_eq!(store.get_bytes(&s_reput).unwrap(), a_json);
        assert_eq!(store.get_bytes(&s_keep_b).unwrap(), b_bin);
        drop(store);

        let mut reopened = CasStore::open(dir.path()).unwrap();
        assert_eq!(reopened.get_bytes(&s_reput).unwrap(), a_json);
        assert_eq!(reopened.get_bytes(&s_keep_b).unwrap(), b_bin);
        assert!(reopened.verify(true).unwrap().ok);
        assert!(reopened.scrub(ScrubConfig::default()).unwrap().ok);

        // Once s_reput is deleted and the mixed pack is actually compacted (threshold 0.0),
        // dict 1 has zero references in any remaining pack and IS cleanly pruned.
        reopened.delete_snapshot(&s_reput).unwrap();
        let full_plan = reopened
            .plan_gc(GcPolicy {
                repack_threshold: 0.0,
            })
            .unwrap();
        assert_eq!(full_plan.dicts_to_delete, 1);
        let full_gc = reopened
            .gc(GcPolicy {
                repack_threshold: 0.0,
            })
            .unwrap();
        assert_eq!(full_gc.dicts_deleted, 1);
        assert!(!dir.path().join("dicts").join(&d1_file).exists());
        assert!(reopened.verify(true).unwrap().ok);
        assert!(reopened.scrub(ScrubConfig::default()).unwrap().ok);
    }

    // Scenario 2: `repack(min_pack_fill_ratio = 0.0)` keeps the mixed pack.
    {
        let dir = TempDir::new().unwrap();
        let (mut store, a_json, b_bin, d1_file, s_keep_b) =
            setup_mixed_pack_after_dict_rotation(dir.path(), false);

        let policy = RepackPolicy {
            min_pack_fill_ratio: 0.0,
            ..RepackPolicy::default()
        };
        let plan = store.plan_repack(policy).unwrap();
        assert_eq!(
            plan.dicts_to_delete, 0,
            "plan_repack must retain dict 1 while mixed pack is kept"
        );
        let stats = store.repack(policy).unwrap();
        assert_eq!(stats.dicts_deleted, 0);
        assert!(dir.path().join("dicts").join(&d1_file).exists());
        assert!(store.verify(true).unwrap().ok);
        assert!(store.scrub(ScrubConfig::default()).unwrap().ok);

        let s_reput = store.put_bytes(&a_json, BTreeMap::new()).unwrap();
        drop(store);
        let mut reopened = CasStore::open(dir.path()).unwrap();
        assert_eq!(reopened.get_bytes(&s_reput).unwrap(), a_json);
        assert_eq!(reopened.get_bytes(&s_keep_b).unwrap(), b_bin);
        assert!(reopened.verify(true).unwrap().ok);
        assert!(reopened.scrub(ScrubConfig::default()).unwrap().ok);
    }

    // Scenario 3: `repack(max_bytes_budget = Some(1))` at default `min_pack_fill_ratio = 0.50`
    // with a fully-dead pack consuming the budget so the mixed pack is kept.
    {
        let dir = TempDir::new().unwrap();
        let (mut store, a_json, b_bin, d1_file, s_keep_b) =
            setup_mixed_pack_after_dict_rotation(dir.path(), true);

        let policy = RepackPolicy {
            max_bytes_budget: Some(1),
            ..RepackPolicy::default()
        };
        let plan = store.plan_repack(policy).unwrap();
        assert!(plan.budget_capped);
        assert!(plan.packs_to_delete >= 1);
        assert_eq!(
            plan.dicts_to_delete, 0,
            "budget-capped plan_repack must retain dict 1 for kept mixed pack"
        );
        let stats = store.repack(policy).unwrap();
        assert_eq!(stats.dicts_deleted, 0);
        assert!(dir.path().join("dicts").join(&d1_file).exists());
        assert!(store.verify(true).unwrap().ok);
        assert!(store.scrub(ScrubConfig::default()).unwrap().ok);

        let s_reput = store.put_bytes(&a_json, BTreeMap::new()).unwrap();
        drop(store);
        let mut reopened = CasStore::open(dir.path()).unwrap();
        assert_eq!(reopened.get_bytes(&s_reput).unwrap(), a_json);
        assert_eq!(reopened.get_bytes(&s_keep_b).unwrap(), b_bin);
        assert!(reopened.verify(true).unwrap().ok);
        assert!(reopened.scrub(ScrubConfig::default()).unwrap().ok);
    }
}

#[test]
fn repack_recompress_with_active_dict_converges_and_budgeted_loop_terminates() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(1024, 2048, 8192, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 512 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    // Populate multiple mixed packs, each holding BOTH compressible JSON chunks
    // (`Zstd`) and incompressible random chunks (`Raw`).
    let mut live = Vec::new();
    for idx in 0..5u64 {
        let mut doc = json_telemetry_doc(100 + idx, 140);
        doc.extend_from_slice(&prng_bytes(0x7000 + idx, 48 * 1024));
        let id = store.put_bytes(&doc, BTreeMap::new()).unwrap();
        live.push((id, doc));
    }

    // Train dictionary 1 (activated).
    let d1 = store.train_dictionary(256, 16 * 1024).unwrap();
    assert_eq!(d1.id, 1);

    let recompress_only = RepackPolicy {
        min_pack_fill_ratio: 0.0,
        repack_threshold: 1.0,
        recompress_with_active_dict: true,
        ..RepackPolicy::default()
    };

    // Pass 1 converts all Zstd chunks to ZstdDict(1) (or Raw fallback), leaving Raw chunks terminal.
    let plan1 = store.plan_repack(recompress_only).unwrap();
    assert!(plan1.chunks_to_reencode > 0);
    assert!(plan1.chunks_to_copy_verbatim > 0);
    let stats1 = store.repack(recompress_only).unwrap();
    assert_eq!(stats1.chunks_reencoded, plan1.chunks_to_reencode);
    assert!(stats1.packs_created >= 1);

    // Pass 2 MUST be an exact no-op (Raw chunks are never re-selected).
    let plan2 = store.plan_repack(recompress_only).unwrap();
    assert_eq!(plan2.packs_to_compact, 0);
    assert_eq!(plan2.chunks_to_reencode, 0);
    assert!(!plan2.budget_capped);
    let stats2 = store.repack(recompress_only).unwrap();
    assert_eq!(stats2.chunks_reencoded, 0);
    assert_eq!(stats2.packs_created, 0);
    assert_eq!(stats2.packs_deleted, 0);
    assert_all_live_intact(dir.path(), &live);

    // Add more mixed packs using dict 1, then rotate to dictionary 2 and drive a
    // byte-budgeted incremental loop (`max_bytes_budget = Some(1)`) while `budget_capped`
    // or work remains — proving bounded convergence without infinite rewrites!
    for idx in 5..9u64 {
        let mut doc = json_telemetry_doc(100 + idx, 140);
        doc.extend_from_slice(&prng_bytes(0x7000 + idx, 32 * 1024));
        let id = store.put_bytes(&doc, BTreeMap::new()).unwrap();
        live.push((id, doc));
    }
    let d2 = store.train_dictionary(256, 16 * 1024).unwrap();
    assert_eq!(d2.id, 2);

    let budgeted_policy = RepackPolicy {
        min_pack_fill_ratio: 0.0,
        repack_threshold: 1.0,
        recompress_with_active_dict: true,
        max_bytes_budget: Some(1),
        ..RepackPolicy::default()
    };
    let initial_packs = store.list_packs().unwrap().len();
    let max_iters = initial_packs + 2;
    let mut iters = 0usize;
    loop {
        let plan = store.plan_repack(budgeted_policy).unwrap();
        if plan.packs_to_compact == 0 && plan.packs_to_delete == 0 && plan.dicts_to_delete == 0 {
            assert!(!plan.budget_capped);
            assert_eq!(plan.chunks_to_reencode, 0);
            break;
        }
        iters += 1;
        assert!(
            iters <= max_iters,
            "budgeted recompress loop failed to converge within {max_iters} iterations (plan={plan:?})"
        );
        let st = store.repack(budgeted_policy).unwrap();
        assert_eq!(st.chunks_reencoded, plan.chunks_to_reencode);
        assert_eq!(st.packs_repacked, plan.packs_to_compact);
    }
    assert!(iters >= 2, "expected multiple budgeted passes, ran {iters}");
    assert!(!dir.path().join("dicts").join(&d1.filename).exists());
    assert!(dir.path().join("dicts").join(&d2.filename).exists());
    assert!(store.verify(true).unwrap().ok);
    assert!(store.scrub(ScrubConfig::default()).unwrap().ok);
    assert_all_live_intact(dir.path(), &live);
}
