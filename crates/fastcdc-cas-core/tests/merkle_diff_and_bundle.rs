use fastcdc_cas_core::bundle::{
    BUNDLE_FLAG_DELTA, BUNDLE_FORMAT_VERSION, BUNDLE_FRAME_TAG_CHUNK, BUNDLE_FRAME_TAG_END,
    BUNDLE_HEADER_LEN, BUNDLE_HEADER_MAGIC, BUNDLE_TRAILER_LEN, BUNDLE_TRAILER_MAGIC,
};
use fastcdc_cas_core::fsync::{CrashHook, CrashPoint};
use fastcdc_cas_core::hash::{bytes_to_hex, hex_to_bytes32, ChunkId};
use fastcdc_cas_core::manifest::{
    encode_envelope, snapshot_filename, SnapshotFileEntry, SnapshotKind, SnapshotRecipe,
    SNAPSHOT_ENVELOPE_MAGIC,
};
use fastcdc_cas_core::merkle::{
    compute_chunks_merkle_root, compute_entry_leaf, compute_snapshot_merkle_root, MERKLE_NODE_TAG,
};
use fastcdc_cas_core::{
    CasStore, ChunkerConfig, Error, FileChangeKind, GcPolicy, ImportOptions, MerkleProof,
    ScrubConfig, SnapshotId, StoreConfig, MAX_CHUNK_SIZE,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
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

fn resign_bundle_trailer(bundle: &mut [u8]) {
    let body_len = bundle.len() - BUNDLE_TRAILER_LEN;
    let digest = blake3::hash(&bundle[..body_len]);
    bundle[body_len..body_len + 32].copy_from_slice(digest.as_bytes());
    bundle[body_len + 32..body_len + 40].copy_from_slice(&BUNDLE_TRAILER_MAGIC);
}

type SyntheticFrame = (ChunkId, u32, u32, u8, u32, Vec<u8>);

fn build_synthetic_bundle(
    recipe_envelope: &[u8],
    target_id: SnapshotId,
    merkle_root: [u8; 32],
    base_id: Option<SnapshotId>,
    frames: &[SyntheticFrame],
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut hdr = [0u8; BUNDLE_HEADER_LEN];
    hdr[0..8].copy_from_slice(&BUNDLE_HEADER_MAGIC);
    hdr[8..10].copy_from_slice(&BUNDLE_FORMAT_VERSION.to_le_bytes());
    let flags: u16 = if base_id.is_some() {
        BUNDLE_FLAG_DELTA
    } else {
        0
    };
    hdr[10..12].copy_from_slice(&flags.to_le_bytes());
    if let Some(bid) = base_id {
        hdr[12..44].copy_from_slice(bid.as_bytes());
    }
    hdr[44..76].copy_from_slice(target_id.as_bytes());
    hdr[76..108].copy_from_slice(&merkle_root);
    hdr[108..112].copy_from_slice(&(recipe_envelope.len() as u32).to_le_bytes());

    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(recipe_envelope);
    for (cid, raw_len, stored_len, codec, crc, payload) in frames {
        buf.push(BUNDLE_FRAME_TAG_CHUNK);
        buf.extend_from_slice(cid.as_bytes());
        buf.extend_from_slice(&raw_len.to_le_bytes());
        buf.extend_from_slice(&stored_len.to_le_bytes());
        buf.push(*codec);
        buf.push(0); // flags
        buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
        buf.extend_from_slice(&crc.to_le_bytes());
        buf.extend_from_slice(payload);
    }
    buf.push(BUNDLE_FRAME_TAG_END);
    let digest = blake3::hash(&buf);
    buf.extend_from_slice(digest.as_bytes());
    buf.extend_from_slice(&BUNDLE_TRAILER_MAGIC);
    buf
}

#[test]
fn merkle_root_deterministic_and_inclusion_proof_rejects_relabel_position_forgery_truncation_and_internal_node(
) {
    let repo = TempDir::new().unwrap();
    let mut store = CasStore::create(repo.path(), StoreConfig::default()).unwrap();

    // 1. Blob snapshot proof.
    let blob_data = prng_bytes(0xaa11, 24 * 1024);
    let blob_id = store.put_bytes(&blob_data, BTreeMap::new()).unwrap();
    let blob_root_hex = store.snapshot_merkle_root(&blob_id).unwrap();
    let blob_root = hex_to_bytes32(&blob_root_hex).unwrap();
    let blob_proof = store.merkle_proof_for_entry(&blob_id, "").unwrap();
    assert!(blob_proof.verify(&blob_root));
    assert_eq!(blob_proof.leaf_count, 1);
    assert_eq!(blob_proof.leaf_index, 0);
    assert!(blob_proof.siblings.is_empty());

    // 2. Odd (3-file) directory tree: tests odd-node promotion AND position/count binding!
    let dir3 = TempDir::new().unwrap();
    fs::write(dir3.path().join("a.txt"), b"alpha-content").unwrap();
    fs::write(dir3.path().join("b.txt"), b"beta-content-12345").unwrap();
    fs::write(dir3.path().join("c.txt"), b"gamma-content-67890").unwrap();
    let snap3 = store.put_directory(dir3.path(), BTreeMap::new()).unwrap();
    let root3_hex = store.snapshot_merkle_root(&snap3).unwrap();
    let root3 = hex_to_bytes32(&root3_hex).unwrap();

    // Reopen fresh and assert determinism.
    let mut reopened = CasStore::open(repo.path()).unwrap();
    assert_eq!(reopened.snapshot_merkle_root(&snap3).unwrap(), root3_hex);

    for (idx, name) in ["a.txt", "b.txt", "c.txt"].iter().enumerate() {
        let proof = store.merkle_proof_for_entry(&snap3, name).unwrap();
        assert_eq!(proof.leaf_index, idx);
        assert_eq!(proof.leaf_count, 3);
        assert!(proof.verify(&root3), "valid proof failed for {name}");
    }

    // Relabelled rel_path rejected!
    let mut relabel = store.merkle_proof_for_entry(&snap3, "a.txt").unwrap();
    relabel.rel_path = "evil.txt".into();
    assert!(!relabel.verify(&root3));

    // Mutated size / mode / file_blake3 / chunks_merkle_root all rejected!
    let mut bad_size = store.merkle_proof_for_entry(&snap3, "a.txt").unwrap();
    bad_size.size += 1;
    assert!(!bad_size.verify(&root3));

    let mut bad_mode = store.merkle_proof_for_entry(&snap3, "a.txt").unwrap();
    bad_mode.mode = 0o755;
    assert!(!bad_mode.verify(&root3));

    let mut bad_fb = store.merkle_proof_for_entry(&snap3, "a.txt").unwrap();
    bad_fb.file_blake3 = "0".repeat(64);
    assert!(!bad_fb.verify(&root3));

    let mut bad_cr = store.merkle_proof_for_entry(&snap3, "a.txt").unwrap();
    bad_cr.chunks_merkle_root = "f".repeat(64);
    assert!(!bad_cr.verify(&root3));

    // Position / leaf_count forgery: leaf 2 of 3 MUST NOT verify as (1, 2) or (4, 5)!
    let proof_c = store.merkle_proof_for_entry(&snap3, "c.txt").unwrap();
    assert_eq!(proof_c.leaf_index, 2);
    assert_eq!(proof_c.leaf_count, 3);
    let mut forged_1_2 = proof_c.clone();
    forged_1_2.leaf_index = 1;
    forged_1_2.leaf_count = 2;
    assert!(
        !forged_1_2.verify(&root3),
        "leaf (2, 3) must not verify as (1, 2)"
    );
    let mut forged_4_5 = proof_c.clone();
    forged_4_5.leaf_index = 4;
    forged_4_5.leaf_count = 5;
    assert!(
        !forged_4_5.verify(&root3),
        "leaf (2, 3) must not verify as (4, 5)"
    );

    // Truncated and overlong sibling lists rejected!
    let mut truncated = store.merkle_proof_for_entry(&snap3, "a.txt").unwrap();
    truncated.siblings.pop();
    assert!(!truncated.verify(&root3));

    let mut extended = store.merkle_proof_for_entry(&snap3, "a.txt").unwrap();
    extended.siblings.push("0".repeat(64));
    assert!(!extended.verify(&root3));

    // Even (4-file) tree: verify all 4 leaves and reject presenting an internal node as a leaf.
    let dir4 = TempDir::new().unwrap();
    for name in ["f1.txt", "f2.txt", "f3.txt", "f4.txt"] {
        fs::write(dir4.path().join(name), format!("data-{name}")).unwrap();
    }
    let snap4 = store.put_directory(dir4.path(), BTreeMap::new()).unwrap();
    let root4 = hex_to_bytes32(&store.snapshot_merkle_root(&snap4).unwrap()).unwrap();
    for name in ["f1.txt", "f2.txt", "f3.txt", "f4.txt"] {
        let p = store.merkle_proof_for_entry(&snap4, name).unwrap();
        assert!(p.verify(&root4));
    }

    // Attempt to forge an internal node (hash(leaf0, leaf1)) as a 2-leaf tree entry.
    let p0 = store.merkle_proof_for_entry(&snap4, "f1.txt").unwrap();
    let p2 = store.merkle_proof_for_entry(&snap4, "f3.txt").unwrap();
    let mut internal_h = blake3::Hasher::new();
    internal_h.update(MERKLE_NODE_TAG);
    internal_h.update(&hex_to_bytes32(&p0.siblings[0]).unwrap());
    internal_h.update(&hex_to_bytes32(&p2.siblings[0]).unwrap());
    let fake_internal_hex = bytes_to_hex(internal_h.finalize().as_bytes());
    let fake_leaf_proof = MerkleProof {
        rel_path: "f1.txt".into(),
        size: 0,
        mode: 0o644,
        file_blake3: fake_internal_hex.clone(),
        chunks_merkle_root: fake_internal_hex,
        leaf_index: 0,
        leaf_count: 2,
        siblings: vec![p0.siblings[1].clone()],
    };
    assert!(!fake_leaf_proof.verify(&root4));

    // Overflow-safe width halving against hostile leaf_count = usize::MAX (must not panic!).
    let hostile_max_trailing = MerkleProof {
        rel_path: "a.txt".into(),
        size: 13,
        mode: 0o644,
        file_blake3: p0.file_blake3.clone(),
        chunks_merkle_root: p0.chunks_merkle_root.clone(),
        leaf_index: usize::MAX - 1,
        leaf_count: usize::MAX,
        siblings: vec![],
    };
    assert!(!hostile_max_trailing.verify(&root3));

    let hostile_max_full = MerkleProof {
        rel_path: "a.txt".into(),
        size: 13,
        mode: 0o644,
        file_blake3: p0.file_blake3,
        chunks_merkle_root: p0.chunks_merkle_root,
        leaf_index: 0,
        leaf_count: usize::MAX,
        siblings: vec!["0".repeat(64); 64],
    };
    assert!(!hostile_max_full.verify(&root3));
}

#[test]
fn v01_recipe_without_merkle_root_deserializes_and_computes_root() {
    let payload = b"legacy-v01-blob-content";
    let cid = ChunkId::from_bytes(payload);
    let fhash = blake3::hash(payload).to_hex().to_string();

    // JSON matching v0.1 format (strictly omitting `merkle_root`).
    let v01_json = serde_json::json!({
        "version": 1,
        "kind": "blob",
        "total_bytes": payload.len(),
        "content_blake3": fhash,
        "entries": [{
            "rel_path": "",
            "size": payload.len(),
            "mode": 420,
            "file_blake3": fhash,
            "chunks": [cid.to_hex()]
        }],
        "created_at_epoch_ms": 1700000000000u64,
        "tags": {"legacy": "v01"}
    });
    let raw_json = serde_json::to_vec(&v01_json).unwrap();
    assert!(!String::from_utf8_lossy(&raw_json).contains("merkle_root"));

    let mut recipe: SnapshotRecipe = serde_json::from_slice(&raw_json).unwrap();
    assert!(recipe.merkle_root.is_none());
    recipe.validate().unwrap();

    let computed = compute_snapshot_merkle_root(&recipe).unwrap();
    let expected_leaf = compute_entry_leaf(&recipe.entries[0]).unwrap();
    assert_ne!(computed, expected_leaf); // wrapped with FCDC_MERKLE_ROOT_V1
    let chunks_root = compute_chunks_merkle_root(&[cid]);
    assert_ne!(chunks_root, [0u8; 32]);

    // Tampered merkle_root on a recipe MUST be rejected by validate().
    recipe.merkle_root = Some("a".repeat(64));
    assert!(matches!(recipe.validate(), Err(Error::Corruption(_))));
}

#[test]
fn diff_snapshots_detects_added_removed_modified_mode_changed_and_chunk_reuse() {
    let repo = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(1024, 4096, 16384, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 256 * 1024,
    };
    let mut store = CasStore::create(repo.path(), cfg).unwrap();

    let d1 = TempDir::new().unwrap();
    let unchanged = prng_bytes(10, 16 * 1024);
    let removed = prng_bytes(11, 12 * 1024);
    let mode_file = b"#!/bin/sh\necho unchanged-body\n".to_vec();
    let base_large = prng_bytes(12, 160 * 1024);

    fs::write(d1.path().join("unchanged.bin"), &unchanged).unwrap();
    fs::write(d1.path().join("removed.bin"), &removed).unwrap();
    fs::write(d1.path().join("script.sh"), &mode_file).unwrap();
    fs::set_permissions(
        d1.path().join("script.sh"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    fs::write(d1.path().join("shifted.bin"), &base_large).unwrap();
    let s1 = store.put_directory(d1.path(), BTreeMap::new()).unwrap();

    let d2 = TempDir::new().unwrap();
    let added = prng_bytes(13, 18 * 1024);
    let mut shifted = Vec::with_capacity(base_large.len() + 37);
    shifted.extend_from_slice(&base_large[..64]);
    shifted.extend_from_slice(&[0x5au8; 37]);
    shifted.extend_from_slice(&base_large[64..]);

    fs::write(d2.path().join("unchanged.bin"), &unchanged).unwrap();
    fs::write(d2.path().join("added.bin"), &added).unwrap();
    fs::write(d2.path().join("script.sh"), &mode_file).unwrap();
    fs::set_permissions(
        d2.path().join("script.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(d2.path().join("shifted.bin"), &shifted).unwrap();
    let s2 = store.put_directory(d2.path(), BTreeMap::new()).unwrap();

    let diff = store.diff_snapshots(&s1, &s2).unwrap();
    assert_eq!(diff.kind, SnapshotKind::Directory);
    assert_eq!(
        diff.base_merkle_root,
        store.snapshot_merkle_root(&s1).unwrap()
    );
    assert_eq!(
        diff.target_merkle_root,
        store.snapshot_merkle_root(&s2).unwrap()
    );
    assert_ne!(diff.base_merkle_root, diff.target_merkle_root);
    assert_eq!(diff.files_added, 1);
    assert_eq!(diff.files_removed, 1);
    assert_eq!(diff.files_modified, 1);
    assert_eq!(diff.files_mode_changed, 1);
    assert_eq!(diff.files_unchanged, 1);
    assert_eq!(diff.entries.len(), 4);
    assert!(diff.unique_chunks_shared > 0);
    assert!(diff.bytes_to_transfer_incremental > 0);

    let shifted_entry = diff
        .entries
        .iter()
        .find(|e| e.rel_path == "shifted.bin")
        .unwrap();
    assert_eq!(shifted_entry.kind, FileChangeKind::Modified);
    assert!(
        shifted_entry.reused_bytes > shifted_entry.delta_bytes_added,
        "expected CDC shift reuse: reused={} vs delta_added={}",
        shifted_entry.reused_bytes,
        shifted_entry.delta_bytes_added
    );

    let mode_entry = diff
        .entries
        .iter()
        .find(|e| e.rel_path == "script.sh")
        .unwrap();
    assert_eq!(mode_entry.kind, FileChangeKind::ModeChanged);
    assert_eq!(mode_entry.old_mode, Some(0o644));
    assert_eq!(mode_entry.new_mode, Some(0o755));
    assert_eq!(mode_entry.delta_bytes_added, 0);

    // Blob-vs-blob diff.
    let b1 = store.put_bytes(&base_large, BTreeMap::new()).unwrap();
    let b2 = store.put_bytes(&shifted, BTreeMap::new()).unwrap();
    let bdiff = store.diff_snapshots(&b1, &b2).unwrap();
    assert_eq!(bdiff.kind, SnapshotKind::Blob);
    assert_eq!(bdiff.files_modified, 1);
    assert!(bdiff.entries[0].reused_bytes > bdiff.entries[0].delta_bytes_added);

    // Mixed blob-vs-directory diff returns InvalidConfig.
    assert!(matches!(
        store.diff_snapshots(&b1, &s1),
        Err(Error::InvalidConfig(_))
    ));
}

#[test]
fn streaming_full_and_incremental_delta_export_import_between_independent_stores() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 256 * 1024,
    };
    let mut store_a = CasStore::create(dir_a.path(), cfg).unwrap();
    let mut store_b = CasStore::create(dir_b.path(), cfg).unwrap();

    // Seed structured JSON dataset in Store A, train Zstd dictionary so v1/v2 use ZstdDict!
    let mut seed = Vec::new();
    for i in 0..240u64 {
        let salt = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        seed.extend_from_slice(
            format!("{{\"schema\":\"bundle-v2\",\"service\":\"sync\",\"region\":\"us-west-2\",\"seq\":{i},\"salt\":\"{salt:016x}\"}}\n")
                .as_bytes(),
        );
    }
    let _seed_snap = store_a.put_bytes(&seed, BTreeMap::new()).unwrap();
    let _dict = store_a.train_dictionary(256, 16 * 1024).unwrap();

    // Build v1 directory (~200 KiB structured JSON files compressed with ZstdDict in Store A).
    let src_v1 = TempDir::new().unwrap();
    for shard in 0..6u64 {
        let mut content = Vec::new();
        for seq in 0..220u64 {
            let h = (shard * 10_000 + seq).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            content.extend_from_slice(
                format!("{{\"schema\":\"bundle-v2\",\"service\":\"sync\",\"region\":\"us-west-2\",\"shard\":{shard},\"seq\":{seq},\"hash\":\"{h:016x}\"}}\n")
                    .as_bytes(),
            );
        }
        fs::write(src_v1.path().join(format!("shard-{shard}.json")), content).unwrap();
    }
    let v1_id = store_a
        .put_directory(src_v1.path(), BTreeMap::new())
        .unwrap();

    // Build v2 directory modifying only 1 of 6 shards slightly.
    let src_v2 = TempDir::new().unwrap();
    for shard in 0..6u64 {
        let src_p = src_v1.path().join(format!("shard-{shard}.json"));
        let mut content = fs::read(&src_p).unwrap();
        if shard == 0 {
            content.extend_from_slice(
                b"{\"schema\":\"bundle-v2\",\"service\":\"sync\",\"delta\":\"v2-append-record\"}\n",
            );
        }
        fs::write(src_v2.path().join(format!("shard-{shard}.json")), content).unwrap();
    }
    let v2_id = store_a
        .put_directory(src_v2.path(), BTreeMap::new())
        .unwrap();

    // Export v1 full, v2 full, and v1->v2 incremental delta from Store A.
    let mut full_v1 = Vec::new();
    let exp_v1 = store_a
        .export_snapshot_stream(&v1_id, None, &mut full_v1)
        .unwrap();
    assert!(
        exp_v1.chunks_reencoded_portable > 0,
        "expected ZstdDict chunks re-encoded to portable codecs on export"
    );

    let mut full_v2 = Vec::new();
    let _exp_v2_full = store_a
        .export_snapshot_stream(&v2_id, None, &mut full_v2)
        .unwrap();

    let mut delta_v2 = Vec::new();
    let exp_v2_delta = store_a
        .export_snapshot_stream(&v2_id, Some(&v1_id), &mut delta_v2)
        .unwrap();
    assert!(exp_v2_delta.chunks_skipped_from_base > 0);
    assert!(
        exp_v2_delta.stream_bytes * 3 < full_v2.len() as u64,
        "expected delta ({}) * 3 < full_v2 ({})",
        exp_v2_delta.stream_bytes,
        full_v2.len()
    );

    // Import v1 into independent Store B (no dictionary!) with pinned expected_snapshot_id.
    let imp_v1 = store_b
        .import_snapshot_stream(
            Cursor::new(&full_v1),
            ImportOptions {
                expected_snapshot_id: Some(v1_id),
                max_total_bytes: Some(0), // 0 = unlimited, agreeing with CLI & Python
            },
        )
        .unwrap();
    assert_eq!(imp_v1.snapshot_id, v1_id);
    assert_eq!(imp_v1.merkle_root, exp_v1.merkle_root);
    assert_eq!(imp_v1.chunks_imported, exp_v1.chunks_exported);
    assert_eq!(imp_v1.chunks_reused_existing, 0);

    // Import incremental delta v2 into Store B.
    let imp_v2 = store_b
        .import_snapshot_stream(
            Cursor::new(&delta_v2),
            ImportOptions {
                expected_snapshot_id: Some(v2_id),
                ..ImportOptions::default()
            },
        )
        .unwrap();
    assert_eq!(imp_v2.snapshot_id, v2_id);
    assert_eq!(imp_v2.chunks_imported, exp_v2_delta.chunks_exported);

    // Verbatim recipe bytes preserved bit-for-bit across stores!
    let recipe_a_v1 = fs::read(
        dir_a
            .path()
            .join("snapshots")
            .join(snapshot_filename(&v1_id)),
    )
    .unwrap();
    let recipe_b_v1 = fs::read(
        dir_b
            .path()
            .join("snapshots")
            .join(snapshot_filename(&v1_id)),
    )
    .unwrap();
    assert_eq!(recipe_a_v1, recipe_b_v1);

    // Bit-exact restore of both v1 and v2 + deep verify PASS.
    let out_v1 = TempDir::new().unwrap();
    let out_v2 = TempDir::new().unwrap();
    store_b.restore_directory(&v1_id, out_v1.path()).unwrap();
    store_b.restore_directory(&v2_id, out_v2.path()).unwrap();
    for shard in 0..6u64 {
        let fname = format!("shard-{shard}.json");
        assert_eq!(
            fs::read(out_v1.path().join(&fname)).unwrap(),
            fs::read(src_v1.path().join(&fname)).unwrap()
        );
        assert_eq!(
            fs::read(out_v2.path().join(&fname)).unwrap(),
            fs::read(src_v2.path().join(&fname)).unwrap()
        );
    }
    assert!(store_b.verify(true).unwrap().ok);
}

#[test]
fn import_overlapping_full_and_delta_bundles_reuses_existing_chunks_and_verifies_hash() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 128 * 1024,
    };
    let mut store_a = CasStore::create(dir_a.path(), cfg).unwrap();
    let mut store_b = CasStore::create(dir_b.path(), cfg).unwrap();

    let shared_base = prng_bytes(0x501, 40 * 1024);
    let extra_v2 = prng_bytes(0x502, 24 * 1024);
    let extra_v3 = prng_bytes(0x503, 24 * 1024);

    let v1_blob = shared_base.clone();
    let mut v2_blob = shared_base.clone();
    v2_blob.extend_from_slice(&extra_v2);
    let mut v3_blob = shared_base;
    v3_blob.extend_from_slice(&extra_v2);
    v3_blob.extend_from_slice(&extra_v3);

    let v1_id = store_a.put_bytes(&v1_blob, BTreeMap::new()).unwrap();
    let v2_id = store_a.put_bytes(&v2_blob, BTreeMap::new()).unwrap();
    let v3_id = store_a.put_bytes(&v3_blob, BTreeMap::new()).unwrap();

    // Pre-populate Store B with v1 (so Store B already holds shared_base chunks).
    let mut b_v1 = Vec::new();
    store_a
        .export_snapshot_stream(&v1_id, None, &mut b_v1)
        .unwrap();
    store_b
        .import_snapshot_stream(Cursor::new(&b_v1), ImportOptions::default())
        .unwrap();

    // 1. Importing a FULL bundle of v2 into Store B reuses v1's chunks and imports only new ones!
    let mut b_v2_full = Vec::new();
    store_a
        .export_snapshot_stream(&v2_id, None, &mut b_v2_full)
        .unwrap();
    let imp_v2 = store_b
        .import_snapshot_stream(Cursor::new(&b_v2_full), ImportOptions::default())
        .unwrap();
    assert!(imp_v2.chunks_reused_existing > 0);
    assert!(imp_v2.chunks_imported > 0);
    assert_eq!(store_b.get_bytes(&v2_id).unwrap(), v2_blob);

    // 2. Delta bundle v1->v3 carries both extra_v2 (already in Store B!) and extra_v3 (new).
    let mut b_v3_delta = Vec::new();
    store_a
        .export_snapshot_stream(&v3_id, Some(&v1_id), &mut b_v3_delta)
        .unwrap();
    let imp_v3 = store_b
        .import_snapshot_stream(Cursor::new(&b_v3_delta), ImportOptions::default())
        .unwrap();
    assert!(imp_v3.chunks_reused_existing > 0);
    assert!(imp_v3.chunks_imported > 0);
    assert_eq!(store_b.get_bytes(&v3_id).unwrap(), v3_blob);

    // 3. Flipping 1 bit inside an already-present chunk's frame payload MUST STILL be rejected!
    let mut tampered = b_v2_full.clone();
    let recipe_len = u32::from_le_bytes(tampered[108..112].try_into().unwrap()) as usize;
    let first_frame_payload_offset = BUNDLE_HEADER_LEN + recipe_len + 49;
    tampered[first_frame_payload_offset] ^= 0x01;
    resign_bundle_trailer(&mut tampered);
    assert!(matches!(
        store_b.import_snapshot_stream(Cursor::new(&tampered), ImportOptions::default()),
        Err(Error::Corruption(_))
    ));
    assert!(store_b.verify(true).unwrap().ok);
}

#[test]
fn import_same_bundle_twice_is_idempotent() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 128 * 1024,
    };
    let mut store_a = CasStore::create(dir_a.path(), cfg).unwrap();
    let mut store_b = CasStore::create(dir_b.path(), cfg).unwrap();

    let blob = prng_bytes(0x601, 48 * 1024);
    let snap_id = store_a.put_bytes(&blob, BTreeMap::new()).unwrap();

    let mut bundle = Vec::new();
    let exp = store_a
        .export_snapshot_stream(&snap_id, None, &mut bundle)
        .unwrap();

    let first = store_b
        .import_snapshot_stream(Cursor::new(&bundle), ImportOptions::default())
        .unwrap();
    assert_eq!(first.chunks_imported, exp.chunks_exported);
    assert_eq!(first.chunks_reused_existing, 0);
    assert!(first.packs_created >= 1);

    // Second import of the identical bundle is strictly idempotent.
    let second = store_b
        .import_snapshot_stream(Cursor::new(&bundle), ImportOptions::default())
        .unwrap();
    assert_eq!(second.snapshot_id, snap_id);
    assert_eq!(second.chunks_imported, 0);
    assert_eq!(second.chunks_reused_existing, exp.chunks_exported);
    assert_eq!(second.packs_created, 0);

    // Re-imported snapshot MUST be listed strictly ONCE!
    let listed = store_b.list_snapshots().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed.iter().filter(|s| s.id == snap_id).count(), 1);
    assert_eq!(store_b.get_bytes(&snap_id).unwrap(), blob);
    assert!(store_b.verify(true).unwrap().ok);

    // Deleting the snapshot once must remove it completely (proving zero duplicate SnapshotMeta).
    store_b.delete_snapshot(&snap_id).unwrap();
    assert!(store_b.list_snapshots().unwrap().is_empty());
}

#[test]
fn import_stream_rejects_wrong_expected_id_unreferenced_duplicate_missing_base_over_budget_and_tamper(
) {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 128 * 1024,
    };
    let mut store_a = CasStore::create(dir_a.path(), cfg).unwrap();
    let mut store_b = CasStore::create(dir_b.path(), cfg).unwrap();

    let v1 = prng_bytes(0x701, 24 * 1024);
    let mut v2 = v1.clone();
    v2.extend_from_slice(&prng_bytes(0x702, 16 * 1024));
    let v1_id = store_a.put_bytes(&v1, BTreeMap::new()).unwrap();
    let v2_id = store_a.put_bytes(&v2, BTreeMap::new()).unwrap();

    let mut full_v1 = Vec::new();
    store_a
        .export_snapshot_stream(&v1_id, None, &mut full_v1)
        .unwrap();
    let mut delta_v2 = Vec::new();
    store_a
        .export_snapshot_stream(&v2_id, Some(&v1_id), &mut delta_v2)
        .unwrap();

    let gen_before = store_b.stats().unwrap().generation;

    // 1. Wrong expected_snapshot_id rejected immediately.
    assert!(store_b
        .import_snapshot_stream(
            Cursor::new(&full_v1),
            ImportOptions {
                expected_snapshot_id: Some(v2_id),
                ..ImportOptions::default()
            }
        )
        .is_err());

    // 2. Missing delta base chunk returns Error::ChunkNotFound.
    assert!(matches!(
        store_b.import_snapshot_stream(Cursor::new(&delta_v2), ImportOptions::default()),
        Err(Error::ChunkNotFound(_))
    ));

    // 3. Over-budget max_total_bytes rejected cleanly.
    assert!(matches!(
        store_b.import_snapshot_stream(
            Cursor::new(&full_v1),
            ImportOptions {
                expected_snapshot_id: None,
                max_total_bytes: Some(1024),
            }
        ),
        Err(Error::InvalidConfig(_))
    ));

    // 4. Truncated stream rejected.
    assert!(matches!(
        store_b.import_snapshot_stream(
            Cursor::new(&full_v1[..full_v1.len() / 2]),
            ImportOptions::default()
        ),
        Err(Error::Corruption(_))
    ));

    // 5. 1-bit flip in header, recipe, chunk payload, and trailer all rejected.
    let recipe_len = u32::from_le_bytes(full_v1[108..112].try_into().unwrap()) as usize;
    for pos in [
        0usize,
        10,
        BUNDLE_HEADER_LEN + 5,
        BUNDLE_HEADER_LEN + recipe_len + 50,
        full_v1.len() - 5,
    ] {
        let mut flipped = full_v1.clone();
        flipped[pos] ^= 0x01;
        assert!(
            store_b
                .import_snapshot_stream(Cursor::new(&flipped), ImportOptions::default())
                .is_err(),
            "bit flip at offset {pos} must be rejected"
        );
    }

    // Build synthetic bundles to test unreferenced frame, duplicate frame, oversized raw_len,
    // ZstdDict codec tag, and malicious ../escape rel_path.
    let small_chunk = b"hello-synthetic-chunk".to_vec();
    let small_cid = ChunkId::from_bytes(&small_chunk);
    let small_crc = crc32c::crc32c(&small_chunk);
    let fhash = blake3::hash(&small_chunk).to_hex().to_string();
    let mut good_recipe = SnapshotRecipe {
        version: 1,
        kind: SnapshotKind::Blob,
        total_bytes: small_chunk.len() as u64,
        content_blake3: fhash.clone(),
        entries: vec![SnapshotFileEntry {
            rel_path: String::new(),
            size: small_chunk.len() as u64,
            mode: 0o644,
            file_blake3: fhash,
            chunks: vec![small_cid],
        }],
        created_at_epoch_ms: 1,
        tags: BTreeMap::new(),
        merkle_root: None,
    };
    let good_root = compute_snapshot_merkle_root(&good_recipe).unwrap();
    good_recipe.merkle_root = Some(bytes_to_hex(&good_root));
    let good_payload = serde_json::to_vec(&good_recipe).unwrap();
    let good_tid = SnapshotId::from_bytes(&good_payload);
    let good_env = encode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &good_payload);

    // 6. Unreferenced extra chunk frame rejected!
    let junk = b"unreferenced-junk-payload".to_vec();
    let junk_cid = ChunkId::from_bytes(&junk);
    let unref_bundle = build_synthetic_bundle(
        &good_env,
        good_tid,
        good_root,
        None,
        &[
            (
                small_cid,
                small_chunk.len() as u32,
                small_chunk.len() as u32,
                0,
                small_crc,
                small_chunk.clone(),
            ),
            (
                junk_cid,
                junk.len() as u32,
                junk.len() as u32,
                0,
                crc32c::crc32c(&junk),
                junk,
            ),
        ],
    );
    assert!(matches!(
        store_b.import_snapshot_stream(Cursor::new(&unref_bundle), ImportOptions::default()),
        Err(Error::Corruption(_))
    ));

    // 7. Duplicate-within-bundle chunk frame rejected!
    let dup_bundle = build_synthetic_bundle(
        &good_env,
        good_tid,
        good_root,
        None,
        &[
            (
                small_cid,
                small_chunk.len() as u32,
                small_chunk.len() as u32,
                0,
                small_crc,
                small_chunk.clone(),
            ),
            (
                small_cid,
                small_chunk.len() as u32,
                small_chunk.len() as u32,
                0,
                small_crc,
                small_chunk.clone(),
            ),
        ],
    );
    assert!(matches!(
        store_b.import_snapshot_stream(Cursor::new(&dup_bundle), ImportOptions::default()),
        Err(Error::Corruption(_))
    ));

    // 8. raw_len > MAX_CHUNK_SIZE rejected!
    let huge_bundle = build_synthetic_bundle(
        &good_env,
        good_tid,
        good_root,
        None,
        &[(
            small_cid,
            (MAX_CHUNK_SIZE + 1) as u32,
            small_chunk.len() as u32,
            0,
            small_crc,
            small_chunk.clone(),
        )],
    );
    assert!(matches!(
        store_b.import_snapshot_stream(Cursor::new(&huge_bundle), ImportOptions::default()),
        Err(Error::Corruption(_))
    ));

    // 9. ZstdDict codec tag (2) rejected!
    let dict_codec_bundle = build_synthetic_bundle(
        &good_env,
        good_tid,
        good_root,
        None,
        &[(
            small_cid,
            small_chunk.len() as u32,
            small_chunk.len() as u32,
            2,
            small_crc,
            small_chunk.clone(),
        )],
    );
    assert!(matches!(
        store_b.import_snapshot_stream(Cursor::new(&dict_codec_bundle), ImportOptions::default()),
        Err(Error::Corruption(_))
    ));

    // 10. Malicious `../escape` rel_path inside bundle recipe rejected via recipe.validate()!
    let evil_recipe = SnapshotRecipe {
        version: 1,
        kind: SnapshotKind::Directory,
        total_bytes: small_chunk.len() as u64,
        content_blake3: blake3::hash(&small_chunk).to_hex().to_string(),
        entries: vec![SnapshotFileEntry {
            rel_path: "../escape.txt".into(),
            size: small_chunk.len() as u64,
            mode: 0o644,
            file_blake3: blake3::hash(&small_chunk).to_hex().to_string(),
            chunks: vec![small_cid],
        }],
        created_at_epoch_ms: 1,
        tags: BTreeMap::new(),
        merkle_root: None,
    };
    let evil_root = compute_snapshot_merkle_root(&evil_recipe).unwrap();
    let evil_payload = serde_json::to_vec(&evil_recipe).unwrap();
    let evil_tid = SnapshotId::from_bytes(&evil_payload);
    let evil_env = encode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &evil_payload);
    let evil_bundle = build_synthetic_bundle(
        &evil_env,
        evil_tid,
        evil_root,
        None,
        &[(
            small_cid,
            small_chunk.len() as u32,
            small_chunk.len() as u32,
            0,
            small_crc,
            small_chunk,
        )],
    );
    assert!(matches!(
        store_b.import_snapshot_stream(Cursor::new(&evil_bundle), ImportOptions::default()),
        Err(Error::PathTraversal(_))
    ));

    // Zero CURRENT generation advance across ALL 10 rejection classes!
    assert_eq!(store_b.stats().unwrap().generation, gen_before);
    assert!(store_b.list_snapshots().unwrap().is_empty());
    assert!(store_b.verify(true).unwrap().ok);
}

struct AbortAtRecipeRenameHook {
    fired: AtomicBool,
}

impl CrashHook for AbortAtRecipeRenameHook {
    fn on_point(&self, point: CrashPoint) -> fastcdc_cas_core::Result<()> {
        if point == CrashPoint::AfterSnapshotRenameBeforeDirFsync {
            self.fired.store(true, Ordering::SeqCst);
            return Err(Error::Io(std::io::Error::other(
                "simulated crash after snapshot rename before dir fsync",
            )));
        }
        Ok(())
    }
}

struct PipeSyncRecipeHook;

impl CrashHook for PipeSyncRecipeHook {
    fn on_point(&self, point: CrashPoint) -> fastcdc_cas_core::Result<()> {
        if point == CrashPoint::AfterSnapshotRenameBeforeDirFsync {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "READY_FOR_SIGKILL").unwrap();
            stdout.flush().unwrap();
            let mut buf = [0u8; 16];
            let _ = std::io::stdin().read(&mut buf);
        }
        Ok(())
    }
}

#[test]
fn recipe_exists_retry_after_rename_before_dir_fsync_survives_failpoint_and_sigkill() {
    // Child worker mode for genuine OS SIGKILL test (keeps total test count exact).
    if let (Ok(repo), Ok(bundle_path)) = (
        std::env::var("FASTCDC_RECIPE_SIGKILL_REPO"),
        std::env::var("FASTCDC_RECIPE_SIGKILL_BUNDLE"),
    ) {
        let mut store = CasStore::open(Path::new(&repo)).unwrap();
        let bytes = fs::read(&bundle_path).unwrap();
        let _ = store.import_snapshot_stream_with_hook(
            Cursor::new(&bytes),
            ImportOptions::default(),
            &PipeSyncRecipeHook,
        );
        return;
    }

    // Build a deterministic source bundle.
    let src_dir = TempDir::new().unwrap();
    let mut src_store = CasStore::create(src_dir.path(), StoreConfig::default()).unwrap();
    let payload = prng_bytes(0x8888, 32 * 1024);
    let snap_id = src_store.put_bytes(&payload, BTreeMap::new()).unwrap();
    let mut bundle = Vec::new();
    src_store
        .export_snapshot_stream(&snap_id, None, &mut bundle)
        .unwrap();

    // 1. Deterministic failpoint abort at AfterSnapshotRenameBeforeDirFsync + retry.
    {
        let dst_dir = TempDir::new().unwrap();
        let mut dst = CasStore::create(dst_dir.path(), StoreConfig::default()).unwrap();
        let hook = AbortAtRecipeRenameHook {
            fired: AtomicBool::new(false),
        };
        let err = dst
            .import_snapshot_stream_with_hook(Cursor::new(&bundle), ImportOptions::default(), &hook)
            .unwrap_err();
        let _ = err;
        assert!(hook.fired.load(Ordering::SeqCst));

        // Recipe file already exists on disk, while CURRENT has NOT yet advanced!
        let snap_path = dst_dir
            .path()
            .join("snapshots")
            .join(snapshot_filename(&snap_id));
        assert!(snap_path.exists());
        assert!(dst.list_snapshots().unwrap().is_empty());

        // Retry with failpoint verifies the exists-path STILL reaches dir-fsync boundary!
        let retry_hook = AbortAtRecipeRenameHook {
            fired: AtomicBool::new(false),
        };
        assert!(dst
            .import_snapshot_stream_with_hook(
                Cursor::new(&bundle),
                ImportOptions::default(),
                &retry_hook,
            )
            .is_err());
        assert!(
            retry_hook.fired.load(Ordering::SeqCst),
            "exists-path retry must fsync file & snapshots/ dir"
        );

        // Clean retry commits durably and verifies bit-exact.
        let stats = dst
            .import_snapshot_stream(Cursor::new(&bundle), ImportOptions::default())
            .unwrap();
        assert_eq!(stats.snapshot_id, snap_id);
        assert_eq!(dst.get_bytes(&snap_id).unwrap(), payload);
        assert!(dst.verify(true).unwrap().ok);
    }

    // 2. Genuine pipe-synchronized OS SIGKILL at AfterSnapshotRenameBeforeDirFsync + retry.
    {
        let dst_dir = TempDir::new().unwrap();
        let _ = CasStore::create(dst_dir.path(), StoreConfig::default()).unwrap();
        let bundle_file = dst_dir.path().join("incoming.bundle");
        fs::write(&bundle_file, &bundle).unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "recipe_exists_retry_after_rename_before_dir_fsync_survives_failpoint_and_sigkill",
                "--nocapture",
            ])
            .env("FASTCDC_RECIPE_SIGKILL_REPO", dst_dir.path())
            .env("FASTCDC_RECIPE_SIGKILL_BUNDLE", &bundle_file)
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
        assert!(ready, "child did not reach READY_FOR_SIGKILL");

        let pid = child.id() as libc::pid_t;
        // SAFETY: `pid` is our live child process not yet waited on.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));

        let snap_path = dst_dir
            .path()
            .join("snapshots")
            .join(snapshot_filename(&snap_id));
        assert!(snap_path.exists());

        // Corrupt the left-behind unreferenced recipe file to also prove self-healing rewrite on retry!
        fs::write(&snap_path, b"corrupt-partial-recipe").unwrap();

        let mut recovered = CasStore::open(dst_dir.path()).unwrap();
        let _ = fs::remove_file(&bundle_file);
        assert!(recovered.list_snapshots().unwrap().is_empty());
        let imp = recovered
            .import_snapshot_stream(Cursor::new(&bundle), ImportOptions::default())
            .unwrap();
        assert_eq!(imp.snapshot_id, snap_id);
        assert_eq!(recovered.get_bytes(&snap_id).unwrap(), payload);
        assert!(recovered.verify(true).unwrap().ok);
    }
}

#[test]
fn read_blob_to_writer_streams_exact_bytes_and_verifies_blake3() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(1024, 4096, 16384, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 64 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    let blob = prng_bytes(0x9999, 96 * 1024);
    let snap_id = store.put_bytes(&blob, BTreeMap::new()).unwrap();

    let mut sink = Vec::new();
    let n = store.read_blob_to_writer(&snap_id, &mut sink).unwrap();
    assert_eq!(n, blob.len() as u64);
    assert_eq!(sink, blob);

    // Corrupt a payload byte in pack 1 -> read_blob_to_writer must return Error::Corruption!
    let pmeta = store.list_packs().unwrap().remove(0);
    let pack_path = dir.path().join("packs").join(&pmeta.filename);
    drop(store);
    let mut bytes = fs::read(&pack_path).unwrap();
    bytes[40] ^= 0x80;
    fs::write(&pack_path, &bytes).unwrap();

    let mut reopened = CasStore::open(dir.path()).unwrap();
    let mut bad_sink = Vec::new();
    let res = reopened.read_blob_to_writer(&snap_id, &mut bad_sink);
    assert!(matches!(res, Err(Error::Corruption(_))));
    let _unique_check: HashSet<ChunkId> = HashSet::new();
}

#[test]
fn pinned_full_and_delta_bundle_import_succeeds_after_dict_rotation_and_gc() {
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(1024, 2048, 8192, 2).unwrap(),
        compression_level: 3,
        pack_target_bytes: 512 * 1024,
    };

    let make_json = |seed: u64, n: usize| -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..n {
            let salt = (seed * 10_000 + i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            out.extend_from_slice(
                format!(
                    "{{\"service\":\"bundle-node\",\"env\":\"prod\",\"region\":\"us-east-1\",\"seq\":{i},\"status\":\"ok\",\"digest\":\"{salt:016x}\"}}\n"
                )
                .as_bytes(),
            );
        }
        out
    };

    let seed_json = make_json(1, 500);
    let a_json = make_json(2, 160);
    let b_bin = prng_bytes(0x5eed_b10b, 140 * 1024);
    let c_extra = make_json(3, 60);

    let setup_post_gc_dst = |dst_path: &Path| -> (CasStore, SnapshotId, String) {
        let mut dst = CasStore::create(dst_path, cfg).unwrap();
        let s_seed = dst.put_bytes(&seed_json, BTreeMap::new()).unwrap();
        let d1 = dst.train_dictionary(256, 16 * 1024).unwrap();
        assert_eq!(d1.id, 1);

        let mix_tree = TempDir::new().unwrap();
        fs::write(mix_tree.path().join("a.json"), &a_json).unwrap();
        fs::write(mix_tree.path().join("b.bin"), &b_bin).unwrap();
        let s_mixed = dst.put_directory(mix_tree.path(), BTreeMap::new()).unwrap();
        let s_base_dst = dst.put_bytes(&b_bin, BTreeMap::new()).unwrap();
        let _d2 = dst.train_dictionary(256, 16 * 1024).unwrap();
        dst.delete_snapshot(&s_mixed).unwrap();
        dst.delete_snapshot(&s_seed).unwrap();

        let gc_stats = dst.gc(GcPolicy::default()).unwrap();
        assert_eq!(gc_stats.dicts_deleted, 0);
        assert!(dst_path.join("dicts").join(&d1.filename).exists());
        (dst, s_base_dst, d1.filename)
    };

    // Build independent source store and export BOTH:
    // - a pinned full bundle of `a_json`, and
    // - a pinned incremental delta bundle from `b_bin` -> `{a.json, b.bin, c.json}`.
    let src_dir = TempDir::new().unwrap();
    let mut src = CasStore::create(src_dir.path(), cfg).unwrap();
    let src_a_id = src.put_bytes(&a_json, BTreeMap::new()).unwrap();
    let src_base_id = src.put_bytes(&b_bin, BTreeMap::new()).unwrap();

    let target_tree = TempDir::new().unwrap();
    fs::write(target_tree.path().join("a.json"), &a_json).unwrap();
    fs::write(target_tree.path().join("b.bin"), &b_bin).unwrap();
    fs::write(target_tree.path().join("c.json"), &c_extra).unwrap();
    let src_delta_target_id = src
        .put_directory(target_tree.path(), BTreeMap::new())
        .unwrap();

    let mut full_bundle = Vec::new();
    src.export_snapshot_stream(&src_a_id, None, &mut full_bundle)
        .unwrap();
    let mut delta_bundle = Vec::new();
    let delta_exp = src
        .export_snapshot_stream(&src_delta_target_id, Some(&src_base_id), &mut delta_bundle)
        .unwrap();
    assert!(delta_exp.chunks_skipped_from_base > 0);

    // Case A: Pinned full bundle import into post-GC dst where `a_json`'s dict-1 chunks are dead
    // in a kept pack -> reused chunks remain readable after reopen and pass deep verify/scrub!
    {
        let dst_dir = TempDir::new().unwrap();
        let (mut dst, s_base_dst, _d1_file) = setup_post_gc_dst(dst_dir.path());
        assert_eq!(
            src.snapshot_merkle_root(&src_base_id).unwrap(),
            dst.snapshot_merkle_root(&s_base_dst).unwrap()
        );
        let full_imp = dst
            .import_snapshot_stream(
                Cursor::new(&full_bundle),
                ImportOptions {
                    expected_snapshot_id: Some(src_a_id),
                    max_total_bytes: None,
                },
            )
            .unwrap();
        assert_eq!(full_imp.snapshot_id, src_a_id);
        assert_eq!(full_imp.chunks_imported, 0);
        assert!(full_imp.chunks_reused_existing > 0);
        assert_eq!(dst.get_bytes(&src_a_id).unwrap(), a_json);
        drop(dst);

        let mut reopened = CasStore::open(dst_dir.path()).unwrap();
        assert_eq!(reopened.get_bytes(&src_a_id).unwrap(), a_json);
        assert!(reopened.verify(true).unwrap().ok);
        assert!(reopened.scrub(ScrubConfig::default()).unwrap().ok);
    }

    // Case B: Pinned incremental delta bundle import into a fresh post-GC dst where `a_json`'s
    // dict-1 chunks are dead in a kept pack and `b_bin` is live -> reuses `a_json` dict-1 chunks,
    // imports `c_extra`, restores all 3 files bit-identically after reopen, and passes verify/scrub!
    {
        let dst_dir = TempDir::new().unwrap();
        let (mut dst, _s_base_dst, _d1_file) = setup_post_gc_dst(dst_dir.path());
        let delta_imp = dst
            .import_snapshot_stream(
                Cursor::new(&delta_bundle),
                ImportOptions {
                    expected_snapshot_id: Some(src_delta_target_id),
                    max_total_bytes: None,
                },
            )
            .unwrap();
        assert_eq!(delta_imp.snapshot_id, src_delta_target_id);
        assert!(delta_imp.chunks_reused_existing > 0);
        assert!(delta_imp.chunks_imported > 0);
        drop(dst);

        let mut reopened = CasStore::open(dst_dir.path()).unwrap();
        let restore_dir = TempDir::new().unwrap();
        reopened
            .restore_directory(&src_delta_target_id, restore_dir.path())
            .unwrap();
        assert_eq!(fs::read(restore_dir.path().join("a.json")).unwrap(), a_json);
        assert_eq!(fs::read(restore_dir.path().join("b.bin")).unwrap(), b_bin);
        assert_eq!(
            fs::read(restore_dir.path().join("c.json")).unwrap(),
            c_extra
        );
        assert!(reopened.verify(true).unwrap().ok);
        assert!(reopened.scrub(ScrubConfig::default()).unwrap().ok);
    }
}
