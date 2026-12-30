use fastcdc_cas_core::dict::{
    compress_chunk, decompress_chunk, DictionaryTrainer, NoDicts, PreparedDict, SingleDict,
};
use fastcdc_cas_core::fsync::{NoopCrashHook, RepoLock};
use fastcdc_cas_core::hash::ChunkId;
use fastcdc_cas_core::pack::{
    Codec, PackReader, PackWriter, PACK_ENTRY_LEN, PACK_FOOTER_LEN, PACK_HEADER_LEN,
};
use fastcdc_cas_core::{Error, MAX_CHUNK_SIZE};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::time::Instant;
use tempfile::TempDir;

fn synthetic_json_chunk(idx: usize) -> Vec<u8> {
    let regions = ["us-west-2", "us-east-1", "eu-central-1", "ap-northeast-1"];
    let services = [
        "checkout-orchestrator",
        "inventory-ledger",
        "snapshot-compactor",
        "auth-token-broker",
    ];
    let endpoints = [
        "/api/v2/storage/snapshots/commit",
        "/api/v2/storage/packs/verify-index",
        "/api/v2/billing/invoices/reconcile",
        "/api/v2/identity/sessions/refresh",
    ];
    let region = regions[idx % regions.len()];
    let service = services[(idx / 4) % services.len()];
    let endpoint = endpoints[(idx / 2) % endpoints.len()];
    let trace = (idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let span = trace.rotate_left(19) ^ 0x55aa_1234_9876_fedc;
    format!(
        "{{\"schema_version\":\"2026-12-telemetry-v4\",\"environment\":\"production\",\
\"service_name\":\"{service}\",\"deployment_region\":\"{region}\",\
\"availability_zone\":\"{region}a\",\"cluster_identifier\":\"prod-core-{:02}\",\
\"request_context\":{{\"http_method\":\"POST\",\"request_path\":\"{endpoint}\",\
\"protocol_version\":\"HTTP/2.0\",\"content_type\":\"application/json; charset=utf-8\",\
\"user_agent\":\"fastcdc-storage-client/0.1.0 (linux-x86_64)\",\
\"trace_id\":\"{trace:016x}{span:016x}\",\"parent_span_id\":\"{span:016x}\"}},\
\"storage_metrics\":{{\"chunks_scanned\":{},\"chunks_deduplicated\":{},\"bytes_ingested\":{},\
\"bytes_stored_compressed\":{},\"packfile_generation\":{},\"roaring_bitmap_cardinality\":{},\
\"fsync_barrier_microseconds\":{},\"mmap_fanout_lookup_nanoseconds\":{}}},\
\"auth_envelope\":{{\"principal_kind\":\"service_account\",\"key_algorithm\":\"ed25519\",\
\"token_audience\":\"storage.internal.example\",\"scope_grants\":[\"cas:read\",\"cas:write\",\"gc:compact\"]}},\
\"outcome\":{{\"status_code\":200,\"retry_attempt\":0,\"degraded_mode\":false,\
\"checkpoint_sequence\":{idx},\"record_nonce\":\"{:016x}\"}}}}",
        idx % 16,
        120 + (idx * 17) % 900,
        90 + (idx * 13) % 700,
        65536 + (idx * 4093) % 524288,
        12000 + (idx * 1997) % 98000,
        1000 + idx,
        4096 + (idx * 31) % 32768,
        180 + (idx * 29) % 1400,
        120 + (idx * 11) % 450,
        trace ^ (idx as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9),
    )
    .into_bytes()
}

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
fn chunk_id_hex_roundtrip_and_strict_validation() {
    let id = ChunkId::from_bytes(b"hello fastcdc");
    let hex = id.to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(ChunkId::from_hex(&hex).unwrap(), id);
    assert!(ChunkId::from_hex("short").is_err());
    assert!(ChunkId::from_hex(&"z".repeat(64)).is_err());
    assert!(ChunkId::from_hex("../etc/passwd").is_err());
}

#[test]
fn pack_roundtrip_dedup_and_adaptive_raw_fallback() {
    let dir = TempDir::new().unwrap();
    let mut writer = PackWriter::create(dir.path(), 7, 1).unwrap();

    let compressible = synthetic_json_chunk(1);
    let incompressible = prng_bytes(0xfeed_face_1234_5678, 16384);
    let empty_like = b"tiny".to_vec();

    let id_c = ChunkId::from_bytes(&compressible);
    let id_r = ChunkId::from_bytes(&incompressible);
    let id_t = ChunkId::from_bytes(&empty_like);

    // Write compressible twice to confirm intra-pack dedup.
    writer.add_chunk(id_c, &compressible, 3, None).unwrap();
    writer.add_chunk(id_c, &compressible, 3, None).unwrap();
    writer.add_chunk(id_r, &incompressible, 3, None).unwrap();
    writer.add_chunk(id_t, &empty_like, 3, None).unwrap();

    let summary = writer
        .finish(
            "pack-0000000000000007-deadbeefcafebabe.pack",
            &NoopCrashHook,
        )
        .unwrap();
    assert_eq!(summary.entry_count, 3);

    let reader = PackReader::open(&summary.path).unwrap();
    assert_eq!(reader.pack_id(), 7);
    assert_eq!(reader.entry_count(), 3);

    let (_, e_c) = reader.find_entry(&id_c).unwrap();
    assert_eq!(e_c.codec, Codec::Zstd);
    assert!(e_c.stored_len < e_c.raw_len);

    let (_, e_r) = reader.find_entry(&id_r).unwrap();
    assert_eq!(
        e_r.codec,
        Codec::Raw,
        "incompressible chunk must fall back to Raw"
    );
    assert_eq!(e_r.stored_len, e_r.raw_len);

    assert_eq!(
        reader.read_chunk(&id_c, &NoDicts).unwrap().unwrap(),
        compressible
    );
    assert_eq!(
        reader.read_chunk(&id_r, &NoDicts).unwrap().unwrap(),
        incompressible
    );
    assert_eq!(
        reader.read_chunk(&id_t, &NoDicts).unwrap().unwrap(),
        empty_like
    );
    let missing = ChunkId::from_bytes(b"not-present");
    assert!(reader.find_entry(&missing).is_none());
    assert!(reader.read_chunk(&missing, &NoDicts).unwrap().is_none());
}

#[test]
fn mmap_fanout_lookup_10k_entries_sub_2us_and_exact() {
    let dir = TempDir::new().unwrap();
    let mut writer = PackWriter::create(dir.path(), 42, 10).unwrap();
    let mut ids = Vec::with_capacity(10_500);
    for i in 0..10_500u32 {
        let payload = i.to_le_bytes();
        let id = ChunkId::from_bytes(&payload);
        writer.add_chunk(id, &payload, 1, None).unwrap();
        ids.push((id, payload));
    }
    let summary = writer
        .finish(
            "pack-000000000000002a-0123456789abcdef.pack",
            &NoopCrashHook,
        )
        .unwrap();
    let reader = PackReader::open(&summary.path).unwrap();
    assert_eq!(reader.entry_count(), 10_500);

    // Verify all 10,500 entries exist via fanout lookup.
    for (id, payload) in &ids {
        let (_, entry) = reader.find_entry(id).expect("entry must be found");
        assert_eq!(entry.raw_len as usize, payload.len());
    }

    // Measure median index lookup latency (must be well below 2 us).
    let start = Instant::now();
    let mut found = 0usize;
    for (id, _) in &ids {
        if reader.find_entry(id).is_some() {
            found += 1;
        }
    }
    let elapsed = start.elapsed();
    assert_eq!(found, ids.len());
    let avg_us = elapsed.as_secs_f64() * 1e6 / ids.len() as f64;
    assert!(
        avg_us < 2.0,
        "mmap fanout lookup averaged {avg_us:.3} us (target < 2.0 us)"
    );
}

#[test]
fn single_bit_tamper_detected_across_header_payload_index_fanout_footer() {
    let dir = TempDir::new().unwrap();
    let mut writer = PackWriter::create(dir.path(), 99, 1).unwrap();
    let payload = synthetic_json_chunk(77);
    let id = ChunkId::from_bytes(&payload);
    writer.add_chunk(id, &payload, 3, None).unwrap();
    let summary = writer
        .finish(
            "pack-0000000000000063-abcdef0123456789.pack",
            &NoopCrashHook,
        )
        .unwrap();
    let orig = fs::read(&summary.path).unwrap();
    let file_len = orig.len();
    let index_offset = summary.index_offset as usize;
    let fanout_offset = index_offset + PACK_ENTRY_LEN;
    let footer_offset = file_len - PACK_FOOTER_LEN;

    // 1. Corrupt 1 bit in header -> open() must fail
    // 2. Corrupt 1 bit in index -> open() must fail
    // 3. Corrupt 1 bit in fanout -> open() must fail
    // 4. Corrupt 1 bit in footer -> open() must fail
    for (label, pos) in [
        ("header", 10usize),
        ("index", index_offset + 5),
        ("fanout", fanout_offset + 12),
        ("footer", footer_offset + 40),
    ] {
        let mut bad = orig.clone();
        bad[pos] ^= 0x01;
        let bad_path = dir.path().join(format!("bad-{label}.pack"));
        fs::write(&bad_path, &bad).unwrap();
        let err = PackReader::open(&bad_path).unwrap_err();
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Corruption for {label}, got {err:?}"
        );
    }

    // 5. Corrupt 1 bit in payload -> open() succeeds (index intact), read_chunk() MUST fail!
    let mut bad_payload = orig.clone();
    bad_payload[PACK_HEADER_LEN + 4] ^= 0x80;
    let bad_path = dir.path().join("bad-payload.pack");
    fs::write(&bad_path, &bad_payload).unwrap();
    let reader = PackReader::open(&bad_path).unwrap();
    let err = reader.read_chunk(&id, &NoDicts).unwrap_err();
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected Corruption on payload bit-flip, got {err:?}"
    );
}

#[test]
fn truncated_empty_and_zip_bomb_inputs_rejected_safely() {
    let dir = TempDir::new().unwrap();

    // 0-byte file must fail BEFORE mmap (no EINVAL panic).
    let empty_path = dir.path().join("empty.pack");
    fs::write(&empty_path, b"").unwrap();
    assert!(matches!(
        PackReader::open(&empty_path),
        Err(Error::Corruption(_))
    ));

    // Truncated file < MIN_PACK_LEN
    let short_path = dir.path().join("short.pack");
    fs::write(&short_path, [0u8; 512]).unwrap();
    assert!(matches!(
        PackReader::open(&short_path),
        Err(Error::Corruption(_))
    ));

    // Bounded Zstd decompression rejects zip-bomb claiming smaller raw_len than actual expansion.
    let bomb_plain = vec![0x41u8; 256 * 1024];
    let (bomb_compressed, codec, _) = compress_chunk(&bomb_plain, 3, None).unwrap();
    assert_eq!(codec, Codec::Zstd);
    assert!(bomb_compressed.len() < 1024);

    // Claim raw_len = 4096 when compressed stream expands to 256 KiB -> MUST fail safely!
    let err = decompress_chunk(&bomb_compressed, 4096, Codec::Zstd, None).unwrap_err();
    assert!(matches!(err, Error::Corruption(_)));

    // Claim raw_len > MAX_CHUNK_SIZE -> MUST fail immediately without allocating!
    let err2 =
        decompress_chunk(&bomb_compressed, MAX_CHUNK_SIZE + 1, Codec::Zstd, None).unwrap_err();
    assert!(matches!(err2, Error::Corruption(_)));

    // Extra trailing bytes after corrupting pack length -> rejected
    let mut writer = PackWriter::create(dir.path(), 5, 1).unwrap();
    writer
        .add_chunk(ChunkId::from_bytes(b"abc"), b"abc", 3, None)
        .unwrap();
    let s = writer
        .finish(
            "pack-0000000000000005-1111222233334444.pack",
            &NoopCrashHook,
        )
        .unwrap();
    let mut f = OpenOptions::new().write(true).open(&s.path).unwrap();
    f.seek(SeekFrom::End(0)).unwrap();
    f.write_all(b"junk").unwrap();
    drop(f);
    assert!(matches!(
        PackReader::open(&s.path),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn zstd_dictionary_training_reduces_json_chunk_size_over_10_percent() {
    let dir = TempDir::new().unwrap();
    let samples: Vec<Vec<u8>> = (0..180).map(synthetic_json_chunk).collect();
    let test_chunks: Vec<Vec<u8>> = (200..260).map(synthetic_json_chunk).collect();

    let trainer = DictionaryTrainer::new(180, 32 * 1024, 0x1234_5678).unwrap();
    let trained = trainer.train(&samples).unwrap();
    assert!(!trained.bytes.is_empty());
    let prepared = PreparedDict::from_bytes(1, &trained.bytes, 3).unwrap();

    let mut plain_total = 0usize;
    let mut dict_total = 0usize;

    let mut writer = PackWriter::create(dir.path(), 11, 1).unwrap();
    let mut expected_map = HashMap::new();

    for chunk in &test_chunks {
        let (c_plain, _, _) = compress_chunk(chunk, 3, None).unwrap();
        plain_total += c_plain.len();

        let (c_dict, codec_d, dict_id) = compress_chunk(chunk, 3, Some(&prepared)).unwrap();
        assert_eq!(codec_d, Codec::ZstdDict);
        assert_eq!(dict_id, 1);
        dict_total += c_dict.len();

        let id = ChunkId::from_bytes(chunk);
        writer.add_chunk(id, chunk, 3, Some(&prepared)).unwrap();
        expected_map.insert(id, chunk.clone());
    }

    let reduction = 1.0 - (dict_total as f64 / plain_total as f64);
    assert!(
        reduction >= 0.10,
        "Zstd dict reduction on JSON chunks was only {:.2}% (plain={plain_total}B, dict={dict_total}B)",
        reduction * 100.0
    );

    let summary = writer
        .finish(
            "pack-000000000000000b-fedcba9876543210.pack",
            &NoopCrashHook,
        )
        .unwrap();
    let reader = PackReader::open(&summary.path).unwrap();
    let lookup = SingleDict(&prepared);
    for (id, expected) in &expected_map {
        let got = reader.read_chunk(id, &lookup).unwrap().unwrap();
        assert_eq!(&got, expected);
    }

    // Missing dictionary must return clean Dictionary error (never panic).
    let (some_id, _) = expected_map.iter().next().unwrap();
    assert!(matches!(
        reader.read_chunk(some_id, &NoDicts),
        Err(Error::Dictionary(_))
    ));
}

#[test]
fn posix_flock_shared_and_exclusive_work() {
    let dir = TempDir::new().unwrap();
    let lock_path = dir.path().join("LOCK");
    {
        let _s1 = RepoLock::shared(&lock_path).unwrap();
        let _s2 = RepoLock::shared(&lock_path).unwrap();
        assert!(RepoLock::try_exclusive(&lock_path).unwrap().is_none());
    }
    let _ex = RepoLock::try_exclusive(&lock_path)
        .unwrap()
        .expect("exclusive lock must succeed once shared locks drop");
}
