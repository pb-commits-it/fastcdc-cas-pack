use fastcdc_cas_core::dict::{
    decompress_chunk, DictionaryTrainer, NoDicts, PreparedDict, SingleDict,
};
use fastcdc_cas_core::fsync::NoopCrashHook;
use fastcdc_cas_core::hash::ChunkId;
use fastcdc_cas_core::manifest::{
    decode_envelope, encode_envelope, CurrentPointer, Manifest, SnapshotRecipe,
    MANIFEST_ENVELOPE_MAGIC, SNAPSHOT_ENVELOPE_MAGIC,
};
use fastcdc_cas_core::pack::{
    Codec, PackBytesReader, PackReader, PackWriter, PACK_ENTRY_LEN, PACK_FANOUT_LEN,
    PACK_FOOTER_LEN, PACK_FOOTER_MAGIC, PACK_HEADER_LEN, PACK_HEADER_MAGIC,
};
use fastcdc_cas_core::{
    scrub_pack_file, CasStore, ChunkerConfig, Error, ImportOptions, ScrubCategory, ScrubConfig,
    ScrubSeverity, StandaloneScrubOptions, StoreConfig, MAX_CHUNK_SIZE,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::Cursor;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::{Duration, Instant};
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

/// Recompute a valid `index_blake3` over `header || index || fanout || footer[0..32]`.
fn forge_index_blake3(buf: &mut [u8]) {
    let file_len = buf.len();
    let footer_start = file_len - PACK_FOOTER_LEN;
    let index_offset =
        u64::from_le_bytes(buf[footer_start..footer_start + 8].try_into().unwrap()) as usize;
    let fanout_offset = u64::from_le_bytes(
        buf[footer_start + 16..footer_start + 24]
            .try_into()
            .unwrap(),
    ) as usize;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&buf[0..PACK_HEADER_LEN]);
    hasher.update(&buf[index_offset..fanout_offset]);
    hasher.update(&buf[fanout_offset..footer_start]);
    hasher.update(&buf[footer_start..footer_start + 32]);
    let digest = hasher.finalize();
    buf[footer_start + 32..footer_start + 64].copy_from_slice(digest.as_bytes());
}

#[test]
fn parallel_scrub_is_scheduling_independent_deterministic_even_under_max_findings_1() {
    let dir = TempDir::new().unwrap();
    let cfg = StoreConfig {
        chunker: ChunkerConfig::new(512, 2048, 8192, 2).unwrap(),
        compression_level: 1,
        pack_target_bytes: 128 * 1024,
    };
    let mut store = CasStore::create(dir.path(), cfg).unwrap();

    // Build 6 distinct packs (one per snapshot).
    for i in 0..6u64 {
        let payload = prng_bytes(100 + i, 24 * 1024);
        let _ = store.put_bytes(&payload, BTreeMap::new()).unwrap();
    }
    let packs = store.list_packs().unwrap();
    assert_eq!(packs.len(), 6);

    // Corrupt 2 distinct chunk payloads inside pack 1 (causing 2 PackPayloadCrc errors).
    let pack1_path = dir.path().join("packs").join(&packs[0].filename);
    let pack1_reader = PackReader::open(&pack1_path).unwrap();
    assert!(pack1_reader.entry_count() >= 2);
    let e0 = pack1_reader.entry_at(0).unwrap();
    let e1 = pack1_reader.entry_at(1).unwrap();
    drop(pack1_reader);

    let mut p1_bytes = fs::read(&pack1_path).unwrap();
    p1_bytes[e0.offset as usize] ^= 0x01;
    p1_bytes[e1.offset as usize] ^= 0x02;
    fs::write(&pack1_path, &p1_bytes).unwrap();

    // Corrupt pack 3 footer/index (causing a PackIndex error, which sorts BEFORE PackPayloadCrc!).
    let pack3_path = dir.path().join("packs").join(&packs[2].filename);
    let mut p3_bytes = fs::read(&pack3_path).unwrap();
    let ftr_pos = p3_bytes.len() - 10;
    p3_bytes[ftr_pos] ^= 0x40;
    fs::write(&pack3_path, &p3_bytes).unwrap();

    // Plant 1 orphan `.pack` and 1 stale `.tmp-*`.
    fs::write(
        dir.path()
            .join("packs/pack-0000000000009999-0123456789abcdef.pack"),
        b"orphan",
    )
    .unwrap();
    fs::write(
        dir.path().join("packs/.tmp-pack-99999-fedcba9876543210"),
        b"stale",
    )
    .unwrap();

    // (a) Full scrub: threads=1 and threads=4 return bit-identical findings and counters!
    let r1 = store
        .scrub(ScrubConfig {
            deep: true,
            threads: 1,
            check_orphans: true,
            max_findings: 1024,
        })
        .unwrap();
    let r4 = store
        .scrub(ScrubConfig {
            deep: true,
            threads: 4,
            check_orphans: true,
            max_findings: 1024,
        })
        .unwrap();

    assert!(!r1.ok);
    assert!(!r4.ok);
    assert_eq!(r1.findings, r4.findings);
    assert_eq!(r1.chunks_scrubbed, r4.chunks_scrubbed);
    assert_eq!(r1.bytes_scrubbed, r4.bytes_scrubbed);
    assert_eq!(r1.orphan_files_found, 1);
    assert_eq!(r1.stale_temp_files_found, 1);
    assert!(!r1.findings_truncated);
    assert!(r1
        .findings
        .iter()
        .any(|f| f.category == ScrubCategory::PackIndex && f.pack_id == Some(packs[2].pack_id)));
    assert_eq!(
        r1.findings
            .iter()
            .filter(|f| f.category == ScrubCategory::PackPayloadCrc
                && f.pack_id == Some(packs[0].pack_id))
            .count(),
        2
    );

    // (b) Scheduling-independent determinism under max_findings = 1 across threads = 1, 2, 4!
    for &threads in &[1usize, 2, 4] {
        for _ in 0..4 {
            let capped = store
                .scrub(ScrubConfig {
                    deep: true,
                    threads,
                    check_orphans: true,
                    max_findings: 1,
                })
                .unwrap();
            assert!(!capped.ok);
            assert!(capped.findings_truncated);
            assert_eq!(capped.findings.len(), 1);
            assert_eq!(capped.findings[0].severity, ScrubSeverity::Error);
            assert_eq!(capped.findings[0].category, ScrubCategory::PackIndex);
            assert_eq!(capped.findings[0].pack_id, Some(packs[2].pack_id));
        }
    }
}

#[test]
fn standalone_scrub_pack_file_rejects_fifo_symlink_dir_devzero_without_blocking_and_handles_missing_dict(
) {
    let dir = TempDir::new().unwrap();

    // 1. Directory rejected cleanly by both PackReader::open and scrub_pack_file.
    assert!(matches!(
        PackReader::open(dir.path()),
        Err(Error::Corruption(_))
    ));
    let dir_res = scrub_pack_file(dir.path(), &NoDicts, StandaloneScrubOptions::default());
    assert!(!dir_res.ok);
    assert_eq!(dir_res.findings[0].category, ScrubCategory::PackIndex);

    // 2. Real FIFO rejected within < 500ms without blocking inside open(2)!
    let fifo_path = dir.path().join("hostile.fifo");
    let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path passed to mkfifo.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    let t0 = Instant::now();
    assert!(matches!(
        PackReader::open(&fifo_path),
        Err(Error::Corruption(_))
    ));
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "PackReader::open blocked on FIFO for {:?}",
        t0.elapsed()
    );

    let t1 = Instant::now();
    let fifo_res = scrub_pack_file(&fifo_path, &NoDicts, StandaloneScrubOptions::default());
    assert!(!fifo_res.ok);
    assert!(
        t1.elapsed() < Duration::from_millis(500),
        "scrub_pack_file blocked on FIFO for {:?}",
        t1.elapsed()
    );

    // 3. /dev/zero rejected cleanly by both.
    let dev_zero = std::path::Path::new("/dev/zero");
    assert!(matches!(
        PackReader::open(dev_zero),
        Err(Error::Corruption(_))
    ));
    let dz_res = scrub_pack_file(dev_zero, &NoDicts, StandaloneScrubOptions::default());
    assert!(!dz_res.ok);

    // 4. Create a healthy ZstdDict pack to test symlink boundary, budget overruns, and missing-dict warnings.
    let mut samples: Vec<Vec<u8>> = Vec::new();
    for i in 0..80u64 {
        let mut s = Vec::new();
        for j in 0..16u64 {
            s.extend_from_slice(
                format!(
                    "{{\"schema\":\"scrub-dict\",\"service\":\"cas\",\"region\":\"us-west-2\",\"i\":{i},\"j\":{j}}}\n"
                )
                .as_bytes(),
            );
        }
        samples.push(s);
    }
    let trained = DictionaryTrainer::new(64, 16 * 1024, 42)
        .unwrap()
        .train(&samples)
        .unwrap();
    let dict = PreparedDict::from_bytes(1, &trained.bytes, 3).unwrap();

    let mut pw = PackWriter::create(dir.path(), 7, 1).unwrap();
    for s in samples.iter().take(12) {
        let cid = ChunkId::from_bytes(s);
        pw.add_chunk(cid, s, 3, Some(&dict)).unwrap();
    }
    let summary = pw
        .finish(
            "pack-0000000000000007-0123456789abcdef.pack",
            &NoopCrashHook,
        )
        .unwrap();

    // Symlink: standalone rejects (O_NOFOLLOW -> PathTraversal), repository PackReader::open follows!
    let link_path = dir.path().join("link.pack");
    symlink(&summary.path, &link_path).unwrap();
    assert!(matches!(
        PackBytesReader::open_untrusted(&link_path, 16 * 1024 * 1024, Some(1000)),
        Err(Error::PathTraversal(_))
    ));
    let link_res = scrub_pack_file(&link_path, &NoDicts, StandaloneScrubOptions::default());
    assert!(!link_res.ok);
    assert!(PackReader::open(&link_path).is_ok());

    // Budget overrun (--max-pack-bytes): InvalidConfig + BudgetExceeded Error severity (ok == false)!
    let bytes_err = PackBytesReader::open_untrusted(&summary.path, 64, Some(1000)).unwrap_err();
    assert!(
        matches!(&bytes_err, Error::InvalidConfig(m) if m.contains("--max-pack-bytes")),
        "expected InvalidConfig naming --max-pack-bytes, got {bytes_err:?}"
    );
    let bytes_res = scrub_pack_file(
        &summary.path,
        &SingleDict(&dict),
        StandaloneScrubOptions {
            max_pack_bytes: 64,
            ..StandaloneScrubOptions::default()
        },
    );
    assert!(!bytes_res.ok);
    assert_eq!(bytes_res.findings[0].severity, ScrubSeverity::Error);
    assert_eq!(
        bytes_res.findings[0].category,
        ScrubCategory::BudgetExceeded
    );
    assert!(bytes_res.findings[0].message.contains("--max-pack-bytes"));

    // Budget overrun (--max-pack-entries): InvalidConfig + BudgetExceeded Error severity (ok == false)!
    let entries_err =
        PackBytesReader::open_untrusted(&summary.path, 16 * 1024 * 1024, Some(3)).unwrap_err();
    assert!(
        matches!(&entries_err, Error::InvalidConfig(m) if m.contains("--max-pack-entries")),
        "expected InvalidConfig naming --max-pack-entries, got {entries_err:?}"
    );
    let entries_res = scrub_pack_file(
        &summary.path,
        &SingleDict(&dict),
        StandaloneScrubOptions {
            max_pack_entries: Some(3),
            ..StandaloneScrubOptions::default()
        },
    );
    assert!(!entries_res.ok);
    assert_eq!(entries_res.findings[0].severity, ScrubSeverity::Error);
    assert_eq!(
        entries_res.findings[0].category,
        ScrubCategory::BudgetExceeded
    );
    assert!(entries_res.findings[0]
        .message
        .contains("--max-pack-entries"));

    // Corrupt entry_count violating geometry MUST be reported as Corruption / PackIndex, NOT BudgetExceeded!
    let mut bad_count = fs::read(&summary.path).unwrap();
    let ftr = bad_count.len() - PACK_FOOTER_LEN;
    bad_count[ftr + 8..ftr + 12].copy_from_slice(&999_999u32.to_le_bytes());
    let bad_count_path = dir.path().join("bad-entry-count.pack");
    fs::write(&bad_count_path, &bad_count).unwrap();
    assert!(matches!(
        PackBytesReader::open_untrusted(&bad_count_path, 16 * 1024 * 1024, Some(3)),
        Err(Error::Corruption(_))
    ));
    let bad_count_res = scrub_pack_file(
        &bad_count_path,
        &NoDicts,
        StandaloneScrubOptions {
            max_pack_entries: Some(3),
            ..StandaloneScrubOptions::default()
        },
    );
    assert!(!bad_count_res.ok);
    assert_eq!(bad_count_res.findings[0].category, ScrubCategory::PackIndex);

    // Healthy ZstdDict pack scrubbed without dictionary -> ok == true with Warning (CRC32C verified)!
    let warn_res = scrub_pack_file(&summary.path, &NoDicts, StandaloneScrubOptions::default());
    assert!(warn_res.ok);
    assert!(warn_res.chunks_unverifiable_missing_dict > 0);
    assert!(warn_res
        .findings
        .iter()
        .all(|f| f.severity == ScrubSeverity::Warning && f.category == ScrubCategory::Dictionary));

    // Same pack scrubbed WITH dictionary -> ok == true, 0 warnings!
    let ok_res = scrub_pack_file(
        &summary.path,
        &SingleDict(&dict),
        StandaloneScrubOptions::default(),
    );
    assert!(ok_res.ok);
    assert_eq!(ok_res.chunks_unverifiable_missing_dict, 0);
    assert!(ok_res.findings.is_empty());
}

#[test]
fn bounded_zstd_high_window_and_zip_bomb_pack_rejected_without_oom() {
    // (a) Craft a genuine Zstd frame declaring windowLog = 27 (128 MiB > WindowLogMax 25 = 32 MiB).
    let raw_data = b"structured-high-window-zstd-payload-".repeat(2048);
    let mut cctx = zstd_safe::CCtx::create();
    cctx.set_parameter(zstd_safe::CParameter::CompressionLevel(1))
        .unwrap();
    cctx.set_parameter(zstd_safe::CParameter::ContentSizeFlag(false))
        .unwrap();
    cctx.set_parameter(zstd_safe::CParameter::WindowLog(27))
        .unwrap();

    // Stream in two chunks (ZSTD_e_flush then ZSTD_e_end) without pledged src size so
    // Zstd emits Single_Segment_Flag=0 and an explicit Window_Descriptor for windowLog=27!
    let mut compressed = vec![0u8; zstd_safe::compress_bound(raw_data.len()) + 256];
    let split = raw_data.len() / 2;
    let mut out_buf = zstd_safe::OutBuffer::around(&mut compressed);
    {
        let mut in1 = zstd_safe::InBuffer::around(&raw_data[..split]);
        loop {
            let rem = cctx
                .compress_stream2(
                    &mut out_buf,
                    &mut in1,
                    zstd_safe::zstd_sys::ZSTD_EndDirective::ZSTD_e_flush,
                )
                .unwrap();
            if rem == 0 && in1.pos() == split {
                break;
            }
        }
    }
    {
        let mut in2 = zstd_safe::InBuffer::around(&raw_data[split..]);
        loop {
            let rem = cctx
                .compress_stream2(
                    &mut out_buf,
                    &mut in2,
                    zstd_safe::zstd_sys::ZSTD_EndDirective::ZSTD_e_end,
                )
                .unwrap();
            if rem == 0 {
                break;
            }
        }
    }
    let comp_len = out_buf.pos();
    compressed.truncate(comp_len);
    // Verify the frame genuinely declares Single_Segment_Flag=0 and windowLog == 27!
    assert_eq!(compressed[4] & 0x20, 0, "expected Single_Segment_Flag=0");
    assert_eq!(
        (compressed[5] >> 3) + 10,
        27,
        "expected Window_Descriptor declaring windowLog=27"
    );

    // Streaming DCtx with WindowLogMax(25) MUST strictly reject windowLog=27!
    {
        let mut dctx = zstd_safe::DCtx::create();
        dctx.set_parameter(zstd_safe::DParameter::WindowLogMax(25))
            .unwrap();
        let mut dst = vec![0u8; raw_data.len() + 64];
        let mut ib = zstd_safe::InBuffer::around(&compressed);
        let mut ob = zstd_safe::OutBuffer::around(&mut dst);
        let stream_res = dctx.decompress_stream(&mut ob, &mut ib);
        assert!(
            stream_res.is_err(),
            "streaming DCtx with WindowLogMax(25) must reject windowLog=27 frame"
        );
    }

    // Single-pass decompress_chunk allocates strictly `raw_data.len() <= MAX_CHUNK_SIZE` and
    // returns either exact BLAKE3-verified plaintext or clean Error::Corruption (never OOM/panic).
    match decompress_chunk(&compressed, raw_data.len(), Codec::Zstd, None) {
        Ok(plain) => assert_eq!(plain, raw_data),
        Err(Error::Corruption(_)) => {}
        Err(other) => panic!("unexpected error on high-window frame: {other:?}"),
    }

    // (b) Valid-CRC32C + valid-index_blake3 zip-bomb pack claiming raw_len = 1024 for a
    // 256 KiB expanding Zstd payload is rejected cleanly with PackPayloadDecompress / Corruption!
    let bomb_plain = vec![0u8; 256 * 1024];
    let bomb_compressed = zstd::bulk::compress(&bomb_plain, 3).unwrap();
    assert!(bomb_compressed.len() < 1024);

    let claimed_raw_len = 1024u32;
    let fake_cid = ChunkId::from_bytes(&bomb_plain[..claimed_raw_len as usize]);
    let stored_len = bomb_compressed.len() as u32;
    let stored_crc = crc32c::crc32c(&bomb_compressed);

    // Manually assemble a structurally valid, BLAKE3-authenticated packfile containing the bomb.
    let mut pack = Vec::new();
    let mut header = [0u8; PACK_HEADER_LEN];
    header[0..8].copy_from_slice(&PACK_HEADER_MAGIC);
    header[8..10].copy_from_slice(&1u16.to_le_bytes());
    header[16..24].copy_from_slice(&1u64.to_le_bytes());
    header[24..32].copy_from_slice(&1u64.to_le_bytes());
    pack.extend_from_slice(&header);

    let payload_offset = pack.len() as u64;
    pack.extend_from_slice(&bomb_compressed);
    let pad = (8 - (pack.len() % 8)) % 8;
    pack.resize(pack.len() + pad, 0);
    let index_offset = pack.len() as u64;

    let mut entry = [0u8; PACK_ENTRY_LEN];
    entry[0..32].copy_from_slice(fake_cid.as_bytes());
    entry[32..40].copy_from_slice(&payload_offset.to_le_bytes());
    entry[40..44].copy_from_slice(&stored_len.to_le_bytes());
    entry[44..48].copy_from_slice(&claimed_raw_len.to_le_bytes());
    entry[48..52].copy_from_slice(&0u32.to_le_bytes());
    entry[52] = Codec::Zstd as u8;
    entry[56..60].copy_from_slice(&stored_crc.to_le_bytes());
    pack.extend_from_slice(&entry);

    let fanout_offset = pack.len() as u64;
    let first_byte = fake_cid.as_bytes()[0] as usize;
    let mut fanout = [0u8; PACK_FANOUT_LEN];
    for b in 0..256usize {
        let count: u32 = if b >= first_byte { 1 } else { 0 };
        fanout[b * 4..b * 4 + 4].copy_from_slice(&count.to_le_bytes());
    }
    pack.extend_from_slice(&fanout);

    let mut footer = [0u8; PACK_FOOTER_LEN];
    footer[0..8].copy_from_slice(&index_offset.to_le_bytes());
    footer[8..12].copy_from_slice(&1u32.to_le_bytes());
    footer[16..24].copy_from_slice(&fanout_offset.to_le_bytes());
    footer[24..32].copy_from_slice(&1u64.to_le_bytes());
    footer[64..72].copy_from_slice(&PACK_FOOTER_MAGIC);
    pack.extend_from_slice(&footer);
    forge_index_blake3(&mut pack);

    let tmp = TempDir::new().unwrap();
    let bomb_path = tmp.path().join("zip-bomb.pack");
    fs::write(&bomb_path, &pack).unwrap();

    // Structural open succeeds (valid index_blake3 & geometry), deep scrub/read catches the bomb!
    let reader = PackReader::open(&bomb_path).unwrap();
    let e = reader.entry_at(0).unwrap();
    assert!(matches!(
        reader.read_entry(&e, &NoDicts),
        Err(Error::Corruption(_))
    ));

    let scrub_res = scrub_pack_file(&bomb_path, &NoDicts, StandaloneScrubOptions::default());
    assert!(!scrub_res.ok);
    assert_eq!(scrub_res.findings.len(), 1);
    assert_eq!(scrub_res.findings[0].severity, ScrubSeverity::Error);
    assert_eq!(
        scrub_res.findings[0].category,
        ScrubCategory::PackPayloadDecompress
    );
}

#[test]
fn structure_aware_forged_blake3_pack_mutations_all_rejected() {
    let tmp = TempDir::new().unwrap();

    // Build a valid multi-codec pack containing Raw, Zstd, and ZstdDict entries!
    let mut dict_samples = Vec::new();
    for i in 0..40u64 {
        dict_samples.push(
            format!("{{\"schema\":\"mut\",\"service\":\"pack\",\"seq\":{i},\"region\":\"us-west-2\"}}\n")
                .repeat(12)
                .into_bytes(),
        );
    }
    let trained = DictionaryTrainer::new(32, 8 * 1024, 99)
        .unwrap()
        .train(&dict_samples)
        .unwrap();
    let dict = PreparedDict::from_bytes(1, &trained.bytes, 3).unwrap();

    let raw_incompressible = prng_bytes(0xdead, 2048);
    let zstd_compressible = b"compressible-zstd-block-data-".repeat(80);
    let dict_compressible = dict_samples[0].clone();

    let mut pw = PackWriter::create(tmp.path(), 5, 1).unwrap();
    pw.add_chunk(
        ChunkId::from_bytes(&raw_incompressible),
        &raw_incompressible,
        3,
        None,
    )
    .unwrap();
    pw.add_chunk(
        ChunkId::from_bytes(&zstd_compressible),
        &zstd_compressible,
        3,
        None,
    )
    .unwrap();
    pw.add_chunk(
        ChunkId::from_bytes(&dict_compressible),
        &dict_compressible,
        3,
        Some(&dict),
    )
    .unwrap();
    let summary = pw
        .finish(
            "pack-0000000000000005-0123456789abcdef.pack",
            &NoopCrashHook,
        )
        .unwrap();

    let base_bytes = fs::read(&summary.path).unwrap();
    let base_reader =
        PackBytesReader::from_bytes(summary.path.clone(), base_bytes.clone(), None).unwrap();
    assert_eq!(base_reader.entry_count(), 3);
    let idx_off = base_reader.index_offset();
    let fan_off = base_reader.fanout_offset();

    // Locate which ordinal holds Raw and which holds ZstdDict.
    let mut raw_idx = None;
    let mut dict_idx = None;
    for (i, e) in base_reader.iter_entries() {
        if e.codec == Codec::Raw {
            raw_idx = Some(i as usize);
        } else if e.codec == Codec::ZstdDict {
            dict_idx = Some(i as usize);
        }
    }
    let raw_idx = raw_idx.expect("expected Raw entry");
    let dict_idx = dict_idx.expect("expected ZstdDict entry");

    let assert_both_corrupt = |label: &str, mut mutated: Vec<u8>| {
        forge_index_blake3(&mut mutated);
        let p = tmp.path().join(format!("mut-{label}.pack"));
        fs::write(&p, &mutated).unwrap();
        assert!(
            matches!(PackReader::open(&p), Err(Error::Corruption(_))),
            "PackReader::open accepted forged mutation {label}"
        );
        assert!(
            matches!(
                PackBytesReader::from_bytes(p, mutated, None),
                Err(Error::Corruption(_))
            ),
            "PackBytesReader accepted forged mutation {label}"
        );
    };

    // 1. Non-monotonic fanout
    {
        let mut b = base_bytes.clone();
        b[fan_off..fan_off + 4].copy_from_slice(&3u32.to_le_bytes());
        b[fan_off + 4..fan_off + 8].copy_from_slice(&0u32.to_le_bytes());
        assert_both_corrupt("non-monotonic-fanout", b);
    }

    // 2. Unsorted chunk_id (swap entries 0 and 1)
    {
        let mut b = base_bytes.clone();
        let e0 = b[idx_off..idx_off + PACK_ENTRY_LEN].to_vec();
        let e1 = b[idx_off + PACK_ENTRY_LEN..idx_off + 2 * PACK_ENTRY_LEN].to_vec();
        b[idx_off..idx_off + PACK_ENTRY_LEN].copy_from_slice(&e1);
        b[idx_off + PACK_ENTRY_LEN..idx_off + 2 * PACK_ENTRY_LEN].copy_from_slice(&e0);
        assert_both_corrupt("unsorted-chunk-id", b);
    }

    // 3. Duplicate chunk_id (copy entry 0's chunk_id over entry 1)
    {
        let mut b = base_bytes.clone();
        let id0 = b[idx_off..idx_off + 32].to_vec();
        b[idx_off + PACK_ENTRY_LEN..idx_off + PACK_ENTRY_LEN + 32].copy_from_slice(&id0);
        assert_both_corrupt("duplicate-chunk-id", b);
    }

    // 4. offset < 32 (overlaps header)
    {
        let mut b = base_bytes.clone();
        b[idx_off + 32..idx_off + 40].copy_from_slice(&16u64.to_le_bytes());
        assert_both_corrupt("offset-overlaps-header", b);
    }

    // 5. offset + stored_len > index_offset
    {
        let mut b = base_bytes.clone();
        b[idx_off + 32..idx_off + 40].copy_from_slice(&(idx_off as u64).to_le_bytes());
        assert_both_corrupt("payload-exceeds-index-offset", b);
    }

    // 6. stored_len > raw_len
    {
        let mut b = base_bytes.clone();
        b[idx_off + 44..idx_off + 48].copy_from_slice(&1u32.to_le_bytes());
        assert_both_corrupt("stored-gt-raw", b);
    }

    // 7. raw_len > MAX_CHUNK_SIZE
    {
        let mut b = base_bytes.clone();
        let oversized = (MAX_CHUNK_SIZE + 1) as u32;
        b[idx_off + 44..idx_off + 48].copy_from_slice(&oversized.to_le_bytes());
        assert_both_corrupt("raw-gt-max-chunk", b);
    }

    // 8. Invalid codec tag 3
    {
        let mut b = base_bytes.clone();
        b[idx_off + 52] = 3;
        assert_both_corrupt("invalid-codec-tag", b);
    }

    // 9. ZstdDict with dict_id == 0
    {
        let mut b = base_bytes.clone();
        let off = idx_off + dict_idx * PACK_ENTRY_LEN;
        b[off + 48..off + 52].copy_from_slice(&0u32.to_le_bytes());
        assert_both_corrupt("zstddict-zero-dict-id", b);
    }

    // 10. Raw with dict_id == 1
    {
        let mut b = base_bytes.clone();
        let off = idx_off + raw_idx * PACK_ENTRY_LEN;
        b[off + 48..off + 52].copy_from_slice(&1u32.to_le_bytes());
        assert_both_corrupt("raw-nonzero-dict-id", b);
    }

    // 11. Non-zero reserved & padding fields
    {
        let mut b = base_bytes.clone();
        b[idx_off + 54] = 1;
        assert_both_corrupt("nonzero-reserved", b);

        let mut b2 = base_bytes.clone();
        b2[idx_off + 60] = 1;
        assert_both_corrupt("nonzero-pad", b2);
    }

    // 12. Valid pack exceeding caller max_pack_entries budget returns InvalidConfig / BudgetExceeded!
    assert!(matches!(
        PackBytesReader::from_bytes(summary.path.clone(), base_bytes, Some(2)),
        Err(Error::InvalidConfig(_))
    ));
    let budget_res = scrub_pack_file(
        &summary.path,
        &SingleDict(&dict),
        StandaloneScrubOptions {
            max_pack_entries: Some(2),
            ..StandaloneScrubOptions::default()
        },
    );
    assert!(!budget_res.ok);
    assert_eq!(budget_res.findings[0].severity, ScrubSeverity::Error);
    assert_eq!(
        budget_res.findings[0].category,
        ScrubCategory::BudgetExceeded
    );
}

#[test]
fn proptest_untrusted_random_and_mutated_packs_envelopes_and_bundles_never_panic() {
    // Build valid seed fixtures once outside the proptest loop so 128 cases run in < 1s.
    let seed_repo_dir = TempDir::new().unwrap();
    let mut seed_store = CasStore::create(seed_repo_dir.path(), StoreConfig::default()).unwrap();
    let seed_blob = prng_bytes(0xface, 8192);
    let seed_snap = seed_store.put_bytes(&seed_blob, BTreeMap::new()).unwrap();

    let seed_pack_meta = seed_store.list_packs().unwrap().remove(0);
    let seed_pack = fs::read(
        seed_repo_dir
            .path()
            .join("packs")
            .join(&seed_pack_meta.filename),
    )
    .unwrap();
    let seed_current = fs::read(seed_repo_dir.path().join("CURRENT")).unwrap();
    let seed_manifest_env = encode_envelope(MANIFEST_ENVELOPE_MAGIC, b"{}");
    let seed_snap_env = encode_envelope(SNAPSHOT_ENVELOPE_MAGIC, b"{}");
    let mut seed_bundle = Vec::new();
    seed_store
        .export_snapshot_stream(&seed_snap, None, &mut seed_bundle)
        .unwrap();

    let scratch_dir = TempDir::new().unwrap();
    let fuzz_pack_path = scratch_dir.path().join("fuzz.pack");
    let import_repo_dir = TempDir::new().unwrap();
    let import_store = std::cell::RefCell::new(
        CasStore::create(import_repo_dir.path(), StoreConfig::default()).unwrap(),
    );

    let mut runner =
        proptest::test_runner::TestRunner::new(proptest::test_runner::Config::with_cases(128));

    let strat = (
        proptest::collection::vec(any::<u8>(), 0..8192),
        proptest::collection::vec((any::<usize>(), any::<u8>()), 1..16),
    );

    runner
        .run(&strat, |(random_bytes, mutations)| {
            // 1. Completely arbitrary bytes into pack, envelope, CURRENT, and bundle parsers.
            let _ = PackBytesReader::from_bytes(
                PathBuf::from("random.pack"),
                random_bytes.clone(),
                Some(1024),
            );
            fs::write(&fuzz_pack_path, &random_bytes).unwrap();
            let _ = scrub_pack_file(
                &fuzz_pack_path,
                &NoDicts,
                StandaloneScrubOptions {
                    max_pack_bytes: 16 * 1024,
                    max_pack_entries: Some(1024),
                    ..StandaloneScrubOptions::default()
                },
            );
            let _ = decode_envelope(MANIFEST_ENVELOPE_MAGIC, &random_bytes, None);
            let _ = decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &random_bytes, None);
            if let Ok(ptr) = serde_json::from_slice::<CurrentPointer>(&random_bytes) {
                let _ = ptr.validate();
            }
            if let Ok(m) = serde_json::from_slice::<Manifest>(&random_bytes) {
                let _ = m.validate();
            }
            if let Ok(r) = serde_json::from_slice::<SnapshotRecipe>(&random_bytes) {
                let _ = r.validate();
            }
            let _ = import_store.borrow_mut().import_snapshot_stream(
                Cursor::new(&random_bytes),
                ImportOptions {
                    expected_snapshot_id: None,
                    max_total_bytes: Some(256 * 1024),
                },
            );

            // 2. Structure-near multi-byte mutations of valid pack, envelopes, CURRENT, and bundle.
            let apply_muts = |base: &[u8]| -> Vec<u8> {
                let mut v = base.to_vec();
                if !v.is_empty() {
                    for &(pos, xor) in &mutations {
                        let idx = pos % v.len();
                        v[idx] ^= xor.max(1);
                    }
                }
                v
            };

            let mut_pack = apply_muts(&seed_pack);
            let _ = PackBytesReader::from_bytes(PathBuf::from("mut.pack"), mut_pack, Some(1024));

            let mut_cur = apply_muts(&seed_current);
            if let Ok(ptr) = serde_json::from_slice::<CurrentPointer>(&mut_cur) {
                let _ = ptr.validate();
            }

            let mut_menv = apply_muts(&seed_manifest_env);
            let _ = decode_envelope(MANIFEST_ENVELOPE_MAGIC, &mut_menv, None);

            let mut_senv = apply_muts(&seed_snap_env);
            let _ = decode_envelope(SNAPSHOT_ENVELOPE_MAGIC, &mut_senv, None);

            let mut_bundle = apply_muts(&seed_bundle);
            let _ = import_store.borrow_mut().import_snapshot_stream(
                Cursor::new(&mut_bundle),
                ImportOptions {
                    expected_snapshot_id: None,
                    max_total_bytes: Some(256 * 1024),
                },
            );

            Ok(())
        })
        .unwrap();

    // Destination import repo must remain clean and pass deep verify after 128 fuzz rounds!
    assert!(import_store.borrow_mut().verify(true).unwrap().ok);
}
