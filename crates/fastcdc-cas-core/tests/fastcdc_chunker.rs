use fastcdc_cas_core::{
    active_backend, is_backend_supported, Chunk, ChunkerConfig, FastCdcChunker, SimdBackend,
    StreamChunker, MAX_CHUNK_SIZE,
};
use proptest::prelude::*;
use std::collections::HashSet;

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = vec![0u8; len];
    let mut i = 0;
    while i < len {
        // SplitMix64 deterministic PRNG
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - i).min(8);
        out[i..i + take].copy_from_slice(&bytes[..take]);
        i += take;
    }
    out
}

fn supported_backends() -> Vec<SimdBackend> {
    [SimdBackend::Scalar, SimdBackend::Avx2, SimdBackend::Avx512]
        .into_iter()
        .filter(|&b| is_backend_supported(b))
        .collect()
}

fn assert_chunks_cover_exact(data: &[u8], chunks: &[Chunk], cfg: &ChunkerConfig) {
    if data.is_empty() {
        assert!(chunks.is_empty());
        return;
    }
    let mut pos = 0usize;
    for (idx, c) in chunks.iter().enumerate() {
        assert_eq!(c.offset, pos, "chunk {idx} offset mismatch");
        assert!(c.length > 0, "chunk {idx} must be non-empty");
        assert!(
            c.length <= cfg.max_size,
            "chunk {idx} length {} > max_size {}",
            c.length,
            cfg.max_size
        );
        if idx + 1 < chunks.len() {
            assert!(
                c.length >= cfg.min_size,
                "non-final chunk {idx} length {} < min_size {}",
                c.length,
                cfg.min_size
            );
        }
        pos += c.length;
    }
    assert_eq!(pos, data.len(), "chunks did not cover entire input");
}

#[test]
fn config_validation_rejects_invalid_bounds() {
    assert!(ChunkerConfig::new(32, 128, 512, 2).is_err());
    assert!(ChunkerConfig::new(1024, 1024, 4096, 2).is_err());
    assert!(ChunkerConfig::new(1024, 4096, 4096, 2).is_err());
    assert!(ChunkerConfig::new(1024, 4096, MAX_CHUNK_SIZE + 1, 2).is_err());
    assert!(ChunkerConfig::new(4096, 16384, 65536, 4).is_err());
    assert!(ChunkerConfig::new(64, 128, 256, 0).is_ok());
    assert!(ChunkerConfig::default().validate().is_ok());
}

#[test]
fn empty_and_small_inputs() {
    let cfg = ChunkerConfig::default();
    for backend in supported_backends() {
        let chunker = FastCdcChunker::with_backend(cfg, backend).unwrap();
        assert_eq!(chunker.find_cut(&[]), 0);
        assert!(chunker.chunk_bytes(&[]).is_empty());

        let small = prng_bytes(1, cfg.min_size);
        let chunks = chunker.chunk_bytes(&small);
        assert_eq!(
            chunks,
            vec![Chunk {
                offset: 0,
                length: cfg.min_size
            }]
        );
    }
}

#[test]
fn normalized_chunking_distribution_and_cv_reduction() {
    let data = prng_bytes(0xdead_beef_cafe_0001, 4 * 1024 * 1024);

    let cfg_nc2 = ChunkerConfig::new(4096, 16384, 65536, 2).unwrap();
    let cfg_nc0 = ChunkerConfig::new(4096, 16384, 65536, 0).unwrap();

    let chunks_nc2 = FastCdcChunker::new(cfg_nc2).unwrap().chunk_bytes(&data);
    let chunks_nc0 = FastCdcChunker::new(cfg_nc0).unwrap().chunk_bytes(&data);

    assert_chunks_cover_exact(&data, &chunks_nc2, &cfg_nc2);
    assert_chunks_cover_exact(&data, &chunks_nc0, &cfg_nc0);

    // Exclude final remainder chunk from distribution statistics.
    let stats = |chunks: &[Chunk]| -> (f64, f64) {
        let body = &chunks[..chunks.len().saturating_sub(1)];
        assert!(body.len() >= 100, "too few chunks: {}", body.len());
        let mean = body.iter().map(|c| c.length as f64).sum::<f64>() / body.len() as f64;
        let var = body
            .iter()
            .map(|c| {
                let d = c.length as f64 - mean;
                d * d
            })
            .sum::<f64>()
            / body.len() as f64;
        let cv = var.sqrt() / mean;
        (mean, cv)
    };

    let (mean2, cv2) = stats(&chunks_nc2);
    let (_mean0, cv0) = stats(&chunks_nc0);

    assert!(
        (mean2 - 16384.0).abs() / 16384.0 <= 0.20,
        "NC=2 mean {mean2:.1} not within +/-20% of 16384"
    );
    assert!(
        cv2 < 0.65,
        "NC=2 CV {cv2:.4} expected < 0.65 (mean={mean2:.1})"
    );
    assert!(
        cv2 < cv0,
        "expected NC=2 CV ({cv2:.4}) < NC=0 CV ({cv0:.4})"
    );
}

#[test]
fn simd_backends_bit_identical_across_configs_and_patterns() {
    let backends = supported_backends();
    let configs = [
        ChunkerConfig::new(4096, 16384, 65536, 2).unwrap(),
        ChunkerConfig::new(2048, 8192, 32768, 2).unwrap(),
        ChunkerConfig::new(128, 512, 2048, 2).unwrap(),
        // Edge case: normal_size < min_size + 63
        ChunkerConfig::new(64, 80, 256, 1).unwrap(),
        ChunkerConfig::new(64, 96, 4096, 3).unwrap(),
        ChunkerConfig::new(4096, 16384, 65536, 0).unwrap(),
    ];

    let inputs: Vec<Vec<u8>> = vec![
        prng_bytes(42, 256 * 1024),
        vec![0u8; 131_072],
        vec![0xffu8; 131_072],
        (0..131_072u32).map(|i| (i % 251) as u8).collect(),
        // Slice lengths around exact boundaries
        prng_bytes(99, 4096 + 62),
        prng_bytes(99, 4096 + 63),
        prng_bytes(99, 4096 + 64),
        prng_bytes(99, 16384),
        prng_bytes(99, 65536),
    ];

    for cfg in configs {
        let scalar = FastCdcChunker::with_backend(cfg, SimdBackend::Scalar).unwrap();
        for data in &inputs {
            let expected = scalar.chunk_bytes(data);
            assert_chunks_cover_exact(data, &expected, &cfg);
            for &backend in &backends {
                let c = FastCdcChunker::with_backend(cfg, backend).unwrap();
                let got = c.chunk_bytes(data);
                assert_eq!(
                    got,
                    expected,
                    "backend {:?} diverged from scalar for cfg={cfg:?} len={}",
                    backend,
                    data.len()
                );
            }
        }
    }
}

#[test]
fn cut_boundary_offset_sweep_simd_equivalence() {
    // Sweep shifted slices across 0..512 byte offsets so cuts land on every
    // warmup, normal_size, and SIMD tile boundary.
    let cfg = ChunkerConfig::new(128, 256, 4096, 2).unwrap();
    let master = prng_bytes(0x1234_5678_9abc_def0, 32 * 1024);
    let scalar = FastCdcChunker::with_backend(cfg, SimdBackend::Scalar).unwrap();
    let backends = supported_backends();

    for start in 0..512 {
        let slice = &master[start..start + 6000];
        let expected_cut = scalar.find_cut(slice);
        for &backend in &backends {
            let c = FastCdcChunker::with_backend(cfg, backend).unwrap();
            assert_eq!(
                c.find_cut(slice),
                expected_cut,
                "find_cut mismatch for backend {:?} at shift {start}",
                backend
            );
        }
    }
}

#[test]
fn streaming_chunker_bit_identical_for_arbitrary_feed_sizes() {
    let cfg = ChunkerConfig::new(1024, 4096, 16384, 2).unwrap();
    let data = prng_bytes(0x55aa_1122_3344_5566, 200 * 1024);
    let expected: Vec<Vec<u8>> = FastCdcChunker::new(cfg)
        .unwrap()
        .chunk_bytes(&data)
        .into_iter()
        .map(|c| data[c.offset..c.offset + c.length].to_vec())
        .collect();

    for step in [1usize, 7, 17, 63, 64, 511, 1024, 4096, 16384, 65536] {
        let mut stream = StreamChunker::new(cfg).unwrap();
        let mut got = Vec::new();
        for piece in data.chunks(step) {
            got.extend(stream.feed(piece));
        }
        got.extend(stream.finish());
        assert_eq!(
            got, expected,
            "StreamChunker diverged from chunk_bytes for feed size {step}"
        );
    }
}

#[test]
fn byte_shift_resilience_far_exceeds_fixed_block() {
    let cfg = ChunkerConfig::new(4096, 16384, 65536, 2).unwrap();
    let original = prng_bytes(0x7777_8888_9999_aaaa, 2 * 1024 * 1024);
    let mut shifted = Vec::with_capacity(original.len() + 37);
    shifted.extend_from_slice(&original[..123]);
    shifted.extend_from_slice(&[0x5au8; 37]);
    shifted.extend_from_slice(&original[123..]);

    let chunker = FastCdcChunker::new(cfg).unwrap();
    let orig_set: HashSet<&[u8]> = chunker
        .chunk_bytes(&original)
        .into_iter()
        .map(|c| &original[c.offset..c.offset + c.length])
        .collect();
    let shifted_chunks = chunker.chunk_bytes(&shifted);
    let reused_bytes: usize = shifted_chunks
        .iter()
        .filter(|c| orig_set.contains(&shifted[c.offset..c.offset + c.length]))
        .map(|c| c.length)
        .sum();
    let cdc_reuse = reused_bytes as f64 / shifted.len() as f64;

    // Fixed 16 KiB block comparison
    let fixed_orig: HashSet<&[u8]> = original.chunks(16384).collect();
    let fixed_reused: usize = shifted
        .chunks(16384)
        .filter(|b| fixed_orig.contains(b))
        .map(|b| b.len())
        .sum();
    let fixed_reuse = fixed_reused as f64 / shifted.len() as f64;

    assert!(
        cdc_reuse > 0.90,
        "FastCDC reuse after 37B insertion was only {:.2}%",
        cdc_reuse * 100.0
    );
    assert!(
        fixed_reuse < 0.05,
        "Fixed-block reuse unexpectedly high: {:.2}%",
        fixed_reuse * 100.0
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn proptest_simd_and_streaming_equivalence(
        min_exp in 6u32..11,
        avg_mult in 2usize..5,
        max_mult in 2usize..5,
        nc in 0u32..=3,
        seed in any::<u64>(),
        len in 0usize..65536,
        feed_step in 1usize..4096,
    ) {
        let min_size = 1usize << min_exp;
        let avg_size = min_size * avg_mult;
        let max_size = avg_size * max_mult;
        let cfg = ChunkerConfig::new(min_size, avg_size, max_size, nc).unwrap();
        let data = prng_bytes(seed, len);

        let scalar = FastCdcChunker::with_backend(cfg, SimdBackend::Scalar).unwrap();
        let expected = scalar.chunk_bytes(&data);
        assert_chunks_cover_exact(&data, &expected, &cfg);

        for backend in supported_backends() {
            let got = FastCdcChunker::with_backend(cfg, backend).unwrap().chunk_bytes(&data);
            prop_assert_eq!(got, expected.clone());
        }

        let mut stream = StreamChunker::with_backend(cfg, active_backend()).unwrap();
        let mut s_chunks = Vec::new();
        for piece in data.chunks(feed_step) {
            s_chunks.extend(stream.feed(piece));
        }
        s_chunks.extend(stream.finish());
        let expected_slices: Vec<&[u8]> = expected
            .iter()
            .map(|c| &data[c.offset..c.offset + c.length])
            .collect();
        let got_slices: Vec<&[u8]> = s_chunks.iter().map(|v| v.as_slice()).collect();
        prop_assert_eq!(got_slices, expected_slices);
    }
}
