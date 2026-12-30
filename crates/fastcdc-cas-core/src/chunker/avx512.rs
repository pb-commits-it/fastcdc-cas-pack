//! Exact fixed-stride tiled 8-lane AVX-512 Gear-hash FastCDC scanner.
//!
//! Keeps `GEAR_LO[0..16]` and `GEAR_HI[0..16]` resident in 4 ZMM registers and
//! evaluates 8 parallel Gear table lookups entirely in-register via `vpermt2q`
//! (`_mm512_permutex2var_epi64`), eliminating hardware gather latency and
//! memory table lookups completely while guaranteeing 100% bit-for-bit
//! equivalence with the scalar reference oracle.

#![cfg(all(any(target_arch = "x86", target_arch = "x86_64"), has_avx512_stdarch))]
#![allow(clippy::incompatible_msrv)]

use super::gear::{GEAR, GEAR_HI, GEAR_LO};
use super::scalar::scan_scalar_range;

#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

const LANES: usize = 8;
const MIN_STRIDE: usize = 128;

#[inline(always)]
unsafe fn step_vpermt2q(
    h: __m512i,
    bytes_u64: __m512i,
    nibble_mask: __m512i,
    lo0: __m512i,
    lo1: __m512i,
    hi0: __m512i,
    hi1: __m512i,
) -> __m512i {
    let idx_lo = _mm512_and_si512(bytes_u64, nibble_mask);
    let idx_hi = _mm512_and_si512(_mm512_srli_epi64::<4>(bytes_u64), nibble_mask);
    let g_lo = _mm512_permutex2var_epi64(lo0, idx_lo, lo1);
    let g_hi = _mm512_permutex2var_epi64(hi0, idx_hi, hi1);
    let g = _mm512_add_epi64(g_lo, g_hi);
    _mm512_add_epi64(_mm512_slli_epi64(h, 1), g)
}

#[inline(always)]
unsafe fn load_u64x8(base: *const u8, stride: usize, off: isize) -> __m512i {
    let p0 = base.offset(off);
    let s = stride as isize;
    // Explicit SSE2 vmovq + vpunpcklqdq prevents LLVM from auto-synthesizing
    // microcoded vpgatherqq on modern x86_64 AVX-512 CPUs.
    let q0 = _mm_loadl_epi64(p0.cast());
    let q1 = _mm_loadl_epi64(p0.offset(s).cast());
    let q2 = _mm_loadl_epi64(p0.offset(s * 2).cast());
    let q3 = _mm_loadl_epi64(p0.offset(s * 3).cast());
    let q4 = _mm_loadl_epi64(p0.offset(s * 4).cast());
    let q5 = _mm_loadl_epi64(p0.offset(s * 5).cast());
    let q6 = _mm_loadl_epi64(p0.offset(s * 6).cast());
    let q7 = _mm_loadl_epi64(p0.offset(s * 7).cast());

    let p01 = _mm_unpacklo_epi64(q0, q1);
    let p23 = _mm_unpacklo_epi64(q2, q3);
    let p45 = _mm_unpacklo_epi64(q4, q5);
    let p67 = _mm_unpacklo_epi64(q6, q7);

    let lo256 = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(p01), p23);
    let hi256 = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(p45), p67);
    _mm512_inserti64x4::<1>(_mm512_castsi256_si512(lo256), hi256)
}

/// Scan one uniform-mask AVX-512 tile `[tile_start .. tile_start + 8 * stride)`.
///
/// # Safety
/// - Caller must ensure CPU supports `avx512f` and `avx512vl`.
/// - `tile_start >= hash_start + 63` (so `tile_start >= 63`).
/// - `tile_start + LANES * stride <= data.len()`.
/// - `stride % 8 == 0` and `stride >= 8`.
#[target_feature(enable = "avx512f", enable = "avx512vl")]
unsafe fn scan_tile_avx512(
    data: &[u8],
    tile_start: usize,
    stride: usize,
    mask: u64,
) -> Option<usize> {
    let base = data.as_ptr().add(tile_start);

    // Keep the entire 256-entry Gear table resident in 4 ZMM registers!
    let lo0 = _mm512_loadu_si512(GEAR_LO.as_ptr().cast());
    let lo1 = _mm512_loadu_si512(GEAR_LO.as_ptr().add(8).cast());
    let hi0 = _mm512_loadu_si512(GEAR_HI.as_ptr().cast());
    let hi1 = _mm512_loadu_si512(GEAR_HI.as_ptr().add(8).cast());
    let nibble_mask = _mm512_set1_epi64(0x0f);
    let mask_v = _mm512_set1_epi64(mask as i64);

    // 63-byte parallel SIMD warmup over offsets -63..-1 (7 full u64 words = 56B + 7 tail bytes).
    // Reading 8 bytes at offset -8 yields bytes -8..-1; shifting right 8 bits exposes -7..-1.
    let mut h = _mm512_setzero_si512();
    let mut w: isize = -63;
    while w <= -15 {
        let mut words = load_u64x8(base, stride, w);
        for _ in 0..8 {
            h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
            words = _mm512_srli_epi64::<8>(words);
        }
        w += 8;
    }
    let mut tail_words = _mm512_srli_epi64::<8>(load_u64x8(base, stride, -8));
    for _ in 0..7 {
        h = step_vpermt2q(h, tail_words, nibble_mask, lo0, lo1, hi0, hi1);
        tail_words = _mm512_srli_epi64::<8>(tail_words);
    }

    let mut hit_step = [usize::MAX; LANES];
    let mut best_lane = LANES;

    // Hot loop: 8 consecutive bytes per lane = 64 bytes per single branch check.
    let mut step = 0usize;
    while step < stride {
        let mut words = load_u64x8(base, stride, step as isize);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m0 = _mm512_testn_epi64_mask(h, mask_v);
        words = _mm512_srli_epi64::<8>(words);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m1 = _mm512_testn_epi64_mask(h, mask_v);
        words = _mm512_srli_epi64::<8>(words);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m2 = _mm512_testn_epi64_mask(h, mask_v);
        words = _mm512_srli_epi64::<8>(words);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m3 = _mm512_testn_epi64_mask(h, mask_v);
        words = _mm512_srli_epi64::<8>(words);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m4 = _mm512_testn_epi64_mask(h, mask_v);
        words = _mm512_srli_epi64::<8>(words);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m5 = _mm512_testn_epi64_mask(h, mask_v);
        words = _mm512_srli_epi64::<8>(words);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m6 = _mm512_testn_epi64_mask(h, mask_v);
        words = _mm512_srli_epi64::<8>(words);

        h = step_vpermt2q(h, words, nibble_mask, lo0, lo1, hi0, hi1);
        let m7 = _mm512_testn_epi64_mask(h, mask_v);

        if (m0 | m1 | m2 | m3 | m4 | m5 | m6 | m7) != 0 {
            for (r, mut m) in [m0, m1, m2, m3, m4, m5, m6, m7].into_iter().enumerate() {
                let s = step + r;
                while m != 0 {
                    let lane = m.trailing_zeros() as usize;
                    if hit_step[lane] == usize::MAX {
                        hit_step[lane] = s;
                        if lane < best_lane {
                            best_lane = lane;
                        }
                    }
                    m &= m - 1;
                }
                if best_lane == 0 {
                    return Some(tile_start + hit_step[0] + 1);
                }
            }
        }

        step += 8;
    }

    if best_lane < LANES {
        Some(tile_start + best_lane * stride + hit_step[best_lane] + 1)
    } else {
        None
    }
}

#[target_feature(enable = "avx512f", enable = "avx512vl")]
unsafe fn scan_region_avx512(
    data: &[u8],
    mut pos: usize,
    end: usize,
    mask: u64,
    max_stride: usize,
) -> std::result::Result<usize, usize> {
    while end.saturating_sub(pos) >= LANES * MIN_STRIDE {
        let rem = end - pos;
        let stride = ((rem / LANES) & !7).min(max_stride);
        if stride < MIN_STRIDE {
            break;
        }
        if let Some(cut) = scan_tile_avx512(data, pos, stride, mask) {
            return Ok(cut);
        }
        pos += LANES * stride;
    }
    Err(pos)
}

#[inline]
fn hash_before(data: &[u8], pos: usize) -> u64 {
    let mut h = 0u64;
    for &b in &data[pos - 63..pos] {
        h = (h << 1).wrapping_add(GEAR[b as usize]);
    }
    h
}

/// Find the next chunk length using exact tiled 8-lane AVX-512 scanning.
///
/// # Safety
/// Caller must verify `avx512f` and `avx512vl` CPU feature support.
#[target_feature(enable = "avx512f", enable = "avx512vl")]
pub unsafe fn find_cut_avx512(
    data: &[u8],
    min_size: usize,
    normal_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
) -> usize {
    let len = data.len();
    if len <= min_size {
        return len;
    }

    let limit = len.min(max_size);
    let hash_start = min_size - 1;
    let normal_cut_idx = normal_size.saturating_sub(1).min(limit);
    let simd_eligible = (hash_start + 63).min(limit);

    // Mandatory scalar prefix for all offsets < hash_start + 63.
    let (mut pos, mut h) = match scan_scalar_range(
        data,
        hash_start,
        simd_eligible,
        normal_cut_idx,
        mask_s,
        mask_l,
        0,
    ) {
        Ok(cut) => return cut,
        Err(state) => state,
    };

    // Phase 1 SIMD: [pos, normal_cut_idx) with strict mask_s (1 tile covers 8 KiB)
    if pos < normal_cut_idx {
        let p1_start = pos;
        match scan_region_avx512(data, pos, normal_cut_idx, mask_s, 1024) {
            Ok(cut) => return cut,
            Err(next_pos) => {
                if next_pos > p1_start {
                    h = hash_before(data, next_pos);
                }
                pos = next_pos;
            }
        }
        match scan_scalar_range(data, pos, normal_cut_idx, normal_cut_idx, mask_s, mask_l, h) {
            Ok(cut) => return cut,
            Err((next_pos, next_h)) => {
                pos = next_pos;
                h = next_h;
            }
        }
    }

    // Phase 2 SIMD: [pos, limit) with loose mask_l (bounded 384-byte/lane tile = 3 KiB)
    if pos < limit {
        let p2_start = pos;
        match scan_region_avx512(data, pos, limit, mask_l, 384) {
            Ok(cut) => return cut,
            Err(next_pos) => {
                if next_pos > p2_start {
                    h = hash_before(data, next_pos);
                }
                pos = next_pos;
            }
        }
        if let Ok(cut) = scan_scalar_range(data, pos, limit, normal_cut_idx, mask_s, mask_l, h) {
            return cut;
        }
    }

    limit
}
