//! Exact fixed-stride tiled 4-lane AVX2 Gear-hash FastCDC scanner.
//!
//! Exploits the exact 64-byte finite horizon of Gear hashing in Z / 2^64 Z:
//! for any byte index `s >= hash_start + 63`, feeding the 63 warmup bytes
//! `data[s - 63 .. s]` into `h = 0` yields a lane state whose subsequent hashes
//! at `s + k` are 100% bit-for-bit identical to the scalar oracle.

#![cfg(any(target_arch = "x86", target_arch = "x86_64"))]

use super::gear::GEAR;
use super::scalar::scan_scalar_range;

#[cfg(target_arch = "x86")]
use std::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::*;

const LANES: usize = 4;
const MIN_STRIDE: usize = 128;

#[inline(always)]
unsafe fn load_gear4(
    p0: *const u8,
    p1: *const u8,
    p2: *const u8,
    p3: *const u8,
    off: isize,
) -> __m256i {
    let g0 = *GEAR.get_unchecked(*p0.offset(off) as usize) as i64;
    let g1 = *GEAR.get_unchecked(*p1.offset(off) as usize) as i64;
    let g2 = *GEAR.get_unchecked(*p2.offset(off) as usize) as i64;
    let g3 = *GEAR.get_unchecked(*p3.offset(off) as usize) as i64;
    _mm256_set_epi64x(g3, g2, g1, g0)
}

#[inline(always)]
unsafe fn gear4_from_u32_byte(w0: u32, w1: u32, w2: u32, w3: u32, shift: u32) -> __m256i {
    let g0 = *GEAR.get_unchecked(((w0 >> shift) & 0xff) as usize) as i64;
    let g1 = *GEAR.get_unchecked(((w1 >> shift) & 0xff) as usize) as i64;
    let g2 = *GEAR.get_unchecked(((w2 >> shift) & 0xff) as usize) as i64;
    let g3 = *GEAR.get_unchecked(((w3 >> shift) & 0xff) as usize) as i64;
    _mm256_set_epi64x(g3, g2, g1, g0)
}

/// Scan one uniform-mask AVX2 tile `[tile_start .. tile_start + 4 * stride)`.
///
/// # Safety
/// - Caller must ensure CPU supports `avx2`.
/// - `tile_start >= hash_start + 63` (so `tile_start >= 63`).
/// - `tile_start + LANES * stride <= data.len()`.
/// - `stride % 4 == 0` and `stride >= 4`.
#[target_feature(enable = "avx2")]
unsafe fn scan_tile_avx2(
    data: &[u8],
    tile_start: usize,
    stride: usize,
    mask: u64,
) -> Option<usize> {
    let base = data.as_ptr().add(tile_start);
    let p0 = base;
    let p1 = base.add(stride);
    let p2 = base.add(stride * 2);
    let p3 = base.add(stride * 3);

    // 63-byte parallel SIMD warmup over offsets -63..-1 relative to each lane start.
    let mut h = _mm256_setzero_si256();
    let mut w: isize = -63;
    while w < 0 {
        let g = load_gear4(p0, p1, p2, p3, w);
        h = _mm256_add_epi64(_mm256_slli_epi64(h, 1), g);
        w += 1;
    }

    let mask_v = _mm256_set1_epi64x(mask as i64);
    let zero_v = _mm256_setzero_si256();

    let mut hit_step = [usize::MAX; LANES];
    let mut best_lane = LANES;

    let mut step = 0usize;
    while step < stride {
        let w0 = (p0.add(step) as *const u32).read_unaligned().to_le();
        let w1 = (p1.add(step) as *const u32).read_unaligned().to_le();
        let w2 = (p2.add(step) as *const u32).read_unaligned().to_le();
        let w3 = (p3.add(step) as *const u32).read_unaligned().to_le();

        let g0 = gear4_from_u32_byte(w0, w1, w2, w3, 0);
        h = _mm256_add_epi64(_mm256_slli_epi64(h, 1), g0);
        let eq0 = _mm256_cmpeq_epi64(_mm256_and_si256(h, mask_v), zero_v);

        let g1 = gear4_from_u32_byte(w0, w1, w2, w3, 8);
        h = _mm256_add_epi64(_mm256_slli_epi64(h, 1), g1);
        let eq1 = _mm256_cmpeq_epi64(_mm256_and_si256(h, mask_v), zero_v);

        let g2 = gear4_from_u32_byte(w0, w1, w2, w3, 16);
        h = _mm256_add_epi64(_mm256_slli_epi64(h, 1), g2);
        let eq2 = _mm256_cmpeq_epi64(_mm256_and_si256(h, mask_v), zero_v);

        let g3 = gear4_from_u32_byte(w0, w1, w2, w3, 24);
        h = _mm256_add_epi64(_mm256_slli_epi64(h, 1), g3);
        let eq3 = _mm256_cmpeq_epi64(_mm256_and_si256(h, mask_v), zero_v);

        let any_eq = _mm256_or_si256(_mm256_or_si256(eq0, eq1), _mm256_or_si256(eq2, eq3));
        if _mm256_testz_si256(any_eq, any_eq) == 0 {
            let m0 = _mm256_movemask_pd(_mm256_castsi256_pd(eq0)) as u32;
            let m1 = _mm256_movemask_pd(_mm256_castsi256_pd(eq1)) as u32;
            let m2 = _mm256_movemask_pd(_mm256_castsi256_pd(eq2)) as u32;
            let m3 = _mm256_movemask_pd(_mm256_castsi256_pd(eq3)) as u32;
            for (r, mut m) in [m0, m1, m2, m3].into_iter().enumerate() {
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

        step += 4;
    }

    if best_lane < LANES {
        Some(tile_start + best_lane * stride + hit_step[best_lane] + 1)
    } else {
        None
    }
}

/// Scan a uniform-mask region `[start..end)` using fixed-stride AVX2 tiles.
#[target_feature(enable = "avx2")]
unsafe fn scan_region_avx2(
    data: &[u8],
    mut pos: usize,
    end: usize,
    mask: u64,
    max_stride: usize,
) -> std::result::Result<usize, usize> {
    while end.saturating_sub(pos) >= LANES * MIN_STRIDE {
        let rem = end - pos;
        let stride = ((rem / LANES) & !3).min(max_stride);
        if stride < MIN_STRIDE {
            break;
        }
        if let Some(cut) = scan_tile_avx2(data, pos, stride, mask) {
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

/// Find the next chunk length using exact tiled 4-lane AVX2 scanning.
///
/// # Safety
/// Caller must verify `std::is_x86_feature_detected!("avx2")`.
#[target_feature(enable = "avx2")]
pub unsafe fn find_cut_avx2(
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
        match scan_region_avx2(data, pos, normal_cut_idx, mask_s, 2048) {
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

    // Phase 2 SIMD: [pos, limit) with loose mask_l (bounded 512-byte/lane tile = 2 KiB)
    if pos < limit {
        let p2_start = pos;
        match scan_region_avx2(data, pos, limit, mask_l, 512) {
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
