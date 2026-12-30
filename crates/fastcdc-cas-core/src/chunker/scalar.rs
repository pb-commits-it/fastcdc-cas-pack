//! Reference scalar normalized 2-threshold Gear-hash FastCDC oracle.

use super::gear::GEAR;

/// Find the next chunk length in `data` using the reference scalar Gear scanner.
///
/// Exact semantics (shared bit-for-bit by AVX2 and AVX-512 backends):
/// - Empty `data` returns `0`.
/// - `data.len() <= min_size` returns `data.len()`.
/// - Otherwise starts at byte index `hash_start = min_size - 1` with `h = 0` and
///   scans `i` in `hash_start..limit` where `limit = data.len().min(max_size)`.
///   - `h = (h << 1).wrapping_add(GEAR[data[i]])`
///   - Uses `mask_s` while `i < normal_cut_idx` (`normal_size - 1`) and `mask_l`
///     while `i >= normal_cut_idx`.
///   - If `(h & mask) == 0`, returns chunk length `i + 1`.
/// - If no cut triggers before `limit`, returns `limit`.
#[inline]
pub fn find_cut_scalar(
    data: &[u8],
    min_size: usize,
    normal_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
) -> usize {
    let len = data.len();
    if min_size == 0 || len <= min_size {
        return len;
    }

    let limit = len.min(max_size);
    let hash_start = min_size - 1;
    let normal_cut_idx = normal_size.saturating_sub(1).min(limit);

    let mut h: u64 = 0;
    let mut i = hash_start;

    // Phase 1: strict mask over [hash_start, normal_cut_idx)
    while i < normal_cut_idx {
        // SAFETY: i < normal_cut_idx <= limit <= data.len()
        let b = unsafe { *data.get_unchecked(i) };
        h = (h << 1).wrapping_add(GEAR[b as usize]);
        if (h & mask_s) == 0 {
            return i + 1;
        }
        i += 1;
    }

    // Phase 2: loose mask over [i, limit)
    while i < limit {
        // SAFETY: i < limit <= data.len()
        let b = unsafe { *data.get_unchecked(i) };
        h = (h << 1).wrapping_add(GEAR[b as usize]);
        if (h & mask_l) == 0 {
            return i + 1;
        }
        i += 1;
    }

    limit
}

/// Helper used by SIMD backends to execute the scalar prefix `< hash_start + 63`
/// or any trailing scalar remainder, returning `Ok(cut_len)` on a cut or
/// `Err((next_i, h))` if no cut occurred in `[start..end)`.
#[inline]
pub(crate) fn scan_scalar_range(
    data: &[u8],
    mut i: usize,
    end: usize,
    normal_cut_idx: usize,
    mask_s: u64,
    mask_l: u64,
    mut h: u64,
) -> std::result::Result<usize, (usize, u64)> {
    let p1_end = end.min(normal_cut_idx);
    while i < p1_end {
        // SAFETY: caller guarantees end <= data.len()
        let b = unsafe { *data.get_unchecked(i) };
        h = (h << 1).wrapping_add(GEAR[b as usize]);
        if (h & mask_s) == 0 {
            return Ok(i + 1);
        }
        i += 1;
    }
    while i < end {
        // SAFETY: caller guarantees end <= data.len()
        let b = unsafe { *data.get_unchecked(i) };
        h = (h << 1).wrapping_add(GEAR[b as usize]);
        if (h & mask_l) == 0 {
            return Ok(i + 1);
        }
        i += 1;
    }
    Err((i, h))
}
