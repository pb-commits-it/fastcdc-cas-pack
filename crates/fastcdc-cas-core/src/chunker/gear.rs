//! Deterministic 256-entry 64-bit Gear hash table and sparse upper-bit masks.
//!
//! `GEAR[b]` is constructed as `GEAR_LO[b & 0x0f].wrapping_add(GEAR_HI[b >> 4])`
//! from two independent 16-entry full-entropy SplitMix64 tables. This keeps all
//! 256 entries distinct and uniformly distributed across all 64 bits while
//! allowing AVX-512 to evaluate 8 parallel table lookups entirely in ZMM
//! registers via `vpermt2q` with zero memory gathers.

/// Low-nibble (`b & 0x0f`) 16-entry 64-bit Gear sub-table.
pub static GEAR_LO: [u64; 16] = generate_subtable(0x5349_4d44_4643_4443);

/// High-nibble (`b >> 4`) 16-entry 64-bit Gear sub-table.
pub static GEAR_HI: [u64; 16] = generate_subtable(0x9e37_79b9_7f4a_7c15 ^ 0x4745_4152_4849_3634);

/// Deterministic 256-entry 64-bit Gear rolling-hash lookup table.
///
/// Satisfies `GEAR[b] == GEAR_LO[b & 0x0f].wrapping_add(GEAR_HI[b >> 4])` for all `b`.
pub static GEAR: [u64; 256] = generate_gear_table();

const fn splitmix64(mut state: u64) -> (u64, u64) {
    state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    (state, if z == 0 { 0xa5a5_5a5a_f0f0_0f0f } else { z })
}

const fn generate_subtable(seed: u64) -> [u64; 16] {
    let mut out = [0u64; 16];
    let mut state = seed;
    let mut i = 0usize;
    while i < 16 {
        let (next_state, val) = splitmix64(state);
        state = next_state;
        out[i] = val;
        i += 1;
    }
    out
}

const fn generate_gear_table() -> [u64; 256] {
    let lo = generate_subtable(0x5349_4d44_4643_4443);
    let hi = generate_subtable(0x9e37_79b9_7f4a_7c15 ^ 0x4745_4152_4849_3634);
    let mut table = [0u64; 256];
    let mut b = 0usize;
    while b < 256 {
        table[b] = lo[b & 0x0f].wrapping_add(hi[b >> 4]);
        b += 1;
    }
    table
}

/// Compute `round(log2(avg_size))` as an integer bit count.
#[inline]
pub const fn avg_bits(avg_size: usize) -> u32 {
    if avg_size <= 1 {
        return 0;
    }
    let floor_log2 = (usize::BITS - 1) - avg_size.leading_zeros();
    let lo = 1u128 << floor_log2;
    let hi = lo << 1;
    let a = avg_size as u128;
    if a * a >= lo * hi {
        floor_log2 + 1
    } else {
        floor_log2
    }
}

/// Construct a sparse 64-bit Gear mask with `bits` 1-bits distributed across
/// upper bit positions `[16..64)`.
///
/// Spreading mask bits across the upper 48 bits ensures each cut decision
/// depends on a wide ~48-64 byte rolling window rather than only the most
/// recent `bits` bytes (FastCDC 2020).
#[inline]
pub const fn mask_for_bits(bits: u32) -> u64 {
    let n = if bits > 48 { 48 } else { bits };
    if n == 0 {
        return 0;
    }
    let mut mask = 0u64;
    let mut k = 0u32;
    while k < n {
        let bit_pos = 16 + ((k * 48) / n);
        mask |= 1u64 << bit_pos;
        k += 1;
    }
    mask
}

/// Compute normalized center size for 2-threshold FastCDC.
///
/// For `nc > 0`, Phase 2 has expected run length `avg_size / 2^nc`, so placing
/// `normal_size = avg_size - (avg_size >> nc)` (clamped into `[min_size, max_size]`)
/// centers the empirical mean chunk length closely around `avg_size`.
#[inline]
pub const fn compute_normal_size(
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    nc: u32,
) -> usize {
    let raw = if nc == 0 {
        avg_size
    } else {
        avg_size.saturating_sub(avg_size >> nc)
    };
    if raw < min_size {
        min_size
    } else if raw > max_size {
        max_size
    } else {
        raw
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gear_table_all_nonzero_distinct_and_decomposable() {
        for (i, &val) in GEAR.iter().enumerate() {
            assert_ne!(val, 0);
            assert_eq!(val, GEAR_LO[i & 0x0f].wrapping_add(GEAR_HI[i >> 4]));
            for &other in GEAR.iter().skip(i + 1) {
                assert_ne!(val, other);
            }
        }
    }

    #[test]
    fn sparse_masks_have_exact_bit_count_in_upper_bits() {
        for bits in 1..=32 {
            let m = mask_for_bits(bits);
            assert_eq!(m.count_ones(), bits, "bits={bits}");
            assert_eq!(m & 0xffff, 0, "low 16 bits must be zero for bits={bits}");
        }
    }
}
