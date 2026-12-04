//! Small helpers shared by the sub-schemes ("Utilities" in `SHRINCS.md`).

pub use crate::params::ceildiv;

/// `x >> n` on mathematical integers: zero once `n` reaches the width of `x`.
///
/// Rust's `>>` on `u64` is undefined for shifts of 64 or more (it panics in debug builds and wraps
/// the shift amount in release builds). The specification shifts 64-bit node indexes by up to 255
/// positions, so every such shift in this crate goes through this helper.
pub fn shr64(x: u64, n: usize) -> u64 {
    if n >= 64 {
        0
    } else {
        x >> n
    }
}

/// Decomposes the bytes `x` into `out_len` groups of `b` bits, each parsed as an integer in
/// `[0, 2**b)`. If `x` is shorter than `out_len * b` bits, the missing trailing bits are zero.
///
/// This follows `base_2b` of the reference line by line (including its two documented divergences
/// from FIPS-205 Algorithm 4). The reference works on unbounded integers; this port supports
/// `b <= 32`, which covers every call in the scheme (`b` is 4 for both WOTS variants and 13 for
/// FORS).
pub fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    assert!(b <= 32, "base_2b: group width above 32 bits is not supported by this port");

    let mut baseb = vec![0u32; out_len]; // output array
    let mut j = 0usize; // counts the bytes read from the input x
    let mut bits = 0usize; // counts the bits accumulated
    let mut total: u64 = 0; // accumulator, collects bits from x

    for out in baseb.iter_mut() {
        let refills = ceildiv(b.saturating_sub(bits), 8);
        for _ in 0..refills {
            let byte = if j < x.len() { x[j] } else { 0 };
            total = (total << 8) + byte as u64;
            j += 1;
            bits += 8;
        }

        bits -= b;
        *out = (total >> bits) as u32;
        total %= 1u64 << bits; // keep only the bits not yet consumed
    }

    baseb
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_2b_nibbles() {
        assert_eq!(base_2b(&[0xab, 0x22], 4, 4), vec![0xa, 0xb, 0x2, 0x2]);
    }

    #[test]
    fn base_2b_zero_fills_short_input() {
        assert_eq!(base_2b(&[0xff], 4, 4), vec![0xf, 0xf, 0, 0]);
        assert_eq!(base_2b(&[], 13, 2), vec![0, 0]);
    }

    #[test]
    fn shr64_saturates_to_zero() {
        assert_eq!(shr64(u64::MAX, 63), 1);
        assert_eq!(shr64(u64::MAX, 64), 0);
        assert_eq!(shr64(u64::MAX, 254), 0);
    }
}
