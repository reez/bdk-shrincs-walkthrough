//! Parameters and derived constants.
//!
//! Mirrors the "Parameters" and "Derived Constants" sections of `SHRINCS.md` and the top of
//! `impl/shrincs.py` at the pinned shrincs-bip commit. Every derived constant is computed from the
//! parameters with the formula given in the specification, and then checked at compile time
//! against the literal value printed in the specification's tables.

/// `ceildiv(a, b)`: divide rounding the quotient up.
pub const fn ceildiv(a: usize, b: usize) -> usize {
    a.div_ceil(b)
}

/// `x.bit_length()`: the least `k` such that `x < 2**k`.
const fn bit_length(x: usize) -> usize {
    (usize::BITS - x.leading_zeros()) as usize
}

/// Byte length of every tweakable hash output and PRF output (FIPS-205 `n`).
pub const N: usize = 16;

// ---------------------------------------------------------------------------------- parameters

/// The number of bits encoded by each WOTS+C chain.
pub const WOTS_C_CHAIN_BITS: usize = 4;
/// The number of bits encoded by each WOTS-TW chain (FIPS-205 `lg_w`).
pub const WOTS_TW_CHAIN_BITS: usize = 4;
/// The number of XMSS layers in the SLH-DSA hypertree (FIPS-205 `d`).
pub const SPHX_LAYER_COUNT: usize = 5;
/// The height of each XMSS layer within the SLH-DSA hypertree (FIPS-205 `h'`).
pub const SPHX_XMSS_HEIGHT: usize = 9;
/// The height of each FORS tree (FIPS-205 `a`).
pub const SPHX_FORS_HEIGHT: usize = 13;
/// The number of FORS trees (FIPS-205 `k`).
pub const SPHX_FORS_COUNT: usize = 10;
/// The maximum FXMSS leaf depth, also used as the fixed root height.
pub const FXMSS_HEIGHT: u8 = 255;
/// The maximum FXMSS leaf depth for balanced trees.
pub const BXMSS_MAX_DEPTH: u8 = 64;
/// The maximum width in bits of the FXMSS node index.
pub const FXMSS_INDEX_BITS: usize = 64;

// --------------------------------------------------------------------------- stateless constants

/// The number of Winternitz message chains per WOTS-TW key (FIPS-205 `len1`).
pub const WOTS_TW_CHAIN_COUNT1: usize = ceildiv(128, WOTS_TW_CHAIN_BITS);
/// The maximum possible sum of WOTS-TW chain indexes.
pub const WOTS_TW_CHECKSUM_MAX: usize = WOTS_TW_CHAIN_COUNT1 * ((1 << WOTS_TW_CHAIN_BITS) - 1);
/// The number of Winternitz checksum chains per WOTS-TW key (FIPS-205 `len2`).
pub const WOTS_TW_CHAIN_COUNT2: usize = ceildiv(bit_length(WOTS_TW_CHECKSUM_MAX), WOTS_TW_CHAIN_BITS);
/// The overall number of Winternitz chains per WOTS-TW key (FIPS-205 `len`).
pub const WOTS_TW_CHAIN_COUNT: usize = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2;
/// The byte size of a full set of concatenated WOTS-TW chain hashes.
pub const WOTS_TW_CHAINS_SIZE: usize = WOTS_TW_CHAIN_COUNT * N;
/// The byte size of a serialized (stateless) XMSS signature.
pub const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + N * SPHX_XMSS_HEIGHT;
/// The byte size of a hypertree signature.
pub const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE;
/// The byte size of a FORS message digest.
pub const FORS_DIGEST_SIZE: usize = ceildiv(SPHX_FORS_COUNT * SPHX_FORS_HEIGHT, 8);
/// The byte size of a FORS signature.
pub const FORS_SIGNATURE_SIZE: usize = N * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1);
/// The number of bits needed to represent the index of a bottom-layer XMSS tree.
pub const SPHX_TREE_INDEX_BITS: usize = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1);
/// The byte size of the tree index field extracted from the message digest.
pub const SPHX_DIGEST_TREE_INDEX_SIZE: usize = ceildiv(SPHX_TREE_INDEX_BITS, 8);
/// The byte size of the leaf index field extracted from the message digest.
pub const SPHX_DIGEST_LEAF_INDEX_SIZE: usize = ceildiv(SPHX_XMSS_HEIGHT, 8);
/// The byte size of the prefix consumed from the message digest (FIPS-205 `m`).
pub const SPHX_DIGEST_PREFIX_SIZE: usize = FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE + SPHX_DIGEST_LEAF_INDEX_SIZE;
/// The byte size of an SLH-DSA signature under this non-standard parameter set.
pub const SPHX_SIGNATURE_SIZE: usize = N + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE;
/// The byte size of a stateless SHRINCS signature (indicator byte + SLH-DSA signature).
pub const SHRINCS_SL_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE;

// ---------------------------------------------------------------------------- stateful constants

/// The number of WOTS+C chains.
pub const WOTS_C_CHAIN_COUNT: usize = ceildiv(128, WOTS_C_CHAIN_BITS);
/// The byte size of a full set of concatenated WOTS+C chain hashes.
pub const WOTS_C_CHAINS_SIZE: usize = WOTS_C_CHAIN_COUNT * N;
/// The sum every valid WOTS+C index set must have.
pub const WOTS_C_CONSTANT_SUM: usize = ceildiv(
    (WOTS_C_CHAIN_COUNT - 1) * ((1 << WOTS_C_CHAIN_BITS) - 1) + (1 << WOTS_C_CHAIN_BITS)
        - (1 << (WOTS_C_CHAIN_BITS * WOTS_C_CHAIN_COUNT - 128)),
    2,
);
/// The minimum byte size of an FXMSS signature (a leaf at depth 1).
pub const FXMSS_SIGNATURE_SIZE_MIN: usize = 2 + WOTS_C_CHAINS_SIZE + N;
/// The maximum byte size of an FXMSS signature (a leaf at depth 255).
pub const FXMSS_SIGNATURE_SIZE_MAX: usize = 2 + WOTS_C_CHAINS_SIZE + N * FXMSS_HEIGHT as usize;
/// The minimum byte size of a stateful SHRINCS signature.
pub const SHRINCS_SF_SIGNATURE_SIZE_MIN: usize = 1 + N + 1 + FXMSS_SIGNATURE_SIZE_MIN;
/// The maximum byte size of a stateful SHRINCS signature.
pub const SHRINCS_SF_SIGNATURE_SIZE_MAX: usize = 1 + N + 8 + FXMSS_SIGNATURE_SIZE_MAX;

/// Byte length of a serialized SHRINCS public key: `pk_seed + sl_root + sf_root`.
pub const SHRINCS_PUBLIC_KEY_SIZE: usize = 3 * N;
/// Byte length of a serialized SHRINCS secret key:
/// `sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root`.
pub const SHRINCS_SECRET_KEY_SIZE: usize = 5 * N + 2;
/// Byte length of the key generation seed: `sk_seed + sk_prf + pk_seed`.
pub const SHRINCS_SEED_SIZE: usize = 3 * N;
/// The longest context string accepted by signing and verification.
pub const SHRINCS_CTX_MAX_SIZE: usize = 255;

// ------------------------------------------------------------------------- FXMSS shape flags

/// Shape flag: unbalanced, left-leaning XMSS tree (UXMSS).
pub const FXMSS_SHAPE_UNBALANCED: u8 = 0;
/// Shape flag: balanced XMSS tree (BXMSS).
pub const FXMSS_SHAPE_BALANCED: u8 = 1;

// ------------------------------------------------------------------------------ ADRS type flags

pub const SL_WOTS_TW_HASH: u8 = 0;
pub const SL_WOTS_TW_PK: u8 = 1;
pub const SL_XMSS_TREE: u8 = 2;
pub const SL_FORS_TREE: u8 = 3;
pub const SL_FORS_ROOTS: u8 = 4;
pub const SL_WOTS_TW_PRF: u8 = 5;
pub const SL_FORS_PRF: u8 = 6;
pub const SF_WOTS_C_HASH: u8 = 16;
pub const SF_WOTS_C_PK: u8 = 17;
pub const SF_FXMSS_TREE: u8 = 18;
pub const SF_WOTS_C_PRF: u8 = 21;
pub const SF_WOTS_C_GRIND: u8 = 22;

// Compile-time checks against the literal values printed in the tables of SHRINCS.md
// ("Derived Constants") at the pinned commit. A parameter change upstream that this port has not
// followed fails the build here instead of silently producing different signatures.
const _: () = {
    assert!(WOTS_TW_CHAIN_COUNT1 == 32);
    assert!(WOTS_TW_CHECKSUM_MAX == 480);
    assert!(WOTS_TW_CHAIN_COUNT2 == 3);
    assert!(WOTS_TW_CHAIN_COUNT == 35);
    assert!(WOTS_TW_CHAINS_SIZE == 560);
    assert!(SPHX_XMSS_SIGNATURE_SIZE == 704);
    assert!(HYPERTREE_SIGNATURE_SIZE == 3520);
    assert!(FORS_DIGEST_SIZE == 17);
    assert!(FORS_SIGNATURE_SIZE == 2240);
    assert!(SPHX_SIGNATURE_SIZE == 5776);
    assert!(SHRINCS_SL_SIGNATURE_SIZE == 5777);
    assert!(SPHX_TREE_INDEX_BITS == 36);
    assert!(SPHX_DIGEST_TREE_INDEX_SIZE == 5);
    assert!(SPHX_DIGEST_LEAF_INDEX_SIZE == 2);
    assert!(SPHX_DIGEST_PREFIX_SIZE == 24);
    assert!(WOTS_C_CHAIN_COUNT == 32);
    assert!(WOTS_C_CHAINS_SIZE == 512);
    assert!(WOTS_C_CONSTANT_SUM == 240);
    assert!(FXMSS_SIGNATURE_SIZE_MIN == 530);
    assert!(FXMSS_SIGNATURE_SIZE_MAX == 4594);
    assert!(SHRINCS_SF_SIGNATURE_SIZE_MIN == 548);
    assert!(SHRINCS_SF_SIGNATURE_SIZE_MAX == 4619);
    assert!(SHRINCS_PUBLIC_KEY_SIZE == 48);
    assert!(SHRINCS_SECRET_KEY_SIZE == 82);
    // The two signature shapes must stay distinguishable by length.
    assert!(SHRINCS_SF_SIGNATURE_SIZE_MAX < SHRINCS_SL_SIGNATURE_SIZE);
    assert!(BXMSS_MAX_DEPTH as usize <= FXMSS_INDEX_BITS);
};
