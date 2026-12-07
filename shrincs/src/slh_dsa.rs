//! SLH-DSA with the non-standard SHRINCS parameter set: the stateless component
//! ("SLH-DSA" in `SHRINCS.md`).
//!
//! The algorithms are FIPS-205 `slh_sign` / `slh_verify` with `n = 16`, `h = 45`, `d = 5`,
//! `h' = 9`, `a = 13`, `k = 10`, `lg_w = 4` and SHA-256. This parameter set is NOT one of the
//! twelve standardized in FIPS-205 (it trades the 2^64 signature budget for 2^40 to shrink the
//! signature from 7856 to 5776 bytes), so an off-the-shelf SLH-DSA library with fixed parameter
//! sets cannot be dropped in.

use crate::fors::{fors_pubkey_from_sig, fors_sign};
use crate::hash::{h_msg_sl, prf_msg_sl, Node, PkSeed};
use crate::params::*;
use crate::xmss::{hypertree_sign, hypertree_verify};
use crate::Error;

/// `0x00 || len(ctx) || ctx || message`: the FIPS-205 "pure" message encoding.
///
/// `ctx` must be at most 255 bytes; callers check that.
pub(crate) fn contextualize(ctx: &[u8], message_parts: &[&[u8]]) -> Vec<u8> {
    debug_assert!(ctx.len() <= SHRINCS_CTX_MAX_SIZE);
    let total: usize = message_parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(2 + ctx.len() + total);
    out.push(0);
    out.push(ctx.len() as u8);
    out.extend_from_slice(ctx);
    for part in message_parts {
        out.extend_from_slice(part);
    }
    out
}

/// Derives the FORS message digest, the bottom-layer XMSS tree index (36 bits) and the FORS
/// keypair index within that tree (9 bits) from the message, via `H_msg_sl`.
pub fn slh_dsa_digest_message(
    r: &Node,
    pk_seed: &[u8; 16],
    sl_root: &Node,
    message: &[u8],
) -> ([u8; FORS_DIGEST_SIZE], u64, u32) {
    let digest = h_msg_sl(r, pk_seed, sl_root, message);

    let mut fors_digest = [0u8; FORS_DIGEST_SIZE];
    fors_digest.copy_from_slice(&digest[..FORS_DIGEST_SIZE]);

    let tree_index_digest = &digest[FORS_DIGEST_SIZE..FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE];
    let leaf_index_digest = &digest[FORS_DIGEST_SIZE + SPHX_DIGEST_TREE_INDEX_SIZE..SPHX_DIGEST_PREFIX_SIZE];

    let tree_index = be_uint(tree_index_digest) % (1u64 << SPHX_TREE_INDEX_BITS);
    let leaf_index = (be_uint(leaf_index_digest) % (1u64 << SPHX_XMSS_HEIGHT)) as u32;
    (fors_digest, tree_index, leaf_index)
}

/// Parses up to 8 bytes as a big-endian unsigned integer.
fn be_uint(bytes: &[u8]) -> u64 {
    debug_assert!(bytes.len() <= 8);
    bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

/// Signs `message` under context `ctx`. Returns `R || FORS signature || hypertree signature`
/// (`SPHX_SIGNATURE_SIZE` bytes).
///
/// With `opt_rand = None` the randomizer is derived from `pk_seed` (the deterministic variant);
/// with 16 fresh random bytes it is the hedged variant.
///
/// A context longer than 255 bytes is refused with [`Error::ContextTooLong`].
pub fn slh_dsa_sign(
    message_parts: &[&[u8]],
    ctx: &[u8],
    sk_seed: &[u8; 16],
    sk_prf: &[u8; 16],
    pk_seed: &PkSeed,
    sl_root: &Node,
    opt_rand: Option<&[u8; 16]>,
) -> Result<Vec<u8>, Error> {
    if ctx.len() > SHRINCS_CTX_MAX_SIZE {
        return Err(Error::ContextTooLong);
    }
    let contextualized_msg = contextualize(ctx, message_parts);

    let opt_rand = opt_rand.unwrap_or(pk_seed.as_bytes()); // deterministic mode

    let r = prf_msg_sl(sk_prf, opt_rand, &contextualized_msg);
    let (fors_digest, tree_index, leaf_index) =
        slh_dsa_digest_message(&r, pk_seed.as_bytes(), sl_root, &contextualized_msg);

    let fors_signature = fors_sign(&fors_digest, sk_seed, pk_seed, 0, tree_index, leaf_index);
    let fors_pubkey = fors_pubkey_from_sig(&fors_signature, &fors_digest, pk_seed, 0, tree_index, leaf_index);
    let hypertree_signature = hypertree_sign(&fors_pubkey, sk_seed, pk_seed, tree_index, leaf_index);

    let mut sig = Vec::with_capacity(SPHX_SIGNATURE_SIZE);
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&fors_signature);
    sig.extend_from_slice(&hypertree_signature);
    Ok(sig)
}

/// Verifies an SLH-DSA signature on `message` under context `ctx` against `sl_root`.
///
/// Any signature length other than `SPHX_SIGNATURE_SIZE` is rejected, and so is a context longer
/// than 255 bytes.
pub fn slh_dsa_verify(message_parts: &[&[u8]], signature: &[u8], ctx: &[u8], pk_seed: &PkSeed, sl_root: &Node) -> bool {
    if signature.len() != SPHX_SIGNATURE_SIZE || ctx.len() > SHRINCS_CTX_MAX_SIZE {
        return false;
    }
    let contextualized_msg = contextualize(ctx, message_parts);

    let mut r = [0u8; N];
    r.copy_from_slice(&signature[..N]);
    let fors_signature = &signature[N..N + FORS_SIGNATURE_SIZE];
    let hypertree_signature = &signature[N + FORS_SIGNATURE_SIZE..];

    let (fors_digest, tree_index, leaf_index) =
        slh_dsa_digest_message(&r, pk_seed.as_bytes(), sl_root, &contextualized_msg);

    let fors_pubkey = fors_pubkey_from_sig(fors_signature, &fors_digest, pk_seed, 0, tree_index, leaf_index);
    hypertree_verify(&fors_pubkey, hypertree_signature, pk_seed, tree_index, leaf_index, sl_root)
}
