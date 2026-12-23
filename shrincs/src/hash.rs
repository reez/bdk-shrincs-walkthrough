//! Hash and pseudorandom functions ("Hash and Pseudorandom Functions" in `SHRINCS.md`).
//!
//! Everything is built from SHA-256. The functions fall into three families:
//!
//! * tweakable hashes ([`t_sl`], [`t_sf`], [`t_k`], [`f`], [`h`], [`h_grind`]), all of the form
//!   `sha256(pk_seed || zeros(48) || ADRS || M)[:16]`;
//! * pseudorandom functions ([`prf`], [`prf_msg_sl`], [`prf_msg_sf`]);
//! * message digest functions ([`h_msg_sl`], [`h_msg_sf`]).
//!
//! NOT constant-time, and secret inputs are copied freely. Demoware only.

// The benchmark swaps in 0.11, but Cargo features cannot turn off the baseline dependency.
#[cfg(feature = "sha2-011")]
use sha2 as _;
#[cfg(not(feature = "sha2-011"))]
use sha2::{Digest, Sha256};
#[cfg(feature = "sha2-011")]
use sha2_new::{Digest, Sha256};

use crate::address::*;
use crate::params::*;

/// A 16-byte hash value: a chain node, a Merkle node, a root or a one-time public key.
pub type Node = [u8; N];

/// The public seed `pk_seed`, together with the SHA-256 state after absorbing the 64-byte block
/// `pk_seed || zeros(48)`.
///
/// Every tweakable hash starts with that same block, so caching the state halves the work
/// (the specification recommends exactly this under "Implementation Notes").
#[derive(Clone)]
pub struct PkSeed {
    bytes: [u8; 16],
    midstate: Sha256,
}

impl PkSeed {
    /// Absorbs `pk_seed || zeros(48)` once.
    pub fn new(bytes: [u8; 16]) -> Self {
        let mut midstate = Sha256::new();
        midstate.update(bytes);
        midstate.update([0u8; 48]);
        PkSeed { bytes, midstate }
    }

    /// The raw 16-byte seed.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// `sha256(pk_seed || zeros(48) || parts...)[:16]`.
    fn tweaked(&self, parts: &[&[u8]]) -> Node {
        let mut hasher = self.midstate.clone();
        for part in parts {
            hasher.update(part);
        }
        truncate(hasher.finalize().into())
    }
}

impl core::fmt::Debug for PkSeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PkSeed({:02x?})", self.bytes)
    }
}

fn truncate(digest: [u8; 32]) -> Node {
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}

/// The `sha256` hash function over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// The `hmac_sha256` keyed hash function, written out as in the specification.
///
/// `key` is at most 64 bytes (the specification never passes a longer one, so the "hash long
/// keys first" rule of RFC 2104 is not implemented). The message is the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    assert!(key.len() <= 64, "hmac_sha256: key longer than one SHA-256 block");
    let mut padded_key = [0u8; 64];
    padded_key[..key.len()].copy_from_slice(key);

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= padded_key[i];
        opad[i] ^= padded_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner: [u8; 32] = inner.finalize().into();

    sha256(&[&opad, &inner])
}

// ----------------------------------------------------------------------- tweakable hash functions

/// `T_sl`: compresses the `WOTS_TW_CHAIN_COUNT` WOTS-TW chain tips into one 16-byte hash.
pub fn t_sl(pk_seed: &PkSeed, adrs: &WotsTwPk, m_l: &[u8]) -> Node {
    debug_assert_eq!(m_l.len(), WOTS_TW_CHAINS_SIZE);
    pk_seed.tweaked(&[&adrs.to_bytes(), m_l])
}

/// `T_sf`: compresses the `WOTS_C_CHAIN_COUNT` WOTS+C chain tips into one 16-byte hash.
pub fn t_sf(pk_seed: &PkSeed, adrs: &WotsCPk, m_l: &[u8]) -> Node {
    debug_assert_eq!(m_l.len(), WOTS_C_CHAINS_SIZE);
    pk_seed.tweaked(&[&adrs.to_bytes(), m_l])
}

/// `T_k`: compresses the `SPHX_FORS_COUNT` FORS tree roots into one 16-byte hash.
pub fn t_k(pk_seed: &PkSeed, adrs: &ForsRoots, m_k: &[u8]) -> Node {
    debug_assert_eq!(m_k.len(), SPHX_FORS_COUNT * N);
    pk_seed.tweaked(&[&adrs.to_bytes(), m_k])
}

/// `F`: hashes a single 16-byte input. Iterates Winternitz chains and hashes FORS leaves.
pub fn f<A: FAddress>(pk_seed: &PkSeed, adrs: &A, m_1: &Node) -> Node {
    pk_seed.tweaked(&[&adrs.to_bytes(), m_1])
}

/// `H`: combines two 16-byte Merkle children (`left`, `right`) into their 16-byte parent.
pub fn h<A: HAddress>(pk_seed: &PkSeed, adrs: &A, left: &Node, right: &Node) -> Node {
    pk_seed.tweaked(&[&adrs.to_bytes(), left, right])
}

/// `H_grind`: hashes a 32-byte digest and a grinding counter to a WOTS+C index-set candidate.
///
/// Only the leading 10 bytes of the address are hashed, followed by the digest, 8 zero bytes and
/// the 2-byte big-endian counter, so that the whole input fits in one SHA-256 compression after
/// the cached `pk_seed` block.
pub fn h_grind(pk_seed: &PkSeed, adrs: &WotsCGrind, digest: &[u8; 32], counter: u16) -> Node {
    pk_seed.tweaked(&[&adrs.to_bytes()[..10], digest, &[0u8; 8], &counter.to_be_bytes()])
}

// ------------------------------------------------------------------------ pseudorandom functions

/// `PRF`: derives a secret 16-byte preimage from `sk_seed`.
pub fn prf<A: PrfAddress>(pk_seed: &PkSeed, sk_seed: &[u8; 16], adrs: &A) -> Node {
    pk_seed.tweaked(&[&adrs.to_bytes(), sk_seed])
}

/// `PRF_msg_sl`: derives the per-message randomizer for the stateless path.
///
/// `opt_rand` is `pk_seed` for deterministic signing, or 16 fresh random bytes for hedged signing.
pub fn prf_msg_sl(sk_prf: &[u8; 16], opt_rand: &[u8; 16], m: &[u8]) -> Node {
    truncate(hmac_sha256(sk_prf, &[opt_rand, m]))
}

/// `PRF_msg_sf`: derives the per-message randomizer for the stateful path.
///
/// The HMAC key is `sk_prf` padded to 64 bytes with `0xFF`, which separates it from the
/// zero-padded key of [`prf_msg_sl`].
pub fn prf_msg_sf(sk_prf: &[u8; 16], pk_seed: &[u8; 16], leaf_height: u8, leaf_index: u64, m: &[u8]) -> Node {
    let mut key = [0xFFu8; 64];
    key[..16].copy_from_slice(sk_prf);
    let leaf = leaf_position_bytes(leaf_height, leaf_index);
    truncate(hmac_sha256(&key, &[pk_seed, &leaf, m]))
}

// ---------------------------------------------------------------------- message digest functions

/// `H_msg_sl`: the 32-byte signing digest of the stateless path.
///
/// `sha256(R || pk_seed || sha256(R || pk_seed || sl_root || M) || zeros(4))`, i.e. the first
/// MGF1-SHA-256 block as in FIPS-205. `pk_seed` is NOT padded here.
pub fn h_msg_sl(r: &Node, pk_seed: &[u8; 16], sl_root: &Node, m: &[u8]) -> [u8; 32] {
    let inner = sha256(&[r, pk_seed, sl_root, m]);
    sha256(&[r, pk_seed, &inner, &[0u8; 4]])
}

/// `H_msg_sf`: the 32-byte signing digest of the stateful path.
///
/// `sha256(R || pk_seed || sha256(R || pk_seed || sf_root || leaf || M) || leaf)` where `leaf` is
/// the 9-byte leaf position. `pk_seed` is NOT padded here.
pub fn h_msg_sf(r: &Node, pk_seed: &[u8; 16], sf_root: &Node, leaf_height: u8, leaf_index: u64, m: &[u8]) -> [u8; 32] {
    let leaf = leaf_position_bytes(leaf_height, leaf_index);
    let inner = sha256(&[r, pk_seed, sf_root, &leaf, m]);
    sha256(&[r, pk_seed, &inner, &leaf])
}

/// One byte of height followed by eight bytes of big-endian index: the prefix of a stateful ADRS.
fn leaf_position_bytes(leaf_height: u8, leaf_index: u64) -> [u8; 9] {
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..].copy_from_slice(&leaf_index.to_be_bytes());
    leaf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // RFC 4231 test case 2 for HMAC-SHA-256, as an independent check of the hand-written HMAC.
    #[test]
    fn hmac_sha256_rfc4231_case_2() {
        let mac = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(hex(&mac), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    // FIPS 180-4 "abc" vector, as a sanity check of the multi-part hashing helper.
    #[test]
    fn sha256_abc() {
        assert_eq!(hex(&sha256(&[b"a", b"bc"])), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    // The cached midstate must give the same result as hashing the padded seed from scratch.
    #[test]
    fn midstate_matches_unoptimized_hash() {
        let seed = [7u8; 16];
        let pk_seed = PkSeed::new(seed);
        let adrs = FxmssTree { node_height: 3, node_index: 9 };
        let (left, right) = ([1u8; 16], [2u8; 16]);
        let expected = sha256(&[&seed, &[0u8; 48], &adrs.to_bytes(), &left, &right]);
        assert_eq!(h(&pk_seed, &adrs, &left, &right), expected[..16]);
    }
}
