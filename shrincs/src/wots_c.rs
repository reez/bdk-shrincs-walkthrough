//! WOTS+C: the Winternitz one-time signature without checksum chains. Used only on the stateful
//! path ("WOTS+C" in `SHRINCS.md`).
//!
//! Instead of a checksum, the signer grinds a 16-bit counter until the message maps to a set of
//! chain indexes whose sum is exactly `WOTS_C_CONSTANT_SUM`. The counter is the first two bytes of
//! the signature, and the verifier rejects any counter that does not produce that sum.
//!
//! A WOTS+C key must sign AT MOST ONE message. Signing two different messages with the same leaf
//! lets an observer forge. Nothing in this module prevents that; see "On Managing State" in the
//! specification.

use crate::address::{WotsCGrind, WotsCHash, WotsCPk, WotsCPrf};
use crate::hash::{f, h_grind, prf, t_sf, Node, PkSeed};
use crate::params::*;
use crate::util::base_2b;
use crate::Error;

/// The last index of a WOTS+C hash chain (`2**WOTS_C_CHAIN_BITS - 1`).
const CHAIN_END: u32 = (1 << WOTS_C_CHAIN_BITS) - 1;

/// Iterates a WOTS+C hash chain from index `start` to `stop`, returning the node at `stop`.
pub fn wots_c_chain_iter(
    mut node: Node,
    start: u32,
    stop: u32,
    pk_seed: &PkSeed,
    node_height: u8,
    node_index: u64,
    chain_index: u32,
) -> Node {
    assert!(start <= stop && stop <= CHAIN_END);
    for j in start..stop {
        let adrs = WotsCHash { node_height, node_index, chain_index, hash_index: j };
        node = f(pk_seed, &adrs, &node);
    }
    node
}

/// Maps a digest and counter to a candidate index set, returned only if its sum is the constant.
fn candidate_indexes(
    pk_seed: &PkSeed,
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
    counter: u16,
) -> Option<[u32; WOTS_C_CHAIN_COUNT]> {
    let adrs = WotsCGrind { node_height, node_index };
    let hashed = h_grind(pk_seed, &adrs, message_digest, counter);
    let digits = base_2b(&hashed, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT);
    if digits.iter().sum::<u32>() as usize != WOTS_C_CONSTANT_SUM {
        return None;
    }
    let mut indexes = [0u32; WOTS_C_CHAIN_COUNT];
    indexes.copy_from_slice(&digits);
    Some(indexes)
}

/// Grinds up to `2**16` counters until one maps `message_digest` to a constant-sum index set, and
/// returns the lowest such counter with its index set.
///
/// Fails with [`Error::WotsCGrindExhausted`] if no counter works; the specification puts the
/// probability of that below 2^-1450.
pub fn wots_c_grind_to_constant_sum(
    pk_seed: &PkSeed,
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
) -> Result<(u16, [u32; WOTS_C_CHAIN_COUNT]), Error> {
    for counter in 0..=u16::MAX {
        if let Some(indexes) = candidate_indexes(pk_seed, message_digest, node_height, node_index, counter) {
            return Ok((counter, indexes));
        }
    }
    Err(Error::WotsCGrindExhausted) // practically impossible
}

/// Evaluates a signature's grinding `counter`: returns the constant-sum index set it yields, or
/// `None` if the counter is invalid.
pub fn wots_c_map_digest(
    pk_seed: &PkSeed,
    message_digest: &[u8; 32],
    node_height: u8,
    node_index: u64,
    counter: u16,
) -> Option<[u32; WOTS_C_CHAIN_COUNT]> {
    candidate_indexes(pk_seed, message_digest, node_height, node_index, counter)
}

/// Computes the 16-byte WOTS+C public key of the leaf at `node_height`/`node_index`.
///
/// The tree structure (`tree_balanced`, `tree_depth`) is mixed into the secret derivation.
pub fn wots_c_pubkey_gen(
    sk_seed: &[u8; 16],
    pk_seed: &PkSeed,
    node_height: u8,
    node_index: u64,
    tree_balanced: bool,
    tree_depth: u8,
) -> Node {
    let mut wots_pk = [0u8; WOTS_C_CHAINS_SIZE];
    for i in 0..WOTS_C_CHAIN_COUNT {
        let chain_index = i as u32;
        let adrs = WotsCPrf { node_height, node_index, tree_balanced, tree_depth, chain_index };
        let sk = prf(pk_seed, sk_seed, &adrs);
        let tip = wots_c_chain_iter(sk, 0, CHAIN_END, pk_seed, node_height, node_index, chain_index);
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    t_sf(pk_seed, &WotsCPk { node_height, node_index }, &wots_pk)
}

/// Produces a `2 + WOTS_C_CHAINS_SIZE`-byte WOTS+C signature on a 32-byte message digest.
pub fn wots_c_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; 16],
    pk_seed: &PkSeed,
    node_height: u8,
    node_index: u64,
    tree_balanced: bool,
    tree_depth: u8,
) -> Result<Vec<u8>, Error> {
    let (counter, indexes) = wots_c_grind_to_constant_sum(pk_seed, message_digest, node_height, node_index)?;

    let mut signature = Vec::with_capacity(2 + WOTS_C_CHAINS_SIZE);
    signature.extend_from_slice(&counter.to_be_bytes());
    for (i, &index) in indexes.iter().enumerate() {
        let chain_index = i as u32;
        let adrs = WotsCPrf { node_height, node_index, tree_balanced, tree_depth, chain_index };
        let sk = prf(pk_seed, sk_seed, &adrs);
        let node = wots_c_chain_iter(sk, 0, index, pk_seed, node_height, node_index, chain_index);
        signature.extend_from_slice(&node);
    }
    Ok(signature)
}

/// Recovers a WOTS+C public key from a signature on a 32-byte message digest, or `None` if the
/// signature's counter does not satisfy the constant-sum requirement.
///
/// `signature` must be exactly `2 + WOTS_C_CHAINS_SIZE` bytes; any other length yields `None`.
pub fn wots_c_pubkey_from_sig(
    signature: &[u8],
    message_digest: &[u8; 32],
    pk_seed: &PkSeed,
    node_height: u8,
    node_index: u64,
) -> Option<Node> {
    if signature.len() != 2 + WOTS_C_CHAINS_SIZE {
        return None;
    }
    let counter = u16::from_be_bytes([signature[0], signature[1]]);
    // Reject if the counter does not satisfy the constant-sum requirement.
    let indexes = wots_c_map_digest(pk_seed, message_digest, node_height, node_index, counter)?;

    let mut wots_pk = [0u8; WOTS_C_CHAINS_SIZE];
    for (i, &index) in indexes.iter().enumerate() {
        let mut node = [0u8; N];
        node.copy_from_slice(&signature[2 + i * N..2 + (i + 1) * N]);
        let tip = wots_c_chain_iter(node, index, CHAIN_END, pk_seed, node_height, node_index, i as u32);
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    Some(t_sf(pk_seed, &WotsCPk { node_height, node_index }, &wots_pk))
}
