//! WOTS-TW: the Winternitz one-time signature with a checksum, as standardized in SLH-DSA.
//! Used only on the stateless path ("WOTS-TW" in `SHRINCS.md`).

use crate::address::{WotsTwHash, WotsTwPk, WotsTwPrf};
use crate::hash::{f, prf, t_sl, Node, PkSeed};
use crate::params::*;
use crate::util::base_2b;

/// The last index of a WOTS-TW hash chain (`2**WOTS_TW_CHAIN_BITS - 1`).
const CHAIN_END: u32 = (1 << WOTS_TW_CHAIN_BITS) - 1;

/// Iterates a WOTS-TW hash chain from index `start` to `stop`, returning the node at `stop`.
#[allow(clippy::too_many_arguments)]
pub fn wots_tw_chain_iter(
    mut node: Node,
    start: u32,
    stop: u32,
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    chain_index: u32,
) -> Node {
    assert!(start <= stop && stop <= CHAIN_END);
    for j in start..stop {
        let adrs = WotsTwHash { layer, tree_address, keypair_index, chain_index, hash_index: j };
        node = f(pk_seed, &adrs, &node);
    }
    node
}

/// Converts a 16-byte message into a checksummed array of `WOTS_TW_CHAIN_COUNT` chain indexes.
///
/// The 32 message nibbles come first. The checksum (`WOTS_TW_CHECKSUM_MAX - sum(nibbles)`) follows
/// as `WOTS_TW_CHAIN_COUNT2` base-16 digits, most significant digit first. This is security
/// critical: signer and verifier must agree bit for bit.
pub fn wots_tw_message_to_indexes(message: &Node) -> [u32; WOTS_TW_CHAIN_COUNT] {
    let msg_indexes = base_2b(message, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT1);
    let checksum = WOTS_TW_CHECKSUM_MAX as u32 - msg_indexes.iter().sum::<u32>();

    let mut indexes = [0u32; WOTS_TW_CHAIN_COUNT];
    indexes[..WOTS_TW_CHAIN_COUNT1].copy_from_slice(&msg_indexes);
    for i in 0..WOTS_TW_CHAIN_COUNT2 {
        indexes[WOTS_TW_CHAIN_COUNT - 1 - i] = (checksum >> (WOTS_TW_CHAIN_BITS * i)) % (1 << WOTS_TW_CHAIN_BITS);
    }
    indexes
}

/// Computes the 16-byte WOTS-TW public key of the keypair at `keypair_index` in the XMSS tree at
/// `layer`/`tree_address`.
pub fn wots_tw_pubkey_gen(
    sk_seed: &[u8; 16],
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Node {
    let mut wots_pk = [0u8; WOTS_TW_CHAINS_SIZE];
    for i in 0..WOTS_TW_CHAIN_COUNT {
        let chain_index = i as u32;
        let sk = prf(pk_seed, sk_seed, &WotsTwPrf { layer, tree_address, keypair_index, chain_index });
        let tip = wots_tw_chain_iter(sk, 0, CHAIN_END, pk_seed, layer, tree_address, keypair_index, chain_index);
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    t_sl(pk_seed, &WotsTwPk { layer, tree_address, keypair_index }, &wots_pk)
}

/// Produces a `WOTS_TW_CHAINS_SIZE`-byte WOTS-TW signature on a 16-byte message.
pub fn wots_tw_sign(
    message: &Node,
    sk_seed: &[u8; 16],
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Vec<u8> {
    let indexes = wots_tw_message_to_indexes(message);
    let mut signature = Vec::with_capacity(WOTS_TW_CHAINS_SIZE);
    for (i, &index) in indexes.iter().enumerate() {
        let chain_index = i as u32;
        let sk = prf(pk_seed, sk_seed, &WotsTwPrf { layer, tree_address, keypair_index, chain_index });
        let node = wots_tw_chain_iter(sk, 0, index, pk_seed, layer, tree_address, keypair_index, chain_index);
        signature.extend_from_slice(&node);
    }
    signature
}

/// Recovers a WOTS-TW public key from a signature on a 16-byte message.
///
/// `signature` must be exactly `WOTS_TW_CHAINS_SIZE` bytes (callers slice it out of a
/// length-checked XMSS signature).
pub fn wots_tw_pubkey_from_sig(
    signature: &[u8],
    message: &Node,
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Node {
    assert_eq!(signature.len(), WOTS_TW_CHAINS_SIZE);
    let indexes = wots_tw_message_to_indexes(message);
    let mut wots_pk = [0u8; WOTS_TW_CHAINS_SIZE];
    for (i, &index) in indexes.iter().enumerate() {
        let mut node = [0u8; N];
        node.copy_from_slice(&signature[i * N..(i + 1) * N]);
        let tip = wots_tw_chain_iter(node, index, CHAIN_END, pk_seed, layer, tree_address, keypair_index, i as u32);
        wots_pk[i * N..(i + 1) * N].copy_from_slice(&tip);
    }
    t_sl(pk_seed, &WotsTwPk { layer, tree_address, keypair_index }, &wots_pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The worked example in SHRINCS.md ("WOTS-TW" > "Example"): checksum 260 = 0b1_0000_0100.
    #[test]
    fn spec_checksum_example() {
        let nibbles: [u32; 16] = [10, 11, 2, 2, 3, 12, 15, 8, 1, 2, 8, 2, 2, 10, 9, 13];
        let mut message = [0u8; 16];
        for i in 0..16 {
            let pair = [nibbles[(2 * i) % 16], nibbles[(2 * i + 1) % 16]];
            message[i] = ((pair[0] << 4) | pair[1]) as u8;
        }
        let indexes = wots_tw_message_to_indexes(&message);
        assert_eq!(&indexes[..16], &nibbles);
        assert_eq!(&indexes[16..32], &nibbles);
        assert_eq!(&indexes[32..], &[0b0001, 0b0000, 0b0100]);
    }
}
