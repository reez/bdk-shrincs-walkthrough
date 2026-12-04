//! FORS (Forest Of Random Subsets): the few-time signature at the bottom of the stateless path
//! ("FORS" in `SHRINCS.md`, identical to FIPS-205 FORS with `k = 10`, `a = 13`).
//!
//! Node indexes count across the whole forest: node `l` of tree `t` at height `h` has index
//! `t * 2**(SPHX_FORS_HEIGHT - h) + l`.

use crate::address::{ForsPrf, ForsRoots, ForsTree};
use crate::hash::{f, h, prf, t_k, Node, PkSeed};
use crate::params::*;
use crate::util::base_2b;

/// Generates the secret 16-byte preimage of the FORS leaf at forest-wide index `node_index`.
pub fn fors_sk_gen(
    sk_seed: &[u8; 16],
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
    node_index: u32,
) -> Node {
    prf(pk_seed, sk_seed, &ForsPrf { layer, tree_address, keypair_index, tree_index: node_index })
}

/// Recursively computes the FORS node at forest-wide `node_index` and `node_height`.
pub fn fors_node(
    sk_seed: &[u8; 16],
    node_index: u32,
    node_height: u32,
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Node {
    if node_height == 0 {
        let preimage = fors_sk_gen(sk_seed, pk_seed, layer, tree_address, keypair_index, node_index);
        let leaf = ForsTree { layer, tree_address, keypair_index, tree_height: 0, tree_index: node_index };
        return f(pk_seed, &leaf, &preimage);
    }

    let lchild_index = node_index << 1;
    let child_height = node_height - 1;
    let lchild = fors_node(sk_seed, lchild_index, child_height, pk_seed, layer, tree_address, keypair_index);
    let rchild = fors_node(sk_seed, lchild_index + 1, child_height, pk_seed, layer, tree_address, keypair_index);

    let parent = ForsTree { layer, tree_address, keypair_index, tree_height: node_height, tree_index: node_index };
    h(pk_seed, &parent, &lchild, &rchild)
}

/// Produces a `FORS_SIGNATURE_SIZE`-byte FORS signature on a `FORS_DIGEST_SIZE`-byte digest: for
/// each of the `SPHX_FORS_COUNT` trees, the selected secret preimage and its authentication path.
pub fn fors_sign(
    message_digest: &[u8; FORS_DIGEST_SIZE],
    sk_seed: &[u8; 16],
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Vec<u8> {
    let mut sig = Vec::with_capacity(FORS_SIGNATURE_SIZE);
    let index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT);
    for (i, &index) in index_set.iter().enumerate() {
        let tree_index = (i as u32) * (1 << SPHX_FORS_HEIGHT) + index;
        let preimage = fors_sk_gen(sk_seed, pk_seed, layer, tree_address, keypair_index, tree_index);
        sig.extend_from_slice(&preimage);
        for j in 0..SPHX_FORS_HEIGHT {
            let sibling_index = (tree_index >> j) ^ 1;
            let sibling = fors_node(sk_seed, sibling_index, j as u32, pk_seed, layer, tree_address, keypair_index);
            sig.extend_from_slice(&sibling);
        }
    }
    sig
}

/// Recovers a FORS public key from a signature on a `FORS_DIGEST_SIZE`-byte digest.
///
/// `signature` must be exactly `FORS_SIGNATURE_SIZE` bytes.
pub fn fors_pubkey_from_sig(
    signature: &[u8],
    message_digest: &[u8; FORS_DIGEST_SIZE],
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
    keypair_index: u32,
) -> Node {
    assert_eq!(signature.len(), FORS_SIGNATURE_SIZE);
    let index_set = base_2b(message_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT);

    let mut roots = [0u8; SPHX_FORS_COUNT * N];
    for (i, &index) in index_set.iter().enumerate() {
        let signature_offset = i * N * (SPHX_FORS_HEIGHT + 1);
        let mut preimage = [0u8; N];
        preimage.copy_from_slice(&signature[signature_offset..signature_offset + N]);
        let tree_index = (i as u32) * (1 << SPHX_FORS_HEIGHT) + index;

        let leaf = ForsTree { layer, tree_address, keypair_index, tree_height: 0, tree_index };
        let mut node = f(pk_seed, &leaf, &preimage);
        for j in 0..SPHX_FORS_HEIGHT {
            let parent = ForsTree {
                layer,
                tree_address,
                keypair_index,
                tree_height: j as u32 + 1,
                tree_index: tree_index >> (j + 1),
            };

            let sibling_offset = signature_offset + N * (j + 1);
            let mut sibling = [0u8; N];
            sibling.copy_from_slice(&signature[sibling_offset..sibling_offset + N]);

            node = if (tree_index >> j) % 2 == 1 {
                h(pk_seed, &parent, &sibling, &node)
            } else {
                h(pk_seed, &parent, &node, &sibling)
            };
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    t_k(pk_seed, &ForsRoots { layer, tree_address, keypair_index }, &roots)
}
