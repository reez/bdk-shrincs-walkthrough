//! Balanced XMSS and the SLH-DSA hypertree. Used only on the stateless path
//! ("XMSS (stateless)" and "Hypertree Signing" in `SHRINCS.md`).
//!
//! An XMSS tree here is a perfectly balanced Merkle tree of height `SPHX_XMSS_HEIGHT` whose leaves
//! are WOTS-TW public keys. The hypertree is `SPHX_LAYER_COUNT` layers of such trees, each leaf
//! certifying the root of a tree one layer down.
//!
//! Everything is recomputed from the seed on every call (no caching), exactly like the reference.

use crate::address::XmssTree;
use crate::hash::{h, Node, PkSeed};
use crate::params::*;
use crate::wots_tw::{wots_tw_pubkey_from_sig, wots_tw_pubkey_gen, wots_tw_sign};

/// Recursively computes the XMSS node at `node_index`/`node_height` in the tree at
/// `layer`/`tree_address`. Height 0 is a WOTS-TW public key.
pub fn xmss_node(
    sk_seed: &[u8; 16],
    node_index: u32,
    node_height: u32,
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
) -> Node {
    if node_height == 0 {
        // Bottom layer: the WOTS-TW public key hash.
        return wots_tw_pubkey_gen(sk_seed, pk_seed, layer, tree_address, node_index);
    }

    // Recursively derive the left/right child nodes.
    let lchild_index = node_index << 1;
    let child_height = node_height - 1;
    let lchild = xmss_node(sk_seed, lchild_index, child_height, pk_seed, layer, tree_address);
    let rchild = xmss_node(sk_seed, lchild_index + 1, child_height, pk_seed, layer, tree_address);

    // The address carries the coordinates of the node being computed (the parent).
    let parent = XmssTree { layer, tree_address, tree_height: node_height, tree_index: node_index };
    h(pk_seed, &parent, &lchild, &rchild)
}

/// Produces a `SPHX_XMSS_SIGNATURE_SIZE`-byte XMSS signature: a WOTS-TW signature at leaf
/// `keypair_index` followed by the Merkle authentication path.
pub fn xmss_sign(
    message: &Node,
    sk_seed: &[u8; 16],
    keypair_index: u32,
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
) -> Vec<u8> {
    // Sign the message with WOTS-TW.
    let mut sig = wots_tw_sign(message, sk_seed, pk_seed, layer, tree_address, keypair_index);

    // Append the Merkle authentication path.
    for j in 0..SPHX_XMSS_HEIGHT {
        let sibling_index = (keypair_index >> j) ^ 1;
        let sibling = xmss_node(sk_seed, sibling_index, j as u32, pk_seed, layer, tree_address);
        sig.extend_from_slice(&sibling);
    }
    sig
}

/// Recovers an XMSS root from a signature on a 16-byte message at leaf `keypair_index`.
///
/// `signature` must be exactly `SPHX_XMSS_SIGNATURE_SIZE` bytes.
pub fn xmss_pubkey_from_sig(
    keypair_index: u32,
    signature: &[u8],
    message: &Node,
    pk_seed: &PkSeed,
    layer: u8,
    tree_address: u64,
) -> Node {
    assert_eq!(signature.len(), SPHX_XMSS_SIGNATURE_SIZE);
    let wots_sig = &signature[..WOTS_TW_CHAINS_SIZE];
    let xmss_auth = &signature[WOTS_TW_CHAINS_SIZE..];

    let mut node = wots_tw_pubkey_from_sig(wots_sig, message, pk_seed, layer, tree_address, keypair_index);

    for k in 0..SPHX_XMSS_HEIGHT {
        let parent = XmssTree { layer, tree_address, tree_height: k as u32 + 1, tree_index: keypair_index >> (k + 1) };
        let mut sibling = [0u8; N];
        sibling.copy_from_slice(&xmss_auth[k * N..(k + 1) * N]);
        node = if (keypair_index >> k) % 2 == 1 {
            h(pk_seed, &parent, &sibling, &node)
        } else {
            h(pk_seed, &parent, &node, &sibling)
        };
    }
    node
}

/// Signs a 16-byte message through the hypertree: one XMSS signature per layer, bottom layer
/// first. Each layer signs the root of the layer below.
pub fn hypertree_sign(
    message: &Node,
    sk_seed: &[u8; 16],
    pk_seed: &PkSeed,
    mut tree_index: u64,
    mut leaf_index: u32,
) -> Vec<u8> {
    let mut message = *message;
    let mut sig = Vec::with_capacity(HYPERTREE_SIGNATURE_SIZE);
    for j in 0..SPHX_LAYER_COUNT {
        let layer = j as u8;
        let layer_sig = xmss_sign(&message, sk_seed, leaf_index, pk_seed, layer, tree_index);
        message = xmss_pubkey_from_sig(leaf_index, &layer_sig, &message, pk_seed, layer, tree_index);
        leaf_index = (tree_index % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
        sig.extend_from_slice(&layer_sig);
    }
    sig
}

/// Recovers the hypertree root from a signature and compares it against `sl_root`.
///
/// `signature` must be exactly `HYPERTREE_SIGNATURE_SIZE` bytes.
pub fn hypertree_verify(
    message: &Node,
    signature: &[u8],
    pk_seed: &PkSeed,
    mut tree_index: u64,
    mut leaf_index: u32,
    sl_root: &Node,
) -> bool {
    assert_eq!(signature.len(), HYPERTREE_SIGNATURE_SIZE);
    let mut message = *message;
    for j in 0..SPHX_LAYER_COUNT {
        let layer_sig = &signature[j * SPHX_XMSS_SIGNATURE_SIZE..(j + 1) * SPHX_XMSS_SIGNATURE_SIZE];
        message = xmss_pubkey_from_sig(leaf_index, layer_sig, &message, pk_seed, j as u8, tree_index);
        leaf_index = (tree_index % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree_index >>= SPHX_XMSS_HEIGHT;
    }
    message == *sl_root
}
