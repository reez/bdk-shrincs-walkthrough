//! FXMSS ("flexible XMSS"): the stateful component ("FXMSS" in `SHRINCS.md`).
//!
//! An FXMSS tree is a single Merkle tree whose leaves are WOTS+C one-time public keys. Its root
//! always sits at height `FXMSS_HEIGHT` (255); a node's depth is `255 - height`. The signer picks
//! the tree shape at key generation:
//!
//! * unbalanced (UXMSS): a left-leaning spine. Every right child (index 1) is a leaf, and so is
//!   the left node at the bottom of the spine. `depth + 1` leaves; signatures start at 548 bytes
//!   and grow by 16 or 17 bytes with each leaf used.
//! * balanced (BXMSS): `2**depth` leaves, all at depth `depth`; constant signature size.
//!
//! The verifier does not know or care about the shape: it only follows the authentication path.

use crate::address::FxmssTree;
use crate::hash::{h, Node, PkSeed};
use crate::params::*;
use crate::util::shr64;
use crate::wots_c::{wots_c_pubkey_from_sig, wots_c_pubkey_gen, wots_c_sign};
use crate::Error;

/// Recursively computes the FXMSS node at `node_index`/`node_height` for a tree of the given
/// shape and depth.
///
/// The cost is one WOTS+C key generation per leaf below the node: `2**depth` leaves for the root
/// of a balanced tree. Callers must not pass a balanced depth they cannot afford.
pub fn fxmss_node(
    sk_seed: &[u8; 16],
    node_index: u64,
    node_height: u8,
    pk_seed: &PkSeed,
    tree_balanced: bool,
    tree_depth: u8,
) -> Node {
    let node_depth = FXMSS_HEIGHT - node_height;

    // Leaves are at the bottom layer or right children on the unbalanced spine.
    if node_depth == tree_depth || (!tree_balanced && node_index == 1) {
        return wots_c_pubkey_gen(sk_seed, pk_seed, node_height, node_index, tree_balanced, tree_depth);
    }

    // Recursively derive the left/right child nodes.
    let lchild_index = node_index << 1;
    let child_height = node_height - 1;
    let lchild = fxmss_node(sk_seed, lchild_index, child_height, pk_seed, tree_balanced, tree_depth);
    let rchild = fxmss_node(sk_seed, lchild_index + 1, child_height, pk_seed, tree_balanced, tree_depth);

    // Compute and return the parent node.
    h(pk_seed, &FxmssTree { node_height, node_index }, &lchild, &rchild)
}

/// Produces an FXMSS signature: a WOTS+C signature at the given leaf followed by the Merkle
/// authentication path (one 16-byte sibling per level between the leaf and the root).
///
/// Panics if the leaf position is not a leaf of the given tree structure (a caller bug; the
/// reference asserts the same).
pub fn fxmss_sign(
    message_digest: &[u8; 32],
    sk_seed: &[u8; 16],
    leaf_index: u64,
    leaf_height: u8,
    pk_seed: &PkSeed,
    tree_balanced: bool,
    tree_depth: u8,
) -> Result<Vec<u8>, Error> {
    let leaf_depth = FXMSS_HEIGHT - leaf_height;

    // Validate the leaf is positioned correctly for the specified tree structure.
    if tree_balanced {
        assert!(leaf_depth == tree_depth);
    } else {
        assert!(leaf_index == 1 || leaf_depth == tree_depth);
    }

    let mut sig = wots_c_sign(message_digest, sk_seed, pk_seed, leaf_height, leaf_index, tree_balanced, tree_depth)?;

    // Append the Merkle authentication path.
    for level in 0..leaf_depth {
        let sibling_index = shr64(leaf_index, level as usize) ^ 1;
        let sibling_height = leaf_height + level;
        let sibling = fxmss_node(sk_seed, sibling_index, sibling_height, pk_seed, tree_balanced, tree_depth);
        sig.extend_from_slice(&sibling);
    }
    Ok(sig)
}

/// Recovers an FXMSS root from a signature on a 32-byte message digest, given the position of the
/// WOTS+C leaf. Returns `None` if the WOTS+C counter is invalid.
///
/// The reference asserts two preconditions that its caller (`shrincs_verify`) has already
/// checked: the authentication path length matches the leaf depth, and the leaf index fits the
/// leaf depth. This port returns `None` instead of panicking if either is violated.
pub fn fxmss_pubkey_from_sig(
    leaf_index: u64,
    leaf_height: u8,
    signature: &[u8],
    message_digest: &[u8; 32],
    pk_seed: &PkSeed,
) -> Option<Node> {
    if signature.len() < 2 + WOTS_C_CHAINS_SIZE {
        return None;
    }
    let (wots_sig, xmss_auth) = signature.split_at(2 + WOTS_C_CHAINS_SIZE);
    let leaf_depth = (FXMSS_HEIGHT - leaf_height) as usize;

    // Ensure the XMSS path size matches leaf_depth.
    if xmss_auth.len() != leaf_depth * N {
        return None;
    }
    // At the index width or deeper, every input index fits and the bound would overflow.
    if leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (1u64 << leaf_depth) {
        return None;
    }

    let mut node = wots_c_pubkey_from_sig(wots_sig, message_digest, pk_seed, leaf_height, leaf_index)?;

    for level in 0..leaf_depth {
        let ancestor_index = shr64(leaf_index, level);
        let parent = FxmssTree { node_height: leaf_height + level as u8 + 1, node_index: ancestor_index >> 1 };
        let mut sibling = [0u8; N];
        sibling.copy_from_slice(&xmss_auth[level * N..(level + 1) * N]);

        node = if ancestor_index & 1 == 0 {
            h(pk_seed, &parent, &node, &sibling)
        } else {
            h(pk_seed, &parent, &sibling, &node)
        };
    }
    Some(node)
}
