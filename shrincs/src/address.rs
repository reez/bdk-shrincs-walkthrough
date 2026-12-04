//! ADRS: the 22-byte addresses that tweak every hash call.
//!
//! Mirrors the "ADRS" section of `SHRINCS.md`. Each address type is its own struct that exposes
//! only its meaningful fields, exactly like the dataclasses of the Python reference. Serializing
//! one produces:
//!
//! ```text
//! height (1) || index (8, big-endian) || type (1) || word1 (4) || word2 (4) || word3 (4)
//! ```
//!
//! On the stateless path `height`/`index` are the hypertree layer and the XMSS tree address; on
//! the stateful path they are the FXMSS node height and node index.
//!
//! Marker traits ([`FAddress`], [`HAddress`], [`PrfAddress`]) restrict each tweakable hash function
//! to the address types the specification allows for it (the `Union[...]` types of the reference).

use crate::params::*;

/// A serializable 22-byte address.
pub trait Address {
    /// Serializes the address to its 22-byte wire form.
    fn to_bytes(&self) -> [u8; 22];
}

/// Addresses accepted by the tweakable hash `F`.
pub trait FAddress: Address {}
/// Addresses accepted by the tweakable hash `H`.
pub trait HAddress: Address {}
/// Addresses accepted by the pseudorandom function `PRF`.
pub trait PrfAddress: Address {}

/// Serializes the common prefix, address type, and three payload words to 22 bytes.
fn pack(height: u8, index: u64, address_type: u8, word1: u32, word2: u32, word3: u32) -> [u8; 22] {
    let mut out = [0u8; 22];
    out[0] = height;
    out[1..9].copy_from_slice(&index.to_be_bytes());
    out[9] = address_type;
    out[10..14].copy_from_slice(&word1.to_be_bytes());
    out[14..18].copy_from_slice(&word2.to_be_bytes());
    out[18..22].copy_from_slice(&word3.to_be_bytes());
    out
}

// --------------------------------------------------------------------------- stateless addresses

/// `SL_WOTS_TW_HASH`: one step of a WOTS-TW hash chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsTwHash {
    pub layer: u8,
    pub tree_address: u64,
    pub keypair_index: u32,
    pub chain_index: u32,
    pub hash_index: u32,
}

impl Address for WotsTwHash {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.layer, self.tree_address, SL_WOTS_TW_HASH, self.keypair_index, self.chain_index, self.hash_index)
    }
}
impl FAddress for WotsTwHash {}

/// `SL_WOTS_TW_PRF`: derivation of a WOTS-TW secret chain preimage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsTwPrf {
    pub layer: u8,
    pub tree_address: u64,
    pub keypair_index: u32,
    pub chain_index: u32,
}

impl Address for WotsTwPrf {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.layer, self.tree_address, SL_WOTS_TW_PRF, self.keypair_index, self.chain_index, 0)
    }
}
impl PrfAddress for WotsTwPrf {}

/// `SL_WOTS_TW_PK`: compression of the WOTS-TW chain tips into a public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsTwPk {
    pub layer: u8,
    pub tree_address: u64,
    pub keypair_index: u32,
}

impl Address for WotsTwPk {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.layer, self.tree_address, SL_WOTS_TW_PK, self.keypair_index, 0, 0)
    }
}

/// `SL_XMSS_TREE`: an inner node of a hypertree XMSS tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmssTree {
    pub layer: u8,
    pub tree_address: u64,
    pub tree_height: u32,
    pub tree_index: u32,
}

impl Address for XmssTree {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.layer, self.tree_address, SL_XMSS_TREE, 0, self.tree_height, self.tree_index)
    }
}
impl HAddress for XmssTree {}

/// `SL_FORS_TREE`: a FORS leaf (height 0, hashed with `F`) or inner node (hashed with `H`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForsTree {
    pub layer: u8,
    pub tree_address: u64,
    pub keypair_index: u32,
    pub tree_height: u32,
    pub tree_index: u32,
}

impl Address for ForsTree {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.layer, self.tree_address, SL_FORS_TREE, self.keypair_index, self.tree_height, self.tree_index)
    }
}
impl FAddress for ForsTree {}
impl HAddress for ForsTree {}

/// `SL_FORS_ROOTS`: compression of the FORS tree roots into a FORS public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForsRoots {
    pub layer: u8,
    pub tree_address: u64,
    pub keypair_index: u32,
}

impl Address for ForsRoots {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.layer, self.tree_address, SL_FORS_ROOTS, self.keypair_index, 0, 0)
    }
}

/// `SL_FORS_PRF`: derivation of a FORS secret leaf preimage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForsPrf {
    pub layer: u8,
    pub tree_address: u64,
    pub keypair_index: u32,
    pub tree_index: u32,
}

impl Address for ForsPrf {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.layer, self.tree_address, SL_FORS_PRF, self.keypair_index, 0, self.tree_index)
    }
}
impl PrfAddress for ForsPrf {}

// ---------------------------------------------------------------------------- stateful addresses

/// `SF_WOTS_C_HASH`: one step of a WOTS+C hash chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsCHash {
    pub node_height: u8,
    pub node_index: u64,
    pub chain_index: u32,
    pub hash_index: u32,
}

impl Address for WotsCHash {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.node_height, self.node_index, SF_WOTS_C_HASH, 0, self.chain_index, self.hash_index)
    }
}
impl FAddress for WotsCHash {}

/// `SF_WOTS_C_PRF`: derivation of a WOTS+C secret chain preimage.
///
/// The first payload word carries the FXMSS tree structure (`balanced << 24 | depth << 16`), so
/// that the same seed yields unrelated one-time keys under different tree structures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsCPrf {
    pub node_height: u8,
    pub node_index: u64,
    pub tree_balanced: bool,
    pub tree_depth: u8,
    pub chain_index: u32,
}

impl Address for WotsCPrf {
    fn to_bytes(&self) -> [u8; 22] {
        let word1 = ((self.tree_balanced as u32) << 24) + ((self.tree_depth as u32) << 16);
        pack(self.node_height, self.node_index, SF_WOTS_C_PRF, word1, self.chain_index, 0)
    }
}
impl PrfAddress for WotsCPrf {}

/// `SF_WOTS_C_PK`: compression of the WOTS+C chain tips into a public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsCPk {
    pub node_height: u8,
    pub node_index: u64,
}

impl Address for WotsCPk {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.node_height, self.node_index, SF_WOTS_C_PK, 0, 0, 0)
    }
}

/// `SF_WOTS_C_GRIND`: grinding of a WOTS+C message digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WotsCGrind {
    pub node_height: u8,
    pub node_index: u64,
}

impl Address for WotsCGrind {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.node_height, self.node_index, SF_WOTS_C_GRIND, 0, 0, 0)
    }
}

/// `SF_FXMSS_TREE`: an inner node of the stateful FXMSS tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FxmssTree {
    pub node_height: u8,
    pub node_index: u64,
}

impl Address for FxmssTree {
    fn to_bytes(&self) -> [u8; 22] {
        pack(self.node_height, self.node_index, SF_FXMSS_TREE, 0, 0, 0)
    }
}
impl HAddress for FxmssTree {}
