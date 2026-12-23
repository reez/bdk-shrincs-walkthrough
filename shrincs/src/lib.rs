//! # shrincs (DEMOWARE)
//!
//! **This crate is a throwaway prototype. It is NOT constant-time, NOT audited, does NOT protect
//! or erase secret key material, and must NEVER be used for real funds.**
//!
//! It is a direct, clarity-first Rust port of the draft SHRINCS hash-based signature scheme, taken
//! function by function from the Python reference implementation (`impl/shrincs.py`) of the
//! `SHRINCS/shrincs-bip` repository at commit `bb0ed46019c936b6e8cecf79eb11321330a3daac`
//! (2026-12-08). The specification is a draft and is expected to change; this port tracks that one
//! commit by default. `Encoding::Bip363` opts into the shorter serialized leaf indexes of
//! SHRINCS/bips at 19e39029f7 for the Hashstone experiment.
//!
//! ## What SHRINCS is, in one paragraph
//!
//! A SHRINCS key is a 48-byte public key `pk_seed || sl_root || sf_root`. One secret key can sign
//! in two ways, and a verifier accepts either:
//!
//! * the **stateful** path (FXMSS, a Merkle tree of WOTS+C one-time keys): 548 to 4619 bytes. Each
//!   signature consumes one one-time leaf, selected by a *state counter*. Signing two different
//!   messages with the same counter breaks the key, so the counter must never repeat.
//! * the **stateless** path (SLH-DSA with a non-standard parameter set): always 5777 bytes, needs
//!   no state, and is what a signer must use whenever its state is missing or uncertain.
//!
//! ## Layout
//!
//! Function names follow the specification (`shrincs_keygen`, `shrincs_sign`, `shrincs_verify`,
//! `fxmss_sign`, `wots_c_pubkey_from_sig`, ...) so the Rust can be read side by side with
//! `SHRINCS.md`.
//!
//! * [`shrincs_keygen`], [`shrincs_sign`], [`shrincs_verify`], [`shrincs_sf_leaf_select`]: the
//!   top-level algorithms. Like the reference, [`shrincs_sign`] takes the state counter as an
//!   argument and does NOTHING to stop a caller from reusing it.
//! * [`params`], [`address`], [`hash`], [`wots_tw`], [`wots_c`], [`xmss`], [`fxmss`], [`fors`],
//!   [`slh_dsa`]: the building blocks.
//!
//! ## Deliberate differences from the reference
//!
//! * A context longer than 255 bytes makes signing return [`Error::ContextTooLong`] and
//!   verification return `false` (the reference raises a Python `OverflowError`).
//! * [`fxmss::fxmss_pubkey_from_sig`] returns `None` where the reference would trip an `assert`
//!   on a malformed length (the top-level verifier checks lengths first in both).
//! * The SHA-256 state after `pk_seed || zeros(48)` is cached, as the specification suggests.
//! * The 2^61-byte message length cap is not checked (unreachable in practice).

pub mod address;
pub mod fors;
pub mod fxmss;
pub mod hash;
pub mod params;
pub mod slh_dsa;
pub mod util;
pub mod wots_c;
pub mod wots_tw;
pub mod xmss;

use hash::{h_msg_sf, prf_msg_sf, Node, PkSeed};
use params::*;

/// Errors of the SHRINCS algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The FXMSS structure names an unknown shape, or a balanced depth above `BXMSS_MAX_DEPTH`.
    InvalidFxmssStructure,
    /// No WOTS+C counter yielded the required sum (probability below 2^-1450).
    WotsCGrindExhausted,
    /// The context is longer than 255 bytes (not an error value of the reference, which raises).
    ContextTooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidFxmssStructure => write!(f, "invalid FXMSS tree structure"),
            Error::WotsCGrindExhausted => write!(f, "WOTS+C grinding exhausted"),
            Error::ContextTooLong => write!(f, "context longer than 255 bytes"),
        }
    }
}

impl std::error::Error for Error {}

/// A validated FXMSS tree structure: the shape and depth of the stateful tree.
///
/// Encoded in the secret key as two bytes, `shape || depth`. It is NOT part of the public key and
/// a verifier never learns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeStructure {
    balanced: bool,
    depth: u8,
}

impl TreeStructure {
    /// An unbalanced (UXMSS) tree: `depth + 1` one-time leaves, signatures grow with use.
    pub fn unbalanced(depth: u8) -> Self {
        TreeStructure { balanced: false, depth }
    }

    /// A balanced (BXMSS) tree: `2**depth` one-time leaves, constant signature size.
    /// Fails for depths above `BXMSS_MAX_DEPTH`.
    pub fn balanced(depth: u8) -> Result<Self, Error> {
        if depth > BXMSS_MAX_DEPTH {
            return Err(Error::InvalidFxmssStructure);
        }
        Ok(TreeStructure { balanced: true, depth })
    }

    /// Parses and validates the two-byte encoding `shape || depth`.
    pub fn from_bytes(sf_structure: [u8; 2]) -> Result<Self, Error> {
        match sf_structure {
            [FXMSS_SHAPE_UNBALANCED, depth] => Ok(Self::unbalanced(depth)),
            [FXMSS_SHAPE_BALANCED, depth] => Self::balanced(depth),
            _ => Err(Error::InvalidFxmssStructure),
        }
    }

    /// The two-byte encoding `shape || depth`.
    pub fn to_bytes(self) -> [u8; 2] {
        let shape = if self.balanced { FXMSS_SHAPE_BALANCED } else { FXMSS_SHAPE_UNBALANCED };
        [shape, self.depth]
    }

    /// True for a balanced (BXMSS) tree.
    pub fn is_balanced(self) -> bool {
        self.balanced
    }

    /// The depth of the tree (distance from the root to the deepest leaf).
    pub fn depth(self) -> u8 {
        self.depth
    }

    /// The number of stateful signatures this structure can ever produce: the number of state
    /// counter values for which [`shrincs_sf_leaf_select`] returns a leaf.
    ///
    /// Zero for a depth-zero tree, `depth + 1` for UXMSS and `2**depth` for BXMSS.
    pub fn stateful_capacity(self) -> u128 {
        match (self.depth, self.balanced) {
            (0, _) => 0,
            (depth, false) => depth as u128 + 1,
            (depth, true) => 1u128 << depth,
        }
    }
}

/// The position of a WOTS+C leaf in the FXMSS tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafPosition {
    /// Left-to-right index of the leaf within its layer.
    pub index: u64,
    /// Height of the leaf; its depth below the root is `FXMSS_HEIGHT - height`.
    pub height: u8,
}

impl LeafPosition {
    /// The depth of the leaf below the root (the number of authentication path nodes).
    pub fn depth(self) -> u8 {
        FXMSS_HEIGHT - self.height
    }
}

/// Only the serialized leaf index changes. Hash inputs still encode it in eight bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Original,
    Bip363,
}

impl Encoding {
    fn index_bits(self) -> usize {
        match self {
            Self::Original => FXMSS_INDEX_BITS,
            Self::Bip363 => 32,
        }
    }

    fn index_bytes(self, depth: u8) -> usize {
        ceildiv((depth as usize).min(self.index_bits()), 8)
    }

    /// Length before any Bitcoin sighash byte.
    pub fn stateful_size(self, depth: u8) -> usize {
        1 + N + self.index_bytes(depth) + 2 + WOTS_C_CHAINS_SIZE + N * depth as usize
    }

    pub fn signature_size(self, structure: TreeStructure, state_ctr: Option<u64>) -> usize {
        match shrincs_sf_leaf_select(structure, state_ctr) {
            Some(leaf) => self.stateful_size(leaf.depth()),
            None => SHRINCS_SL_SIGNATURE_SIZE,
        }
    }
}

/// The byte length of a stateful SHRINCS signature made with a leaf at `leaf_depth`:
/// indicator (1) + randomizer (16) + leaf index (1 to 8) + counter (2) + 32 chains (512) +
/// authentication path (16 per level).
pub fn stateful_signature_size(leaf_depth: u8) -> usize {
    Encoding::Original.stateful_size(leaf_depth)
}

/// The byte length of the signature [`shrincs_sign`] will produce for a key with this structure
/// at this state counter: `SHRINCS_SL_SIGNATURE_SIZE` (5777) whenever the stateless path is taken.
///
/// This is the number a wallet's fee estimator needs, and it depends on signer state, not only on
/// the public key or the output script.
pub fn signature_size(structure: TreeStructure, state_ctr: Option<u64>) -> usize {
    Encoding::Original.signature_size(structure, state_ctr)
}

/// What a signature's indicator byte and length say about how it was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureKind {
    /// A stateless (SLH-DSA) signature.
    Stateless,
    /// A stateful (FXMSS) signature made with the one-time leaf at this position. The position is
    /// visible to anyone who sees the signature.
    Stateful(LeafPosition),
}

/// Classifies a signature by its indicator byte and checks its length, without verifying it.
/// Returns `None` if the bytes cannot be a well-formed SHRINCS signature.
pub fn signature_kind(signature: &[u8]) -> Option<SignatureKind> {
    signature_kind_encoded(signature, Encoding::Original)
}

/// Check the exact size and leaf index for this encoding, without verifying the signature.
pub fn signature_kind_encoded(signature: &[u8], encoding: Encoding) -> Option<SignatureKind> {
    let (&indicator, _) = signature.split_first()?;
    if indicator == FXMSS_HEIGHT {
        return (signature.len() == SHRINCS_SL_SIGNATURE_SIZE).then_some(SignatureKind::Stateless);
    }
    let leaf_depth = FXMSS_HEIGHT - indicator;
    if signature.len() != encoding.stateful_size(leaf_depth) {
        return None;
    }
    let leaf_index_size = encoding.index_bytes(leaf_depth);
    let index = be_uint(&signature[1 + N..1 + N + leaf_index_size]);
    if (leaf_depth as usize) < encoding.index_bits() && index >= (1u64 << leaf_depth) {
        return None;
    }
    Some(SignatureKind::Stateful(LeafPosition { index, height: indicator }))
}

/// Parses up to 8 bytes as a big-endian unsigned integer.
fn be_uint(bytes: &[u8]) -> u64 {
    debug_assert!(bytes.len() <= 8);
    bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

fn array16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    out
}

/// The SHRINCS key generation function.
///
/// Computes the 82-byte secret key and the 48-byte public key from a 48-byte seed
/// (`sk_seed || sk_prf || pk_seed`, which must come from a CSPRNG) and the two-byte stateful tree
/// structure (`shape || depth`).
///
/// Cost: the top XMSS tree of the stateless hypertree (512 WOTS-TW keys) plus one WOTS+C key per
/// leaf of the stateful tree. A balanced tree of depth `d` needs `2**d` WOTS+C keys, so do not
/// pass an untrusted or unaffordable depth.
pub fn shrincs_keygen(
    seed: &[u8; SHRINCS_SEED_SIZE],
    sf_structure: [u8; 2],
) -> Result<([u8; SHRINCS_SECRET_KEY_SIZE], [u8; SHRINCS_PUBLIC_KEY_SIZE]), Error> {
    let structure = TreeStructure::from_bytes(sf_structure)?;

    let sk_seed = array16(&seed[0..16]);
    let sk_prf = array16(&seed[16..32]);
    let pk_seed_bytes = array16(&seed[32..48]);
    let pk_seed = PkSeed::new(pk_seed_bytes);

    let sl_root = xmss::xmss_node(&sk_seed, 0, SPHX_XMSS_HEIGHT as u32, &pk_seed, (SPHX_LAYER_COUNT - 1) as u8, 0);
    let sf_root = fxmss::fxmss_node(&sk_seed, 0, FXMSS_HEIGHT, &pk_seed, structure.is_balanced(), structure.depth());

    // shrincs_seckey = sk_seed + sk_prf + pk_seed + sl_root + sf_structure + sf_root
    let mut seckey = [0u8; SHRINCS_SECRET_KEY_SIZE];
    seckey[0..16].copy_from_slice(&sk_seed);
    seckey[16..32].copy_from_slice(&sk_prf);
    seckey[32..48].copy_from_slice(&pk_seed_bytes);
    seckey[48..64].copy_from_slice(&sl_root);
    seckey[64..66].copy_from_slice(&sf_structure);
    seckey[66..82].copy_from_slice(&sf_root);

    // shrincs_pubkey = pk_seed + sl_root + sf_root
    let pubkey = shrincs_pubkey_from_seckey(&seckey);
    Ok((seckey, pubkey))
}

/// Extracts the public key (`pk_seed || sl_root || sf_root`) from a serialized secret key.
pub fn shrincs_pubkey_from_seckey(shrincs_seckey: &[u8; SHRINCS_SECRET_KEY_SIZE]) -> [u8; SHRINCS_PUBLIC_KEY_SIZE] {
    let mut pubkey = [0u8; SHRINCS_PUBLIC_KEY_SIZE];
    pubkey[0..32].copy_from_slice(&shrincs_seckey[32..64]);
    pubkey[32..48].copy_from_slice(&shrincs_seckey[66..82]);
    pubkey
}

/// The stateful-path leaf-selection function: the position of the WOTS+C leaf that the state
/// counter `state_ctr` selects in a tree of the given structure.
///
/// Returns `None` if `state_ctr` is `None`, if the tree has depth zero, or if the counter is at or
/// beyond the number of leaves. `None` means "sign on the stateless path".
pub fn shrincs_sf_leaf_select(structure: TreeStructure, state_ctr: Option<u64>) -> Option<LeafPosition> {
    let state_ctr = state_ctr?;
    let tree_depth = structure.depth();

    // A depth-zero tree holds no usable WOTS+C leaf.
    if tree_depth == 0 {
        return None;
    }

    if !structure.is_balanced() {
        if state_ctr == tree_depth as u64 {
            // The last counter uses the left leaf at the bottom of the spine.
            return Some(LeafPosition { index: 0, height: FXMSS_HEIGHT - tree_depth });
        } else if state_ctr < tree_depth as u64 {
            // Counter c uses the right-hand leaf at depth c + 1.
            return Some(LeafPosition { index: 1, height: FXMSS_HEIGHT - 1 - state_ctr as u8 });
        }
    } else {
        // At the index width, every counter selects a leaf and the leaf count would overflow.
        if tree_depth as usize >= FXMSS_INDEX_BITS || state_ctr < (1u64 << tree_depth) {
            return Some(LeafPosition { index: state_ctr, height: FXMSS_HEIGHT - tree_depth });
        }
    }

    // The counter is out of range for this tree.
    None
}

/// The SHRINCS signing function.
///
/// Signs `message` under context `ctx` with the serialized secret key. If `state_ctr` selects a
/// usable one-time leaf the signature is stateful (548 to 4619 bytes); otherwise (`None`, depth
/// zero, or counter past the end of the tree) it is stateless (5777 bytes). `opt_rand` hedges the
/// stateless path and is ignored on the stateful path.
///
/// # Security
///
/// **This function performs no state management.** Signing two different `(message, ctx)` pairs
/// with the same key and the same `state_ctr` lets anyone who sees both signatures forge. The
/// caller must durably advance the counter BEFORE calling this function; see "On
/// Managing State" in the specification. Pass `None` whenever the state is missing or uncertain.
pub fn shrincs_sign(
    message: &[u8],
    ctx: &[u8],
    shrincs_seckey: &[u8; SHRINCS_SECRET_KEY_SIZE],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8; 16]>,
) -> Result<Vec<u8>, Error> {
    shrincs_sign_encoded(message, ctx, shrincs_seckey, state_ctr, opt_rand, Encoding::Original)
}

/// As `shrincs_sign`, with an explicit leaf index encoding. The same counter safety rules apply.
pub fn shrincs_sign_encoded(
    message: &[u8],
    ctx: &[u8],
    shrincs_seckey: &[u8; SHRINCS_SECRET_KEY_SIZE],
    state_ctr: Option<u64>,
    opt_rand: Option<&[u8; 16]>,
    encoding: Encoding,
) -> Result<Vec<u8>, Error> {
    let sk_seed = array16(&shrincs_seckey[0..16]);
    let sk_prf = array16(&shrincs_seckey[16..32]);
    let pk_seed_bytes = array16(&shrincs_seckey[32..48]);
    let sl_root: Node = array16(&shrincs_seckey[48..64]);
    let sf_structure = [shrincs_seckey[64], shrincs_seckey[65]];
    let sf_root: Node = array16(&shrincs_seckey[66..82]);

    let structure = TreeStructure::from_bytes(sf_structure)?;
    if structure.is_balanced() && structure.depth() as usize > encoding.index_bits() {
        return Err(Error::InvalidFxmssStructure);
    }
    if ctx.len() > SHRINCS_CTX_MAX_SIZE {
        return Err(Error::ContextTooLong);
    }
    let pk_seed = PkSeed::new(pk_seed_bytes);

    let Some(leaf) = shrincs_sf_leaf_select(structure, state_ctr) else {
        // Stateless signing path. Prepending sf_root binds the signature to the stateful keypair.
        let slh_signature =
            slh_dsa::slh_dsa_sign(&[&sf_root, message], ctx, &sk_seed, &sk_prf, &pk_seed, &sl_root, opt_rand)?;
        let mut signature = Vec::with_capacity(SHRINCS_SL_SIGNATURE_SIZE);
        signature.push(FXMSS_HEIGHT);
        signature.extend_from_slice(&slh_signature);
        return Ok(signature);
    };

    // Stateful signing path. Including sl_root binds the signature to the stateless keypair, and
    // the context is framed in the same manner as on the stateless path.
    let bound_message = slh_dsa::contextualize(ctx, &[&sl_root, message]);

    let r = prf_msg_sf(&sk_prf, &pk_seed_bytes, leaf.height, leaf.index, &bound_message);
    let message_digest = h_msg_sf(&r, &pk_seed_bytes, &sf_root, leaf.height, leaf.index, &bound_message);
    let fxmss_signature = fxmss::fxmss_sign(
        &message_digest,
        &sk_seed,
        leaf.index,
        leaf.height,
        &pk_seed,
        structure.is_balanced(),
        structure.depth(),
    )?;

    let leaf_index_size = encoding.index_bytes(leaf.depth());
    let leaf_index_bytes = &leaf.index.to_be_bytes()[8 - leaf_index_size..];

    let mut signature = Vec::with_capacity(1 + N + leaf_index_size + fxmss_signature.len());
    signature.push(leaf.height);
    signature.extend_from_slice(&r);
    signature.extend_from_slice(leaf_index_bytes);
    signature.extend_from_slice(&fxmss_signature);
    Ok(signature)
}

/// The SHRINCS verification function.
///
/// Returns true iff `signature` is a valid stateful or stateless SHRINCS signature on `message`
/// under `shrincs_pubkey` and `ctx`. The first signature byte is the indicator: 255 selects the
/// stateless path, any smaller value `b` is the height of the WOTS+C leaf of a stateful signature
/// (depth `255 - b`), which also fixes the exact accepted length.
pub fn shrincs_verify(message: &[u8], signature: &[u8], ctx: &[u8], shrincs_pubkey: &[u8]) -> bool {
    shrincs_verify_encoded(message, signature, ctx, shrincs_pubkey, Encoding::Original)
}

/// Verify only the requested encoding. Never retry under a different set of rules.
pub fn shrincs_verify_encoded(
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
    shrincs_pubkey: &[u8],
    encoding: Encoding,
) -> bool {
    if shrincs_pubkey.len() != SHRINCS_PUBLIC_KEY_SIZE {
        return false;
    }
    if ctx.len() > SHRINCS_CTX_MAX_SIZE {
        return false;
    }

    let pk_seed_bytes = array16(&shrincs_pubkey[0..16]);
    let sl_root: Node = array16(&shrincs_pubkey[16..32]);
    let sf_root: Node = array16(&shrincs_pubkey[32..48]);
    let pk_seed = PkSeed::new(pk_seed_bytes);

    let leaf = match signature_kind_encoded(signature, encoding) {
        None => return false,
        Some(SignatureKind::Stateless) => {
            return slh_dsa::slh_dsa_verify(&[&sf_root, message], &signature[1..], ctx, &pk_seed, &sl_root);
        }
        Some(SignatureKind::Stateful(leaf)) => leaf,
    };
    let r = array16(&signature[1..17]);
    let fxmss_signature = &signature[17 + encoding.index_bytes(leaf.depth())..];

    // Stateful signatures must be bound to the stateless keypair and context in the same manner
    // as the stateless component.
    let bound_message = slh_dsa::contextualize(ctx, &[&sl_root, message]);

    let message_digest = h_msg_sf(&r, &pk_seed_bytes, &sf_root, leaf.height, leaf.index, &bound_message);
    match fxmss::fxmss_pubkey_from_sig(leaf.index, leaf.height, fxmss_signature, &message_digest, &pk_seed) {
        Some(root) => root == sf_root,
        None => false,
    }
}
