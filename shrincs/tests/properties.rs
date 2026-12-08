//! Behavioral tests that do not depend on reference data: round trips, signature sizes, and
//! rejection of tampered inputs. The rejection tests mirror the upstream fuzz tests
//! (`tests/fuzz/test_fuzz.py` in shrincs-bip) with a small deterministic generator.

mod common;

use common::TestRng;
use shrincs::address::{WotsCGrind, WotsCPrf};
use shrincs::hash::{h_grind, h_msg_sf, prf, PkSeed};
use shrincs::params::*;
use shrincs::slh_dsa::{slh_dsa_sign, slh_dsa_verify};
use shrincs::util::base_2b;
use shrincs::wots_c::wots_c_chain_iter;
use shrincs::{
    shrincs_keygen, shrincs_sign, shrincs_verify, signature_kind, signature_size, Error, SignatureKind, TreeStructure,
};

const MESSAGE: &[u8] = b"fuzz-me";

fn keypair(tag: u8, structure: [u8; 2]) -> ([u8; 82], [u8; 48]) {
    shrincs_keygen(&[tag; 48], structure).expect("keygen")
}

fn flip_bit(data: &[u8], bit: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    out[bit / 8] ^= 1 << (bit % 8);
    out
}

/// Every counter of a small tree of each shape yields a stateful signature that verifies, with
/// exactly the size predicted from (structure, counter); the next counter falls back to the
/// stateless path.
#[test]
fn every_counter_signs_and_verifies() {
    for (structure, capacity) in [
        ([FXMSS_SHAPE_UNBALANCED, 16], 17u64),
        ([FXMSS_SHAPE_BALANCED, 4], 16),
        ([FXMSS_SHAPE_UNBALANCED, 1], 2),
        ([FXMSS_SHAPE_BALANCED, 1], 2),
    ] {
        let (sk, pk) = keypair(1, structure);
        let parsed = TreeStructure::from_bytes(structure).unwrap();
        assert_eq!(parsed.stateful_capacity(), capacity as u128);

        let mut seen_leaves = std::collections::HashSet::new();
        for ctr in 0..capacity {
            let sig = shrincs_sign(MESSAGE, b"", &sk, Some(ctr), None).unwrap();
            assert!(shrincs_verify(MESSAGE, &sig, b"", &pk), "{structure:?} ctr {ctr}");
            assert_eq!(sig.len(), signature_size(parsed, Some(ctr)));
            assert!((SHRINCS_SF_SIGNATURE_SIZE_MIN..=SHRINCS_SF_SIGNATURE_SIZE_MAX).contains(&sig.len()));
            match signature_kind(&sig).unwrap() {
                SignatureKind::Stateful(leaf) => {
                    assert!(seen_leaves.insert((leaf.height, leaf.index)), "leaf used twice");
                }
                SignatureKind::Stateless => panic!("expected a stateful signature"),
            }
        }

        let sig = shrincs_sign(MESSAGE, b"", &sk, Some(capacity), None).unwrap();
        assert_eq!(sig.len(), SHRINCS_SL_SIGNATURE_SIZE);
        assert_eq!(signature_kind(&sig), Some(SignatureKind::Stateless));
        assert!(shrincs_verify(MESSAGE, &sig, b"", &pk));
    }
}

/// The documented size range: 548 bytes for the first leaf of an unbalanced tree, growing by 16
/// or 17 bytes per leaf, up to 4619 bytes at depth 255; 5777 bytes for stateless.
#[test]
fn signature_size_range() {
    let uxmss = TreeStructure::unbalanced(255);
    assert_eq!(signature_size(uxmss, Some(0)), 548);
    assert_eq!(signature_size(uxmss, Some(254)), 4619);
    assert_eq!(signature_size(uxmss, Some(255)), 4619);
    assert_eq!(signature_size(uxmss, Some(256)), 5777);
    assert_eq!(signature_size(uxmss, None), 5777);

    let mut previous = signature_size(uxmss, Some(0));
    for ctr in 1..255u64 {
        let size = signature_size(uxmss, Some(ctr));
        let growth = size - previous;
        assert!(growth == 16 || growth == 17, "counter {ctr} grew by {growth}");
        previous = size;
    }

    // Balanced trees: constant size, set by the depth alone.
    let bxmss = TreeStructure::balanced(20).unwrap();
    assert_eq!(signature_size(bxmss, Some(0)), signature_size(bxmss, Some((1 << 20) - 1)));
    assert_eq!(signature_size(bxmss, Some(0)), 1 + 16 + 3 + 2 + 512 + 16 * 20);
    assert_eq!(signature_size(bxmss, Some(1 << 20)), 5777);
}

/// Leaves 63 to 65 and 255 levels below the root. Deeper than 64, a leaf's index is shifted by 64
/// bits or more on the way up, where a plain `>>` panics or wraps.
#[test]
fn leaves_deeper_than_64_sign_and_verify() {
    let (sk, pk) = keypair(7, [FXMSS_SHAPE_UNBALANCED, 255]);
    for ctr in [62, 63, 64, 254, 255] {
        let sig = shrincs_sign(MESSAGE, b"", &sk, Some(ctr), None).unwrap();
        assert_eq!(sig.len(), signature_size(TreeStructure::unbalanced(255), Some(ctr)), "counter {ctr}");
        assert!(matches!(signature_kind(&sig), Some(SignatureKind::Stateful(_))), "counter {ctr}");
        assert!(shrincs_verify(MESSAGE, &sig, b"", &pk), "counter {ctr}");
        assert!(!shrincs_verify(MESSAGE, &flip_bit(&sig, sig.len() * 8 - 1), b"", &pk), "counter {ctr}");
    }
}

/// A depth-zero key has no usable one-time leaf: every counter signs statelessly.
#[test]
fn depth_zero_keys_only_sign_statelessly() {
    for structure in [[FXMSS_SHAPE_UNBALANCED, 0], [FXMSS_SHAPE_BALANCED, 0]] {
        let (sk, pk) = keypair(2, structure);
        let sig = shrincs_sign(MESSAGE, b"", &sk, Some(0), None).unwrap();
        assert_eq!(signature_kind(&sig), Some(SignatureKind::Stateless));
        assert!(shrincs_verify(MESSAGE, &sig, b"", &pk));
    }
}

#[test]
fn invalid_structures_are_rejected() {
    for structure in [[2, 3], [255, 0], [FXMSS_SHAPE_BALANCED, 65], [FXMSS_SHAPE_BALANCED, 255]] {
        assert_eq!(shrincs_keygen(&[3; 48], structure).unwrap_err(), Error::InvalidFxmssStructure);
    }
    // A secret key carrying an invalid structure is refused by the signer on both paths.
    let (mut sk, _) = keypair(3, [FXMSS_SHAPE_UNBALANCED, 3]);
    sk[64] = 9;
    assert_eq!(shrincs_sign(MESSAGE, b"", &sk, None, None).unwrap_err(), Error::InvalidFxmssStructure);
    assert_eq!(shrincs_sign(MESSAGE, b"", &sk, Some(0), None).unwrap_err(), Error::InvalidFxmssStructure);
}

/// The context separates signatures; it is limited to 255 bytes.
#[test]
fn context_binding() {
    let (sk, pk) = keypair(4, [FXMSS_SHAPE_UNBALANCED, 3]);
    for state_ctr in [Some(0), None] {
        let sig = shrincs_sign(MESSAGE, b"bitcoin-tx", &sk, state_ctr, None).unwrap();
        assert!(shrincs_verify(MESSAGE, &sig, b"bitcoin-tx", &pk));
        assert!(!shrincs_verify(MESSAGE, &sig, b"auth-challenge", &pk));
        assert!(!shrincs_verify(MESSAGE, &sig, b"", &pk));
    }
    let long_ctx = [0u8; 256];
    assert_eq!(shrincs_sign(MESSAGE, &long_ctx, &sk, Some(1), None).unwrap_err(), Error::ContextTooLong);
    let sig = shrincs_sign(MESSAGE, b"", &sk, Some(1), None).unwrap();
    assert!(!shrincs_verify(MESSAGE, &sig, &long_ctx, &pk));
}

/// The SLH-DSA functions are public too, and keep the same limit by themselves.
#[test]
fn slh_dsa_context_limit() {
    let (sk, _) = keypair(4, [FXMSS_SHAPE_UNBALANCED, 3]);
    let part = |from: usize| -> [u8; 16] { sk[from..from + 16].try_into().unwrap() };
    let (sk_seed, sk_prf, pk_seed, sl_root) = (part(0), part(16), PkSeed::new(part(32)), part(48));
    let sign = |parts: &[&[u8]], ctx: &[u8]| slh_dsa_sign(parts, ctx, &sk_seed, &sk_prf, &pk_seed, &sl_root, None);

    let sig = sign(&[MESSAGE], &[0; 255]).unwrap();
    assert!(slh_dsa_verify(&[MESSAGE], &sig, &[0; 255], &pk_seed, &sl_root));
    assert_eq!(sign(&[MESSAGE], &[0; 256]).unwrap_err(), Error::ContextTooLong);
    // 256 does not fit the one-byte length. Cut to 0, it would read as no context and a message
    // that starts with 256 zero bytes, and this signature would pass.
    let sig = sign(&[&[0; 256], MESSAGE], b"").unwrap();
    assert!(!slh_dsa_verify(&[MESSAGE], &sig, &[0; 256], &pk_seed, &sl_root));
}

/// Hedged stateless signing: different randomness gives a different, equally valid signature.
/// The stateful path ignores `opt_rand` and stays deterministic.
#[test]
fn hedged_signing() {
    let (sk, pk) = keypair(5, [FXMSS_SHAPE_UNBALANCED, 3]);
    let a = shrincs_sign(MESSAGE, b"", &sk, None, None).unwrap();
    let b = shrincs_sign(MESSAGE, b"", &sk, None, Some(&[1; 16])).unwrap();
    let c = shrincs_sign(MESSAGE, b"", &sk, None, Some(&[2; 16])).unwrap();
    assert!(a != b && b != c && a != c);
    for sig in [&a, &b, &c] {
        assert!(shrincs_verify(MESSAGE, sig, b"", &pk));
    }
    let d = shrincs_sign(MESSAGE, b"", &sk, Some(0), None).unwrap();
    let e = shrincs_sign(MESSAGE, b"", &sk, Some(0), Some(&[1; 16])).unwrap();
    assert_eq!(d, e);
}

/// Each component's signature is bound to the other component's root: swapping either root in
/// the public key invalidates both kinds of signature.
#[test]
fn signatures_are_bound_to_the_whole_public_key() {
    let (sk, pk) = keypair(6, [FXMSS_SHAPE_UNBALANCED, 3]);
    let stateful = shrincs_sign(MESSAGE, b"", &sk, Some(0), None).unwrap();
    let stateless = shrincs_sign(MESSAGE, b"", &sk, None, None).unwrap();
    for sig in [&stateful, &stateless] {
        assert!(shrincs_verify(MESSAGE, sig, b"", &pk));
        for byte in [0usize, 16, 32] {
            let mut other = pk;
            other[byte] ^= 1; // pk_seed, sl_root, sf_root in turn
            assert!(!shrincs_verify(MESSAGE, sig, b"", &other));
        }
        assert!(!shrincs_verify(MESSAGE, sig, b"", &pk[..47]));
        let mut longer = pk.to_vec();
        longer.push(0);
        assert!(!shrincs_verify(MESSAGE, sig, b"", &longer));
    }
}

/// WOTS+C has no checksum. A counter is good only if the 32 digits it leads to add up to 240. This
/// signature uses the lowest counter with another sum. It is built with the secret key and is right
/// in every other way, so that rule alone refuses it.
#[test]
fn a_counter_with_the_wrong_digit_sum_never_verifies() {
    let (sk, pk) = keypair(8, [FXMSS_SHAPE_UNBALANCED, 3]);
    let sig = shrincs_sign(MESSAGE, b"", &sk, Some(0), None).unwrap();
    let part = |from: usize| -> [u8; 16] { sk[from..from + 16].try_into().unwrap() };
    let (sk_seed, pk_seed, sl_root, sf_root) = (part(0), PkSeed::new(part(32)), part(48), part(66));

    // The signature: leaf height, randomizer, leaf index, counter, 32 chain values, one sibling.
    let (height, r, index) = (sig[0], sig[1..17].try_into().unwrap(), sig[17] as u64);
    // What the chains sign: the digest of `0x00 || len(ctx) || ctx || sl_root || message`.
    let bound = [&[0, 0], &sl_root[..], MESSAGE].concat();
    let digest = h_msg_sf(&r, pk_seed.as_bytes(), &sf_root, height, index, &bound);
    let digits = |counter: u16| {
        let hashed = h_grind(&pk_seed, &WotsCGrind { node_height: height, node_index: index }, &digest, counter);
        base_2b(&hashed, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT)
    };
    let sum = |counter: u16| digits(counter).iter().sum::<u32>() as usize;
    let counter = u16::from_be_bytes([sig[18], sig[19]]);
    assert_eq!(sum(counter), WOTS_C_CONSTANT_SUM);
    let wrong = (0..=u16::MAX).find(|&counter| sum(counter) != WOTS_C_CONSTANT_SUM).unwrap();

    let mut forged = [&sig[..18], &wrong.to_be_bytes()[..]].concat();
    for (chain, (digit, signed)) in digits(wrong).into_iter().zip(digits(counter)).enumerate() {
        let chain_index = chain as u32;
        let iter = |node, start, stop| wots_c_chain_iter(node, start, stop, &pk_seed, height, index, chain_index);
        let adrs =
            WotsCPrf { node_height: height, node_index: index, tree_balanced: false, tree_depth: 3, chain_index };
        let value = iter(prf(&pk_seed, &sk_seed, &adrs), 0, digit);
        // It ends at the same chain tip as the genuine value.
        let genuine: [u8; 16] = sig[20 + 16 * chain..36 + 16 * chain].try_into().unwrap();
        assert_eq!(iter(value, digit, 15), iter(genuine, signed, 15));
        forged.extend_from_slice(&value);
    }
    forged.extend_from_slice(&sig[532..]);
    assert!(!shrincs_verify(MESSAGE, &forged, b"", &pk));
}

struct Fixture {
    pk: [u8; 48],
    sf_sig: Vec<u8>,
    sl_sig: Vec<u8>,
}

fn fixture() -> Fixture {
    let (sk, pk) = shrincs_keygen(&[0xf0; 48], [FXMSS_SHAPE_UNBALANCED, 3]).unwrap();
    Fixture {
        pk,
        sf_sig: shrincs_sign(MESSAGE, b"", &sk, Some(0), None).unwrap(),
        sl_sig: shrincs_sign(MESSAGE, b"", &sk, None, None).unwrap(),
    }
}

/// A random blob of every length up to 5809 bytes never verifies (upstream:
/// `test_verify_random_signature_of_each_length_never_verifies`).
#[test]
fn random_signature_of_each_length_never_verifies() {
    let fx = fixture();
    let mut rng = TestRng(1);
    for len in 0..=SHRINCS_SL_SIGNATURE_SIZE + 32 {
        let blob = rng.bytes(len);
        assert!(!shrincs_verify(MESSAGE, &blob, b"", &fx.pk), "random blob of length {len}");
    }
}

/// Random public keys of every length up to 63 bytes are rejected for both signature kinds.
#[test]
fn random_pubkey_of_each_length_never_verifies() {
    let fx = fixture();
    let mut rng = TestRng(2);
    for len in 0..64 {
        let blob = rng.bytes(len);
        assert!(!shrincs_verify(MESSAGE, &fx.sf_sig, b"", &blob));
        assert!(!shrincs_verify(MESSAGE, &fx.sl_sig, b"", &blob));
    }
}

/// Flipping any single bit of a genuine signature must be rejected. Exhaustive over the stateful
/// signature (548 bytes = 4384 bits); sampled over the stateless one.
#[test]
fn flipped_bits_never_verify() {
    let fx = fixture();
    for bit in 0..fx.sf_sig.len() * 8 {
        assert!(!shrincs_verify(MESSAGE, &flip_bit(&fx.sf_sig, bit), b"", &fx.pk), "bit {bit}");
    }
    let mut rng = TestRng(3);
    for _ in 0..400 {
        let bit = rng.below(fx.sl_sig.len() * 8);
        assert!(!shrincs_verify(MESSAGE, &flip_bit(&fx.sl_sig, bit), b"", &fx.pk), "bit {bit}");
    }
    // The indicator byte and randomizer of the stateless signature, exhaustively.
    for bit in 0..17 * 8 {
        assert!(!shrincs_verify(MESSAGE, &flip_bit(&fx.sl_sig, bit), b"", &fx.pk), "bit {bit}");
    }
}

/// Truncating or extending a genuine signature must be rejected.
#[test]
fn truncated_and_extended_signatures_never_verify() {
    let fx = fixture();
    let mut rng = TestRng(4);
    for sig in [&fx.sf_sig, &fx.sl_sig] {
        for _ in 0..300 {
            let cut = rng.below(sig.len());
            assert!(!shrincs_verify(MESSAGE, &sig[..cut], b"", &fx.pk), "truncated to {cut}");
        }
        for _ in 0..300 {
            let mut longer = sig.to_vec();
            let extra = 1 + rng.below(8192);
            longer.extend(rng.bytes(extra));
            assert!(!shrincs_verify(MESSAGE, &longer, b"", &fx.pk));
        }
    }
}

/// Replacing the indicator byte with any other value must be rejected.
#[test]
fn replaced_indicator_never_verifies() {
    let fx = fixture();
    for sig in [&fx.sf_sig, &fx.sl_sig] {
        for indicator in 0..=255u8 {
            if indicator == sig[0] {
                continue;
            }
            let mut candidate = sig.to_vec();
            candidate[0] = indicator;
            assert!(!shrincs_verify(MESSAGE, &candidate, b"", &fx.pk), "indicator {indicator}");
        }
    }
}

/// A genuine signature must not verify under any other message.
#[test]
fn other_messages_never_verify() {
    let fx = fixture();
    let mut rng = TestRng(5);
    for sig in [&fx.sf_sig, &fx.sl_sig] {
        for _ in 0..50 {
            let len = rng.below(1024);
            let message = rng.bytes(len);
            assert!(!shrincs_verify(&message, sig, b"", &fx.pk));
        }
    }
}

/// Key generation over many seeds and structures yields consistent, distinct keys.
#[test]
fn keygen_is_deterministic_and_structure_dependent() {
    let seed = [9u8; 48];
    let (sk_a, pk_a) = shrincs_keygen(&seed, [FXMSS_SHAPE_UNBALANCED, 8]).unwrap();
    let (sk_b, pk_b) = shrincs_keygen(&seed, [FXMSS_SHAPE_UNBALANCED, 8]).unwrap();
    assert_eq!((sk_a, pk_a), (sk_b, pk_b));

    // Same seed, different tree structure: same stateless root, different stateful root. The
    // structure is mixed into the WOTS+C secret derivation, so leaves are unrelated.
    let (_, pk_c) = shrincs_keygen(&seed, [FXMSS_SHAPE_UNBALANCED, 9]).unwrap();
    let (_, pk_d) = shrincs_keygen(&seed, [FXMSS_SHAPE_BALANCED, 3]).unwrap();
    assert_eq!(pk_a[..32], pk_c[..32]);
    assert_eq!(pk_a[..32], pk_d[..32]);
    assert_ne!(pk_a[32..], pk_c[32..]);
    assert_ne!(pk_a[32..], pk_d[32..]);
    assert_ne!(pk_c[32..], pk_d[32..]);
}
