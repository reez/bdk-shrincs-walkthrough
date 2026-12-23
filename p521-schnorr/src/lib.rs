//! # p521-schnorr (DEMOWARE)
//!
//! **This crate is a throwaway prototype. It is NOT constant-time, NOT audited, does NOT protect
//! or erase secret key material, and must NEVER be used for real funds.**
//!
//! Schnorr signatures over the NIST curve P-521 (secp521r1), as
//! [shrincsnet](https://shrincsnet.com)'s prototype node checks them in its ECC leaf: BIP-340
//! carried over to P-521 with SHA-512 tagged hashes. Hashstone uses a separate, incompatible
//! scheme in the `packed66` module. The original scheme follows SHRINCSnet's
//! `doc/p2mr-pqc.md` and reference signer
//! `test/functional/test_framework/crypto/p521.py` of `shrincsnet/bitcoin-dev` at commit `d8b7845`.
//!
//! * A public key is 66 bytes: the X coordinate of a point with an even Y coordinate.
//! * A signature is 132 bytes: `r || s`, 66 bytes each, big-endian.
//! * To verify `(r, s)` of `m` under `P`: fail if `r >= p`, `s >= n` or `P` is not on the curve.
//!   `e = hash("P521Schnorr/challenge", r || P || m)`, which needs no reduction as `n > 2^512`.
//!   `R = s*G - e*P` must not be the point at infinity, must have an even Y, and `x(R) = r`.
//!
//! Signing is not a consensus rule. [`SecretKey::sign`] and [`SecretKey::from_seed`] do what the
//! reference signer does, so that the same inputs give the same bytes.
//!
//! The curve arithmetic is the [`p521`] crate's. Everything else is here.

pub mod packed66;

use p521::elliptic_curve::bigint::{Encoding, NonZero, U1024, U576};
use p521::elliptic_curve::point::{AffineCoordinates, DecompressPoint};
use p521::elliptic_curve::subtle::Choice;
use p521::elliptic_curve::{Curve, Group, PrimeField};
use p521::{AffinePoint, FieldBytes, NistP521, ProjectivePoint, Scalar};
use sha2::{Digest, Sha512};

/// The size of a public key, a secret key and each half of a signature.
pub const KEY_BYTES: usize = 66;
/// The size of a signature.
pub const SIGNATURE_BYTES: usize = 2 * KEY_BYTES;

/// `SHA512(SHA512(tag) || SHA512(tag) || parts)`.
fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 64] {
    let tag = Sha512::digest(tag.as_bytes());
    let mut hasher = Sha512::new();
    hasher.update(tag);
    hasher.update(tag);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// A number of up to 66 bytes as a scalar, or `None` if it is not below the order of the curve.
fn scalar(bytes: &[u8]) -> Option<Scalar> {
    let mut repr = FieldBytes::default();
    let start = repr.len().checked_sub(bytes.len())?;
    repr[start..].copy_from_slice(bytes);
    Scalar::from_repr(repr).into()
}

/// 1024 bits reduced modulo `modulus`, which is the order of the curve or one less.
fn reduce(wide: &[u8; 128], modulus: U576) -> U576 {
    let modulus = NonZero::new(modulus.resize::<{ U1024::LIMBS }>()).expect("not zero");
    U1024::from_be_slice(wide).rem(&modulus).resize()
}

/// The 66 big-endian bytes of a number below 2^528.
fn bytes(number: U576) -> [u8; KEY_BYTES] {
    number.to_be_bytes()[U576::BYTES - KEY_BYTES..].try_into().expect("66 bytes")
}

/// The point with this X coordinate and an even Y coordinate, if `x` is below the field size and
/// on the curve.
fn lift_x(x: &[u8]) -> Option<AffinePoint> {
    if x.len() != KEY_BYTES {
        return None;
    }
    AffinePoint::decompress(FieldBytes::from_slice(x), Choice::from(0)).into()
}

fn x_of(point: &AffinePoint) -> [u8; KEY_BYTES] {
    point.x().as_slice().try_into().expect("66 bytes")
}

// The phone experiment only changes multiplication by the generator. Keep the same scalar
// encoding, nonce reduction, challenge, final arithmetic and independent verifier in both builds.
#[cfg(feature = "tables")]
fn generator_point(scalar: Scalar) -> ([u8; KEY_BYTES], bool) {
    use p521_tables::elliptic_curve::{ff::PrimeField as _, group::Group as _, point::AffineCoordinates as _};

    let mut repr = p521_tables::FieldBytes::default();
    repr.copy_from_slice(scalar.to_repr().as_slice());
    let scalar = p521_tables::Scalar::from_repr(repr).expect("same P-521 order");
    let point = p521_tables::ProjectivePoint::mul_by_generator(&scalar).to_affine();
    let mut x = [0; KEY_BYTES];
    x.copy_from_slice(&point.x());
    (x, bool::from(point.y_is_odd()))
}

#[cfg(not(feature = "tables"))]
fn generator_point(scalar: Scalar) -> ([u8; KEY_BYTES], bool) {
    let point = (ProjectivePoint::GENERATOR * scalar).to_affine();
    (x_of(&point), bool::from(point.y_is_odd()))
}

/// Whether `signature` is a valid signature of `message` under `public_key`. Never panics: a key
/// or signature of the wrong size is not valid.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_BYTES {
        return false;
    }
    let Some(key_point) = lift_x(public_key) else {
        return false;
    };
    let (r, s) = signature.split_at(KEY_BYTES);
    let Some(s) = scalar(s) else {
        return false;
    };
    let e = scalar(&tagged_hash("P521Schnorr/challenge", &[r, public_key, message])).expect("below 2^512");
    let nonce_point = ProjectivePoint::GENERATOR * s - ProjectivePoint::from(key_point) * e;
    if bool::from(nonce_point.is_identity()) {
        return false;
    }
    let nonce_point = nonce_point.to_affine();
    // `r` at or above the field size is refused here: an X coordinate is always written below it.
    !bool::from(nonce_point.y_is_odd()) && x_of(&nonce_point)[..] == *r
}

/// A secret key: a number from 1 to the order of the curve less one.
#[derive(Clone)]
pub struct SecretKey(Scalar);

impl SecretKey {
    /// The secret key with these 66 big-endian bytes, unless it is zero or not below the order.
    pub fn from_bytes(bytes: &[u8; KEY_BYTES]) -> Option<SecretKey> {
        scalar(bytes).filter(|scalar| !bool::from(scalar.is_zero())).map(SecretKey)
    }

    /// A secret key from a seed, the way the reference signer's `generate_key` makes one.
    pub fn from_seed(seed: &[u8]) -> SecretKey {
        let mut wide = [0u8; 128];
        wide[..64].copy_from_slice(&Sha512::new().chain_update([0]).chain_update(seed).finalize());
        wide[64..].copy_from_slice(&Sha512::new().chain_update([1]).chain_update(seed).finalize());
        let number = reduce(&wide, NistP521::ORDER.wrapping_sub(&U576::ONE)).wrapping_add(&U576::ONE);
        SecretKey(scalar(&bytes(number)).expect("from 1 to the order less one"))
    }

    pub fn to_bytes(&self) -> [u8; KEY_BYTES] {
        self.0.to_repr().as_slice().try_into().expect("66 bytes")
    }

    /// The x-only public key.
    pub fn public_key(&self) -> [u8; KEY_BYTES] {
        generator_point(self.0).0
    }

    /// Signs `message`, which may be of any length. The nonce is a hash of the secret key, `aux`,
    /// the public key and the message, so the same inputs always give the same signature.
    pub fn sign(&self, message: &[u8], aux: &[u8; 32]) -> [u8; SIGNATURE_BYTES] {
        self.prepare().sign(message, aux)
    }

    /// Precompute the public point once for repeated signatures with this key.
    pub fn prepare(&self) -> PreparedKey<'_> {
        let (public_key, odd) = generator_point(self.0);
        PreparedKey { secret: self, public_key, odd }
    }
}

/// A signing key paired with its own public point. Each signature still computes a fresh nonce.
pub struct PreparedKey<'a> {
    secret: &'a SecretKey,
    public_key: [u8; KEY_BYTES],
    odd: bool,
}

impl PreparedKey<'_> {
    /// Same signature as SecretKey::sign, with public key generation outside the signing timer.
    pub fn sign(&self, message: &[u8], aux: &[u8; 32]) -> [u8; SIGNATURE_BYTES] {
        let d = if self.odd { -self.secret.0 } else { self.secret.0 };
        let public_key = self.public_key;

        // The nonce comes from 1024 bits of hash output, so that it has next to no bias after it
        // is reduced modulo the 521-bit order.
        let t = tagged_hash("P521Schnorr/aux", &[d.to_repr().as_slice(), aux]);
        let mut wide = [0u8; 128];
        for (i, half) in wide.chunks_mut(64).enumerate() {
            half.copy_from_slice(&tagged_hash("P521Schnorr/nonce", &[&[i as u8], &t, &public_key, message]));
        }
        let k = scalar(&bytes(reduce(&wide, NistP521::ORDER))).expect("below the order");
        assert!(!bool::from(k.is_zero()), "the nonce is zero");
        let (r, odd) = generator_point(k);
        let k = if odd { -k } else { k };

        let e = scalar(&tagged_hash("P521Schnorr/challenge", &[&r, &public_key, message])).expect("below 2^512");
        let mut signature = [0u8; SIGNATURE_BYTES];
        signature[..KEY_BYTES].copy_from_slice(&r);
        signature[KEY_BYTES..].copy_from_slice((k + e * d).to_repr().as_slice());
        signature
    }
}
