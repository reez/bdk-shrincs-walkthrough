//! Hashstone's libp521/v4 Schnorr profile, draft bitcoin-hashstone/bips at 621d3bb8.
//! Both points carry their parity. Never use these demo keys for real funds.

use super::{bytes, generator_point, reduce, scalar, PreparedKey, KEY_BYTES, SIGNATURE_BYTES};
use p521::elliptic_curve::{point::DecompressPoint, subtle::Choice, Curve};
use p521::{AffinePoint, FieldBytes, NistP521, ProjectivePoint, Scalar};
use sha3::digest::{ExtendableOutput, Update};
use sha3::Shake256;

fn expand(tag: &[u8], parts: &[&[u8]]) -> [u8; KEY_BYTES] {
    let mut hash = Shake256::default();
    for part in [b"libp521/v4".as_slice(), b"SHAKE256", tag] {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.update(&(KEY_BYTES as u64).to_be_bytes());
    for part in parts {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let mut out = [0; KEY_BYTES];
    hash.finalize_xof_into(&mut out);
    out
}

fn hash_to_scalar(tag: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut wide = [0; 128];
    wide[128 - KEY_BYTES..].copy_from_slice(&expand(tag, parts));
    scalar(&bytes(reduce(&wide, NistP521::ORDER))).expect("reduced scalar")
}

fn encode((mut x, odd): ([u8; KEY_BYTES], bool)) -> [u8; KEY_BYTES] {
    x[0] |= u8::from(odd) << 7;
    x
}

fn decode(point: &[u8]) -> Option<AffinePoint> {
    let mut x: [u8; KEY_BYTES] = point.try_into().ok()?;
    if x[0] & 0x7e != 0 {
        return None;
    }
    let odd = Choice::from(x[0] >> 7);
    x[0] &= 1;
    AffinePoint::decompress(FieldBytes::from_slice(&x), odd).into()
}

#[cfg(feature = "tables")]
fn verification_point(s: Scalar) -> Option<ProjectivePoint> {
    // The identity has no packed66 encoding. For other points, carry both x and parity
    // from the table library back to the verifier's point type.
    if bool::from(s.is_zero()) {
        return Some(ProjectivePoint::IDENTITY);
    }
    decode(&encode(generator_point(s))).map(ProjectivePoint::from)
}

/// Verify the draft's 132-byte signature over an arbitrary message.
pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != SIGNATURE_BYTES {
        return false;
    }
    let (r, s) = signature.split_at(KEY_BYTES);
    let (Some(key), Some(nonce), Some(s)) = (decode(public), decode(r), scalar(s)) else {
        return false;
    };
    let e = hash_to_scalar(b"schnorr/challenge", &[r, public, message]);
    #[cfg(not(feature = "tables"))]
    let lhs = ProjectivePoint::GENERATOR * s;
    #[cfg(feature = "tables")]
    let Some(lhs) = verification_point(s) else {
        return false;
    };
    lhs == ProjectivePoint::from(nonce) + ProjectivePoint::from(key) * e
}

impl PreparedKey<'_> {
    /// The full public point, with y parity in bit 7 of the first byte.
    pub fn packed_public_key(&self) -> [u8; KEY_BYTES] {
        encode((self.public_key, self.odd))
    }

    fn packed_signature(&self, message: &[u8], aux: &[u8; 32]) -> Option<[u8; SIGNATURE_BYTES]> {
        let public = self.packed_public_key();
        let mut masked = expand(b"schnorr/aux", &[aux]);
        for (byte, secret) in masked.iter_mut().zip(self.secret.to_bytes()) {
            *byte ^= secret;
        }
        let k = hash_to_scalar(b"schnorr/nonce", &[&masked, &public, message]);
        if bool::from(k.is_zero()) {
            return None;
        }
        let r = encode(generator_point(k));
        let e = hash_to_scalar(b"schnorr/challenge", &[&r, &public, message]);
        let mut signature = [0; SIGNATURE_BYTES];
        signature[..KEY_BYTES].copy_from_slice(&r);
        signature[KEY_BYTES..].copy_from_slice(&(k + e * self.secret.0).to_bytes());
        Some(signature)
    }

    /// Default Hashstone signing, including the final self-check.
    pub fn sign_packed(&self, message: &[u8], aux: &[u8; 32]) -> Option<[u8; SIGNATURE_BYTES]> {
        let signature = self.packed_signature(message, aux)?;
        verify(&self.packed_public_key(), message, &signature).then_some(signature)
    }

    /// Time just signing, then check the result outside the timer like the SHRINCSnet benchmark.
    #[cfg(feature = "tables")]
    pub fn packed_signing_time(&self, message: &[u8]) -> std::time::Duration {
        let start = std::time::Instant::now();
        let signature = std::hint::black_box(self.packed_signature(message, &[0; 32]).expect("nonzero nonce"));
        let elapsed = start.elapsed();
        assert!(verify(&self.packed_public_key(), message, &signature));
        elapsed
    }
}

#[cfg(all(test, feature = "tables"))]
#[test]
fn verification_point_matches_original_for_identity_and_both_parities() {
    for s in [Scalar::ZERO, Scalar::ONE, -Scalar::ONE] {
        assert_eq!(verification_point(s), Some(ProjectivePoint::GENERATOR * s));
    }
}
