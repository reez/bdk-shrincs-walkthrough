//! Cross-check against shrincsnet's node: its 64 test vectors
//! (`tests/vectors/shrincsnet/p521_schnorr_vectors.json`, copied unchanged from
//! `src/test/data/p521_schnorr_vectors.json` of `shrincsnet/bitcoin-dev`, MIT license, commit
//! `d8b7845`).
//!
//! Two things are checked. The verifier here gives every vector the answer the file gives. And the
//! signer here writes each of the 34 valid signatures again, byte for byte. The file does not say
//! how they were made, and this is what gives them: the secret key its comment names, or for
//! "key N" the reference signer's `generate_key` of the one byte N, and 32 bytes of extra
//! randomness that are all zero, or all one for the second signature of the same message.
//!
//! Only the data file is read. None of the other project's code is built or run.
//!
//! DEMOWARE. NOT constant-time, NOT audited, NEVER for real funds.

use p521_schnorr::{verify, SecretKey, KEY_BYTES, SIGNATURE_BYTES};
use sha2::{Digest, Sha512};

/// The order of the curve, from SEC 2 section 2.6.1.
const ORDER: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

struct Vector {
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    valid: bool,
    comment: String,
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
}

fn vectors() -> Vec<Vector> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/shrincsnet/p521_schnorr_vectors.json");
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let json: serde_json::Value = serde_json::from_str(&text).expect("the vectors are not JSON");
    let field = |vector: &serde_json::Value, name: &str| unhex(vector[name].as_str().expect("a string"));
    json.as_array()
        .expect("a list")
        .iter()
        .map(|vector| Vector {
            public_key: field(vector, "pubkey"),
            message: field(vector, "msg"),
            signature: field(vector, "sig"),
            valid: vector["valid"].as_bool().expect("true or false"),
            comment: vector["comment"].as_str().expect("a string").to_string(),
        })
        .collect()
}

/// The order of the curve less `less`, as a secret key.
fn order_less(less: u8) -> [u8; KEY_BYTES] {
    let mut bytes: [u8; KEY_BYTES] = unhex(ORDER).try_into().expect("66 bytes");
    bytes[KEY_BYTES - 1] -= less;
    bytes
}

fn number(number: u8) -> [u8; KEY_BYTES] {
    let mut bytes = [0; KEY_BYTES];
    bytes[KEY_BYTES - 1] = number;
    bytes
}

/// The secret key a valid vector's comment names.
fn secret_key(comment: &str) -> SecretKey {
    let name = comment.split(',').next().expect("a name");
    let bytes = match name {
        "secret key 1" => number(1),
        "secret key 2" => number(2),
        "secret key n-1" => order_less(1),
        "secret key n-2" => order_less(2),
        _ => {
            let seed: u8 = name.strip_prefix("key ").expect("key N").parse().expect("a number");
            return SecretKey::from_seed(&[seed]);
        }
    };
    SecretKey::from_bytes(&bytes).expect("a secret key")
}

#[test]
fn the_verifier_gives_every_vector_the_files_answer() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 64);
    for vector in &vectors {
        let answer = verify(&vector.public_key, &vector.message, &vector.signature);
        assert_eq!(answer, vector.valid, "{}", vector.comment);
    }
    assert_eq!(vectors.iter().filter(|vector| vector.valid).count(), 34);
}

#[test]
fn the_signer_writes_every_valid_signature_again() {
    let vectors = vectors();
    let mut written = 0;
    let mut previous: Option<&Vector> = None;
    for vector in vectors.iter().filter(|vector| vector.valid) {
        let key = secret_key(&vector.comment);
        assert_eq!(key.public_key()[..], vector.public_key[..], "{}", vector.comment);
        // The second signature of the same message by the same key has other extra randomness.
        let again = previous.is_some_and(|p| p.public_key == vector.public_key && p.message == vector.message);
        let aux = [again as u8; 32];
        assert_eq!(key.sign(&vector.message, &aux)[..], vector.signature[..], "{}", vector.comment);
        written += 1;
        previous = Some(vector);
    }
    assert_eq!(written, 34);
}

#[test]
fn a_secret_key_is_from_one_to_the_order_less_one() {
    assert!(SecretKey::from_bytes(&number(0)).is_none());
    assert!(SecretKey::from_bytes(&order_less(0)).is_none());
    assert!(SecretKey::from_bytes(&[0xFF; KEY_BYTES]).is_none());
    for bytes in [number(1), order_less(1)] {
        assert_eq!(SecretKey::from_bytes(&bytes).expect("a secret key").to_bytes(), bytes);
    }
    // A key and the order less that key are the two points with one X coordinate, so they share
    // a public key and each other's signatures verify.
    let (low, high) = (SecretKey::from_bytes(&number(1)).unwrap(), SecretKey::from_bytes(&order_less(1)).unwrap());
    assert_eq!(low.public_key(), high.public_key());
    assert!(verify(&low.public_key(), b"message", &high.sign(b"message", &[0; 32])));
}

#[test]
fn a_signature_is_for_one_key_and_one_message() {
    for seed in 0..8u8 {
        let key = SecretKey::from_seed(&[seed; 32]);
        let (public_key, message) = (key.public_key(), [seed; 32]);
        let signature = key.sign(&message, &[seed; 32]);
        assert_eq!(signature.len(), SIGNATURE_BYTES);
        assert!(verify(&public_key, &message, &signature));
        assert!(!verify(&public_key, &[seed ^ 1; 32], &signature));
        assert!(!verify(&SecretKey::from_seed(&[seed ^ 1; 32]).public_key(), &message, &signature));
        for byte in [0, KEY_BYTES - 1, KEY_BYTES, SIGNATURE_BYTES - 1] {
            let mut changed = signature;
            changed[byte] ^= 1;
            assert!(!verify(&public_key, &message, &changed), "byte {byte}");
        }
        // Other extra randomness gives another signature, which is as valid.
        let other = key.sign(&message, &[seed ^ 1; 32]);
        assert_ne!(other, signature);
        assert!(verify(&public_key, &message, &other));
    }
}

/// The rule that the nonce point is not the point at infinity, on the one signature where nothing
/// else refuses it: `r` is zero, which is how that point's X coordinate comes out, and `s*G - e*P`
/// is that point. Only the key's owner can make one. The node's vector for this rule has another
/// `r`, and is refused for that alone.
#[test]
fn the_point_at_infinity_is_not_a_nonce_point() {
    // The secret key 1, whose public key is the generator: `s = e` gives `s*G - e*G`.
    let public_key = SecretKey::from_bytes(&number(1)).expect("a secret key").public_key();
    let (message, r) = ([5u8; 32], [0u8; KEY_BYTES]);
    let tag = Sha512::digest(b"P521Schnorr/challenge");
    let e = Sha512::new().chain_update(tag).chain_update(tag).chain_update(r).chain_update(public_key);
    let e = e.chain_update(message).finalize();
    let signature = [&r[..], &[0, 0], &e].concat();
    assert_eq!(signature.len(), SIGNATURE_BYTES);
    assert!(!verify(&public_key, &message, &signature));
}
