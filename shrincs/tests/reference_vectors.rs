//! The shrincs-bip repository's own test vectors.
//!
//! Upstream commits only SHA-256 fingerprints of its vector files
//! (`test_vectors/keygen.csv.fp`, `test_vectors/signatures_valid.csv.fp`). The CSV files in
//! `tests/vectors/reference/` were regenerated with upstream's own `gen_test_vectors.py`, apart
//! from the last two signature rows, which this port wrote. The first test below proves the files
//! under test are byte-identical to what upstream fingerprinted.

mod common;

use common::{arr, hex, unhex, vectors_dir};
use shrincs::{shrincs_keygen, shrincs_pubkey_from_seckey, shrincs_sign, shrincs_verify};

/// Fingerprints committed in shrincs-bip at bb0ed46019c936b6e8cecf79eb11321330a3daac.
const KEYGEN_CSV_SHA256: &str = "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a";
const SIGNATURES_VALID_CSV_SHA256: &str = "d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a";

fn read(name: &str) -> Vec<u8> {
    let path = vectors_dir().join("reference").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Splits a CSV file of plain hex/decimal fields (no quoting is used upstream) into rows.
fn rows(data: &[u8], expected_header: &str) -> Vec<Vec<String>> {
    let text = String::from_utf8(data.to_vec()).expect("vector file is not UTF-8");
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    assert_eq!(lines.next(), Some(expected_header));
    lines.filter(|l| !l.is_empty()).map(|l| l.split(',').map(str::to_string).collect()).collect()
}

#[test]
fn vector_files_match_upstream_fingerprints() {
    use shrincs::hash::sha256;
    assert_eq!(hex(&sha256(&[&read("keygen.csv")])), KEYGEN_CSV_SHA256);
    assert_eq!(hex(&sha256(&[&read("signatures_valid.csv")])), SIGNATURES_VALID_CSV_SHA256);
}

#[test]
fn upstream_keygen_vectors() {
    let rows = rows(&read("keygen.csv"), "seed,structure,seckey,pubkey");
    assert_eq!(rows.len(), 6, "upstream ships 6 key generation vectors at the pinned commit");
    for (i, row) in rows.iter().enumerate() {
        let seed: [u8; 48] = arr(&unhex(&row[0]));
        let structure: [u8; 2] = arr(&unhex(&row[1]));
        let (seckey, pubkey) = shrincs_keygen(&seed, structure).expect("keygen failed");
        assert_eq!(hex(&seckey), row[2], "keygen vector {i}: secret key");
        assert_eq!(hex(&pubkey), row[3], "keygen vector {i}: public key");
        assert_eq!(shrincs_pubkey_from_seckey(&seckey), pubkey);
    }
    println!("upstream keygen vectors passed: {}", rows.len());
}

#[test]
fn upstream_signature_vectors() {
    let rows = rows(&read("signatures_valid.csv"), "seckey,pubkey,message,ctx,opt_rand,state_ctr,signature");
    assert_eq!(rows.len(), 6, "upstream ships 6 signature vectors at the pinned commit");
    let (mut stateful, mut stateless) = (0, 0);
    for (i, row) in rows.iter().enumerate() {
        let seckey: [u8; 82] = arr(&unhex(&row[0]));
        let pubkey = unhex(&row[1]);
        let message = unhex(&row[2]);
        let ctx = unhex(&row[3]);
        let opt_rand: Option<[u8; 16]> = if row[4].is_empty() { None } else { Some(arr(&unhex(&row[4]))) };
        let state_ctr: Option<u64> = if row[5].is_empty() { None } else { Some(row[5].parse().unwrap()) };
        let expected = unhex(&row[6]);

        assert_eq!(shrincs_pubkey_from_seckey(&seckey).to_vec(), pubkey, "vector {i}: pubkey");

        // Signing is deterministic here (opt_rand is empty in every upstream vector), so the
        // signature must match byte for byte.
        let signature = shrincs_sign(&message, &ctx, &seckey, state_ctr, opt_rand.as_ref()).expect("signing failed");
        assert_eq!(hex(&signature), hex(&expected), "signature vector {i}");

        assert!(shrincs_verify(&message, &expected, &ctx, &pubkey), "vector {i}: verify");
        if expected[0] == 255 {
            stateless += 1;
        } else {
            stateful += 1;
        }
    }
    assert_eq!((stateful, stateless), (5, 1));
    println!("upstream signature vectors passed: {stateful} stateful, {stateless} stateless");
}
