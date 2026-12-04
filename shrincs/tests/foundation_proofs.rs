//! Cross-check against an independent implementation: the two sample proofs published with
//! Foundation's experimental Passport Prime signer
//! (`tests/vectors/foundation/`, copied unchanged from `tools/demo-proofs/` of
//! `Foundation-Devices/shrincs-signer`, MIT license, commit
//! 774ab61544d582343b4768ee857733893d089135, which pins the same shrincs-bip commit as this port).
//!
//! The proofs were produced by a separate Rust port of SHRINCS. If this port accepts them, the two
//! ports agree on verification for one stateful and one stateless signature. Only data files are
//! read; none of the other project's code is built or run.
//!
//! DEMOWARE. NOT constant-time, NOT audited, NEVER for real funds.

mod common;

use common::unhex;
use shrincs::{shrincs_verify, signature_kind, SignatureKind};
use std::path::PathBuf;

struct Proof {
    pubkey: Vec<u8>,
    message: Vec<u8>,
    ctx: Vec<u8>,
    path: String,
    signature: Vec<u8>,
}

fn load(name: &str) -> Proof {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/foundation").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let json: serde_json::Value = serde_json::from_str(&text).expect("proof is not JSON");
    let field = |key: &str| json[key].as_str().unwrap_or_else(|| panic!("missing {key}")).to_string();
    let proof = Proof {
        pubkey: unhex(&field("pubkey_hex")),
        message: unhex(&field("message_hex")),
        ctx: field("ctx").into_bytes(),
        path: field("path"),
        signature: unhex(&field("signature_hex")),
    };
    assert_eq!(json["sig_bytes"].as_u64(), Some(proof.signature.len() as u64));
    proof
}

fn check(name: &str, expected_len: usize, expect_stateless: bool) {
    let p = load(name);
    assert_eq!(p.signature.len(), expected_len);
    assert_eq!(p.pubkey.len(), 48);
    assert_eq!(p.message.len(), 32);
    assert_eq!(p.path, if expect_stateless { "stateless" } else { "stateful" });
    let kind = signature_kind(&p.signature).expect("unrecognized signature shape");
    assert_eq!(matches!(kind, SignatureKind::Stateless), expect_stateless);

    // The other implementation's signature verifies here, under the context it was made with.
    assert!(shrincs_verify(&p.message, &p.signature, &p.ctx, &p.pubkey), "{name} did not verify");
    println!(
        "{name}: {} bytes, {}, ctx {:?}: accepted by this port",
        p.signature.len(),
        p.path,
        String::from_utf8_lossy(&p.ctx)
    );

    // The context ("bitcoin-tx" here) is part of what is signed: under any other context the same
    // signature is invalid.
    assert!(!shrincs_verify(&p.message, &p.signature, b"", &p.pubkey));

    // One flipped bit anywhere tested must be rejected.
    for position in [0, p.signature.len() / 2, p.signature.len() - 1] {
        let mut bad = p.signature.clone();
        bad[position] ^= 1;
        assert!(!shrincs_verify(&p.message, &bad, &p.ctx, &p.pubkey));
    }
}

#[test]
fn foundation_stateful_proof_verifies() {
    check("stateful.json", 548, false);
}

#[test]
fn foundation_stateless_proof_verifies() {
    check("stateless.json", 5777, true);
}

#[test]
fn both_proofs_use_one_public_key() {
    assert_eq!(load("stateful.json").pubkey, load("stateless.json").pubkey);
}
