//! Synthetic P-U31 regtest recovery vector, pinned to bruce-104's public replay.
//! https://github.com/bruce-104/waystone-regtest-replay/tree/168669eeccdba68bc322b188562a5ff9438253a3
//! These are the lab's choices only. The test never loads a wallet or contacts a node.

use bdk_shrincs_walkthrough::shrincsnet::hash_to_sign;
use bdk_wallet::bitcoin::{
    absolute,
    consensus::serialize,
    hashes::{sha256, sha512, Hash, HashEngine, Hmac, HmacEngine},
    hex::FromHex,
    opcodes::all::OP_CHECKSIG,
    script::{Builder, PushBytesBuf},
    sighash::TapSighashType,
    taproot::{LeafVersion, TapLeafHash, TapNodeHash},
    transaction, Amount, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, WitnessProgram, WitnessVersion,
};

#[test]
fn stateless_backup_matches_lab_transaction_and_signed_psbt_v2() {
    // The disposable public-test-root.hex contains the chain code and seed material.
    let root = Vec::from_hex(concat!(
        "0000000000000000002083e3ffc39f8489a461646ef3178a46c84b67224988014210e347e4a3fc5a04",
        "008386e1400fe2bd94cefcaf514c1ebed52786f100250d8b08a65b8e39d99b248a"
    ))
    .unwrap();
    // The lab takes the left HMAC half directly at each step, without BIP32 scalar addition.
    let mut key = <[u8; 32]>::try_from(&root[42..]).unwrap();
    let mut chain = <[u8; 32]>::try_from(&root[9..41]).unwrap();
    for index in [360u32, 1, 0, 0, 0] {
        let mut engine = HmacEngine::<sha512::Hash>::new(&chain);
        engine.input(&[0]);
        engine.input(&key);
        engine.input(&(index | 0x8000_0000).to_be_bytes());
        let child = Hmac::from_engine(engine).to_byte_array();
        key.copy_from_slice(&child[..32]);
        chain.copy_from_slice(&child[32..]);
    }
    let mut engine = HmacEngine::<sha512::Hash>::new(b"Bitcoin SHRINCS keygen");
    engine.input(&key);
    let seed = Hmac::from_engine(engine).to_byte_array();
    let (sk, pk) = shrincs::shrincs_keygen(seed[..48].try_into().unwrap(), [0, 31]).unwrap();
    assert_eq!(
        pk,
        <[u8; 48]>::from_hex(concat!(
            "98bc2eaaad1909d8b65117ce1986daf44796740549031fce",
            "d5d5bda79ab36774f0629f9c337be37ad4e11c2bb5c77623"
        ))
        .unwrap()
    );

    // Only the public P-521 commitment is needed to prove the other branch.
    let everyday = Vec::from_hex(concat!(
        "00f32d5f39228d13f36fcd1f6ecadb196f79c5b60c97e1742fb42b80d619e46d8b",
        "f517c0f9d20ce43b59dd7f570009516f303fd94b48a72c4ac62206ff49fcddc6ea"
    ))
    .unwrap();
    let script = |tag: u8, key: &[u8]| {
        let push = PushBytesBuf::try_from([&[tag], key].concat()).unwrap();
        Builder::new().push_slice(push).push_opcode(OP_CHECKSIG).into_script()
    };
    let version = LeafVersion::from_consensus(0xc2).unwrap();
    let first = TapLeafHash::from_script(&script(2, &everyday), version);
    let backup = script(1, &pk);
    let leaf = TapLeafHash::from_script(&backup, version);
    let control = [&[0xc3][..], first.as_byte_array()].concat();
    let merkle = TapNodeHash::from_node_hashes(first.into(), leaf.into());
    let program = WitnessProgram::new(WitnessVersion::V2, merkle.as_byte_array()).unwrap();
    let coin = TxOut { value: Amount::from_sat(10001), script_pubkey: ScriptBuf::new_witness_program(&program) };
    assert_eq!(
        coin.script_pubkey,
        ScriptBuf::from_hex("5220e58b635e979c4039760acf7614992fa60c4f253196b052f1fedb5f057ecef134").unwrap()
    );
    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: "5b9719b5c5b380fcbb791a86856c0df286351bfb0858321d6606837d11486437:0".parse().unwrap(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(9001),
            script_pubkey: ScriptBuf::from_hex("5120b7bee42a89530c0c4181137494e17baecab7b2fe121c193ff15aa89176c39fc5")
                .unwrap(),
        }],
    };

    let prevouts = [coin];
    let digest = |version| hash_to_sign(&tx, 0, &prevouts, leaf, TapSighashType::Default, version).unwrap();
    let message = digest(1);
    let mut sig = shrincs::shrincs_sign(&message, b"Waystone", &sk, None, None).unwrap();
    assert_eq!(sig.len(), 5777);
    assert!(shrincs::shrincs_verify(&message, &sig, b"Waystone", &pk));
    assert!(!shrincs::shrincs_verify(&message, &sig, b"", &pk));
    assert!(!shrincs::shrincs_verify(&digest(0), &sig, b"Waystone", &pk));
    sig.push(0); // The lab includes an explicit default sighash byte.
    tx.input[0].witness = Witness::from_slice(&[sig, backup.to_bytes(), control.clone()]);
    assert_eq!(tx.vsize(), 1562);
    assert_eq!(
        sha256::Hash::hash(&serialize(&tx)).to_string(),
        "da74bff45a0bd35cbd3b8b7ea8cdd142bee9f5e45ffe59e39f1ae9b25604278d"
    );

    // Reconstruct only this BIP370 packet. The pinned rust-bitcoin PSBT type is v0.
    // The selected packet has a tap leaf script (0x15), the final packet a script witness (0x08).
    let packet_hash = |key: &[u8], value: &[u8]| {
        let field = |tag: &[u8], data: &[u8]| [serialize(&tag.to_vec()), serialize(&data.to_vec())].concat();
        let packet = [
            b"psbt\xff".to_vec(),
            field(&[2], &serialize(&tx.version)),
            field(&[3], &serialize(&tx.lock_time)),
            field(&[4], &[1]),
            field(&[5], &[1]),
            field(&[0xfb], &2u32.to_le_bytes()),
            vec![0],
            field(&[1], &serialize(&prevouts[0])),
            field(key, value),
            field(&[0x0e], &serialize(&tx.input[0].previous_output.txid)),
            field(&[0x0f], &serialize(&tx.input[0].previous_output.vout)),
            field(&[0x10], &serialize(&tx.input[0].sequence)),
            vec![0],
            field(&[3], &serialize(&tx.output[0].value)),
            field(&[4], tx.output[0].script_pubkey.as_bytes()),
            vec![0],
        ]
        .concat();
        sha256::Hash::hash(&packet).to_string()
    };
    let leaf_key = [&[0x15][..], &control].concat();
    let leaf_value = [backup.as_bytes(), &[version.to_consensus()]].concat();
    assert_eq!(packet_hash(&leaf_key, &leaf_value), "9118ed50a784be763067ba318c50273ef3d454138a998a0b13b6e4e49e9d4bee");
    assert_eq!(
        packet_hash(&[8], &serialize(&tx.input[0].witness)),
        "a83f6888688cdbc2890bbd248ada8a1b7e57e172558e2ec28bcfe8e75fa180a8"
    );
}
