//! Hybrid spend vectors from `src/test/data/p2mr_hybrid_secp256k1_vectors.json` in
//! `shrincsnet/bitcoin-dev` at `d8b7845`.

use bdk_shrincs_walkthrough::shrincsnet::{check_spend, hash_to_sign, Lock};
use bdk_wallet::bitcoin::consensus::encode::deserialize_hex;
use bdk_wallet::bitcoin::hex::FromHex;
use bdk_wallet::bitcoin::sighash::TapSighashType;
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash};
use bdk_wallet::bitcoin::{ScriptBuf, Transaction, TxOut, XOnlyPublicKey};

/// Checks the leaf script, signature hash and finished spend against their four ECC hybrid vectors.
#[test]
fn the_hybrid_leaf_matches_shrincsnets_ecc_vectors() {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("vectors/shrincsnet/p2mr_hybrid_secp256k1_vectors.json")).unwrap();
    let keys = &data["keys"];
    let p521 = <[u8; 66]>::from_hex(keys["p521_pubkey"].as_str().unwrap()).unwrap();
    let secp: XOnlyPublicKey = keys["secp256k1_pubkey"].as_str().unwrap().parse().unwrap();
    let shrincs = <[u8; 48]>::from_hex(keys["shrincs_pubkey"].as_str().unwrap()).unwrap();
    let lock = Lock::for_hybrid_keys(&p521, secp, &shrincs);

    let mut checked = 0;
    for vector in data["vectors"].as_array().unwrap().iter().filter(|v| v["leaf_version"] == 0xc4) {
        let name = vector["comment"].as_str().unwrap();
        let script = ScriptBuf::from_hex(vector["leaf_script"].as_str().unwrap()).unwrap();
        assert_eq!(lock.p521_leaf.script, script, "{name}");
        let prevouts: Vec<TxOut> = vector["prevouts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|out| deserialize_hex(out.as_str().unwrap()).unwrap())
            .collect();
        let unsigned = deserialize_hex(vector["unsigned_tx"].as_str().unwrap()).unwrap();
        let leaf = TapLeafHash::from_script(&script, LeafVersion::from_consensus(0xc4).unwrap());
        let hash_type =
            TapSighashType::from_consensus_u8(vector["hash_type"].as_u64().unwrap().try_into().unwrap()).unwrap();
        let input = vector["input_index"].as_u64().unwrap().try_into().unwrap();
        let hash = hash_to_sign(&unsigned, input, &prevouts, leaf, hash_type, 0x06).unwrap();
        assert_eq!(hash, <[u8; 32]>::from_hex(vector["sighash"].as_str().unwrap()).unwrap(), "{name}");

        let tx: Transaction = deserialize_hex(vector["tx"].as_str().unwrap()).unwrap();
        let expected = match name {
            "ECC 98-byte key, SIGHASH_DEFAULT (196-byte signature)" => Ok(()),
            // Their node takes SIGHASH_ALL. The demo only takes SIGHASH_DEFAULT for the ECC leaf.
            "ECC 98-byte key, SIGHASH_ALL (197-byte signature)" => Err("the hybrid signature is not 196 bytes"),
            "invalid: ECC 98-byte key, P-521 signs the bare sighash" => {
                Err("the P-521 signature of input 0 is not valid for this transaction")
            }
            "invalid: ECC 98-byte key, signed with key_version 0" => {
                Err("the secp256k1 signature of input 0 is not valid for this transaction")
            }
            _ => panic!("unknown ECC vector: {name}"),
        };
        assert_eq!(check_spend(&tx, &prevouts).map(drop), expected.map_err(str::to_owned), "{name}");
        checked += 1;
    }
    assert_eq!(checked, 4);
}
