//! Hashcover's three P2MR SHRINCS vectors: the entries of its node's script vectors whose comment
//! starts with `p2mr/shrincs:`, copied unchanged from two files, each under the MIT license kept
//! beside it.
//!
//! * `vectors/hashcover/p2mr_shrincs_vectors.json`, from `src/test/data/pq_script_assets.json` of
//!   `bitcoin-hashcover/bitcoin` at `a1ccb975db4e16aa95f54bbc741a4b2460e0c4b8`, the commit the
//!   `bip-checkshrincs` draft names (`bitcoin-hashcover/bips` at
//!   `8eb651586306b0163b248c2e5adea75c4aa34e00`).
//! * `vectors/shrincsnet/hashcover_p2mr_shrincs_vectors.json`, from
//!   `src/test/data/hashcover_script_assets.json` of `shrincsnet/bitcoin-dev` at
//!   `52785a92f5cbfa7af4be66354b151d7717b0b38f`, the node shrincsnet runs. That file is
//!   `pq_script_assets.json` of `bitcoin-hashcover/bitcoin` at `81b42da2ec`, unchanged. Its three
//!   entries have the same key and leaf script, in another tree and other transactions.
//!
//! Each entry is a spend in the form of Bitcoin Core's `script_assets_test`: a transaction, the
//! output it spends, and a witness their node takes or refuses. Only the data is read. None of
//! the other projects' code is built or run.

use bdk_shrincs_walkthrough::shrincsnet::{check_spend, Lock};
use bdk_wallet::bitcoin::consensus::encode::deserialize_hex;
use bdk_wallet::bitcoin::hex::FromHex;
use bdk_wallet::bitcoin::{Amount, Transaction, TxOut, Weight, Witness};

/// The verifier and the lock agree with each vector: the result their node gives, and the leaf
/// script, control byte and witness weight the walkthrough builds for the same key.
#[test]
fn the_check_agrees_with_hashcovers_p2mr_shrincs_vectors() {
    let files = [
        include_str!("vectors/hashcover/p2mr_shrincs_vectors.json"),
        include_str!("vectors/shrincsnet/hashcover_p2mr_shrincs_vectors.json"),
    ];
    for file in files {
        let vectors: serde_json::Value = serde_json::from_str(file).unwrap();
        let mut names = Vec::new();
        for vector in vectors.as_array().unwrap() {
            let name = vector["comment"].as_str().unwrap();
            assert!(vector["flags"].as_str().unwrap().split(',').any(|flag| flag == "CHECKSHRINCS"), "{name}");
            assert_eq!(vector["requires"], serde_json::json!(["CHECKSHRINCS", "P2MR"]), "{name}");
            assert_eq!(vector["index"], 0, "{name}");

            let mut tx: Transaction = deserialize_hex(vector["tx"].as_str().unwrap()).unwrap();
            let prevouts: Vec<TxOut> = vector["prevouts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|out| deserialize_hex(out.as_str().unwrap()).unwrap())
                .collect();
            let spend = vector.get("success").or_else(|| vector.get("failure")).unwrap();
            assert_eq!(spend["scriptSig"], "", "{name}");
            let items: Vec<Vec<u8>> = spend["witness"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| Vec::from_hex(item.as_str().unwrap()).unwrap())
                .collect();
            let [signature, script, control_block] = &items[..] else { panic!("{name}: not three witness items") };

            // The leaf script this walkthrough writes for their key: a push of the 48 bytes, then
            // OP_CHECKSHRINCS. Its control byte is that of version 0xC0, and BDK would be given
            // the weight of the witness as it is.
            let key: [u8; 48] = script[1..49].try_into().unwrap();
            let lock = Lock::for_hashcover_keys(&[0x02; 66], &key);
            assert_eq!(lock.shrincs_leaf.script.as_bytes(), &script[..], "{name}");
            assert_eq!((control_block.len(), control_block[0]), (33, lock.shrincs_leaf.control_block[0]), "{name}");
            tx.input[0].witness = Witness::from_slice(&items);
            let mut bare = tx.clone();
            bare.input[0].witness = Witness::new();
            // Less the marker and flag, and the count of witness items.
            let witness_weight = tx.weight() - bare.weight() - Weight::from_wu(3);
            assert_eq!(witness_weight, lock.shrincs_satisfaction_weight(signature.len()), "{name}");

            let (first_byte, size, expected) = match name {
                "p2mr/shrincs: SHRINCS key, stateful signature" => (0xFE, 548, Ok(Amount::from_sat(10_000))),
                "p2mr/shrincs: SHRINCS key, stateless signature (5777 bytes)" => {
                    (0xFF, 5777, Ok(Amount::from_sat(10_000)))
                }
                "p2mr/shrincs: SHRINCS key, invalid signature" => {
                    assert_eq!(vector["error"], "Invalid SHRINCS signature");
                    (0xFE, 548, Err("the SHRINCS signature of input 0 is not valid for this transaction".to_string()))
                }
                _ => panic!("unknown vector: {name}"),
            };
            assert_eq!((signature[0], signature.len()), (first_byte, size), "{name}");
            assert_eq!(spend == &vector["success"], expected.is_ok(), "{name}");
            assert_eq!(check_spend(&tx, &prevouts), expected, "{name}");

            // The output commits to the leaf under version 0xC0, and under no other.
            let mut other_version = tx.clone();
            other_version.input[0].witness =
                Witness::from_slice(&[signature, script, &[&[0xC3][..], &control_block[1..]].concat()]);
            let commit = Err("the output does not commit to this leaf".to_string());
            assert_eq!(check_spend(&other_version, &prevouts), commit, "{name}");
            names.push(name);
        }
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 3);
    }
}
