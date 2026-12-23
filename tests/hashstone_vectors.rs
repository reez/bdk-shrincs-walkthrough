//! Selected single-key spends and all packed66 examples from bitcoin-hashstone/bips at
//! 621d3bb8e3ccf8643a1313177a997361cb538d52. Only the published data is used.

use bdk_wallet::bitcoin::hex::FromHex;

#[test]
fn packed66_signing_and_verification() {
    let mut valid = 0;
    let rows = include_str!("vectors/hashstone/test-vectors.csv").lines().skip(1);
    assert_eq!(rows.clone().count(), 23);
    for row in rows {
        // The final comment can contain commas. The other columns are hex, integers or booleans.
        let fields: Vec<_> = row.splitn(8, ',').collect();
        let decode = |i: usize| Vec::from_hex(fields[i]).unwrap();
        let (public, message, signature) = (decode(2), decode(4), decode(5));
        let expected = fields[6] == "TRUE";
        assert_eq!(p521_schnorr::packed66::verify(&public, &message, &signature), expected, "{}", fields[7]);
        if expected {
            let secret = p521_schnorr::SecretKey::from_bytes(&decode(1).try_into().unwrap()).unwrap();
            let prepared = secret.prepare();
            assert_eq!(prepared.packed_public_key().as_slice(), public);
            let signed = prepared.sign_packed(&message, &decode(3).try_into().unwrap()).unwrap();
            assert_eq!(signed.as_slice(), signature);
            assert!(!p521_schnorr::verify(&public, &message, &signature));
            valid += 1;
        }
    }
    assert_eq!(valid, 5);
}

#[test]
fn single_key_checksig_spends() {
    use bdk_shrincs_walkthrough::hashstone::check_input;
    use bdk_wallet::bitcoin::{consensus::encode::deserialize_hex, Transaction, TxOut, Witness};

    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("vectors/hashstone/test-vectors.json")).unwrap();
    assert_eq!(vectors.len(), 53);
    for vector in vectors {
        let name = vector["comment"].as_str().unwrap();
        let mut tx: Transaction = deserialize_hex(vector["tx"].as_str().unwrap()).unwrap();
        let prevouts: Vec<TxOut> = vector["prevouts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|out| deserialize_hex(out.as_str().unwrap()).unwrap())
            .collect();
        let index = vector["index"].as_u64().unwrap() as usize;
        let valid = vector.get("success").is_some();
        let spend = if valid { &vector["success"] } else { &vector["failure"] };
        assert_eq!(spend["scriptSig"], "");
        let witness: Vec<_> = spend["witness"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| Vec::from_hex(item.as_str().unwrap()).unwrap())
            .collect();
        tx.input[index].witness = Witness::from_slice(&witness);
        let check = check_input(&tx, index, &prevouts);
        if name.starts_with("c2/unknown:") {
            // Consensus would accept the old flagged key with a nonempty signature.
            // A wallet must never mistake that for verification of a SHRINCS signature.
            assert!(valid);
            let key = witness[1][2..50].try_into().unwrap();
            let original = bdk_shrincs_walkthrough::wallet::Lock::for_key(&key);
            assert_eq!(original.leaf_script.as_bytes(), witness[1]);
            assert_eq!(check.unwrap_err(), "unknown Hashstone key length");
        } else {
            assert_eq!(check.is_ok(), valid, "{name}: {check:?}");
        }
    }
}
