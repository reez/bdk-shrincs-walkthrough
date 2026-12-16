//! Offline comparison with synthetic coins only. Prints signed weights, actual fees,
//! and one-input funding boundaries. Run with `cargo run --example compare_hashcover`.
use bdk_shrincs_walkthrough::shrincsnet::{
    check_spend, sign_p521, sign_shrincs, HashcoverLock, Lock, CONTEXT, HASHCOVER_CONTEXT,
};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_wallet::bitcoin::{
    hashes::Hash, psbt, Address, Amount, FeeRate, Network, OutPoint, ScriptBuf, Sequence, TxOut, Txid,
};
use bdk_wallet::{error::CreateTxError, TxOrdering, Wallet};
use std::str::FromStr;

const EXTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
const INTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Design {
    P521Flagged,
    P521Hashcover,
    SecpHashcover,
}

enum Tree {
    P521(Lock),
    Secp(HashcoverLock),
}

impl Design {
    fn tree(self, signer: &mut Signer) -> Tree {
        match self {
            Self::P521Flagged => {
                Tree::P521(Lock::for_keys(&signer.new_p521_key(), &signer.new_key_with_context(CONTEXT)))
            }
            Self::P521Hashcover => Tree::P521(Lock::for_hashcover_keys(
                &signer.new_p521_key(),
                &signer.new_key_with_context(HASHCOVER_CONTEXT),
            )),
            Self::SecpHashcover => Tree::Secp(HashcoverLock::for_keys(
                signer.new_secp256k1_key(),
                &signer.new_key_with_context(HASHCOVER_CONTEXT),
            )),
        }
    }
}

impl Tree {
    fn script(&self) -> ScriptBuf {
        match self {
            Self::P521(lock) => lock.script_pubkey.clone(),
            Self::Secp(lock) => lock.script_pubkey().to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Path {
    Everyday,
    FirstStateful,
    Stateless,
}

fn main() {
    let mut wallet = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    let pay = Address::from_str("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
        .unwrap()
        .require_network(Network::Signet)
        .unwrap()
        .script_pubkey();
    let outpoint = OutPoint { txid: Txid::from_byte_array([51; 32]), vout: 0 };
    println!("design,path,rate,send,input,outputs,change,fee,weight_wu,additional_input_wu,witness_item,script,control,one_less");
    for design in [Design::P521Flagged, Design::P521Hashcover, Design::SecpHashcover] {
        for path in [Path::Everyday, Path::FirstStateful, Path::Stateless] {
            for rate in [1, 3, 4, 5, 10] {
                for send in [60000, 294, 1000] {
                    // A separate synthetic key per spend, including each use of index zero.
                    let mut seed = [42; 32];
                    seed[..3].copy_from_slice(&[design as u8, path as u8, rate as u8]);
                    seed[3..11].copy_from_slice(&u64::to_le_bytes(send));
                    let policy = if path == Path::FirstStateful { Policy::Stateful } else { Policy::StatelessOnly };
                    let mut signer = Signer::new(seed, policy);
                    let tree = design.tree(&mut signer);
                    let change = design.tree(&mut signer).script();
                    let script_pubkey = tree.script();
                    let key = match &tree {
                        Tree::P521(lock) => &lock.shrincs_key,
                        Tree::Secp(lock) => lock.shrincs_key(),
                    };
                    let size = signer.next_signature_size(key).unwrap();
                    let weight = match (&tree, path) {
                        (Tree::P521(lock), Path::Everyday) => lock.p521_satisfaction_weight(),
                        (Tree::Secp(lock), Path::Everyday) => lock.secp256k1_satisfaction_weight(),
                        (Tree::P521(lock), _) => lock.shrincs_satisfaction_weight(size),
                        (Tree::Secp(lock), _) => lock.shrincs_satisfaction_weight(size),
                    };
                    let mut build = |value| {
                        let prevout = TxOut { value: Amount::from_sat(value), script_pubkey: script_pubkey.clone() };
                        let input = psbt::Input { witness_utxo: Some(prevout), ..Default::default() };
                        let mut builder = wallet.build_tx();
                        builder
                            .add_foreign_utxo_with_sequence(outpoint, input, weight, Sequence::ENABLE_RBF_NO_LOCKTIME)
                            .unwrap();
                        builder
                            .manually_selected_only()
                            .only_witness_utxo()
                            .ordering(TxOrdering::Untouched)
                            .add_recipient(pay.clone(), Amount::from_sat(send))
                            .drain_to(change.clone())
                            .fee_rate(FeeRate::from_sat_per_vb(rate).unwrap());
                        builder.finish()
                    };
                    let mut value = 100000;
                    let boundary = send != 60000;
                    if boundary {
                        let mut low = send;
                        while low + 1 < value {
                            let mid = (low + value) / 2;
                            match build(mid) {
                                Ok(_) => value = mid,
                                Err(CreateTxError::CoinSelection(_)) => low = mid,
                                Err(err) => panic!("{err}"),
                            }
                        }
                        assert!(matches!(build(value - 1), Err(CreateTxError::CoinSelection(_))));
                    }
                    let psbt = build(value).unwrap();
                    let bytes = psbt.serialize();
                    let (tx, fee) = match (&tree, path) {
                        (Tree::P521(lock), Path::Everyday) => sign_p521(&signer, &bytes, lock),
                        (Tree::Secp(lock), Path::Everyday) => lock.sign_secp256k1(&signer, &bytes),
                        (Tree::P521(lock), _) => sign_shrincs(&mut signer, &bytes, lock, size),
                        (Tree::Secp(lock), _) => lock.sign_shrincs(&mut signer, &bytes, size),
                    }
                    .unwrap();
                    let fee = fee.to_sat();
                    let weight = weight.to_wu();
                    let prevout = psbt.inputs[0].witness_utxo.clone().unwrap();
                    assert_eq!(tx.compute_txid(), psbt.unsigned_tx.compute_txid());
                    assert_eq!(tx.output[0].script_pubkey, pay);
                    assert_eq!(tx.output[0].value.to_sat(), send);
                    assert_eq!(fee, check_spend(&tx, &[prevout]).unwrap().to_sat());
                    assert_eq!(fee, psbt.fee().unwrap().to_sat());
                    assert_eq!(tx.output.len(), if boundary { 1 } else { 2 });
                    if !boundary {
                        assert_eq!(tx.output[1].script_pubkey, change);
                    }
                    let items = tx.input[0].witness.to_vec();
                    let wu = tx.weight().to_wu();
                    // Excludes the three witness items. Change adds a 43-byte P2MR output.
                    assert_eq!(wu, if boundary { 331 } else { 503 } + weight);
                    if rate == 4 {
                        assert_eq!(wu, fee);
                    }
                    println!(
                        "{design:?},{path:?},{rate},{send},{value},{},{},{},{wu},{},{},{},{},{}",
                        tx.output.len(),
                        value - send - fee,
                        fee,
                        165 + weight,
                        items[0].len(),
                        items[1].len(),
                        items[2].len(),
                        if boundary { "insufficient" } else { "n/a" }
                    );
                }
            }
        }
    }
}
