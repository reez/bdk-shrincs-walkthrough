//! `cargo run --example bdk_tx`: the walkthrough's payment and its fee bump once more, built by
//! `bdk_tx 0.2.0` with no `Wallet`. The building is in `src/with_bdk_tx.rs`.
//!
//! DEMOWARE. Never for real funds.

use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_shrincs_walkthrough::wallet::WatchList;
use bdk_shrincs_walkthrough::with_bdk_tx;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    absolute, Amount, FeeRate, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, WPubkeyHash,
};

const COINS: [u64; 3] = [60_000, 100_000, 150_000];
const PAY: u64 = 200_000;

fn line(label: &str, text: impl AsRef<str>) {
    println!("   {label:<13} {}", text.as_ref());
}

fn rate(sat_per_vb: u64) -> FeeRate {
    FeeRate::from_sat_per_vb(sat_per_vb).expect("valid fee rate")
}

/// The same start as `cargo run`: a signer with three funded keys, the second of which has already
/// signed five times, and a watch list that has seen the funding.
fn setup() -> (Signer, WatchList) {
    let mut signer = Signer::new([0x42; 32], Policy::Stateful);
    let mut watch = WatchList::default();
    let mut keys = Vec::new();
    for (n, sats) in COINS.into_iter().enumerate() {
        let lock = watch.add(&signer.new_key());
        let from = TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([n as u8; 32]), vout: 0 },
            ..Default::default()
        };
        let to = TxOut { value: Amount::from_sat(sats), script_pubkey: lock.script_pubkey.clone() };
        let funding = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![from],
            output: vec![to],
        };
        watch.see(&funding);
        keys.push(lock.key);
    }
    for n in 0..5 {
        let size = signer.next_signature_size(&keys[1]).expect("known key");
        signer.sign(&keys[1], [n; 32], size).expect("signs");
    }
    (signer, watch)
}

// One source line per printed line, so the code reads next to its output.
#[rustfmt::skip]
fn main() {
    println!("The walkthrough's payment and its fee bump, built by bdk_tx 0.2.0 with no Wallet.");
    println!("bdk_tx is the crate behind bdk_wallet's unstable create_psbt. DEMOWARE: never for real funds.\n");

    let (mut signer, mut watch) = setup();
    // A made-up address of the kind `cargo run` pays (P2WPKH).
    let pay_to = ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros());
    let first = with_bdk_tx::pay(&mut watch, &mut signer, pay_to, Amount::from_sat(PAY), rate(5)).expect("bdk_tx builds it");
    let picked: Vec<String> = first.spent.iter().map(|(coin, _)| coin.txout.value.to_sat().to_string()).collect();
    line("payment", format!("bdk_tx picks {} by lowest fee, which counts each coin's signature size", picked.join(" + ")));
    line("", "(step 3 of cargo run picks largest first, so it picks differently):");
    line("", format!("{:?} bytes, {} vB, paid {:.2} sat/vB (target 5)", first.review.signature_bytes, first.tx.vsize(), first.fee_rate()));
    let bumped = with_bdk_tx::bump(&mut signer, &first, rate(10)).expect("bdk_tx builds the replacement");
    line("fee bump", "bdk_tx is told the old payment's weight and fee, and is never shown the payment:");
    line("", format!("{:?} bytes, {} vB, paid {:.2} sat/vB (target 10)", bumped.review.signature_bytes, bumped.tx.vsize(), bumped.fee_rate()));
    line("2 WU short", "both times: bdk_tx calls a coin handed in as a PSBT input segwit only once it has a final witness");
    line("still needed", "every size from the signer, and steps 1, 2, 4 and 5 by hand");
}
