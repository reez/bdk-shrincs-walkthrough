//! `cargo run`: a BDK wallet receives and spends SHRINCS coins. Where a step has an ordinary BDK
//! call, it makes that call first and prints what the library answers; then it does the step by hand.
//!
//! DEMOWARE. Never for real funds.

use std::time::{Duration, Instant};

use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_shrincs_walkthrough::wallet::{build_payment, check_spend, shared_key_address, show_payment, Lock, WatchList};
use bdk_shrincs_walkthrough::{bump, pay, psbt, today, Payment};
use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{absolute, Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use bdk_wallet::{KeychainKind, Wallet};

/// BDK's own test descriptors: an ordinary wallet, used here to build transactions.
const EXTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
const INTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";

const COINS: [u64; 3] = [60_000, 100_000, 150_000];
const PAY: u64 = 200_000;

fn line(label: &str, text: impl AsRef<str>) {
    println!("   {label:<13} {}", text.as_ref());
}

fn answer<T>(result: Result<T, String>) -> String {
    result.err().unwrap_or_else(|| "it worked".into())
}

fn ordinary_wallet() -> Wallet {
    Wallet::create(EXTERNAL, INTERNAL).network(Network::Regtest).create_wallet_no_persist().expect("valid descriptors")
}

/// A made-up transaction paying `sats` to `lock`.
fn fund(lock: &Lock, sats: u64, n: u8) -> Transaction {
    let from =
        TxIn { previous_output: OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 0 }, ..Default::default() };
    let to = TxOut { value: Amount::from_sat(sats), script_pubkey: lock.script_pubkey.clone() };
    Transaction { version: Version::TWO, lock_time: absolute::LockTime::ZERO, input: vec![from], output: vec![to] }
}

/// A signer with three funded keys, the second of which has already signed five times.
/// Also returns how long the signer took to make the three keys.
fn setup(policy: Policy) -> (Signer, WatchList, Vec<Transaction>, Vec<[u8; 48]>, Duration) {
    let mut signer = Signer::new([0x42; 32], policy);
    let mut watch = WatchList::default();
    let (mut funding, mut keys, mut keygen) = (Vec::new(), Vec::new(), Duration::ZERO);
    for (n, sats) in COINS.into_iter().enumerate() {
        let started = Instant::now();
        let key = signer.new_key();
        keygen += started.elapsed();
        let lock = watch.add(&key);
        funding.push(fund(&lock, sats, n as u8));
        keys.push(lock.key);
    }
    for n in 0..5 {
        let size = signer.next_signature_size(&keys[1]).expect("known key");
        signer.sign(&keys[1], [n; 32], size).expect("signs");
    }
    (signer, watch, funding, keys, keygen)
}

/// The demo pays the host wallet's own first address.
fn pay_to(host: &Wallet) -> ScriptBuf {
    host.peek_address(KeychainKind::External, 0).script_pubkey()
}

fn rate(sat_per_vb: u64) -> FeeRate {
    FeeRate::from_sat_per_vb(sat_per_vb).expect("valid fee rate")
}

/// The same payment under a different signer policy, for the comparison table.
fn compare(policy: Policy, restored: bool) -> Payment {
    let (mut signer, mut watch, funding, _, _) = setup(policy);
    funding.iter().for_each(|tx| watch.see(tx));
    if restored {
        signer.restore_from_seed();
    }
    let mut host = ordinary_wallet();
    let to = pay_to(&host);
    pay(&mut host, &mut watch, &mut signer, to, Amount::from_sat(PAY), rate(5)).expect("payment works")
}

// One source line per printed line, so the code reads next to its output.
#[rustfmt::skip]
fn main() {
    println!("A BDK wallet receives and spends coins locked to SHRINCS keys held by a signer.");
    println!("bdk_wallet 3.2.1, unmodified. DEMOWARE: never for real funds.\n");

    let mut host = ordinary_wallet();

    println!("1. HOLD THE KEY");
    let (mut signer, mut watch, funding, keys, keygen) = setup(Policy::Stateful);
    let per_key = keygen.as_millis() / COINS.len() as u128;
    let first_key = keys[0];
    line("BDK today", "Wallet::create_single(\"tr(<unspendable>,pk(<SHRINCS key>))\")");
    line("", format!("-> {}", answer(today::create_wallet(&first_key))));
    line("here", format!("the signer hands over {} public keys, about {per_key} ms each. There is no xpub,", COINS.len()));
    line("", format!("so BDK's usual 25-address lookahead would cost about {} ms per keychain (a wallet usually has two).", per_key * 25));
    let secp = Secp256k1::new();
    let xpub = Xpub::from_priv(&secp, &Xpriv::new_master(Network::Regtest, &[7; 32]).expect("valid seed"));
    let started = Instant::now();
    let addresses: Vec<_> = (0..25).map(|index| shared_key_address(&secp, &xpub, index, &first_key)).collect();
    line("other model", format!("an xpub plus ONE shared SHRINCS key: {} addresses in {:.1} ms, no signer needed.", addresses.len(), started.elapsed().as_secs_f64() * 1000.0));
    line("", "Cost: once coins are spent the post-quantum way, the shared key links them and they share one counter.");
    line("fix lives in", "rust-miniscript (keys and leaf versions in descriptors); a key-derivation standard (drafts only)\n");

    println!("2. RECEIVE");
    line("BDK today", "no call to make: a Wallet watches only the scripts its descriptors derive,");
    line("", "and these keys come one by one from the signer.");
    funding.iter().for_each(|tx| watch.see(tx));
    line("here", format!("bdk_chain's SpkTxOutIndex watches the scripts as a plain list: {} coins, {} sats", watch.coins().len(), watch.balance().to_sat()));
    line("fix lives in", "bdk_wallet (a keychain that is a list, not a descriptor), for a fresh key per address.");
    line("", "With an xpub and a shared key, a new kind of descriptor would do.\n");

    println!("3. BUILD THE PAYMENT");
    line("BDK today", "prices each coin from its descriptor (max_weight_to_satisfy). There is no descriptor,");
    line("", "and the size of a SHRINCS signature depends on the signer's counter, not on the script.");
    let mut candidates = Vec::new();
    for coin in watch.coins() {
        let size = signer.next_signature_size(&coin.lock.key).expect("known key");
        let label = if candidates.is_empty() { "here" } else { "" };
        line(label, format!("wallet asks, signer answers (read-only): the {}-sat coin needs {size} bytes", coin.txout.value.to_sat()));
        candidates.push((coin, size));
    }
    let change = watch.add(&signer.new_key());
    let to = pay_to(&host);
    let (unsigned, spent) = build_payment(&mut host, &candidates, to, Amount::from_sat(PAY), &change, rate(5)).expect("BDK builds it");
    let picked: Vec<String> = spent.iter().map(|(coin, _)| coin.txout.value.to_sat().to_string()).collect();
    line("", format!("BDK's coin selection picks {} and builds at 5 sat/vB: fee {} sats", picked.join(" + "), unsigned.fee().expect("known inputs").to_sat()));
    line("fix lives in", "open. A descriptor can only give the 5777-byte worst case. The real size is known to the signer,");
    line("", "and where it should enter (rust-miniscript, bdk_wallet or bdk_tx) is undecided. Also, bdk_wallet's");
    line("", "TxBuilder cannot choose among coins it does not own; bdk_tx 0.2.0 already can, given their weights.\n");

    println!("4. ASK THE SIGNER");
    let request = psbt::request(unsigned, &spent, &change);
    let (response, review) = psbt::review_and_sign(&request, &mut signer).expect("the signer signs");
    let signature = vec![0u8; review.signature_bytes[0]];
    let (as_key, as_signature) = today::standard_psbt_fields(&first_key, &signature);
    line("BDK today", format!("the PSBT taproot fields -> key: {}; signature: {}", answer(as_key), answer(as_signature)));
    line("here", format!("a PSBT with 3 made-up fields goes out ({} bytes) and comes back signed ({} bytes)", request.len(), response.len()));
    for (address, amount) in &review.payments {
        line("", format!("signer shows: pay {} sats to {address}", amount.to_sat()));
    }
    line("", format!("signer shows: {} sats change, to a key it recognizes as its own; fee {} sats", review.change.to_sat(), review.fee.to_sat()));
    line("", format!("signer signs: {:?} bytes", review.signature_bytes));
    line("fix lives in", "the PSBT standard (new fields for hash-based keys and signatures), then rust-bitcoin's types for them;");
    line("", "signer makers\n");

    println!("5. FINISH");
    line("BDK today", "Wallet::finalize_psbt only finishes coins the wallet has a descriptor for (step 1).");
    line("", format!("rust-miniscript's own PSBT finalizer -> {}", answer(today::finalize(&response))));
    let (tx, prevouts) = psbt::finish(&response).expect("signatures are in place");
    check_spend(&tx, &prevouts).expect("the spend is valid");
    let first = Payment { tx, prevouts, spent, change, review };
    line("here", "the witness is put together by hand: signature, leaf script, control block");
    line("", format!("spend is valid: {} vB, paid {:.2} sat/vB (target 5)", first.tx.vsize(), first.fee_rate()));
    line("fix lives in", "rust-miniscript (its finalizer skips every leaf that is not version 0xC0), once it has the keys");
    line("", "from step 1 and the PSBT fields from step 4\n");

    println!("6. FEE BUMP");
    let spent_key = first.spent[0].0.lock.key;
    let left = signer.one_time_keys_left(&spent_key);
    show_payment(&mut host, &first.tx, &first.prevouts).expect("a valid spend");
    let by_bdk = today::fee_bump(&mut host, &first.tx, &first.change, rate(10)).expect("BDK builds it");
    let fee_by_bdk = by_bdk.fee().expect("known inputs").to_sat();
    let refusal = psbt::review_and_sign(&psbt::request(by_bdk, &first.spent, &first.change), &mut signer).expect_err("the signatures have grown");
    line("BDK today", "Wallet::build_fee_bump, once shown the payment and told which output is change, sets the fee");
    line("", format!("for the signatures it is replacing: {:?} bytes", first.review.signature_bytes));
    line("", format!("-> {refusal}"));
    let bumped = bump(&mut host, &mut signer, &first, rate(10)).expect("replacement works");
    line("here", "the wallet asks the signer again and hands BDK each coin once more, with its new size");
    line("", format!("and its leaf script, which BDK's bump leaves out: {:?} bytes", bumped.review.signature_bytes));
    line("", format!("replacement is valid: {} vB, paid {:.2} sat/vB (target 10)", bumped.tx.vsize(), bumped.fee_rate()));
    line("", format!("Had the signer signed anyway, BDK's fee would have paid {:.2} sat/vB.", fee_by_bdk as f64 / bumped.tx.vsize() as f64));
    let left_now = signer.one_time_keys_left(&spent_key);
    signer.restore_from_seed();
    let lost = bump(&mut host, &mut signer, &first, rate(10)).expect("replacement works");
    line("", format!("Had it also lost its count, {:.2} sat/vB, less than the {:.2} of the payment it replaces.", fee_by_bdk as f64 / lost.tx.vsize() as f64, first.fee_rate()));
    line("", format!("Signing again cost one more one-time key per coin ({left} -> {left_now} left on the first)."));
    line("fix lives in", "as step 3: the size has to come from the signer before BDK sets the fee\n");

    println!("SMALL SIGNATURES OR NO STATE? The same payment, three signers:");
    let rows = [
        ("counter kept (a device)", compare(Policy::Stateful, false), "a counter that must never roll back"),
        ("always stateless (a software wallet)", compare(Policy::StatelessOnly, false), "nothing"),
        ("counter lost (restored from seed)", compare(Policy::Stateful, true), "nothing left to keep"),
    ];
    let baseline = rows[0].1.review.fee.to_sat() as f64;
    println!("   {:<38} {:>12} {:>7} {:>10} {:>6}   has to store", "", "signatures", "vB", "fee sats", "");
    for (name, payment, stores) in &rows {
        let sizes: Vec<String> = payment.review.signature_bytes.iter().map(usize::to_string).collect();
        let fee = payment.review.fee.to_sat();
        println!("   {name:<38} {:>12} {:>7} {fee:>10} {:>5.1}x   {stores}", sizes.join("+"), payment.tx.vsize(), fee as f64 / baseline);
    }
    println!("\nSpends are checked by this demo's own verifier. No Bitcoin node knows these rules yet.");
}
