//! The claims `cargo run` prints, as tests.
//!
//! The `today_*` tests assert what the ordinary library calls answer with `bdk_wallet 3.2.1`.

use std::sync::Arc;

use bdk_shrincs_walkthrough::signer::{Policy, Refused, Signer};
use bdk_shrincs_walkthrough::wallet::{
    build_fee_bump, build_payment, check_spend, shared_key_address, show_payment, Coin, Lock, WatchList,
};
use bdk_shrincs_walkthrough::{bump, pay, psbt, today, with_bdk_tx, Payment};
use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::psbt::raw::ProprietaryKey;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bdk_wallet::bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    absolute, Amount, BlockHash, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Transaction, TxIn, TxOut, Txid, Weight,
};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime};
use bdk_wallet::{KeychainKind, Update, Wallet};

const EXTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
const INTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";
const PAY: Amount = Amount::from_sat(200_000);

/// Everything a test needs: an ordinary BDK wallet, a signer with three funded keys (the second
/// has already signed five times), and the watch list that has seen the funding.
struct World {
    host: Wallet,
    signer: Signer,
    watch: WatchList,
    keys: Vec<[u8; 48]>,
}

fn world(policy: Policy) -> World {
    let host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Regtest).create_wallet_no_persist().unwrap();
    let mut signer = Signer::new([0x42; 32], policy);
    let mut watch = WatchList::default();
    let mut keys = Vec::new();
    for (n, sats) in [60_000, 100_000, 150_000].into_iter().enumerate() {
        let lock = watch.add(&signer.new_key());
        let from = TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([n as u8; 32]), vout: 0 },
            ..Default::default()
        };
        let to = TxOut { value: Amount::from_sat(sats), script_pubkey: lock.script_pubkey.clone() };
        watch.see(&Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![from],
            output: vec![to],
        });
        keys.push(lock.key);
    }
    for n in 0..5 {
        let size = signer.next_signature_size(&keys[1]).unwrap();
        signer.sign(&keys[1], [n; 32], size).unwrap();
    }
    World { host, signer, watch, keys }
}

impl World {
    fn pay_to(&self) -> ScriptBuf {
        self.host.peek_address(KeychainKind::External, 0).script_pubkey()
    }

    /// Every coin with the size the signer says its next signature will have.
    fn candidates(&self) -> Vec<(Coin, usize)> {
        let sized = |coin: Coin| (self.signer.next_signature_size(&coin.lock.key).unwrap(), coin);
        self.watch.coins().into_iter().map(sized).map(|(size, coin)| (coin, size)).collect()
    }

    /// Builds the payment with BDK, with change going to `change`.
    fn build(&mut self, candidates: &[(Coin, usize)], change: &Lock) -> (Psbt, Vec<(Coin, usize)>) {
        let to = self.pay_to();
        build_payment(&mut self.host, candidates, to, PAY, change, rate(5)).unwrap()
    }

    /// The one-time keys left on each of the three funded keys.
    fn keys_left(&self) -> Vec<u128> {
        self.keys.iter().map(|key| self.signer.one_time_keys_left(key)).collect()
    }
}

fn rate(sat_per_vb: u64) -> FeeRate {
    FeeRate::from_sat_per_vb(sat_per_vb).unwrap()
}

// ---- 1. Hold the key ----

#[test]
fn today_bdk_wallet_cannot_be_created_with_a_shrincs_key() {
    let key = Signer::new([1; 32], Policy::Stateful).new_key();
    let answer = today::create_wallet(&key).unwrap_err();
    assert!(answer.contains("Public keys must be 64/66/130 characters"), "{answer}");
}

#[test]
fn a_lock_is_the_drafts_leaf_under_the_unspendable_key() {
    let lock = Lock::for_key(&[7; 48]);
    // <0x01 || key> OP_CHECKSIG: a 49-byte push of the flag and the key, then the opcode.
    assert_eq!(lock.leaf_script.as_bytes(), [&[49, 0x01][..], &[7; 48], &[0xac]].concat());
    assert_eq!(lock.control_block.leaf_version.to_consensus(), 0xC2);
    let internal_key = lock.control_block.internal_key.to_string();
    assert_eq!(internal_key, "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0");
}

#[test]
fn shared_key_addresses_need_no_signer() {
    let key = Signer::new([1; 32], Policy::Stateful).new_key();
    let secp = Secp256k1::new();
    let xpub = Xpub::from_priv(&secp, &Xpriv::new_master(Network::Regtest, &[7; 32]).unwrap());
    let addresses: Vec<_> = (0..25).map(|index| shared_key_address(&secp, &xpub, index, &key)).collect();
    let mut distinct = addresses.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), 25);
    assert_eq!(addresses[3], shared_key_address(&secp, &xpub, 3, &key));
}

// ---- 2. Receive ----

#[test]
fn bdk_chain_finds_every_coin_from_a_plain_list_of_scripts() {
    let w = world(Policy::Stateful);
    assert_eq!(w.watch.coins().len(), 3);
    assert_eq!(w.watch.balance(), Amount::from_sat(310_000));
}

// ---- 3. Build the payment ----

#[test]
fn asking_for_sizes_uses_nothing_up() {
    let w = world(Policy::Stateful);
    let before: Vec<u128> = w.keys.iter().map(|key| w.signer.one_time_keys_left(key)).collect();
    assert_eq!(before, [32, 27, 32]);
    for _ in 0..10 {
        w.candidates();
    }
    let after: Vec<u128> = w.keys.iter().map(|key| w.signer.one_time_keys_left(key)).collect();
    assert_eq!(before, after);
}

#[test]
fn asking_first_hits_the_fee_target_with_every_kind_of_signer() {
    for (policy, restored) in [(Policy::Stateful, false), (Policy::StatelessOnly, false), (Policy::Stateful, true)] {
        let mut w = world(policy);
        if restored {
            w.signer.restore_from_seed();
        }
        let to = w.pay_to();
        let payment = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
        assert_eq!(payment.tx.input.len(), 2, "BDK picked the two largest coins");
        // The rows of the table `cargo run` ends with.
        let counted = policy == Policy::Stateful && !restored;
        assert_eq!(payment.review.signature_bytes, if counted { [548, 628] } else { [5777, 5777] });
        let vb_and_fee = (payment.tx.vsize(), payment.review.fee.to_sat());
        assert_eq!(vb_and_fee, if counted { (506, 2528) } else { (3100, 15501) });
        // The signatures are exactly the size the fee was set for, so the rate is on target
        // (within rounding of the virtual size).
        assert!((4.95..=5.05).contains(&payment.fee_rate()), "{policy:?} restored={restored}: {}", payment.fee_rate());
    }
}

#[test]
fn the_builder_agrees_with_the_coin_selection_to_the_sat() {
    // With BDK's default selection inside the builder, these two amounts came out one sat short.
    for sats in [247_687, 306_684] {
        let mut w = world(Policy::Stateful);
        let to = w.pay_to();
        pay(&mut w.host, &mut w.watch, &mut w.signer, to, Amount::from_sat(sats), rate(5)).unwrap();
    }
}

#[test]
fn a_wallet_that_guesses_the_size_is_refused_before_anything_is_signed() {
    let mut w = world(Policy::Stateful);
    let guessed = w.candidates(); // sizes asked while the counters were intact
    w.signer.restore_from_seed(); // ...and then the device is restored: every signature is now 5777 bytes
    let change = w.watch.add(&w.signer.new_key());
    let (unsigned, spent) = w.build(&guessed, &change);
    let refusal = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("SizeChanged { now: 5777 }"), "{refusal}");
}

#[test]
fn a_refused_payment_uses_no_one_time_key_on_any_input() {
    let mut w = world(Policy::Stateful);
    let stale = w.candidates();
    // Only the 100000-sat coin's counter moves after the wallet asked. It is the SECOND input.
    let now = w.signer.next_signature_size(&w.keys[1]).unwrap();
    w.signer.sign(&w.keys[1], [0xaa; 32], now).unwrap();
    let change = w.watch.add(&w.signer.new_key());
    let (unsigned, spent) = w.build(&stale, &change);
    assert_eq!([spent[0].0.lock.key, spent[1].0.lock.key], [w.keys[2], w.keys[1]]);

    let refusal = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("SizeChanged { now: 644 }"), "{refusal}");
    // The first input was fine, and still nothing of its key was used.
    assert_eq!(w.signer.one_time_keys_left(&w.keys[2]), 32);
}

// ---- 4. Ask the signer ----

#[test]
fn today_psbt_taproot_fields_cannot_carry_a_shrincs_key_or_signature() {
    let (as_key, as_signature) = today::standard_psbt_fields(&[9; 48], &[0; 548]);
    let (as_key, as_signature) = (as_key.unwrap_err(), as_signature.unwrap_err());
    assert!(as_key.contains("malformed public key"), "{as_key}");
    assert!(as_signature.contains("invalid taproot signature size"), "{as_signature}");
}

#[test]
fn the_same_hash_twice_gives_the_same_signature_and_uses_one_key() {
    let mut w = world(Policy::Stateful);
    let key = w.keys[0];
    let size = w.signer.next_signature_size(&key).unwrap();
    let first = w.signer.sign(&key, [7; 32], size).unwrap();
    let again = w.signer.sign(&key, [7; 32], size).unwrap();
    assert_eq!(first, again);
    // At any other size the same hash is refused: the signature it would get back is `size` bytes.
    assert_eq!(w.signer.sign(&key, [7; 32], size + 16), Err(Refused::SizeChanged { now: size }));
    assert_eq!(w.signer.one_time_keys_left(&key), 31);
}

#[test]
fn a_size_mismatch_is_refused_and_uses_nothing_up() {
    let mut w = world(Policy::Stateful);
    let key = w.keys[1];
    let now = w.signer.next_signature_size(&key).unwrap();
    assert_eq!(w.signer.sign(&key, [7; 32], now - 16), Err(Refused::SizeChanged { now }));
    assert_eq!(w.signer.one_time_keys_left(&key), 27);
    assert_eq!(w.signer.sign(&[0; 48], [7; 32], now), Err(Refused::UnknownKey));
}

#[test]
fn a_key_made_after_a_restore_signs_statelessly() {
    let mut signer = Signer::new([1; 32], Policy::Stateful);
    signer.restore_from_seed();
    let key = signer.new_key();
    assert_eq!(signer.one_time_keys_left(&key), 0);
    assert_eq!(signer.sign(&key, [7; 32], 5777).unwrap().len(), 5777);
}

#[test]
fn a_request_for_another_sighash_type_is_refused_before_anything_is_signed() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (mut unsigned, spent) = w.build(&candidates, &change);
    let left = w.keys_left();
    // Only the second input asks for it.
    unsigned.inputs[1].sighash_type = Some(TapSighashType::SinglePlusAnyoneCanPay.into());
    let refusal = psbt::review_and_sign(&psbt::request(unsigned.clone(), &spent, &change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("input 1 asks for sighash type SIGHASH_SINGLE|SIGHASH_ANYONECANPAY"), "{refusal}");
    assert_eq!(w.keys_left(), left);
    // Naming the default is the same as leaving the field out.
    unsigned.inputs[1].sighash_type = Some(TapSighashType::Default.into());
    psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap();
}

#[test]
fn a_request_that_leaves_an_input_unnamed_is_refused_before_anything_is_signed() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (unsigned, spent) = w.build(&candidates, &change);
    let left = w.keys_left();
    // Only the first input names its key. `finish` could not use a signature on that one alone.
    let refusal = psbt::review_and_sign(&psbt::request(unsigned, &spent[..1], &change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("input 1 names no key"), "{refusal}");
    assert_eq!(w.keys_left(), left);
}

#[test]
fn amounts_too_large_to_add_up_are_refused() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (unsigned, spent) = w.build(&candidates, &change);

    // The inputs.
    let mut inputs = unsigned.clone();
    inputs.inputs.iter_mut().for_each(|input| input.witness_utxo.as_mut().unwrap().value = Amount::MAX);
    let refusal = psbt::review_and_sign(&psbt::request(inputs, &spent, &change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("the amounts overflow"), "{refusal}");

    // The outputs, both paid to the change key, so that the change the signer adds up is too large as well.
    let mut outputs = unsigned;
    let too_much = TxOut { value: Amount::MAX, script_pubkey: change.script_pubkey.clone() };
    outputs.unsigned_tx.output.iter_mut().for_each(|txout| *txout = too_much.clone());
    let refusal = psbt::review_and_sign(&psbt::request(outputs, &spent, &change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("the amounts overflow"), "{refusal}");
}

#[test]
fn the_signer_only_believes_change_that_pays_its_own_key() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let thief = Lock::for_key(&Signer::new([0x66; 32], Policy::Stateful).new_key());

    // The "change" goes to somebody else's key.
    let (unsigned, spent) = w.build(&candidates, &thief);
    let refusal = psbt::review_and_sign(&psbt::request(unsigned.clone(), &spent, &thief), &mut w.signer).unwrap_err();
    assert!(refusal.contains("does not pay one of this signer's keys"), "{refusal}");

    // Same output, but the PSBT now names one of the signer's own keys for it.
    let lying = Lock { key: w.keys[0], ..thief };
    let refusal = psbt::review_and_sign(&psbt::request(unsigned, &spent, &lying), &mut w.signer).unwrap_err();
    assert!(refusal.contains("does not pay one of this signer's keys"), "{refusal}");

    // Nothing was signed either time.
    assert_eq!(w.signer.one_time_keys_left(&w.keys[2]), 32);
}

// ---- 5. Finish ----

#[test]
fn today_miniscript_cannot_finish_the_spend_but_it_is_valid_by_hand() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (unsigned, spent) = w.build(&candidates, &change);
    let (response, review) = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap();
    assert_eq!(review.payments.len(), 1);
    assert_eq!(review.payments[0].1, PAY);
    assert!(review.change > Amount::ZERO);

    let answer = today::finalize(&response).unwrap_err();
    assert!(answer.contains("CouldNotSatisfyTr"), "{answer}");

    let (tx, prevouts) = psbt::finish(&response).unwrap();
    check_spend(&tx, &prevouts).unwrap();

    // Any change to the transaction or to a signature makes it invalid.
    let mut other_amount = tx.clone();
    other_amount.output[0].value -= Amount::from_sat(1);
    assert!(check_spend(&other_amount, &prevouts).is_err());

    let mut witness = tx.input[1].witness.to_vec();
    witness[0][100] ^= 1;
    let mut bad_signature = tx.clone();
    bad_signature.input[1].witness = witness.into();
    assert!(check_spend(&bad_signature, &prevouts).is_err());

    let mut other_coin = prevouts.clone();
    other_coin.swap(0, 1);
    assert!(check_spend(&tx, &other_coin).is_err());
}

#[test]
fn finish_uses_the_control_block_the_signer_checked() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (mut unsigned, spent) = w.build(&candidates, &change);
    // A second entry for the first input's leaf, under a control block that is not the coin's and
    // sorts before it: even parity and internal key 1.
    let leaf = unsigned.inputs[0].tap_scripts.values().next().unwrap().clone();
    let mut other = [0; 33];
    other[0] = 0xC2;
    other[32] = 1;
    let other = ControlBlock::decode(&other).unwrap();
    unsigned.inputs[0].tap_scripts.insert(other.clone(), leaf);
    assert_eq!(unsigned.inputs[0].tap_scripts.keys().next(), Some(&other));

    let (response, _) = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap();
    let (tx, prevouts) = psbt::finish(&response).unwrap();
    check_spend(&tx, &prevouts).unwrap();
}

/// A field as `src/psbt.rs` writes it.
fn demo_field(subtype: u8, key: Vec<u8>) -> ProprietaryKey {
    ProprietaryKey { prefix: b"shrincs-demo".to_vec(), subtype, key }
}

#[test]
fn finish_takes_the_signature_filed_under_the_named_key() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (mut unsigned, spent) = w.build(&candidates, &change);
    // The first input already carries two signature fields, under keys that sort before and after the real one.
    for stray in [vec![], vec![0xff; 80]] {
        unsigned.inputs[0].proprietary.insert(demo_field(psbt::IN_SIGNATURE, stray), vec![0; 548]);
    }

    let (response, _) = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap();
    let (tx, prevouts) = psbt::finish(&response).unwrap();
    check_spend(&tx, &prevouts).unwrap();
}

#[test]
fn finish_refuses_a_response_without_the_signed_leaf() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (unsigned, spent) = w.build(&candidates, &change);
    let (response, _) = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap();
    let response = Psbt::deserialize(&response).unwrap();

    // The leaf script gone from the first input.
    let mut no_leaf = response.clone();
    no_leaf.inputs[0].tap_scripts.clear();
    assert_eq!(psbt::finish(&no_leaf.serialize()).unwrap_err(), "the signed leaf is not in the PSBT");

    // The first input's two fields filed under another leaf hash.
    let mut other_leaf = response;
    for (mut field, value) in std::mem::take(&mut other_leaf.inputs[0].proprietary) {
        *field.key.last_mut().unwrap() ^= 1;
        other_leaf.inputs[0].proprietary.insert(field, value);
    }
    assert_eq!(psbt::finish(&other_leaf.serialize()).unwrap_err(), "the signed leaf is not in the PSBT");
}

#[test]
fn a_script_sig_is_dropped_by_finish_and_refused_by_the_check() {
    let mut w = world(Policy::Stateful);
    let candidates = w.candidates();
    let change = w.watch.add(&w.signer.new_key());
    let (mut unsigned, spent) = w.build(&candidates, &change);
    // The request carries a final scriptSig for the first input.
    unsigned.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));

    let (response, _) = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), &mut w.signer).unwrap();
    let (mut tx, prevouts) = psbt::finish(&response).unwrap();
    assert!(tx.input[0].script_sig.is_empty());
    check_spend(&tx, &prevouts).unwrap();

    tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
    assert_eq!(check_spend(&tx, &prevouts).unwrap_err(), "the scriptSig is not empty");
}

#[test]
fn each_signature_covers_the_script_path_hash_under_the_bitcoin_tx_context() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let payment = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
    for (index, txin) in payment.tx.input.iter().enumerate() {
        let (coin, _) = payment.spent.iter().find(|(coin, _)| coin.outpoint == txin.previous_output).unwrap();
        // Worked out here with rust-bitcoin, not with the demo's own `hash_to_sign`.
        let leaf = TapLeafHash::from_script(&coin.lock.leaf_script, LeafVersion::from_consensus(0xC2).unwrap());
        let prevouts = Prevouts::All(&payment.prevouts);
        let hash = SighashCache::new(&payment.tx)
            .taproot_script_spend_signature_hash(index, &prevouts, leaf, TapSighashType::Default)
            .unwrap();
        let signature = txin.witness.nth(0).unwrap();
        assert!(shrincs::shrincs_verify(&hash.to_byte_array(), signature, b"bitcoin-tx", &coin.lock.key));
    }
}

// ---- 6. Fee bump ----

#[test]
fn today_a_fee_bump_priced_by_bdk_alone_is_refused_and_would_miss_its_fee_rate() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let first = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();

    // BDK cannot replace a payment it has not been shown, and it cannot tell which output is change.
    assert!(w.host.build_fee_bump(first.tx.compute_txid()).is_err());
    show_payment(&mut w.host, &first.tx, &first.spent);
    let mut alone = w.host.build_fee_bump(first.tx.compute_txid()).unwrap();
    alone.fee_rate(rate(10));
    assert!(alone.finish().unwrap_err().to_string().contains("Insufficient funds"));

    // Told which output is change, it builds: at the fee for the OLD signatures, and without the
    // leaf scripts.
    let by_bdk = today::fee_bump(&mut w.host, &first.tx, &first.change, rate(10)).unwrap();
    assert!(by_bdk.inputs.iter().all(|input| input.tap_scripts.is_empty()));
    let fee_by_bdk = by_bdk.fee().unwrap().to_sat() as f64;
    let left = w.keys_left();
    let refusal =
        psbt::review_and_sign(&psbt::request(by_bdk.clone(), &first.spent, &first.change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("SizeChanged { now: 564 }"), "{refusal}");

    // Each fault by itself. With the leaf scripts put back and BDK's sizes kept, it is the sizes...
    let mut with_leaves = by_bdk.clone();
    for (txin, input) in with_leaves.unsigned_tx.input.iter().zip(&mut with_leaves.inputs) {
        let (coin, _) = first.spent.iter().find(|(coin, _)| coin.outpoint == txin.previous_output).unwrap();
        let leaf = (coin.lock.leaf_script.clone(), LeafVersion::from_consensus(0xC2).unwrap());
        input.tap_scripts.insert(coin.lock.control_block.clone(), leaf);
    }
    let refusal =
        psbt::review_and_sign(&psbt::request(with_leaves, &first.spent, &first.change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("SizeChanged { now: 564 }"), "{refusal}");
    // ...and with the sizes asked again and no leaf scripts, it is the leaf scripts.
    let size_now = |coin: &Coin| w.signer.next_signature_size(&coin.lock.key).unwrap();
    let resized: Vec<_> = first.spent.iter().map(|(coin, _)| (coin.clone(), size_now(coin))).collect();
    let refusal = psbt::review_and_sign(&psbt::request(by_bdk, &resized, &first.change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("comes without its leaf script"), "{refusal}");
    // None of the three refusals used a one-time key.
    assert_eq!(w.keys_left(), left);

    // What that fee would have paid over the signatures the signer really makes next:
    // a little under the target with the counters intact...
    let intact = bump(&mut w.host, &mut w.signer, &first, rate(10)).unwrap();
    assert!((9.85..9.95).contains(&(fee_by_bdk / intact.tx.vsize() as f64)));
    // ...and less than the payment it replaces if the counters were lost.
    w.signer.restore_from_seed();
    let lost = bump(&mut w.host, &mut w.signer, &first, rate(10)).unwrap();
    assert_eq!(lost.review.signature_bytes, [5777, 5777]);
    assert!(fee_by_bdk / (lost.tx.vsize() as f64) < first.fee_rate());
}

#[test]
fn a_fee_bump_costs_one_more_one_time_key_per_coin_and_a_larger_signature() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let first = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
    let bumped = bump(&mut w.host, &mut w.signer, &first, rate(10)).unwrap();
    assert_eq!(first.review.signature_bytes, [548, 628]);
    assert_eq!(bumped.review.signature_bytes, [564, 644]);
    assert_eq!(w.signer.one_time_keys_left(&w.keys[2]), 30);
    // The wallet asked again first, so the replacement is on target (within rounding).
    assert!((9.95..=10.05).contains(&bumped.fee_rate()), "{}", bumped.fee_rate());
    // It really is a replacement: the same coins, signaling BIP-125, the same payment, and change
    // to the same key.
    let coins = |tx: &Transaction| tx.input.iter().map(|input| input.previous_output).collect::<Vec<_>>();
    assert_eq!(coins(&first.tx), coins(&bumped.tx));
    assert!(first.tx.is_explicitly_rbf() && bumped.tx.is_explicitly_rbf());
    assert_eq!(first.tx.output[0], bumped.tx.output[0]);
    assert_eq!(first.tx.output[1].script_pubkey, bumped.tx.output[1].script_pubkey);
    assert!(bumped.tx.output[1].value < first.tx.output[1].value);
}

#[test]
fn a_fee_bump_never_adds_a_coin_of_the_host_wallet() {
    let mut w = world(Policy::Stateful);
    // The host wallet has a confirmed coin of its own that BDK could reach for.
    let block = BlockId { height: 1, hash: BlockHash::from_byte_array([9; 32]) };
    let from =
        TxIn { previous_output: OutPoint { txid: Txid::from_byte_array([8; 32]), vout: 0 }, ..Default::default() };
    let to = TxOut { value: Amount::from_sat(500_000), script_pubkey: w.pay_to() };
    let coin =
        Transaction { version: Version::TWO, lock_time: absolute::LockTime::ZERO, input: vec![from], output: vec![to] };
    let mut update = Update { chain: Some(w.host.latest_checkpoint().insert(block)), ..Default::default() };
    update
        .tx_update
        .anchors
        .insert((ConfirmationBlockTime { block_id: block, confirmation_time: 0 }, coin.compute_txid()));
    update.tx_update.txs.push(Arc::new(coin));
    w.host.apply_update(update).unwrap();
    assert_eq!(w.host.balance().confirmed, Amount::from_sat(500_000));

    let to = w.pay_to();
    let first = pay(&mut w.host, &mut w.watch, &mut w.signer, to, Amount::from_sat(245_000), rate(5)).unwrap();
    let left = w.keys_left();
    // The payment's own coins cannot cover 20 sat/vB, so there is nothing to sign.
    let refusal = bump(&mut w.host, &mut w.signer, &first, rate(20)).err().unwrap();
    assert!(refusal.contains("Insufficient funds"), "{refusal}");
    assert_eq!(w.keys_left(), left);
}

#[test]
fn a_fee_bump_takes_no_coin_the_payment_did_not_spend() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let first = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
    show_payment(&mut w.host, &first.tx, &first.spent);
    // The payment did not need the 60000-sat coin.
    let other = w.watch.coins().into_iter().find(|coin| coin.lock.key == w.keys[0]).unwrap();
    let with_other = [first.spent.clone(), vec![(other, 548)]].concat();
    let refusal = build_fee_bump(&mut w.host, &first.tx, &with_other, &first.change, rate(10)).unwrap_err();
    assert!(refusal.contains("is not a coin of the payment"), "{refusal}");
}

#[test]
fn a_fee_bump_can_be_bumped_again() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let first = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
    let second = bump(&mut w.host, &mut w.signer, &first, rate(10)).unwrap();
    let third = bump(&mut w.host, &mut w.signer, &second, rate(15)).unwrap();
    assert_eq!(third.review.signature_bytes, [580, 660]);
    assert_eq!(w.signer.one_time_keys_left(&w.keys[2]), 29);
    assert!((14.95..=15.05).contains(&third.fee_rate()), "{}", third.fee_rate());
}

/// The payment with another coin list, or with a transaction that spends its first coin twice.
/// `other` is a coin it did not spend.
fn with_coins(payment: Payment, list: &str, other: &Coin) -> Payment {
    let (mut tx, mut spent) = (payment.tx, payment.spent);
    match list {
        "the same" => {}
        "another order" => spent.reverse(),
        "one more" => spent.push((other.clone(), 548)),
        "one fewer" => drop(spent.pop()),
        "one swapped" => spent[0] = (other.clone(), 548),
        "one twice" => spent[0] = spent[1].clone(),
        "the same, for a coin spent twice" => tx.input[1].previous_output = tx.input[0].previous_output,
        "none" => spent.clear(),
        _ => panic!("no such coin list: {list}"),
    }
    Payment { tx, spent, ..payment }
}

/// The rule both fee bumps keep: the replacement spends the payment's coins, or the bump is refused
/// and no one-time key is used. Each row is the amount paid, a coin list and whether that list is
/// right. 50,000 sats is paid from one coin and 200,000 from two.
#[test]
fn a_fee_bump_spends_the_payments_coins_or_is_refused_with_and_without_a_wallet() {
    let rows = [
        (200_000, "the same", true),
        (200_000, "another order", true),
        (50_000, "one more", false),
        (200_000, "one fewer", false),
        (50_000, "one swapped", false),
        (200_000, "one swapped", false),
        (200_000, "one twice", false),
        (200_000, "the same, for a coin spent twice", false),
        (50_000, "none", false),
    ];
    // BDK answers for itself while it knows nothing of the payment, so the wallet runs both ways.
    let ways = ["with a wallet", "with a wallet shown the payment before", "with bdk_tx"];
    for (way, (sats, list, right)) in ways.into_iter().flat_map(|way| rows.map(|row| (way, row))) {
        let mut w = world(Policy::Stateful);
        let (to, amount) = (w.pay_to(), Amount::from_sat(sats));
        let first = match way {
            "with bdk_tx" => with_bdk_tx::pay(&mut w.watch, &mut w.signer, to, amount, rate(5)).unwrap(),
            _ => pay(&mut w.host, &mut w.watch, &mut w.signer, to, amount, rate(5)).unwrap(),
        };
        if way == "with a wallet shown the payment before" {
            show_payment(&mut w.host, &first.tx, &first.spent);
        }
        let spends = |payment: &Payment| payment.tx.input.iter().map(|txin| txin.previous_output).collect::<Vec<_>>();
        let other = w.watch.coins().into_iter().find(|coin| !spends(&first).contains(&coin.outpoint)).unwrap();
        let first = with_coins(first, list, &other);
        let mut coins = spends(&first);
        let left = |w: &World| (w.keys_left(), w.signer.one_time_keys_left(&first.change.key));
        let before = left(&w);
        let bumped = match way {
            "with bdk_tx" => with_bdk_tx::bump(&mut w.signer, &first, rate(10)),
            _ => bump(&mut w.host, &mut w.signer, &first, rate(10)),
        };
        let run = format!("{sats} sats {way}, coin list: {list}");
        match bumped {
            Err(refusal) => {
                assert!(!right, "{run}: {refusal}");
                assert_eq!(left(&w), before, "{run}: refused, but a one-time key is gone");
            }
            Ok(bumped) => {
                let mut again: Vec<OutPoint> = bumped.tx.input.iter().map(|txin| txin.previous_output).collect();
                again.sort();
                coins.sort();
                assert_eq!(again, coins, "{run}: the replacement spends other coins");
            }
        }
    }
}

// ---- The same payment with bdk_tx ----

#[test]
fn bdk_tx_picks_the_coins_and_replaces_the_payment_with_no_wallet() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let sats = |payment: &Payment| payment.spent.iter().map(|(coin, _)| coin.txout.value.to_sat()).collect::<Vec<_>>();

    // The lowest fee wins, so the 100000-sat coin stays: its key has signed five times, and its
    // signature would be 80 bytes bigger.
    let first = with_bdk_tx::pay(&mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
    assert_eq!(sats(&first), [60_000, 150_000]);
    assert_eq!(first.review.signature_bytes, [548, 548]);

    // The replacement spends the same coins and pays the same outputs. No `Wallet` was shown anything.
    let bumped = with_bdk_tx::bump(&mut w.signer, &first, rate(10)).unwrap();
    assert_eq!(sats(&bumped), sats(&first));
    assert_eq!(bumped.review.signature_bytes, [564, 564]);
    assert_eq!(first.tx.output[0], bumped.tx.output[0]);
    assert_eq!(first.tx.output[1].script_pubkey, bumped.tx.output[1].script_pubkey);

    // bdk_tx 0.2.0 sets each fee for 2 WU less than the real weight, in whole vbytes: it leaves out
    // the segwit marker and flag. Both times that comes to one vbyte fewer than the payment has.
    for (payment, sat_per_vb) in [(&first, 5), (&bumped, 10)] {
        let priced = (payment.tx.weight() - Weight::from_wu(2)).to_vbytes_ceil();
        assert_eq!(payment.review.fee.to_sat(), priced * sat_per_vb);
        assert_eq!(payment.tx.vsize() as u64, priced + 1);
    }
}
