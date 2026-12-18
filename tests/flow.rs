//! The claims `cargo run` prints, as tests.
//!
//! The `today_*` tests assert what the ordinary library calls answer with `bdk_wallet 3.2.1`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bdk_shrincs_walkthrough::signer::{Policy, Refused, Signer};
use bdk_shrincs_walkthrough::wallet::{
    build_fee_bump, build_payment, check_replacement, check_spend, hash_to_sign, shared_key_address, show_payment,
    Coin, Lock, WatchList,
};
use bdk_shrincs_walkthrough::{bump, pay, psbt, today, with_bdk_tx, Payment};
use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::psbt::raw::ProprietaryKey;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bdk_wallet::bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    absolute, Amount, BlockHash, FeeRate, Network, OutPoint, Psbt, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, Weight, Witness,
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
    world_of([0x42; 32], policy)
}

/// The same world, as the signer with this seed has it.
fn world_of(seed: [u8; 32], policy: Policy) -> World {
    let host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Regtest).create_wallet_no_persist().unwrap();
    let mut signer = Signer::new(seed, policy);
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

    /// Has the signer sign what BDK built, and finishes it into a payment.
    fn sign(&mut self, unsigned: Psbt, spent: Vec<(Coin, usize)>, change: Lock) -> Payment {
        let request = psbt::request(unsigned, &spent, &change);
        let (response, review) = psbt::review_and_sign(&request, &mut self.signer).unwrap();
        let (tx, prevouts) = psbt::finish(&response).unwrap();
        Payment { tx, prevouts, spent, change, review }
    }

    /// The one-time keys left on each of the three funded keys.
    fn keys_left(&self) -> Vec<u128> {
        self.keys.iter().map(|key| self.signer.one_time_keys_left(key)).collect()
    }

    /// Pays `amount` at 5 sat/vB, with the host wallet or `"with bdk_tx"`.
    fn pay(&mut self, way: &str, amount: Amount) -> Result<Payment, String> {
        self.pay_script(way, self.pay_to(), amount)
    }

    /// The same, to any script.
    fn pay_script(&mut self, way: &str, to: ScriptBuf, amount: Amount) -> Result<Payment, String> {
        self.pay_at(way, to, amount, rate(5))
    }

    /// The same, at any fee rate.
    fn pay_at(&mut self, way: &str, to: ScriptBuf, amount: Amount, fee_rate: FeeRate) -> Result<Payment, String> {
        match way {
            "with bdk_tx" => with_bdk_tx::pay(&mut self.watch, &mut self.signer, to, amount, fee_rate),
            "with a wallet" | "with a wallet shown the payment before" => {
                pay(&mut self.host, &mut self.watch, &mut self.signer, to, amount, fee_rate)
            }
            _ => panic!("no such way: {way}"),
        }
    }

    /// Bumps the fee of `payment` the same way.
    fn bump(&mut self, way: &str, payment: &Payment, fee_rate: FeeRate) -> Result<Payment, String> {
        match way {
            "with bdk_tx" => with_bdk_tx::bump(&mut self.signer, payment, fee_rate),
            "with a wallet" | "with a wallet shown the payment before" => {
                bump(&mut self.host, &mut self.signer, payment, fee_rate)
            }
            _ => panic!("no such way: {way}"),
        }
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
fn a_restored_signer_has_forgotten_the_signatures_it_made() {
    let mut signer = Signer::new([1; 32], Policy::Stateful);
    let key = signer.new_key();
    assert_eq!(signer.sign(&key, [7; 32], 548).unwrap().len(), 548);
    signer.restore_from_seed();
    // The same hash again is not answered from memory.
    assert_eq!(signer.sign(&key, [7; 32], 548), Err(Refused::SizeChanged { now: 5777 }));
    assert_eq!(signer.sign(&key, [7; 32], 5777).unwrap().len(), 5777);
}

#[test]
fn a_key_uses_each_one_time_key_once_and_then_signs_statelessly() {
    let mut signer = Signer::new([1; 32], Policy::Stateful);
    let key = signer.new_key();
    let mut used = Vec::new();
    for n in 0..34u8 {
        assert_eq!(signer.one_time_keys_left(&key), 32u128.saturating_sub(n.into()), "signature {n}");
        let size = signer.next_signature_size(&key).unwrap();
        let signature = signer.sign(&key, [n; 32], size).unwrap();
        assert_eq!(signature.len(), size, "signature {n}");
        // Read off the signature itself: which one-time key made it, if any.
        match shrincs::signature_kind(&signature).unwrap() {
            shrincs::SignatureKind::Stateful(one_time_key) => {
                assert!(n < 32 && !used.contains(&one_time_key), "signature {n}");
                used.push(one_time_key);
            }
            shrincs::SignatureKind::Stateless => assert!(n >= 32, "signature {n}"),
        }
    }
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
    assert!(refusal.contains("the previous outputs are worth more than 21 million bitcoin"), "{refusal}");

    // The outputs, both paid to the change key, so that the change the signer adds up is too large as well.
    let mut outputs = unsigned;
    let too_much = TxOut { value: Amount::MAX, script_pubkey: change.script_pubkey.clone() };
    outputs.unsigned_tx.output.iter_mut().for_each(|txout| *txout = too_much.clone());
    let refusal = psbt::review_and_sign(&psbt::request(outputs, &spent, &change), &mut w.signer).unwrap_err();
    assert!(refusal.contains("the outputs are worth more than 21 million bitcoin"), "{refusal}");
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

/// A made-up coin.
fn coin(n: u8) -> TxIn {
    TxIn { previous_output: OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 0 }, ..Default::default() }
}

/// A good SHRINCS signature is not enough. Each row spends one output with a signature that
/// verifies: what is odd about the spend, what the check answers (`None`: valid), then the output,
/// the leaf script and the control block.
#[test]
fn a_good_signature_does_not_make_an_odd_spend_valid() {
    let mut signer = Signer::new([1; 32], Policy::Stateful);
    let lock = Lock::for_key(&signer.new_key());
    let (leaf, block, c2) = (lock.leaf_script.clone(), lock.control_block.clone(), lock.control_block.leaf_version);
    // An output with one leaf under the unspendable key, as `Lock::for_key` builds it, for any leaf.
    let output = |leaf: &ScriptBuf, version| {
        let tree = TaprootBuilder::new().add_leaf_with_ver(0, leaf.clone(), version).unwrap();
        let tree = tree.finalize(&Secp256k1::new(), block.internal_key).unwrap();
        (ScriptBuf::new_p2tr_tweaked(tree.output_key()), tree.control_block(&(leaf.clone(), version)).unwrap())
    };
    let bent = |bend: fn(&mut Vec<u8>)| {
        let mut bytes = leaf.to_bytes();
        bend(&mut bytes);
        let bent = ScriptBuf::from_bytes(bytes);
        let (script_pubkey, control_block) = output(&bent, c2);
        (script_pubkey, bent, control_block)
    };
    let v0 = ScriptBuf::from_bytes([&[0x00], &lock.script_pubkey.as_bytes()[1..]].concat());
    let (as_c0, block_c0) = output(&leaf, LeafVersion::TapScript);
    let another = Lock::for_key(&[7; 48]).script_pubkey;
    let not_the_leaf = Some("the leaf is not <0x01 || key> OP_CHECKSIG");
    let rows = [
        ("nothing odd", None, (lock.script_pubkey.clone(), leaf.clone(), block.clone())),
        ("a witness v0 output of the same 32 bytes", Some("not a P2TR output"), (v0, leaf.clone(), block.clone())),
        ("the leaf as version 0xC0", Some("the leaf version is not 0xC2"), (as_c0, leaf.clone(), block_c0)),
        (
            "the output of another key",
            Some("the output does not commit to this leaf"),
            (another, leaf.clone(), block.clone()),
        ),
        ("a push of 48 bytes", not_the_leaf, bent(|leaf| leaf[0] = 48)),
        ("another flag before the key", not_the_leaf, bent(|leaf| leaf[1] = 0x02)),
        ("OP_CHECKSIGVERIFY after the key", not_the_leaf, bent(|leaf| leaf[50] = 0xad)),
        ("one more opcode", not_the_leaf, bent(|leaf| leaf.push(0x51))),
    ];
    for (odd, answer, (script_pubkey, leaf, control_block)) in rows {
        let prevouts = [TxOut { value: Amount::from_sat(60_000), script_pubkey }];
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![coin(1)],
            output: prevouts.to_vec(),
        };
        let hash = hash_to_sign(&tx, 0, &prevouts, TapLeafHash::from_script(&leaf, c2)).unwrap();
        let size = signer.next_signature_size(&lock.key).unwrap();
        let signature = signer.sign(&lock.key, hash, size).unwrap();
        assert!(shrincs::shrincs_verify(&hash, &signature, b"bitcoin-tx", &lock.key), "{odd}");
        tx.input[0].witness = Witness::from_slice(&[signature, leaf.to_bytes(), control_block.serialize()]);
        assert_eq!(check_spend(&tx, &prevouts).err().as_deref(), answer, "{odd}");
    }
}

/// Makes the first output's script as long as it takes for the transaction to be `bytes` long
/// without its witnesses.
fn stretch(tx: &mut Transaction, bytes: usize) {
    // Past 65535 bytes the script's length takes five bytes, where it took one.
    let script = bytes - (tx.base_size() - tx.output[0].script_pubkey.len() - 1) - 5;
    tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51; script]);
    assert_eq!(tx.base_size(), bytes);
}

/// Nor is a good signature on every input. Each row is a transaction that starts with two inputs
/// and is signed after it is bent, so that every signature verifies: what is odd about the
/// transaction or its previous outputs, what the check answers (`None`: valid), and the bend.
#[test]
fn good_signatures_do_not_make_an_odd_transaction_valid() {
    type Bend = fn(&mut Transaction, &mut Vec<TxOut>);
    let too_much_in = Some("the previous outputs are worth more than 21 million bitcoin");
    let too_much_out = Some("the outputs are worth more than 21 million bitcoin");
    let rows: [(&str, Option<&str>, Bend); 21] = [
        ("nothing odd", None, |_, _| {}),
        ("no inputs", Some("a transaction needs an input and an output"), |tx, prevouts| {
            tx.input.clear();
            prevouts.clear()
        }),
        // With no input there is no signature to fail, and with nothing paid out no amount to miss.
        ("no inputs and nothing paid out", Some("a transaction needs an input and an output"), |tx, prevouts| {
            tx.input.clear();
            prevouts.clear();
            tx.output[0].value = Amount::ZERO
        }),
        ("no outputs", Some("a transaction needs an input and an output"), |tx, _| tx.output.clear()),
        ("one coin spent twice", Some("input 1 spends a coin that an earlier input spends"), |tx, _| {
            tx.input[1].previous_output = tx.input[0].previous_output
        }),
        ("four coins, two of each key", None, |tx, prevouts| {
            tx.input.extend([coin(3), coin(4)]);
            prevouts.extend(prevouts.clone())
        }),
        (
            "one coin spent twice, two inputs apart",
            Some("input 3 spends a coin that an earlier input spends"),
            |tx, prevouts| {
                tx.input.extend([coin(3), tx.input[1].clone()]);
                prevouts.extend(prevouts.clone())
            },
        ),
        ("two coins of one transaction", None, |tx, _| {
            tx.input[1].previous_output = OutPoint { vout: 1, ..tx.input[0].previous_output }
        }),
        ("the null outpoint spent", Some("input 1 spends no coin"), |tx, _| {
            tx.input[1].previous_output = OutPoint::null()
        }),
        ("the null outpoint spent alone, as a coinbase does", Some("input 0 spends no coin"), |tx, prevouts| {
            tx.input.truncate(1);
            prevouts.truncate(1);
            tx.input[0].previous_output = OutPoint::null();
            tx.output[0].value = prevouts[0].value
        }),
        ("a coin with the null outpoint's index", None, |tx, _| tx.input[1].previous_output.vout = u32::MAX),
        ("a coin with the null outpoint's transaction id", None, |tx, _| {
            tx.input[1].previous_output.txid = Txid::from_byte_array([0; 32])
        }),
        ("previous outputs worth a sat more than 21 million bitcoin", too_much_in, |_, prevouts| {
            prevouts[1].value = Amount::MAX_MONEY - prevouts[0].value + Amount::from_sat(1)
        }),
        // Past the end of a `u64` these two add up to 160,000 sats again, and the next two to 150,000.
        ("previous outputs too large to add up", too_much_in, |_, prevouts| {
            prevouts[0].value = Amount::from_sat(u64::MAX);
            prevouts[1].value = Amount::from_sat(160_001)
        }),
        ("an output worth a sat more than 21 million bitcoin", too_much_out, |tx, _| {
            tx.output[0].value = Amount::MAX_MONEY + Amount::from_sat(1)
        }),
        ("outputs too large to add up", too_much_out, |tx, _| {
            tx.output.push(TxOut { value: Amount::from_sat(150_001), ..tx.output[0].clone() });
            tx.output[0].value = Amount::from_sat(u64::MAX)
        }),
        ("all 21 million bitcoin, in and out", None, |tx, prevouts| {
            prevouts[1].value = Amount::MAX_MONEY - prevouts[0].value;
            tx.output[0].value = Amount::MAX_MONEY
        }),
        ("everything paid out, with no fee", None, |tx, prevouts| {
            tx.output[0].value = prevouts[0].value + prevouts[1].value
        }),
        ("a sat more paid out than comes in", Some("the outputs exceed the inputs"), |tx, prevouts| {
            tx.output[0].value = prevouts[0].value + prevouts[1].value + Amount::from_sat(1)
        }),
        ("a megabyte without its witnesses", None, |tx, _| stretch(tx, 1_000_000)),
        (
            "a byte over a megabyte without its witnesses",
            Some("the transaction is over a megabyte without its witnesses"),
            |tx, _| stretch(tx, 1_000_001),
        ),
    ];
    let mut signer = Signer::new([1; 32], Policy::Stateful);
    let locks = [Lock::for_key(&signer.new_key()), Lock::for_key(&signer.new_key())];
    for (odd, answer, bend) in rows {
        let coins = locks.iter().zip([60_000, 100_000]);
        let mut prevouts: Vec<TxOut> = coins
            .map(|(lock, sats)| TxOut { value: Amount::from_sat(sats), script_pubkey: lock.script_pubkey.clone() })
            .collect();
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![coin(1), coin(2)],
            output: vec![TxOut { value: Amount::from_sat(150_000), script_pubkey: locks[0].script_pubkey.clone() }],
        };
        bend(&mut tx, &mut prevouts);
        for index in 0..tx.input.len() {
            let lock = locks.iter().find(|lock| lock.script_pubkey == prevouts[index].script_pubkey).unwrap();
            let leaf = TapLeafHash::from_script(&lock.leaf_script, lock.control_block.leaf_version);
            let hash = hash_to_sign(&tx, index, &prevouts, leaf).unwrap();
            let size = signer.next_signature_size(&lock.key).unwrap();
            let signature = signer.sign(&lock.key, hash, size).unwrap();
            assert!(shrincs::shrincs_verify(&hash, &signature, b"bitcoin-tx", &lock.key), "{odd}");
            let witness = [signature, lock.leaf_script.to_bytes(), lock.control_block.serialize()];
            tx.input[index].witness = Witness::from_slice(&witness);
        }
        assert_eq!(check_spend(&tx, &prevouts).err().as_deref(), answer, "{odd}");
    }
}

#[test]
fn a_spend_needs_one_previous_output_per_input_and_three_witness_items() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let payment = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
    let one_each = "one previous output per input is needed";
    assert_eq!(check_spend(&payment.tx, &[]).unwrap_err(), one_each);
    assert_eq!(check_spend(&payment.tx, &payment.prevouts[..1]).unwrap_err(), one_each);
    let one_more = [&payment.prevouts[..], &payment.prevouts[..1]].concat();
    assert_eq!(check_spend(&payment.tx, &one_more).unwrap_err(), one_each);

    // A fourth item that starts with 0x50 would be an annex, which the signed hash does not cover.
    let mut with_annex = payment.tx.clone();
    with_annex.input[0].witness.push([0x50]);
    let three_items = "the witness must be: signature, leaf script, control block";
    assert_eq!(check_spend(&with_annex, &payment.prevouts).unwrap_err(), three_items);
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
    show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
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
    let first = pay(&mut w.host, &mut w.watch, &mut w.signer, to.clone(), PAY, rate(5)).unwrap();
    // A payment BDK was never shown is refused in BDK's own words.
    let refusal = build_fee_bump(&mut w.host, &first.tx, &first.spent, &first.change, rate(10)).unwrap_err();
    assert!(refusal.contains("Transaction not found"), "{refusal}");
    show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
    // The payment did not need the 60000-sat coin. BDK knows that coin too, from a second payment.
    let other = w.candidates().into_iter().find(|(coin, _)| coin.lock.key == w.keys[0]).unwrap();
    let change = w.watch.add(&w.signer.new_key());
    let alone = [other.clone()];
    let (unsigned, spent) = build_payment(&mut w.host, &alone, to, Amount::from_sat(50_000), &change, rate(5)).unwrap();
    let second = w.sign(unsigned, spent, change);
    show_payment(&mut w.host, &second.tx, &second.prevouts).unwrap();

    let with_other = [first.spent.clone(), vec![other.clone()]].concat();
    let refusal = build_fee_bump(&mut w.host, &first.tx, &with_other, &first.change, rate(10)).unwrap_err();
    assert!(refusal.contains("is not a coin of the payment"), "{refusal}");

    // Nor one of the payment's own coins with another output: that coin's with its lock, the right
    // one a sat higher, or the right amount under that coin's script.
    let bends: [fn(&mut Coin, &Coin); 3] = [
        |coin, other| (coin.txout, coin.lock) = (other.txout.clone(), other.lock.clone()),
        |coin, _| coin.txout.value += Amount::from_sat(1),
        |coin, other| coin.txout.script_pubkey = other.txout.script_pubkey.clone(),
    ];
    for bend in bends {
        let mut bent = first.spent.clone();
        bend(&mut bent[0].0, &other.0);
        let refusal = build_fee_bump(&mut w.host, &first.tx, &bent, &first.change, rate(10)).unwrap_err();
        assert!(refusal.contains("is not a coin of the payment"), "{refusal}");
    }

    // Nor one of them a second time, at a size of nothing. BDK would set the fee for that size, and
    // the signer would be told the first.
    let mut twice = first.spent.clone();
    twice.insert(1, (twice[0].0.clone(), 0));
    let refusal = build_fee_bump(&mut w.host, &first.tx, &twice, &first.change, rate(10)).unwrap_err();
    assert!(refusal.contains("is listed twice"), "{refusal}");
}

#[test]
fn bdk_is_shown_a_payment_only_as_a_valid_spend() {
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let first = pay(&mut w.host, &mut w.watch, &mut w.signer, to, PAY, rate(5)).unwrap();
    let shown = |w: &World| w.host.tx_graph().get_tx(first.tx.compute_txid()).is_some();

    // A coin said to be worth more would make the fee look larger, and the fee is what BDK ranks by.
    let mut worth_more = first.prevouts.clone();
    worth_more[1].value += Amount::from_sat(60_000);
    let refusal = show_payment(&mut w.host, &first.tx, &worth_more).unwrap_err();
    assert!(refusal.contains("the SHRINCS signature of input 0 is not valid"), "{refusal}");
    assert!(!shown(&w));
    show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
    assert!(shown(&w));

    // The signer cannot know what a coin is worth, or which of its keys locks it. So it signs a
    // second spend of the same coins that says each is worth a sat more, and a third that says the
    // 100,000-sat coin is locked to the 60,000-sat coin's key. Each is valid on its own.
    // `show_payment` keeps BDK to the outputs it was shown first.
    type Lie = fn(&mut Vec<(Coin, usize)>);
    let lies: [Lie; 2] = [
        |coins| coins.iter_mut().for_each(|(coin, _)| coin.txout.value += Amount::from_sat(1)),
        |coins| {
            let (small, size) = coins.remove(0);
            (coins[0].0.txout.script_pubkey, coins[0].0.lock, coins[0].1) =
                (small.lock.script_pubkey.clone(), small.lock, size)
        },
    ];
    for lie in lies {
        let mut lying = w.candidates();
        lie(&mut lying);
        let change = w.watch.add(&w.signer.new_key());
        let (unsigned, spent) = w.build(&lying, &change);
        let other = w.sign(unsigned, spent, change);
        check_spend(&other.tx, &other.prevouts).unwrap();
        let refusal = show_payment(&mut w.host, &other.tx, &other.prevouts).unwrap_err();
        assert!(refusal.contains("BDK was shown another output for"), "{refusal}");
        assert!(w.host.tx_graph().get_tx(other.tx.compute_txid()).is_none());
    }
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

    // Six more times. BDK has to rank each replacement above the one before, and `show_payment` gives
    // it the fee to rank by. A chain this long does not come out right by chance.
    let mut last = third;
    for sat_per_vb in [20, 25, 30, 35, 40, 45] {
        last = bump(&mut w.host, &mut w.signer, &last, rate(sat_per_vb)).unwrap();
    }
    assert_eq!(w.signer.one_time_keys_left(&w.keys[2]), 23);
}

/// A copy of the payment.
fn copy(payment: &Payment) -> Payment {
    let psbt::Review { payments, change, fee, signature_bytes } = &payment.review;
    let review = psbt::Review {
        payments: payments.clone(),
        change: *change,
        fee: *fee,
        signature_bytes: signature_bytes.clone(),
    };
    Payment {
        tx: payment.tx.clone(),
        prevouts: payment.prevouts.clone(),
        spent: payment.spent.clone(),
        change: payment.change.clone(),
        review,
    }
}

/// Everything BDK holds: its transactions, and each output it was shown.
fn held(host: &Wallet) -> (BTreeSet<Txid>, BTreeMap<OutPoint, TxOut>) {
    let graph = host.tx_graph();
    let outputs = graph.all_txouts().map(|(outpoint, txout)| (outpoint, txout.clone()));
    (graph.full_txs().map(|tx| tx.txid).collect(), outputs.collect())
}

/// The payment with one part changed. `other` is a coin it did not spend. The last part is every
/// part at once, the payment another signer makes of the same amount.
fn bent(payment: Payment, part: &str, other: &Coin) -> Payment {
    let (mut tx, mut prevouts, mut spent) = (payment.tx, payment.prevouts, payment.spent);
    let (mut change, mut review) = (payment.change, payment.review);
    let sat = Amount::from_sat(1);
    match part {
        "nothing" => {}
        "the coins listed in another order" => spent.reverse(),
        "one more coin listed" => spent.push((other.clone(), 548)),
        "one fewer coin listed" => drop(spent.pop()),
        "a listed coin swapped for another" => spent[0] = (other.clone(), 548),
        "a coin listed twice" => spent[0] = spent[1].clone(),
        "every coin listed, and the first once more" => spent.push(spent[0].clone()),
        "no coin listed" => spent.clear(),
        "a listed coin under another coin's outpoint" => spent[0].0.outpoint = other.outpoint,
        "a listed coin with another coin's output" => spent[0].0.txout = other.txout.clone(),
        "a listed coin with another coin's lock" => spent[0].0.lock = other.lock.clone(),
        "a listed coin with another coin's output and lock" => {
            (spent[0].0.txout, spent[0].0.lock) = (other.txout.clone(), other.lock.clone())
        }
        "a listed coin with another coin's script and lock, at its own value" => {
            (spent[0].0.txout.script_pubkey, spent[0].0.lock) = (other.txout.script_pubkey.clone(), other.lock.clone())
        }
        "a listed coin whose lock names another key" => spent[0].0.lock.key = other.lock.key,
        "a listed coin whose lock has another leaf script" => {
            spent[0].0.lock.leaf_script = other.lock.leaf_script.clone()
        }
        "a listed coin whose lock has another control block" => {
            // Another coin's control block can be the same, so one bit of this one is flipped.
            let mut bytes = spent[0].0.lock.control_block.serialize();
            bytes[0] ^= 1;
            spent[0].0.lock.control_block = ControlBlock::decode(&bytes).unwrap()
        }
        "a listed coin said to be worth a sat more" => spent[0].0.txout.value += sat,
        "a previous output said to be worth a sat more" => prevouts[0].value += sat,
        "a coin said to be worth a sat more, in the list and the previous outputs" => {
            spent.iter_mut().find(|(coin, _)| coin.outpoint == tx.input[0].previous_output).unwrap().0.txout.value +=
                sat;
            prevouts[0].value += sat
        }
        "a transaction that spends its first coin twice" => tx.input[1].previous_output = tx.input[0].previous_output,
        "a transaction that pays a sat less" => tx.output[0].value -= sat,
        "a fee said to be nothing" => review.fee = Amount::ZERO,
        "a fee said to be a sat more" => review.fee += sat,
        "another key's lock as the change lock" => change = other.lock.clone(),
        "a change lock that names another key" => change.key = other.lock.key,
        "a review that shows a sat more paid" => review.payments[0].1 += sat,
        "a review that shows another address paid" => review.payments[0].0 = other.lock.address(),
        "every part, as another signer made it" => {
            return world_of([0x43; 32], Policy::Stateful).pay("with a wallet", review.payments[0].1).unwrap()
        }
        _ => panic!("no such part: {part}"),
    }
    Payment { tx, prevouts, spent, change, review }
}

/// The rule both fee bumps keep. A payment whose parts do not agree with its transaction, or that
/// another signer made, is refused before BDK or the signer is shown anything, and no one-time key
/// is used. Any other is replaced by a valid spend of the same coins, paying the same payments, and
/// for its own size on top of the payment's fee (at 1 sat/vB, as [`check_replacement`] asks), or it
/// is refused and no one-time key is used. Every bump here has sats to spare for its size. The test
/// after this one has the ones that do not.
///
/// Agreeing is all a fee bump can ask, as it is for the signer. A payment signed for a coin's wrong
/// amount agrees with itself, and only a node would notice.
///
/// Each row is the amount paid, the part of the payment that is changed, and why the bump is refused
/// (`None`: it goes through). 50,000 sats is paid from one coin and 200,000 from two.
#[test]
fn a_fee_bump_replaces_the_payment_or_is_refused_with_and_without_a_wallet() {
    let not_the_coins = Some("the payment's coin list is not what its transaction spends");
    let not_the_fee = Some("the payment's fee is not what its transaction pays");
    let not_signed = Some("the SHRINCS signature of input 0 is not valid for this transaction");
    let not_the_change = Some("the payment's change is not what its signer was shown");
    let rows = [
        (200_000, "nothing", None),
        (200_000, "the coins listed in another order", None),
        (50_000, "one more coin listed", not_the_coins),
        (200_000, "one fewer coin listed", not_the_coins),
        (50_000, "a listed coin swapped for another", not_the_coins),
        (200_000, "a listed coin swapped for another", not_the_coins),
        (200_000, "a coin listed twice", not_the_coins),
        (200_000, "every coin listed, and the first once more", not_the_coins),
        (50_000, "no coin listed", not_the_coins),
        (50_000, "a listed coin under another coin's outpoint", not_the_coins),
        (50_000, "a listed coin with another coin's output", not_the_coins),
        (50_000, "a listed coin with another coin's lock", not_the_coins),
        (50_000, "a listed coin with another coin's output and lock", not_the_coins),
        (50_000, "a listed coin with another coin's script and lock, at its own value", not_the_coins),
        (200_000, "a listed coin whose lock names another key", not_the_coins),
        (200_000, "a listed coin whose lock has another leaf script", not_the_coins),
        (200_000, "a listed coin whose lock has another control block", not_the_coins),
        (200_000, "a listed coin said to be worth a sat more", not_the_coins),
        (200_000, "a previous output said to be worth a sat more", not_signed),
        (200_000, "a coin said to be worth a sat more, in the list and the previous outputs", not_signed),
        (
            200_000,
            "a transaction that spends its first coin twice",
            Some("input 1 spends a coin that an earlier input"),
        ),
        (200_000, "a transaction that pays a sat less", not_signed),
        (200_000, "a fee said to be nothing", not_the_fee),
        (200_000, "a fee said to be a sat more", not_the_fee),
        (200_000, "another key's lock as the change lock", not_the_change),
        (200_000, "a change lock that names another key", not_the_change),
        (200_000, "a review that shows a sat more paid", not_the_change),
        (200_000, "a review that shows another address paid", not_the_change),
        (200_000, "every part, as another signer made it", Some("UnknownKey")),
    ];
    // BDK answers for itself while it knows nothing of the payment, so the wallet runs both ways.
    let ways = ["with a wallet", "with a wallet shown the payment before", "with bdk_tx"];
    for way in ways {
        let made = |sats: u64| {
            let mut w = world(Policy::Stateful);
            let first = w.pay(way, Amount::from_sat(sats)).unwrap();
            if way == "with a wallet shown the payment before" {
                show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
            }
            (w, first)
        };
        // A refusal changes nothing, and every refused row checks that. So the refused rows of one
        // amount run one after another on one payment, and a row that goes through gets its own.
        let mut shared = BTreeMap::new();
        for (sats, part, refused) in rows {
            let mut own;
            let (w, honest) = match refused {
                Some(_) => shared.entry(sats).or_insert_with(|| made(sats)),
                None => {
                    own = made(sats);
                    &mut own
                }
            };
            // What the payment really did. The watch list has each coin as it is.
            let coins = w.watch.coins();
            let outputs_spent = |tx: &Transaction| -> Vec<TxOut> {
                let coin = |txin: &TxIn| coins.iter().find(|coin| coin.outpoint == txin.previous_output).unwrap();
                tx.input.iter().map(|txin| coin(txin).txout.clone()).collect()
            };
            let coins_spent = |tx: &Transaction| {
                let mut spent: Vec<OutPoint> = tx.input.iter().map(|txin| txin.previous_output).collect();
                spent.sort();
                spent
            };
            let paid = |payment: &Payment| {
                let payments =
                    payment.tx.output.iter().filter(|txout| txout.script_pubkey != payment.change.script_pubkey);
                payments.cloned().collect::<Vec<_>>()
            };
            let (spent, payments) = (coins_spent(&honest.tx), paid(honest));
            let fee = check_spend(&honest.tx, &outputs_spent(&honest.tx)).unwrap();

            let other = coins.iter().find(|coin| !spent.contains(&coin.outpoint)).unwrap();
            let first = bent(copy(honest), part, other);
            let keys = |w: &World| (w.keys_left(), w.signer.one_time_keys_left(&first.change.key));
            let before = (keys(w), held(&w.host));
            let run = format!("{sats} sats {way}, with {part}");
            match (w.bump(way, &first, rate(10)), refused) {
                (Err(refusal), Some(reason)) => {
                    assert!(refusal.contains(reason), "{run}: {refusal}");
                    assert_eq!(keys(w), before.0, "{run}: refused, but a one-time key is gone");
                    assert!(held(&w.host) == before.1, "{run}: refused, but BDK was shown something");
                }
                (Ok(bumped), None) => {
                    assert_eq!(coins_spent(&bumped.tx), spent, "{run}: the replacement spends other coins");
                    // Valid for the coins as they really are, not only as the payment lists them.
                    let prevouts = outputs_spent(&bumped.tx);
                    let new_fee = check_spend(&bumped.tx, &prevouts).unwrap_or_else(|e| panic!("{run}: {e}"));
                    assert_eq!(paid(&bumped), payments, "{run}: the replacement pays something else");
                    let for_its_size = Amount::from_sat(bumped.tx.vsize() as u64);
                    assert!(new_fee >= fee + for_its_size, "{run}: the replacement does not pay for its own size");
                }
                (Err(refusal), None) => panic!("{run}: {refusal}"),
                (Ok(_), Some(reason)) => panic!("{run}: went through, and should be refused: {reason}"),
            }
        }
    }
}

/// A world whose second key has run out of one-time keys, so its coin is signed for statelessly.
fn out_of_one_time_keys(mut w: World) -> World {
    for n in 5..32 {
        let size = w.signer.next_signature_size(&w.keys[1]).unwrap();
        w.signer.sign(&w.keys[1], [n; 32], size).unwrap();
    }
    w
}

/// A node takes a replacement only if its fee is no less than the payment paid, with the
/// replacement's own size paid for on top (BIP-125 rules 3 and 4). [`check_replacement`] asks
/// 1 sat/vB for that size, and both fee bumps ask it before anything is signed. `bdk_wallet` asks
/// only for a rate at least 1 sat/vB higher. A smaller replacement can meet that and pay less than
/// its payment did, and at the lowest such rate rounding can leave a replacement short. `bdk_tx`
/// asks what [`check_replacement`] asks, for 2 WU less than the real weight.
///
/// Each row is a payment and why each of the two refuses to bump its fee (`None`: both go through,
/// and pay for their own size). Every payment is made with the wallet, so that both replace the
/// same one. A payment that leaves an amount is paid at 20 sat/vB and bumped at 21. Its replacement
/// has no change output, and pays whatever the payment left.
#[test]
fn a_fee_bump_pays_for_its_own_size_on_top_of_the_payments_fee_or_is_refused() {
    let too_little = "the replacement would not pay for its own size on top of what the payment paid";
    let rows = [
        // Two coins worth 250,000 sats. The payment's fee is 10,110 sats, and the replacement is 471 vB.
        ("two coins that leave 10,581 sats, which is 10,110 and 471", None),
        ("two coins that leave a sat less", Some([too_little, too_little])),
        // `bdk_tx` counts 470 vB. So it builds the row above, a sat short, and refuses this one itself.
        ("two coins that leave two sats less", Some([too_little, "Insufficient funds"])),
        // The same with signatures that do not grow, and a weight one unit past a vbyte: a coin of
        // 150,000 sats, a fee of 31,845 sats, and a replacement of 6,197 WU.
        ("one stateless coin that leaves 33,395 sats, which is 31,845 and 1,550", None),
        ("one stateless coin that leaves a sat less", Some([too_little, too_little])),
        // All three coins, one of them under a key that has run out of one-time keys: a fee of 39,865
        // sats, and a replacement of 7,833 WU.
        ("three coins that leave 41,824 sats, which is 39,865 and 1,959", None),
        ("three coins that leave a sat less", Some([too_little, too_little])),
        // Made by hand, since neither builds one. At 6 sat/vB the replacement is 164 vB smaller. With a
        // wallet it would pay 3,081 sats, less than the 3,388 it replaces. `bdk_tx` is a sat short again.
        ("a payment with its change in five outputs", Some([too_little, too_little])),
        // No smaller than its payment, and still short. 50,000 sats from one stateless coin pay 7,962
        // sats for 1,593 vB. At the lowest rate either takes, 1 sat/vB above that, the replacement would
        // pay 9,554 sats, and 9,555 is asked.
        ("a payment bumped at the lowest rate either takes", Some([too_little, too_little])),
        ("the same payment, bumped a step above that", None),
    ];
    // A payment with its change in five outputs, made by hand, since neither builds one. The four
    // outputs, and `more` sats of fee on top of the 2,528 BDK set, come out of the change.
    let five_outputs = |more: u64| {
        let mut w = world(Policy::Stateful);
        let candidates = w.candidates();
        let change = w.watch.add(&w.signer.new_key());
        let (mut unsigned, spent) = w.build(&candidates, &change);
        let small = TxOut { value: Amount::from_sat(1_000), script_pubkey: change.script_pubkey.clone() };
        unsigned.unsigned_tx.output[1].value -= small.value * 4 + Amount::from_sat(more);
        unsigned.unsigned_tx.output.extend(vec![small; 4]);
        unsigned.outputs.extend(vec![Default::default(); 4]);
        let first = w.sign(unsigned, spent, change);
        assert_eq!(first.review.fee, Amount::from_sat(2_528 + more));
        (w, first)
    };
    // A row's payment in its own world, and the rate its fee is bumped at.
    let made = |what: &str| {
        // Pays all but `sats` of its coins at 20 sat/vB.
        let leaving = |mut w: World, coins: u64, sats: u64, fee: u64| {
            let first = w.pay_at("with a wallet", w.pay_to(), Amount::from_sat(coins - sats), rate(20)).unwrap();
            let spent: Amount = first.spent.iter().map(|(coin, _)| coin.txout.value).sum();
            assert_eq!((spent, first.review.fee), (Amount::from_sat(coins), Amount::from_sat(fee)), "{what}");
            (w, first, rate(21))
        };
        match what {
            "two coins that leave 10,581 sats, which is 10,110 and 471" => {
                leaving(world(Policy::Stateful), 250_000, 10_581, 10_110)
            }
            "two coins that leave a sat less" => leaving(world(Policy::Stateful), 250_000, 10_580, 10_110),
            "two coins that leave two sats less" => leaving(world(Policy::Stateful), 250_000, 10_579, 10_110),
            "one stateless coin that leaves 33,395 sats, which is 31,845 and 1,550" => {
                leaving(world(Policy::StatelessOnly), 150_000, 33_395, 31_845)
            }
            "one stateless coin that leaves a sat less" => {
                leaving(world(Policy::StatelessOnly), 150_000, 33_394, 31_845)
            }
            "three coins that leave 41,824 sats, which is 39,865 and 1,959" => {
                leaving(out_of_one_time_keys(world(Policy::Stateful)), 310_000, 41_824, 39_865)
            }
            "three coins that leave a sat less" => {
                leaving(out_of_one_time_keys(world(Policy::Stateful)), 310_000, 41_823, 39_865)
            }
            "a payment with its change in five outputs" => {
                // 860 sats more of fee, which makes 3,388.
                let (w, first) = five_outputs(860);
                (w, first, rate(6))
            }
            "a payment bumped at the lowest rate either takes" | "the same payment, bumped a step above that" => {
                let mut w = world(Policy::StatelessOnly);
                let first = w.pay("with a wallet", Amount::from_sat(50_000)).unwrap();
                assert_eq!((first.review.fee, first.tx.vsize()), (Amount::from_sat(7_962), 1_593));
                // In sats per 1000 weight units, where 250 is 1 sat/vB.
                let lowest = (first.review.fee / first.tx.weight()).to_sat_per_kwu() + 250;
                let step = u64::from(what == "the same payment, bumped a step above that");
                (w, first, FeeRate::from_sat_per_kwu(lowest + step))
            }
            _ => panic!("no such row: {what}"),
        }
    };
    for (n, way) in ["with a wallet", "with bdk_tx"].into_iter().enumerate() {
        for (what, refused) in rows {
            let (mut w, first, fee_rate) = made(what);
            first.check().unwrap();
            let before = w.keys_left();
            match (w.bump(way, &first, fee_rate), refused) {
                (Err(refusal), Some(reasons)) => {
                    assert!(refusal.contains(reasons[n]), "{what}, {way}: {refusal}");
                    assert_eq!(w.keys_left(), before, "{what}, {way}: refused, but a one-time key is gone");
                }
                (Ok(bumped), None) => {
                    let least = first.review.fee + Amount::from_sat(bumped.tx.vsize() as u64);
                    let fee = check_spend(&bumped.tx, &bumped.prevouts).unwrap();
                    assert!(fee >= least, "{what}, {way}: pays {fee}, and {least} is asked");
                }
                (answer, _) => panic!("{what}, {way}: {:?}", answer.map(|payment| payment.review)),
            }
        }
    }

    // BDK alone builds the five-output payment's replacement as well: 3,049 sats for 506 vB, its size
    // with the payment's own signatures. It is refused for a payment that paid more than that, and for
    // one that paid less and leaves it a sat short of that size. A sat less paid, and it goes through.
    for (more, goes_through) in [(860, false), (16, false), (15, true)] {
        let (mut w, first) = five_outputs(more);
        show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
        let alone = today::fee_bump(&mut w.host, &first.tx, &first.change, rate(6));
        match goes_through {
            true => assert_eq!(alone.unwrap().fee().unwrap(), first.review.fee + Amount::from_sat(506)),
            false => assert_eq!(alone.unwrap_err(), too_little, "a payment that paid {}", first.review.fee),
        }
    }
}

/// The size [`check_replacement`] holds a replacement to. A coin in `resized` counts at the size of
/// its next signature, so a replacement built with every coin resized counts at the size it is
/// signed at. A coin left out counts with the witness it has in the payment, so a replacement BDK
/// built alone counts with the payment's signatures. Here that is the payment's own size, since the
/// outputs are the same. A coin of neither is refused.
///
/// Each size is asked for twice. A payment fee that leaves the replacement exactly 1 sat/vB of that
/// size on top goes through, and a sat more is refused. So is a payment fee as high as the
/// replacement's own, or a sat under it.
///
/// The payments are of one, two and three coins, with signatures that grow, ones that do not, and
/// both together (a key that has run out of one-time keys). They weigh none, one and two weight
/// units past a whole vbyte, so a count that is one unit off either way, for the whole replacement
/// or for one coin, shows in one of them.
#[test]
fn a_replacement_is_held_to_the_size_it_is_signed_at() {
    let too_little = "the replacement would not pay for its own size on top of what the payment paid";
    // Each payment: the signer, whether the second key has run out, the amount, how many coins that
    // takes, and how many weight units past a whole vbyte the payment is.
    for (policy, run_out, sats, coins, past_a_vbyte) in [
        (Policy::Stateful, false, 200_000, 2, 2),
        (Policy::StatelessOnly, false, 200_000, 2, 0),
        (Policy::Stateful, true, 250_000, 3, 1),
        (Policy::Stateful, false, 250_000, 3, 0),
        (Policy::Stateful, false, 50_000, 1, 0),
        (Policy::StatelessOnly, false, 50_000, 1, 1),
    ] {
        let mut w = if run_out { out_of_one_time_keys(world(policy)) } else { world(policy) };
        let first = w.pay("with a wallet", Amount::from_sat(sats)).unwrap();
        assert_eq!((first.spent.len(), first.tx.weight().to_wu() % 4), (coins, past_a_vbyte));
        show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
        let held_to = |replacement: &Psbt, resized: &[(Coin, usize)], vsize: usize| {
            let leaves = replacement.fee().unwrap() - Amount::from_sat(vsize as u64);
            assert_eq!(check_replacement(replacement, &first.tx, resized, leaves), Ok(()));
            let a_sat_more = leaves + Amount::from_sat(1);
            assert_eq!(check_replacement(replacement, &first.tx, resized, a_sat_more).unwrap_err(), too_little);
            // A payment that paid as much as the replacement would, or a sat less, is not replaced.
            let as_much = replacement.fee().unwrap();
            for paid in [as_much, as_much - Amount::from_sat(1)] {
                assert_eq!(check_replacement(replacement, &first.tx, resized, paid).unwrap_err(), too_little);
            }
        };

        let alone = today::fee_bump(&mut w.host, &first.tx, &first.change, rate(10)).unwrap();
        held_to(&alone, &[], first.tx.vsize());

        let next = |(coin, _): &(Coin, usize)| (coin.clone(), w.signer.next_signature_size(&coin.lock.key).unwrap());
        let resized: Vec<_> = first.spent.iter().map(next).collect();
        let unsigned = build_fee_bump(&mut w.host, &first.tx, &resized, &first.change, rate(10)).unwrap();
        let signed = w.sign(unsigned.clone(), resized.clone(), first.change.clone());
        held_to(&unsigned, &resized, signed.tx.vsize());
        assert_eq!(signed.tx.weight().to_wu() % 4, past_a_vbyte);
        // A stateful signature grows with each use, so the two sizes differ.
        assert_eq!(signed.tx.vsize() > first.tx.vsize(), policy == Policy::Stateful);
        // A replacement that has lost a previous output has no fee to check, and is refused.
        let mut lost = unsigned.clone();
        lost.inputs[0].witness_utxo = None;
        let refusal = check_replacement(&lost, &first.tx, &resized, Amount::ZERO).unwrap_err();
        assert!(refusal.contains("UTXO information is not present"), "{refusal}");

        // Only the second coin resized. It counts as it is signed above, and the others as the payment
        // has them. Nothing is signed at these sizes, so the size is summed here as the code sums it.
        // The two cases above hold that sum to a signed size.
        if let Some(second) = resized.get(1) {
            let second = [second.clone()];
            let mixed = build_fee_bump(&mut w.host, &first.tx, &second, &first.change, rate(10)).unwrap();
            let witness = |txin: &TxIn| {
                let of = if txin.previous_output == second[0].0.outpoint { &signed.tx } else { &first.tx };
                of.input.iter().find(|spent| spent.previous_output == txin.previous_output).unwrap().witness.size()
            };
            let witnesses: usize = mixed.unsigned_tx.input.iter().map(witness).sum();
            let weight = mixed.unsigned_tx.weight() + Weight::from_wu(2 + witnesses as u64);
            held_to(&mixed, &second, weight.to_vbytes_ceil() as usize);
        }

        // Replacements that spend another coin, which neither fee bump builds: by itself, and after a
        // coin of the payment.
        let unspent = |(coin, _): &(Coin, usize)| !first.spent.iter().any(|(spent, _)| spent.outpoint == coin.outpoint);
        let other = w.candidates().into_iter().find(unspent);
        let Some(other) = other else { continue };
        let (to, change) = (w.pay_to(), w.watch.add(&w.signer.new_key()));
        // The second pays all but 50,000 sats of its two coins, so it takes both.
        let both = resized[0].0.txout.value + other.0.txout.value - Amount::from_sat(50_000);
        for (coins, amount) in
            [(vec![other.clone()], Amount::from_sat(50_000)), (vec![resized[0].clone(), other.clone()], both)]
        {
            let (stray, _) = build_payment(&mut w.host, &coins, to.clone(), amount, &change, rate(5)).unwrap();
            assert_eq!(stray.unsigned_tx.input.len(), coins.len());
            // Whether or not the payment's coins are resized.
            for resized in [resized.as_slice(), &[]] {
                let refusal = check_replacement(&stray, &first.tx, resized, Amount::ZERO).unwrap_err();
                assert_eq!(refusal, format!("{} is not a coin of the payment", other.0.outpoint));
            }
        }
    }
}

/// The demo asks one thing more of a replacement, a higher fee per virtual byte than the payment
/// paid. A replacement that is larger than its payment can pay for its own size on top and still
/// not pay a higher rate, so [`check_replacement`] compares the two. Bitcoin Core asked the same up
/// to v30, and since v31 it compares the mempool's feerate diagram.
///
/// The replacement here is 514 vB, of a payment of 506 vB, and its fee is set by hand to 90 sat/vB.
/// Each row is what the payment paid, and whether its replacement is refused (`None`: it is not).
/// Every row leaves the replacement its 514 sats on top.
#[test]
fn a_replacement_pays_a_higher_fee_rate_than_its_payment_or_is_refused() {
    let not_higher = Some("the replacement would not pay a higher fee rate than the payment");
    let mut w = world(Policy::Stateful);
    let first = w.pay("with a wallet", PAY).unwrap();
    show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
    let next = |(coin, _): &(Coin, usize)| (coin.clone(), w.signer.next_signature_size(&coin.lock.key).unwrap());
    let resized: Vec<_> = first.spent.iter().map(next).collect();
    let mut replacement = build_fee_bump(&mut w.host, &first.tx, &resized, &first.change, rate(90)).unwrap();
    // BDK set a few sats less than 90 sat/vB of the 514 vB. The rest comes out of the change.
    let fee = Amount::from_sat(514 * 90);
    let more = fee - replacement.fee().unwrap();
    let is_change = |txout: &&mut TxOut| txout.script_pubkey == first.change.script_pubkey;
    replacement.unsigned_tx.output.iter_mut().find(is_change).unwrap().value -= more;
    assert_eq!((first.tx.vsize(), replacement.fee().unwrap()), (506, fee));
    let signed = w.sign(replacement.clone(), resized.clone(), first.change.clone());
    assert_eq!(signed.tx.vsize(), 514);

    let rows = [
        ("a sat less than 90 sat/vB", 506 * 90 - 1, None),
        ("90 sat/vB", 506 * 90, not_higher),
        ("a sat more than 90 sat/vB", 506 * 90 + 1, not_higher),
        ("all but the replacement's own size", 514 * 90 - 514, not_higher),
    ];
    for (what, paid, refused) in rows {
        assert!(paid + 514 <= fee.to_sat(), "{what}");
        let answer = check_replacement(&replacement, &first.tx, &resized, Amount::from_sat(paid));
        assert_eq!(answer.err().as_deref(), refused, "a payment that paid {what}");
    }
}

/// A fee bump keeps a payment's coins, its outputs, its version and its lock time. Each input's
/// sequence it sets again as the demo sets it, to signal replacement and nothing else. So a payment
/// with another sequence is refused before BDK or the signer is shown anything, in the same words
/// on both paths, and no one-time key is used. Its replacement would drop a relative lock, or
/// replace a payment that did not signal it.
///
/// Each row is a payment, validly signed with that one thing set, and why its fee bump is refused
/// (`None`: it goes through, and the replacement has all three as the payment has them).
#[test]
fn a_fee_bump_of_a_payment_it_would_not_keep_as_set_is_refused() {
    let sequence = Some("the payment has an input whose sequence its fee bump would not keep");
    let rows = [
        ("nothing set another way", None),
        ("version 1", None),
        ("version 3", None),
        ("a lock time of 200", None),
        ("a relative lock of six blocks on its first input", sequence),
        ("a second input that does not signal replacement", sequence),
        ("no input that signals replacement", sequence),
    ];
    let set =
        |tx: &Transaction| (tx.version, tx.lock_time, tx.input.iter().map(|txin| txin.sequence).collect::<Vec<_>>());
    for way in ["with a wallet", "with bdk_tx"] {
        for (what, refused) in rows {
            let mut w = world(Policy::Stateful);
            let candidates = w.candidates();
            let change = w.watch.add(&w.signer.new_key());
            let (mut unsigned, spent) = w.build(&candidates, &change);
            let tx = &mut unsigned.unsigned_tx;
            match what {
                "nothing set another way" => {}
                "version 1" => tx.version = Version::ONE,
                "version 3" => tx.version = Version(3),
                "a lock time of 200" => tx.lock_time = absolute::LockTime::from_consensus(200),
                "a relative lock of six blocks on its first input" => tx.input[0].sequence = Sequence::from_height(6),
                "a second input that does not signal replacement" => {
                    tx.input[1].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF
                }
                "no input that signals replacement" => {
                    tx.input.iter_mut().for_each(|txin| txin.sequence = Sequence::ENABLE_LOCKTIME_NO_RBF)
                }
                _ => panic!("no such row: {what}"),
            }
            // Signed as it is, and its parts agree.
            let first = w.sign(unsigned, spent, change);
            first.check().unwrap();
            let before = w.keys_left();
            match (w.bump(way, &first, rate(10)), refused) {
                (Err(refusal), Some(reason)) => {
                    assert_eq!(refusal, reason, "{what}, {way}");
                    assert_eq!(w.keys_left(), before, "{what}, {way}: refused, but a one-time key is gone");
                    let shown = w.host.tx_graph().get_tx(first.tx.compute_txid()).is_some();
                    assert!(!shown, "{what}, {way}: refused, but BDK was shown the payment");
                    // The wallet's builder by itself, and BDK alone, once BDK holds the payment.
                    show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
                    let built = build_fee_bump(&mut w.host, &first.tx, &first.spent, &first.change, rate(10));
                    assert_eq!(built.err().as_deref(), Some(reason), "{what}, built by itself");
                    let alone = today::fee_bump(&mut w.host, &first.tx, &first.change, rate(10));
                    assert_eq!(alone.err().as_deref(), Some(reason), "{what}, built by BDK alone");
                }
                (Ok(bumped), None) => assert_eq!(set(&bumped.tx), set(&first.tx), "{what}, {way}"),
                (answer, _) => panic!("{what}, {way}: {:?}", answer.map(|payment| payment.review)),
            }
        }
    }

    // A replacement that has another version or lock time is refused, whoever built it.
    let mut w = world(Policy::Stateful);
    let first = w.pay("with a wallet", PAY).unwrap();
    show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
    let replacement = today::fee_bump(&mut w.host, &first.tx, &first.change, rate(10)).unwrap();
    assert_eq!(check_replacement(&replacement, &first.tx, &[], first.review.fee), Ok(()));
    let (mut version, mut lock_time) = (replacement.clone(), replacement);
    version.unsigned_tx.version = Version(3);
    lock_time.unsigned_tx.lock_time = absolute::LockTime::from_consensus(200);
    for (replacement, what) in [(version, "version"), (lock_time, "lock time")] {
        let refusal = check_replacement(&replacement, &first.tx, &[], first.review.fee).unwrap_err();
        assert_eq!(refusal, format!("the replacement would not keep the payment's {what}"));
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

    // The same 2 WU with all three coins. `with_bdk_tx.rs` adds a byte per coin for `bdk_tx`, and
    // with two coins the fee would come out the same without it.
    let mut w = world(Policy::Stateful);
    let to = w.pay_to();
    let all = with_bdk_tx::pay(&mut w.watch, &mut w.signer, to, Amount::from_sat(250_000), rate(5)).unwrap();
    assert_eq!(all.spent.len(), 3);
    assert_eq!(all.review.fee.to_sat(), (all.tx.weight() - Weight::from_wu(2)).to_vbytes_ceil() * 5);

    // bdk_tx 0.2.0 also works the fee out in `f32`. At some rates that leaves it a sat under the rate
    // for those 2 WU less.
    let mut w = world(Policy::Stateful);
    let (to, fee_rate) = (w.pay_to(), FeeRate::from_sat_per_kwu(64_046));
    let short = with_bdk_tx::pay(&mut w.watch, &mut w.signer, to, Amount::from_sat(131_643), fee_rate).unwrap();
    let asked = fee_rate.fee_wu(short.tx.weight() - Weight::from_wu(2)).unwrap();
    assert_eq!((short.review.fee.to_sat(), asked.to_sat()), (118_357, 118_358));
}

/// What `bdk_wallet` refuses to build, the `bdk_tx` path refuses as well, and no one-time key is
/// used: a payment below the dust limit, and a fee bump at a rate less than 1 sat/vB above what
/// the payment paid. `bdk_tx 0.2.0` leaves both checks to its caller.
///
/// Each row is what is asked and why each of the two refuses it (`None`: both go through).
#[test]
fn the_bdk_tx_path_refuses_what_the_wallet_refuses() {
    let dust = Some(["Output below the dust limit", "is below the dust limit"]);
    let rate_too_low = Some(["Fee rate too low", "is less than 1 sat/vB above what the payment paid"]);
    let rows = [
        ("a P2WPKH payment a sat below its dust limit of 294 sats", dust),
        ("a P2WPKH payment at its dust limit", None),
        ("a P2TR payment a sat below its dust limit of 330 sats", dust),
        ("a P2TR payment at its dust limit", None),
        ("a P2PKH payment a sat below its dust limit of 546 sats", dust),
        ("a P2PKH payment at its dust limit", None),
        ("a bump of a payment that has an output below the dust limit", dust),
        ("a bump at a rate a step under 1 sat/vB above the payment's", rate_too_low),
        // This replacement pays for its own size at that rate as well. Not every one does, and the test
        // of that rule has one.
        ("a bump at a rate 1 sat/vB above the payment's", None),
    ];
    for (n, way) in ["with a wallet", "with bdk_tx"].into_iter().enumerate() {
        for (what, refused) in rows {
            let mut w = world(Policy::Stateful);
            let p2wpkh = w.pay_to();
            let p2tr = Lock::for_key(&[9; 48]).script_pubkey;
            let p2pkh = ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([9; 20]));
            // Pays `to` its dust limit, less `short` sats.
            let near_dust = |w: &mut World, to: ScriptBuf, limit: u64, short: u64| {
                assert_eq!(to.minimal_non_dust(), Amount::from_sat(limit));
                (w.keys_left(), w.pay_script(way, to, Amount::from_sat(limit - short)))
            };
            // The lowest rate a bump of `payment` may ask for, in sats per 1000 weight units. 250 is 1 sat/vB.
            let floor = |payment: &Payment| (payment.review.fee / payment.tx.weight()).to_sat_per_kwu() + 250;
            let (before, answer) = match what {
                "a P2WPKH payment a sat below its dust limit of 294 sats" => near_dust(&mut w, p2wpkh, 294, 1),
                "a P2WPKH payment at its dust limit" => near_dust(&mut w, p2wpkh, 294, 0),
                "a P2TR payment a sat below its dust limit of 330 sats" => near_dust(&mut w, p2tr, 330, 1),
                "a P2TR payment at its dust limit" => near_dust(&mut w, p2tr, 330, 0),
                "a P2PKH payment a sat below its dust limit of 546 sats" => near_dust(&mut w, p2pkh, 546, 1),
                "a P2PKH payment at its dust limit" => near_dust(&mut w, p2pkh, 546, 0),
                "a bump of a payment that has an output below the dust limit" => {
                    // Made by hand, since neither builds one: all but 100 sats of the payment moved to the change.
                    let candidates = w.candidates();
                    let change = w.watch.add(&w.signer.new_key());
                    let (mut unsigned, spent) = w.build(&candidates, &change);
                    let moved = unsigned.unsigned_tx.output[0].value - Amount::from_sat(100);
                    unsigned.unsigned_tx.output[0].value -= moved;
                    unsigned.unsigned_tx.output[1].value += moved;
                    let first = w.sign(unsigned, spent, change);
                    (w.keys_left(), w.bump(way, &first, rate(10)))
                }
                "a bump at a rate a step under 1 sat/vB above the payment's" => {
                    let first = w.pay(way, PAY).unwrap();
                    (w.keys_left(), w.bump(way, &first, FeeRate::from_sat_per_kwu(floor(&first) - 1)))
                }
                "a bump at a rate 1 sat/vB above the payment's" => {
                    let first = w.pay(way, PAY).unwrap();
                    (w.keys_left(), w.bump(way, &first, FeeRate::from_sat_per_kwu(floor(&first))))
                }
                _ => panic!("no such row: {what}"),
            };
            match (answer, refused) {
                (Err(refusal), Some(reasons)) => {
                    assert!(refusal.contains(reasons[n]), "{what}, {way}: {refusal}");
                    assert_eq!(w.keys_left(), before, "{what}, {way}: refused, but a one-time key is gone");
                }
                (Ok(_), None) => {}
                (answer, _) => panic!("{what}, {way}: {:?}", answer.map(|payment| payment.review)),
            }
        }
    }
}

/// The rule for the numbers a caller hands in. A fee rate of zero, a fee rate at which a block
/// would cost more than 21 million bitcoin, and an amount above 21 million bitcoin are refused
/// before the signer, BDK or `bdk_tx` is asked anything, in the same words on both paths. So no key
/// is made for the change, BDK is not shown the payment, and no one-time key is used. A fee bump
/// checks its payment first, so a payment it refuses is refused for itself, whatever the rate.
///
/// Any other number gets past these checks. The payment or the fee bump is then refused for
/// another reason and no one-time key is used, or it is signed into a valid spend that pays at
/// least the rate asked for. With `bdk_tx` that is the rate for 2 WU less than the real weight, to
/// within a sat (both as above).
///
/// Each row is an amount in sats, a fee rate in sats per 1000 weight units, and why they are
/// refused (`None`: they get past the checks). Every row is asked as a payment. A row that pays
/// 200,000 sats is also the rate of a fee bump, of a payment of 200,000 sats at 5 sat/vB. Then the
/// refused rows are asked of a signer that does not have the coins' keys, of a fee bump whose
/// payment is refused, of the wallet's builders by themselves, of a watch list with no coin, and of
/// a fee bump of a one-coin payment.
#[test]
fn any_amount_and_fee_rate_is_refused_at_no_cost_or_paid_at_that_rate() {
    let zero = Some("the fee rate is zero");
    let too_high = Some("a block at this fee rate would cost more than 21 million bitcoin");
    let too_much = Some("the payment is worth more than 21 million bitcoin");
    let money = Amount::MAX_MONEY.to_sat();
    // The rate at which a block's weight costs 21 million bitcoin.
    let block = money / (Weight::MAX_BLOCK.to_wu() / 1000);
    let rows = [
        ("a fee rate of zero", 200_000, 0, zero),
        // For this amount `bdk_coin_select 0.4.1` failed an assertion.
        ("a fee rate of zero, paying 299 sats", 299, 0, zero),
        // Below the dust limit as well. The number is answered first, on both paths.
        ("a fee rate of zero, paying 100 sats", 100, 0, zero),
        ("the lowest fee rate above zero", 200_000, 1, None),
        ("a fee rate of 10 sat/vB", 200_000, 2500, None),
        // `bdk_tx 0.2.0` pays 118,357 sats here, and the rate for 2 WU less asks 118,358.
        ("a fee rate at which `bdk_tx` comes out a sat short", 131_643, 64_046, None),
        ("a fee rate at which a block costs 21 million bitcoin", 200_000, block, None),
        ("a fee rate a step above that", 200_000, block + 1, too_high),
        // `bdk_wallet 3.2.1` multiplied this rate by a weight past the end of a `u64`.
        ("a fee rate of 2^53", 200_000, 1 << 53, too_high),
        ("a fee rate of 2^62", 200_000, 1 << 62, too_high),
        // `bdk_tx 0.2.0` built this one, and it paid no fee.
        ("a fee rate of 2^62, paying all the coins hold", 310_000, 1 << 62, too_high),
        ("the highest fee rate there is", 200_000, u64::MAX, too_high),
        ("an amount of 21 million bitcoin", money, 1250, None),
        ("an amount a sat above 21 million bitcoin", money + 1, 1250, too_much),
        // With a wallet, this one with its fee on top ran past the end of a `u64` and panicked, and so
        // did the next. `bdk_tx` refused both.
        ("an amount a thousand sats short of the highest there is", u64::MAX - 1_000, 1250, too_much),
        ("the highest amount there is", u64::MAX, 1250, too_much),
        ("the highest amount there is, at a fee rate of zero", u64::MAX, 0, zero),
    ];
    let ours = [zero, too_high, too_much].map(Option::unwrap);
    // The key a signer hands out next in a new world. A payment asks for it, for its change.
    let next_key = world(Policy::Stateful).signer.new_key();
    for way in ["with a wallet", "with bdk_tx"] {
        // What one answer has to be. Says whether the numbers got past the checks.
        let answered = |w: &World, before: Vec<u128>, run: String, answer: Result<Payment, String>, row| {
            let (amount, fee_rate, refused): (u64, FeeRate, Option<&str>) = row;
            match (answer, refused) {
                (Err(refusal), Some(reason)) => {
                    assert_eq!(refusal, reason, "{run}");
                    assert_eq!(w.keys_left(), before, "{run}: refused, but a one-time key is gone");
                    false
                }
                (Err(refusal), None) => {
                    assert!(!ours.contains(&refusal.as_str()), "{run}: {refusal}");
                    assert_eq!(w.keys_left(), before, "{run}: refused, but a one-time key is gone");
                    true
                }
                (Ok(payment), None) => {
                    let fee = check_spend(&payment.tx, &payment.prevouts).unwrap_or_else(|e| panic!("{run}: {e}"));
                    let weight = payment.tx.weight();
                    let (asked, short) = match way {
                        "with bdk_tx" => (fee_rate.fee_wu(weight - Weight::from_wu(2)), Amount::from_sat(1)),
                        _ => (fee_rate.fee_wu(weight), Amount::ZERO),
                    };
                    let asked = asked.unwrap();
                    assert!(fee + short >= asked, "{run}: pays {fee}, and {asked} was asked for");
                    assert_eq!(payment.review.payments[0].1, Amount::from_sat(amount), "{run}");
                    true
                }
                (Ok(_), Some(reason)) => panic!("{run}: went through, and should be refused: {reason}"),
            }
        };
        let paid_before = || {
            let mut w = world(Policy::Stateful);
            let first = w.pay(way, PAY).unwrap();
            (w, first)
        };
        // A refusal for a number changes nothing, and each of them checks that. So the rows share a
        // world, and a payment to bump, until a row gets past the checks.
        let mut paying = world(Policy::Stateful);
        let mut bumping = paid_before();
        for (number, amount, sat_per_kwu, refused) in rows {
            let fee_rate = FeeRate::from_sat_per_kwu(sat_per_kwu);
            let row = (amount, fee_rate, refused);

            let run = format!("{number}, paid {way}");
            let before = paying.keys_left();
            let answer = paying.pay_at(way, paying.pay_to(), Amount::from_sat(amount), fee_rate);
            if answered(&paying, before, run.clone(), answer, row) {
                paying = world(Policy::Stateful);
            } else {
                assert!(!paying.signer.has_key(&next_key), "{run}: refused, but a key was made for the change");
            }

            if Amount::from_sat(amount) == PAY {
                let run = format!("{number}, in a fee bump {way}");
                let (w, first) = &mut bumping;
                let before = w.keys_left();
                let answer = w.bump(way, first, fee_rate);
                if answered(w, before, run.clone(), answer, row) {
                    bumping = paid_before();
                } else {
                    let shown = w.host.tx_graph().get_tx(first.tx.compute_txid()).is_some();
                    assert!(!shown, "{run}: refused, but BDK was shown the payment");
                }
            }
        }
    }

    let mut w = world(Policy::Stateful);
    let first = w.pay("with a wallet", PAY).unwrap();
    let to = w.pay_to();
    let refused_rows = rows.into_iter().filter_map(|(number, amount, sat_per_kwu, refused)| {
        Some((number, Amount::from_sat(amount), FeeRate::from_sat_per_kwu(sat_per_kwu), refused?))
    });
    let refused_rows: Vec<_> = refused_rows.collect();

    // The numbers come before the signer. One that does not have the coins' keys answers
    // "UnknownKey" when it is asked a size, as the last row here shows, and each refused row is
    // refused before that.
    let mut stranger = Signer::new([0x43; 32], Policy::Stateful);
    let asks_the_signer = ("a fee rate of 10 sat/vB", PAY, rate(10), "UnknownKey");
    for (number, amount, fee_rate, reason) in refused_rows.iter().cloned().chain([asks_the_signer]) {
        let mut answers = vec![
            ("paid with a wallet", pay(&mut w.host, &mut w.watch, &mut stranger, to.clone(), amount, fee_rate)),
            ("paid with bdk_tx", with_bdk_tx::pay(&mut w.watch, &mut stranger, to.clone(), amount, fee_rate)),
        ];
        if amount == PAY {
            answers.push(("in a fee bump with a wallet", bump(&mut w.host, &mut stranger, &first, fee_rate)));
            answers.push(("in a fee bump with bdk_tx", with_bdk_tx::bump(&mut stranger, &first, fee_rate)));
        }
        for (how, answer) in answers {
            assert_eq!(answer.err().as_deref(), Some(reason), "{number}, {how}, by a signer without the keys");
        }
    }

    // A fee bump checks its payment first. This one's fee is not the one it says.
    let wrong = bent(copy(&first), "a fee said to be a sat more", &first.spent[0].0);
    let not_the_fee = Some("the payment's fee is not what its transaction pays");
    for (number, _, fee_rate, _) in refused_rows.iter().filter(|row| row.1 == PAY) {
        for way in ["with a wallet", "with bdk_tx"] {
            let refusal = w.bump(way, &wrong, *fee_rate).err();
            assert_eq!(refusal.as_deref(), not_the_fee, "{number}, in a fee bump {way} of a payment that is refused");
        }
    }

    // The wallet's two builders, each by itself. The fee bump is built before BDK is shown the
    // payment and after: a refused rate is refused before BDK is asked.
    let candidates = w.candidates();
    for shown in [false, true] {
        if shown {
            show_payment(&mut w.host, &first.tx, &first.prevouts).unwrap();
        }
        for (number, amount, fee_rate, reason) in &refused_rows {
            // With the coins to choose from, and with none.
            for candidates in [candidates.as_slice(), &[]] {
                let built = build_payment(&mut w.host, candidates, to.clone(), *amount, &first.change, *fee_rate);
                assert_eq!(built.err().as_deref(), Some(*reason), "{number}, built by itself");
            }
            if *amount == PAY {
                let built = build_fee_bump(&mut w.host, &first.tx, &first.spent, &first.change, *fee_rate);
                assert_eq!(built.err().as_deref(), Some(*reason), "{number}, in a fee bump built by itself");
                let built = today::fee_bump(&mut w.host, &first.tx, &first.change, *fee_rate);
                assert_eq!(built.err().as_deref(), Some(*reason), "{number}, in a fee bump BDK builds alone");
                // The signer without the keys once more: the rate comes first after BDK was shown the
                // payment as well.
                let answers = [
                    bump(&mut w.host, &mut stranger, &first, *fee_rate),
                    with_bdk_tx::bump(&mut stranger, &first, *fee_rate),
                ];
                for answer in answers {
                    assert_eq!(answer.err().as_deref(), Some(*reason), "{number}, in a fee bump, shown: {shown}");
                }
            }
        }
    }

    // A watch list with no coin, and a fee bump of a payment of one coin.
    for way in ["with a wallet", "with bdk_tx"] {
        let mut none = world(Policy::Stateful);
        none.watch = WatchList::default();
        let mut one = world(Policy::Stateful);
        let small = one.pay(way, Amount::from_sat(50_000)).unwrap();
        assert_eq!(small.spent.len(), 1);
        for (number, amount, fee_rate, reason) in &refused_rows {
            let refusal = none.pay_at(way, to.clone(), *amount, *fee_rate).err();
            assert_eq!(refusal.as_deref(), Some(*reason), "{number}, paid {way} with no coin");
            assert!(!none.signer.has_key(&next_key), "{number}, {way}: refused, but a key was made for the change");
            if *amount == PAY {
                let before = one.keys_left();
                let refusal = one.bump(way, &small, *fee_rate).err();
                assert_eq!(refusal.as_deref(), Some(*reason), "{number}, in a fee bump {way} of one coin");
                assert_eq!(one.keys_left(), before, "{number}, {way}: refused, but a one-time key is gone");
                let shown = one.host.tx_graph().get_tx(small.tx.compute_txid()).is_some();
                assert!(!shown, "{number}, {way}: refused, but BDK was shown the payment");
            }
        }
    }
}

// ---- One rule for every request ----

fn key_and_leaf(lock: &Lock) -> Vec<u8> {
    let leaf_hash = TapLeafHash::from_script(&lock.leaf_script, lock.control_block.leaf_version);
    [&lock.key[..], leaf_hash.as_ref()].concat()
}

/// Files the second input's key field under a changed key.
fn rename(request: &mut Psbt, change: impl FnOnce(&mut Vec<u8>)) {
    let fields = &mut request.inputs[1].proprietary;
    let (mut named, size) = fields.pop_first().unwrap();
    change(&mut named.key);
    fields.insert(named, size);
}

/// Makes the second input a coin of `key`: previous output, leaf and key field all agree.
fn relock(request: &mut Psbt, key: &[u8; 48]) {
    let lock = Lock::for_key(key);
    let leaf = (lock.leaf_script.clone(), lock.control_block.leaf_version);
    request.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey = lock.script_pubkey.clone();
    request.inputs[1].tap_scripts = [(lock.control_block.clone(), leaf)].into();
    rename(request, |named| *named = key_and_leaf(&lock));
}

/// Puts the second input's leaf under a control block that is not the coin's and sorts before it:
/// even parity and internal key 1. `also` keeps the real entry next to it.
fn move_leaf(request: &mut Psbt, also: bool) {
    let leaves = &mut request.inputs[1].tap_scripts;
    let (real, leaf) = leaves.pop_first().unwrap();
    let mut other = [0; 33];
    (other[0], other[32]) = (0xC2, 1);
    leaves.insert(ControlBlock::decode(&other).unwrap(), leaf.clone());
    if also {
        leaves.insert(real, leaf);
    }
}

/// Bends a request the wallet built, in one place. Input bends go to the second input. By then the
/// signer has checked the first, so a signer that signed as it went would have used a key. The key
/// is one of the signer's, for a coin the payment does not spend.
type Bend = fn(&mut Psbt, &[u8; 48]);

/// The rule the signer, `finish` and `check_spend` keep between them. A request is either refused,
/// and then no one-time key is used, or signed, and then the answer finishes into the transaction
/// the signer was shown, the spend is valid, and the signer showed every payment the transaction
/// makes, adding up with change and fee to what is spent.
///
/// Valid means `check_spend` passes on the previous outputs the request gave. A request that lies
/// about an amount is signed all the same, and only a node would notice.
///
/// Each row is a request, why the signer refuses it (`None`: it signs), and how the request is bent.
#[test]
fn any_request_is_refused_at_no_cost_or_signed_into_a_valid_spend() {
    let rows: [(&str, Option<&str>, Bend); 40] = [
        ("nothing bent", None, |_, _| {}),
        ("an input names no key", Some("input 1 names no key"), |r, _| r.inputs[1].proprietary.clear()),
        ("an input names two keys", Some("input 1 names more than one key"), |r, spare| {
            let second = demo_field(psbt::IN_KEY_AND_SIZE, key_and_leaf(&Lock::for_key(spare)));
            drop(r.inputs[1].proprietary.insert(second, vec![0; 4]))
        }),
        (
            "an input names a key that is not its coin's",
            Some("input 1 is not locked to the key it names"),
            |r, spare| rename(r, |named| *named = key_and_leaf(&Lock::for_key(spare))),
        ),
        ("an input names its key with another leaf", Some("input 1 is not locked to the key it names"), |r, _| {
            rename(r, |named| named[79] ^= 1)
        }),
        (
            "an input names its key with a byte after the leaf",
            Some("input 1 is not locked to the key it names"),
            |r, _| rename(r, |named| named.push(0)),
        ),
        ("an input names a key that is too short", Some("bad key in an input"), |r, _| {
            rename(r, |named| named.truncate(47))
        }),
        ("an input is a coin of another signer", Some("signer refused: UnknownKey"), |r, _| relock(r, &[9; 48])),
        ("the size is a guess", Some("signer refused: SizeChanged"), |r, _| {
            r.inputs[1].proprietary.values_mut().for_each(|size| size[0] ^= 1)
        }),
        ("the size is not four bytes", Some("bad size in an input"), |r, _| {
            r.inputs[1].proprietary.values_mut().for_each(|size| size.push(0))
        }),
        ("another sighash type", Some("input 1 asks for sighash type"), |r, _| {
            r.inputs[1].sighash_type = Some(TapSighashType::All.into())
        }),
        ("no leaf script", Some("input 1 comes without its leaf script"), |r, _| r.inputs[1].tap_scripts.clear()),
        ("the leaf under another control block", Some("input 1 comes without its leaf script"), |r, _| {
            move_leaf(r, false)
        }),
        ("a second leaf entry that sorts first", None, |r, _| move_leaf(r, true)),
        ("the leaf as version 0xC0", Some("input 1 comes without its leaf script"), |r, _| {
            r.inputs[1].tap_scripts.values_mut().for_each(|leaf| leaf.1 = LeafVersion::TapScript)
        }),
        ("signature fields already there, before and after the real one", None, |r, _| {
            for stray in [vec![], vec![0xff; 80]] {
                r.inputs[1].proprietary.insert(demo_field(psbt::IN_SIGNATURE, stray), vec![0; 548]);
            }
        }),
        ("a scriptSig already there", None, |r, _| {
            r.inputs[1].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]))
        }),
        ("a witness already there", None, |r, _| r.inputs[1].final_script_witness = Some(Witness::from_slice(&[[1]]))),
        ("no previous output", Some("an input has no previous output"), |r, _| r.inputs[1].witness_utxo = None),
        // Past the end of a `u64` each of the next two adds up to what it did before.
        (
            "previous outputs too large to add up",
            Some("the previous outputs are worth more than 21 million"),
            |r, _| {
                let was = r.inputs[0].witness_utxo.as_ref().unwrap().value;
                r.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(u64::MAX);
                r.inputs[1].witness_utxo.as_mut().unwrap().value += was + Amount::from_sat(1)
            },
        ),
        ("outputs too large to add up", Some("the outputs are worth more than 21 million"), |r, _| {
            let was = r.unsigned_tx.output[0].value;
            r.unsigned_tx.output[0].value = Amount::from_sat(u64::MAX);
            r.unsigned_tx.output[1].value += was + Amount::from_sat(1)
        }),
        (
            "a previous output worth 21 million bitcoin",
            Some("the previous outputs are worth more than 21 million"),
            |r, _| r.inputs[1].witness_utxo.as_mut().unwrap().value = Amount::MAX_MONEY,
        ),
        (
            "an output worth a sat more than 21 million bitcoin",
            Some("the outputs are worth more than 21 million"),
            |r, _| r.unsigned_tx.output[0].value = Amount::MAX_MONEY + Amount::from_sat(1),
        ),
        ("all 21 million bitcoin, in and out", None, |r, _| {
            let spent: Amount = r.inputs.iter().map(|input| input.witness_utxo.as_ref().unwrap().value).sum();
            let sent: Amount = r.unsigned_tx.output.iter().map(|txout| txout.value).sum();
            r.inputs[1].witness_utxo.as_mut().unwrap().value += Amount::MAX_MONEY - spent;
            r.unsigned_tx.output[0].value += Amount::MAX_MONEY - sent;
        }),
        ("a previous output said to be worth a sat more", None, |r, _| {
            r.inputs[1].witness_utxo.as_mut().unwrap().value += Amount::from_sat(1)
        }),
        ("a previous output locked to another key", Some("input 1 is not locked to the key it names"), |r, spare| {
            r.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey = Lock::for_key(spare).script_pubkey
        }),
        ("the same coin twice", Some("input 1 spends a coin that an earlier input spends"), |r, _| {
            (r.unsigned_tx.input[1], r.inputs[1]) = (r.unsigned_tx.input[0].clone(), r.inputs[0].clone())
        }),
        (
            "one coin spent twice, as a coin of each key",
            Some("input 1 spends a coin that an earlier input spends"),
            |r, _| r.unsigned_tx.input[1].previous_output = r.unsigned_tx.input[0].previous_output,
        ),
        ("two coins of one key", Some("input 1 spends a second coin of the same key"), |r, _| {
            let first = r.inputs[0].proprietary.keys().next().unwrap().key[..48].try_into().unwrap();
            relock(r, &first)
        }),
        ("the null outpoint spent", Some("input 1 spends no coin"), |r, _| {
            r.unsigned_tx.input[1].previous_output = OutPoint::null()
        }),
        ("no inputs", Some("a transaction needs an input and an output"), |r, _| {
            r.unsigned_tx.input.clear();
            r.inputs.clear()
        }),
        ("no outputs", Some("a transaction needs an input and an output"), |r, _| {
            r.unsigned_tx.output.clear();
            r.outputs.clear()
        }),
        ("a transaction over a megabyte", Some("the transaction is over a megabyte"), |r, _| {
            r.unsigned_tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x51; 1_000_000])
        }),
        ("an output worth more than the inputs", Some("the outputs exceed the inputs"), |r, _| {
            r.unsigned_tx.output[0].value = Amount::from_sat(400_000)
        }),
        // The words are rust-bitcoin's.
        ("an output that is no address", Some("witness program"), |r, _| {
            r.unsigned_tx.output[0].script_pubkey = ScriptBuf::new()
        }),
        ("change said to pay another signer's key", Some("an output claims to be change"), |r, _| {
            r.outputs.iter_mut().for_each(|output| output.proprietary.values_mut().for_each(|key| *key = vec![9; 48]))
        }),
        ("every output said to be change", Some("an output claims to be change"), |r, spare| {
            r.outputs
                .iter_mut()
                .for_each(|o| drop(o.proprietary.insert(demo_field(psbt::OUT_KEY, vec![]), spare.to_vec())))
        }),
        ("a change key with a byte after it", Some("bad key in an output"), |r, _| {
            r.outputs.iter_mut().for_each(|output| output.proprietary.values_mut().for_each(|key| key.push(0)))
        }),
        ("change that is not marked", None, |r, _| r.outputs.iter_mut().for_each(|output| output.proprietary.clear())),
        ("change in two outputs", None, |r, _| {
            let (change, marked) = (r.unsigned_tx.output[1].clone(), r.outputs[1].clone());
            r.unsigned_tx.output[0].value -= change.value;
            r.unsigned_tx.output.push(change);
            r.outputs.push(marked);
        }),
    ];
    let mut w = world(Policy::Stateful);
    let change = w.watch.add(&w.signer.new_key());
    let spare = w.keys[0];
    let left = |w: &World| (w.keys_left(), w.signer.one_time_keys_left(&change.key));
    for (bent, refused, bend) in rows {
        // A fresh request every time, since a signed one moves the sizes on.
        let candidates = w.candidates();
        let (unsigned, spent) = w.build(&candidates, &change);
        let mut request = Psbt::deserialize(&psbt::request(unsigned, &spent, &change)).unwrap();
        bend(&mut request, &spare);
        let before = left(&w);
        match (psbt::review_and_sign(&request.serialize(), &mut w.signer), refused) {
            (Err(refusal), Some(reason)) => {
                assert!(refusal.contains(reason), "{bent}: {refusal}");
                assert_eq!(left(&w), before, "{bent}: refused, but a one-time key is gone");
            }
            (Ok((response, review)), None) => {
                let (tx, prevouts) = psbt::finish(&response).unwrap_or_else(|e| panic!("{bent}: signed, but {e}"));
                check_spend(&tx, &prevouts).unwrap_or_else(|e| panic!("{bent}: signed, but {e}"));
                assert_eq!(tx.compute_txid(), request.unsigned_tx.compute_txid(), "{bent}: another transaction");
                // Every output that is not marked as change is shown as a payment to its own address.
                let marked = demo_field(psbt::OUT_KEY, vec![]);
                let unmarked =
                    tx.output.iter().zip(&request.outputs).filter(|(_, o)| !o.proprietary.contains_key(&marked));
                let paid: Vec<_> = unmarked.map(|(txout, _)| (txout.script_pubkey.clone(), txout.value)).collect();
                let shown: Vec<_> = review.payments.iter().map(|(to, amount)| (to.script_pubkey(), *amount)).collect();
                assert_eq!(shown, paid, "{bent}: the review shows other payments");
                let total = shown.iter().map(|(_, amount)| *amount).sum::<Amount>() + review.change + review.fee;
                assert_eq!(
                    total,
                    prevouts.iter().map(|prevout| prevout.value).sum(),
                    "{bent}: the review does not add up"
                );
            }
            (answer, _) => panic!("{bent}: {:?}", answer.map(|(_, review)| review)),
        }
    }
}

#[test]
fn restore_with_the_same_tree_depth_reproduces_the_backup_key() {
    let seed = [42; 32];
    let demo = Signer::new(seed, Policy::Stateful).new_key();
    for depth in [31, 255] {
        let mut signer = Signer::new_with_depth(seed, Policy::Stateful, depth);
        let key = signer.new_key();
        assert_eq!(key == demo, depth == 31);
        assert_eq!(signer.one_time_keys_left(&key), u128::from(depth) + 1);
        assert_eq!(signer.next_signature_size(&key), Ok(548));
        let first = signer.sign(&key, [1; 32], 548).unwrap();
        assert_eq!(first.len(), 548);
        assert!(shrincs::shrincs_verify(&[1; 32], &first, b"bitcoin-tx", &key));
        assert_eq!(signer.one_time_keys_left(&key), u128::from(depth));

        let mut restored = Signer::new_with_depth(seed, Policy::StatelessOnly, depth);
        assert_eq!(restored.new_key(), key);
        assert_eq!(restored.one_time_keys_left(&key), 0);
        assert_eq!(restored.next_signature_size(&key), Ok(5777));
        let stateless = restored.sign(&key, [2; 32], 5777).unwrap();
        assert_eq!(stateless.len(), 5777);
        assert!(shrincs::shrincs_verify(&[2; 32], &stateless, b"bitcoin-tx", &key));
    }
}
