//! What travels between wallet and signer: an ordinary PSBT plus three made-up fields.
//!
//! The standard taproot PSBT fields are typed for 32-byte keys and 64-byte Schnorr signatures, so
//! they cannot carry SHRINCS data (see `today.rs`). These three proprietary fields are the least
//! this spend needed. They are a strawman to argue about, not a proposal.
//!
//! | Where  | Field             | Key                      | Value                          |
//! |--------|-------------------|--------------------------|--------------------------------|
//! | input  | [`IN_KEY_AND_SIZE`] | SHRINCS key, leaf hash | signature size the fee assumes |
//! | input  | [`IN_SIGNATURE`]  | SHRINCS key, leaf hash   | the signature                  |
//! | output | [`OUT_KEY`]       | (empty)                  | SHRINCS key this output pays   |
//!
//! The output field is for change. Today a device recognizes change from a BIP-32 path. SHRINCS
//! has no unhardened public derivation (no xpub) and no standard way to name a key yet, so this
//! strawman sends the key itself: the device must already hold it, or regenerate it.

use bdk_wallet::bitcoin::amount::CheckedSum;
use bdk_wallet::bitcoin::psbt::raw::ProprietaryKey;
use bdk_wallet::bitcoin::{Address, Amount, Network, Psbt, TapSighashType, Transaction, TxOut, Witness};

use crate::signer::Signer;
use crate::wallet::{hash_to_sign, leaf_version, Coin, Lock};

const PREFIX: &[u8] = b"shrincs-demo";
pub const IN_KEY_AND_SIZE: u8 = 0;
pub const IN_SIGNATURE: u8 = 1;
pub const OUT_KEY: u8 = 2;

fn field(subtype: u8, key: Vec<u8>) -> ProprietaryKey {
    ProprietaryKey { prefix: PREFIX.to_vec(), subtype, key }
}

fn key_and_leaf(lock: &Lock) -> Vec<u8> {
    [&lock.key[..], lock.leaf_hash().as_ref()].concat()
}

/// Wallet: turns BDK's PSBT into the request for the signer. `spent` pairs each coin with the
/// signature size the fee was set for.
pub fn request(mut psbt: Psbt, spent: &[(Coin, usize)], change: &Lock) -> Vec<u8> {
    for (txin, input) in psbt.unsigned_tx.input.iter().zip(&mut psbt.inputs) {
        if let Some((coin, bytes)) = spent.iter().find(|(coin, _)| coin.outpoint == txin.previous_output) {
            input
                .proprietary
                .insert(field(IN_KEY_AND_SIZE, key_and_leaf(&coin.lock)), (*bytes as u32).to_le_bytes().to_vec());
        }
    }
    for (txout, output) in psbt.unsigned_tx.output.iter().zip(&mut psbt.outputs) {
        if txout.script_pubkey == change.script_pubkey {
            output.proprietary.insert(field(OUT_KEY, vec![]), change.key.to_vec());
        }
    }
    psbt.serialize()
}

/// What the signer shows its user before signing.
#[derive(Debug)]
pub struct Review {
    pub payments: Vec<(Address, Amount)>,
    /// Outputs the signer has verified pay its own keys.
    pub change: Amount,
    pub fee: Amount,
    pub signature_bytes: Vec<usize>,
}

/// Signer: reads the request, works out what the transaction does, and signs every input. Each
/// must name one of its keys. Returns the PSBT with the signatures added.
///
/// All or nothing: every output and every input is checked before the first signature is made,
/// so a request the signer refuses costs no one-time key. Limits: one input per key (two coins on
/// one key would need two different sizes from one answer), and no input for another signer. An
/// input that asks for another sighash type than the default is refused, and so is one that names
/// no key or comes without its leaf script, since [`finish`] could not use the signatures.
pub fn review_and_sign(request: &[u8], signer: &mut Signer) -> Result<(Vec<u8>, Review), String> {
    let mut psbt = Psbt::deserialize(request).map_err(|e| e.to_string())?;
    let tx = psbt.unsigned_tx.clone();
    let prevouts: Vec<TxOut> = psbt
        .inputs
        .iter()
        .map(|input| input.witness_utxo.clone().ok_or("an input has no previous output"))
        .collect::<Result<_, _>>()?;
    // Both totals first, so nothing added up below can overflow.
    let spent = prevouts.iter().map(|prevout| prevout.value).checked_sum().ok_or("the amounts overflow")?;
    let sent = tx.output.iter().map(|txout| txout.value).checked_sum().ok_or("the amounts overflow")?;

    let mut review = Review { payments: vec![], change: Amount::ZERO, fee: Amount::ZERO, signature_bytes: vec![] };
    for (txout, output) in tx.output.iter().zip(&psbt.outputs) {
        match output.proprietary.get(&field(OUT_KEY, vec![])) {
            // Change is only believed if the key is ours and really produces this output script.
            Some(key) => {
                let key: [u8; 48] = key[..].try_into().map_err(|_| "bad key in an output")?;
                if !signer.has_key(&key) || Lock::for_key(&key).script_pubkey != txout.script_pubkey {
                    return Err("an output claims to be change but does not pay one of this signer's keys".into());
                }
                review.change += txout.value;
            }
            None => {
                let address =
                    Address::from_script(&txout.script_pubkey, Network::Regtest).map_err(|e| e.to_string())?;
                review.payments.push((address, txout.value));
            }
        }
    }
    review.fee = spent.checked_sub(sent).ok_or("the outputs exceed the inputs")?;

    // First pass: check every input. Nothing is signed yet.
    let mut to_sign = Vec::new();
    for (index, input) in psbt.inputs.iter().enumerate() {
        let mut asked = input.proprietary.iter().filter(|(k, _)| k.prefix == PREFIX && k.subtype == IN_KEY_AND_SIZE);
        let Some((asked, size)) = asked.next().map(|(k, v)| (k.key.clone(), v.clone())) else {
            return Err(format!("input {index} names no key"));
        };
        if input.proprietary.keys().filter(|k| k.prefix == PREFIX && k.subtype == IN_KEY_AND_SIZE).count() > 1 {
            return Err(format!("input {index} names more than one key"));
        }
        let key: [u8; 48] = asked.get(..48).and_then(|k| k.try_into().ok()).ok_or("bad key in an input")?;
        let expected = u32::from_le_bytes(size[..].try_into().map_err(|_| "bad size in an input")?) as usize;
        // Sign only the leaf the signer would have built for this key itself.
        let lock = Lock::for_key(&key);
        if asked[48..] != lock.leaf_hash()[..] || prevouts[index].script_pubkey != lock.script_pubkey {
            return Err(format!("input {index} is not locked to the key it names"));
        }
        if to_sign.iter().any(|(_, _, other, _, _)| *other == key) {
            return Err(format!("input {index} spends a second coin of the same key"));
        }
        // The hash below is the default sighash only, so an input that asks for another type is refused.
        if let Some(ty) = input.sighash_type.filter(|ty| *ty != TapSighashType::Default.into()) {
            return Err(format!("input {index} asks for sighash type {ty}, not the default"));
        }
        let hash = hash_to_sign(&tx, index, &prevouts, lock.leaf_hash())?;
        signer.would_sign(&key, &hash, expected).map_err(|refused| format!("signer refused: {refused:?}"))?;
        // Checked last, so that BDK's own fee bump is still refused for its sizes, as step 6 prints.
        if input.tap_scripts.get(&lock.control_block) != Some(&(lock.leaf_script, leaf_version())) {
            return Err(format!("input {index} comes without its leaf script"));
        }
        to_sign.push((index, asked, key, hash, expected));
    }

    // Second pass: everything checked out, so sign.
    for (index, asked, key, hash, expected) in to_sign {
        let signature = signer.sign(&key, hash, expected).map_err(|refused| format!("signer refused: {refused:?}"))?;
        review.signature_bytes.push(signature.len());
        psbt.inputs[index].proprietary.insert(field(IN_SIGNATURE, asked), signature);
    }
    Ok((psbt.serialize(), review))
}

/// Wallet: turns the signer's answer into a finished transaction. rust-miniscript's finalizer
/// cannot do this (it skips every leaf that is not version `0xC0`), so the witness is put together
/// by hand: signature, leaf script, control block. The signature and the leaf are looked up the
/// way the signer filed and checked them, so wallet and signer agree on which entries count. Also
/// returns the outputs being spent.
pub fn finish(response: &[u8]) -> Result<(Transaction, Vec<TxOut>), String> {
    let mut psbt = Psbt::deserialize(response).map_err(|e| e.to_string())?;
    let mut prevouts = Vec::new();
    for input in &mut psbt.inputs {
        prevouts.push(input.witness_utxo.clone().ok_or("an input has no previous output")?);
        // The signer files its signature under the key the input names, so that is the one to take.
        let named = input.proprietary.keys().find(|k| k.prefix == PREFIX && k.subtype == IN_KEY_AND_SIZE);
        let signed = named.and_then(|k| input.proprietary.get_key_value(&field(IN_SIGNATURE, k.key.clone())));
        let (filed, signature) = signed.ok_or("an input has no SHRINCS signature under the key it names")?;
        let key: [u8; 48] = filed.key.get(..48).and_then(|k| k.try_into().ok()).ok_or("bad key in an input")?;
        // The entry the signer checked: this key's leaf under this key's control block.
        let lock = Lock::for_key(&key);
        let leaf = (lock.leaf_script.clone(), leaf_version());
        if filed.key[48..] != lock.leaf_hash()[..] || input.tap_scripts.get(&lock.control_block) != Some(&leaf) {
            return Err("the signed leaf is not in the PSBT".into());
        }
        let witness = [signature.clone(), lock.leaf_script.to_bytes(), lock.control_block.serialize()];
        input.final_script_witness = Some(Witness::from_slice(&witness));
        // A P2TR spend has an empty scriptSig, so one that came with the PSBT is dropped.
        input.final_script_sig = None;
    }
    Ok((psbt.extract_tx_unchecked_fee_rate(), prevouts))
}
