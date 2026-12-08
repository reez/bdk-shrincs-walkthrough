//! What a BDK developer would normally call, and what the libraries answer today.
//!
//! Each function makes the ordinary call with SHRINCS data and returns what the library answers.
//! `tests/flow.rs` asserts each answer.

use bdk_wallet::bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bdk_wallet::bitcoin::{taproot, FeeRate, Network, Psbt, Transaction};
use bdk_wallet::miniscript::psbt::PsbtExt;
use bdk_wallet::Wallet;

use crate::wallet::{self, Lock};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `bdk_wallet`: create a wallet whose descriptor holds the SHRINCS key in a tapscript leaf.
/// (There is also no way to write "leaf version 0xC2" in a descriptor.)
pub fn create_wallet(shrincs_key: &[u8; 48]) -> Result<(), String> {
    let unspendable = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    let descriptor = format!("tr({unspendable},pk({}))", hex(shrincs_key));
    Wallet::create_single(descriptor)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .map(drop)
        .map_err(|e| e.to_string())
}

/// rust-bitcoin: make the key and the signature into the types its PSBT taproot fields hold
/// (`XOnlyPublicKey` for `PSBT_IN_TAP_BIP32_DERIVATION`, `taproot::Signature` for
/// `PSBT_IN_TAP_SCRIPT_SIG`). Returns both answers.
pub fn standard_psbt_fields(shrincs_key: &[u8; 48], signature: &[u8]) -> (Result<(), String>, Result<(), String>) {
    (
        XOnlyPublicKey::from_slice(shrincs_key).map(drop).map_err(|e| e.to_string()),
        taproot::Signature::from_slice(signature).map(drop).map_err(|e| e.to_string()),
    )
}

/// rust-miniscript: finalize the signed PSBT the normal way. (`Wallet::finalize_psbt` is not
/// called: it stops earlier, at any coin the wallet has no descriptor for, SHRINCS or not.)
pub fn finalize(signed: &[u8]) -> Result<(), String> {
    let mut psbt = Psbt::deserialize(signed).expect("the signer returned a PSBT");
    psbt.finalize_mut(&Secp256k1::new()).map_err(|errors| format!("{errors:?}"))
}

/// `bdk_wallet`: bump the fee of a payment BDK has been shown ([`wallet::show_payment`]), telling
/// it only which output is change and to keep to the same coins. BDK builds the bump; it is the
/// signer that refuses it. The call goes through [`wallet::build_fee_bump`], which checks the fee
/// rate first ([`wallet::check_fee_rate`]) and the fee BDK set last
/// ([`wallet::check_replacement`]).
pub fn fee_bump(host: &mut Wallet, tx: &Transaction, change: &Lock, fee_rate: FeeRate) -> Result<Psbt, String> {
    wallet::build_fee_bump(host, tx, &[], change, fee_rate)
}
