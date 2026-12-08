//! The payment and its fee bump once more, built by `bdk_tx 0.2.0` with no `Wallet`. `bdk_tx` is
//! the crate behind `bdk_wallet` 3.2.1's unstable `create_psbt` and `replace_by_fee`.
//!
//! What it already does that `bdk_wallet`'s `TxBuilder` cannot: pick among coins it does not own,
//! given their weights, and build the replacement for a payment it was never shown, given that
//! payment's weight and fee. What stays the same: every size still comes from the signer, and
//! steps 1, 2, 4 and 5 are still done by hand.

use bdk_tx::{
    selection_algorithm_lowest_fee_bnb, ChangeScript, Input, InputCandidates, Output, PsbtParams, RbfParams,
    SelectorParams,
};
use bdk_wallet::bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, TxIn, TxOut};

use crate::signer::Signer;
use crate::wallet::{psbt_input, Coin, Lock, WatchList, REPLACEABLE};
use crate::{sign_and_finish, Payment};

/// Each coin with the size the signer says its next signature will have.
fn sized(signer: &Signer, coins: impl IntoIterator<Item = Coin>) -> Result<Vec<(Coin, usize)>, String> {
    let size = |coin: &Coin| signer.next_signature_size(&coin.lock.key).map_err(|refused| format!("{refused:?}"));
    coins.into_iter().map(|coin| size(&coin).map(|size| (coin, size))).collect()
}

/// A coin as `bdk_tx` takes one it has no descriptor for: its PSBT input, and the weight of its
/// witness once signed. `bdk_tx` adds that to a base weight without the witness's one-byte item
/// count (`bdk_wallet`'s base has it), so the byte is added here.
///
/// `bdk_tx 0.2.0` still sets the fee for 2 WU less than the real weight. It calls a coin handed in
/// this way segwit only once it has a final witness, so it leaves out the segwit marker and flag.
fn input((coin, signature_bytes): &(Coin, usize)) -> Result<Input, String> {
    let witness = coin.lock.satisfaction_weight(*signature_bytes).to_wu() as usize + 1;
    Input::from_psbt_input(coin.outpoint, REPLACEABLE, psbt_input(coin), witness, None, false, None)
        .map_err(|e| e.to_string())
}

/// Where the change goes, and what spending it later will cost: `bdk_tx` counts that cost when it
/// compares coins. It is one more size only the signer knows.
fn change_script(signer: &Signer, change: &Lock) -> Result<ChangeScript, String> {
    let size = signer.next_signature_size(&change.key).map_err(|refused| format!("{refused:?}"))?;
    Ok(ChangeScript::from_script(change.script_pubkey.clone(), change.satisfaction_weight(size)))
}

/// [`crate::pay`] without the `Wallet`: `bdk_tx` picks the coins and builds the payment.
pub fn pay(
    watch: &mut WatchList,
    signer: &mut Signer,
    pay_to: ScriptBuf,
    amount: Amount,
    fee_rate: FeeRate,
) -> Result<Payment, String> {
    let candidates = sized(signer, watch.coins())?;
    let change = watch.add(&signer.new_key());
    let inputs = candidates.iter().map(input).collect::<Result<Vec<_>, _>>()?;
    let params =
        SelectorParams::new(fee_rate, vec![Output::with_script(pay_to, amount)], change_script(signer, &change)?);
    // Every coin is optional. The lowest fee decides, and each coin's fee follows its signature size.
    let selection = InputCandidates::new([], inputs)
        .into_selection(selection_algorithm_lowest_fee_bnb(fee_rate, 100_000), params)
        .map_err(|e| e.to_string())?;
    let unsigned = selection.create_psbt(PsbtParams::default()).map_err(|e| e.to_string())?;
    let picked = |txin: &TxIn| {
        candidates.iter().find(|(coin, _)| coin.outpoint == txin.previous_output).expect("a candidate").clone()
    };
    let spent = unsigned.unsigned_tx.input.iter().map(picked).collect();
    sign_and_finish(unsigned, spent, change, signer)
}

/// [`crate::bump`] without the `Wallet`. `bdk_tx` is not shown the payment it replaces: it is told
/// that payment's weight and fee, and handed the same coins at the sizes the signer answers now.
///
/// Limit: only the same coins. A payment whose `spent` is not exactly the coins its `tx` spends is
/// refused, since the result could be a second payment and not a replacement. If the coins no
/// longer cover the fee (a lost counter makes every signature 5777 bytes), this fails. A wallet
/// would offer its other coins as well.
pub fn bump(signer: &mut Signer, payment: &Payment, fee_rate: FeeRate) -> Result<Payment, String> {
    // `bdk_tx` never sees the payment, so this check is all that ties the replacement to the payment's coins.
    let sorted = |mut outpoints: Vec<OutPoint>| {
        outpoints.sort();
        outpoints
    };
    let listed = sorted(payment.spent.iter().map(|(coin, _)| coin.outpoint).collect());
    if listed != sorted(payment.tx.input.iter().map(|txin| txin.previous_output).collect()) {
        return Err("the payment's coin list is not what its transaction spends".into());
    }
    let resized = sized(signer, payment.spent.iter().map(|(coin, _)| coin.clone()))?;
    let inputs = resized.iter().map(input).collect::<Result<Vec<_>, _>>()?;
    let is_payment = |txout: &&TxOut| txout.script_pubkey != payment.change.script_pubkey;
    let outputs = payment.tx.output.iter().filter(is_payment);
    let outputs = outputs.map(|txout| Output::with_script(txout.script_pubkey.clone(), txout.value)).collect();
    let replaced = RbfParams::new([(payment.tx.weight(), payment.review.fee)], Amount::ZERO);
    let params = SelectorParams {
        replace: Some(replaced),
        ..SelectorParams::new(fee_rate, outputs, change_script(signer, &payment.change)?)
    };
    // Every coin must be spent again, so there is nothing to pick.
    let selection = InputCandidates::new(inputs, [])
        .into_selection(|selector| selector.select_until_target_met(), params)
        .map_err(|e| e.to_string())?;
    let unsigned = selection.create_psbt(PsbtParams::default()).map_err(|e| e.to_string())?;
    sign_and_finish(unsigned, resized, payment.change.clone(), signer)
}
