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
use bdk_wallet::bitcoin::{Amount, FeeRate, ScriptBuf, TxIn, TxOut};

use crate::signer::Signer;
use crate::wallet::{
    check_amount, check_fee_rate, check_replaceable, check_replacement, psbt_input, Coin, Lock, WatchList, REPLACEABLE,
};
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

/// A payment as `bdk_tx` takes it. `bdk_tx 0.2.0` leaves the dust check to its caller (a TODO on
/// its `SelectorParams`), so it is made here, the way `bdk_wallet` makes it.
fn output(script_pubkey: ScriptBuf, value: Amount) -> Result<Output, String> {
    if value < script_pubkey.minimal_non_dust() {
        return Err(format!("an output of {} sats is below the dust limit", value.to_sat()));
    }
    Ok(Output::with_script(script_pubkey, value))
}

/// Where the change goes, and what spending it later will cost: `bdk_tx` counts that cost when it
/// compares coins. It is one more size only the signer knows.
fn change_script(signer: &Signer, change: &Lock) -> Result<ChangeScript, String> {
    let size = signer.next_signature_size(&change.key).map_err(|refused| format!("{refused:?}"))?;
    Ok(ChangeScript::from_script(change.script_pubkey.clone(), change.satisfaction_weight(size)))
}

/// [`crate::pay`] without the `Wallet`: `bdk_tx` picks the coins and builds the payment. The fee
/// rate and the amount are checked first, as there.
pub fn pay(
    watch: &mut WatchList,
    signer: &mut Signer,
    pay_to: ScriptBuf,
    amount: Amount,
    fee_rate: FeeRate,
) -> Result<Payment, String> {
    check_fee_rate(fee_rate)?;
    check_amount(amount)?;
    let payment = output(pay_to, amount)?;
    let candidates = sized(signer, watch.coins())?;
    let change = watch.add(&signer.new_key());
    let inputs = candidates.iter().map(input).collect::<Result<Vec<_>, _>>()?;
    let params = SelectorParams::new(fee_rate, vec![payment], change_script(signer, &change)?);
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
/// Limit: only the same coins. `bdk_tx` goes by what it is told, so [`Payment::check`] comes
/// first, and [`check_fee_rate`] and [`check_replaceable`] after it. With a wrong coin list the
/// result would be a second payment, and with a wrong fee it might not pay enough to replace the
/// first. If the coins no longer cover the fee (a lost counter makes every signature 5777 bytes),
/// this fails. A wallet would offer its other coins as well.
///
/// `bdk_tx` asks of the replacement's fee what [`check_replacement`] asks, for 2 WU less than the
/// real weight. Where that comes to a vbyte, its replacement can be a sat short, so the check is
/// made again here for the real weight, before anything is signed.
pub fn bump(signer: &mut Signer, payment: &Payment, fee_rate: FeeRate) -> Result<Payment, String> {
    payment.check()?;
    check_fee_rate(fee_rate)?;
    check_replaceable(&payment.tx)?;
    // `bdk_wallet` refuses a rate less than 1 sat/vB above what the payment paid. `bdk_tx` would
    // build the replacement anyway.
    let paid = payment.review.fee / payment.tx.weight();
    if fee_rate.to_sat_per_kwu() < paid.to_sat_per_kwu() + FeeRate::BROADCAST_MIN.to_sat_per_kwu() {
        return Err("the fee rate is less than 1 sat/vB above what the payment paid".into());
    }
    let resized = sized(signer, payment.spent.iter().map(|(coin, _)| coin.clone()))?;
    let inputs = resized.iter().map(input).collect::<Result<Vec<_>, _>>()?;
    let is_payment = |txout: &&TxOut| txout.script_pubkey != payment.change.script_pubkey;
    let outputs = payment.tx.output.iter().filter(is_payment);
    let outputs = outputs.map(|txout| output(txout.script_pubkey.clone(), txout.value)).collect::<Result<_, _>>()?;
    let replaced = RbfParams::new([(payment.tx.weight(), payment.review.fee)], Amount::ZERO);
    let params = SelectorParams {
        replace: Some(replaced),
        ..SelectorParams::new(fee_rate, outputs, change_script(signer, &payment.change)?)
    };
    // Every coin must be spent again, so there is nothing to pick.
    let selection = InputCandidates::new(inputs, [])
        .into_selection(|selector| selector.select_until_target_met(), params)
        .map_err(|e| e.to_string())?;
    // The replacement keeps the payment's version and lock time.
    let (version, min_locktime) = (payment.tx.version, payment.tx.lock_time);
    let params = PsbtParams { version, min_locktime, ..Default::default() };
    let unsigned = selection.create_psbt(params).map_err(|e| e.to_string())?;
    check_replacement(&unsigned, &payment.tx, &resized, payment.review.fee)?;
    sign_and_finish(unsigned, resized, payment.change.clone(), signer)
}
