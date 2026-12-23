//! DEMOWARE. Not constant-time, not audited, never for real funds.
//!
//! A BDK wallet receives and spends coins locked to SHRINCS keys held by a signer, using the
//! released `bdk_wallet` unmodified. Wherever BDK cannot do a step yet, the step is done by hand
//! next to it, as small as possible.
//!
//! * [`today`]: the ordinary BDK calls, and what the libraries answer
//! * [`signer`]: the device side
//! * [`wallet`]: lock scripts, watching coins, building the payment and its fee bump
//! * [`psbt`]: what travels between wallet and signer
//!
//! `main.rs` walks through all of it.
//!
//! [`with_bdk_tx`] builds the payment and its fee bump once more, with `bdk_tx` and no `Wallet`.
//! `examples/bdk_tx.rs` runs it.
//!
//! [`shrincsnet`] makes a coin with a P-521 leaf and a SHRINCS leaf, and spends it through each the
//! way shrincsnet's node wants it. `examples/shrincsnet.rs` sends the spends there.
//!
//! `hashstone` uses a separate offline P2MR tree and the December 22 Hashstone drafts.

pub mod hashstone;
pub mod psbt;
pub mod shrincsnet;
pub mod signer;
pub mod today;
pub mod wallet;
pub mod waystone;
pub mod with_bdk_tx;

use bdk_wallet::bitcoin::{Amount, FeeRate, Psbt, ScriptBuf, Transaction, TxOut};
use bdk_wallet::Wallet;

/// The original SHRINCS context string. The `ab78e53e` draft does not fix one. `bitcoin-tx` is the example in
/// the SHRINCS specification and the value Foundation's experimental signer uses.
pub const CONTEXT: &[u8] = b"bitcoin-tx";

/// A finished payment.
pub struct Payment {
    pub tx: Transaction,
    pub prevouts: Vec<TxOut>,
    /// The coins it spends, each with the signature size its fee was set for.
    pub spent: Vec<(wallet::Coin, usize)>,
    pub change: wallet::Lock,
    pub review: psbt::Review,
}

impl Payment {
    /// What the transaction really pays, in sats per virtual byte.
    pub fn fee_rate(&self) -> f64 {
        self.review.fee.to_sat() as f64 / self.tx.vsize() as f64
    }

    /// Whether the parts agree with the transaction: it is a valid spend of `prevouts`, `spent`
    /// lists exactly its coins, each with its previous output and its lock, `review.fee` is the
    /// fee it pays, and `change` is the lock of every output that `review` does not show as a
    /// payment. Both fee bumps ask this first, before BDK or the signer is shown anything.
    pub fn check(&self) -> Result<(), String> {
        let fee = wallet::check_spend(&self.tx, &self.prevouts)?;
        // The same coins with the same outputs, in any order.
        let mut listed: Vec<_> = self.spent.iter().map(|(coin, _)| (coin.outpoint, &coin.txout)).collect();
        let mut spends: Vec<_> = self.tx.input.iter().map(|txin| txin.previous_output).zip(&self.prevouts).collect();
        listed.sort();
        spends.sort();
        // A listed lock must be the one for its key, and the one its coin is locked with.
        let locked = |coin: &wallet::Coin| {
            coin.lock == wallet::Lock::for_key(&coin.lock.key) && coin.lock.script_pubkey == coin.txout.script_pubkey
        };
        if listed != spends || !self.spent.iter().all(|(coin, _)| locked(coin)) {
            return Err("the payment's coin list is not what its transaction spends".into());
        }
        if fee != self.review.fee {
            return Err("the payment's fee is not what its transaction pays".into());
        }
        // The change lock is the one for its key, and every other output is a payment the signer showed.
        let paid = self.tx.output.iter().filter(|txout| txout.script_pubkey != self.change.script_pubkey);
        let paid = paid.map(|txout| (txout.script_pubkey.clone(), txout.value));
        let shown = self.review.payments.iter().map(|(to, amount)| (to.script_pubkey(), *amount));
        if self.change != wallet::Lock::for_key(&self.change.key) || !paid.eq(shown) {
            return Err("the payment's change is not what its signer was shown".into());
        }
        Ok(())
    }
}

/// The whole spend, start to finish: ask the signer for sizes, let BDK pick coins and build,
/// send the PSBT to the signer, put the signatures in, check the result.
///
/// The fee rate and the amount are checked before anything else ([`wallet::check_fee_rate`],
/// [`wallet::check_amount`]).
pub fn pay(
    host: &mut Wallet,
    watch: &mut wallet::WatchList,
    signer: &mut signer::Signer,
    pay_to: ScriptBuf,
    amount: Amount,
    fee_rate: FeeRate,
) -> Result<Payment, String> {
    wallet::check_fee_rate(fee_rate)?;
    wallet::check_amount(amount)?;
    // Read-only: asking about a coin the wallet ends up not spending costs nothing.
    let mut candidates = Vec::new();
    for coin in watch.coins() {
        let size = signer.next_signature_size(&coin.lock.key).map_err(|refused| format!("{refused:?}"))?;
        candidates.push((coin, size));
    }
    let change = watch.add(&signer.new_key());
    let (unsigned, spent) = wallet::build_payment(host, &candidates, pay_to, amount, &change, fee_rate)?;
    sign_and_finish(unsigned, spent, change, signer)
}

/// A fee bump, start to finish: check the payment ([`Payment::check`]), the fee rate
/// ([`wallet::check_fee_rate`]) and the payment's sequences ([`wallet::check_replaceable`]), ask
/// the signer for the sizes again (a stateful signature grows with each use), show the payment to
/// BDK, let BDK rebuild with each coin handed to it once more at its new size, check what BDK built
/// ([`wallet::check_replacement`]), then sign, finish and check as before.
///
/// The signer is asked before BDK is shown anything. It refuses a key that is not its own, so BDK
/// is only shown a payment this signer signed.
pub fn bump(
    host: &mut Wallet,
    signer: &mut signer::Signer,
    payment: &Payment,
    fee_rate: FeeRate,
) -> Result<Payment, String> {
    payment.check()?;
    wallet::check_fee_rate(fee_rate)?;
    wallet::check_replaceable(&payment.tx)?;
    let mut resized = Vec::new();
    for (coin, _) in &payment.spent {
        let size = signer.next_signature_size(&coin.lock.key).map_err(|refused| format!("{refused:?}"))?;
        resized.push((coin.clone(), size));
    }
    wallet::show_payment(host, &payment.tx, &payment.prevouts)?;
    let unsigned = wallet::build_fee_bump(host, &payment.tx, &resized, &payment.change, fee_rate)?;
    sign_and_finish(unsigned, resized, payment.change.clone(), signer)
}

/// Sends the PSBT to the signer, puts the signatures in and checks the spend.
fn sign_and_finish(
    unsigned: Psbt,
    spent: Vec<(wallet::Coin, usize)>,
    change: wallet::Lock,
    signer: &mut signer::Signer,
) -> Result<Payment, String> {
    let (response, review) = psbt::review_and_sign(&psbt::request(unsigned, &spent, &change), signer)?;
    let (tx, prevouts) = psbt::finish(&response)?;
    wallet::check_spend(&tx, &prevouts)?;
    Ok(Payment { tx, prevouts, spent, change, review })
}
