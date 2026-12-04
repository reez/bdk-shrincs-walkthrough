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

pub mod psbt;
pub mod signer;
pub mod today;
pub mod wallet;
pub mod with_bdk_tx;

use bdk_wallet::bitcoin::{Amount, FeeRate, Psbt, ScriptBuf, Transaction, TxOut};
use bdk_wallet::Wallet;

/// The SHRINCS context string. The `0xC2` draft does not fix one. `bitcoin-tx` is the example in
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
}

/// The whole spend, start to finish: ask the signer for sizes, let BDK pick coins and build,
/// send the PSBT to the signer, put the signatures in, check the result.
pub fn pay(
    host: &mut Wallet,
    watch: &mut wallet::WatchList,
    signer: &mut signer::Signer,
    pay_to: ScriptBuf,
    amount: Amount,
    fee_rate: FeeRate,
) -> Result<Payment, String> {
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

/// A fee bump, start to finish: show BDK the payment, ask the signer for the sizes again (a
/// stateful signature grows with each use), let BDK rebuild with each coin handed to it once more
/// at its new size, then sign, finish and check as before.
pub fn bump(
    host: &mut Wallet,
    signer: &mut signer::Signer,
    payment: &Payment,
    fee_rate: FeeRate,
) -> Result<Payment, String> {
    wallet::show_payment(host, &payment.tx, &payment.spent);
    let mut resized = Vec::new();
    for (coin, _) in &payment.spent {
        let size = signer.next_signature_size(&coin.lock.key).map_err(|refused| format!("{refused:?}"))?;
        resized.push((coin.clone(), size));
    }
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
