//! **DEMOWARE. NEVER for real funds.** The walkthrough's pretend signer for shrincsnet, with the
//! four things a wallet written in Swift asks of it. [UniFFI](https://mozilla.github.io/uniffi-rs/)
//! writes the Swift side from this file, the way `bdk-ffi` makes `bdk-swift`.
//!
//! The wallet is BDK, in Swift. It builds a spend of a coin the signer's keys lock, and hands the
//! PSBT over as the text `bdk-swift` gives it. The signer answers with the finished transaction.
//!
//! | The wallet asks | With |
//! |---|---|
//! | a new address, and the weight of a spend through its P-521 leaf | `new_address` or `new_hashcover_address` |
//! | how large the next SHRINCS signature is, and that spend's weight | [`ShrincsnetSigner::shrincs_budget`] |
//! | a PSBT signed through the P-521 leaf | [`ShrincsnetSigner::sign_p521`] |
//! | a PSBT signed through the SHRINCS leaf | [`ShrincsnetSigner::sign_shrincs`] |
//!
//! `shrincsnet-signer-swift/build-xcframework.sh` builds the Swift package, in that folder.
//!
//! Every answer is `bdk_shrincs_walkthrough::shrincsnet`'s. What the crate adds is the hand-off:
//! the seed comes as bytes, the PSBT as base64 text, and a coin's keys are found by its address.
//!
//! Limits: the keys and the count of SHRINCS signatures live in memory. A signer that is made
//! again from its seed, as an app is each time it starts, must be [`SigningPolicy::StatelessOnly`]:
//! a [`SigningPolicy::Stateful`] one would start every count at zero and use a one-time key twice.
//! The hybrid key is left out. And as in the walkthrough, nobody is shown what a PSBT pays before
//! it is signed.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use bdk_shrincs_walkthrough::shrincsnet::{self, Lock, CONTEXT, HASHCOVER_CONTEXT};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_wallet::bitcoin::base64::prelude::{Engine, BASE64_STANDARD};
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::{Amount, Transaction};

uniffi::setup_scaffolding!();

/// Why the signer did not answer.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum SignerError {
    /// The seed is not 32 bytes.
    Seed,
    /// The address is not one this signer made.
    UnknownAddress,
    /// The PSBT is not base64 text.
    NotBase64,
    /// The signer read the PSBT and refused it. Nothing was signed.
    Refused { reason: String },
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignerError::Seed => write!(f, "the seed is not 32 bytes"),
            SignerError::UnknownAddress => write!(f, "the address is not one this signer made"),
            SignerError::NotBase64 => write!(f, "the PSBT is not base64 text"),
            SignerError::Refused { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for SignerError {}

/// How the signer makes its SHRINCS signatures. The keys are the same either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SigningPolicy {
    /// Small signatures (548 bytes and up) while an address's one-time keys last. The count of
    /// used keys lives in memory, so this is only for a signer that is made once from its seed.
    Stateful,
    /// Always the 5777-byte signature. There is nothing to count, so the signer can be made again
    /// from its seed and asked for the same addresses in the same order.
    StatelessOnly,
}

/// An address of the signer's, and what a wallet needs to have BDK spend from it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SignerAddress {
    /// A `tb1z…` address: a P2MR output with a P-521 leaf and a SHRINCS leaf.
    pub address: String,
    /// The output script the address stands for, to hand BDK as the coin's previous output.
    pub script_pubkey: Vec<u8>,
    /// The weight BDK must budget for a spend through the P-521 leaf. It never changes.
    pub p521_satisfaction_weight: u64,
}

/// What the next spend through an address's SHRINCS leaf will cost in size. A stateful signature
/// is larger than the one before it, and once the one-time keys are used up every signature is
/// 5777 bytes. So a wallet asks before each spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ShrincsBudget {
    /// The size of the signature, which the wallet names again when it asks for it.
    pub signature_bytes: u64,
    /// The weight BDK must budget for the spend.
    pub satisfaction_weight: u64,
}

/// A finished spend, ready to send to a node.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SignedSpend {
    /// The transaction with its witness, as hex.
    pub transaction: String,
    pub txid: String,
    /// The fee in sats.
    pub fee: u64,
}

struct State {
    signer: Signer,
    locks: Vec<Lock>,
}

impl State {
    fn remember(&mut self, lock: Lock) -> SignerAddress {
        let address = SignerAddress {
            address: lock.address().to_string(),
            script_pubkey: lock.script_pubkey.to_bytes(),
            p521_satisfaction_weight: lock.p521_satisfaction_weight().to_wu(),
        };
        self.locks.push(lock);
        address
    }
}

/// The walkthrough's pretend signing device for shrincsnet.
#[derive(uniffi::Object)]
pub struct ShrincsnetSigner {
    state: Mutex<State>,
}

impl ShrincsnetSigner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("nothing panics while it is held")
    }
}

fn lock_of(state: &State, address: &str) -> Result<Lock, SignerError> {
    let made = state.locks.iter().find(|lock| lock.address().to_string() == address);
    made.cloned().ok_or(SignerError::UnknownAddress)
}

fn bytes_of(psbt: &str) -> Result<Vec<u8>, SignerError> {
    BASE64_STANDARD.decode(psbt).map_err(|_| SignerError::NotBase64)
}

fn answer(signed: Result<(Transaction, Amount), String>) -> Result<SignedSpend, SignerError> {
    let (tx, fee) = signed.map_err(|reason| SignerError::Refused { reason })?;
    Ok(SignedSpend { transaction: serialize_hex(&tx), txid: tx.compute_txid().to_string(), fee: fee.to_sat() })
}

#[uniffi::export]
impl ShrincsnetSigner {
    /// A signer whose keys all follow from `seed`, which must be 32 bytes. To recover the
    /// same addresses, repeat the same sequence of address calls, under either policy.
    #[uniffi::constructor]
    pub fn new(seed: Vec<u8>, policy: SigningPolicy) -> Result<Arc<Self>, SignerError> {
        let seed: [u8; 32] = seed.try_into().map_err(|_| SignerError::Seed)?;
        let policy = match policy {
            SigningPolicy::Stateful => Policy::Stateful,
            SigningPolicy::StatelessOnly => Policy::StatelessOnly,
        };
        let signer = Signer::new(seed, policy).with_context(CONTEXT);
        Ok(Arc::new(ShrincsnetSigner { state: Mutex::new(State { signer, locks: Vec::new() }) }))
    }

    /// Makes the next address with a P-521 leaf and a flagged SHRINCS key in a 0xC2 leaf.
    /// Slow: a SHRINCS key takes tens of milliseconds to make. A signer made again from its seed
    /// has to make its addresses again, in order, before it can sign for them.
    pub fn new_address(&self) -> SignerAddress {
        let mut state = self.state();
        let p521_key = state.signer.new_p521_key();
        let lock = Lock::for_keys(&p521_key, &state.signer.new_key());
        state.remember(lock)
    }

    /// Makes the next address with a P-521 leaf and Hashcover's OP_CHECKSHRINCS backup.
    /// Both address calls draw from one key sequence. Keep track of which was used at each index.
    pub fn new_hashcover_address(&self) -> SignerAddress {
        let mut state = self.state();
        let p521_key = state.signer.new_p521_key();
        let shrincs_key = state.signer.new_key_with_context(HASHCOVER_CONTEXT);
        state.remember(Lock::for_hashcover_keys(&p521_key, &shrincs_key))
    }

    /// How large the next SHRINCS signature of `address` will be. Asking uses nothing up.
    pub fn shrincs_budget(&self, address: String) -> Result<ShrincsBudget, SignerError> {
        let state = self.state();
        let lock = lock_of(&state, &address)?;
        let size = state.signer.next_signature_size(&lock.shrincs_key).expect("a key this signer made");
        Ok(ShrincsBudget {
            signature_bytes: size as u64,
            satisfaction_weight: lock.shrincs_satisfaction_weight(size).to_wu(),
        })
    }

    /// Signs `psbt`, which spends one coin of `address`, through the coin's P-521 leaf. `psbt` is
    /// the base64 text of a PSBT as BDK built it.
    pub fn sign_p521(&self, psbt: String, address: String) -> Result<SignedSpend, SignerError> {
        let state = self.state();
        let lock = lock_of(&state, &address)?;
        answer(shrincsnet::sign_p521(&state.signer, &bytes_of(&psbt)?, &lock))
    }

    /// Signs `psbt` through the coin's SHRINCS leaf, as [`ShrincsnetSigner::sign_p521`] does
    /// through the other. `signature_bytes` is the size [`ShrincsnetSigner::shrincs_budget`] gave
    /// when the fee was set. If the signature would be another size by now, the signer refuses.
    pub fn sign_shrincs(
        &self,
        psbt: String,
        address: String,
        signature_bytes: u64,
    ) -> Result<SignedSpend, SignerError> {
        let mut state = self.state();
        let lock = lock_of(&state, &address)?;
        let size = usize::try_from(signature_bytes).unwrap_or(usize::MAX);
        answer(shrincsnet::sign_shrincs(&mut state.signer, &bytes_of(&psbt)?, &lock, size))
    }
}
