//! Swift access to the isolated Waystone experiment. Synthetic coins only.
use super::{bytes_of, ShrincsBudget, SignerAddress, SignerError, SigningPolicy};
use bdk_shrincs_walkthrough::{
    signer::Policy,
    waystone::{Lock, OfflineSigner, Path},
};
use bdk_wallet::bitcoin::consensus::serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

struct OfflineState {
    signer: OfflineSigner,
    locks: BTreeMap<String, Lock>,
}

/// Never connect this signer to the network wallet or real recovery words.
#[derive(uniffi::Object)]
pub struct WaystoneOfflineSigner {
    state: Mutex<OfflineState>,
}

/// Offline test bytes for inspection. Kept distinct from the wallet's broadcast type.
#[derive(uniffi::Record)]
pub struct OfflineSpend {
    pub transaction_bytes: Vec<u8>,
    pub fee: u64,
}

fn refused(reason: String) -> SignerError {
    SignerError::Refused { reason }
}

#[uniffi::export]
impl WaystoneOfflineSigner {
    /// Stateful mode is for one uninterrupted test run only.
    #[uniffi::constructor]
    pub fn new(seed: Vec<u8>, policy: SigningPolicy) -> Result<Arc<Self>, SignerError> {
        let seed = seed.try_into().map_err(|_| SignerError::Seed)?;
        let policy = match policy {
            SigningPolicy::Stateful => Policy::Stateful,
            SigningPolicy::StatelessOnly => Policy::StatelessOnly,
        };
        let state = OfflineState { signer: OfflineSigner::new(seed, policy), locks: BTreeMap::new() };
        Ok(Arc::new(Self { state: Mutex::new(state) }))
    }

    /// Replay the same backup choices in order to reproduce the same scripts.
    pub fn new_address(&self, with_backup: bool) -> Result<SignerAddress, SignerError> {
        let mut state = self.state.lock().map_err(|_| refused("offline signer unavailable".into()))?;
        let lock = state.signer.new_lock(with_backup);
        let output = SignerAddress {
            address: lock.address().to_string(),
            script_pubkey: lock.script_pubkey().to_bytes(),
            p521_satisfaction_weight: state.signer.budget(&lock, Path::P521).map_err(refused)?.weight.to_wu(),
        };
        state.locks.insert(output.address.clone(), lock);
        Ok(output)
    }

    pub fn shrincs_budget(&self, address: String) -> Result<ShrincsBudget, SignerError> {
        let state = self.state.lock().map_err(|_| refused("offline signer unavailable".into()))?;
        let lock = state.locks.get(&address).ok_or(SignerError::UnknownAddress)?;
        let budget = state.signer.budget(lock, Path::Shrincs).map_err(refused)?;
        Ok(ShrincsBudget { signature_bytes: budget.bytes as u64, satisfaction_weight: budget.weight.to_wu() })
    }

    /// Pass the size quoted before PSBT construction for a backup spend.
    /// A missing size explicitly selects P-521.
    pub fn sign_offline(
        &self,
        psbt: String,
        address: String,
        backup_signature_bytes: Option<u64>,
    ) -> Result<OfflineSpend, SignerError> {
        let mut state = self.state.lock().map_err(|_| refused("offline signer unavailable".into()))?;
        let OfflineState { signer, locks } = &mut *state;
        let lock = locks.get(&address).ok_or(SignerError::UnknownAddress)?;
        let (path, bytes) = match backup_signature_bytes {
            Some(n) => (Path::Shrincs, usize::try_from(n).map_err(|_| refused("invalid signature size".into()))?),
            None => (Path::P521, signer.budget(lock, Path::P521).map_err(refused)?.bytes),
        };
        let (tx, fee) = signer.sign(lock, path, &bytes_of(&psbt)?, bytes).map_err(refused)?;
        Ok(OfflineSpend { transaction_bytes: serialize(&tx), fee: fee.to_sat() })
    }
}
