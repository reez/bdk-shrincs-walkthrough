//! Offline experiment for the December 17 Waystone announcement. Never fund these scripts.
//! A node may treat unknown leaves as anyone-can-spend. Nothing here selects a live network.
//! The announcement describes sizes and key prefixes, not a complete wire format.
//! The local choices below must be compared with independent node vectors before use.

use crate::shrincsnet::{hash_to_sign, read_psbt};
use crate::signer::{Policy, Refused, Signer};
use crate::wallet::check_transaction;
use bdk_wallet::bitcoin::{
    hashes::Hash,
    opcodes::all::OP_CHECKSIG,
    script::{Builder, PushBytesBuf},
    sighash::TapSighashType,
    taproot::{LeafVersion, TapLeafHash, TapNodeHash},
    Address, Amount, Network, ScriptBuf, Transaction, TxOut, Weight, Witness, WitnessProgram, WitnessVersion,
};

// Local placeholders. Both scripts share a version. Default sighash, key_version zero,
// empty SHRINCS context, existing walkthrough P-521 challenge and local compact encoding.
const VERSION: u8 = 0xc6;
const EVERYDAY: u8 = 0x01;
const BACKUP: u8 = 0x02;
const SIGHASH: TapSighashType = TapSighashType::Default;
const KEY_VERSION: u8 = 0;
const CONTEXT: &[u8] = b"";
const PACKED: usize = 131;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    P521,
    Shrincs,
}

pub struct Budget {
    pub bytes: usize,
    pub weight: Weight,
}

/// Keeps the test derivation sequence and counters separate from SHRINCSnet.
pub struct OfflineSigner(Signer);

impl OfflineSigner {
    /// Only use synthetic seeds. Stateful mode loses its counters on restart.
    pub fn new(seed: [u8; 32], policy: Policy) -> Self {
        let isolated = shrincs::hash::sha256(&[b"walkthrough/waystone/offline/v1", &seed]);
        Self(Signer::new(isolated, policy).with_context(CONTEXT))
    }

    pub fn new_lock(&mut self, with_backup: bool) -> Lock {
        let everyday = self.0.new_p521_key();
        let backup = with_backup.then(|| self.0.new_key());
        Lock { everyday, backup }
    }

    pub fn restore_from_seed(&mut self) {
        self.0.restore_from_seed()
    }

    pub fn budget(&self, lock: &Lock, path: Path) -> Result<Budget, String> {
        let bytes = match path {
            Path::P521 => PACKED,
            Path::Shrincs => self.0.next_signature_size(lock.backup_key()?).map_err(refused)?,
        };
        let (script, control) = lock.reveal(path)?;
        // The input's empty witness count is already budgeted by BDK.
        let witness = Witness::from_slice(&[vec![0; bytes], script.into_bytes(), control]);
        Ok(Budget { bytes, weight: Weight::from_wu(witness.size() as u64 - 1) })
    }

    /// One offline input. Reject a changed size before consuming a one-time key.
    pub fn sign(
        &mut self,
        lock: &Lock,
        path: Path,
        psbt: &[u8],
        expected: usize,
    ) -> Result<(Transaction, Amount), String> {
        let (mut tx, prevouts) = read_psbt(psbt, &lock.script_pubkey(), SIGHASH)?;
        let (script, control) = lock.reveal(path)?;
        let hash = hash_to_sign(&tx, 0, &prevouts, leaf(&script), SIGHASH, KEY_VERSION)?;
        let sig = match path {
            Path::P521 => {
                if expected != PACKED {
                    return Err("expected 131 bytes for P-521".into());
                }
                pack(self.0.sign_p521(&lock.everyday, hash).map_err(refused)?)
            }
            Path::Shrincs => self.0.sign(lock.backup_key()?, hash, expected).map_err(refused)?,
        };
        tx.input[0].witness = Witness::from_slice(&[sig, script.into_bytes(), control]);
        let fee = lock.verify(&tx, &prevouts[0], path)?;
        Ok((tx, fee))
    }
}

fn refused(e: Refused) -> String {
    format!("offline signer refused: {e:?}")
}

// Two 521-bit values each have just one significant bit in their first byte.
fn pack(bytes: [u8; 132]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PACKED);
    out.push((bytes[0] << 1) | bytes[66]);
    out.extend_from_slice(&bytes[1..66]);
    out.extend_from_slice(&bytes[67..]);
    out
}

fn unpack(sig: &[u8]) -> Result<[u8; 132], String> {
    if sig.len() != PACKED || sig[0] > 3 {
        return Err("invalid compact P-521 signature".into());
    }
    let mut raw = [0; 132];
    raw[0] = sig[0] >> 1;
    raw[1..66].copy_from_slice(&sig[1..66]);
    raw[66] = sig[0] & 1;
    raw[67..].copy_from_slice(&sig[66..]);
    Ok(raw)
}

fn leaf(script: &bdk_wallet::bitcoin::Script) -> TapLeafHash {
    TapLeafHash::from_script(script, LeafVersion::from_consensus(VERSION).expect("even leaf version"))
}

fn script(prefix: u8, key: &[u8]) -> ScriptBuf {
    let mut key_bytes = vec![prefix];
    key_bytes.extend_from_slice(key);
    let push = PushBytesBuf::try_from(key_bytes).expect("fixed-size key");
    Builder::new().push_slice(push).push_opcode(OP_CHECKSIG).into_script()
}

/// One P-521 leaf, optionally with a separate SHRINCS leaf. Neither is a hybrid.
pub struct Lock {
    everyday: [u8; 66],
    backup: Option<[u8; 48]>,
}

impl Lock {
    fn backup_key(&self) -> Result<&[u8; 48], String> {
        self.backup.as_ref().ok_or_else(|| "no SHRINCS path for this output".into())
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        let first = TapNodeHash::from(leaf(&script(EVERYDAY, &self.everyday)));
        let root = match &self.backup {
            None => first,
            Some(key) => TapNodeHash::from_node_hashes(first, leaf(&script(BACKUP, key)).into()),
        };
        let program = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array()).expect("32 bytes");
        ScriptBuf::new_witness_program(&program)
    }

    /// A test-only label. Never use this as a receive destination.
    pub fn address(&self) -> Address {
        Address::from_script(&self.script_pubkey(), Network::Signet).expect("witness program")
    }

    fn reveal(&self, path: Path) -> Result<(ScriptBuf, Vec<u8>), String> {
        let everyday = script(EVERYDAY, &self.everyday);
        let mut proof = vec![VERSION | 1];
        let selected = match path {
            Path::P521 => {
                if let Some(key) = &self.backup {
                    proof.extend_from_slice(leaf(&script(BACKUP, key)).as_byte_array());
                }
                everyday
            }
            Path::Shrincs => {
                proof.extend_from_slice(leaf(&everyday).as_byte_array());
                script(BACKUP, self.backup_key()?)
            }
        };
        Ok((selected, proof))
    }

    /// Checks a spend against the known lock and this experiment's rules only.
    pub fn verify(&self, tx: &Transaction, coin: &TxOut, path: Path) -> Result<Amount, String> {
        let prevouts = std::slice::from_ref(coin);
        let fee = check_transaction(tx, prevouts)?;
        let input = &tx.input[0];
        if !input.script_sig.is_empty() || coin.script_pubkey != self.script_pubkey() {
            return Err("unexpected input or previous output".into());
        }
        let (script, control) = self.reveal(path)?;
        let w = &input.witness;
        if w.len() != 3 || w.nth(1) != Some(script.as_bytes()) || w.nth(2) != Some(control.as_slice()) {
            return Err("wrong script or Merkle proof".into());
        }
        let hash = hash_to_sign(tx, 0, prevouts, leaf(&script), SIGHASH, KEY_VERSION)?;
        let sig = &w[0];
        let valid = match path {
            Path::P521 => p521_schnorr::verify(&self.everyday, &hash, &unpack(sig)?),
            Path::Shrincs => shrincs::shrincs_verify(&hash, sig, CONTEXT, self.backup_key()?),
        };
        if !valid {
            return Err("invalid offline signature".into());
        }
        Ok(fee)
    }
}
