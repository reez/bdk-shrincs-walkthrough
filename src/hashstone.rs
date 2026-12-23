//! Offline Hashstone experiment at bitcoin-hashstone/bips 621d3bb8. Never fund these scripts.
//! Compare a two-leaf P2MR tree with a single BIP340 leaf. The verifier also checks P2TR fixtures.
//! There is no general script interpreter, relay check, chain scan or durable signing state.

use crate::shrincsnet::{hash_to_sign, read_psbt, verify_secp256k1};
use crate::signer::{Policy, Refused, Signer};
use crate::wallet::check_transaction;
use bdk_wallet::bitcoin::{
    hashes::Hash,
    opcodes::all::OP_CHECKSIG,
    script::Builder,
    secp256k1::{constants::SCHNORR_SIGNATURE_SIZE, Secp256k1, XOnlyPublicKey},
    sighash::TapSighashType,
    taproot::{ControlBlock, LeafVersion, TapLeafHash, TapNodeHash, TaprootMerkleBranch},
    Amount, Script, ScriptBuf, Transaction, TxOut, Weight, Witness, WitnessProgram, WitnessVersion,
};
use shrincs::{params::SHRINCS_SL_SIGNATURE_SIZE, Encoding};

const VERSION: u8 = 0xc2;
const DEFAULT: TapSighashType = TapSighashType::Default;
pub(crate) const CONTEXT: &[u8] = b"bitcoin/tapscript";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    P521,
    Shrincs,
}

impl Path {
    fn key_version(self) -> u8 {
        match self {
            Self::P521 => 4,
            Self::Shrincs => 3,
        }
    }
}

fn leaf(script: &Script) -> TapLeafHash {
    TapLeafHash::from_script(script, LeafVersion::from_consensus(VERSION).expect("even leaf version"))
}

fn p2mr(root: TapNodeHash) -> ScriptBuf {
    let program = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array()).expect("32 bytes");
    ScriptBuf::new_witness_program(&program)
}

/// Two independent ways to spend. The bare public key length selects the scheme.
pub struct Lock {
    everyday: [u8; 66],
    backup: [u8; 48],
}

impl Lock {
    fn scripts(&self) -> (ScriptBuf, ScriptBuf) {
        let everyday = Builder::new().push_slice(self.everyday).push_opcode(OP_CHECKSIG).into_script();
        let backup = Builder::new().push_slice(self.backup).push_opcode(OP_CHECKSIG).into_script();
        (everyday, backup)
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        let (a, b) = self.scripts();
        p2mr(TapNodeHash::from_node_hashes(leaf(&a).into(), leaf(&b).into()))
    }

    fn reveal(&self, path: Path) -> (ScriptBuf, [u8; 33]) {
        let (a, b) = self.scripts();
        let (script, sibling) = match path {
            Path::P521 => (a, b),
            Path::Shrincs => (b, a),
        };
        let mut proof = [VERSION | 1; 33];
        proof[1..].copy_from_slice(leaf(&sibling).as_byte_array());
        (script, proof)
    }
}

/// A standalone BIP340 leaf in P2MR. There is no sibling or backup signing path.
pub struct SecpLock(XOnlyPublicKey);

impl SecpLock {
    const CONTROL: [u8; 1] = [VERSION | 1];

    fn script(&self) -> ScriptBuf {
        Builder::new().push_x_only_key(&self.0).push_opcode(OP_CHECKSIG).into_script()
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        p2mr(leaf(&self.script()).into())
    }

    pub fn budget(&self) -> Budget {
        Budget::for_witness(SCHNORR_SIGNATURE_SIZE, &self.script(), &Self::CONTROL)
    }
}

pub struct Budget {
    pub bytes: usize,
    pub weight: Weight,
}

impl Budget {
    fn for_witness(bytes: usize, script: &Script, control: &[u8]) -> Self {
        let witness = Witness::from_slice(&[&vec![0; bytes][..], script.as_bytes(), control]);
        // BDK already counts the empty witness's item count.
        Self { bytes, weight: Weight::from_wu(witness.size() as u64 - 1) }
    }
}

/// Synthetic seeds only. After a restart derive the same locks with `Policy::StatelessOnly`.
pub struct OfflineSigner(Signer);

impl OfflineSigner {
    pub fn new(seed: [u8; 32], policy: Policy, depth: u8) -> Self {
        Self(Signer::hashstone(seed, policy, depth))
    }

    pub fn new_lock(&mut self) -> Lock {
        Lock { everyday: self.0.new_packed_key(), backup: self.0.new_key() }
    }

    pub fn new_secp_lock(&mut self) -> SecpLock {
        SecpLock(self.0.new_secp256k1_key())
    }

    pub fn restore_from_seed(&mut self) {
        self.0.restore_from_seed();
    }

    pub fn budget(&self, lock: &Lock, path: Path) -> Result<Budget, Refused> {
        let bytes = match path {
            Path::P521 => p521_schnorr::SIGNATURE_BYTES,
            Path::Shrincs => self.0.next_signature_size(&lock.backup)?,
        };
        let (script, control) = lock.reveal(path);
        Ok(Budget::for_witness(bytes, &script, &control))
    }

    /// Sign a single-input PSBT through the only leaf, using BIP340 and SIGHASH_DEFAULT.
    pub fn sign_secp256k1(&self, lock: &SecpLock, psbt: &[u8]) -> Result<(Transaction, Amount), String> {
        let (tx, prevouts) = read_psbt(psbt, &lock.script_pubkey(), DEFAULT)?;
        let script = lock.script();
        let hash = hash_to_sign(&tx, 0, &prevouts, leaf(&script), DEFAULT, 0)?;
        let sig = self.0.sign_secp256k1(lock.0, hash).map_err(|e| format!("signer refused: {e:?}"))?;
        finish(tx, &prevouts, sig.as_ref(), &script, &SecpLock::CONTROL)
    }

    /// Sign a single-input PSBT with SIGHASH_DEFAULT. Reject stale sizes before spending a leaf.
    pub fn sign(
        &mut self,
        lock: &Lock,
        path: Path,
        psbt: &[u8],
        expected: usize,
    ) -> Result<(Transaction, Amount), String> {
        let (tx, prevouts) = read_psbt(psbt, &lock.script_pubkey(), DEFAULT)?;
        let (script, control) = lock.reveal(path);
        let hash = hash_to_sign(&tx, 0, &prevouts, leaf(&script), DEFAULT, path.key_version())?;
        let sig = match path {
            Path::P521 => {
                if expected != p521_schnorr::SIGNATURE_BYTES {
                    return Err("expected 132 bytes for P-521".into());
                }
                self.0.sign_packed(&lock.everyday, &hash)?.to_vec()
            }
            Path::Shrincs => self.0.sign(&lock.backup, hash, expected).map_err(|e| format!("signer refused: {e:?}"))?,
        };
        finish(tx, &prevouts, &sig, &script, &control)
    }
}

fn finish(
    mut tx: Transaction,
    prevouts: &[TxOut],
    signature: &[u8],
    script: &Script,
    control: &[u8],
) -> Result<(Transaction, Amount), String> {
    tx.input[0].witness = Witness::from_slice(&[signature, script.as_bytes(), control]);
    check_input(&tx, 0, prevouts)?;
    let fee = check_transaction(&tx, prevouts)?;
    Ok((tx, fee))
}

/// Verify one bare-key CHECKSIG input. Refuse unknown keys even when the draft permits them.
/// Other inputs, general scripts, annexes and OP_CODESEPARATOR are outside this experiment.
pub fn check_input(tx: &Transaction, index: usize, prevouts: &[TxOut]) -> Result<(), String> {
    let input = tx.input.get(index).ok_or("missing input")?;
    if tx.input.len() != prevouts.len() || !input.script_sig.is_empty() {
        return Err("expected all previous outputs and an empty scriptSig".into());
    }
    let items: Vec<_> = input.witness.iter().collect();
    let [sig, script, proof] = items[..] else {
        return Err("expected signature, script and control block".into());
    };
    let output = &prevouts[index].script_pubkey;
    let script = Script::from_bytes(script);
    let hash = leaf(script);
    let committed = if output.is_p2tr() {
        let key = XOnlyPublicKey::from_slice(&output.as_bytes()[2..]).map_err(|e| e.to_string())?;
        let control = ControlBlock::decode(proof).map_err(|e| e.to_string())?;
        control.leaf_version.to_consensus() == VERSION
            && control.verify_taproot_commitment(&Secp256k1::verification_only(), key, script)
    } else {
        if proof.first() != Some(&(VERSION | 1)) {
            return Err("wrong P2MR control byte".into());
        }
        let branch = TaprootMerkleBranch::decode(&proof[1..]).map_err(|e| e.to_string())?;
        let root = branch.as_slice().iter().copied().fold(TapNodeHash::from(hash), TapNodeHash::from_node_hashes);
        p2mr(root) == *output
    };
    if !committed {
        return Err("wrong leaf or Merkle proof".into());
    }

    let [len, key @ .., op] = script.as_bytes() else {
        return Err("missing key or opcode".into());
    };
    if *len as usize != key.len() || *op != OP_CHECKSIG.to_u8() {
        return Err("expected a direct key push and OP_CHECKSIG".into());
    }
    let (version, size) = match key.len() {
        32 => (0, SCHNORR_SIGNATURE_SIZE),
        48 => {
            let indicator = *sig.first().ok_or("empty signature")?;
            let bytes = match indicator {
                255 => SHRINCS_SL_SIGNATURE_SIZE,
                b => Encoding::Bip363.stateful_size(255 - b),
            };
            (Path::Shrincs.key_version(), bytes)
        }
        66 => (Path::P521.key_version(), p521_schnorr::SIGNATURE_BYTES),
        _ => return Err("unknown Hashstone key length".into()),
    };
    let (signature, hash_type) = match sig {
        bytes if bytes.len() == size => (bytes, DEFAULT),
        [bytes @ .., ty] if bytes.len() == size && *ty != 0 => {
            (bytes, TapSighashType::from_consensus_u8(*ty).map_err(|e| e.to_string())?)
        }
        _ => return Err("wrong signature size or explicit default sighash".into()),
    };
    let message = hash_to_sign(tx, index, prevouts, hash, hash_type, version)?;
    let valid = match key.len() {
        32 => return verify_secp256k1(index, key, signature, message),
        48 => shrincs::shrincs_verify_encoded(&message, signature, CONTEXT, key, Encoding::Bip363),
        66 => p521_schnorr::packed66::verify(key, &message, signature),
        _ => unreachable!("checked key length"),
    };
    if !valid {
        return Err("invalid Hashstone signature".into());
    }
    Ok(())
}
