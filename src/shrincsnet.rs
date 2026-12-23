//! Two-leaf P2MR spends for shrincsnet, with an everyday key and a SHRINCS backup.
//!
//! [shrincsnet](https://shrincsnet.com) is a signet whose node enforces Pay-to-Merkle-Root (P2MR)
//! outputs with SHRINCS and P-521 leaves. Its rules are in [`doc/p2mr-pqc.md`] of
//! `shrincsnet/bitcoin-dev`, branch `26-12-08-p2mr-shrincs-p521`, commit `52785a9`. Where the design
//! leaves a choice open the rules are that team's own, nobody has reviewed the node, and its site
//! says to expect them to change. This file follows that one commit.
//!
//! A coin's tree has two leaves, and a spend goes through one of them:
//!
//! | | everyday ([`spend_p521`]) | backup ([`spend_shrincs`]) |
//! |---|---|---|
//! | Leaf version | `0xC4` | `0xC2` |
//! | Leaf script | `<66-byte P-521 key> OP_CHECKSIG` | `<0x01 \|\| 48-byte SHRINCS key> OP_CHECKSIG` |
//! | Signature | 132 bytes, always | 548 bytes and up, as the signer says |
//! | Hash type | default, no byte | `SIGHASH_ALL`, a byte after the signature |
//! | `key_version` in the hash | zero | the key's flag, `0x01` |
//!
//! With [`Lock::for_hybrid_keys`], the everyday leaf pushes a 98-byte key (P-521 then x-only
//! secp256k1). Its `key_version` is `0x06`. BIP 340 signs the transaction hash first, then
//! P-521 signs the hash followed by the BIP 340 signature. The witness carries both in that order.
//!
//! With `HashcoverLock::for_keys`, both leaves use tapscript version `0xC0`. The everyday
//! leaf spends with an x-only secp256k1 key and a 64-byte BIP 340 signature. As with
//! `Lock::for_hashcover_keys`, the backup uses Hashcover's [`bip-checkshrincs`] draft.
//! From block 1850, shrincsnet follows Hashcover's reference node at `81b42da2ec` for `0xC0`
//! leaves. It keeps its own rules for `0xC2` and `0xC4` leaves.
//!
//! | | backup, Hashcover |
//! |---|---|
//! | Leaf version | `0xC0`, ordinary tapscript |
//! | Leaf script | `<48-byte SHRINCS key> OP_CHECKSHRINCS` (`0xD2`) |
//! | Signature | 548 bytes and up, as the signer says |
//! | Hash type | default, no byte |
//! | `key_version` in the hash | `0x03` |
//! | SHRINCS context | `bitcoin/tapscript` (`HASHCOVER_CONTEXT`) |
//!
//! Everything else is the same: the same tree of two leaves, BDK's same calls, and the same two
//! halves.
//!
//! The `p521-schnorr` crate makes and checks SHRINCSnet's own signatures for the `0xC4` leaf.
//! Hashstone uses a different Schnorr scheme in a `0xC2` leaf.
//!
//! The `0xC2` leaf script is the one `cargo run` uses. Around it, four things differ from
//! [`crate::wallet`]: the output is P2MR (`OP_2 <Merkle root>`, no key) and not P2TR with an
//! unspendable key, the hash holds the key's flag and not zero, the signature ends in a hash type
//! byte, and the SHRINCS context is empty and not `bitcoin-tx`.
//!
//! `rust-bitcoin 0.32` builds the output and its address as they are. Two things are done by hand.
//! Its `ControlBlock` always holds an internal key, so the control block is bytes here, and the
//! PSBT taproot fields cannot carry it. And its signature hash always writes a `key_version` of
//! zero, used by plain P-521 and secp256k1 ([`hash_to_sign`]).
//!
//! A spend is two halves. A wallet builds it with BDK ([`build_payment`]), and a signer signs the
//! PSBT from its bytes ([`sign_p521`], [`sign_shrincs`]). The PSBT is BDK's as it is, with no field
//! added, so a wallet in another program can be the first half.
//!
//! Nothing here talks to a network. `examples/shrincsnet.rs` does.
//!
//! [`doc/p2mr-pqc.md`]: https://github.com/shrincsnet/bitcoin-dev/blob/52785a9/doc/p2mr-pqc.md
//! [`bip-checkshrincs`]: https://github.com/bitcoin-hashcover/bips/blob/8eb6515/bip-checkshrincs.md

use bdk_wallet::bitcoin::hashes::{Hash, HashEngine};
use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKSIG, OP_PUSHNUM_2, OP_RETURN_210};
use bdk_wallet::bitcoin::opcodes::Opcode;
use bdk_wallet::bitcoin::script::{Builder, Instruction, PushBytesBuf};
use bdk_wallet::bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bdk_wallet::bitcoin::{
    psbt, Address, Amount, FeeRate, Network, OutPoint, Psbt, Script, ScriptBuf, Transaction, TxOut, Weight, Witness,
    WitnessProgram, WitnessVersion,
};
use bdk_wallet::{TxOrdering, Wallet};

use crate::signer::Signer;
use crate::wallet::{self, check_amount, check_fee_rate, check_transaction, REPLACEABLE};

/// The SHRINCS context for the `0xC2` leaf. Set it with `Signer::with_context`.
pub const CONTEXT: &[u8] = b"";
/// The type of a SHRINCS key in a `0xC2` leaf: the first byte of the key in the script, and the
/// `key_version` its signatures commit to.
pub const SHRINCS_KEY_TYPE: u8 = 0x01;
/// The size of every P-521 signature with the default hash type.
pub const P521_SIGNATURE_BYTES: usize = p521_schnorr::SIGNATURE_BYTES;
/// The leaf version for flagged SHRINCS keys.
const SHRINCS_LEAF: u8 = 0xC2;
/// The leaf version P-521 keys sign under.
const P521_LEAF: u8 = 0xC4;
/// The `key_version` that a P-521 + secp256k1 key commits to in its signature hash.
const HYBRID_KEY_VERSION: u8 = 0x06;
/// The size of the secp256k1 signature at the start of the hybrid signature.
const BIP340_SIGNATURE_BYTES: usize = 64;
/// A signature in a `0xC2` leaf ends in its hash type, which is never the default (zero).
const SHRINCS_HASH_TYPE: TapSighashType = TapSighashType::All;
/// The SHRINCS context for Hashcover's `OP_CHECKSHRINCS`. Set it with `Signer::with_context`.
pub const HASHCOVER_CONTEXT: &[u8] = b"bitcoin/tapscript";
/// The leaf version of BIP-342 tapscript, which Hashcover's SHRINCS leaf is.
const TAPSCRIPT_LEAF: u8 = 0xC0;
/// Hashcover's `OP_CHECKSHRINCS`, which was `OP_SUCCESS210`. rust-bitcoin names the byte after
/// its meaning outside tapscript.
const OP_CHECKSHRINCS: Opcode = OP_RETURN_210;
/// The `key_version` that signatures for `OP_CHECKSHRINCS` commit to.
const CHECKSHRINCS_KEY_VERSION: u8 = 0x03;

fn leaf_hash(script: &Script, version: u8) -> TapLeafHash {
    TapLeafHash::from_script(script, LeafVersion::from_consensus(version).expect("even and not 0x50"))
}

/// One leaf of a coin's tree: what is revealed to spend through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// `0xC4` for the P-521 leaf, `0xC2` for the SHRINCS one, or `0xC0` for Hashcover's.
    pub version: u8,
    pub script: ScriptBuf,
    /// One byte, the leaf version with its lowest bit set, then the hash of the other leaf.
    pub control_block: [u8; 33],
}

impl Leaf {
    fn new(version: u8, script: ScriptBuf, other: TapLeafHash) -> Leaf {
        let mut control_block = [version | 1; 33];
        control_block[1..].copy_from_slice(other.as_byte_array());
        Leaf { version, script, control_block }
    }

    fn hash(&self) -> TapLeafHash {
        leaf_hash(&self.script, self.version)
    }
}

/// The two ways to lock the backup leaf to a SHRINCS key on shrincsnet.
enum ShrincsLeaf {
    Flagged,
    Hashcover,
}

/// What locks a coin to a P-521 key and a SHRINCS key on shrincsnet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    pub p521_key: [u8; 66],
    pub secp256k1_key: Option<XOnlyPublicKey>,
    pub shrincs_key: [u8; 48],
    pub script_pubkey: ScriptBuf,
    pub p521_leaf: Leaf,
    pub shrincs_leaf: Leaf,
}

impl Lock {
    /// A tree of two leaves: `<P-521 key> OP_CHECKSIG` for everyday spends, and the SHRINCS leaf
    /// `cargo run` uses as the backup. Either of these leaves alone would let anyone spend.
    pub fn for_keys(p521_key: &[u8; 66], shrincs_key: &[u8; 48]) -> Lock {
        Self::new(p521_key, None, shrincs_key, ShrincsLeaf::Flagged)
    }

    /// A P-521 + secp256k1 everyday leaf with a SHRINCS backup.
    pub fn for_hybrid_keys(p521_key: &[u8; 66], secp_key: XOnlyPublicKey, shrincs_key: &[u8; 48]) -> Lock {
        Self::new(p521_key, Some(secp_key), shrincs_key, ShrincsLeaf::Flagged)
    }

    /// The same P-521 leaf as `Lock::for_keys`, with Hashcover's SHRINCS leaf as the backup:
    /// `<SHRINCS key> OP_CHECKSHRINCS` in a leaf of version `0xC0`.
    pub fn for_hashcover_keys(p521_key: &[u8; 66], shrincs_key: &[u8; 48]) -> Lock {
        Self::new(p521_key, None, shrincs_key, ShrincsLeaf::Hashcover)
    }

    fn new(
        p521_key: &[u8; 66],
        secp256k1_key: Option<XOnlyPublicKey>,
        shrincs_key: &[u8; 48],
        backup: ShrincsLeaf,
    ) -> Lock {
        let mut key = PushBytesBuf::from(p521_key);
        if let Some(secp_key) = secp256k1_key {
            key.extend_from_slice(&secp_key.serialize()).expect("98 bytes fit in a push");
        }
        let p521_script = Builder::new().push_slice(key).push_opcode(OP_CHECKSIG).into_script();
        let (script_pubkey, p521_leaf, shrincs_leaf) = tree(P521_LEAF, p521_script, shrincs_key, backup);
        Lock { p521_key: *p521_key, secp256k1_key, shrincs_key: *shrincs_key, script_pubkey, p521_leaf, shrincs_leaf }
    }

    /// A `tb1z…` address.
    pub fn address(&self) -> Address {
        Address::from_script(&self.script_pubkey, Network::Signet).expect("a witness program")
    }

    /// The weight BDK must budget for spending this coin through its P-521 leaf. There is nothing
    /// to ask the signer: the signature is always 132 bytes, or 196 for the hybrid.
    pub fn p521_satisfaction_weight(&self) -> Weight {
        let secp_bytes = if self.secp256k1_key.is_some() { BIP340_SIGNATURE_BYTES } else { 0 };
        witness_weight(P521_SIGNATURE_BYTES + secp_bytes, &self.p521_leaf)
    }

    /// The weight BDK must budget for spending this coin through its SHRINCS leaf with a signature
    /// of `signature_bytes`, which only the signer knows. The hash type byte of a `0xC2` leaf is
    /// added here. Hashcover's leaf signs with the default hash type, which has no byte.
    pub fn shrincs_satisfaction_weight(&self, signature_bytes: usize) -> Weight {
        let hash_type_bytes = usize::from(self.shrincs_leaf.version == SHRINCS_LEAF);
        witness_weight(signature_bytes + hash_type_bytes, &self.shrincs_leaf)
    }

    fn backup(&self) -> Result<ShrincsLeaf, String> {
        match self.shrincs_leaf.version {
            SHRINCS_LEAF => Ok(ShrincsLeaf::Flagged),
            TAPSCRIPT_LEAF => Ok(ShrincsLeaf::Hashcover),
            _ => Err("the lock is not the one its keys make".into()),
        }
    }
}

fn tree(version: u8, script: ScriptBuf, shrincs_key: &[u8; 48], backup: ShrincsLeaf) -> (ScriptBuf, Leaf, Leaf) {
    let (shrincs_version, shrincs_script) = match backup {
        ShrincsLeaf::Flagged => (SHRINCS_LEAF, wallet::Lock::for_key(shrincs_key).leaf_script),
        ShrincsLeaf::Hashcover => {
            (TAPSCRIPT_LEAF, Builder::new().push_slice(shrincs_key).push_opcode(OP_CHECKSHRINCS).into_script())
        }
    };
    let everyday = leaf_hash(&script, version);
    let shrincs = leaf_hash(&shrincs_script, shrincs_version);
    // Leaf and branch hashes are those of BIP-341. There is no internal key and no tweak.
    let root = TapNodeHash::from_node_hashes(everyday.into(), shrincs.into());
    let program = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array()).expect("32 bytes");
    (
        ScriptBuf::new_witness_program(&program),
        Leaf::new(version, script, shrincs),
        Leaf::new(shrincs_version, shrincs_script, everyday),
    )
}

/// A two-leaf P2MR output with secp256k1 CHECKSIG and Hashcover CHECKSHRINCS.
/// The fields stay private so the signer always uses the tree derived from these keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashcoverLock {
    key: XOnlyPublicKey,
    backup_key: [u8; 48],
    script_pubkey: ScriptBuf,
    everyday: Leaf,
    backup: Leaf,
}

impl HashcoverLock {
    pub fn for_keys(key: XOnlyPublicKey, backup_key: &[u8; 48]) -> Self {
        let script = Builder::new().push_x_only_key(&key).push_opcode(OP_CHECKSIG).into_script();
        let (script_pubkey, everyday, backup) = tree(TAPSCRIPT_LEAF, script, backup_key, ShrincsLeaf::Hashcover);
        Self { key, backup_key: *backup_key, script_pubkey, everyday, backup }
    }

    pub fn address(&self) -> Address {
        Address::from_script(&self.script_pubkey, Network::Signet).expect("a witness program")
    }

    pub fn script_pubkey(&self) -> &Script {
        &self.script_pubkey
    }

    pub fn shrincs_key(&self) -> &[u8; 48] {
        &self.backup_key
    }

    pub fn secp256k1_satisfaction_weight(&self) -> Weight {
        witness_weight(BIP340_SIGNATURE_BYTES, &self.everyday)
    }

    pub fn shrincs_satisfaction_weight(&self, signature_bytes: usize) -> Weight {
        witness_weight(signature_bytes, &self.backup)
    }

    /// Sign a single-input PSBT through the ordinary tapscript leaf.
    pub fn sign_secp256k1(&self, signer: &Signer, psbt: &[u8]) -> Result<(Transaction, Amount), String> {
        let (tx, prevouts) = read_psbt(psbt, &self.script_pubkey, TapSighashType::Default)?;
        let hash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&prevouts),
                self.everyday.hash(),
                TapSighashType::Default,
            )
            .map_err(|e| e.to_string())?;
        let sig = signer.sign_secp256k1(self.key, hash.to_byte_array()).map_err(refused)?;
        finish(tx, &prevouts, sig.as_ref().to_vec(), &self.everyday)
    }

    /// Sign through the backup with the size the wallet budgeted for.
    pub fn sign_shrincs(
        &self,
        signer: &mut Signer,
        psbt: &[u8],
        signature_bytes: usize,
    ) -> Result<(Transaction, Amount), String> {
        sign_backup(
            signer,
            psbt,
            signature_bytes,
            &self.script_pubkey,
            &self.backup_key,
            &self.backup,
            ShrincsLeaf::Hashcover,
        )
    }
}

/// Three witness items, each with a length prefix.
fn witness_weight(signature_item: usize, leaf: &Leaf) -> Weight {
    let item = |len: usize| len + if len < 253 { 1 } else { 3 };
    Weight::from_wu((item(signature_item) + item(leaf.script.len()) + item(leaf.control_block.len())) as u64)
}

/// A coin locked to a P-521 key and a SHRINCS key on shrincsnet.
#[derive(Clone, Debug)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub lock: Lock,
}

impl Coin {
    /// The output of `tx` that pays `lock`, as the coin to spend next. A payment's change is one.
    pub fn paid_by(tx: &Transaction, lock: &Lock) -> Option<Coin> {
        let vout = tx.output.iter().position(|output| output.script_pubkey == lock.script_pubkey)?;
        let outpoint = OutPoint { txid: tx.compute_txid(), vout: vout as u32 };
        Some(Coin { outpoint, txout: tx.output[vout].clone(), lock: lock.clone() })
    }
}

/// The 32 bytes a signature covers for one input: the BIP-342 signature message, in which
/// `key_version` is `key_version`.
///
/// rust-bitcoin writes the message with a `key_version` of zero and has no way to ask for another,
/// so the byte is set in what it wrote. The message ends in the leaf hash (32 bytes), `key_version`
/// (1) and the code separator position (4).
pub fn hash_to_sign(
    tx: &Transaction,
    input: usize,
    prevouts: &[TxOut],
    leaf_hash: TapLeafHash,
    hash_type: TapSighashType,
    key_version: u8,
) -> Result<[u8; 32], String> {
    let mut message = Vec::new();
    SighashCache::new(tx)
        .taproot_encode_signing_data_to(
            &mut message,
            input,
            &Prevouts::All(prevouts),
            None,
            Some((leaf_hash, 0xFFFF_FFFF)),
            hash_type,
        )
        .map_err(|e| e.to_string())?;
    let at = message.len() - 5;
    message[at] = key_version;
    let mut engine = TapSighash::engine();
    engine.input(&message);
    Ok(TapSighash::from_engine(engine).to_byte_array())
}

/// Builds a payment from one coin with BDK, as [`wallet::build_payment`] does: the coin goes in as
/// a foreign UTXO with the weight of its witness, and `TxBuilder` builds the transaction with
/// change to `change`.
///
/// The PSBT input holds the previous output and nothing else. BIP-371 has no field for a control
/// block without an internal key.
///
/// `bdk_wallet 3.2.1` asks for the whole previous transaction of a foreign coin unless its output
/// is P2TR ("Missing non_witness_utxo on foreign utxo"). A P2MR signature covers the amount and
/// script of every coin spent, as a P2TR one does, so the previous output is enough, and
/// `only_witness_utxo` says so.
pub fn build_payment(
    host: &mut Wallet,
    coin: &Coin,
    satisfaction_weight: Weight,
    pay_to: ScriptBuf,
    amount: Amount,
    change: &Lock,
    fee_rate: FeeRate,
) -> Result<Psbt, String> {
    check_fee_rate(fee_rate)?;
    check_amount(amount)?;
    let input = psbt::Input { witness_utxo: Some(coin.txout.clone()), ..Default::default() };
    let mut builder = host.build_tx();
    builder
        .add_foreign_utxo_with_sequence(coin.outpoint, input, satisfaction_weight, REPLACEABLE)
        .map_err(|e| e.to_string())?;
    builder
        .manually_selected_only()
        .only_witness_utxo()
        .ordering(TxOrdering::Untouched)
        .add_recipient(pay_to, amount)
        .drain_to(change.script_pubkey.clone())
        .fee_rate(fee_rate);
    builder.finish().map_err(|e| e.to_string())
}

fn refused(refused: crate::signer::Refused) -> String {
    format!("signer refused: {refused:?}")
}

/// The output an input spends, as the PSBT gives it: the previous output, the previous transaction
/// it is in, or both. A previous transaction must be the one the input names, and a previous output
/// that comes with it must be the one in it.
fn previous_output(spent: OutPoint, input: &psbt::Input) -> Result<TxOut, String> {
    let in_transaction = match &input.non_witness_utxo {
        Some(tx) if tx.compute_txid() != spent.txid => {
            return Err("the previous transaction is not the one the input spends".into());
        }
        Some(tx) => {
            let output = tx.output.get(spent.vout as usize).cloned();
            Some(output.ok_or(format!("the previous transaction has no output {}", spent.vout))?)
        }
        None => None,
    };
    match (in_transaction, input.witness_utxo.clone()) {
        (Some(output), Some(given)) if output != given => {
            Err("the previous output is not the one in the previous transaction".into())
        }
        (Some(output), _) | (None, Some(output)) => Ok(output),
        (None, None) => Err("the input has no previous output".into()),
    }
}

fn validate_lock(lock: &Lock) -> Result<(), String> {
    if *lock != Lock::new(&lock.p521_key, lock.secp256k1_key, &lock.shrincs_key, lock.backup()?) {
        return Err("the lock is not the one its keys make".into());
    }
    Ok(())
}

/// Read a single-input PSBT for this script and return the transaction and its prevout.
/// Refusing a PSBT here costs no one-time key.
///
/// The PSBT is what BDK's `TxBuilder` wrote for a foreign coin: the transaction, and the coin's
/// previous output or its whole previous transaction ([`previous_output`]). With the previous
/// transaction the signer knows the coin's amount. With the previous output alone it is told, and
/// cannot tell a wrong one. The hash covers the amount and the script, so a signature for a wrong
/// one is a signature no node takes.
///
/// Refused: bytes after the PSBT, more than one input, an input that is signed already,
/// one without its previous output or locked to other keys, one that asks
/// for another hash type than the leaf's, and a transaction that fails what a node checks before
/// it runs a script ([`check_transaction`]).
pub(crate) fn read_psbt(
    psbt: &[u8],
    script_pubkey: &Script,
    hash_type: TapSighashType,
) -> Result<(Transaction, [TxOut; 1]), String> {
    // `Psbt::deserialize` reads one PSBT and leaves whatever follows it unread.
    let mut rest = psbt;
    let psbt = Psbt::deserialize_from_reader(&mut rest).map_err(|e| e.to_string())?;
    if !rest.is_empty() {
        return Err("bytes follow the PSBT".into());
    }
    let ([txin], [input]) = (&psbt.unsigned_tx.input[..], &psbt.inputs[..]) else {
        return Err("the PSBT must spend one coin".into());
    };
    if input.final_script_witness.is_some() || input.final_script_sig.is_some() {
        return Err("the input is signed already".into());
    }
    let prevout = previous_output(txin.previous_output, input)?;
    if prevout.script_pubkey.as_script() != script_pubkey {
        return Err("the input is not locked to these keys".into());
    }
    if let Some(asked) = input.sighash_type.filter(|asked| *asked != hash_type.into()) {
        return Err(format!("the input asks for sighash type {asked}, not {hash_type}"));
    }
    let prevouts = [prevout];
    check_transaction(&psbt.unsigned_tx, &prevouts)?;
    Ok((psbt.unsigned_tx, prevouts))
}

/// Puts the witness together (signature, leaf script, control block) and checks the spend
/// ([`check_spend`]). Returns the transaction and its fee.
fn finish(
    mut tx: Transaction,
    prevouts: &[TxOut],
    signature: Vec<u8>,
    leaf: &Leaf,
) -> Result<(Transaction, Amount), String> {
    tx.input[0].witness = Witness::from_slice(&[signature, leaf.script.to_bytes(), leaf.control_block.to_vec()]);
    let fee = check_spend(&tx, prevouts)?;
    Ok((tx, fee))
}

/// Signer: signs a PSBT that spends one coin of `lock` through its P-521 leaf. `psbt` is the PSBT's
/// bytes, as [`build_payment`] or any other BDK wallet wrote it. Returns the finished transaction
/// and its fee.
///
/// Limit: the signer reads the PSBT but shows nobody what it pays. The review of `cargo run`'s
/// step 4, where the signer works out the payment and its own change, is left out here.
pub fn sign_p521(signer: &Signer, psbt: &[u8], lock: &Lock) -> Result<(Transaction, Amount), String> {
    validate_lock(lock)?;
    let (tx, prevouts) = read_psbt(psbt, &lock.script_pubkey, TapSighashType::Default)?;
    let leaf = &lock.p521_leaf;
    let key_version = if lock.secp256k1_key.is_some() { HYBRID_KEY_VERSION } else { 0 };
    let hash = hash_to_sign(&tx, 0, &prevouts, leaf.hash(), TapSighashType::Default, key_version)?;
    let signature = match lock.secp256k1_key {
        Some(key) => signer.sign_p521_hybrid(&lock.p521_key, key, hash).map_err(refused)?,
        None => signer.sign_p521(&lock.p521_key, hash).map_err(refused)?.to_vec(),
    };
    finish(tx, &prevouts, signature, leaf)
}

/// Signer: signs a PSBT that spends one coin of `lock` through its SHRINCS leaf, as [`sign_p521`]
/// does through the other. `signature_bytes` is the size the wallet set the fee for
/// ([`Signer::next_signature_size`]). If the signature would be another size by now, the signer
/// refuses and uses nothing up.
///
/// The leaf decides what is signed. In a `0xC2` leaf the hash has the key's flag in it and the
/// signature ends in `SIGHASH_ALL`. In Hashcover's `0xC0` leaf the hash has `key_version` `0x03`
/// and the default hash type, so no byte follows the signature.
///
/// The key must sign under `CONTEXT` for a `0xC2` leaf and `HASHCOVER_CONTEXT` for a `0xC0`
/// one. A mismatch is refused before signing, so it costs no one-time key.
///
/// Limit: as in [`sign_p521`], nobody is shown what the PSBT pays.
pub fn sign_shrincs(
    signer: &mut Signer,
    psbt: &[u8],
    lock: &Lock,
    signature_bytes: usize,
) -> Result<(Transaction, Amount), String> {
    validate_lock(lock)?;
    sign_backup(
        signer,
        psbt,
        signature_bytes,
        &lock.script_pubkey,
        &lock.shrincs_key,
        &lock.shrincs_leaf,
        lock.backup()?,
    )
}

fn sign_backup(
    signer: &mut Signer,
    psbt: &[u8],
    signature_bytes: usize,
    script_pubkey: &Script,
    key: &[u8; 48],
    leaf: &Leaf,
    backup: ShrincsLeaf,
) -> Result<(Transaction, Amount), String> {
    let (hash_type, key_version, context) = match backup {
        ShrincsLeaf::Flagged => (SHRINCS_HASH_TYPE, SHRINCS_KEY_TYPE, CONTEXT),
        ShrincsLeaf::Hashcover => (TapSighashType::Default, CHECKSHRINCS_KEY_VERSION, HASHCOVER_CONTEXT),
    };
    let (tx, prevouts) = read_psbt(psbt, script_pubkey, hash_type)?;
    if signer.signing_context(key).map_err(refused)? != context {
        return Err("wrong SHRINCS context for this leaf".into());
    }
    let hash = hash_to_sign(&tx, 0, &prevouts, leaf.hash(), hash_type, key_version)?;
    let mut signature = signer.sign(key, hash, signature_bytes).map_err(refused)?;
    if hash_type != TapSighashType::Default {
        signature.push(hash_type as u8);
    }
    finish(tx, &prevouts, signature, leaf)
}

/// One coin spent through its P-521 leaf, start to finish: let BDK build ([`build_payment`]), then
/// hand the PSBT's bytes to the signer ([`sign_p521`]). Returns the transaction and its fee.
///
/// BDK is given the weight before the signer is asked anything. That is the one thing a wallet
/// cannot do for the SHRINCS leaf.
pub fn spend_p521(
    host: &mut Wallet,
    signer: &Signer,
    coin: &Coin,
    pay_to: ScriptBuf,
    amount: Amount,
    change: &Lock,
    fee_rate: FeeRate,
) -> Result<(Transaction, Amount), String> {
    let weight = coin.lock.p521_satisfaction_weight();
    let psbt = build_payment(host, coin, weight, pay_to, amount, change, fee_rate)?;
    sign_p521(signer, &psbt.serialize(), &coin.lock)
}

/// One coin spent through its SHRINCS leaf, start to finish: ask the signer for the size, let BDK
/// build ([`build_payment`]), then hand the PSBT's bytes to the signer ([`sign_shrincs`]). Returns
/// the transaction and its fee.
pub fn spend_shrincs(
    host: &mut Wallet,
    signer: &mut Signer,
    coin: &Coin,
    pay_to: ScriptBuf,
    amount: Amount,
    change: &Lock,
    fee_rate: FeeRate,
) -> Result<(Transaction, Amount), String> {
    let size = signer.next_signature_size(&coin.lock.shrincs_key).map_err(refused)?;
    let weight = coin.lock.shrincs_satisfaction_weight(size);
    let psbt = build_payment(host, coin, weight, pay_to, amount, change, fee_rate)?;
    sign_shrincs(signer, &psbt.serialize(), &coin.lock, size)
}

/// Checks a finished spend against shrincsnet's rules, as far as its `doc/p2mr-pqc.md` gives them
/// for these three kinds of leaf. First the transaction as a whole ([`check_transaction`]), then
/// every input: the output is P2MR, the tree has two leaves or more (except below), and the output
/// commits to the leaf. Then, by the leaf's version:
///
/// * `0xC4`: one P-521 key or a P-521 + secp256k1 hybrid key followed by `OP_CHECKSIG`.
///   Each component must verify under the default hash type.
/// * `0xC2`: the leaf is `<0x01 || key> OP_CHECKSIG`, and the signature ends in `SIGHASH_ALL` and
///   is a valid SHRINCS signature of the hash with the key's flag in it.
/// * `0xC0`, ordinary tapscript: an x-only key and CHECKSIG, default hash type.
/// * `0xC0`, Hashcover's: the leaf is `<key> OP_CHECKSHRINCS`, and the signature is a valid SHRINCS
///   signature, under `HASHCOVER_CONTEXT`, of the hash with the default hash type and
///   `key_version` `0x03`. This leaf runs in a tree of one leaf too.
///
/// Returns the fee.
///
/// This is the demo's own reading of their rules, so that the tests can run with no network. Their
/// node is the judge. Limits: one hash type for each leaf, no annex, no other script, nothing
/// about their Tripwire, which turns the P-521 leaf off for the whole network, and nothing about
/// the height from which their node enforces Hashcover (1850).
pub fn check_spend(tx: &Transaction, prevouts: &[TxOut]) -> Result<Amount, String> {
    let fee = check_transaction(tx, prevouts)?;
    for (index, prevout) in prevouts.iter().enumerate() {
        if !tx.input[index].script_sig.is_empty() {
            return Err("the scriptSig is not empty".into());
        }
        let witness: Vec<&[u8]> = tx.input[index].witness.iter().collect();
        let [signature, leaf_script, control_block] = witness[..] else {
            return Err("the witness must be: signature, leaf script, control block".into());
        };
        let program = prevout.script_pubkey.as_bytes();
        if program.len() != 34 || program[0] != OP_PUSHNUM_2.to_u8() || program[1] != 32 {
            return Err("not a P2MR output".into());
        }
        // One byte, then the Merkle branch: 32 bytes for each level of the tree, 128 at most.
        if control_block.is_empty() || (control_block.len() - 1) % 32 != 0 || control_block.len() > 1 + 32 * 128 {
            return Err("the control block is not one byte and a Merkle branch".into());
        }
        let version = match control_block[0] {
            byte if byte == P521_LEAF | 1 => P521_LEAF,
            byte if byte == SHRINCS_LEAF | 1 => SHRINCS_LEAF,
            byte if byte == TAPSCRIPT_LEAF | 1 => TAPSCRIPT_LEAF,
            _ => return Err("the leaf version is not 0xC0, 0xC2 or 0xC4".into()),
        };
        if control_block.len() == 1 && version != TAPSCRIPT_LEAF {
            return Err("the tree has a single leaf, which anyone can spend: no script would run".into());
        }
        let leaf_hash = leaf_hash(Script::from_bytes(leaf_script), version);
        let root = control_block[1..].chunks(32).fold(TapNodeHash::from(leaf_hash), |node, sibling| {
            TapNodeHash::from_node_hashes(node, TapNodeHash::from_byte_array(sibling.try_into().expect("32 bytes")))
        });
        if root.as_byte_array()[..] != program[2..] {
            return Err("the output does not commit to this leaf".into());
        }
        if version == P521_LEAF {
            check_p521_leaf(tx, index, prevouts, leaf_hash, leaf_script, signature)?;
        } else if version == TAPSCRIPT_LEAF
            && leaf_script.len() == 34
            && leaf_script[0] == 32
            && leaf_script[33] == OP_CHECKSIG.to_u8()
        {
            let hash = hash_to_sign(tx, index, prevouts, leaf_hash, TapSighashType::Default, 0)?;
            verify_secp256k1(index, &leaf_script[1..33], signature, hash)?;
        } else if version == TAPSCRIPT_LEAF {
            if leaf_script.len() != 50 || leaf_script[0] != 48 || leaf_script[49] != OP_CHECKSHRINCS.to_u8() {
                return Err("the leaf is not <SHRINCS key> OP_CHECKSHRINCS".into());
            }
            let hash = hash_to_sign(tx, index, prevouts, leaf_hash, TapSighashType::Default, CHECKSHRINCS_KEY_VERSION)?;
            if !shrincs::shrincs_verify(&hash, signature, HASHCOVER_CONTEXT, &leaf_script[1..49]) {
                return Err(format!("the SHRINCS signature of input {index} is not valid for this transaction"));
            }
        } else {
            if leaf_script.len() != 51
                || leaf_script[0] != 49
                || leaf_script[1] != SHRINCS_KEY_TYPE
                || leaf_script[50] != OP_CHECKSIG.to_u8()
            {
                return Err("the leaf is not <0x01 || key> OP_CHECKSIG".into());
            }
            let Some((hash_type, signature)) = signature.split_last() else {
                return Err("the signature is empty".into());
            };
            if *hash_type != SHRINCS_HASH_TYPE as u8 {
                return Err("the signature does not end in the SIGHASH_ALL byte".into());
            }
            let hash = hash_to_sign(tx, index, prevouts, leaf_hash, SHRINCS_HASH_TYPE, SHRINCS_KEY_TYPE)?;
            if !shrincs::shrincs_verify(&hash, signature, CONTEXT, &leaf_script[2..50]) {
                return Err(format!("the SHRINCS signature of input {index} is not valid for this transaction"));
            }
        }
    }
    Ok(fee)
}

/// Checks the plain or hybrid key pushed by the everyday leaf.
fn check_p521_leaf(
    tx: &Transaction,
    index: usize,
    prevouts: &[TxOut],
    leaf_hash: TapLeafHash,
    leaf_script: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    let mut ops = Script::from_bytes(leaf_script).instructions_minimal();
    let (Some(Ok(Instruction::PushBytes(key))), Some(Ok(Instruction::Op(OP_CHECKSIG))), None) =
        (ops.next(), ops.next(), ops.next())
    else {
        return Err("the leaf is not <P-521 key> OP_CHECKSIG".into());
    };
    let key_version = match key.len() {
        66 => 0,
        98 => HYBRID_KEY_VERSION,
        _ => return Err("the leaf is not <P-521 key> OP_CHECKSIG".into()),
    };
    let hash = hash_to_sign(tx, index, prevouts, leaf_hash, TapSighashType::Default, key_version)?;
    let (p521_key, secp_key) = key.as_bytes().split_at(66);
    let mut message = hash.to_vec();
    let p521_signature = if key_version == HYBRID_KEY_VERSION {
        if signature.len() != BIP340_SIGNATURE_BYTES + P521_SIGNATURE_BYTES {
            return Err("the hybrid signature is not 196 bytes".into());
        }
        let (first, second) = signature.split_at(BIP340_SIGNATURE_BYTES);
        verify_secp256k1(index, secp_key, first, hash)?;
        message.extend_from_slice(first);
        second
    } else {
        if signature.len() != P521_SIGNATURE_BYTES {
            return Err("the P-521 signature is not 132 bytes".into());
        }
        signature
    };
    if !p521_schnorr::verify(p521_key, &message, p521_signature) {
        return Err(format!("the P-521 signature of input {index} is not valid for this transaction"));
    }
    Ok(())
}

pub(crate) fn verify_secp256k1(index: usize, secp_key: &[u8], bytes: &[u8], hash: [u8; 32]) -> Result<(), String> {
    let public = XOnlyPublicKey::from_slice(secp_key).map_err(|e| e.to_string())?;
    let signature = schnorr::Signature::from_slice(bytes).map_err(|e| e.to_string())?;
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &Message::from_digest(hash), &public)
        .map_err(|_| format!("the secp256k1 signature of input {index} is not valid for this transaction"))
}
