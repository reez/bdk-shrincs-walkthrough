//! A coin with an everyday P-521 leaf and a SHRINCS leaf as its backup, made and spent the way
//! shrincsnet's node wants it.
//!
//! [shrincsnet](https://shrincsnet.com) is a signet whose node enforces Pay-to-Merkle-Root (P2MR)
//! outputs with SHRINCS and P-521 leaves. Its rules are in [`doc/p2mr-pqc.md`] of
//! `shrincsnet/bitcoin-dev`, branch `26-12-08-p2mr-shrincs-p521`, commit `d8b7845`. Where the design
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
//! Their rules also have hybrid keys, which sign with SHRINCS and P-521 together, or with secp256k1
//! as well. Nothing here uses one.
//!
//! The P-521 leaf has no BIP draft. Its signature is shrincsnet's own choice, Schnorr over P-521,
//! and the `p521-schnorr` crate beside this one makes and checks it.
//!
//! The SHRINCS leaf script is the one `cargo run` uses. Around it, four things differ from
//! [`crate::wallet`]: the output is P2MR (`OP_2 <Merkle root>`, no key) and not P2TR with an
//! unspendable key, the hash holds the key's flag and not zero, the signature ends in a hash type
//! byte, and the SHRINCS context is empty and not `bitcoin-tx`.
//!
//! `rust-bitcoin 0.32` builds the output and its address as they are. Two things are done by hand.
//! Its `ControlBlock` always holds an internal key, so the control block is bytes here, and the
//! PSBT taproot fields cannot carry it. And its signature hash always writes a `key_version` of
//! zero, which is right for the P-521 leaf and wrong for the SHRINCS one ([`hash_to_sign`]).
//!
//! Nothing here talks to a network. `examples/shrincsnet.rs` does.
//!
//! [`doc/p2mr-pqc.md`]: https://github.com/shrincsnet/bitcoin-dev/blob/d8b7845/doc/p2mr-pqc.md

use bdk_wallet::bitcoin::hashes::{Hash, HashEngine};
use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKSIG, OP_PUSHNUM_2};
use bdk_wallet::bitcoin::script::Builder;
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bdk_wallet::bitcoin::{
    psbt, Address, Amount, FeeRate, Network, OutPoint, Psbt, Script, ScriptBuf, Transaction, TxOut, Weight, Witness,
    WitnessProgram, WitnessVersion,
};
use bdk_wallet::{TxOrdering, Wallet};

use crate::signer::Signer;
use crate::wallet::{self, check_amount, check_fee_rate, check_transaction, REPLACEABLE};

/// The SHRINCS context string shrincsnet's node verifies under. A signer for it is made with
/// [`Signer::with_context`].
pub const CONTEXT: &[u8] = b"";
/// The type of a SHRINCS key in a `0xC2` leaf: the first byte of the key in the script, and the
/// `key_version` its signatures commit to.
pub const SHRINCS_KEY_TYPE: u8 = 0x01;
/// The size of every P-521 signature with the default hash type.
pub const P521_SIGNATURE_BYTES: usize = p521_schnorr::SIGNATURE_BYTES;
/// The leaf version SHRINCS keys sign under.
const SHRINCS_LEAF: u8 = 0xC2;
/// The leaf version P-521 keys sign under.
const P521_LEAF: u8 = 0xC4;
/// A signature in a `0xC2` leaf ends in its hash type, which is never the default (zero).
const SHRINCS_HASH_TYPE: TapSighashType = TapSighashType::All;

fn leaf_hash(script: &Script, version: u8) -> TapLeafHash {
    TapLeafHash::from_script(script, LeafVersion::from_consensus(version).expect("even and not 0x50"))
}

/// One leaf of a coin's tree: what is revealed to spend through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// `0xC4` for the P-521 leaf, `0xC2` for the SHRINCS one.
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

/// What locks a coin to a P-521 key and a SHRINCS key on shrincsnet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    pub p521_key: [u8; 66],
    pub shrincs_key: [u8; 48],
    pub script_pubkey: ScriptBuf,
    pub p521_leaf: Leaf,
    pub shrincs_leaf: Leaf,
}

impl Lock {
    /// A tree of two leaves: `<P-521 key> OP_CHECKSIG` for everyday spends, and the SHRINCS leaf
    /// `cargo run` uses as the backup. Their node lets anyone spend a tree of one leaf.
    pub fn for_keys(p521_key: &[u8; 66], shrincs_key: &[u8; 48]) -> Lock {
        let p521_script = Builder::new().push_slice(p521_key).push_opcode(OP_CHECKSIG).into_script();
        let shrincs_script = wallet::Lock::for_key(shrincs_key).leaf_script;
        let p521 = leaf_hash(&p521_script, P521_LEAF);
        let shrincs = leaf_hash(&shrincs_script, SHRINCS_LEAF);
        // Leaf and branch hashes are those of BIP-341. There is no internal key and no tweak.
        let root = TapNodeHash::from_node_hashes(p521.into(), shrincs.into());
        let program = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array()).expect("32 bytes");
        Lock {
            p521_key: *p521_key,
            shrincs_key: *shrincs_key,
            script_pubkey: ScriptBuf::new_witness_program(&program),
            p521_leaf: Leaf::new(P521_LEAF, p521_script, shrincs),
            shrincs_leaf: Leaf::new(SHRINCS_LEAF, shrincs_script, p521),
        }
    }

    /// A `tb1z…` address.
    pub fn address(&self) -> Address {
        Address::from_script(&self.script_pubkey, Network::Signet).expect("a witness program")
    }

    /// The weight BDK must budget for spending this coin through its P-521 leaf. There is nothing
    /// to ask the signer: the signature is always 132 bytes.
    pub fn p521_satisfaction_weight(&self) -> Weight {
        witness_weight(P521_SIGNATURE_BYTES, &self.p521_leaf)
    }

    /// The weight BDK must budget for spending this coin through its SHRINCS leaf with a signature
    /// of `signature_bytes`, which only the signer knows. The hash type byte is added here.
    pub fn shrincs_satisfaction_weight(&self, signature_bytes: usize) -> Weight {
        witness_weight(signature_bytes + 1, &self.shrincs_leaf)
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

/// One coin spent through its P-521 leaf, start to finish: let BDK build, sign, put the witness
/// together and check it ([`check_spend`]). Returns the transaction and its fee.
///
/// BDK is given the weight before the signer is asked anything. That is the one thing a wallet
/// cannot do for the SHRINCS leaf.
///
/// Limit: the signer is handed the hash and signs it unseen. What `cargo run` shows in its step 4,
/// the PSBT that travels and the signer's own review of it, is left out here.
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
    let mut tx = build_payment(host, coin, weight, pay_to, amount, change, fee_rate)?.unsigned_tx;
    let prevouts = [coin.txout.clone()];
    let leaf = &coin.lock.p521_leaf;
    let hash = hash_to_sign(&tx, 0, &prevouts, leaf.hash(), TapSighashType::Default, 0)?;
    let signature = signer.sign_p521(&coin.lock.p521_key, hash).map_err(refused)?;
    tx.input[0].witness =
        Witness::from_slice(&[signature.to_vec(), leaf.script.to_bytes(), leaf.control_block.to_vec()]);
    let fee = check_spend(&tx, &prevouts)?;
    Ok((tx, fee))
}

/// One coin spent through its SHRINCS leaf, start to finish: ask the signer for the size, let BDK
/// build, sign, put the witness together and check it ([`check_spend`]). Returns the transaction
/// and its fee.
///
/// `signer` must sign under [`CONTEXT`]. One that does not is found out by the check, after it has
/// used up a one-time key.
///
/// Limit: as in [`spend_p521`], the signer signs the hash unseen.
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
    let mut tx = build_payment(host, coin, weight, pay_to, amount, change, fee_rate)?.unsigned_tx;
    let prevouts = [coin.txout.clone()];
    let leaf = &coin.lock.shrincs_leaf;
    let hash = hash_to_sign(&tx, 0, &prevouts, leaf.hash(), SHRINCS_HASH_TYPE, SHRINCS_KEY_TYPE)?;
    let mut signature = signer.sign(&coin.lock.shrincs_key, hash, size).map_err(refused)?;
    signature.push(SHRINCS_HASH_TYPE as u8);
    tx.input[0].witness = Witness::from_slice(&[signature, leaf.script.to_bytes(), leaf.control_block.to_vec()]);
    let fee = check_spend(&tx, &prevouts)?;
    Ok((tx, fee))
}

/// Checks a finished spend against shrincsnet's rules, as far as its `doc/p2mr-pqc.md` gives them
/// for these two kinds of leaf. First the transaction as a whole ([`check_transaction`]), then
/// every input: the output is P2MR, the tree has two leaves or more, and the output commits to the
/// leaf. Then, by the leaf's version:
///
/// * `0xC4`: the leaf is `<66-byte key> OP_CHECKSIG`, and the signature is 132 bytes and a valid
///   P-521 Schnorr signature of the hash with the default hash type and a `key_version` of zero.
/// * `0xC2`: the leaf is `<0x01 || key> OP_CHECKSIG`, and the signature ends in `SIGHASH_ALL` and
///   is a valid SHRINCS signature of the hash with the key's flag in it.
///
/// Returns the fee.
///
/// This is the demo's own reading of their rules, so that the tests can run with no network. Their
/// node is the judge. Limits: one hash type for each leaf, no annex, no other script, and nothing
/// about their Tripwire, which turns the P-521 leaf off for the whole network.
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
        if control_block.len() == 1 {
            return Err("the tree has a single leaf, which anyone can spend: no script would run".into());
        }
        let version = match control_block[0] {
            byte if byte == P521_LEAF | 1 => P521_LEAF,
            byte if byte == SHRINCS_LEAF | 1 => SHRINCS_LEAF,
            _ => return Err("the leaf version is not 0xC2 or 0xC4".into()),
        };
        let leaf_hash = leaf_hash(Script::from_bytes(leaf_script), version);
        let root = control_block[1..].chunks(32).fold(TapNodeHash::from(leaf_hash), |node, sibling| {
            TapNodeHash::from_node_hashes(node, TapNodeHash::from_byte_array(sibling.try_into().expect("32 bytes")))
        });
        if root.as_byte_array()[..] != program[2..] {
            return Err("the output does not commit to this leaf".into());
        }
        if version == P521_LEAF {
            if leaf_script.len() != 68 || leaf_script[0] != 66 || leaf_script[67] != OP_CHECKSIG.to_u8() {
                return Err("the leaf is not <P-521 key> OP_CHECKSIG".into());
            }
            if signature.len() != P521_SIGNATURE_BYTES {
                return Err("the P-521 signature is not 132 bytes".into());
            }
            let hash = hash_to_sign(tx, index, prevouts, leaf_hash, TapSighashType::Default, 0)?;
            if !p521_schnorr::verify(&leaf_script[1..67], &hash, signature) {
                return Err(format!("the P-521 signature of input {index} is not valid for this transaction"));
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
