//! The walkthrough's SHRINCS spend, made the way shrincsnet's node wants it.
//!
//! [shrincsnet](https://shrincsnet.com) is a signet whose node enforces Pay-to-Merkle-Root (P2MR)
//! outputs with SHRINCS and P-521 leaves. Its rules are in [`doc/p2mr-pqc.md`] of
//! `shrincsnet/bitcoin-dev`, branch `26-12-08-p2mr-shrincs-p521`, commit `1a04e67`. Where the design
//! leaves a choice open the rules are that team's own, nobody has reviewed the node, and its site
//! says to expect them to change. This file follows that one commit.
//!
//! The leaf script is the one `cargo run` uses: `<0x01 || key> OP_CHECKSIG` under leaf version
//! `0xC2`. Five things around it differ from [`crate::wallet`]:
//!
//! | | `cargo run` | here |
//! |---|---|---|
//! | Output | P2TR with an unspendable key | P2MR: `OP_2 <Merkle root>`, no key |
//! | Leaves | one | two, since anyone can spend a tree of one leaf |
//! | `key_version` in the hash | zero | the key's flag, `0x01` |
//! | Hash type | default, no byte | `SIGHASH_ALL`, a byte after the signature |
//! | SHRINCS context | `bitcoin-tx` | empty |
//!
//! `rust-bitcoin 0.32` builds the output and its address as they are. Two things are done by hand.
//! Its `ControlBlock` always holds an internal key, so the control block is bytes here, and the
//! PSBT taproot fields cannot carry it. And its signature hash always writes a `key_version` of
//! zero ([`hash_to_sign`]).
//!
//! Nothing here talks to a network. `examples/shrincsnet.rs` does.
//!
//! [`doc/p2mr-pqc.md`]: https://github.com/shrincsnet/bitcoin-dev/blob/1a04e67/doc/p2mr-pqc.md

use bdk_wallet::bitcoin::hashes::{Hash, HashEngine};
use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKSIG, OP_PUSHNUM_2};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bdk_wallet::bitcoin::taproot::{TapLeafHash, TapNodeHash};
use bdk_wallet::bitcoin::{
    psbt, Address, Amount, FeeRate, Network, OutPoint, Psbt, Script, ScriptBuf, Transaction, TxOut, Weight, Witness,
    WitnessProgram, WitnessVersion,
};
use bdk_wallet::{TxOrdering, Wallet};

use crate::signer::Signer;
use crate::wallet::{self, check_amount, check_fee_rate, check_transaction, leaf_version, REPLACEABLE};

/// The SHRINCS context string shrincsnet's node verifies under. A signer for it is made with
/// [`Signer::with_context`].
pub const CONTEXT: &[u8] = b"";
/// The type of a SHRINCS key in a `0xC2` leaf: the first byte of the key in the script, and the
/// `key_version` its signatures commit to.
pub const SHRINCS_KEY_TYPE: u8 = 0x01;
/// The first byte of a control block for a `0xC2` leaf: the leaf version with its lowest bit set.
const CONTROL_BYTE: u8 = 0xC3;
/// A signature in a `0xC2` leaf ends in its hash type, which is never the default (zero).
const HASH_TYPE: TapSighashType = TapSighashType::All;

/// What locks a coin to one SHRINCS key on shrincsnet, and what is revealed to spend it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    pub key: [u8; 48],
    pub script_pubkey: ScriptBuf,
    pub leaf_script: ScriptBuf,
    /// One byte, the leaf version with its lowest bit set (`0xC3`), then the hash of the other leaf.
    pub control_block: [u8; 33],
}

impl Lock {
    /// A tree of two leaves, both the SHRINCS leaf of `key`. Their node lets anyone spend a tree of
    /// one leaf, so the leaf is there twice, as in `bdk-dev`'s own `shrincs_descriptor`.
    pub fn for_key(key: &[u8; 48]) -> Lock {
        let leaf_script = wallet::Lock::for_key(key).leaf_script;
        let leaf = TapLeafHash::from_script(&leaf_script, leaf_version());
        // Leaf and branch hashes are those of BIP-341. There is no internal key and no tweak.
        let root = TapNodeHash::from_node_hashes(leaf.into(), leaf.into());
        let program = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array()).expect("32 bytes");
        let mut control_block = [CONTROL_BYTE; 33];
        control_block[1..].copy_from_slice(leaf.as_byte_array());
        Lock { key: *key, script_pubkey: ScriptBuf::new_witness_program(&program), leaf_script, control_block }
    }

    /// A `tb1z…` address.
    pub fn address(&self) -> Address {
        Address::from_script(&self.script_pubkey, Network::Signet).expect("a witness program")
    }

    fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.leaf_script, leaf_version())
    }

    /// The weight BDK must budget for spending this coin with a SHRINCS signature of
    /// `signature_bytes`: three witness items, each with a length prefix. The hash type byte is
    /// added here.
    pub fn satisfaction_weight(&self, signature_bytes: usize) -> Weight {
        let item = |len: usize| len + if len < 253 { 1 } else { 3 };
        let total = item(signature_bytes + 1) + item(self.leaf_script.len()) + item(self.control_block.len());
        Weight::from_wu(total as u64)
    }
}

/// A coin locked to a SHRINCS key on shrincsnet.
#[derive(Clone, Debug)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub lock: Lock,
}

/// The 32 bytes a signature covers for one input: the BIP-342 signature message with
/// `SIGHASH_ALL`, in which `key_version` is `key_version`.
///
/// rust-bitcoin writes the message with a `key_version` of zero and has no way to ask for another,
/// so the byte is set in what it wrote. The message ends in the leaf hash (32 bytes), `key_version`
/// (1) and the code separator position (4).
pub fn hash_to_sign(
    tx: &Transaction,
    input: usize,
    prevouts: &[TxOut],
    leaf_hash: TapLeafHash,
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
            HASH_TYPE,
        )
        .map_err(|e| e.to_string())?;
    let at = message.len() - 5;
    message[at] = key_version;
    let mut engine = TapSighash::engine();
    engine.input(&message);
    Ok(TapSighash::from_engine(engine).to_byte_array())
}

/// Builds a payment from one coin with BDK, as [`wallet::build_payment`] does: the coin goes in as
/// a foreign UTXO with its weight, and `TxBuilder` builds the transaction with change to `change`.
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
    signature_bytes: usize,
    pay_to: ScriptBuf,
    amount: Amount,
    change: &Lock,
    fee_rate: FeeRate,
) -> Result<Psbt, String> {
    check_fee_rate(fee_rate)?;
    check_amount(amount)?;
    let input = psbt::Input { witness_utxo: Some(coin.txout.clone()), ..Default::default() };
    let weight = coin.lock.satisfaction_weight(signature_bytes);
    let mut builder = host.build_tx();
    builder.add_foreign_utxo_with_sequence(coin.outpoint, input, weight, REPLACEABLE).map_err(|e| e.to_string())?;
    builder
        .manually_selected_only()
        .only_witness_utxo()
        .ordering(TxOrdering::Untouched)
        .add_recipient(pay_to, amount)
        .drain_to(change.script_pubkey.clone())
        .fee_rate(fee_rate);
    builder.finish().map_err(|e| e.to_string())
}

/// One coin spent, start to finish: ask the signer for the size, let BDK build, sign, put the
/// witness together and check it ([`check_spend`]). Returns the transaction and its fee.
///
/// `signer` must sign under [`CONTEXT`]. One that does not is found out by the check, after it has
/// used up a one-time key.
///
/// Limit: the signer is handed the hash and signs it unseen. What `cargo run` shows in its step 4,
/// the PSBT that travels and the signer's own review of it, is left out here.
pub fn spend(
    host: &mut Wallet,
    signer: &mut Signer,
    coin: &Coin,
    pay_to: ScriptBuf,
    amount: Amount,
    change: &Lock,
    fee_rate: FeeRate,
) -> Result<(Transaction, Amount), String> {
    let refused = |refused| format!("signer refused: {refused:?}");
    let size = signer.next_signature_size(&coin.lock.key).map_err(refused)?;
    let mut tx = build_payment(host, coin, size, pay_to, amount, change, fee_rate)?.unsigned_tx;
    let prevouts = [coin.txout.clone()];
    let hash = hash_to_sign(&tx, 0, &prevouts, coin.lock.leaf_hash(), SHRINCS_KEY_TYPE)?;
    let mut signature = signer.sign(&coin.lock.key, hash, size).map_err(refused)?;
    signature.push(HASH_TYPE as u8);
    tx.input[0].witness =
        Witness::from_slice(&[signature, coin.lock.leaf_script.to_bytes(), coin.lock.control_block.to_vec()]);
    let fee = check_spend(&tx, &prevouts)?;
    Ok((tx, fee))
}

/// Checks a finished spend against shrincsnet's rules, as far as its `doc/p2mr-pqc.md` gives them
/// for this one kind of leaf. First the transaction as a whole ([`check_transaction`]), then every
/// input: the output is P2MR, the tree has two leaves or more, the output commits to the leaf, the
/// leaf is `<0x01 || key> OP_CHECKSIG` under `0xC2`, and the signature ends in `SIGHASH_ALL` and is
/// a valid SHRINCS signature of the hash with the key's flag in it. Returns the fee.
///
/// This is the demo's own reading of their rules, so that the tests can run with no network. Their
/// node is the judge. Limits: no other hash type, no annex, no other script.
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
        if control_block[0] != CONTROL_BYTE {
            return Err("the leaf version is not 0xC2".into());
        }
        let leaf_hash = TapLeafHash::from_script(Script::from_bytes(leaf_script), leaf_version());
        let root = control_block[1..].chunks(32).fold(TapNodeHash::from(leaf_hash), |node, sibling| {
            TapNodeHash::from_node_hashes(node, TapNodeHash::from_byte_array(sibling.try_into().expect("32 bytes")))
        });
        if root.as_byte_array()[..] != program[2..] {
            return Err("the output does not commit to this leaf".into());
        }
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
        if *hash_type != HASH_TYPE as u8 {
            return Err("the signature does not end in the SIGHASH_ALL byte".into());
        }
        let hash = hash_to_sign(tx, index, prevouts, leaf_hash, SHRINCS_KEY_TYPE)?;
        if !shrincs::shrincs_verify(&hash, signature, CONTEXT, &leaf_script[2..50]) {
            return Err(format!("the SHRINCS signature of input {index} is not valid for this transaction"));
        }
    }
    Ok(fee)
}
