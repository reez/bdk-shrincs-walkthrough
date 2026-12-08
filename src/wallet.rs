//! The wallet side: everything `bdk_wallet` cannot do for a SHRINCS key yet, done by hand around
//! it. Lock scripts, a watch list on `bdk_chain`, coin selection with per-coin signature sizes,
//! the fee bump, and a check of the finished spend.
//!
//! A coin is locked the way the `0xC2` draft describes: a tapscript leaf
//! `<0x01 || key> OP_CHECKSIG` with leaf version `0xC2`. Shortcut: the leaf sits in an ordinary
//! P2TR output with an unspendable internal key. That is not quantum-safe. The quantum-safe output
//! type would be P2MR (BIP-360, a published draft that the `0xC2` draft requires). There the leaf
//! would have to sit at depth one or deeper, since BIP-360 0.12 makes a tree with one leaf
//! anyone-can-spend. Whether Bitcoin adopts either is undecided.
//!
//! "The `0xC2` draft" in this file is the one in shrincs-bip at commit `ab78e53e`. It has since
//! moved to CHECKSIGMUX, which leaves the flags to other BIPs and no longer requires BIP-360.

use std::collections::BTreeSet;
use std::sync::Arc;

use bdk_wallet::bitcoin::amount::CheckedSum;
use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpub};
use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKSIG, OP_DROP};
use bdk_wallet::bitcoin::script::Builder;
use bdk_wallet::bitcoin::secp256k1::{rand, All, Secp256k1, XOnlyPublicKey};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bdk_wallet::bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    absolute, psbt, Address, Amount, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxOut, Weight,
};
use bdk_wallet::chain::spk_txout::SpkTxOutIndex;
use bdk_wallet::coin_selection::{CoinSelectionAlgorithm, LargestFirstCoinSelection};
use bdk_wallet::{TxOrdering, Update, Utxo, Wallet, WeightedUtxo};

use crate::CONTEXT;

/// The draft's new tapscript leaf version.
const LEAF_VERSION: u8 = 0xC2;
/// The draft's algorithm flags: the first byte of a key in a `0xC2` leaf.
const SHRINCS_FLAG: u8 = 0x01;
const BIP340_FLAG: u8 = 0x02;
/// The unspendable internal key suggested by BIP-341.
const UNSPENDABLE: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e, 0x07, 0x8a, 0x5a,
    0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

pub(crate) fn leaf_version() -> LeafVersion {
    LeafVersion::from_consensus(LEAF_VERSION).expect("0xC2 is a valid leaf version")
}

fn flagged<const N: usize>(flag: u8, key: &[u8]) -> [u8; N] {
    let mut out = [flag; N];
    out[1..].copy_from_slice(key);
    out
}

fn p2tr(secp: &Secp256k1<All>, leaves: &[(u8, ScriptBuf)]) -> (ScriptBuf, Vec<ControlBlock>) {
    let mut builder = TaprootBuilder::new();
    for (depth, script) in leaves {
        builder = builder.add_leaf_with_ver(*depth, script.clone(), leaf_version()).expect("valid tree");
    }
    let internal_key = XOnlyPublicKey::from_slice(&UNSPENDABLE).expect("valid key");
    let tree = builder.finalize(secp, internal_key).expect("complete tree");
    let blocks =
        leaves.iter().map(|(_, script)| tree.control_block(&(script.clone(), leaf_version())).expect("in tree"));
    (ScriptBuf::new_p2tr_tweaked(tree.output_key()), blocks.collect())
}

/// What locks a coin to one SHRINCS key, and what is revealed to spend it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    pub key: [u8; 48],
    pub script_pubkey: ScriptBuf,
    pub leaf_script: ScriptBuf,
    pub control_block: ControlBlock,
}

impl Lock {
    /// Wallet model 1: a fresh SHRINCS key per address. rust-bitcoin builds this unchanged.
    pub fn for_key(key: &[u8; 48]) -> Lock {
        let leaf_script =
            Builder::new().push_slice(flagged::<49>(SHRINCS_FLAG, key)).push_opcode(OP_CHECKSIG).into_script();
        let (script_pubkey, mut blocks) = p2tr(&Secp256k1::new(), &[(0, leaf_script.clone())]);
        Lock { key: *key, script_pubkey, leaf_script, control_block: blocks.remove(0) }
    }

    pub fn address(&self) -> Address {
        Address::from_script(&self.script_pubkey, Network::Regtest).expect("a witness program")
    }

    pub(crate) fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.leaf_script, leaf_version())
    }

    /// The weight BDK must budget for spending this coin with a signature of `signature_bytes`:
    /// three witness items (signature, leaf script, control block), each with a length prefix.
    pub fn satisfaction_weight(&self, signature_bytes: usize) -> Weight {
        let item = |len: usize| len + if len < 253 { 1 } else { 3 };
        let total = item(signature_bytes) + item(self.leaf_script.len()) + item(self.control_block.size());
        Weight::from_wu(total as u64)
    }
}

/// Wallet model 2, addresses only: an everyday Schnorr key derived from an xpub, plus ONE SHRINCS
/// key shared by the whole account as a fallback, hidden behind a per-address nonce. A watch-only
/// wallet can make these addresses by itself.
///
/// The shape comes from the draft "PQ-Bitcoin-Wallets" proposal linked from the `0xC2` draft. That
/// proposal shares a STATELESS key (SLH-DSA, an emergency fallback with no counter). Sharing a
/// stateful SHRINCS key this way is this repo's own extrapolation, and the nonce derivation is made up.
pub fn shared_key_address(secp: &Secp256k1<All>, xpub: &Xpub, index: u32, shared_shrincs_key: &[u8; 48]) -> Address {
    let child = xpub.derive_pub(secp, &[ChildNumber::Normal { index }]).expect("unhardened");
    let everyday = child.public_key.x_only_public_key().0.serialize();
    let nonce: [u8; 16] =
        sha256::Hash::hash(&[&child.chain_code[..], &index.to_le_bytes()].concat())[..16].try_into().expect("16 bytes");
    let schnorr_leaf =
        Builder::new().push_slice(flagged::<33>(BIP340_FLAG, &everyday)).push_opcode(OP_CHECKSIG).into_script();
    let fallback_leaf = Builder::new()
        .push_slice(nonce)
        .push_opcode(OP_DROP)
        .push_slice(flagged::<49>(SHRINCS_FLAG, shared_shrincs_key))
        .push_opcode(OP_CHECKSIG)
        .into_script();
    let (script_pubkey, _) = p2tr(secp, &[(1, schnorr_leaf), (1, fallback_leaf)]);
    Address::from_script(&script_pubkey, Network::Regtest).expect("a witness program")
}

/// A coin locked to a SHRINCS key.
#[derive(Clone, Debug)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub lock: Lock,
}

/// The wallet's addresses as a plain list of scripts, watched by `bdk_chain`'s script index.
/// This is the part of BDK that already works: `bdk_chain` does not care what a script means.
#[derive(Default)]
pub struct WatchList {
    locks: Vec<Lock>,
    index: SpkTxOutIndex<usize>,
}

impl WatchList {
    /// Starts watching the address of a key the signer handed over.
    pub fn add(&mut self, key: &[u8; 48]) -> Lock {
        let lock = Lock::for_key(key);
        self.index.insert_spk(self.locks.len(), lock.script_pubkey.clone());
        self.locks.push(lock.clone());
        lock
    }

    /// Looks at a transaction and remembers any output paying one of the watched scripts.
    pub fn see(&mut self, tx: &Transaction) {
        self.index.scan(tx);
    }

    /// Every watched output seen so far. Limit: nothing here tracks spends or confirmations.
    pub fn coins(&self) -> Vec<Coin> {
        let found = self.index.outpoints().iter().map(|(n, outpoint)| {
            let txout = self.index.txout(*outpoint).expect("indexed").1.clone();
            Coin { outpoint: *outpoint, txout, lock: self.locks[*n].clone() }
        });
        found.collect()
    }

    pub fn balance(&self) -> Amount {
        self.coins().iter().map(|coin| coin.txout.value).sum()
    }
}

/// An amount a payment can have. More than 21 million bitcoin is refused. With a wallet, an amount
/// near the end of a `u64` and its fee on top run past that end, which is a panic.
pub fn check_amount(amount: Amount) -> Result<(), String> {
    if amount > Amount::MAX_MONEY {
        return Err("the payment is worth more than 21 million bitcoin".into());
    }
    Ok(())
}

/// Refuses a fee rate of zero, and one at which a block's weight would cost more than 21 million
/// bitcoin. Both the payment and its fee bump ask this before BDK or `bdk_tx` is handed the rate.
///
/// At a rate of zero `bdk_coin_select 0.4.1`, which `bdk_tx` picks coins with, fails an assertion
/// for some amounts (299 sats from this demo's coins is one). A payment that BDK or `bdk_tx` does
/// build at that rate pays nothing for its size. Up to the other bound, the fee of anything that
/// fits in a block is an amount of bitcoin there can be. Far above it `bdk_wallet 3.2.1` multiplies
/// past the end of a `u64`, and `bdk_tx 0.2.0` can build a payment that pays no fee.
///
/// Limit: a rate in between is not judged, however low. What a node passes on is the node's to set.
/// And `bdk_coin_select` works fees out in `f32`, so with coins far larger than this demo's the
/// same assertion can fail at a rate allowed here.
pub fn check_fee_rate(fee_rate: FeeRate) -> Result<(), String> {
    if fee_rate == FeeRate::ZERO {
        return Err("the fee rate is zero".into());
    }
    if fee_rate.fee_wu(Weight::MAX_BLOCK).is_none_or(|fee| fee > Amount::MAX_MONEY) {
        return Err("a block at this fee rate would cost more than 21 million bitcoin".into());
    }
    Ok(())
}

/// A fee bump keeps a payment's coins, its outputs, its version and its lock time. Each input's
/// sequence it sets again as the demo sets it, to signal replacement and nothing else. A payment
/// with another sequence is refused, since its replacement would drop a relative lock, or replace
/// a payment that did not signal it. Both fee bumps ask this before BDK or the signer is shown
/// anything.
pub fn check_replaceable(tx: &Transaction) -> Result<(), String> {
    if tx.input.iter().any(|txin| txin.sequence != REPLACEABLE) {
        return Err("the payment has an input whose sequence its fee bump would not keep".into());
    }
    Ok(())
}

/// Builds a payment from SHRINCS coins with BDK.
///
/// `candidates` pairs every spendable coin with the size its signature would have, as answered by
/// the signer. BDK's own coin selection picks from them (it needs each coin's weight to do so),
/// and `TxBuilder` builds the transaction with change going to `change`.
///
/// Two `bdk_wallet` limits show here: the wallet cannot own these coins, so they go in through
/// the experimental `add_foreign_utxo`; and `TxBuilder` does not choose among foreign coins, so
/// selection is a separate call.
///
/// Called by itself, it refuses the same fee rates and amounts as [`crate::pay`]
/// ([`check_fee_rate`], [`check_amount`]).
pub fn build_payment(
    host: &mut Wallet,
    candidates: &[(Coin, usize)],
    pay_to: ScriptBuf,
    amount: Amount,
    change: &Lock,
    fee_rate: FeeRate,
) -> Result<(Psbt, Vec<(Coin, usize)>), String> {
    check_fee_rate(fee_rate)?;
    check_amount(amount)?;
    let weighted = |(coin, signature_bytes): &(Coin, usize)| WeightedUtxo {
        satisfaction_weight: coin.lock.satisfaction_weight(*signature_bytes),
        utxo: Utxo::Foreign { outpoint: coin.outpoint, sequence: REPLACEABLE, psbt_input: Box::new(psbt_input(coin)) },
    };

    // Coin selection wants the payment plus the fee for everything that is not an input.
    let outputs = vec![TxOut { value: amount, script_pubkey: pay_to.clone() }];
    let no_inputs =
        Transaction { version: Version::TWO, lock_time: absolute::LockTime::ZERO, input: vec![], output: outputs };
    let target = amount + fee_rate.fee_wu(no_inputs.weight()).ok_or("fee overflow")?;
    let picked = LargestFirstCoinSelection
        .coin_select(
            vec![],
            candidates.iter().map(weighted).collect(),
            fee_rate,
            target,
            &change.script_pubkey,
            &mut rand::thread_rng(),
        )
        .map_err(|e| e.to_string())?;
    let picked: Vec<(Coin, usize)> = picked
        .selected
        .iter()
        .map(|utxo| candidates.iter().find(|(coin, _)| coin.outpoint == utxo.outpoint()).expect("a candidate").clone())
        .collect();

    // The same algorithm that picked, so both passes round the fee the same way.
    let mut builder = host.build_tx().coin_selection(LargestFirstCoinSelection);
    for (coin, signature_bytes) in &picked {
        let weight = coin.lock.satisfaction_weight(*signature_bytes);
        builder
            .add_foreign_utxo_with_sequence(coin.outpoint, psbt_input(coin), weight, REPLACEABLE)
            .map_err(|e| e.to_string())?;
    }
    // Inputs and outputs stay in the order given, so the demo prints the same thing every run.
    builder
        .manually_selected_only()
        .ordering(TxOrdering::Untouched)
        .add_recipient(pay_to, amount)
        .drain_to(change.script_pubkey.clone())
        .fee_rate(fee_rate);
    Ok((builder.finish().map_err(|e| e.to_string())?, picked))
}

/// Tells BDK about a payment made with coins it does not own, which it must know before it can
/// replace that payment: what each input spent, then the payment itself. Telling it twice changes
/// nothing. (`Wallet::apply_unconfirmed_txs` would not do: it drops a payment that touches none of
/// the wallet's own scripts.)
///
/// BDK ranks conflicting payments by when it saw them. There is no mempool here, so the fee stands
/// in for that time: a replacement pays more, so BDK ranks it above the payment it replaces.
///
/// BDK keeps what it is shown, so it is shown nothing unless `tx` is a valid spend of `prevouts`
/// ([`check_spend`]). The signatures cover the previous outputs, so the fee is the one the signer
/// signed for.
pub fn show_payment(host: &mut Wallet, tx: &Transaction, prevouts: &[TxOut]) -> Result<(), String> {
    let fee = check_spend(tx, prevouts)?;
    let mut update = Update::default();
    for (txin, prevout) in tx.input.iter().zip(prevouts) {
        // `bdk_chain` expects a coin's output never to change. Shown another, a debug build panics and a
        // release build swaps it in.
        if host.tx_graph().get_txout(txin.previous_output).is_some_and(|shown| shown != prevout) {
            return Err(format!("BDK was shown another output for {}", txin.previous_output));
        }
        update.tx_update.txouts.insert(txin.previous_output, prevout.clone());
    }
    update.tx_update.txs.push(Arc::new(tx.clone()));
    update.tx_update.seen_ats.insert((tx.compute_txid(), fee.to_sat()));
    host.apply_update(update).expect("an update without chain data always applies");
    Ok(())
}

/// Rebuilds `tx` at a higher fee rate with BDK's `build_fee_bump`. BDK must have been shown the
/// payment ([`show_payment`]), and is told again which output is change: it cannot know.
///
/// Left alone (`resized` empty), BDK sets the fee for the signatures it is replacing and returns
/// the inputs without their leaf scripts. `resized` pairs each coin, in the order `tx` spends
/// them, with the size its NEXT signature will have, as answered by the signer. Each coin is then
/// handed to BDK once more with that weight and its leaf script, replacing what BDK worked out.
///
/// Limit: only the same coins. A coin in `resized` that `tx` does not spend, that is listed twice,
/// or whose output is not the one BDK was shown, is refused, and `manually_selected_only` keeps BDK
/// from adding one of the host wallet's own coins, which the signer cannot sign for. If the coins
/// no longer cover the fee, this fails before anything is signed.
///
/// Called by itself, it refuses the same fee rates as [`crate::bump`] ([`check_fee_rate`]) and the
/// same payments ([`check_replaceable`]), before BDK is asked.
///
/// `bdk_wallet` holds a fee bump to a rate at least 1 sat/vB above what `tx` paid. A node asks
/// something else ([`check_replacement`]), and BDK's replacement can miss it. One smaller than `tx`
/// can pay less than `tx` did, and at the lowest rate BDK takes, rounding can leave one short. So
/// the fee is checked as well. Asking again at a higher rate helps where the coins cover it.
pub fn build_fee_bump(
    host: &mut Wallet,
    tx: &Transaction,
    resized: &[(Coin, usize)],
    change: &Lock,
    fee_rate: FeeRate,
) -> Result<Psbt, String> {
    check_fee_rate(fee_rate)?;
    check_replaceable(tx)?;
    let of_payment = |coin: &Coin| {
        let spent_by_tx = tx.input.iter().any(|txin| txin.previous_output == coin.outpoint);
        spent_by_tx && host.tx_graph().get_txout(coin.outpoint) == Some(&coin.txout)
    };
    let stray = resized.iter().find(|(coin, _)| !of_payment(coin)).map(|(coin, _)| coin.outpoint);
    // BDK would set the fee for the last size it is told for a coin, and the signer is told the first.
    let mut listed = BTreeSet::new();
    let twice = resized.iter().find(|(coin, _)| !listed.insert(coin.outpoint)).map(|(coin, _)| coin.outpoint);
    let payments = tx.output.iter().filter(|txout| txout.script_pubkey != change.script_pubkey);
    let payments = payments.map(|txout| (txout.script_pubkey.clone(), txout.value)).collect();
    // BDK answers first, so that a payment it was never shown is refused in BDK's own words.
    let mut builder = host.build_fee_bump(tx.compute_txid()).map_err(|e| e.to_string())?;
    if let Some(outpoint) = stray {
        return Err(format!("{outpoint} is not a coin of the payment as BDK was shown it"));
    }
    if let Some(outpoint) = twice {
        return Err(format!("{outpoint} is listed twice"));
    }
    for (coin, signature_bytes) in resized {
        let weight = coin.lock.satisfaction_weight(*signature_bytes);
        builder
            .add_foreign_utxo_with_sequence(coin.outpoint, psbt_input(coin), weight, REPLACEABLE)
            .map_err(|e| e.to_string())?;
    }
    builder
        .manually_selected_only()
        .ordering(TxOrdering::Untouched)
        .set_recipients(payments)
        .drain_to(change.script_pubkey.clone())
        // BDK would set the lock time again, from the chain tip it knows now.
        .nlocktime(tx.lock_time)
        .fee_rate(fee_rate);
    let replacement = builder.finish().map_err(|e| e.to_string())?;
    let paid = host.calculate_fee(tx).map_err(|e| e.to_string())?;
    check_replacement(&replacement, tx, resized, paid)?;
    Ok(replacement)
}

/// A node takes a replacement only if its fee is no less than `tx` paid, with the replacement's
/// own size paid for on top (BIP-125 rules 3 and 4). The rate for that size is the node's to set.
/// Here it is 1 sat/vB, which is what `bdk_tx` asks, and was Bitcoin Core's default before it went
/// to 0.1. Both fee bumps ask this before anything is signed.
///
/// The demo also asks for a higher fee per virtual byte than `tx` paid. A replacement larger than
/// `tx`, as one with stateful signatures is, can pay for its size and still not pay a higher rate.
/// Bitcoin Core asked the same up to v30. Since v31 it compares the mempool's feerate diagram
/// ([replacement policy]).
///
/// The replacement must have `tx`'s version and lock time too. Both fee bumps tell their builder
/// to keep what it would set again.
///
/// For the size, a coin in `resized` counts at the size of its next signature. A coin left out of
/// it counts with the witness it has in `tx`, the one BDK sets the fee for.
///
/// [replacement policy]: https://github.com/bitcoin/bitcoin/blob/v31.0/doc/policy/mempool-replacements.md
pub fn check_replacement(
    replacement: &Psbt,
    tx: &Transaction,
    resized: &[(Coin, usize)],
    paid: Amount,
) -> Result<(), String> {
    if replacement.unsigned_tx.version != tx.version {
        return Err("the replacement would not keep the payment's version".into());
    }
    if replacement.unsigned_tx.lock_time != tx.lock_time {
        return Err("the replacement would not keep the payment's lock time".into());
    }
    // Two bytes say that there are witnesses, and each witness starts with a count of its items.
    let mut weight = replacement.unsigned_tx.weight() + Weight::from_wu(2);
    for txin in &replacement.unsigned_tx.input {
        let coin = |(coin, _): &&(Coin, usize)| coin.outpoint == txin.previous_output;
        let witness = match resized.iter().find(coin) {
            Some((coin, signature_bytes)) => coin.lock.satisfaction_weight(*signature_bytes) + Weight::from_wu(1),
            None => {
                let old = tx.input.iter().find(|old| old.previous_output == txin.previous_output);
                let old = old.ok_or_else(|| format!("{} is not a coin of the payment", txin.previous_output))?;
                Weight::from_wu(old.witness.size() as u64)
            }
        };
        weight += witness;
    }
    let for_its_size = FeeRate::BROADCAST_MIN.fee_vb(weight.to_vbytes_ceil()).ok_or("fee overflow")?;
    let fee = replacement.fee().map_err(|e| e.to_string())?;
    if fee.checked_sub(paid).is_none_or(|more| more < for_its_size) {
        return Err("the replacement would not pay for its own size on top of what the payment paid".into());
    }
    // Fee by vbytes, for each of the two, compared without dividing.
    let rate_by = |fee: Amount, vbytes: u64| u128::from(fee.to_sat()) * u128::from(vbytes);
    if rate_by(fee, tx.vsize() as u64) <= rate_by(paid, weight.to_vbytes_ceil()) {
        return Err("the replacement would not pay a higher fee rate than the payment".into());
    }
    Ok(())
}

/// Inputs signal that the payment may be replaced with a higher fee (BIP-125).
pub(crate) const REPLACEABLE: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;

pub(crate) fn psbt_input(coin: &Coin) -> psbt::Input {
    let mut input = psbt::Input { witness_utxo: Some(coin.txout.clone()), ..Default::default() };
    input.tap_scripts.insert(coin.lock.control_block.clone(), (coin.lock.leaf_script.clone(), leaf_version()));
    input
}

/// The 32 bytes a SHRINCS signature covers for one input: the BIP-341/342 script-path signature
/// hash with the `0xC2` leaf, default sighash only. That the hash is unchanged is an assumption:
/// the draft says `0xC2` is BIP-342 except where it says otherwise, and its "Single Signature
/// Pattern" and "Execution" sections are empty. CHECKSIGMUX does change it. There the hash's
/// `key_version` byte is the key's flag, and the rust-bitcoin call below always writes zero.
pub fn hash_to_sign(
    tx: &Transaction,
    input: usize,
    prevouts: &[TxOut],
    leaf_hash: TapLeafHash,
) -> Result<[u8; 32], String> {
    SighashCache::new(tx)
        .taproot_script_spend_signature_hash(input, &Prevouts::All(prevouts), leaf_hash, TapSighashType::Default)
        .map(|hash| hash.to_byte_array())
        .map_err(|e| e.to_string())
}

/// What a node checks before it runs a script, as far as a transaction and its previous outputs
/// show. These are the checks of Bitcoin Core's `CheckTransaction` and the amounts of its
/// `CheckTxInputs`: an input and an output, no more than a megabyte without its witnesses, no coin
/// spent twice and none that is the null outpoint, neither side worth more than 21 million
/// bitcoin, and no more paid out than comes in. Returns the fee.
///
/// Whether the coins exist, and whether a lock time has passed, only a chain can tell. The weight
/// with witnesses is not checked either.
pub fn check_transaction(tx: &Transaction, prevouts: &[TxOut]) -> Result<Amount, String> {
    if tx.input.is_empty() || tx.output.is_empty() {
        return Err("a transaction needs an input and an output".into());
    }
    if prevouts.len() != tx.input.len() {
        return Err("one previous output per input is needed".into());
    }
    // The limit is on the transaction without its witnesses, at four weight units a byte.
    if Weight::from_non_witness_data_size(tx.base_size() as u64) > Weight::MAX_BLOCK {
        return Err("the transaction is over a megabyte without its witnesses".into());
    }
    let mut seen = BTreeSet::new();
    for (index, txin) in tx.input.iter().enumerate() {
        if !seen.insert(txin.previous_output) {
            return Err(format!("input {index} spends a coin that an earlier input spends"));
        }
        // The null outpoint is what a coinbase names, and it is no coin.
        if txin.previous_output.is_null() {
            return Err(format!("input {index} spends no coin"));
        }
    }
    // A sum that overflows is above the limit as well.
    let within = |total: Option<Amount>| total.filter(|total| *total <= Amount::MAX_MONEY);
    let spent = within(prevouts.iter().map(|prevout| prevout.value).checked_sum());
    let sent = within(tx.output.iter().map(|txout| txout.value).checked_sum());
    let spent = spent.ok_or("the previous outputs are worth more than 21 million bitcoin")?;
    let sent = sent.ok_or("the outputs are worth more than 21 million bitcoin")?;
    spent.checked_sub(sent).ok_or_else(|| "the outputs exceed the inputs".into())
}

/// Checks a finished spend the way a node following the drafts would. First the transaction as a
/// whole ([`check_transaction`]), then every input: the scriptSig is empty, the output commits to
/// the leaf, the leaf is `<0x01 || key> OP_CHECKSIG` under `0xC2`, and the SHRINCS signature is
/// valid for this transaction. Returns the fee.
///
/// No Bitcoin node knows these rules. This is the demo's own check.
pub fn check_spend(tx: &Transaction, prevouts: &[TxOut]) -> Result<Amount, String> {
    let fee = check_transaction(tx, prevouts)?;
    let secp = Secp256k1::new();
    for (index, prevout) in prevouts.iter().enumerate() {
        if !tx.input[index].script_sig.is_empty() {
            return Err("the scriptSig is not empty".into());
        }
        let witness: Vec<&[u8]> = tx.input[index].witness.iter().collect();
        let [signature, leaf_script, control_block] = witness[..] else {
            return Err("the witness must be: signature, leaf script, control block".into());
        };
        if !prevout.script_pubkey.is_p2tr() {
            return Err("not a P2TR output".into());
        }
        let output_key =
            XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..]).map_err(|e| e.to_string())?;
        let control_block = ControlBlock::decode(control_block).map_err(|e| e.to_string())?;
        if control_block.leaf_version != leaf_version() {
            return Err("the leaf version is not 0xC2".into());
        }
        let leaf_script = ScriptBuf::from_bytes(leaf_script.to_vec());
        if !control_block.verify_taproot_commitment(&secp, output_key, &leaf_script) {
            return Err("the output does not commit to this leaf".into());
        }
        let script = leaf_script.as_bytes();
        if script.len() != 51 || script[0] != 49 || script[1] != SHRINCS_FLAG || script[50] != OP_CHECKSIG.to_u8() {
            return Err("the leaf is not <0x01 || key> OP_CHECKSIG".into());
        }
        let hash = hash_to_sign(tx, index, prevouts, TapLeafHash::from_script(&leaf_script, leaf_version()))?;
        if !shrincs::shrincs_verify(&hash, signature, CONTEXT, &script[2..50]) {
            return Err(format!("the SHRINCS signature of input {index} is not valid for this transaction"));
        }
    }
    Ok(fee)
}
