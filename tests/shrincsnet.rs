//! `src/shrincsnet.rs` with no network: the lock, the hash, a spend through each of the two leaves,
//! every way the check refuses one, and the signer's half on a PSBT's bytes. Whether shrincsnet's
//! node agrees is what `cargo run --example shrincsnet` shows.
//!
//! A rule that holds for both leaves is tested on both ([`LEAVES`]), and a rule of the signer's on
//! the hybrid key as well ([`SIGNED_WITH`]). The tests at the end are of Hashcover's backup leaf.

use bdk_shrincs_walkthrough::shrincsnet::{
    build_payment, check_spend, hash_to_sign, sign_p521, sign_shrincs, spend_p521, spend_shrincs, Coin, Leaf, Lock,
    CONTEXT, HASHCOVER_CONTEXT, P521_SIGNATURE_BYTES, SHRINCS_KEY_TYPE,
};
use bdk_shrincs_walkthrough::signer::{Policy, Refused, Signer};
use bdk_shrincs_walkthrough::wallet;
use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use bdk_wallet::bitcoin::opcodes::all::OP_CHECKSIG;
use bdk_wallet::bitcoin::script::Builder;
use bdk_wallet::bitcoin::secp256k1::{schnorr, Message, Secp256k1};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bdk_wallet::bitcoin::taproot::{self, LeafVersion, TapLeafHash};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    absolute, psbt, Amount, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Weight, Witness, WitnessProgram, WitnessVersion, XOnlyPublicKey,
};
use bdk_wallet::{KeychainKind, TxOrdering, Wallet};

const EXTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
const INTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";
const COIN: Amount = Amount::from_sat(100_000);
const PAY: Amount = Amount::from_sat(60_000);

fn rate() -> FeeRate {
    FeeRate::from_sat_per_vb(5).unwrap()
}

/// The leaf a spend goes through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Through {
    P521,
    Shrincs,
}
use Through::{Shrincs, P521};

const LEAVES: [Through; 2] = [P521, Shrincs];

/// What signs a PSBT: the leaf, and whether the everyday leaf holds the hybrid key.
const SIGNED_WITH: [(Through, bool); 3] = [(P521, false), (P521, true), (Shrincs, false)];

impl Through {
    fn version(self) -> u8 {
        match self {
            P521 => 0xC4,
            Shrincs => 0xC2,
        }
    }

    /// What a signature in this leaf commits to by shrincsnet's rules: the hash type and `key_version`.
    fn rules(self) -> (TapSighashType, u8) {
        match self {
            P521 => (TapSighashType::Default, 0),
            Shrincs => (TapSighashType::All, SHRINCS_KEY_TYPE),
        }
    }

    fn other(self) -> Through {
        match self {
            P521 => Shrincs,
            Shrincs => P521,
        }
    }

    fn not_valid(self) -> String {
        let scheme = if self == P521 { "P-521" } else { "SHRINCS" };
        format!("the {scheme} signature of input 0 is not valid for this transaction")
    }
}

/// The BIP-341 tagged hash, worked out here and not by rust-bitcoin's taproot code.
fn tagged(tag: &str, data: &[u8]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
    sha256::Hash::hash(&[&tag[..], &tag, data].concat()).to_byte_array()
}

/// The hash of a leaf whose script is shorter than 253 bytes.
fn leaf_hash(version: u8, script: &ScriptBuf) -> [u8; 32] {
    tagged("TapLeaf", &[&[version, script.len() as u8][..], script.as_bytes()].concat())
}

fn branch_hash(a: [u8; 32], b: [u8; 32]) -> [u8; 32] {
    let (low, high) = if a <= b { (a, b) } else { (b, a) };
    tagged("TapBranch", &[low, high].concat())
}

fn p2mr(root: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::new_witness_program(&WitnessProgram::new(WitnessVersion::V2, root).unwrap())
}

/// A P2MR output for a tree of `script` twice under `version`, and the control block to spend it.
fn tree_of_two(version: u8, script: &ScriptBuf) -> (ScriptBuf, Vec<u8>) {
    let leaf = leaf_hash(version, script);
    (p2mr(&branch_hash(leaf, leaf)), [&[version | 1][..], &leaf].concat())
}

/// An ordinary BDK wallet, a signer for shrincsnet, a coin on its first pair of keys and a lock for
/// change on its second.
struct World {
    host: Wallet,
    signer: Signer,
    coin: Coin,
    change: Lock,
}

fn new_lock(signer: &mut Signer) -> Lock {
    Lock::for_keys(&signer.new_p521_key(), &signer.new_key())
}

fn world_with(signer: Signer) -> World {
    let host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    let mut signer = signer;
    let lock = new_lock(&mut signer);
    let change = new_lock(&mut signer);
    let outpoint = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 };
    let coin = Coin { outpoint, txout: TxOut { value: COIN, script_pubkey: lock.script_pubkey.clone() }, lock };
    World { host, signer, coin, change }
}

fn world() -> World {
    world_with(Signer::new([0x42; 32], Policy::Stateful).with_context(CONTEXT))
}

/// [`world`], with a P-521 + secp256k1 key in the coin's everyday leaf if `hybrid`.
fn world_of(hybrid: bool) -> World {
    let mut world = world();
    if hybrid {
        let secp_key = world.signer.new_secp256k1_key();
        let lock = Lock::for_hybrid_keys(&world.coin.lock.p521_key, secp_key, &world.coin.lock.shrincs_key);
        world.coin.txout.script_pubkey = lock.script_pubkey.clone();
        world.coin.lock = lock;
    }
    world
}

impl World {
    fn pay_to(&self) -> ScriptBuf {
        self.host.peek_address(KeychainKind::External, 0).script_pubkey()
    }

    fn leaf(&self, through: Through) -> &Leaf {
        match through {
            P521 => &self.coin.lock.p521_leaf,
            Shrincs => &self.coin.lock.shrincs_leaf,
        }
    }

    fn spend_at(
        &mut self,
        through: Through,
        amount: Amount,
        fee_rate: FeeRate,
    ) -> Result<(Transaction, Amount), String> {
        let pay_to = self.pay_to();
        match through {
            P521 => spend_p521(&mut self.host, &self.signer, &self.coin, pay_to, amount, &self.change, fee_rate),
            Shrincs => {
                spend_shrincs(&mut self.host, &mut self.signer, &self.coin, pay_to, amount, &self.change, fee_rate)
            }
        }
    }

    fn spend(&mut self, through: Through) -> Result<(Transaction, Amount), String> {
        self.spend_at(through, PAY, rate())
    }

    fn prevouts(&self) -> Vec<TxOut> {
        vec![self.coin.txout.clone()]
    }

    /// The wallet's half: BDK's PSBT for a spend through `through`, and the signature size the fee
    /// was set for (only the SHRINCS leaf has one to ask for).
    fn request(&mut self, through: Through) -> (Psbt, usize) {
        let lock = self.coin.lock.clone();
        let (size, weight) = match through {
            P521 => (0, lock.p521_satisfaction_weight()),
            Shrincs => {
                let size = self.signer.next_signature_size(&lock.shrincs_key).unwrap();
                (size, lock.shrincs_satisfaction_weight(size))
            }
        };
        let pay_to = self.pay_to();
        (build_payment(&mut self.host, &self.coin, weight, pay_to, PAY, &self.change, rate()).unwrap(), size)
    }

    /// Puts the coin in a transaction that pays it, as its second output, and returns that
    /// transaction.
    fn fund(&mut self) -> Transaction {
        let other = TxOut { value: COIN, script_pubkey: self.change.script_pubkey.clone() };
        let funding = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: self.coin.outpoint, ..Default::default() }],
            output: vec![other, self.coin.txout.clone()],
        };
        self.coin = Coin::paid_by(&funding, &self.coin.lock).unwrap();
        assert_eq!(self.coin.outpoint.vout, 1);
        funding
    }

    /// [`World::request`], with BDK handed the coin's whole previous transaction and not its
    /// previous output. That is what `bdk_wallet` asks for when `only_witness_utxo` is not set.
    fn request_from(&mut self, through: Through, funding: &Transaction) -> (Psbt, usize) {
        let lock = self.coin.lock.clone();
        let (size, weight) = match through {
            P521 => (0, lock.p521_satisfaction_weight()),
            Shrincs => {
                let size = self.signer.next_signature_size(&lock.shrincs_key).unwrap();
                (size, lock.shrincs_satisfaction_weight(size))
            }
        };
        let pay_to = self.pay_to();
        let input = psbt::Input { non_witness_utxo: Some(funding.clone()), ..Default::default() };
        let mut builder = self.host.build_tx();
        builder
            .add_foreign_utxo_with_sequence(self.coin.outpoint, input, weight, Sequence::ENABLE_RBF_NO_LOCKTIME)
            .unwrap();
        builder
            .manually_selected_only()
            .ordering(TxOrdering::Untouched)
            .add_recipient(pay_to, PAY)
            .drain_to(self.change.script_pubkey.clone())
            .fee_rate(rate());
        (builder.finish().unwrap(), size)
    }

    /// The signer's half: its answer to a PSBT's bytes.
    fn sign(
        &mut self,
        through: Through,
        psbt: &[u8],
        lock: &Lock,
        size: usize,
    ) -> Result<(Transaction, Amount), String> {
        match through {
            P521 => sign_p521(&self.signer, psbt, lock),
            Shrincs => sign_shrincs(&mut self.signer, psbt, lock, size),
        }
    }

    fn keys_left(&self) -> u128 {
        self.signer.one_time_keys_left(&self.coin.lock.shrincs_key)
    }

    /// The spend put together step by step, so that a test can have one thing wrong and the rest
    /// right: the coin as the test left it, and a signature over a hash with `hash_type` and
    /// `key_version` in it. The hash type byte follows the signature unless it is the default, or
    /// always in the SHRINCS leaf.
    fn by_hand(&mut self, through: Through, hash_type: TapSighashType, key_version: u8) -> Transaction {
        let lock = self.coin.lock.clone();
        let (size, weight) = match through {
            P521 => (P521_SIGNATURE_BYTES, lock.p521_satisfaction_weight()),
            Shrincs => {
                let size = self.signer.next_signature_size(&lock.shrincs_key).unwrap();
                (size, lock.shrincs_satisfaction_weight(size))
            }
        };
        let pay_to = self.pay_to();
        let psbt = build_payment(&mut self.host, &self.coin, weight, pay_to, PAY, &self.change, rate()).unwrap();
        let mut tx = psbt.unsigned_tx;
        let leaf = self.leaf(through).clone();
        let leaf_hash = TapLeafHash::from_byte_array(leaf_hash(through.version(), &leaf.script));
        let hash = hash_to_sign(&tx, 0, &self.prevouts(), leaf_hash, hash_type, key_version).unwrap();
        let mut signature = match through {
            P521 => self.signer.sign_p521(&lock.p521_key, hash).unwrap().to_vec(),
            Shrincs => self.signer.sign(&lock.shrincs_key, hash, size).unwrap(),
        };
        if through == Shrincs || hash_type != TapSighashType::Default {
            signature.push(hash_type as u8);
        }
        tx.input[0].witness = Witness::from_slice(&[signature, leaf.script.to_bytes(), leaf.control_block.to_vec()]);
        tx
    }

    /// [`World::by_hand`] by shrincsnet's rules for the leaf.
    fn by_the_rules(&mut self, through: Through) -> Transaction {
        let (hash_type, key_version) = through.rules();
        self.by_hand(through, hash_type, key_version)
    }
}

/// `tx` with the witness of its first input changed.
fn with_witness(tx: &Transaction, change: impl FnOnce(&mut Vec<Vec<u8>>)) -> Transaction {
    let mut items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    change(&mut items);
    let mut tx = tx.clone();
    tx.input[0].witness = Witness::from_slice(&items);
    tx
}

fn witness(tx: &Transaction) -> Vec<Vec<u8>> {
    tx.input[0].witness.iter().map(<[u8]>::to_vec).collect()
}

/// The fee is the rate's for the transaction as it ended up, or a sat or two more: at 5 sat/vB
/// `bdk_wallet` sets 925 sats for the 739 weight units of the P-521 spend, where the rate asks 924.
fn pays_the_rate(tx: &Transaction, fee: Amount) {
    let asked = rate().fee_wu(tx.weight()).unwrap();
    assert!(asked <= fee && fee <= asked + Amount::from_sat(2), "{fee} for {asked}");
}

fn refuses(tx: &Transaction, prevouts: &[TxOut], expected: &str, name: &str) {
    assert_eq!(check_spend(tx, prevouts), Err(expected.to_string()), "{name}");
}

#[test]
fn the_lock_is_a_p2mr_output_of_a_p521_leaf_and_a_shrincs_leaf() {
    let world = world();
    let lock = &world.coin.lock;

    // The everyday leaf: a push of the 66-byte key, then OP_CHECKSIG.
    let p521_script = Builder::new().push_slice(lock.p521_key).push_opcode(OP_CHECKSIG).into_script();
    assert_eq!(lock.p521_leaf.script, p521_script);
    assert_eq!((p521_script.len(), p521_script.as_bytes()[0]), (68, 66));

    // The backup leaf is the script `cargo run` locks to.
    let shrincs_script = Builder::new()
        .push_slice::<[u8; 49]>([&[SHRINCS_KEY_TYPE][..], &lock.shrincs_key].concat().try_into().unwrap())
        .push_opcode(OP_CHECKSIG)
        .into_script();
    assert_eq!(lock.shrincs_leaf.script, shrincs_script);
    assert_eq!(lock.shrincs_leaf.script, wallet::Lock::for_key(&lock.shrincs_key).leaf_script);

    // OP_2, then a push of the 32-byte root of the two leaves, each under its own version.
    let (p521, shrincs) = (leaf_hash(0xC4, &p521_script), leaf_hash(0xC2, &shrincs_script));
    assert_eq!(lock.script_pubkey, p2mr(&branch_hash(p521, shrincs)));
    assert_eq!(lock.script_pubkey.as_bytes()[..2], [0x52, 0x20]);
    assert_eq!(lock.script_pubkey.len(), 34);
    assert!(lock.address().to_string().starts_with("tb1z"), "{}", lock.address());

    // Each control block: the leaf's version with its lowest bit set, then the other leaf.
    assert_eq!((lock.p521_leaf.version, lock.shrincs_leaf.version), (0xC4, 0xC2));
    assert_eq!(lock.p521_leaf.control_block.to_vec(), [&[0xC5][..], &shrincs].concat());
    assert_eq!(lock.shrincs_leaf.control_block.to_vec(), [&[0xC3][..], &p521].concat());

    // Nothing of the P2TR output `cargo run` makes for the same key, and another lock for other keys.
    assert_ne!(lock.script_pubkey, wallet::Lock::for_key(&lock.shrincs_key).script_pubkey);
    assert_ne!(lock.script_pubkey, world.change.script_pubkey);
    assert_ne!(lock.p521_key, world.change.p521_key);
}

#[test]
fn the_hash_is_rust_bitcoins_with_the_key_version_set() {
    for through in LEAVES {
        let mut world = world();
        let (tx, _) = world.spend(through).unwrap();
        let prevouts = world.prevouts();
        let version = LeafVersion::from_consensus(through.version()).unwrap();
        let leaf = TapLeafHash::from_script(&world.leaf(through).script, version);
        assert_eq!(leaf.to_byte_array(), leaf_hash(through.version(), &world.leaf(through).script));

        for hash_type in [TapSighashType::Default, TapSighashType::All] {
            let by_rust_bitcoin = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(0, &Prevouts::All(&prevouts), leaf, hash_type)
                .unwrap()
                .to_byte_array();
            assert_eq!(hash_to_sign(&tx, 0, &prevouts, leaf, hash_type, 0).unwrap(), by_rust_bitcoin);

            let flagged = hash_to_sign(&tx, 0, &prevouts, leaf, hash_type, SHRINCS_KEY_TYPE).unwrap();
            assert_ne!(flagged, by_rust_bitcoin);
            assert_ne!(flagged, hash_to_sign(&tx, 0, &prevouts, leaf, hash_type, 0x03).unwrap());
        }
    }
}

/// The P-521 leaf needs nothing set by hand in the hash: its signature is one of the hash
/// rust-bitcoin writes for a leaf of version `0xC4`.
#[test]
fn the_p521_signature_is_of_rust_bitcoins_own_hash() {
    let mut world = world();
    let (tx, _) = world.spend(P521).unwrap();
    let leaf = TapLeafHash::from_script(&world.coin.lock.p521_leaf.script, LeafVersion::from_consensus(0xC4).unwrap());
    let hash = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&world.prevouts()), leaf, TapSighashType::Default)
        .unwrap();
    assert!(p521_schnorr::verify(&world.coin.lock.p521_key, hash.as_byte_array(), &witness(&tx)[0]));
}

#[test]
fn a_spend_through_each_leaf_passes_the_check_and_pays_the_rate() {
    // P-521: the signature. SHRINCS: a first stateful signature and its hash type byte. Then the
    // leaf script and the control block.
    for (through, sizes) in [(P521, [132, 68, 33]), (Shrincs, [548 + 1, 51, 33])] {
        let mut world = world();
        let left = world.keys_left();
        let (tx, fee) = world.spend(through).unwrap();
        assert_eq!(check_spend(&tx, &world.prevouts()), Ok(fee), "{through:?}");
        // Only the SHRINCS leaf uses up a one-time key.
        assert_eq!(left - world.keys_left(), if through == Shrincs { 1 } else { 0 }, "{through:?}");
        assert_eq!(witness(&tx).iter().map(Vec::len).collect::<Vec<_>>(), sizes, "{through:?}");
        assert_eq!(witness(&tx)[2][0], through.version() | 1);

        assert_eq!(tx.output[0], TxOut { value: PAY, script_pubkey: world.pay_to() });
        assert_eq!(tx.output[1].script_pubkey, world.change.script_pubkey);
        assert_eq!(tx.output.len(), 2);

        pays_the_rate(&tx, fee);
        assert_eq!(world.by_the_rules(through).input[0].witness.len(), 3);
    }
    assert_eq!(witness(&world().spend(Shrincs).unwrap().0)[0].last(), Some(&0x01));
}

/// BDK counted exactly the witness the spend has, whichever leaf and whichever SHRINCS signature.
/// At 4 sat/vB a weight unit costs one sat, so the fee in sats is the weight BDK set it for.
#[test]
fn bdk_sets_the_fee_for_the_weight_the_spend_has() {
    let a_sat_a_weight_unit = FeeRate::from_sat_per_vb(4).unwrap();
    for (through, restored, weight) in
        [(P521, false, 739), (P521, true, 739), (Shrincs, false, 1141), (Shrincs, true, 6370)]
    {
        let mut world = world();
        if restored {
            world.signer.restore_from_seed();
        }
        let (tx, fee) = world.spend_at(through, PAY, a_sat_a_weight_unit).unwrap();
        assert_eq!(tx.weight().to_wu(), weight, "{through:?}");
        assert_eq!(fee.to_sat(), weight, "{through:?}");
    }
}

#[test]
fn a_60k_payment_with_hybrid_change() {
    let rate = FeeRate::from_sat_per_vb(4).unwrap();
    for (through, restored, expected) in [(P521, false, 836), (Shrincs, false, 1141), (Shrincs, true, 6370)] {
        let mut w = world_of(true);
        w.change = Lock::for_hybrid_keys(&w.change.p521_key, w.signer.new_secp256k1_key(), &w.change.shrincs_key);
        if restored {
            w.signer.restore_from_seed();
        }
        let (tx, fee) = w.spend_at(through, PAY, rate).unwrap();
        assert_eq!(fee.to_sat(), expected);
        assert_eq!(check_spend(&tx, &w.prevouts()), Ok(fee));
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].value, PAY);
        assert_eq!(tx.output[1].script_pubkey, w.change.script_pubkey);
    }
}

#[test]
fn a_60k_payment_with_only_5k_available_for_fees() {
    let rate = FeeRate::from_sat_per_vb(4).unwrap();
    for (through, restored, expected) in
        [(P521, false, Some(739)), (P521, true, Some(739)), (Shrincs, false, Some(1141)), (Shrincs, true, None)]
    {
        let mut w = world_with(Signer::new([0x65; 32], Policy::Stateful).with_context(CONTEXT));
        w.coin.txout.value = Amount::from_sat(65_000);
        if restored {
            w.signer.restore_from_seed();
        }
        let attempt = w.spend_at(through, PAY, rate);
        if let Some(expected) = expected {
            let (tx, fee) = attempt.unwrap();
            assert_eq!(fee.to_sat(), expected);
            assert_eq!(check_spend(&tx, &w.prevouts()), Ok(fee));
            assert_eq!(tx.output[0].value, PAY);
            assert_eq!(tx.output[1].value.to_sat(), 5000 - expected);
        } else {
            let error = attempt.unwrap_err();
            assert!(error.contains("Insufficient funds"), "{error}");
        }
    }
}

/// The weight BDK is given for the P-521 leaf is a number the wallet knows before any signer is
/// there, and it is the weight of the witness the spend ends up with. The SHRINCS leaf's depends on
/// a size only the signer has.
#[test]
fn the_p521_weight_needs_no_signer() {
    let mut world = world();
    let lock = world.coin.lock.clone();
    let witness_weight = |tx: &Transaction| {
        let mut bare = tx.clone();
        bare.input[0].witness = Witness::new();
        // Less the two bytes of marker and flag, and the count of witness items.
        tx.weight() - bare.weight() - Weight::from_wu(3)
    };

    assert_eq!(lock.p521_satisfaction_weight(), Weight::from_wu(133 + 69 + 34));
    let (tx, _) = world.spend(P521).unwrap();
    assert_eq!(witness_weight(&tx), lock.p521_satisfaction_weight());

    // The same lock on a wallet with no signer at all: it is a function of the lock alone.
    assert_eq!(Lock::for_keys(&lock.p521_key, &lock.shrincs_key).p521_satisfaction_weight().to_wu(), 236);

    let size = world.signer.next_signature_size(&lock.shrincs_key).unwrap();
    let (tx, _) = world.spend(Shrincs).unwrap();
    assert_eq!(witness_weight(&tx), lock.shrincs_satisfaction_weight(size));
    assert_ne!(lock.shrincs_satisfaction_weight(size), lock.shrincs_satisfaction_weight(size + 1));
}

/// A signer restored from its seed signs statelessly: the backup spend grows to 5778 bytes, and the
/// everyday spend stays what it was.
#[test]
fn a_restored_signer_changes_the_shrincs_spend_only() {
    for (through, size) in [(P521, 132), (Shrincs, 5777 + 1)] {
        let mut world = world();
        world.signer.restore_from_seed();
        let (tx, fee) = world.spend(through).unwrap();
        assert_eq!(check_spend(&tx, &world.prevouts()), Ok(fee), "{through:?}");
        assert_eq!(witness(&tx)[0].len(), size, "{through:?}");
        pays_the_rate(&tx, fee);
    }
}

/// What the example does: the change of a spend through one leaf is spent through the other.
#[test]
fn the_change_of_one_spend_is_the_coin_of_the_next() {
    for first in LEAVES {
        let mut world = world();
        let (tx, fee) = world.spend(first).unwrap();
        let change = Coin::paid_by(&tx, &world.change).expect("a change output");
        assert_eq!(change.outpoint, OutPoint { txid: tx.compute_txid(), vout: 1 });
        assert_eq!(change.txout.value, COIN - PAY - fee);
        assert!(Coin::paid_by(&tx, &world.coin.lock).is_none());

        world.coin = change;
        world.change = new_lock(&mut world.signer);
        let (next, next_fee) = world.spend_at(first.other(), Amount::from_sat(20_000), rate()).unwrap();
        assert_eq!(check_spend(&next, &world.prevouts()), Ok(next_fee), "{first:?} first");
        assert_eq!(next.input[0].previous_output.txid, tx.compute_txid());
        // The first spend's check does not take the second coin's amount and script for its own.
        assert!(check_spend(&next, &[TxOut { value: COIN, ..world.coin.txout.clone() }]).is_err());
    }
}

/// One thing wrong at a time, and the rest of the spend right. Every row is tried on both leaves.
#[test]
fn the_check_refuses_a_spend_with_one_thing_wrong() {
    for through in LEAVES {
        let mut world = world();
        let tx = world.by_the_rules(through);
        let prevouts = world.prevouts();
        assert!(check_spend(&tx, &prevouts).is_ok());
        let not_valid = through.not_valid();
        let (not_valid, control_byte) = (not_valid.as_str(), through.version() | 1);
        let commit = "the output does not commit to this leaf";
        let control_block = "the control block is not one byte and a Merkle branch";

        let mut scriptsig = tx.clone();
        scriptsig.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        let mut paid_elsewhere = tx.clone();
        paid_elsewhere.output[0].value -= Amount::from_sat(1);
        let p2tr = wallet::Lock::for_key(&world.coin.lock.shrincs_key).script_pubkey;
        let p2tr = vec![TxOut { script_pubkey: p2tr, ..prevouts[0].clone() }];
        let mut worth_more = prevouts.clone();
        worth_more[0].value += Amount::from_sat(1);

        let cases: Vec<(&str, Transaction, Vec<TxOut>, &str)> = vec![
            ("a signature with one bit changed", with_witness(&tx, |w| w[0][100] ^= 1), prevouts.clone(), not_valid),
            ("its first bit changed", with_witness(&tx, |w| w[0][0] ^= 0x80), prevouts.clone(), not_valid),
            ("an output changed after signing", paid_elsewhere, prevouts.clone(), not_valid),
            ("a coin worth one sat more", tx.clone(), worth_more, not_valid),
            // Hashcover's leaf version, with this leaf's script, which the output does not commit to.
            ("leaf version 0xC0", with_witness(&tx, |w| w[2][0] = 0xC1), prevouts.clone(), commit),
            (
                "leaf version 0xC6",
                with_witness(&tx, |w| w[2][0] = 0xC7),
                prevouts.clone(),
                "the leaf version is not 0xC0, 0xC2 or 0xC4",
            ),
            (
                "the version's lowest bit not set",
                with_witness(&tx, |w| w[2][0] &= 0xFE),
                prevouts.clone(),
                "the leaf version is not 0xC0, 0xC2 or 0xC4",
            ),
            // The script and the branch are right, under the other leaf's version.
            (
                "the other leaf's version",
                with_witness(&tx, |w| w[2][0] = through.other().version() | 1),
                prevouts.clone(),
                commit,
            ),
            ("another leaf beside it", with_witness(&tx, |w| w[2][1] ^= 1), prevouts.clone(), commit),
            ("another leaf script", with_witness(&tx, |w| w[1][10] ^= 1), prevouts.clone(), commit),
            ("a control block cut short", with_witness(&tx, |w| w[2].truncate(20)), prevouts.clone(), control_block),
            ("no control block", with_witness(&tx, |w| w[2].clear()), prevouts.clone(), control_block),
            (
                "a Merkle branch of 129 levels",
                with_witness(&tx, |w| w[2] = [&[control_byte][..], &[0; 32 * 129]].concat()),
                prevouts.clone(),
                control_block,
            ),
            (
                "a witness of two items",
                with_witness(&tx, |w| {
                    w.remove(0);
                }),
                prevouts.clone(),
                "the witness must be: signature, leaf script, control block",
            ),
            (
                "a witness of four items",
                with_witness(&tx, |w| w.insert(0, vec![])),
                prevouts.clone(),
                "the witness must be: signature, leaf script, control block",
            ),
            ("a scriptSig", scriptsig, prevouts.clone(), "the scriptSig is not empty"),
            ("a P2TR output", tx.clone(), p2tr, "not a P2MR output"),
        ];
        for (name, tx, prevouts, expected) in cases {
            refuses(&tx, &prevouts, expected, &format!("{through:?}: {name}"));
        }
    }
}

/// The size and the last byte of the signature, which the two leaves read differently.
#[test]
fn the_check_refuses_a_signature_of_the_wrong_shape() {
    let mut world = world();
    let prevouts = world.prevouts();
    let p521 = world.by_the_rules(P521);
    let shrincs = world.by_the_rules(Shrincs);
    let (p521_signature, shrincs_signature) = (witness(&p521)[0].clone(), witness(&shrincs)[0].clone());
    let (p521_not_valid, shrincs_not_valid) = (P521.not_valid(), Shrincs.not_valid());
    let ends = "the signature does not end in the SIGHASH_ALL byte";
    let size = "the P-521 signature is not 132 bytes";
    let pop = |w: &mut Vec<Vec<u8>>| {
        w[0].pop();
    };

    let cases: Vec<(&str, Transaction, &str)> = vec![
        ("SHRINCS: no hash type byte", with_witness(&shrincs, pop), ends),
        ("SHRINCS: the default hash type", with_witness(&shrincs, |w| *w[0].last_mut().unwrap() = 0x00), ends),
        ("SHRINCS: another hash type", with_witness(&shrincs, |w| *w[0].last_mut().unwrap() = 0x03), ends),
        ("SHRINCS: an empty signature", with_witness(&shrincs, |w| w[0].clear()), "the signature is empty"),
        ("SHRINCS: the hash type byte twice", with_witness(&shrincs, |w| w[0].push(0x01)), &shrincs_not_valid),
        ("SHRINCS: the P-521 leaf's signature", with_witness(&shrincs, |w| w[0] = p521_signature.clone()), ends),
        (
            "SHRINCS: the P-521 leaf's signature and a hash type",
            with_witness(&shrincs, |w| w[0] = [&p521_signature[..], &[0x01]].concat()),
            &shrincs_not_valid,
        ),
        ("P-521: a byte short", with_witness(&p521, pop), size),
        ("P-521: a zero byte after it", with_witness(&p521, |w| w[0].push(0x00)), size),
        ("P-521: a hash type byte after it", with_witness(&p521, |w| w[0].push(0x01)), size),
        ("P-521: an empty signature", with_witness(&p521, |w| w[0].clear()), size),
        ("P-521: the SHRINCS leaf's signature", with_witness(&p521, |w| w[0] = shrincs_signature.clone()), size),
        (
            "P-521: the first 132 bytes of the SHRINCS leaf's signature",
            with_witness(&p521, |w| w[0] = shrincs_signature[..132].to_vec()),
            &p521_not_valid,
        ),
    ];
    for (name, tx, expected) in cases {
        refuses(&tx, &prevouts, expected, name);
    }
}

/// Their node lets anyone spend a tree of one leaf, without running its script. Everything else
/// about this spend is right: the output commits to the leaf, and the signature is valid.
#[test]
fn the_check_refuses_a_tree_of_one_leaf() {
    for through in LEAVES {
        let mut world = world();
        let leaf = leaf_hash(through.version(), &world.leaf(through).script);
        world.coin.txout.script_pubkey = p2mr(&leaf);
        let tx = with_witness(&world.by_the_rules(through), |w| w[2].truncate(1));
        let expected = "the tree has a single leaf, which anyone can spend: no script would run";
        refuses(&tx, &world.prevouts(), expected, &format!("{through:?}"));
    }
}

/// An output that is not `OP_2` and a push of 32 bytes, though those 32 bytes are the root and the
/// signature covers the output as it is.
#[test]
fn the_check_refuses_an_output_that_is_not_a_32_byte_v2_program() {
    let root = world().coin.lock.script_pubkey.as_bytes()[2..].to_vec();
    for through in LEAVES {
        for (name, start) in [
            ("witness version 1", [0x51, 0x20]),
            ("witness version 3", [0x53, 0x20]),
            ("a push of 31 bytes", [0x52, 0x1f]),
        ] {
            let mut world = world();
            world.coin.txout.script_pubkey = ScriptBuf::from_bytes([&start[..], &root].concat());
            let tx = world.by_the_rules(through);
            refuses(&tx, &world.prevouts(), "not a P2MR output", &format!("{through:?}: {name}"));
        }
    }
}

/// A tree of two leaves that commits to another script than the one key and `OP_CHECKSIG`.
#[test]
fn the_check_refuses_another_script() {
    let checksig = OP_CHECKSIG.to_u8();
    let p521_key = world().coin.lock.p521_key;
    let shrincs_leaf = "the leaf is not <0x01 || key> OP_CHECKSIG";
    let p521_leaf = "the leaf is not <P-521 key> OP_CHECKSIG";
    let cases: Vec<(Through, &str, Vec<u8>, &str)> = vec![
        (Shrincs, "a BIP-340 key's flag", [&[49, 0x02][..], &[7; 48], &[checksig]].concat(), shrincs_leaf),
        (Shrincs, "no OP_CHECKSIG", [&[49, SHRINCS_KEY_TYPE][..], &[7; 48], &[0x51]].concat(), shrincs_leaf),
        (Shrincs, "a key one byte short", [&[48, SHRINCS_KEY_TYPE][..], &[7; 47], &[checksig]].concat(), shrincs_leaf),
        (
            Shrincs,
            "something after it",
            [&[49, SHRINCS_KEY_TYPE][..], &[7; 48], &[checksig, 0x51]].concat(),
            shrincs_leaf,
        ),
        // The same length and the same bytes after the first, which now pushes OP_CHECKSIG too.
        (Shrincs, "a push of 50 bytes", [&[50, SHRINCS_KEY_TYPE][..], &[7; 48], &[checksig]].concat(), shrincs_leaf),
        (Shrincs, "a P-521 key's script", [&[66][..], &p521_key, &[checksig]].concat(), shrincs_leaf),
        (P521, "no OP_CHECKSIG", [&[66][..], &p521_key, &[0x51]].concat(), p521_leaf),
        (P521, "a key one byte short", [&[65][..], &p521_key[1..], &[checksig]].concat(), p521_leaf),
        (P521, "a key one byte long", [&[67, 0][..], &p521_key, &[checksig]].concat(), p521_leaf),
        (P521, "something after it", [&[66][..], &p521_key, &[checksig, 0x51]].concat(), p521_leaf),
        (P521, "a push of 67 bytes", [&[67][..], &p521_key, &[checksig]].concat(), p521_leaf),
        (P521, "a 66-byte key behind OP_PUSHDATA1", [&[0x4c, 66][..], &p521_key, &[checksig]].concat(), p521_leaf),
        (P521, "a SHRINCS key's script", [&[49, SHRINCS_KEY_TYPE][..], &[7; 48], &[checksig]].concat(), p521_leaf),
    ];
    for (through, name, script, expected) in cases {
        let mut world = world();
        let tx = world.by_the_rules(through);
        let script = ScriptBuf::from_bytes(script);
        let (script_pubkey, control_block) = tree_of_two(through.version(), &script);
        let tx = with_witness(&tx, |w| {
            w[1] = script.to_bytes();
            w[2] = control_block;
        });
        let prevouts = vec![TxOut { value: COIN, script_pubkey }];
        refuses(&tx, &prevouts, expected, &format!("{through:?}: {name}"));
    }
}

/// What is in the signed hash: the hash type and `key_version`. Either one the other leaf's way,
/// and the signature is not valid.
#[test]
fn the_check_refuses_a_signature_over_the_other_leafs_hash() {
    for through in LEAVES {
        let (hash_type, key_version) = through.rules();
        let (other_hash_type, other_key_version) = through.other().rules();

        // For the SHRINCS leaf this is `cargo run`'s hash: all rust-bitcoin writes is a zero.
        let mut one = world();
        let tx = one.by_hand(through, hash_type, other_key_version);
        refuses(&tx, &one.prevouts(), &through.not_valid(), &format!("{through:?}: key_version"));

        let mut world = world();
        let tx = world.by_hand(through, other_hash_type, key_version);
        let tx = with_witness(&tx, |w| {
            // The hash type byte as the leaf wants it, so that only the hash differs.
            w[0].pop();
            if through == Shrincs {
                w[0].push(hash_type as u8);
            }
        });
        refuses(&tx, &world.prevouts(), &through.not_valid(), &format!("{through:?}: hash type"));
    }
}

/// Their rules take a P-521 signature of 133 bytes too, one over another hash type with that byte
/// after it. This check has one hash type for each leaf and says no.
#[test]
fn the_check_takes_one_hash_type_for_the_p521_leaf() {
    let mut world = world();
    let tx = world.by_hand(P521, TapSighashType::All, 0);
    assert_eq!(witness(&tx)[0].len(), 133);
    refuses(&tx, &world.prevouts(), "the P-521 signature is not 132 bytes", "SIGHASH_ALL");
}

/// The SHRINCS context is in the signature itself. Under `cargo run`'s, the signature is not valid here.
#[test]
fn the_check_refuses_a_shrincs_signature_under_cargo_runs_context() {
    let not_valid = Err(Shrincs.not_valid());
    assert!(CONTEXT.is_empty());
    let mut other_context = world_with(Signer::new([0x42; 32], Policy::Stateful));
    let tx = other_context.by_the_rules(Shrincs);
    assert_eq!(check_spend(&tx, &other_context.prevouts()), not_valid);
    // `spend_shrincs` checks what it made, so it does not hand that out.
    let mut other_context = world_with(Signer::new([0x42; 32], Policy::Stateful));
    let left = other_context.keys_left();
    assert_eq!(other_context.spend(Shrincs).map(drop), Err("wrong SHRINCS context for this leaf".into()));
    assert_eq!(other_context.keys_left(), left);
    // A P-521 signature has no context: the same signer's everyday spend is fine.
    assert!(other_context.spend(P521).is_ok());
}

/// The two sets of rules do not overlap: neither check takes the other's spend.
#[test]
fn cargo_runs_check_and_this_one_refuse_each_others_spend() {
    for through in LEAVES {
        let mut world = world();
        let (tx, _) = world.spend(through).unwrap();
        assert_eq!(wallet::check_spend(&tx, &world.prevouts()), Err("not a P2TR output".into()));

        // The same witness against the P2TR output `cargo run` makes for the SHRINCS key.
        let p2tr = wallet::Lock::for_key(&world.coin.lock.shrincs_key);
        let prevouts = vec![TxOut { value: COIN, script_pubkey: p2tr.script_pubkey }];
        refuses(&tx, &prevouts, "not a P2MR output", &format!("{through:?}"));
    }
}

/// The signer's P-521 half: a key it made, any number of times, and no other.
#[test]
fn the_signer_signs_p521_with_the_keys_it_made() {
    let mut signer = Signer::new([0x42; 32], Policy::Stateful);
    let (first, second) = (signer.new_p521_key(), signer.new_p521_key());
    assert_ne!(first, second);
    assert_eq!(Signer::new([0x42; 32], Policy::StatelessOnly).new_p521_key(), first);
    assert_ne!(Signer::new([0x43; 32], Policy::Stateful).new_p521_key(), first);

    let hash = [9; 32];
    let signature = signer.sign_p521(&first, hash).unwrap();
    assert!(p521_schnorr::verify(&first, &hash, &signature));
    assert!(!p521_schnorr::verify(&second, &hash, &signature));
    assert_eq!(signer.sign_p521(&first, hash).unwrap(), signature);
    assert_ne!(signer.sign_p521(&first, [8; 32]).unwrap(), signature);
    assert_ne!(signer.sign_p521(&second, hash).unwrap(), signature);
    assert_eq!(signer.sign_p521(&[7; 66], hash), Err(Refused::UnknownKey));

    // A coin on a P-521 key the signer does not hold: BDK builds, and the signer says no.
    let mut on_a_strangers_key = world();
    on_a_strangers_key.coin.lock = Lock::for_keys(
        &Signer::new([1; 32], Policy::Stateful).new_p521_key(),
        &on_a_strangers_key.coin.lock.shrincs_key,
    );
    on_a_strangers_key.coin.txout.script_pubkey = on_a_strangers_key.coin.lock.script_pubkey.clone();
    assert_eq!(on_a_strangers_key.spend(P521).map(drop), Err("signer refused: UnknownKey".into()));
    assert!(on_a_strangers_key.spend(Shrincs).is_ok());
}

/// BDK budgets for both signatures, and P-521 signs the hash and the secp256k1 signature together.
#[test]
fn the_hybrid_leaf_needs_both_signatures_in_sequence() {
    let mut world = world_of(true);
    let lock = world.coin.lock.clone();
    let secp_key = lock.secp256k1_key.unwrap();

    let (tx, fee) = world.spend(P521).unwrap();
    let items = witness(&tx);
    let [signature, script, control] = items.as_slice() else { panic!("expected a script-path witness") };
    assert_eq!(script, &[&[0x4c, 98][..], &lock.p521_key, &secp_key.serialize(), &[0xac]].concat());
    assert_eq!(control[0], 0xc5);
    assert_eq!(signature.len(), 196);
    assert_eq!(lock.p521_satisfaction_weight().to_wu(), tx.input[0].witness.size() as u64 - 1);
    pays_the_rate(&tx, fee);

    let prevouts = world.prevouts();
    let leaf = TapLeafHash::from_byte_array(leaf_hash(0xc4, &lock.p521_leaf.script));
    let hash = hash_to_sign(&tx, 0, &prevouts, leaf, TapSighashType::Default, 0x06).unwrap();
    let (first, second) = signature.split_at(64);
    Secp256k1::verification_only()
        .verify_schnorr(&schnorr::Signature::from_slice(first).unwrap(), &Message::from_digest(hash), &secp_key)
        .unwrap();
    assert!(p521_schnorr::verify(&lock.p521_key, &[hash.as_slice(), first].concat(), second));
    assert!(!p521_schnorr::verify(&lock.p521_key, &hash, second));

    for (offset, scheme) in [(0, "secp256k1"), (64, "P-521")] {
        let broken = with_witness(&tx, |w| w[0][offset] ^= 1);
        assert_eq!(
            check_spend(&broken, &prevouts),
            Err(format!("the {scheme} signature of input 0 is not valid for this transaction"))
        );
    }
    let missing_second = with_witness(&tx, |w| w[0].truncate(64));
    assert_eq!(check_spend(&missing_second, &prevouts), Err("the hybrid signature is not 196 bytes".into()));
    assert!(world.spend(Shrincs).is_ok());
}

/// The spend is two halves, and the PSBT that goes from one to the other has no custom field: the
/// signer's answer to BDK's bytes is the transaction the whole spend gives. For the SHRINCS leaf the
/// wallet also names the signature size it set the fee for.
#[test]
fn the_signer_signs_a_psbt_from_its_bytes() {
    for (through, hybrid) in SIGNED_WITH {
        let whole = world_of(hybrid).spend(through).unwrap();

        let mut world = world_of(hybrid);
        let (psbt, size) = world.request(through);
        // All BDK wrote about the coin is its previous output. No leaf, no key, no made-up field.
        let input = &psbt.inputs[0];
        assert_eq!(input.witness_utxo, Some(world.coin.txout.clone()));
        assert!(input.non_witness_utxo.is_none() && input.tap_scripts.is_empty() && input.proprietary.is_empty());
        let bytes = psbt.serialize();
        let (lock, left) = (world.coin.lock.clone(), world.keys_left());

        let signed = world.sign(through, &bytes, &lock, size);
        assert_eq!(signed, Ok(whole.clone()), "{through:?} {hybrid}");
        assert_eq!(check_spend(&whole.0, &world.prevouts()), Ok(whole.1));
        assert_eq!(left - world.keys_left(), u128::from(through == Shrincs));

        // The same bytes again get the same answer, and no second one-time key is used up.
        assert_eq!(world.sign(through, &bytes, &lock, size), Ok(whole.clone()), "{through:?} {hybrid}");
        // So does a PSBT that names the hash type the leaf signs with.
        let mut named = psbt.clone();
        named.inputs[0].sighash_type = Some(through.rules().0.into());
        assert_eq!(world.sign(through, &named.serialize(), &lock, size), Ok(whole), "{through:?} {hybrid}");
        assert_eq!(left - world.keys_left(), u128::from(through == Shrincs));
    }
}

/// One thing wrong with the PSBT, and what the signer answers. Nothing is signed for any of them.
#[test]
fn the_signer_refuses_a_psbt_with_one_thing_wrong() {
    type Wrong = (fn(&mut Psbt, &World, Through), fn(Through) -> String);
    let wrong: [Wrong; 9] = [
        (|psbt, _, _| psbt.inputs[0].witness_utxo = None, |_| "the input has no previous output".into()),
        (
            |psbt, _, _| psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&[[0u8; 132]])),
            |_| "the input is signed already".into(),
        ),
        (
            |psbt, _, _| psbt.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51])),
            |_| "the input is signed already".into(),
        ),
        (
            |psbt, world, _| {
                psbt.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = world.change.script_pubkey.clone()
            },
            |_| "the input is not locked to these keys".into(),
        ),
        (
            |psbt, _, _| {
                let outpoint = OutPoint { txid: Txid::from_byte_array([8; 32]), vout: 0 };
                psbt.unsigned_tx.input.push(TxIn { previous_output: outpoint, ..Default::default() });
                psbt.inputs.push(psbt.inputs[0].clone());
            },
            |_| "the PSBT must spend one coin".into(),
        ),
        (
            |psbt, _, _| {
                psbt.unsigned_tx.input.clear();
                psbt.inputs.clear();
            },
            |_| "the PSBT must spend one coin".into(),
        ),
        (
            // The hash type the other leaf signs with.
            |psbt, _, through| psbt.inputs[0].sighash_type = Some(through.other().rules().0.into()),
            |through| {
                let (asked, signs) = (through.other().rules().0, through.rules().0);
                format!("the input asks for sighash type {asked}, not {signs}")
            },
        ),
        (
            |psbt, _, _| psbt.inputs[0].witness_utxo.as_mut().unwrap().value = PAY,
            |_| "the outputs exceed the inputs".into(),
        ),
        (
            |psbt, _, _| {
                psbt.unsigned_tx.output.clear();
                psbt.outputs.clear();
            },
            |_| "a transaction needs an input and an output".into(),
        ),
    ];
    for (through, hybrid) in SIGNED_WITH {
        let mut world = world_of(hybrid);
        let (psbt, size) = world.request(through);
        let (lock, left) = (world.coin.lock.clone(), world.keys_left());
        for (index, (change, error)) in wrong.iter().enumerate() {
            let mut psbt = psbt.clone();
            change(&mut psbt, &world, through);
            let answer = world.sign(through, &psbt.serialize(), &lock, size);
            assert_eq!(answer, Err(error(through)), "{through:?} {hybrid} {index}");
        }
        assert_eq!(world.keys_left(), left);
        assert!(world.sign(through, &psbt.serialize(), &lock, size).is_ok());
    }
}

/// What is wrong is not in the PSBT: the bytes are no PSBT, the lock is another coin's, the signer
/// does not hold the keys, or the SHRINCS signature would not be the size the fee was set for.
#[test]
fn the_signer_refuses_what_it_was_not_asked_to_sign_for() {
    for (through, hybrid) in SIGNED_WITH {
        let mut world = world_of(hybrid);
        let (psbt, size) = world.request(through);
        let bytes = psbt.serialize();
        let (lock, change, left) = (world.coin.lock.clone(), world.change.clone(), world.keys_left());

        for not_a_psbt in [&b""[..], b"not a PSBT", &bytes[..bytes.len() - 1]] {
            assert!(world.sign(through, not_a_psbt, &lock, size).is_err(), "{through:?} {hybrid}");
        }
        // One PSBT, and nothing after it.
        for more in [vec![0], bytes.clone()] {
            let followed = world.sign(through, &[bytes.clone(), more].concat(), &lock, size);
            assert_eq!(followed, Err("bytes follow the PSBT".into()), "{through:?} {hybrid}");
        }
        let other_lock = world.sign(through, &bytes, &change, size);
        assert_eq!(other_lock, Err("the input is not locked to these keys".into()), "{through:?} {hybrid}");

        // A signer made from another seed holds none of the keys.
        let mut stranger = world_with(Signer::new([0x43; 32], Policy::Stateful).with_context(CONTEXT));
        let unknown = stranger.sign(through, &bytes, &lock, size);
        assert_eq!(unknown, Err("signer refused: UnknownKey".into()), "{through:?} {hybrid}");

        // A lock's fields are public. One that its keys do not make is not signed for, whichever
        // field is off: a stale control block would only be found out after the signature.
        let stale: [fn(&mut Lock, &Lock); 8] = [
            |lock, _| lock.shrincs_leaf.control_block[1] ^= 1,
            |lock, _| lock.p521_leaf.control_block[32] ^= 1,
            |lock, other| lock.p521_leaf.script = other.p521_leaf.script.clone(),
            |lock, other| lock.shrincs_leaf.script = other.shrincs_leaf.script.clone(),
            |lock, _| lock.shrincs_leaf.version = 0xC4,
            |lock, other| lock.p521_key = other.p521_key,
            |lock, other| lock.shrincs_key = other.shrincs_key,
            |lock, _| {
                let key = Signer::new([0x44; 32], Policy::Stateful).new_secp256k1_key();
                lock.secp256k1_key = lock.secp256k1_key.xor(Some(key));
            },
        ];
        for (index, change_one) in stale.iter().enumerate() {
            let mut stale = lock.clone();
            change_one(&mut stale, &change);
            let answer = world.sign(through, &bytes, &stale, size);
            assert_eq!(answer, Err("the lock is not the one its keys make".into()), "{through:?} {hybrid} {index}");
        }

        if through == Shrincs {
            for other_size in [size - 1, size + 1, 5777] {
                let answer = world.sign(through, &bytes, &lock, other_size);
                assert_eq!(answer, Err(format!("signer refused: SizeChanged {{ now: {size} }}")));
            }
        }
        assert_eq!(world.keys_left(), left);
        assert!(world.sign(through, &bytes, &lock, size).is_ok());
    }

    // The hybrid key is two keys, and the signer needs both: here the secp256k1 one is another signer's.
    let mut world = world();
    let secp_key = Signer::new([0x43; 32], Policy::Stateful).new_secp256k1_key();
    let lock = Lock::for_hybrid_keys(&world.coin.lock.p521_key, secp_key, &world.coin.lock.shrincs_key);
    world.coin.txout.script_pubkey = lock.script_pubkey.clone();
    world.coin.lock = lock.clone();
    let (psbt, _) = world.request(P521);
    assert_eq!(world.sign(P521, &psbt.serialize(), &lock, 0), Err("signer refused: UnknownKey".into()));
}

/// BDK is handed the coin's previous output, its whole previous transaction, or both, and writes
/// what it was handed. The signer takes all three and answers them the same.
#[test]
fn the_signer_takes_the_previous_transaction_for_the_previous_output() {
    for (through, hybrid) in SIGNED_WITH {
        let mut world = world_of(hybrid);
        let funding = world.fund();
        let lock = world.coin.lock.clone();
        let (output_only, size) = world.request(through);
        let (transaction_only, _) = world.request_from(through, &funding);
        assert_eq!(output_only.unsigned_tx, transaction_only.unsigned_tx);
        let input = &transaction_only.inputs[0];
        assert!(input.witness_utxo.is_none() && input.non_witness_utxo.as_ref() == Some(&funding));
        let mut both = transaction_only.clone();
        both.inputs[0].witness_utxo = Some(world.coin.txout.clone());

        // With the previous transaction there, the signer checks the rest against it. Each row is
        // the answer with the previous output there too, then without it. These come before
        // anything is signed: a hash signed once gets its signature back for free, so a check
        // that ran too late would not show in the count of one-time keys afterwards.
        let left = world.keys_left();
        let not_the_one = "the previous output is not the one in the previous transaction";
        let another = "the previous transaction is not the one the input spends";
        type Wrong = (fn(&mut Psbt), &'static str, Option<&'static str>);
        let wrong: [Wrong; 5] = [
            (|psbt| psbt.inputs[0].witness_utxo.as_mut().unwrap().value += Amount::from_sat(1), not_the_one, None),
            (|psbt| psbt.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = ScriptBuf::new(), not_the_one, None),
            (
                |psbt| {
                    psbt.inputs[0].non_witness_utxo.as_mut().unwrap().lock_time = absolute::LockTime::from_consensus(1)
                },
                another,
                Some(another),
            ),
            (
                |psbt| psbt.unsigned_tx.input[0].previous_output.vout = 2,
                "the previous transaction has no output 2",
                Some("the previous transaction has no output 2"),
            ),
            // Its first output is the same amount, to another lock.
            (
                |psbt| psbt.unsigned_tx.input[0].previous_output.vout = 0,
                not_the_one,
                Some("the input is not locked to these keys"),
            ),
        ];
        for (index, (change, with_output, without)) in wrong.iter().enumerate() {
            let mut psbt = both.clone();
            change(&mut psbt);
            let answer = world.sign(through, &psbt.serialize(), &lock, size);
            assert_eq!(answer, Err(with_output.to_string()), "{through:?} {hybrid} {index}");
            if let Some(without) = without {
                psbt.inputs[0].witness_utxo = None;
                let answer = world.sign(through, &psbt.serialize(), &lock, size);
                assert_eq!(answer, Err(without.to_string()), "{through:?} {hybrid} {index}");
            }
        }
        assert_eq!(world.keys_left(), left);

        let signed = world.sign(through, &output_only.serialize(), &lock, size).unwrap();
        assert_eq!(check_spend(&signed.0, &world.prevouts()), Ok(signed.1));
        for psbt in [&transaction_only, &both] {
            assert_eq!(world.sign(through, &psbt.serialize(), &lock, size), Ok(signed.clone()), "{through:?} {hybrid}");
        }
        // Three forms of one request, so one one-time key.
        assert_eq!(left - world.keys_left(), u128::from(through == Shrincs));
    }
}

/// With the previous output alone, the signer has the coin's amount from the PSBT and cannot tell a
/// wrong one. It signs, and the signature is for the amount it was told: checked against the coin
/// as it is, it is not valid. (With the previous transaction it refuses, as the test above shows.)
#[test]
fn a_psbt_that_lies_about_the_coin_gets_a_signature_for_the_lie() {
    for (through, hybrid) in SIGNED_WITH {
        let mut world = world_of(hybrid);
        let (mut psbt, size) = world.request(through);
        psbt.inputs[0].witness_utxo.as_mut().unwrap().value = COIN + Amount::from_sat(1);
        let lock = world.coin.lock.clone();
        let (tx, fee) = world.sign(through, &psbt.serialize(), &lock, size).unwrap();

        let told = [psbt.inputs[0].witness_utxo.clone().unwrap()];
        assert_eq!(check_spend(&tx, &told), Ok(fee), "{through:?} {hybrid}");
        // The hybrid key's secp256k1 signature comes first, so it is the one found out.
        let not_valid = if hybrid { through.not_valid().replace("P-521", "secp256k1") } else { through.not_valid() };
        assert_eq!(check_spend(&tx, &world.prevouts()), Err(not_valid), "{through:?} {hybrid}");
    }
}

/// What `bdk_wallet 3.2.1` answers for a P2MR coin handed in as `cargo run` hands in its P2TR ones,
/// with the previous output only. `build_payment` gets past it with `only_witness_utxo`.
#[test]
fn today_bdk_wants_the_previous_transaction_of_a_p2mr_coin() {
    let build = |script_pubkey: ScriptBuf| {
        let mut world = world();
        let pay_to = world.pay_to();
        let input = bdk_wallet::bitcoin::psbt::Input {
            witness_utxo: Some(TxOut { value: COIN, script_pubkey }),
            ..Default::default()
        };
        let weight = world.coin.lock.p521_satisfaction_weight();
        let mut builder = world.host.build_tx();
        builder.add_foreign_utxo(world.coin.outpoint, input, weight).unwrap();
        builder.manually_selected_only().add_recipient(pay_to, PAY).fee_rate(rate());
        builder.finish().map(drop).map_err(|e| e.to_string())
    };
    let lock = world().coin.lock;
    assert_eq!(
        build(lock.script_pubkey.clone()),
        Err(format!("Missing non_witness_utxo on foreign utxo {}", world().coin.outpoint))
    );
    assert_eq!(build(wallet::Lock::for_key(&lock.shrincs_key).script_pubkey), Ok(()));
}

/// What the released crates answer for the P-521 key and its signature, asked the way `cargo run`
/// asks for the SHRINCS ones in its steps 1 and 4: a descriptor with the key in a leaf, and the
/// PSBT taproot fields.
#[test]
fn today_a_p521_key_stops_where_a_shrincs_key_does() {
    let mut world = world();
    let (tx, _) = world.spend(P521).unwrap();
    let (key, signature) = (world.coin.lock.p521_key, witness(&tx)[0].clone());
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();

    let unspendable = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    let wallet = Wallet::create_single(format!("tr({unspendable},pk({hex}))")).network(Network::Signet);
    let answer = wallet.create_wallet_no_persist().map(drop).unwrap_err().to_string();
    assert!(answer.contains("Public keys must be 64/66/130 characters"), "{answer}");

    let key = XOnlyPublicKey::from_slice(&key).unwrap_err().to_string();
    assert_eq!(key, "malformed public key");
    let signature = taproot::Signature::from_slice(&signature).unwrap_err().to_string();
    assert_eq!(signature, "invalid taproot signature size: 132");
}

#[test]
fn the_fee_rate_and_the_amount_are_checked_first() {
    for through in LEAVES {
        let mut world = world();
        let left = world.keys_left();
        let zero = world.spend_at(through, PAY, FeeRate::ZERO);
        assert_eq!(zero.map(drop), Err("the fee rate is zero".into()), "{through:?}");
        let over = world.spend_at(through, Amount::MAX_MONEY + Amount::from_sat(1), rate());
        assert_eq!(over.map(drop), Err("the payment is worth more than 21 million bitcoin".into()), "{through:?}");
        // More than the coin holds: BDK refuses, and nothing was signed.
        assert!(world.spend_at(through, COIN, rate()).is_err(), "{through:?}");
        assert_eq!(world.keys_left(), left);
    }
}

/// Hashcover's backup beside the same P-521 leaf: a push of the bare 48-byte key, then
/// `OP_CHECKSHRINCS` (`0xD2`), in a leaf of version `0xC0`.
#[test]
fn the_hashcover_lock_keeps_the_p521_leaf_beside_a_checkshrincs_leaf() {
    let flagged = world().coin.lock;
    let lock = Lock::for_hashcover_keys(&flagged.p521_key, &flagged.shrincs_key);

    let script = ScriptBuf::from_bytes([&[48][..], &flagged.shrincs_key, &[0xD2]].concat());
    assert_eq!(lock.shrincs_leaf.script, script);
    assert_eq!(lock.p521_leaf.script, flagged.p521_leaf.script);
    let (p521, shrincs) = (leaf_hash(0xC4, &lock.p521_leaf.script), leaf_hash(0xC0, &script));
    assert_eq!(lock.script_pubkey, p2mr(&branch_hash(p521, shrincs)));
    assert_eq!((lock.p521_leaf.version, lock.shrincs_leaf.version), (0xC4, 0xC0));
    assert_eq!(lock.p521_leaf.control_block.to_vec(), [&[0xC5][..], &shrincs].concat());
    assert_eq!(lock.shrincs_leaf.control_block.to_vec(), [&[0xC1][..], &p521].concat());
    assert!(lock.address().to_string().starts_with("tb1z"), "{}", lock.address());
    assert_ne!(lock.script_pubkey, flagged.script_pubkey);

    // The everyday leaf weighs what it did. The backup is two bytes lighter: no flag byte on the
    // key, and no hash type byte after the signature.
    assert_eq!(lock.p521_satisfaction_weight(), flagged.p521_satisfaction_weight());
    assert_eq!(lock.shrincs_satisfaction_weight(548) + Weight::from_wu(2), flagged.shrincs_satisfaction_weight(548));
}

/// The same BDK calls build a spend through either SHRINCS leaf, for the size the signer says. At
/// 4 sat/vB a weight unit costs one sat, so the fee in sats is the signed spend's weight: for the
/// key's first signature, its second, which is bigger, and a stateless one after a restore.
#[test]
fn both_shrincs_leaves_pay_a_sat_a_weight_unit_at_4_sat_per_vb() {
    let a_sat_a_weight_unit = FeeRate::from_sat_per_vb(4).unwrap();
    // The witness items, then the weight, of each spend in turn.
    let flagged = [([549, 51, 33], 1141), ([565, 51, 33], 1157), ([5778, 51, 33], 6370)];
    let hashcover = [([548, 50, 33], 1139), ([564, 50, 33], 1155), ([5777, 50, 33], 6368)];
    for (is_hashcover, spends) in [(false, flagged), (true, hashcover)] {
        let context = if is_hashcover { HASHCOVER_CONTEXT } else { CONTEXT };
        let mut world = world_with(Signer::new([0x42; 32], Policy::Stateful).with_context(context));
        if is_hashcover {
            let lock = Lock::for_hashcover_keys(&world.coin.lock.p521_key, &world.coin.lock.shrincs_key);
            world.coin.txout.script_pubkey = lock.script_pubkey.clone();
            world.coin.lock = lock;
        }
        for (step, (sizes, weight)) in spends.into_iter().enumerate() {
            if step == 2 {
                world.signer.restore_from_seed();
            }
            let size = world.signer.next_signature_size(&world.coin.lock.shrincs_key).unwrap();
            let (tx, fee) = world.spend_at(Shrincs, PAY, a_sat_a_weight_unit).unwrap();
            let name = format!("Hashcover: {is_hashcover}, spend {step}");
            assert_eq!(witness(&tx)[0].len(), size + usize::from(!is_hashcover), "{name}");
            assert_eq!(witness(&tx).iter().map(Vec::len).collect::<Vec<_>>(), sizes, "{name}");
            assert_eq!(tx.weight().to_wu(), weight, "{name}");
            assert_eq!(fee.to_sat(), weight, "{name}");
            assert_eq!(check_spend(&tx, &world.prevouts()), Ok(fee), "{name}");
        }
    }
}

/// What Hashcover's signature commits to: the default hash type, `key_version` `0x03` and the
/// context `bitcoin/tapscript`. One of them otherwise, or the signature's shape or the leaf
/// otherwise, and the check refuses the spend.
#[test]
fn the_check_refuses_a_hashcover_spend_with_one_thing_wrong() {
    let mut world = world_with(Signer::new([0x42; 32], Policy::Stateful).with_context(HASHCOVER_CONTEXT));
    let key = world.coin.lock.shrincs_key;
    let lock = Lock::for_hashcover_keys(&world.coin.lock.p521_key, &key);
    // The same key's signature in its 0xC2 leaf, from a signer under that leaf's context.
    let flagged_signature = witness(&world_of(false).spend(Shrincs).unwrap().0)[0].clone();
    world.coin.txout.script_pubkey = lock.script_pubkey.clone();
    world.coin.lock = lock.clone();
    let (tx, fee) = world.spend(Shrincs).unwrap();
    let prevouts = world.prevouts();
    assert_eq!(check_spend(&tx, &prevouts), Ok(fee));
    assert_eq!(witness(&tx)[0][0], 0xFE, "a stateful signature, with no byte after it");

    let leaf = TapLeafHash::from_byte_array(leaf_hash(0xC0, &lock.shrincs_leaf.script));
    let mut signed_over = |hash_type: TapSighashType, key_version: u8| {
        let hash = hash_to_sign(&tx, 0, &prevouts, leaf, hash_type, key_version).unwrap();
        let size = world.signer.next_signature_size(&key).unwrap();
        world.signer.sign(&key, hash, size).unwrap()
    };
    let flag = signed_over(TapSighashType::Default, SHRINCS_KEY_TYPE);
    let zero = signed_over(TapSighashType::Default, 0);
    let all = signed_over(TapSighashType::All, 0x03);
    let not_valid = Shrincs.not_valid();
    let not_the_leaf = "the leaf is not <SHRINCS key> OP_CHECKSHRINCS";
    let commit = "the output does not commit to this leaf";

    let cases: Vec<(&str, Transaction, &str)> = vec![
        ("one bit changed", with_witness(&tx, |w| w[0][100] ^= 1), &not_valid),
        ("a hash type byte after it", with_witness(&tx, |w| w[0].push(0x01)), &not_valid),
        ("an empty signature", with_witness(&tx, |w| w[0].clear()), &not_valid),
        ("the 0xC2 leaf's signature", with_witness(&tx, |w| w[0] = flagged_signature.clone()), &not_valid),
        ("signed over the key's flag", with_witness(&tx, |w| w[0] = flag.clone()), &not_valid),
        ("signed over key_version 0", with_witness(&tx, |w| w[0] = zero.clone()), &not_valid),
        // Their node takes this one. The check takes the default hash type only.
        (
            "signed over SIGHASH_ALL, with its byte",
            with_witness(&tx, |w| w[0] = [&all[..], &[0x01]].concat()),
            &not_valid,
        ),
        ("the 0xC2 leaf's version", with_witness(&tx, |w| w[2][0] = 0xC3), commit),
    ];
    for (name, tx, expected) in cases {
        refuses(&tx, &prevouts, expected, name);
    }

    // The same signature in another tree whose leaf is not the bare key and OP_CHECKSHRINCS.
    let flagged_key = [&[49, SHRINCS_KEY_TYPE][..], &key, &[0xD2]].concat();
    let checksig = [&[48][..], &key, &[OP_CHECKSIG.to_u8()]].concat();
    for (name, script) in [("a flagged key", flagged_key), ("OP_CHECKSIG", checksig)] {
        let script = ScriptBuf::from_bytes(script);
        let (script_pubkey, control_block) = tree_of_two(0xC0, &script);
        let tx = with_witness(&tx, |w| {
            w[1] = script.to_bytes();
            w[2] = control_block;
        });
        refuses(&tx, &[TxOut { value: COIN, script_pubkey }], not_the_leaf, name);
    }

    // Refuse before signing. After correcting the context the same PSBT still fits the budget.
    let mut other_context = world_with(Signer::new([0x42; 32], Policy::Stateful).with_context(CONTEXT));
    other_context.coin.txout.script_pubkey = lock.script_pubkey.clone();
    other_context.coin.lock = lock;
    let (psbt, size) = other_context.request(Shrincs);
    let bytes = psbt.serialize();
    let lock = other_context.coin.lock.clone();
    let left = other_context.keys_left();
    let rejected = sign_shrincs(&mut other_context.signer, &bytes, &lock, size);
    assert_eq!(other_context.keys_left(), left);
    assert_eq!(rejected, Err("wrong SHRINCS context for this leaf".into()));
    other_context.signer = other_context.signer.with_context(HASHCOVER_CONTEXT);
    let signed = sign_shrincs(&mut other_context.signer, &bytes, &lock, size).unwrap();
    assert_eq!(check_spend(&signed.0, &other_context.prevouts()), Ok(signed.1));
    assert_eq!(sign_shrincs(&mut other_context.signer, &bytes, &lock, size).unwrap(), signed);
    assert_eq!(other_context.keys_left(), left - 1);
}

#[test]
fn a_key_keeps_its_context_when_the_default_changes() {
    let mut signer = Signer::new([0x42; 32], Policy::Stateful);
    let flagged = signer.new_key_with_context(CONTEXT);
    let hashcover = signer.new_key_with_context(HASHCOVER_CONTEXT);
    let hash = [7; 32];
    for (key, own, other) in [(flagged, CONTEXT, HASHCOVER_CONTEXT), (hashcover, HASHCOVER_CONTEXT, CONTEXT)] {
        signer = signer.with_context(other);
        let signature = signer.sign(&key, hash, 548).unwrap();
        assert!(shrincs::shrincs_verify(&hash, &signature, own, &key));
        assert!(!shrincs::shrincs_verify(&hash, &signature, other, &key));
        signer = signer.with_context(own);
        assert_eq!(signer.sign(&key, hash, 548).unwrap(), signature);
        assert_eq!(signer.one_time_keys_left(&key), 31);
    }
    signer.restore_from_seed();
    for (key, own) in [(flagged, CONTEXT), (hashcover, HASHCOVER_CONTEXT)] {
        let signature = signer.sign(&key, hash, 5777).unwrap();
        assert!(shrincs::shrincs_verify(&hash, &signature, own, &key));
    }
}

#[test]
fn an_oversized_context_costs_no_one_time_key() {
    let mut signer = Signer::new([0x42; 32], Policy::Stateful).with_context(&[1; 256]);
    let bound = signer.new_key_with_context(&[2; 256]);
    let default = signer.new_key();
    let limit = signer.new_key_with_context(&[3; 255]);
    let hash = [7; 32];
    for key in [bound, default] {
        assert_eq!(signer.would_sign(&key, &hash, 548), Err(Refused::ContextTooLong));
        assert_eq!(signer.sign(&key, hash, 548), Err(Refused::ContextTooLong));
        assert_eq!(signer.one_time_keys_left(&key), 32);
    }
    let signature = signer.sign(&limit, hash, 548).unwrap();
    assert!(shrincs::shrincs_verify(&hash, &signature, &[3; 255], &limit));
    assert_eq!(signer.one_time_keys_left(&limit), 31);
    signer = signer.with_context(CONTEXT);
    assert!(signer.sign(&default, hash, 548).is_ok());
    assert_eq!(signer.sign(&bound, hash, 548), Err(Refused::ContextTooLong));
    assert_eq!(signer.one_time_keys_left(&bound), 32);
    signer.restore_from_seed();
    assert_eq!(signer.sign(&bound, hash, 5777), Err(Refused::ContextTooLong));
}

/// The same hash under two contexts needs two signatures. Going back to either context
/// returns its own signature without using another one-time key.
#[test]
fn a_cached_signature_belongs_to_its_context() {
    let mut signer = Signer::new([0x42; 32], Policy::Stateful).with_context(CONTEXT);
    let key = signer.new_key();
    let hash = [7; 32];
    let first = signer.sign(&key, hash, 548).unwrap();
    signer = signer.with_context(HASHCOVER_CONTEXT);
    assert_eq!(signer.sign(&key, hash, 548), Err(Refused::SizeChanged { now: 564 }));
    let second = signer.sign(&key, hash, 564).unwrap();
    assert!(shrincs::shrincs_verify(&hash, &first, CONTEXT, &key));
    assert!(shrincs::shrincs_verify(&hash, &second, HASHCOVER_CONTEXT, &key));
    assert_eq!(signer.sign(&key, hash, 564).unwrap(), second);
    signer = signer.with_context(CONTEXT);
    assert_eq!(signer.sign(&key, hash, 548).unwrap(), first);
    assert_eq!(signer.one_time_keys_left(&key), 30);
}

/// Hashcover's leaf runs in a tree of one leaf, where a `0xC2` or `0xC4` leaf would let anyone
/// spend.
#[test]
fn the_check_takes_a_hashcover_tree_of_one_leaf() {
    let mut world = world_with(Signer::new([0x42; 32], Policy::Stateful).with_context(HASHCOVER_CONTEXT));
    let key = world.coin.lock.shrincs_key;
    let lock = Lock::for_hashcover_keys(&world.coin.lock.p521_key, &key);
    let only_leaf = leaf_hash(0xC0, &lock.shrincs_leaf.script);
    let prevouts = vec![TxOut { value: COIN, script_pubkey: p2mr(&only_leaf) }];
    let (pay_to, weight) = (world.pay_to(), lock.shrincs_satisfaction_weight(548));
    let tx =
        build_payment(&mut world.host, &world.coin, weight, pay_to, PAY, &world.change, rate()).unwrap().unsigned_tx;
    let hash = hash_to_sign(&tx, 0, &prevouts, TapLeafHash::from_byte_array(only_leaf), TapSighashType::Default, 0x03)
        .unwrap();
    let signature = world.signer.sign(&key, hash, 548).unwrap();
    let tx = with_witness(&tx, |w| *w = vec![signature, lock.shrincs_leaf.script.to_bytes(), vec![0xC1]]);
    assert!(check_spend(&tx, &prevouts).is_ok());
    refuses(&with_witness(&tx, |w| w[0][100] ^= 1), &prevouts, &Shrincs.not_valid(), "one bit changed");
}

/// The signer's half for Hashcover's leaf, on BDK's PSBT bytes: it signs for the size it said and
/// for a lock it would have built, with the default hash type, and refuses before it uses up a
/// one-time key otherwise.
#[test]
fn the_signer_signs_hashcovers_leaf_for_the_size_it_said() {
    let mut world = world_with(Signer::new([0x42; 32], Policy::Stateful).with_context(HASHCOVER_CONTEXT));
    let lock = Lock::for_hashcover_keys(&world.coin.lock.p521_key, &world.coin.lock.shrincs_key);
    world.coin.txout.script_pubkey = lock.script_pubkey.clone();
    world.coin.lock = lock.clone();
    let size = world.signer.next_signature_size(&lock.shrincs_key).unwrap();
    assert_eq!(size, 548);
    let weight = lock.shrincs_satisfaction_weight(size);
    let pay_to = world.pay_to();
    let psbt = build_payment(&mut world.host, &world.coin, weight, pay_to.clone(), PAY, &world.change, rate()).unwrap();
    let left = world.keys_left();

    let mut asks_all = psbt.clone();
    asks_all.inputs[0].sighash_type = Some(TapSighashType::All.into());
    let mut flagged_leaf = lock.clone();
    flagged_leaf.shrincs_leaf = Lock::for_keys(&lock.p521_key, &lock.shrincs_key).shrincs_leaf;
    let cases: Vec<(&str, Vec<u8>, &Lock, usize, String)> = vec![
        (
            "a PSBT that asks for SIGHASH_ALL",
            asks_all.serialize(),
            &lock,
            size,
            "the input asks for sighash type SIGHASH_ALL, not SIGHASH_DEFAULT".into(),
        ),
        (
            "the 0xC2 leaf in its place",
            psbt.serialize(),
            &flagged_leaf,
            size,
            "the lock is not the one its keys make".into(),
        ),
        (
            "a size the signer did not say",
            psbt.serialize(),
            &lock,
            size + 16,
            format!("signer refused: {:?}", Refused::SizeChanged { now: size }),
        ),
    ];
    for (name, bytes, lock, size, expected) in cases {
        assert_eq!(sign_shrincs(&mut world.signer, &bytes, lock, size).map(drop), Err(expected), "{name}");
    }
    assert_eq!(world.keys_left(), left);

    let (tx, fee) = sign_shrincs(&mut world.signer, &psbt.serialize(), &lock, size).unwrap();
    assert_eq!(check_spend(&tx, &world.prevouts()), Ok(fee));
    assert_eq!(witness(&tx)[0].len(), 548);
    assert_eq!(world.keys_left(), left - 1);

    // The key has signed once, so its next signature is bigger. A payment built for the old size
    // is refused, and nothing is used up.
    let next = world.signer.next_signature_size(&lock.shrincs_key).unwrap();
    assert!(next > size);
    let stale = build_payment(&mut world.host, &world.coin, weight, pay_to, PAY / 2, &world.change, rate()).unwrap();
    let refused = sign_shrincs(&mut world.signer, &stale.serialize(), &lock, size).map(drop);
    assert_eq!(refused, Err(format!("signer refused: {:?}", Refused::SizeChanged { now: next })));
    assert_eq!(world.keys_left(), left - 1);
}

/// The two tapscript leaves spend the same coin independently. Both proofs must reconstruct
/// the same output, and the everyday signature must also verify with rust-bitcoin's sighash.
#[test]
fn standalone_hashcover_uses_secp256k1_and_a_separate_shrincs_leaf() {
    use bdk_shrincs_walkthrough::shrincsnet::HashcoverLock;
    let mut host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    let pay = host.peek_address(KeychainKind::External, 0).script_pubkey();
    for (policy, size, backup_fee) in [(Policy::Stateful, 548, 1139), (Policy::StatelessOnly, 5777, 6368)] {
        let mut signer = Signer::new([43; 32], policy);
        let key = signer.new_secp256k1_key();
        let backup = signer.new_key_with_context(HASHCOVER_CONTEXT);
        let lock = HashcoverLock::for_keys(key, &backup);
        let change =
            HashcoverLock::for_keys(signer.new_secp256k1_key(), &signer.new_key_with_context(HASHCOVER_CONTEXT));
        let everyday_script = Builder::new().push_x_only_key(&key).push_opcode(OP_CHECKSIG).into_script();
        let backup_script = Builder::new()
            .push_slice(backup)
            .push_opcode(bdk_wallet::bitcoin::opcodes::all::OP_RETURN_210)
            .into_script();
        let hashes = [leaf_hash(0xc0, &everyday_script), leaf_hash(0xc0, &backup_script)];
        let output = p2mr(&branch_hash(hashes[0], hashes[1]));
        assert_eq!(lock.address().script_pubkey(), output);
        assert_eq!(lock.script_pubkey(), output.as_script());
        let prevouts = [TxOut { value: COIN, script_pubkey: output }];
        for (is_backup, weight, script, sibling, expected) in [
            (false, lock.secp256k1_satisfaction_weight(), &everyday_script, hashes[1], 637),
            (true, lock.shrincs_satisfaction_weight(size), &backup_script, hashes[0], backup_fee),
        ] {
            let mut builder = host.build_tx();
            let input = psbt::Input { witness_utxo: Some(prevouts[0].clone()), ..Default::default() };
            let point = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 };
            builder.add_foreign_utxo_with_sequence(point, input, weight, Sequence::ENABLE_RBF_NO_LOCKTIME).unwrap();
            builder
                .manually_selected_only()
                .only_witness_utxo()
                .ordering(TxOrdering::Untouched)
                .add_recipient(pay.clone(), PAY)
                .drain_to(change.script_pubkey().to_owned())
                .fee_rate(FeeRate::from_sat_per_vb(4).unwrap());
            let plan = builder.finish().unwrap();
            let request = plan.serialize();
            assert!(change.sign_secp256k1(&signer, &request).is_err());
            assert_eq!(signer.next_signature_size(&backup).unwrap(), size);
            let (mut tx, fee) = if is_backup {
                lock.sign_shrincs(&mut signer, &request, size).unwrap()
            } else {
                lock.sign_secp256k1(&signer, &request).unwrap()
            };
            assert_eq!(tx.compute_txid(), plan.unsigned_tx.compute_txid());
            assert_eq!(check_spend(&tx, &prevouts).unwrap(), fee);
            assert_eq!((fee.to_sat(), tx.weight().to_wu()), (expected, expected));
            let mut items = tx.input[0].witness.to_vec();
            assert_eq!(items[1], script.as_bytes());
            assert_eq!(items[2], [&[0xc1][..], &sibling].concat());
            if is_backup {
                assert_eq!(items[0].len(), size);
            } else {
                let hash = SighashCache::new(&tx)
                    .taproot_script_spend_signature_hash(
                        0,
                        &Prevouts::All(&prevouts),
                        script.tapscript_leaf_hash(),
                        TapSighashType::Default,
                    )
                    .unwrap();
                let sig = schnorr::Signature::from_slice(&items[0]).unwrap();
                Secp256k1::verification_only()
                    .verify_schnorr(&sig, &Message::from_digest(hash.to_byte_array()), &key)
                    .unwrap();
            }
            items[0][3] ^= 1;
            tx.input[0].witness = Witness::from_slice(&items);
            assert!(check_spend(&tx, &prevouts).is_err());
        }
    }
}
