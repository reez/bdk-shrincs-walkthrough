//! `src/shrincsnet.rs` with no network: the lock, the hash, the spend, and every way the check
//! refuses one. Whether shrincsnet's node agrees is what `cargo run --example shrincsnet` shows.

use bdk_shrincs_walkthrough::shrincsnet::{
    build_payment, check_spend, hash_to_sign, spend, Coin, Lock, CONTEXT, SHRINCS_KEY_TYPE,
};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_shrincs_walkthrough::wallet;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::opcodes::all::OP_CHECKSIG;
use bdk_wallet::bitcoin::script::Builder;
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bdk_wallet::bitcoin::{
    Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness, WitnessProgram, WitnessVersion,
};
use bdk_wallet::{KeychainKind, Wallet};

const EXTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
const INTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";
const COIN: Amount = Amount::from_sat(100_000);
const PAY: Amount = Amount::from_sat(60_000);

fn rate() -> FeeRate {
    FeeRate::from_sat_per_vb(5).unwrap()
}

fn leaf_version() -> LeafVersion {
    LeafVersion::from_consensus(0xC2).unwrap()
}

fn leaf_hash(leaf_script: &ScriptBuf) -> TapLeafHash {
    TapLeafHash::from_script(leaf_script, leaf_version())
}

/// A P2MR output for a tree of `leaf_script` twice, and the control block to spend it, worked out
/// here and not by the code under test.
fn tree_of_two(leaf_script: &ScriptBuf) -> (ScriptBuf, Vec<u8>) {
    let leaf = leaf_hash(leaf_script);
    let root = TapNodeHash::from_node_hashes(leaf.into(), leaf.into());
    let control_block = [&[0xC3][..], leaf.as_byte_array()].concat();
    (p2mr(root.as_byte_array()), control_block)
}

fn p2mr(root: &[u8; 32]) -> ScriptBuf {
    ScriptBuf::new_witness_program(&WitnessProgram::new(WitnessVersion::V2, root).unwrap())
}

/// An ordinary BDK wallet, a signer for shrincsnet, a coin on its first key and a lock for change
/// on its second.
struct World {
    host: Wallet,
    signer: Signer,
    coin: Coin,
    change: Lock,
}

fn world_with(signer: Signer) -> World {
    let host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    let mut signer = signer;
    let lock = Lock::for_key(&signer.new_key());
    let change = Lock::for_key(&signer.new_key());
    let outpoint = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 };
    let coin = Coin { outpoint, txout: TxOut { value: COIN, script_pubkey: lock.script_pubkey.clone() }, lock };
    World { host, signer, coin, change }
}

fn world() -> World {
    world_with(Signer::new([0x42; 32], Policy::Stateful).with_context(CONTEXT))
}

impl World {
    fn pay_to(&self) -> ScriptBuf {
        self.host.peek_address(KeychainKind::External, 0).script_pubkey()
    }

    fn spend(&mut self) -> Result<(Transaction, Amount), String> {
        let pay_to = self.pay_to();
        spend(&mut self.host, &mut self.signer, &self.coin, pay_to, PAY, &self.change, rate())
    }

    fn prevouts(&self) -> Vec<TxOut> {
        vec![self.coin.txout.clone()]
    }

    /// The spend put together step by step, so that a test can have one thing wrong and the rest
    /// right: the coin as the test left it, and a signature over a hash with `key_version` in it.
    fn spend_by_hand(&mut self, key_version: u8) -> Transaction {
        let size = self.signer.next_signature_size(&self.coin.lock.key).unwrap();
        let pay_to = self.pay_to();
        let psbt = build_payment(&mut self.host, &self.coin, size, pay_to, PAY, &self.change, rate()).unwrap();
        let mut tx = psbt.unsigned_tx;
        let leaf = leaf_hash(&self.coin.lock.leaf_script);
        let hash = hash_to_sign(&tx, 0, &self.prevouts(), leaf, key_version).unwrap();
        let mut signature = self.signer.sign(&self.coin.lock.key, hash, size).unwrap();
        signature.push(TapSighashType::All as u8);
        let lock = &self.coin.lock;
        tx.input[0].witness =
            Witness::from_slice(&[signature, lock.leaf_script.to_bytes(), lock.control_block.to_vec()]);
        tx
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

#[test]
fn the_lock_is_a_p2mr_output_of_two_leaves() {
    let world = world();
    let lock = &world.coin.lock;

    // The leaf script is the one `cargo run` locks to.
    assert_eq!(lock.leaf_script, wallet::Lock::for_key(&lock.key).leaf_script);
    let expected = Builder::new()
        .push_slice::<[u8; 49]>([&[SHRINCS_KEY_TYPE][..], &lock.key].concat().try_into().unwrap())
        .push_opcode(OP_CHECKSIG)
        .into_script();
    assert_eq!(lock.leaf_script, expected);

    // OP_2, then a push of the 32-byte root of a tree with that leaf twice.
    let (script_pubkey, control_block) = tree_of_two(&lock.leaf_script);
    assert_eq!(lock.script_pubkey, script_pubkey);
    assert_eq!(lock.script_pubkey.as_bytes()[..2], [0x52, 0x20]);
    assert_eq!(lock.script_pubkey.len(), 34);
    assert_eq!(lock.control_block.to_vec(), control_block);
    assert!(lock.address().to_string().starts_with("tb1z"), "{}", lock.address());

    // Nothing of the P2TR output `cargo run` makes for the same key.
    assert_ne!(lock.script_pubkey, wallet::Lock::for_key(&lock.key).script_pubkey);
}

#[test]
fn the_hash_is_rust_bitcoins_with_the_key_version_set() {
    let mut world = world();
    let (tx, _) = world.spend().unwrap();
    let prevouts = world.prevouts();
    let leaf = leaf_hash(&world.coin.lock.leaf_script);

    let by_rust_bitcoin = SighashCache::new(&tx)
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&prevouts), leaf, TapSighashType::All)
        .unwrap()
        .to_byte_array();
    assert_eq!(hash_to_sign(&tx, 0, &prevouts, leaf, 0).unwrap(), by_rust_bitcoin);

    let flagged = hash_to_sign(&tx, 0, &prevouts, leaf, SHRINCS_KEY_TYPE).unwrap();
    assert_ne!(flagged, by_rust_bitcoin);
    assert_ne!(flagged, hash_to_sign(&tx, 0, &prevouts, leaf, 0x03).unwrap());
}

#[test]
fn a_spend_passes_the_check_and_pays_the_rate() {
    let mut world = world();
    let (tx, fee) = world.spend().unwrap();
    assert_eq!(check_spend(&tx, &world.prevouts()), Ok(fee));

    // A first stateful signature and its hash type byte, the leaf script, the control block.
    let sizes: Vec<usize> = tx.input[0].witness.iter().map(<[u8]>::len).collect();
    assert_eq!(sizes, [548 + 1, 51, 33]);
    assert_eq!(tx.input[0].witness.iter().next().unwrap().last(), Some(&0x01));

    assert_eq!(tx.output[0], TxOut { value: PAY, script_pubkey: world.pay_to() });
    assert_eq!(tx.output[1].script_pubkey, world.change.script_pubkey);
    assert_eq!(tx.output.len(), 2);

    // BDK set the fee for exactly the witness the spend has.
    assert_eq!(fee, rate().fee_wu(tx.weight()).unwrap());
    assert_eq!(world.spend_by_hand(SHRINCS_KEY_TYPE).input[0].witness.len(), 3);
}

#[test]
fn a_stateless_spend_passes_too() {
    let mut world = world();
    world.signer.restore_from_seed();
    let (tx, fee) = world.spend().unwrap();
    assert_eq!(check_spend(&tx, &world.prevouts()), Ok(fee));
    assert_eq!(tx.input[0].witness.iter().next().unwrap().len(), 5777 + 1);
    assert_eq!(fee, rate().fee_wu(tx.weight()).unwrap());
}

/// One thing wrong at a time, and the rest of the spend right.
#[test]
fn the_check_refuses_a_spend_with_one_thing_wrong() {
    let mut world = world();
    let tx = world.spend_by_hand(SHRINCS_KEY_TYPE);
    let prevouts = world.prevouts();
    assert!(check_spend(&tx, &prevouts).is_ok());
    let not_valid = "the SHRINCS signature of input 0 is not valid for this transaction";

    let mut scriptsig = tx.clone();
    scriptsig.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
    let mut paid_elsewhere = tx.clone();
    paid_elsewhere.output[0].value -= Amount::from_sat(1);
    let p2tr =
        vec![TxOut { script_pubkey: wallet::Lock::for_key(&world.coin.lock.key).script_pubkey, ..prevouts[0].clone() }];

    let cases: Vec<(&str, Transaction, Vec<TxOut>, &str)> = vec![
        ("a signature with one bit changed", with_witness(&tx, |w| w[0][100] ^= 1), prevouts.clone(), not_valid),
        ("an output changed after signing", paid_elsewhere, prevouts.clone(), not_valid),
        (
            "no hash type byte",
            with_witness(&tx, |w| {
                w[0].pop();
            }),
            prevouts.clone(),
            "the signature does not end in the SIGHASH_ALL byte",
        ),
        (
            "the default hash type",
            with_witness(&tx, |w| *w[0].last_mut().unwrap() = 0x00),
            prevouts.clone(),
            "the signature does not end in the SIGHASH_ALL byte",
        ),
        (
            "another hash type",
            with_witness(&tx, |w| *w[0].last_mut().unwrap() = 0x03),
            prevouts.clone(),
            "the signature does not end in the SIGHASH_ALL byte",
        ),
        ("an empty signature", with_witness(&tx, |w| w[0].clear()), prevouts.clone(), "the signature is empty"),
        ("leaf version 0xC0", with_witness(&tx, |w| w[2][0] = 0xC1), prevouts.clone(), "the leaf version is not 0xC2"),
        (
            "another leaf beside it",
            with_witness(&tx, |w| w[2][1] ^= 1),
            prevouts.clone(),
            "the output does not commit to this leaf",
        ),
        (
            "another leaf script",
            with_witness(&tx, |w| w[1][10] ^= 1),
            prevouts.clone(),
            "the output does not commit to this leaf",
        ),
        (
            "a control block cut short",
            with_witness(&tx, |w| w[2].truncate(20)),
            prevouts.clone(),
            "the control block is not one byte and a Merkle branch",
        ),
        (
            "no control block",
            with_witness(&tx, |w| w[2].clear()),
            prevouts.clone(),
            "the control block is not one byte and a Merkle branch",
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
            "a Merkle branch of 129 levels",
            with_witness(&tx, |w| w[2] = [&[0xC3][..], &[0; 32 * 129]].concat()),
            prevouts.clone(),
            "the control block is not one byte and a Merkle branch",
        ),
        ("a scriptSig", scriptsig, prevouts.clone(), "the scriptSig is not empty"),
        ("a P2TR output", tx.clone(), p2tr, "not a P2MR output"),
    ];
    for (name, tx, prevouts, expected) in cases {
        assert_eq!(check_spend(&tx, &prevouts), Err(expected.to_string()), "{name}");
    }
}

/// Their node lets anyone spend a tree of one leaf, without running its script. Everything else
/// about this spend is right: the output commits to the leaf, and the signature is valid.
#[test]
fn the_check_refuses_a_tree_of_one_leaf() {
    let mut world = world();
    let leaf = leaf_hash(&world.coin.lock.leaf_script);
    world.coin.lock.script_pubkey = p2mr(leaf.as_byte_array());
    world.coin.txout.script_pubkey = world.coin.lock.script_pubkey.clone();
    let tx = with_witness(&world.spend_by_hand(SHRINCS_KEY_TYPE), |w| w[2].truncate(1));
    assert_eq!(
        check_spend(&tx, &world.prevouts()),
        Err("the tree has a single leaf, which anyone can spend: no script would run".into())
    );
}

/// An output that is not `OP_2` and a push of 32 bytes, though those 32 bytes are the root and the
/// signature covers the output as it is.
#[test]
fn the_check_refuses_an_output_that_is_not_a_32_byte_v2_program() {
    let root = world().coin.lock.script_pubkey.as_bytes()[2..].to_vec();
    for (name, start) in [("witness version 3", [0x53, 0x20]), ("a push of 31 bytes", [0x52, 0x1f])] {
        let mut world = world();
        world.coin.txout.script_pubkey = ScriptBuf::from_bytes([&start[..], &root].concat());
        let tx = world.spend_by_hand(SHRINCS_KEY_TYPE);
        assert_eq!(check_spend(&tx, &world.prevouts()), Err("not a P2MR output".into()), "{name}");
    }
}

/// A tree of two leaves that commits to another script than a SHRINCS key's.
#[test]
fn the_check_refuses_another_script() {
    for (name, leaf_script) in [
        ("a BIP-340 key's flag", [&[49, 0x02][..], &[7; 48], &[OP_CHECKSIG.to_u8()]].concat()),
        ("no OP_CHECKSIG", [&[49, SHRINCS_KEY_TYPE][..], &[7; 48], &[0x51]].concat()),
        ("a key one byte short", [&[48, SHRINCS_KEY_TYPE][..], &[7; 47], &[OP_CHECKSIG.to_u8()]].concat()),
        ("something after it", [&[49, SHRINCS_KEY_TYPE][..], &[7; 48], &[OP_CHECKSIG.to_u8(), 0x51]].concat()),
        // The same length and the same bytes after the first, which now pushes OP_CHECKSIG too.
        ("a push of 50 bytes", [&[50, SHRINCS_KEY_TYPE][..], &[7; 48], &[OP_CHECKSIG.to_u8()]].concat()),
    ] {
        let mut world = world();
        let tx = world.spend_by_hand(SHRINCS_KEY_TYPE);
        let leaf_script = ScriptBuf::from_bytes(leaf_script);
        let (script_pubkey, control_block) = tree_of_two(&leaf_script);
        let tx = with_witness(&tx, |w| {
            w[1] = leaf_script.to_bytes();
            w[2] = control_block;
        });
        let prevouts = vec![TxOut { value: COIN, script_pubkey }];
        assert_eq!(check_spend(&tx, &prevouts), Err("the leaf is not <0x01 || key> OP_CHECKSIG".into()), "{name}");
    }
}

/// The two choices that are in the signature itself. Either one as `cargo run` has it, and the
/// signature is not valid here.
#[test]
fn the_check_refuses_a_signature_made_cargo_runs_way() {
    let not_valid = Err("the SHRINCS signature of input 0 is not valid for this transaction".to_string());

    // A `key_version` of zero in the hash, which is all rust-bitcoin writes.
    let mut zero = world();
    let tx = zero.spend_by_hand(0);
    assert_eq!(check_spend(&tx, &zero.prevouts()), not_valid);

    // The `bitcoin-tx` context.
    let mut other_context = world_with(Signer::new([0x42; 32], Policy::Stateful));
    let tx = other_context.spend_by_hand(SHRINCS_KEY_TYPE);
    assert_eq!(check_spend(&tx, &other_context.prevouts()), not_valid);
    // `spend` checks what it made, so it does not hand that out.
    assert_eq!(world_with(Signer::new([0x42; 32], Policy::Stateful)).spend().map(drop), not_valid.map(drop));
}

/// The two sets of rules do not overlap: neither check takes the other's spend.
#[test]
fn cargo_runs_check_and_this_one_refuse_each_others_spend() {
    let mut world = world();
    let (tx, _) = world.spend().unwrap();
    assert_eq!(wallet::check_spend(&tx, &world.prevouts()), Err("not a P2TR output".into()));

    // The same witness against the P2TR output `cargo run` makes for the key.
    let p2tr = wallet::Lock::for_key(&world.coin.lock.key);
    let prevouts = vec![TxOut { value: COIN, script_pubkey: p2tr.script_pubkey }];
    assert_eq!(check_spend(&tx, &prevouts), Err("not a P2MR output".into()));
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
        let weight = world.coin.lock.satisfaction_weight(548);
        let mut builder = world.host.build_tx();
        builder.add_foreign_utxo(world.coin.outpoint, input, weight).unwrap();
        builder.manually_selected_only().add_recipient(pay_to, PAY).fee_rate(rate());
        builder.finish().map(drop).map_err(|e| e.to_string())
    };
    let key = world().coin.lock.key;
    assert_eq!(
        build(Lock::for_key(&key).script_pubkey),
        Err(format!("Missing non_witness_utxo on foreign utxo {}", world().coin.outpoint))
    );
    assert_eq!(build(wallet::Lock::for_key(&key).script_pubkey), Ok(()));
}

#[test]
fn the_fee_rate_and_the_amount_are_checked_first() {
    let mut world = world();
    let pay_to = world.pay_to();
    let left = world.signer.one_time_keys_left(&world.coin.lock.key);
    let zero =
        spend(&mut world.host, &mut world.signer, &world.coin, pay_to.clone(), PAY, &world.change, FeeRate::ZERO);
    assert_eq!(zero.map(drop), Err("the fee rate is zero".into()));
    let too_much = Amount::MAX_MONEY + Amount::from_sat(1);
    let over = spend(&mut world.host, &mut world.signer, &world.coin, pay_to.clone(), too_much, &world.change, rate());
    assert_eq!(over.map(drop), Err("the payment is worth more than 21 million bitcoin".into()));
    // More than the coin holds: BDK refuses, and nothing was signed.
    let short = spend(&mut world.host, &mut world.signer, &world.coin, pay_to, COIN, &world.change, rate());
    assert!(short.is_err());
    assert_eq!(world.signer.one_time_keys_left(&world.coin.lock.key), left);
}
