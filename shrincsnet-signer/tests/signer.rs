//! The crate adds the hand-off and nothing else, and these tests hold it to that: every answer is
//! the one `bdk_shrincs_walkthrough::shrincsnet` gives a signer made from the same seed.
//!
//! A rule that holds for both leaves is tested on both ([`LEAVES`]), and one that holds under both
//! policies is tested under both ([`POLICIES`]).

use bdk_shrincs_walkthrough::shrincsnet::{build_payment, check_spend, sign_p521, sign_shrincs, Coin, Lock, CONTEXT};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, OutPoint, Psbt, Transaction, TxOut, Txid, Weight};
use bdk_wallet::{KeychainKind, Wallet};
use shrincsnet_signer::{ShrincsBudget, ShrincsnetSigner, SignedSpend, SignerAddress, SignerError, SigningPolicy};

const EXTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
const INTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";
/// No two bytes alike, so a seed taken in another order is another seed.
const SEED: [u8; 32] = {
    let mut seed = [0; 32];
    let mut i = 0;
    while i < 32 {
        seed[i] = 0x42 + i as u8;
        i += 1;
    }
    seed
};
const COIN: Amount = Amount::from_sat(100_000);
const PAY: Amount = Amount::from_sat(60_000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Through {
    P521,
    Shrincs,
}
use Through::{Shrincs, P521};

const LEAVES: [Through; 2] = [P521, Shrincs];
const POLICIES: [SigningPolicy; 2] = [SigningPolicy::Stateful, SigningPolicy::StatelessOnly];

/// The size of an address's first SHRINCS signature, and of the one after it.
fn sizes(policy: SigningPolicy) -> (u64, u64) {
    match policy {
        SigningPolicy::Stateful => (548, 548 + 16),
        SigningPolicy::StatelessOnly => (5777, 5777),
    }
}

/// The signer Swift would hold, the walkthrough's own made from the same seed, and a wallet. Each
/// signer has made two addresses: one with a coin on it, one for change.
struct World {
    swift: std::sync::Arc<ShrincsnetSigner>,
    theirs: Signer,
    host: Wallet,
    address: SignerAddress,
    change: SignerAddress,
    coin: Coin,
    change_lock: Lock,
}

fn world(policy: SigningPolicy) -> World {
    let swift = ShrincsnetSigner::new(SEED.to_vec(), policy).unwrap();
    let (address, change) = (swift.new_address(), swift.new_address());
    let their_policy = match policy {
        SigningPolicy::Stateful => Policy::Stateful,
        SigningPolicy::StatelessOnly => Policy::StatelessOnly,
    };
    let mut theirs = Signer::new(SEED, their_policy).with_context(CONTEXT);
    let mut lock = || Lock::for_keys(&theirs.new_p521_key(), &theirs.new_key());
    let (lock, change_lock) = (lock(), lock());
    let outpoint = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 };
    let coin = Coin { outpoint, txout: TxOut { value: COIN, script_pubkey: lock.script_pubkey.clone() }, lock };
    let host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    World { swift, theirs, host, address, change, coin, change_lock }
}

impl World {
    /// BDK's PSBT for a spend of the coin through `through`, as the text `bdk-swift` hands over,
    /// and the signature size the fee was set for. The weight is the one the Swift signer gave.
    fn request(&mut self, through: Through) -> (Psbt, u64) {
        let (size, weight) = match through {
            P521 => (0, self.address.p521_satisfaction_weight),
            Shrincs => {
                let budget = self.budget();
                (budget.signature_bytes, budget.satisfaction_weight)
            }
        };
        let pay_to = self.host.peek_address(KeychainKind::External, 0).script_pubkey();
        let weight = Weight::from_wu(weight);
        let rate = FeeRate::from_sat_per_vb(5).unwrap();
        (build_payment(&mut self.host, &self.coin, weight, pay_to, PAY, &self.change_lock, rate).unwrap(), size)
    }

    /// The Swift signer's answer.
    fn swift(&self, through: Through, psbt: &str, address: &str, size: u64) -> Result<SignedSpend, SignerError> {
        match through {
            P521 => self.swift.sign_p521(psbt.into(), address.into()),
            Shrincs => self.swift.sign_shrincs(psbt.into(), address.into(), size),
        }
    }

    /// The walkthrough's answer to the same PSBT.
    fn theirs(&mut self, through: Through, psbt: &Psbt, size: u64) -> (Transaction, Amount) {
        let bytes = psbt.serialize();
        match through {
            P521 => sign_p521(&self.theirs, &bytes, &self.coin.lock).unwrap(),
            Shrincs => sign_shrincs(&mut self.theirs, &bytes, &self.coin.lock, size as usize).unwrap(),
        }
    }

    /// What the next SHRINCS spend of the address with the coin costs.
    fn budget(&self) -> ShrincsBudget {
        self.swift.shrincs_budget(self.address.address.clone()).unwrap()
    }

    /// The same for the change address, whose keys have signed nothing.
    fn change_budget(&self) -> ShrincsBudget {
        self.swift.shrincs_budget(self.change.address.clone()).unwrap()
    }

    /// The budget of a SHRINCS signature of `size` bytes, as the walkthrough works it out.
    fn their_budget(lock: &Lock, size: u64) -> ShrincsBudget {
        ShrincsBudget {
            signature_bytes: size,
            satisfaction_weight: lock.shrincs_satisfaction_weight(size as usize).to_wu(),
        }
    }
}

fn refused(reason: &str) -> SignerError {
    SignerError::Refused { reason: reason.into() }
}

fn witness_sizes(signed: &SignedSpend) -> Vec<usize> {
    let sent: Transaction = deserialize_hex(&signed.transaction).unwrap();
    sent.input[0].witness.iter().map(<[u8]>::len).collect()
}

#[test]
fn an_address_is_the_one_the_walkthroughs_signer_makes() {
    for policy in POLICIES {
        let world = world(policy);
        for (address, lock) in [(&world.address, &world.coin.lock), (&world.change, &world.change_lock)] {
            assert_eq!(address.address, lock.address().to_string(), "{policy:?}");
            assert!(address.address.starts_with("tb1z"));
            assert_eq!(address.script_pubkey, lock.script_pubkey.to_bytes(), "{policy:?}");
            assert_eq!(address.p521_satisfaction_weight, lock.p521_satisfaction_weight().to_wu(), "{policy:?}");
            // A first signature, and the weight of the witness it ends up in.
            let budget = world.swift.shrincs_budget(address.address.clone()).unwrap();
            assert_eq!(budget, World::their_budget(lock, sizes(policy).0), "{policy:?}");
        }
        assert_ne!(world.address, world.change);
    }
}

/// What lets an app make its signer again each time it starts: address number `n` follows from
/// the seed alone.
#[test]
fn the_seed_is_32_bytes_and_all_the_addresses_follow_from_it() {
    for policy in POLICIES {
        for bytes in [0, 31, 33] {
            assert_eq!(ShrincsnetSigner::new(vec![0x42; bytes], policy).map(drop), Err(SignerError::Seed), "{bytes}");
        }
    }
    let addresses = |seed: &[u8], policy| {
        let signer = ShrincsnetSigner::new(seed.to_vec(), policy).unwrap();
        [signer.new_address(), signer.new_address(), signer.new_address()]
    };
    let made = addresses(&SEED, SigningPolicy::Stateful);
    assert_eq!(addresses(&SEED, SigningPolicy::Stateful), made);
    assert_eq!(addresses(&SEED, SigningPolicy::StatelessOnly), made);

    let mut one_bit_off = SEED;
    one_bit_off[31] ^= 1;
    let mut reversed = SEED;
    reversed.reverse();
    for other in [one_bit_off, reversed] {
        assert_ne!(addresses(&other, SigningPolicy::Stateful)[0], made[0]);
    }
}

/// What a Rust caller reads. Swift gets the case and, for a refusal, the reason.
#[test]
fn an_error_says_what_went_wrong() {
    for (error, text) in [
        (SignerError::Seed, "the seed is not 32 bytes"),
        (SignerError::UnknownAddress, "the address is not one this signer made"),
        (SignerError::NotBase64, "the PSBT is not base64 text"),
        (refused("the PSBT must spend one coin"), "the PSBT must spend one coin"),
    ] {
        assert_eq!(error.to_string(), text);
    }
}

/// A PSBT as text gets the transaction the walkthrough gives for its bytes, through either leaf
/// and under either policy.
#[test]
fn a_psbt_as_text_is_signed_as_the_walkthrough_signs_its_bytes() {
    for policy in POLICIES {
        for through in LEAVES {
            let mut world = world(policy);
            let (first, next) = sizes(policy);
            let (psbt, size) = world.request(through);
            let (tx, fee) = world.theirs(through, &psbt, size);

            let address = world.address.address.clone();
            let signed = world.swift(through, &psbt.to_string(), &address, size).unwrap();
            let expected =
                SignedSpend { transaction: serialize_hex(&tx), txid: tx.compute_txid().to_string(), fee: fee.to_sat() };
            assert_eq!(signed, expected, "{policy:?} {through:?}");
            // What Swift sends to a node is the hex, so that is what gets checked.
            let sent: Transaction = deserialize_hex(&signed.transaction).unwrap();
            assert_eq!(check_spend(&sent, &[world.coin.txout.clone()]), Ok(fee), "{policy:?} {through:?}");
            let signature = if through == Shrincs { first as usize + 1 } else { 132 };
            assert_eq!(witness_sizes(&signed)[0], signature, "{policy:?} {through:?}");

            // The count lives in the signer, one for each address: only a SHRINCS signature moves
            // it, only for the address that signed, and the same PSBT again gets the same answer
            // without moving it further.
            let grown = if through == Shrincs { next } else { first };
            for _ in 0..2 {
                assert_eq!(world.budget(), World::their_budget(&world.coin.lock, grown), "{policy:?} {through:?}");
                assert_eq!(
                    world.change_budget(),
                    World::their_budget(&world.change_lock, first),
                    "{policy:?} {through:?}"
                );
                assert_eq!(world.swift(through, &psbt.to_string(), &address, size), Ok(expected.clone()));
            }
        }
    }
}

/// Both address calls advance the same key sequence. Restoring it takes the same calls in
/// the same order. The addresses remember their own context and budget.
#[test]
fn one_signer_spends_both_kinds_of_backup() {
    let signer = ShrincsnetSigner::new(SEED.to_vec(), SigningPolicy::Stateful).unwrap();
    let flagged = signer.new_address();
    let hashcover = signer.new_hashcover_address();
    let change = signer.new_address();
    let restored = ShrincsnetSigner::new(SEED.to_vec(), SigningPolicy::StatelessOnly).unwrap();
    assert_eq!(restored.new_address(), flagged);
    assert_eq!(restored.new_hashcover_address(), hashcover);
    assert_eq!(restored.new_address(), change);

    let mut keys = Signer::new(SEED, Policy::StatelessOnly);
    let original = Lock::for_keys(&keys.new_p521_key(), &keys.new_key());
    let backup = Lock::for_hashcover_keys(&keys.new_p521_key(), &keys.new_key());
    let next = Lock::for_keys(&keys.new_p521_key(), &keys.new_key());
    let mut host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    let rate = FeeRate::from_sat_per_vb(4).unwrap();
    for (address, lock, vout, weight) in [(&hashcover, backup, 0, 1139), (&flagged, original, 1, 1141)] {
        assert_eq!(address.address, lock.address().to_string());
        let outpoint = OutPoint { txid: Txid::from_byte_array([7; 32]), vout };
        let txout = TxOut { value: COIN, script_pubkey: lock.script_pubkey.clone() };
        let coin = Coin { outpoint, txout, lock };
        let budget = signer.shrincs_budget(address.address.clone()).unwrap();
        assert_eq!(budget.signature_bytes, 548);
        let pay_to = host.peek_address(KeychainKind::External, 0).script_pubkey();
        let cost = Weight::from_wu(budget.satisfaction_weight);
        let psbt = build_payment(&mut host, &coin, cost, pay_to, PAY, &next, rate).unwrap();
        let signed = signer.sign_shrincs(psbt.to_string(), address.address.clone(), budget.signature_bytes).unwrap();
        let tx: Transaction = deserialize_hex(&signed.transaction).unwrap();
        assert_eq!(tx.weight().to_wu(), weight);
        assert_eq!(check_spend(&tx, &[coin.txout]), Ok(Amount::from_sat(weight)));
        assert_eq!(signer.shrincs_budget(address.address.clone()).unwrap().signature_bytes, 564);
    }
    assert_eq!(signer.shrincs_budget(change.address).unwrap().signature_bytes, 548);
}

/// What the signer answers when it will not sign. No refusal uses up a one-time key.
#[test]
fn the_signer_says_why_it_refuses() {
    for policy in POLICIES {
        for through in LEAVES {
            let mut world = world(policy);
            let (psbt, size) = world.request(through);
            let (text, address, change) =
                (psbt.to_string(), world.address.address.clone(), world.change.address.clone());
            let budget = world.budget();
            let hex: String = psbt.serialize().iter().map(|byte| format!("{byte:02x}")).collect();

            // An address of another signer's, one of no signer's, the signer's own in capitals,
            // and none. An unknown address is what the signer says first, whatever the PSBT is.
            let stranger = ShrincsnetSigner::new(vec![0x43; 32], policy).unwrap().new_address().address;
            let capitals = address.to_uppercase();
            for unknown in [stranger.as_str(), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", capitals.as_str(), ""] {
                for psbt in [text.as_str(), "not base64"] {
                    let answer = world.swift(through, psbt, unknown, size);
                    assert_eq!(answer, Err(SignerError::UnknownAddress), "{policy:?} {through:?} {unknown}");
                }
                assert_eq!(world.swift.shrincs_budget(unknown.into()), Err(SignerError::UnknownAddress));
            }
            // The PSBT's bytes as hex and not base64, and base64 with a line break after it.
            for not_base64 in [format!("{hex}!"), format!("{text}\n"), "not base64".into()] {
                let answer = world.swift(through, &not_base64, &address, size);
                assert_eq!(answer, Err(SignerError::NotBase64), "{policy:?} {through:?}");
            }
            // Base64, but not of a PSBT: nothing, and the four bytes a PSBT starts with. The
            // reason is rust-bitcoin's, as the walkthrough's signer gives it.
            for not_a_psbt in ["", "cHNidA=="] {
                let answer = world.swift(through, not_a_psbt, &address, size);
                assert_eq!(answer, Err(refused("bitcoin consensus encoding error")), "{through:?} {not_a_psbt}");
            }
            // The right PSBT, for the signer's other address.
            let other_address = world.swift(through, &text, &change, size);
            assert_eq!(other_address, Err(refused("the input is not locked to these keys")), "{policy:?} {through:?}");
            if through == Shrincs {
                let now = sizes(policy).0;
                for other_size in [size + 16, size - 1, 0] {
                    let answer = world.swift(through, &text, &address, other_size);
                    let reason = format!("signer refused: SizeChanged {{ now: {now} }}");
                    assert_eq!(answer, Err(refused(&reason)), "{policy:?} {other_size}");
                }
            }

            assert_eq!(world.budget(), budget, "{policy:?} {through:?}");
            assert_eq!(world.change_budget(), World::their_budget(&world.change_lock, sizes(policy).0));
            assert!(world.swift(through, &text, &address, size).is_ok(), "{policy:?} {through:?}");
        }
    }
}

/// The address is what picks the keys, and the function is what picks the leaf. A PSBT whose fee
/// was set for one leaf is still signed through the other: it pays the fee it was built with, for
/// a witness of the other size.
#[test]
fn the_function_picks_the_leaf() {
    for policy in POLICIES {
        let mut world = world(policy);
        let first = sizes(policy).0;
        let address = world.address.address.clone();
        let (for_p521, _) = world.request(P521);
        let (for_shrincs, _) = world.request(Shrincs);
        let p521_fee = for_p521.fee().unwrap().to_sat();
        let shrincs_fee = for_shrincs.fee().unwrap().to_sat();
        assert!(p521_fee < shrincs_fee, "{policy:?}");

        let crossed = [
            (world.swift.sign_p521(for_shrincs.to_string(), address.clone()), vec![132, 68, 33], shrincs_fee),
            (
                world.swift.sign_shrincs(for_p521.to_string(), address.clone(), first),
                vec![first as usize + 1, 51, 33],
                p521_fee,
            ),
        ];
        for (signed, witness, fee) in crossed {
            let signed = signed.unwrap();
            assert_eq!(witness_sizes(&signed), witness, "{policy:?}");
            assert_eq!(signed.fee, fee, "{policy:?}");
            let sent: Transaction = deserialize_hex(&signed.transaction).unwrap();
            assert_eq!(check_spend(&sent, &[world.coin.txout.clone()]).map(Amount::to_sat), Ok(fee), "{policy:?}");
        }
    }
}

// What UniFFI writes for each call Swift can make. They are only there while the call is exported.
extern "C" {
    fn uniffi_shrincsnet_signer_checksum_constructor_shrincsnetsigner_new() -> u16;
    fn uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_new_address() -> u16;
    fn uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_new_hashcover_address() -> u16;
    fn uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_new_standalone_hashcover_address() -> u16;
    fn uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_shrincs_budget() -> u16;
    fn uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_sign_p521() -> u16;
    fn uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_sign_secp256k1() -> u16;
    fn uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_sign_shrincs() -> u16;
}

/// Linking fails if any signer call stops being exported to Swift.
#[test]
fn every_call_is_there_for_swift() {
    let checksums = unsafe {
        [
            uniffi_shrincsnet_signer_checksum_constructor_shrincsnetsigner_new(),
            uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_new_address(),
            uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_new_hashcover_address(),
            uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_new_standalone_hashcover_address(),
            uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_shrincs_budget(),
            uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_sign_p521(),
            uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_sign_secp256k1(),
            uniffi_shrincsnet_signer_checksum_method_shrincsnetsigner_sign_shrincs(),
        ]
    };
    let mut distinct = checksums.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), checksums.len());
}

#[test]
fn standalone_hashcover_spends_either_tapscript_leaf() {
    use bdk_wallet::bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
    use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
    use bdk_wallet::bitcoin::taproot::TapLeafHash;
    use bdk_wallet::bitcoin::{psbt, ScriptBuf, Sequence, Witness};
    use bdk_wallet::TxOrdering;

    let mut host = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    let pay = host.peek_address(KeychainKind::External, 0).script_pubkey();
    for (policy, size, expected) in [(SigningPolicy::Stateful, 548, 1139), (SigningPolicy::StatelessOnly, 5777, 6368)] {
        let signer = ShrincsnetSigner::new(SEED.to_vec(), policy).unwrap();
        let address = signer.new_standalone_hashcover_address();
        let change = signer.new_standalone_hashcover_address();
        let other = signer.new_hashcover_address();
        let restore = ShrincsnetSigner::new(SEED.to_vec(), SigningPolicy::StatelessOnly).unwrap();
        assert_eq!(restore.new_standalone_hashcover_address(), address);
        assert_eq!(restore.new_standalone_hashcover_address(), change);
        assert_eq!(restore.new_hashcover_address(), other);
        assert_ne!(address, change);
        assert_eq!(address.secp256k1_satisfaction_weight, 134);
        let budget = signer.shrincs_budget(address.address.clone()).unwrap();
        assert_eq!(budget.signature_bytes, size);
        let prevout = TxOut { value: COIN, script_pubkey: ScriptBuf::from_bytes(address.script_pubkey) };
        let mut spends = Vec::new();
        for (backup, weight, fee) in [(false, 134, 637), (true, budget.satisfaction_weight, expected)] {
            let mut builder = host.build_tx();
            let input = psbt::Input { witness_utxo: Some(prevout.clone()), ..Default::default() };
            let point = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 };
            builder
                .add_foreign_utxo_with_sequence(point, input, Weight::from_wu(weight), Sequence::ENABLE_RBF_NO_LOCKTIME)
                .unwrap();
            builder
                .manually_selected_only()
                .only_witness_utxo()
                .ordering(TxOrdering::Untouched)
                .add_recipient(pay.clone(), PAY)
                .drain_to(ScriptBuf::from_bytes(change.script_pubkey.clone()))
                .fee_rate(FeeRate::from_sat_per_vb(4).unwrap());
            let psbt = builder.finish().unwrap();
            let request = psbt.to_string();
            assert!(signer.sign_p521(request.clone(), address.address.clone()).is_err());
            assert!(signer.sign_secp256k1(request.clone(), other.address.clone()).is_err());
            assert!(signer.sign_secp256k1(request.clone(), change.address.clone()).is_err());
            assert!(signer.sign_shrincs(request.clone(), address.address.clone(), size + 1).is_err());
            assert_eq!(signer.shrincs_budget(address.address.clone()).unwrap(), budget);
            let signed = if backup {
                signer.sign_shrincs(request, address.address.clone(), size).unwrap()
            } else {
                signer.sign_secp256k1(request, address.address.clone()).unwrap()
            };
            let mut tx: Transaction = deserialize_hex(&signed.transaction).unwrap();
            assert_eq!(tx.compute_txid(), psbt.unsigned_tx.compute_txid());
            assert_eq!((signed.fee, tx.weight().to_wu(), psbt.fee().unwrap().to_sat()), (fee, fee, fee));
            let prevouts = std::slice::from_ref(&prevout);
            assert_eq!(check_spend(&tx, prevouts).unwrap().to_sat(), fee);
            let mut items = tx.input[0].witness.to_vec();
            assert_eq!(items.len(), 3);
            assert_eq!(items[2][0], 0xc1);
            assert_eq!(items[2].len(), 33);
            if backup {
                assert_eq!((items[0].len(), items[1].len(), items[1][0], items[1][49]), (size as usize, 50, 48, 0xd2));
            } else {
                assert_eq!((items[0].len(), items[1].len(), items[1][0], items[1][33]), (64, 34, 32, 0xac));
                let leaf = TapLeafHash::from_script(
                    bdk_wallet::bitcoin::Script::from_bytes(&items[1]),
                    bdk_wallet::bitcoin::taproot::LeafVersion::TapScript,
                );
                let hash = SighashCache::new(&tx)
                    .taproot_script_spend_signature_hash(0, &Prevouts::All(prevouts), leaf, TapSighashType::Default)
                    .unwrap();
                let key = XOnlyPublicKey::from_slice(&items[1][1..33]).unwrap();
                Secp256k1::verification_only()
                    .verify_schnorr(
                        &schnorr::Signature::from_slice(&items[0]).unwrap(),
                        &Message::from_digest(hash.to_byte_array()),
                        &key,
                    )
                    .unwrap();
            }
            spends.push(items.clone());
            items[0][3] ^= 1;
            tx.input[0].witness = Witness::from_slice(&items);
            assert!(check_spend(&tx, prevouts).is_err());
        }
        for i in 0..2 {
            let sibling = bdk_wallet::bitcoin::Script::from_bytes(&spends[1 - i][1]).tapscript_leaf_hash();
            assert_eq!(&spends[i][2][1..], sibling.as_byte_array());
        }
    }
}

#[test]
fn offline_waystone_size_is_checked_before_consuming_state() {
    use bdk_wallet::bitcoin::{psbt, ScriptBuf};
    use shrincsnet_signer::WaystoneOfflineSigner;
    let signer = WaystoneOfflineSigner::new(SEED.to_vec(), SigningPolicy::Stateful).unwrap();
    let single = signer.new_address(false).unwrap();
    let source = signer.new_address(true).unwrap();
    let change = signer.new_address(true).unwrap();
    assert!(signer.shrincs_budget(single.address.clone()).is_err());
    let restored = WaystoneOfflineSigner::new(SEED.to_vec(), SigningPolicy::StatelessOnly).unwrap();
    assert_eq!(restored.new_address(false).unwrap(), single);
    assert_eq!(restored.new_address(true).unwrap(), source);
    assert_eq!(restored.shrincs_budget(source.address.clone()).unwrap().signature_bytes, 5777);
    let budget = signer.shrincs_budget(source.address.clone()).unwrap();
    assert_eq!(budget.signature_bytes, 548);
    let mut wallet = Wallet::create(EXTERNAL, INTERNAL).network(Network::Signet).create_wallet_no_persist().unwrap();
    let pay = wallet.peek_address(KeychainKind::External, 0).script_pubkey();
    let coin = TxOut { value: COIN, script_pubkey: ScriptBuf::from_bytes(source.script_pubkey) };
    let mut builder = wallet.build_tx();
    builder
        .add_foreign_utxo(
            OutPoint::new(Txid::from_byte_array([42; 32]), 0),
            psbt::Input { witness_utxo: Some(coin), ..Default::default() },
            Weight::from_wu(budget.satisfaction_weight),
        )
        .unwrap()
        .only_witness_utxo()
        .manually_selected_only()
        .add_recipient(pay, PAY)
        .drain_to(ScriptBuf::from_bytes(change.script_pubkey))
        .fee_rate(FeeRate::from_sat_per_vb(4).unwrap());
    let plan = builder.finish().unwrap();
    let text = plan.to_string();
    assert!(signer.sign_offline(text.clone(), single.address, None).is_err());
    assert!(signer.sign_offline(text.clone(), source.address.clone(), Some(5777)).is_err());
    assert_eq!(signer.shrincs_budget(source.address.clone()).unwrap(), budget);
    let spent = signer.sign_offline(text, source.address.clone(), Some(548)).unwrap();
    assert_eq!(spent.fee, 1140);
    assert_eq!(signer.shrincs_budget(source.address).unwrap().signature_bytes, 564);
}
