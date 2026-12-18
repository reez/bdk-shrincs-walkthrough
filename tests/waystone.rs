//! Offline proof of the wallet's size assumptions. No node or relay check.
use bdk_shrincs_walkthrough::{
    signer::Policy,
    waystone::{OfflineSigner, Path},
};
use bdk_wallet::bitcoin::{
    absolute, bip32::Xpriv, hashes::Hash, psbt, transaction, Amount, FeeRate, Network, OutPoint, ScriptBuf,
    Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
};
use bdk_wallet::template::Bip84;
use bdk_wallet::{KeychainKind, TxOrdering, Update, Wallet};

#[test]
fn one_or_two_leaves_and_recovery() {
    let master = Xpriv::new_master(Network::Signet, &[1; 32]).unwrap();
    let mut host = Wallet::create_single(Bip84(master, KeychainKind::External))
        .network(Network::Signet)
        .create_wallet_no_persist()
        .unwrap();
    let rate = FeeRate::from_sat_per_vb(4).unwrap();
    let pay = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20]));
    for backup in [false, true] {
        let mut signer = OfflineSigner::new([23; 32], Policy::Stateful);
        let lock = signer.new_lock(backup);
        let change = signer.new_lock(backup);
        let mut restored = OfflineSigner::new([23; 32], Policy::StatelessOnly);
        assert_eq!(restored.new_lock(backup).address(), lock.address());
        assert_eq!(restored.new_lock(backup).address(), change.address());
        assert_eq!(signer.budget(&lock, Path::Shrincs).is_ok(), backup);
        for (path, restore, len, fee) in [
            (Path::P521, false, 131, if backup { 739 } else { 707 }),
            (Path::Shrincs, false, 548, 1140),
            (Path::P521, true, 131, if backup { 739 } else { 707 }),
            (Path::Shrincs, true, 5777, 6369),
        ] {
            if !backup && path == Path::Shrincs {
                continue;
            }
            if restore {
                signer.restore_from_seed();
            }
            let budget = signer.budget(&lock, path).unwrap();
            assert_eq!(budget.bytes, len);
            for sats in [65_000, 100_000] {
                let coin = TxOut { value: Amount::from_sat(sats), script_pubkey: lock.script_pubkey() };
                let point = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
                let mut builder = host.build_tx();
                builder
                    .add_foreign_utxo(
                        point,
                        psbt::Input { witness_utxo: Some(coin.clone()), ..Default::default() },
                        budget.weight,
                    )
                    .unwrap()
                    .only_witness_utxo()
                    .manually_selected_only()
                    .ordering(TxOrdering::Untouched)
                    .add_recipient(pay.clone(), Amount::from_sat(60_000))
                    .drain_to(change.script_pubkey())
                    .fee_rate(rate);
                let plan = builder.finish();
                if sats == 65_000 && len == 5777 {
                    assert!(matches!(plan, Err(bdk_wallet::error::CreateTxError::CoinSelection(_))));
                    continue;
                }
                if sats == 65_000 {
                    assert_eq!(plan.unwrap().fee().unwrap().to_sat(), fee);
                    continue;
                }
                let plan = plan.unwrap().serialize();
                let (mut tx, paid) = signer.sign(&lock, path, &plan, len).unwrap();
                assert_eq!(paid.to_sat(), fee);
                assert_eq!(tx.weight().to_wu(), fee);
                let mut witness = tx.input[0].witness.to_vec();
                assert_eq!(witness[0].len(), len);
                assert_eq!(witness[2].len(), if backup { 33 } else { 1 });
                for index in 0..3 {
                    witness[index][0] ^= 0x80;
                    tx.input[0].witness = Witness::from_slice(&witness);
                    assert!(lock.verify(&tx, &coin, path).is_err());
                    witness[index][0] ^= 0x80;
                }
                tx.input[0].witness = Witness::from_slice(&witness);
                tx.output[0].value = Amount::from_sat(1);
                assert!(lock.verify(&tx, &coin, path).is_err());
            }
        }
    }
}

#[test]
fn offline_replacement_after_state_loss() {
    let master = Xpriv::new_master(Network::Signet, &[1; 32]).unwrap();
    let mut host = Wallet::create_single(Bip84(master, KeychainKind::External))
        .network(Network::Signet)
        .create_wallet_no_persist()
        .unwrap();
    let mut signer = OfflineSigner::new([44; 32], Policy::Stateful);
    let lock = signer.new_lock(true);
    let change = signer.new_lock(true);
    let coin = TxOut { value: Amount::from_sat(100_000), script_pubkey: lock.script_pubkey() };
    let parent = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0), ..Default::default() }],
        output: vec![coin.clone()],
    };
    let point = OutPoint::new(parent.compute_txid(), 0);
    let input =
        psbt::Input { non_witness_utxo: Some(parent.clone()), witness_utxo: Some(coin.clone()), ..Default::default() };
    let recipient = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20]));
    let amount = Amount::from_sat(20_000);
    let first = signer.budget(&lock, Path::Shrincs).unwrap();
    let mut builder = host.build_tx();
    builder
        .add_foreign_utxo_with_sequence(
            point,
            input.clone(),
            first.weight,
            bdk_wallet::bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
        )
        .unwrap()
        .manually_selected_only()
        .ordering(TxOrdering::Untouched)
        .add_recipient(recipient.clone(), amount)
        .drain_to(change.script_pubkey())
        .fee_rate(FeeRate::from_sat_per_vb(5).unwrap());
    let plan = builder.finish().unwrap().serialize();
    assert!(signer.sign(&change, Path::Shrincs, &plan, first.bytes).is_err());
    let (original, fee) = signer.sign(&lock, Path::Shrincs, &plan, first.bytes).unwrap();
    assert_eq!((fee.to_sat(), original.vsize()), (1426, 285));
    let mut update = Update::default();
    update.tx_update.seen_ats.insert((parent.compute_txid(), 1));
    update.tx_update.seen_ats.insert((original.compute_txid(), 2));
    update.tx_update.txs.extend([parent.into(), original.clone().into()]);
    host.apply_update(update).unwrap();
    assert_eq!(signer.budget(&lock, Path::Shrincs).unwrap().bytes, 564);
    signer.restore_from_seed();
    let next = signer.budget(&lock, Path::Shrincs).unwrap();
    for refresh in [false, true] {
        let mut bump = host.build_fee_bump(original.compute_txid()).unwrap();
        if refresh {
            bump.add_foreign_utxo_with_sequence(point, input.clone(), next.weight, original.input[0].sequence).unwrap();
        }
        bump.manually_selected_only()
            .ordering(TxOrdering::Untouched)
            .set_recipients(vec![(recipient.clone(), amount)])
            .drain_to(change.script_pubkey())
            .nlocktime(original.lock_time)
            .fee_rate(FeeRate::from_sat_per_vb(10).unwrap());
        let plan = bump.finish().unwrap().serialize();
        assert!(signer.sign(&lock, Path::Shrincs, &plan, first.bytes).unwrap_err().contains("SizeChanged"));
        let (tx, fee) = signer.sign(&lock, Path::Shrincs, &plan, next.bytes).unwrap();
        assert_eq!(tx.vsize(), 1593);
        assert_eq!(fee.to_sat(), if refresh { 15923 } else { 2863 });
    }
}

#[test]
fn address_index_keeps_a_wrong_backup_choice_local() {
    // Model a backup key slot for every address. The two signers let the test inspect
    // both possible scripts at index i without changing the existing derivation scheme.
    let seed = [42; 32];
    let candidates = |policy| {
        let mut everyday = OfflineSigner::new(seed, policy);
        let mut backed = OfflineSigner::new(seed, policy);
        std::array::from_fn::<_, 4, _>(|_| {
            [everyday.new_lock(false).script_pubkey(), backed.new_lock(true).script_pubkey()]
        })
    };
    let issued = candidates(Policy::Stateful);
    let restored = candidates(Policy::StatelessOnly);
    let scripts = |choices: [bool; 4], policy| {
        let mut signer = OfflineSigner::new(seed, policy);
        choices.map(|backup| signer.new_lock(backup).script_pubkey())
    };

    // Current scheme: skipping the first backup shifts the second and fourth keys.
    let original = [true, true, false, true];
    let guess = [false, true, false, true];
    let current = scripts(original, Policy::Stateful);
    let wrong = scripts(guess, Policy::StatelessOnly);
    let positions = [0, 1, 2, 3];
    assert_eq!(positions.map(|i| current[i] == wrong[i]), [false, false, true, false]);
    assert_eq!(
        positions.map(|i| issued[i][original[i] as usize] == restored[i][guess[i] as usize]),
        [false, true, true, true]
    );
    // Switching schemes cannot recover a legacy backup after a skipped slot.
    assert!(!restored[3].contains(&current[3]));

    // For an existing wallet with unknown choices, backup index j at address i can
    // be anywhere in 0..=i. Skipping k slots first yields j = i - k for all i >= k.
    let mut legacy_candidates = positions.map(|i| vec![restored[i][0].clone(), restored[i][1].clone()]);
    for skipped in 1..4 {
        let row = scripts(positions.map(|i| i >= skipped), Policy::StatelessOnly);
        for i in skipped..4 {
            legacy_candidates[i].push(row[i].clone());
        }
    }
    assert_eq!(legacy_candidates.each_ref().map(Vec::len), [2, 3, 4, 5]);

    // Cover every four-address policy and every guess about it.
    let policies = std::array::from_fn::<_, 16, _>(|mask| positions.map(|i| mask & (1 << i) != 0));
    let guesses = policies.map(|choices| (choices, scripts(choices, Policy::StatelessOnly)));
    for actual in policies {
        let existing = scripts(actual, Policy::Stateful);
        for i in positions {
            assert!(legacy_candidates[i].contains(&existing[i]));
            let target = &issued[i][actual[i] as usize];
            assert!(restored[i].contains(target));
            let previous = |choices: &[bool; 4]| choices[..i].iter().filter(|&&backup| backup).count();
            for (assumed, recovered) in &guesses {
                let same_key = !actual[i] || previous(&actual) == previous(assumed);
                assert_eq!(existing[i] == recovered[i], actual[i] == assumed[i] && same_key);
                assert_eq!(target == &restored[i][assumed[i] as usize], actual[i] == assumed[i]);
            }
        }
    }
}
