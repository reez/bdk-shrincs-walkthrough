//! Synthetic signet coins only. These checks never contact a node.
use bdk_shrincs_walkthrough::{
    hashstone::{check_input, OfflineSigner, Path},
    signer::Policy,
};
use bdk_wallet::bitcoin::{
    absolute, bip32::Xpriv, hashes::Hash, psbt, transaction, Amount, FeeRate, Network, OutPoint, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
};
use bdk_wallet::template::Bip84;
use bdk_wallet::{KeychainKind, TxOrdering, Update, Wallet};

#[test]
fn standalone_secp256k1_payment_before_and_after_recovery() {
    let master = Xpriv::new_master(Network::Signet, &[1; 32]).unwrap();
    let mut host = Wallet::create_single(Bip84(master, KeychainKind::External))
        .network(Network::Signet)
        .create_wallet_no_persist()
        .unwrap();
    let mut signer = OfflineSigner::new([23; 32], Policy::Stateful, 31);
    let lock = signer.new_secp_lock();
    let change = signer.new_secp_lock();
    assert_ne!(lock.script_pubkey(), change.script_pubkey());
    // The standalone output has no SHRINCS key, so neither depth nor counter state matters.
    let mut restored = OfflineSigner::new([23; 32], Policy::StatelessOnly, 255);
    let recovered = restored.new_secp_lock();
    assert_eq!(recovered.script_pubkey(), lock.script_pubkey());
    assert_eq!(restored.new_secp_lock().script_pubkey(), change.script_pubkey());
    let other = OfflineSigner::new([24; 32], Policy::StatelessOnly, 31);
    let budget = lock.budget();
    assert_eq!((budget.bytes, budget.weight.to_wu()), (64, 102));
    let pay = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20]));
    let amount = Amount::from_sat(60_000);
    for available in [65_000, 100_000] {
        let coin = TxOut { value: Amount::from_sat(available), script_pubkey: lock.script_pubkey() };
        let mut builder = host.build_tx();
        builder
            .add_foreign_utxo(
                OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                psbt::Input { witness_utxo: Some(coin.clone()), ..Default::default() },
                budget.weight,
            )
            .unwrap()
            .only_witness_utxo()
            .manually_selected_only()
            .ordering(TxOrdering::Untouched)
            .add_recipient(pay.clone(), amount)
            .drain_to(change.script_pubkey())
            .fee_rate(FeeRate::from_sat_per_vb(4).unwrap());
        let plan = builder.finish().unwrap();
        let psbt = plan.serialize();
        assert!(signer.sign_secp256k1(&change, &psbt).is_err());
        assert!(other.sign_secp256k1(&lock, &psbt).is_err());
        let (mut tx, fee) = signer.sign_secp256k1(&lock, &psbt).unwrap();
        assert_eq!(restored.sign_secp256k1(&recovered, &psbt).unwrap().0, tx);
        assert_eq!(tx.compute_txid(), plan.unsigned_tx.compute_txid());
        assert_eq!(fee, plan.fee().unwrap());
        assert_eq!((fee.to_sat(), tx.weight().to_wu(), tx.vsize()), (605, 605, 152));
        assert_eq!(tx.output[0], TxOut { value: amount, script_pubkey: pay.clone() });
        assert_eq!(tx.output[1].script_pubkey, change.script_pubkey());
        let mut items = tx.input[0].witness.to_vec();
        assert_eq!((items[0].len(), items[1].len(), items[2].as_slice()), (64, 34, &[0xc3][..]));
        assert_eq!(tx.input[0].witness.size() as u64 - 1, budget.weight.to_wu());
        println!("Standalone secp256k1, {available} sat input, 64 bytes, {} sat, {} vB", fee.to_sat(), tx.vsize());
        for item in 0..3 {
            items[item][0] ^= 1;
            tx.input[0].witness = Witness::from_slice(&items);
            assert!(check_input(&tx, 0, std::slice::from_ref(&coin)).is_err());
            items[item][0] ^= 1;
        }
    }
}

#[test]
fn payment_before_and_after_recovery() {
    let master = Xpriv::new_master(Network::Signet, &[1; 32]).unwrap();
    let mut host = Wallet::create_single(Bip84(master, KeychainKind::External))
        .network(Network::Signet)
        .create_wallet_no_persist()
        .unwrap();
    let pay = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20]));
    let amount = Amount::from_sat(60_000);
    let point = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
    let mut original = OfflineSigner::new([23; 32], Policy::Stateful, 31);
    let lock = original.new_lock();
    let change = original.new_lock();
    let mut restored = OfflineSigner::new([23; 32], Policy::StatelessOnly, 31);
    assert_eq!(restored.new_lock().script_pubkey(), lock.script_pubkey());
    assert_eq!(restored.new_lock().script_pubkey(), change.script_pubkey());
    let mut wrong_depth = OfflineSigner::new([23; 32], Policy::StatelessOnly, 255);
    assert_ne!(wrong_depth.new_lock().script_pubkey(), lock.script_pubkey());

    for (signer, recovered) in [(&mut original, false), (&mut restored, true)] {
        for (path, bytes, sats) in [
            (Path::P521, 132, 739),
            (Path::Shrincs, if recovered { 5777 } else { 548 }, if recovered { 6368 } else { 1139 }),
        ] {
            let budget = signer.budget(&lock, path).unwrap();
            assert_eq!(budget.bytes, bytes);
            for available in [65_000, 100_000] {
                let coin = TxOut { value: Amount::from_sat(available), script_pubkey: lock.script_pubkey() };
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
                    .add_recipient(pay.clone(), amount)
                    .drain_to(change.script_pubkey())
                    .fee_rate(FeeRate::from_sat_per_vb(4).unwrap());
                let plan = builder.finish();
                if available == 65_000 && bytes == 5777 {
                    assert!(matches!(plan, Err(bdk_wallet::error::CreateTxError::CoinSelection(_))));
                    println!("65,000 sats cannot cover a recovered SHRINCS payment of 60,000 sats");
                    continue;
                }
                let plan = plan.unwrap();
                assert_eq!(plan.fee().unwrap().to_sat(), sats);
                if available == 65_000 {
                    continue;
                }
                let psbt = plan.serialize();
                assert!(signer.sign(&change, path, &psbt, bytes).is_err());
                assert!(signer.sign(&lock, path, &psbt, bytes - 1).is_err());
                assert_eq!(signer.budget(&lock, path).unwrap().bytes, bytes);
                let (mut tx, fee) = signer.sign(&lock, path, &psbt, bytes).unwrap();
                assert_eq!(signer.sign(&lock, path, &psbt, bytes).unwrap().0, tx);
                assert_eq!(fee.to_sat(), sats);
                assert_eq!(tx.weight().to_wu(), sats);
                assert_eq!(tx.output[0], TxOut { value: amount, script_pubkey: pay.clone() });
                assert_eq!(tx.output[1].script_pubkey, change.script_pubkey());
                let mut witness = tx.input[0].witness.to_vec();
                assert_eq!(witness[0].len(), bytes);
                assert_eq!(witness[1][0], if path == Path::P521 { 66 } else { 48 });
                assert_eq!((witness[2].len(), witness[2][0]), (33, 0xc3));
                assert_eq!(tx.input[0].witness.size() as u64 - 1, budget.weight.to_wu());
                println!("{path:?}, recovered={recovered}, {bytes} bytes, {sats} sat, {} vB", tx.vsize());
                for item in 0..3 {
                    witness[item][1] ^= 1;
                    tx.input[0].witness = Witness::from_slice(&witness);
                    assert!(check_input(&tx, 0, std::slice::from_ref(&coin)).is_err());
                    witness[item][1] ^= 1;
                }
                tx.input[0].witness = Witness::from_slice(&witness);
                tx.output[0].value = Amount::from_sat(1);
                assert!(check_input(&tx, 0, &[coin]).is_err());
            }
        }
    }
}

#[test]
fn signer_accepts_both_p2mr_change_policies() {
    use bdk_wallet::bitcoin::WitnessVersion;

    let seed = [37; 32];
    let mut signer = OfflineSigner::new(seed, Policy::Stateful, 31);
    let lock = signer.new_lock();
    let expected_change = signer.new_lock().script_pubkey();
    let path = Path::Shrincs;

    // Two versions of the same payment differ only in the change script.
    let mut wallet = OfflineSigner::new(seed, Policy::StatelessOnly, 31);
    let coin = TxOut { value: Amount::from_sat(100_000), script_pubkey: wallet.new_lock().script_pubkey() };
    let payment = TxOut {
        value: Amount::from_sat(60_000),
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20])),
    };
    let backed = wallet.new_lock().script_pubkey();
    let standalone = wallet.new_secp_lock().script_pubkey();
    for (change, keeps_policy) in [(backed, true), (standalone, false)] {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                ..Default::default()
            }],
            output: vec![payment.clone(), TxOut { value: Amount::from_sat(38_000), script_pubkey: change }],
        };
        let mut plan = psbt::Psbt::from_unsigned_tx(tx).unwrap();
        plan.inputs[0].witness_utxo = Some(coin.clone());

        let bytes = signer.budget(&lock, path).unwrap().bytes;
        let (signed, _) = signer.sign(&lock, path, &plan.serialize(), bytes).unwrap();
        check_input(&signed, 0, std::slice::from_ref(&coin)).unwrap();
        assert_eq!(signed.output, plan.unsigned_tx.output);
        let change = &signed.output[1].script_pubkey;
        assert_eq!(change.witness_version(), Some(WitnessVersion::V2));
        assert_eq!(change.len(), 34);
        assert_eq!(*change == expected_change, keeps_policy);
    }
}

#[test]
fn replacement_after_state_loss() {
    for (sats, seed) in [(20_000, 44), (60_000, 45)] {
        let master = Xpriv::new_master(Network::Signet, &[1; 32]).unwrap();
        let mut host = Wallet::create_single(Bip84(master, KeychainKind::External))
            .network(Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let mut signer = OfflineSigner::new([seed; 32], Policy::Stateful, 31);
        let lock = signer.new_lock();
        let change = signer.new_lock();
        let coin = TxOut { value: Amount::from_sat(100_000), script_pubkey: lock.script_pubkey() };
        let parent = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
                ..Default::default()
            }],
            output: vec![coin.clone()],
        };
        let point = OutPoint::new(parent.compute_txid(), 0);
        let input = psbt::Input {
            non_witness_utxo: Some(parent.clone()),
            witness_utxo: Some(coin.clone()),
            ..Default::default()
        };
        let recipient = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20]));
        let amount = Amount::from_sat(sats);
        let path = Path::Shrincs;
        let first = signer.budget(&lock, path).unwrap();
        let mut builder = host.build_tx();
        builder
            .add_foreign_utxo_with_sequence(point, input.clone(), first.weight, Sequence::ENABLE_RBF_NO_LOCKTIME)
            .unwrap()
            .manually_selected_only()
            .ordering(TxOrdering::Untouched)
            .add_recipient(recipient.clone(), amount)
            .drain_to(change.script_pubkey())
            .fee_rate(FeeRate::from_sat_per_vb(5).unwrap());
        let plan = builder.finish().unwrap().serialize();
        let (original, fee) = signer.sign(&lock, path, &plan, first.bytes).unwrap();
        assert_eq!((fee.to_sat(), original.weight().to_wu(), original.vsize()), (1425, 1139, 285));
        let mut update = Update::default();
        update.tx_update.seen_ats.insert((parent.compute_txid(), 1));
        update.tx_update.seen_ats.insert((original.compute_txid(), 2));
        update.tx_update.txs.extend([parent.into(), original.clone().into()]);
        host.apply_update(update).unwrap();
        assert_eq!(signer.budget(&lock, path).unwrap().bytes, 564);
        signer.restore_from_seed();
        let next = signer.budget(&lock, path).unwrap();
        assert_eq!(next.bytes, 5777);
        let target = FeeRate::from_sat_per_vb(10).unwrap();
        for refresh in [false, true] {
            let mut bump = host.build_fee_bump(original.compute_txid()).unwrap();
            if refresh {
                bump.add_foreign_utxo_with_sequence(point, input.clone(), next.weight, original.input[0].sequence)
                    .unwrap();
            }
            bump.manually_selected_only()
                .ordering(TxOrdering::Untouched)
                .set_recipients(vec![(recipient.clone(), amount)])
                .drain_to(change.script_pubkey())
                .nlocktime(original.lock_time)
                .fee_rate(target);
            let plan = bump.finish().unwrap().serialize();
            assert!(signer.sign(&lock, path, &plan, first.bytes).unwrap_err().contains("SizeChanged"));
            // A correct declaration to the signer alone cannot repair a fee set from stale weight.
            let (tx, paid) = signer.sign(&lock, path, &plan, next.bytes).unwrap();
            assert_eq!(tx.input[0].previous_output, point);
            assert_eq!(tx.output[0], original.output[0]);
            assert_eq!(tx.output[1].script_pubkey, change.script_pubkey());
            assert_eq!(tx.vsize(), 1592);
            let rate = paid.to_sat() as f64 / tx.vsize() as f64;
            println!("payment {sats}, refresh={refresh}, {} sat, {} vB, {rate:.4} sat/vB", paid.to_sat(), tx.vsize());
            assert_eq!(paid.to_sat(), if refresh { 15920 } else { 2860 });
            if refresh {
                assert_eq!(paid, target.fee_wu(tx.weight()).unwrap());
            } else {
                assert!(paid * (original.vsize() as u64) < fee * tx.vsize() as u64);
            }
        }
    }
}

#[test]
fn deep_signatures_use_the_draft_index_width() {
    use shrincs::{shrincs_keygen, shrincs_sign_encoded, shrincs_verify_encoded, Encoding, TreeStructure};
    let tree = TreeStructure::unbalanced(255);
    let (secret, public) = shrincs_keygen(&[71; 48], tree.to_bytes()).unwrap();
    let msg = [19; 32];
    let ctx = b"bitcoin/tapscript";
    for (counter, size) in [(31, 1047), (32, 1063), (254, 4615), (255, 4615)] {
        let encoding = Encoding::Bip363;
        assert_eq!(encoding.signature_size(tree, Some(counter)), size);
        let sig = shrincs_sign_encoded(&msg, ctx, &secret, Some(counter), None, encoding).unwrap();
        assert_eq!(sig.len(), size);
        assert!(shrincs_verify_encoded(&msg, &sig, ctx, &public, encoding));
        assert_eq!(shrincs::shrincs_verify(&msg, &sig, ctx, &public), counter == 31);
        if counter >= 32 {
            let mut padded = sig;
            let extra = shrincs::signature_size(tree, Some(counter)) - size;
            padded.splice(17..17, vec![0; extra]);
            assert!(shrincs::shrincs_verify(&msg, &padded, ctx, &public));
            assert!(!shrincs_verify_encoded(&msg, &padded, ctx, &public, encoding));
        }
    }
}

#[test]
fn bare_secp256k1_key_uses_bip340_in_the_same_leaf_version() {
    use bdk_shrincs_walkthrough::shrincsnet::hash_to_sign;
    use bdk_wallet::bitcoin::{
        opcodes::all::OP_CHECKSIG,
        script::Builder,
        secp256k1::{Keypair, Message, Secp256k1},
        sighash::TapSighashType,
        taproot::{LeafVersion, TapLeafHash},
        WitnessProgram, WitnessVersion,
    };

    let secp = Secp256k1::new();
    let pair = Keypair::from_seckey_slice(&secp, &[31; 32]).unwrap();
    let script = Builder::new().push_x_only_key(&pair.x_only_public_key().0).push_opcode(OP_CHECKSIG).into_script();
    let leaf = TapLeafHash::from_script(&script, LeafVersion::from_consensus(0xc2).unwrap());
    let program = WitnessProgram::new(WitnessVersion::V2, leaf.as_byte_array()).unwrap();
    let coins = [TxOut { value: Amount::from_sat(100_000), script_pubkey: ScriptBuf::new_witness_program(&program) }];
    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0), ..Default::default() }],
        output: vec![TxOut {
            value: Amount::from_sat(98_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20])),
        }],
    };
    for version in [0, 3, 4] {
        let digest = hash_to_sign(&tx, 0, &coins, leaf, TapSighashType::Default, version).unwrap();
        let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &pair);
        tx.input[0].witness = Witness::from_slice(&[sig.as_ref().as_slice(), script.as_bytes(), &[0xc3]]);
        assert_eq!(check_input(&tx, 0, &coins).is_ok(), version == 0);
    }
}
