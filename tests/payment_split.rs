//! Offline signet experiment. Same 100k balance, 60k P2WPKH payment and 4 sat/vB.
//! Distinct keys for every coin. The experimental paths use the original SHRINCSnet rules.
//! No live node, fee estimation service or relay policy involved.
//! Run with `cargo test --offline --locked --test payment_split -- --nocapture`.

use bdk_shrincs_walkthrough::shrincsnet::{check_spend, hash_to_sign, Lock, CONTEXT, SHRINCS_KEY_TYPE};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_shrincs_walkthrough::wallet::check_transaction;
use bdk_wallet::bitcoin::{
    absolute,
    bip32::Xpriv,
    hashes::Hash,
    psbt,
    secp256k1::{rand, schnorr, Message, Secp256k1, XOnlyPublicKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash},
    transaction::Version,
    Amount, FeeRate, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
};
use bdk_wallet::coin_selection::{CoinSelectionAlgorithm, LargestFirstCoinSelection};
use bdk_wallet::{template::Bip86, KeychainKind, TxOrdering, Utxo, Wallet, WeightedUtxo};

#[test]
fn same_balance_different_coin_sizes() {
    let rate = FeeRate::from_sat_per_vb(4).unwrap();
    let recipient = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20]));
    let amount = Amount::from_sat(60_000);
    let balance = Amount::from_sat(100_000);
    let secp = Secp256k1::new();

    // Fees for the requested payment, in sats. None means the payment cannot be built.
    for (count, required, taproot, p521, stateful, stateless) in [
        (1, 1, 569, 739, 1_141, Some(6_370)),
        (5, 4, 1_262, 1_942, 3_550, Some(30_498)),
        (10, 7, 1_955, 3_145, 5_959, None),
    ] {
        let value = Amount::from_sat(balance.to_sat() / count as u64);
        let master = Xpriv::new_master(Network::Signet, &[count as u8; 32]).unwrap();
        let mut wallet = Wallet::create(Bip86(master, KeychainKind::External), Bip86(master, KeychainKind::Internal))
            .network(Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let mut funding = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
                ..Default::default()
            }],
            output: (0..count)
                .map(|_| TxOut {
                    value,
                    script_pubkey: wallet.reveal_next_address(KeychainKind::External).address.script_pubkey(),
                })
                .collect(),
        };
        wallet.apply_unconfirmed_txs([(funding.clone(), 1)]);
        assert_eq!(wallet.balance().total(), balance);
        let mut builder = wallet.build_tx().coin_selection(LargestFirstCoinSelection);
        builder.add_recipient(recipient.clone(), amount).ordering(TxOrdering::Untouched).fee_rate(rate);
        let mut plan = builder.finish().unwrap();
        let fee = plan.fee().unwrap();
        assert_eq!(fee.to_sat(), taproot);
        plan.sign(&master, wallet.secp_ctx()).unwrap();
        assert!(wallet.finalize_psbt(&mut plan, Default::default()).unwrap());
        let tx = plan.extract_tx().unwrap();
        assert_eq!(tx.input.len(), required);
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].script_pubkey, recipient);
        assert_eq!(tx.output[0].value, amount);
        assert!(tx.output[1].script_pubkey.is_p2tr());
        let prevouts: Vec<_> = tx
            .input
            .iter()
            .map(|input| {
                assert_eq!(input.previous_output.txid, funding.compute_txid());
                funding.output[input.previous_output.vout as usize].clone()
            })
            .collect();
        assert_eq!(check_transaction(&tx, &prevouts).unwrap(), fee);
        let mut cache = SighashCache::new(&tx);
        for (i, coin) in prevouts.iter().enumerate() {
            let hash =
                cache.taproot_key_spend_signature_hash(i, &Prevouts::All(&prevouts), TapSighashType::Default).unwrap();
            let key = XOnlyPublicKey::from_slice(&coin.script_pubkey.as_bytes()[2..]).unwrap();
            let sig = schnorr::Signature::from_slice(&tx.input[i].witness[0]).unwrap();
            secp.verify_schnorr(&sig, &Message::from_digest(hash.to_byte_array()), &key).unwrap();
        }
        println!(
            "Taproot, available={count}, selected={required}, {} sat fee, {} WU, {} sat change",
            fee.to_sat(),
            tx.weight().to_wu(),
            tx.output[1].value.to_sat()
        );
        // BDK budgets for an optional sighash byte on each Taproot input.
        assert_eq!(fee.to_sat(), tx.weight().to_wu() + required as u64);

        // A separate synthetic funding transaction for the two-leaf scripts.
        let mut signer = Signer::new([count as u8 + 32; 32], Policy::Stateful).with_context(CONTEXT);
        let locks: Vec<_> = (0..count).map(|_| Lock::for_keys(&signer.new_p521_key(), &signer.new_key())).collect();
        let change = Lock::for_keys(&signer.new_p521_key(), &signer.new_key()).script_pubkey;
        funding.output = locks.iter().map(|lock| TxOut { value, script_pubkey: lock.script_pubkey.clone() }).collect();
        let txid = funding.compute_txid();
        let payment = TxOut { value: amount, script_pubkey: recipient.clone() };
        let base = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![payment.clone()],
        };
        let target = amount + rate.fee_wu(base.weight()).unwrap();
        for (path, bytes, expected_fee) in [
            ("P-521", None, Some(p521)),
            ("first stateful", Some(548), Some(stateful)),
            ("stateless", Some(5777), stateless),
        ] {
            if bytes == Some(5777) {
                signer.restore_from_seed();
            }
            let candidates: Vec<_> = locks
                .iter()
                .enumerate()
                .map(|(i, lock)| {
                    let satisfaction_weight = match bytes {
                        None => lock.p521_satisfaction_weight(),
                        Some(len) => {
                            let size = signer.next_signature_size(&lock.shrincs_key).unwrap();
                            assert_eq!(size, len);
                            lock.shrincs_satisfaction_weight(size)
                        }
                    };
                    WeightedUtxo {
                        satisfaction_weight,
                        utxo: Utxo::Foreign {
                            outpoint: OutPoint::new(txid, i as u32),
                            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                            psbt_input: Box::new(psbt::Input {
                                witness_utxo: Some(funding.output[i].clone()),
                                ..Default::default()
                            }),
                        },
                    }
                })
                .collect();
            // TxBuilder treats foreign inputs as required. Select from optional coins first.
            let selection = LargestFirstCoinSelection.coin_select(
                vec![],
                candidates.clone(),
                rate,
                target,
                &change,
                &mut rand::thread_rng(),
            );
            let sweep = expected_fee.is_none();
            let selected = if sweep {
                let err = selection.unwrap_err();
                assert_eq!(err.available, balance);
                assert_eq!(err.needed.to_sat(), 120_486);
                println!("{count} coins {path}: 60k payment rejected, {err}. Testing a separate sweep.");
                // All inputs still contribute positive value. Spend them all without change
                // to verify how much could actually reach the recipient.
                candidates.iter().map(|c| c.utxo.clone()).collect()
            } else {
                selection.unwrap().selected
            };
            let expected = if bytes == Some(5777) { count } else { required };
            assert_eq!(selected.len(), expected);
            let mut builder = wallet.build_tx().coin_selection(LargestFirstCoinSelection);
            for coin in selected {
                let point = coin.outpoint();
                let input = psbt::Input { witness_utxo: Some(coin.txout().clone()), ..Default::default() };
                builder.add_foreign_utxo(point, input, candidates[point.vout as usize].satisfaction_weight).unwrap();
            }
            builder.manually_selected_only().only_witness_utxo().ordering(TxOrdering::Untouched).fee_rate(rate);
            if sweep {
                builder.drain_to(recipient.clone());
            } else {
                builder.add_recipient(recipient.clone(), amount).drain_to(change.clone());
            }
            let plan = builder.finish().unwrap();
            let fee = plan.fee().unwrap();
            let mut tx = plan.unsigned_tx;
            assert_eq!(tx.input.len(), expected);
            let prevouts: Vec<_> = tx
                .input
                .iter()
                .map(|input| {
                    assert_eq!(input.previous_output.txid, txid);
                    funding.output[input.previous_output.vout as usize].clone()
                })
                .collect();
            // The walkthrough PSBT signer accepts one input. Sign each input here with
            // the same primitives, committing to all prevouts, then verify the entire spend.
            for i in 0..tx.input.len() {
                let lock = &locks[tx.input[i].previous_output.vout as usize];
                let (leaf, kind, version) = match bytes {
                    None => (&lock.p521_leaf, TapSighashType::Default, 0),
                    Some(_) => (&lock.shrincs_leaf, TapSighashType::All, SHRINCS_KEY_TYPE),
                };
                let hash = TapLeafHash::from_script(&leaf.script, LeafVersion::from_consensus(leaf.version).unwrap());
                let msg = hash_to_sign(&tx, i, &prevouts, hash, kind, version).unwrap();
                let sig = match bytes {
                    None => signer.sign_p521(&lock.p521_key, msg).unwrap().to_vec(),
                    Some(len) => {
                        let mut sig = signer.sign(&lock.shrincs_key, msg, len).unwrap();
                        assert_eq!(sig.len(), len);
                        sig.push(kind as u8);
                        sig
                    }
                };
                tx.input[i].witness = Witness::from_slice(&[sig, leaf.script.to_bytes(), leaf.control_block.to_vec()]);
            }
            assert_eq!(check_spend(&tx, &prevouts).unwrap(), fee);
            if bytes == Some(5777) {
                assert!(tx.input.iter().all(|input| input.segwit_weight().to_wu() == 6_032));
            }
            assert_eq!(rate.fee_wu(tx.weight()).unwrap(), fee);
            println!(
                "{path}, available={count}, selected={expected}, {} sat fee, {} WU, {} sat paid, {} sat change",
                fee.to_sat(),
                tx.weight().to_wu(),
                tx.output[0].value.to_sat(),
                tx.output.get(1).map_or(0, |o| o.value.to_sat())
            );
            if sweep {
                assert_eq!(fee.to_sat(), 60_486);
                assert!(tx.input.iter().all(|input| rate.fee_wu(input.segwit_weight()).unwrap() < value));
                assert_eq!(tx.output.len(), 1);
                assert_eq!(tx.output[0].script_pubkey, recipient);
                assert_eq!(tx.output[0].value.to_sat(), 39_514);
            } else {
                assert_eq!(Some(fee.to_sat()), expected_fee);
                assert_eq!(tx.output.len(), 2);
                assert_eq!(tx.output[0], payment);
                assert_eq!(tx.output[1].script_pubkey, change);
            }
        }
    }
}
