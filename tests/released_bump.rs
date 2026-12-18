//! Offline counterpart to [FND-039468](https://shrincs.review/findings/FND-039468/) by octal-crypto.
//! Released bdk_wallet 3.2.1 builds the replacements. The walkthrough signs and verifies them.
//! No relay policy is tested.

use bdk_shrincs_walkthrough::shrincsnet::{check_spend, sign_shrincs, spend_shrincs, Coin, Lock, CONTEXT};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{
    absolute, psbt, transaction, Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
    WPubkeyHash,
};
use bdk_wallet::template::Bip84;
use bdk_wallet::{KeychainKind, TxOrdering, Update, Wallet};

#[test]
fn a_foreign_p2mr_bump_needs_the_new_weight_after_state_loss() {
    for (sats_to_send, seed) in [(20_000, 2), (60_000, 5)] {
        println!("Payment of {sats_to_send} sats");
        // The coordinator has the parent transaction but no descriptor for the coin.
        let master = Xpriv::new_master(Network::Signet, &[1; 32]).unwrap();
        let mut host = Wallet::create_single(Bip84(master, KeychainKind::External))
            .network(Network::Signet)
            .create_wallet_no_persist()
            .unwrap();
        let mut signer = Signer::new([seed; 32], Policy::Stateful).with_context(CONTEXT);
        let lock = Lock::for_keys(&signer.new_p521_key(), &signer.new_key());
        let change = Lock::for_keys(&signer.new_p521_key(), &signer.new_key());
        let parent = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([3; 32]), 0),
                ..Default::default()
            }],
            output: vec![TxOut { value: Amount::from_sat(100_000), script_pubkey: lock.script_pubkey.clone() }],
        };
        let coin = Coin::paid_by(&parent, &lock).unwrap();
        assert!(!host.is_mine(coin.txout.script_pubkey.clone()));
        let recipient = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20]));
        let amount = Amount::from_sat(sats_to_send);
        let initial_size = signer.next_signature_size(&lock.shrincs_key).unwrap();
        assert_eq!(initial_size, 548);
        let (original, original_fee) = spend_shrincs(
            &mut host,
            &mut signer,
            &coin,
            recipient.clone(),
            amount,
            &change,
            FeeRate::from_sat_per_vb(5).unwrap(),
        )
        .unwrap();
        assert_eq!(original.input[0].witness.nth(0).unwrap().len(), initial_size + 1);
        let mut update = Update::default();
        update.tx_update.seen_ats.insert((parent.compute_txid(), 1));
        update.tx_update.seen_ats.insert((original.compute_txid(), 2));
        update.tx_update.txs.extend([parent.clone().into(), original.clone().into()]);
        host.apply_update(update).unwrap();

        signer.restore_from_seed();
        let size = signer.next_signature_size(&lock.shrincs_key).unwrap();
        assert_eq!(size, 5777);
        let target = FeeRate::from_sat_per_vb(10).unwrap();
        let mut signed = vec![("original", original.clone(), original_fee, 1427, 1141)];
        for refresh in [false, true] {
            let mut builder = host.build_fee_bump(original.compute_txid()).unwrap();
            if refresh {
                // Replace the inferred weight of the same input before BDK sets the fee.
                let input = psbt::Input {
                    non_witness_utxo: Some(parent.clone()),
                    witness_utxo: Some(coin.txout.clone()),
                    ..Default::default()
                };
                let weight = lock.shrincs_satisfaction_weight(size);
                builder
                    .add_foreign_utxo_with_sequence(coin.outpoint, input, weight, original.input[0].sequence)
                    .unwrap();
            }
            builder
                .manually_selected_only()
                .ordering(TxOrdering::Untouched)
                .set_recipients(vec![(recipient.clone(), amount)])
                .drain_to(change.script_pubkey.clone())
                .nlocktime(original.lock_time)
                .fee_rate(target);
            let plan = builder.finish().unwrap();
            let bytes = plan.serialize();
            if !refresh {
                // The size check rejects a stale declaration. Supplying the right size to the signer
                // alone does not change the fee already committed to by this unsigned transaction.
                let refusal = sign_shrincs(&mut signer, &bytes, &lock, initial_size).unwrap_err();
                assert!(refusal.contains("SizeChanged { now: 5777 }"), "{refusal}");
                println!("{refusal}");
            }
            let (tx, fee) = sign_shrincs(&mut signer, &bytes, &lock, size).unwrap();
            assert_eq!(tx.compute_txid(), plan.unsigned_tx.compute_txid());
            assert_eq!(tx.input[0].witness.nth(0).unwrap().len(), size + 1);
            if refresh {
                assert_eq!(fee, target.fee_wu(tx.weight()).unwrap());
                signed.push(("refreshed", tx, fee, 15925, 6370));
            } else {
                assert!(fee > original_fee);
                assert!(fee * (original.vsize() as u64) < original_fee * tx.vsize() as u64);
                signed.push(("previous weight", tx, fee, 2865, 6370));
            }
        }

        for (case, tx, fee, sats, wu) in signed {
            assert_eq!(tx.input.len(), 1);
            assert_eq!(tx.input[0].previous_output, coin.outpoint);
            assert_eq!(tx.input[0].sequence, original.input[0].sequence);
            assert_eq!(tx.lock_time, original.lock_time);
            assert_eq!(tx.version, original.version);
            assert_eq!(tx.output.len(), 2);
            assert_eq!(tx.output[0], TxOut { script_pubkey: recipient.clone(), value: amount });
            assert_eq!(tx.output[1].script_pubkey, change.script_pubkey);
            assert_eq!(check_spend(&tx, std::slice::from_ref(&coin.txout)).unwrap(), fee);
            assert_eq!(fee, coin.txout.value - amount - tx.output[1].value);
            assert_eq!((fee.to_sat(), tx.weight().to_wu()), (sats, wu));
            let rate = fee.to_sat() as f64 / tx.vsize() as f64;
            println!("{case}: {sats} sat, {wu} WU, {} vB, {rate:.4} sat/vB, wtxid {}", tx.vsize(), tx.compute_wtxid());
        }
    }
}
