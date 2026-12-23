//! Offline timings on deterministic synthetic inputs. Never fund these experimental scripts.

use super::{Policy, Signer};
use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use bdk_wallet::bitcoin::opcodes::all::OP_CHECKSIG;
use bdk_wallet::bitcoin::script::{Builder, PushBytesBuf};
use bdk_wallet::bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bdk_wallet::bitcoin::{Address, Network, ScriptBuf, WitnessProgram, WitnessVersion};
use std::hint::black_box;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

fn timed<T>(f: impl FnOnce() -> T) -> (Duration, T) {
    let start = Instant::now();
    let output = black_box(f());
    (start.elapsed(), output)
}

fn median_ms(label: &str, mut samples: Vec<Duration>) -> f64 {
    samples.sort_unstable();
    let n = samples.len();
    let ms = (samples[(n - 1) / 2] + samples[n / 2]).as_secs_f64() * 500.0;
    println!("{label}: {ms:.6} ms (median of {n})");
    ms
}

fn everyday_signing(hashstone: bool) {
    let mut taproot = Vec::new();
    let mut p521 = Vec::new();
    for n in 1..=600u32 {
        let mut seed = [97; 48];
        seed[..4].copy_from_slice(&n.to_le_bytes());
        let msg = shrincs::hash::sha256(&[&seed]);
        let secp = Secp256k1::new();
        let pair = Keypair::from_seckey_slice(&secp, &seed[..32]).unwrap();
        let digest = Message::from_digest(msg);
        seed[4..8].copy_from_slice(&1u32.to_le_bytes());
        let secret = p521_schnorr::SecretKey::from_seed(&seed);
        let prepared = secret.prepare();
        let bip340 = || timed(|| secp.sign_schnorr_no_aux_rand(black_box(&digest), &pair));
        let tables = || {
            if hashstone {
                (black_box(&prepared).packed_signing_time(black_box(&msg)), None)
            } else {
                let (elapsed, signature) = timed(|| black_box(&prepared).sign(black_box(&msg), &[0; 32]));
                (elapsed, Some(signature))
            }
        };
        let ((a, sig), (b, other)) = if ((n - 1) / 100 + n) % 2 == 0 {
            let p = tables();
            (bip340(), p)
        } else {
            (bip340(), tables())
        };
        secp.verify_schnorr(&sig, &digest, &pair.x_only_public_key().0).unwrap();
        if let Some(signature) = other {
            assert!(p521_schnorr::verify(&secret.public_key(), &msg, &signature));
        }
        if n > 100 {
            taproot.push(a);
            p521.push(b);
        }
    }
    let base = median_ms("BIP340", taproot);
    let table = median_ms("P-521", p521);
    println!("P-521 minus BIP340: {:.6} ms", table - base);
}

/// Prepared-key comparison with the same inputs and sample counts as the original run.
pub fn hashstone_signing() {
    println!("Hashstone packed66, SHAKE256, P-521 tables");
    everyday_signing(true);
}

/// Entry point for the standalone iOS signing comparison.
#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn hashstone_benchmark() {
    hashstone_signing();
}

fn emergency_signature(depth: u8, stateless: bool, trial: u32) -> (Duration, Vec<u8>) {
    let mut seed = [97; 48];
    seed[..4].copy_from_slice(&(18_120_000 + trial).to_le_bytes());
    let msg = shrincs::hash::sha256(&[&seed]);
    seed[4..8].copy_from_slice(&(2 + u32::from(stateless)).to_le_bytes());
    let (secret, public) = shrincs::shrincs_keygen(&seed, [0, depth]).unwrap();
    let counter = (!stateless).then_some(0);
    let (elapsed, sig) = timed(|| shrincs::shrincs_sign(black_box(&msg), b"", &secret, counter, None).unwrap());
    assert_eq!(sig.len(), if stateless { 5777 } else { 548 });
    assert!(shrincs::shrincs_verify(&msg, &sig, b"", &public));
    (elapsed, sig)
}

// These are the synthetic tags of the address experiment, separate from any network's rules.
fn leaf(marker: u8, key: &[u8]) -> TapNodeHash {
    let mut data = PushBytesBuf::new();
    data.push(marker).unwrap();
    data.extend_from_slice(key).unwrap();
    let script = Builder::new().push_slice(data).push_opcode(OP_CHECKSIG).into_script();
    TapLeafHash::from_script(&script, LeafVersion::from_consensus(0xc2).unwrap()).into()
}

fn derive(signer: &mut Signer, index: u32, backup: bool) -> (ScriptBuf, String) {
    let everyday = leaf(0xf1, &signer.make_p521_key_at(index));
    let root = if backup {
        TapNodeHash::from_node_hashes(everyday, leaf(0xf2, &signer.make_key_at(None, index)))
    } else {
        everyday
    };
    let witness = WitnessProgram::new(WitnessVersion::V2, root.as_byte_array()).unwrap();
    let script = ScriptBuf::new_witness_program(&witness);
    let address = Address::from_script(&script, Network::Signet).unwrap().to_string();
    (script, address)
}

fn addresses(seed: u8, depth: u8, backup: bool, count: u32, workers: u32) -> (Duration, sha256::Hash) {
    let new = || Signer::new_with_depth([seed; 32], Policy::StatelessOnly, depth).with_context(b"");
    let start = Instant::now();
    let mut signer = new();
    let list: Vec<_> = if workers == 1 {
        (0..count).map(|i| derive(&mut signer, i, backup)).collect()
    } else {
        let next = AtomicU32::new(0);
        let mut pieces = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            if i >= count {
                                break;
                            }
                            let mut part = new();
                            let entry = derive(&mut part, i, backup);
                            local.push((i, part, entry));
                        }
                        local
                    })
                })
                .collect();
            handles.into_iter().flat_map(|h| h.join().unwrap()).collect::<Vec<_>>()
        });
        pieces.sort_unstable_by_key(|t| t.0);
        pieces
            .into_iter()
            .map(|(_, mut part, entry)| {
                signer.keys.append(&mut part.keys);
                signer.p521_keys.append(&mut part.p521_keys);
                entry
            })
            .collect()
    };
    black_box((&signer, &list));
    let elapsed = start.elapsed();
    assert_eq!(list.len(), count as usize);
    let mut bytes = Vec::new();
    for (script, address) in list {
        bytes.extend(address.as_bytes());
        bytes.extend(script.as_bytes());
    }
    (elapsed, sha256::Hash::hash(&bytes))
}

/// Run the signing and single-address measurements. Full runs also time 1,000-address batches.
pub fn run(depth: u8, full: bool) {
    let sha = if cfg!(feature = "sha2-011") { "0.11.1" } else { "0.10.9" };
    println!("SHRINCS depth {depth}, sha2 {sha}, P-521 tables, synthetic signet addresses");
    everyday_signing(false);
    let mut first = Vec::new();
    let mut stateless = Vec::new();
    for trial in 0..=20 {
        for mode in [trial % 2 == 1, trial % 2 == 0] {
            let (elapsed, _) = emergency_signature(depth, mode, trial);
            if trial > 0 {
                if mode {
                    stateless.push(elapsed);
                } else {
                    first.push(elapsed);
                }
            }
        }
    }
    median_ms("First stateful SHRINCS", first);
    median_ms("Stateless SHRINCS", stateless);

    for backup in [false, true] {
        let name = if backup { "P-521 + SHRINCS" } else { "P-521" };
        let mut single = Vec::new();
        for trial in 0..=21 {
            let (elapsed, _) = addresses(154 + trial, depth, backup, 1, 1);
            if trial > 0 {
                single.push(elapsed);
            }
        }
        median_ms(&format!("{name}, 1 address"), single);
        if !full {
            continue;
        }
        let mut sequential = Vec::new();
        let mut parallel = Vec::new();
        for trial in 0..=4 {
            let count = if trial == 0 { 12 } else { 1000 };
            let batch = |workers| addresses(150 + trial, depth, backup, count, workers);
            let (elapsed, digest) = batch(1);
            if trial > 0 {
                sequential.push(elapsed);
            }
            if !backup || cfg!(feature = "sha2-011") {
                let (elapsed, parallel_digest) = batch(6);
                assert_eq!(digest, parallel_digest);
                if trial > 0 {
                    parallel.push(elapsed);
                }
            }
            if trial == 1 {
                println!("{name}, first batch SHA-256: {digest}");
            }
        }
        median_ms(&format!("{name}, 1,000 sequential"), sequential);
        if !parallel.is_empty() {
            median_ms(&format!("{name}, 1,000 with six workers"), parallel);
        }
    }
}

/// Entry point for a release static library linked into an iOS benchmark app.
#[cfg(target_os = "ios")]
#[no_mangle]
pub extern "C" fn walkthrough_benchmark(depth: u8, full: bool) {
    run(depth, full);
}

#[test]
fn phone_fixtures_match() {
    // SHA-256 of the two warmup signatures and first measured address || script on both phones.
    for (depth, first, stateless, address) in [
        (
            31,
            "0aa856029a5e3bfa48281020bf0d79d7ecbe7a2b4b5062ee2d406fae9fb2ed7b",
            "0ac3416964ad8f604ec7998d20e039c12797f5e768c47168fda64d66dcb9fa6e",
            "a790067fec9d793a0e4ee483d6089615b884aaf30ace8192a44c27a8e2d82292",
        ),
        (
            255,
            "54e20d3211c40e505d469e1329e26f1680e1c26d51b9cf49660ccd9fbd119ec7",
            "184450c9052f004e39f52337a5755e508fbeedcaf5bfa3e630695de127d80c31",
            "ae31971ebadbb3d06eafdfdc9195857875c87f0772be51223704dede382ff196",
        ),
    ] {
        assert_eq!(sha256::Hash::hash(&emergency_signature(depth, false, 0).1).to_string(), first);
        assert_eq!(sha256::Hash::hash(&emergency_signature(depth, true, 0).1).to_string(), stateless);
        assert_eq!(addresses(155, depth, true, 1, 1).1.to_string(), address);
        for backup in [false, true] {
            assert_eq!(addresses(151, depth, backup, 4, 1).1, addresses(151, depth, backup, 4, 6).1);
        }
    }
}
