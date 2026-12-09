//! `cargo run --example shrincsnet`: the walkthrough's SHRINCS spend, sent to shrincsnet for its
//! node to check. The spend itself is made in `src/shrincsnet.rs`.
//!
//! [shrincsnet](https://shrincsnet.com) is a prototype signet. Its coins are test coins, nobody has
//! reviewed its node, and its site says to expect the rules to change. This follows them as they
//! are at commit `1a04e67` of `shrincsnet/bitcoin-dev` (branch `26-12-08-p2mr-shrincs-p521`), so
//! one day it will stop working. Neither `cargo run` nor the tests need it.
//!
//! One run, start to finish: make a key, ask the faucet to pay its address, wait for the coin,
//! spend it. The spend goes out twice. First with one bit of its signature changed, which their
//! node must refuse, then as it is.
//!
//! DEMOWARE. Never for real funds.

use std::thread::sleep;
use std::time::{Duration, Instant};

use bdk_shrincs_walkthrough::shrincsnet::{spend, Coin, Lock, CONTEXT};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use bdk_wallet::bitcoin::secp256k1::rand::{thread_rng, RngCore};
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, OutPoint, Transaction, TxOut, Witness};
use bdk_wallet::{KeychainKind, Wallet};

const EXPLORER: &str = "https://mempool.shrincsnet.com";
const FAUCET: &str = "https://faucet.shrincsnet.com";

/// BDK's own test descriptors, as in `cargo run`: an ordinary wallet, used to build the payment
/// and to have an address to pay. Their keys are public, so what is paid there is given away.
const EXTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/0/*)";
const INTERNAL: &str = "wpkh(tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L/84'/1'/0'/1/*)";

/// What the faucet is asked for, and what the spend pays on. The rest, less the fee, is change.
const ASK: u64 = 100_000;
const PAY: u64 = 60_000;
const WAIT: Duration = Duration::from_secs(600);

fn line(label: &str, text: impl AsRef<str>) {
    println!("   {label:<13} {}", text.as_ref());
}

/// A GET or a POST. Returns the status code and the body.
fn http(url: &str, post: Option<(&str, String)>) -> Result<(i32, String), String> {
    let request = match post {
        Some((content_type, body)) => minreq::post(url).with_header("Content-Type", content_type).with_body(body),
        None => minreq::get(url),
    };
    let response = request.with_timeout(30).send().map_err(|e| format!("{url}: {e}"))?;
    let body = response.as_str().map_err(|e| format!("{url}: {e}"))?.trim().to_string();
    Ok((response.status_code, body))
}

/// The faucet asks for a little work first: a nonce that gives `sha256("<challenge>:<nonce>")` a
/// number of leading zero bits.
fn ask_faucet(address: &str) -> Result<String, String> {
    let (_, body) = http(&format!("{FAUCET}/api/challenge"), None)?;
    let asked: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("faucet: {e}: {body}"))?;
    let challenge = asked["challenge"].as_str().ok_or_else(|| format!("faucet gave no challenge: {body}"))?;
    let bits = asked["bits"].as_u64().ok_or_else(|| format!("faucet gave no bits: {body}"))?;
    let zeros = |hash: sha256::Hash| {
        hash.as_byte_array().iter().try_fold(0u64, |total, byte| match byte {
            0 => Ok(total + 8),
            byte => Err(total + u64::from(byte.leading_zeros())),
        })
    };
    let enough = |nonce: &u64| {
        zeros(sha256::Hash::hash(format!("{challenge}:{nonce}").as_bytes())).unwrap_or_else(|total| total) >= bits
    };
    let nonce = (0..u64::MAX).find(enough).ok_or("no nonce found")?.to_string();
    let claim = serde_json::json!({ "address": address, "sats": ASK, "challenge": challenge, "nonce": nonce });
    let (status, body) = http(&format!("{FAUCET}/api/claim"), Some(("application/json", claim.to_string())))?;
    let paid: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    match paid["txid"].as_str() {
        Some(txid) if status == 200 => Ok(txid.to_string()),
        _ => Err(format!("faucet answered {status}: {body}")),
    }
}

/// The first coin the explorer shows on `lock`'s address, confirmed or not.
fn find_coin(lock: &Lock) -> Result<Option<Coin>, String> {
    let (status, body) = http(&format!("{EXPLORER}/api/address/{}/utxo", lock.address()), None)?;
    if status != 200 {
        return Err(format!("explorer answered {status}: {body}"));
    }
    let coins: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("explorer: {e}: {body}"))?;
    let Some(coin) = coins.get(0) else { return Ok(None) };
    let field = |name: &str| coin.get(name).ok_or_else(|| format!("explorer left out {name}: {body}"));
    let txid = field("txid")?.as_str().unwrap_or_default().parse().map_err(|e| format!("explorer: {e}: {body}"))?;
    let vout = field("vout")?.as_u64().ok_or_else(|| format!("explorer: bad vout: {body}"))? as u32;
    let value = field("value")?.as_u64().ok_or_else(|| format!("explorer: bad value: {body}"))?;
    let txout = TxOut { value: Amount::from_sat(value), script_pubkey: lock.script_pubkey.clone() };
    Ok(Some(Coin { outpoint: OutPoint { txid, vout }, txout, lock: lock.clone() }))
}

/// Hands a transaction to their node, through the explorer. `Ok` is its txid, `Err` the node's refusal.
fn broadcast(tx: &Transaction) -> Result<Result<String, String>, String> {
    let (status, body) = http(&format!("{EXPLORER}/api/tx"), Some(("text/plain", serialize_hex(tx))))?;
    Ok(if status == 200 { Ok(body) } else { Err(format!("{status}: {body}")) })
}

fn main() -> Result<(), String> {
    println!("The walkthrough's SHRINCS spend, sent to shrincsnet for its node to check.");
    println!("A prototype signet with test coins. DEMOWARE: never for real funds.\n");

    println!("1. A KEY AND ITS ADDRESS");
    // A new seed each run. The signer's count of used one-time keys lives only as long as the run does.
    let mut seed = [0u8; 32];
    thread_rng().fill_bytes(&mut seed);
    let mut signer = Signer::new(seed, Policy::Stateful).with_context(CONTEXT);
    let lock = Lock::for_key(&signer.new_key());
    let change = Lock::for_key(&signer.new_key());
    line("lock", "P2MR: OP_2 and the root of a tree with the key's SHRINCS leaf in it twice");
    line("address", lock.address().to_string());

    println!("\n2. THE FAUCET PAYS IT");
    match ask_faucet(&lock.address().to_string()) {
        Ok(txid) => line("faucet", format!("paid {ASK} sats in {txid}")),
        Err(refused) => {
            line("faucet", refused);
            line("", format!("pay it by hand to go on: {FAUCET}/?address={}", lock.address()));
        }
    }
    let started = Instant::now();
    let coin = loop {
        if let Some(coin) = find_coin(&lock)? {
            break coin;
        }
        if started.elapsed() > WAIT {
            return Err("no coin showed up on the address".into());
        }
        sleep(Duration::from_secs(3));
    };
    line("coin", format!("{} sats at {}", coin.txout.value.to_sat(), coin.outpoint));

    println!("\n3. BDK BUILDS, THE SIGNER SIGNS");
    let mut host = Wallet::create(EXTERNAL, INTERNAL)
        .network(Network::Signet)
        .create_wallet_no_persist()
        .map_err(|e| e.to_string())?;
    let pay_to = host.peek_address(KeychainKind::External, 0).script_pubkey();
    let fee_rate = FeeRate::from_sat_per_vb(5).expect("valid fee rate");
    let (tx, fee) = spend(&mut host, &mut signer, &coin, pay_to, Amount::from_sat(PAY), &change, fee_rate)?;
    let sizes: Vec<usize> = tx.input[0].witness.iter().map(<[u8]>::len).collect();
    line("witness", format!("{sizes:?} bytes: signature and its hash type, leaf script, control block"));
    line(
        "spend",
        format!("{} vB, fee {} sats ({:.2} sat/vB)", tx.vsize(), fee.to_sat(), fee.to_sat() as f64 / tx.vsize() as f64),
    );
    line("", "passes this demo's own reading of their rules");

    println!("\n4. THEIR NODE CHECKS IT");
    let mut broken = tx.clone();
    let mut items: Vec<Vec<u8>> = broken.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    items[0][100] ^= 1;
    broken.input[0].witness = Witness::from_slice(&items);
    match broadcast(&broken)? {
        Err(refusal) => line("one bit off", format!("refused -> {refusal}")),
        Ok(txid) => return Err(format!("their node took a spend with a broken signature: {txid}")),
    }
    let txid = broadcast(&tx)?.map_err(|refusal| format!("their node refused the spend -> {refusal}"))?;
    line("as it is", format!("accepted: {txid}"));
    let (status, _) = http(&format!("{EXPLORER}/api/tx/{txid}"), None)?;
    line("explorer", format!("{EXPLORER}/tx/{txid}{}", if status == 200 { "" } else { " (not showing yet)" }));

    println!("\nshrincsnet's prototype node accepted the spend. No other node knows these rules.");
    Ok(())
}
