//! `cargo run --example shrincsnet`: a coin with an everyday P-521 leaf and a SHRINCS leaf as its
//! backup, spent through each on shrincsnet for its node to check. The spends themselves are made
//! in `src/shrincsnet.rs`.
//!
//! [shrincsnet](https://shrincsnet.com) is a prototype signet. Its coins are test coins, nobody has
//! reviewed its node, and its site says to expect the rules to change. This follows them as they
//! are at commit `52785a9` of `shrincsnet/bitcoin-dev` (branch `26-12-08-p2mr-shrincs-p521`), so
//! one day it will stop working. Neither `cargo run` nor the tests need it. Their signet started
//! over on 2026-12-09.
//!
//! One run, start to finish: make the keys, ask the faucet to pay their address, wait for the
//! coin, spend it through its P-521 leaf, then spend the change of that through its SHRINCS leaf.
//! An output is spent once, so the two leaves are shown on two coins locked the same way. Each
//! spend goes out twice. First with one bit of its signature changed, which their node must
//! refuse, then as it is.
//! Pass `-- --hybrid` to require a secp256k1 signature alongside P-521 on the everyday leaf.
//! The example then submits a broken copy of each component before the valid spend.
//! Pass `-- --hashcover` instead for Hashcover's backup leaf, which their node enforces from block
//! 1850: `<SHRINCS key> OP_CHECKSHRINCS` in an ordinary tapscript leaf (`0xC0`), signed under the
//! context `bitcoin/tapscript` with the default hash type. The everyday leaf, BDK's calls and the
//! signer's question about the size are the same.
//!
//! Their node has a Tripwire that turns the P-521 leaf off for good, for everyone. Once it is
//! tripped only the backup is left, so the run goes straight to it.
//!
//! DEMOWARE. Never for real funds.

use std::thread::sleep;
use std::time::{Duration, Instant};

use bdk_shrincs_walkthrough::shrincsnet::{spend_p521, spend_shrincs, Coin, Lock, CONTEXT, HASHCOVER_CONTEXT};
use bdk_shrincs_walkthrough::signer::{Policy, Signer};
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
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

/// What the faucet is asked for, and what each of the two spends pays on. The rest, less the fee,
/// is change.
const ASK: u64 = 100_000;
const PAY: [u64; 2] = [60_000, 20_000];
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
    if response.status_code == 200 {
        return Ok((200, body));
    }
    // A refusal is a line of text. A server that is down answers with a page: its start is enough.
    let start: String = body.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect();
    Ok((response.status_code, start))
}

/// The faucet asks for a little work first: a nonce that gives `sha256("<challenge>:<nonce>")` a
/// number of leading zero bits.
fn ask_faucet(address: &str) -> Result<String, String> {
    let (status, body) = http(&format!("{FAUCET}/api/challenge"), None)?;
    if status != 200 {
        return Err(format!("faucet answered {status}: {body}"));
    }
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

/// A transaction, once the explorer has it.
fn transaction(txid: &str) -> Result<Option<Transaction>, String> {
    let (status, body) = http(&format!("{EXPLORER}/api/tx/{txid}/hex"), None)?;
    if status != 200 {
        return Ok(None);
    }
    deserialize_hex(&body).map(Some).map_err(|e| format!("explorer: {e}: {body}"))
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

/// The explorer gives the script error when their node refuses a spend, or just Core's RPC_VERIFY_REJECTED code.
fn node_refused(status: i32, body: &str) -> bool {
    if status != 400 {
        return false;
    }
    let response: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let rpc_error = response["error"].as_str().and_then(|s| s.strip_prefix("sendrawtransaction RPC error: "));
    let rpc_error = rpc_error.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    rpc_error.is_some_and(|e| e["code"].as_i64() == Some(-26)) || body.contains("script-verify-flag-failed")
}

/// Hands a transaction to their node, through the explorer. `Ok` is its txid, `Err` the node's refusal.
fn broadcast(tx: &Transaction) -> Result<Result<String, String>, String> {
    let (status, body) = http(&format!("{EXPLORER}/api/tx"), Some(("text/plain", serialize_hex(tx))))?;
    if node_refused(status, &body) {
        return Ok(Err(body));
    }
    if status == 200 && body == tx.compute_txid().to_string() {
        Ok(Ok(body))
    } else {
        Err(format!("unexpected broadcast response {status}: {body}"))
    }
}

/// Whether their node's Tripwire is tripped, which ends every spend through a P-521 leaf.
fn tripwire_tripped() -> Result<bool, String> {
    let (status, body) = http(&format!("{EXPLORER}/api/v1/p2mr/tripwire"), None)?;
    let answer: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    answer["tripped"].as_bool().ok_or_else(|| format!("explorer answered {status} about the Tripwire: {body}"))
}

/// Flips one bit in each selected signature separately, then submits the original.
fn send(tx: &Transaction, fee: Amount, witness: &str, corruptions: &[(usize, &str)]) -> Result<(), String> {
    let items = tx.input[0].witness.to_vec();
    let sizes: Vec<usize> = items.iter().map(Vec::len).collect();
    line("witness", format!("{sizes:?} bytes: {witness}"));
    line(
        "spend",
        format!("{} vB, fee {} sats ({:.2} sat/vB)", tx.vsize(), fee.to_sat(), fee.to_sat() as f64 / tx.vsize() as f64),
    );
    line("", "passes this demo's own reading of their rules");

    for &(offset, scheme) in corruptions {
        let mut broken = tx.clone();
        let mut broken_items = items.clone();
        broken_items[0][offset] ^= 1;
        broken.input[0].witness = Witness::from_slice(&broken_items);
        match broadcast(&broken)? {
            Err(refusal) => line("one bit off", format!("{scheme}: their node refused it -> {refusal}")),
            Ok(txid) => return Err(format!("their node took a spend with a broken signature: {txid}")),
        }
    }
    let txid = broadcast(tx)?.map_err(|refusal| format!("their node refused the spend -> {refusal}"))?;
    line("as it is", format!("their node accepted it: {txid}"));
    let (status, _) = http(&format!("{EXPLORER}/api/tx/{txid}"), None)?;
    line("explorer", format!("{EXPLORER}/tx/{txid}{}", if status == 200 { "" } else { " (not showing yet)" }));
    Ok(())
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (hybrid, hashcover) = match (args.next().as_deref(), args.next()) {
        (None, None) => (false, false),
        (Some("--hybrid"), None) => (true, false),
        (Some("--hashcover"), None) => (false, true),
        _ => return Err("usage: cargo run --example shrincsnet [-- --hybrid | --hashcover]".into()),
    };
    let everyday = if hybrid { "P-521 + secp256k1" } else { "P-521" };
    let backup = if hashcover { "Hashcover SHRINCS" } else { "SHRINCS" };
    println!("A coin with a {everyday} leaf and a {backup} leaf, spent through each on shrincsnet.");
    println!("A prototype signet with test coins. DEMOWARE: never for real funds.\n");

    println!("1. THE KEYS AND THEIR ADDRESS");
    // A new seed each run. The signer's count of used one-time keys lives only as long as the run does.
    let mut seed = [0u8; 32];
    thread_rng().fill_bytes(&mut seed);
    let context = if hashcover { HASHCOVER_CONTEXT } else { CONTEXT };
    let mut signer = Signer::new(seed, Policy::Stateful).with_context(context);
    // Three locks, each on a P-521 key and a SHRINCS key of its own: the faucet's coin, the
    // change of the first spend, the change of the second.
    let mut new_lock = || {
        let p521 = signer.new_p521_key();
        let shrincs = signer.new_key();
        if hybrid {
            Lock::for_hybrid_keys(&p521, signer.new_secp256k1_key(), &shrincs)
        } else if hashcover {
            Lock::for_hashcover_keys(&p521, &shrincs)
        } else {
            Lock::for_keys(&p521, &shrincs)
        }
    };
    let (lock, second_lock, last_lock) = (new_lock(), new_lock(), new_lock());
    line("lock", "P2MR: OP_2 and the root of a tree of two leaves");
    let backup_script = if hashcover { "<SHRINCS key> OP_CHECKSHRINCS (0xC0)" } else { "<SHRINCS key> OP_CHECKSIG" };
    line("", format!("everyday: <{everyday} key> OP_CHECKSIG   backup: {backup_script}"));
    line("address", lock.address().to_string());

    println!("\n2. THE FAUCET PAYS IT");
    let paid = match ask_faucet(&lock.address().to_string()) {
        Ok(txid) => {
            line("faucet", format!("paid {ASK} sats in {txid}"));
            Some(txid)
        }
        Err(refused) => {
            line("faucet", refused);
            line("", format!("pay it by hand to go on: {FAUCET}/?address={}", lock.address()));
            None
        }
    };
    // The coin is read from the faucet's own transaction. Only a coin paid by hand is looked up by
    // address, which their explorer does not always answer.
    let started = Instant::now();
    let mut waiting_on = String::new();
    let mut coin = loop {
        let found = match &paid {
            Some(txid) => match transaction(txid) {
                Ok(Some(tx)) => {
                    break Coin::paid_by(&tx, &lock).ok_or(format!("{txid} does not pay {}", lock.address()))?
                }
                other => other.map(|_| None),
            },
            None => find_coin(&lock),
        };
        let reason = match found {
            Ok(Some(coin)) => break coin,
            Ok(None) => "the explorer does not show the coin yet".to_string(),
            Err(error) => error,
        };
        if started.elapsed() > WAIT {
            return Err(reason);
        }
        // Said once for each reason, not once for each try.
        if reason != waiting_on {
            line("waiting", format!("{reason} (trying for up to {} minutes)", WAIT.as_secs() / 60));
            waiting_on = reason;
        }
        sleep(Duration::from_secs(3));
    };
    line("coin", format!("{} sats at {}", coin.txout.value.to_sat(), coin.outpoint));

    let mut host = Wallet::create(EXTERNAL, INTERNAL)
        .network(Network::Signet)
        .create_wallet_no_persist()
        .map_err(|e| e.to_string())?;
    let pay_to = host.peek_address(KeychainKind::External, 0).script_pubkey();
    let fee_rate = FeeRate::from_sat_per_vb(5).expect("valid fee rate");
    let [first, second] = PAY.map(Amount::from_sat);

    let signing_key = if hybrid { "THE HYBRID KEY" } else { "THE P-521 KEY" };
    println!("\n3. THE EVERYDAY SPEND: BDK BUILDS, {signing_key} SIGNS, THEIR NODE CHECKS");
    let tripped = tripwire_tripped()?;
    if tripped {
        line("tripwire", "tripped: their node refuses every spend through a P-521 leaf from here on");
        line("", "the faucet's coin goes through its backup leaf below");
    } else {
        line("tripwire", "not tripped: their node still takes spends through a P-521 leaf");
        let size = if hybrid { 196 } else { 132 };
        line("size", format!("{size} bytes, always: BDK is given the weight and the signer is not asked"));
        let (tx, fee) = spend_p521(&mut host, &signer, &coin, pay_to.clone(), first, &second_lock, fee_rate)?;
        let corruptions: &[(usize, &str)] =
            if hybrid { &[(0, "secp256k1"), (100, "P-521")] } else { &[(100, "P-521")] };
        send(&tx, fee, "signature, leaf script, control block", corruptions)?;
        coin = Coin::paid_by(&tx, &second_lock).ok_or("the spend has no change")?;
    }

    println!("\n4. THE BACKUP SPEND: BDK BUILDS, THE SHRINCS KEY SIGNS, THEIR NODE CHECKS");
    line("coin", format!("{} sats at {}, locked the same way", coin.txout.value.to_sat(), coin.outpoint));
    let size = signer.next_signature_size(&coin.lock.shrincs_key).map_err(|refused| format!("{refused:?}"))?;
    line("size", format!("{size} bytes, says the signer: BDK cannot know it without asking"));
    let (tx, fee) = spend_shrincs(&mut host, &mut signer, &coin, pay_to, second, &last_lock, fee_rate)?;
    let witness = if hashcover {
        "signature (default hash type, no byte), leaf script, control block"
    } else {
        "signature and its hash type, leaf script, control block"
    };
    send(&tx, fee, witness, &[(100, "SHRINCS")])?;

    if tripped {
        println!("\nshrincsnet's prototype node accepted the backup spend. The P-521 spend was not sent.");
    } else {
        println!("\nshrincsnet's prototype node accepted both spends. No other node knows these rules.");
    }
    Ok(())
}

/// Only a script error or Core's precise refusal code in a 400 counts as their node refusing the spend.
#[test]
fn the_explorer_reports_their_nodes_refusal() {
    let refused = r#"{"error":"sendrawtransaction RPC error: {\"code\":-26}"}"#;
    for (status, body, expected) in [
        (400, refused, true),
        (502, refused, false),
        (400, r#"{"error":"{\"code\":-26}"}"#, false),
        (400, r#"{"error":"sendrawtransaction RPC error: {\"code\":-25}"}"#, false),
        (400, r#"{"error":"sendrawtransaction RPC error: {\"code\":-260}"}"#, false),
        (400, "<html>Bad request</html>", false),
        (400, "mandatory-script-verify-flag-failed (Invalid P-521 Schnorr signature)", true),
    ] {
        assert_eq!(node_refused(status, body), expected, "{status}: {body}");
    }
}
