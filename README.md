# bdk-shrincs-walkthrough

**Demo only. Not for real funds.**

A small experiment to see what works and what breaks when a BDK wallet receives, spends and fee-bumps
coins locked to [SHRINCS](https://github.com/SHRINCS/shrincs-bip) keys (hash-based, post-quantum) held by a
signer, not by the wallet. It uses `bdk_wallet 3.2.1` as released.

(It isn't a design proposal, it's something concrete for me to look at BDK, rust-miniscript, rust-bitcoin
and signers: where things play nice, where they don't, and what needs to change where.)

```bash
cargo run
cargo test --workspace
```

### Offline Hashstone experiment

**Never fund these scripts.** The original walkthrough and SHRINCSnet use a 49-byte
flagged SHRINCS key in a `0xc2` leaf. Under the [December 22 Hashstone draft](https://github.com/bitcoin-hashstone/bips/blob/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-tapscript-c2.md#signature-check),
that length means an unknown key type. A nonempty signature satisfies its check without
SHRINCS verification. The Hashstone wallet refuses that script. Deployment is undecided.

```bash
cargo test --locked --test hashstone_vectors
cargo test --locked --test hashstone -- --nocapture
cargo run --release --locked --features benchmarks,sha2-011 --example benchmarks -- --hashstone
```

[The experiment](src/hashstone.rs) compares two synthetic signet
[P2MR](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) outputs.
One has a single secp256k1 leaf. The other has separate P-521 and SHRINCS leaves.
Each `0xc2` script pushes a bare key followed by `OP_CHECKSIG`. Key length selects
the scheme. The signer uses default sighash with no trailing byte.

| Path | Key | Sighash key version | Signature |
| --- | ---: | ---: | ---: |
| Standalone secp256k1 (BIP340) | 32 bytes | `0x00` | 64 bytes |
| P-521 | 66 bytes | `0x04` | 132 bytes |
| Stateful SHRINCS | 48 bytes | `0x03` | 548 to 4,615 bytes |
| Stateless SHRINCS | 48 bytes | `0x03` | 5,777 bytes |

[Hashstone P-521](https://github.com/bitcoin-hashstone/bips/blob/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-p521-schnorr.md)
encodes point parity in `packed66` and uses SHAKE256. SHRINCSnet's x-only SHA-512
signatures have the same length but are incompatible. Hashstone uses the SHRINCS
context `bitcoin/tapscript` and the [BIP 363 draft at 19e39029f7](https://github.com/SHRINCS/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md).
The serialized leaf index stops growing at four bytes. The first difference from
the original eight-byte limit occurs at leaf depth 33.

[The vector tests](tests/hashstone_vectors.rs) cover all 23 P-521 cases and 53 selected
transaction cases, including the unknown key above. They check single-key spends
in P2TR and P2MR. The verifier also accepts 32-byte BIP340 keys. It does not run
arbitrary scripts or evaluate relay policy. [Wallet tests](tests/hashstone.rs) cover
payments, seed recovery and fee bumps with released BDK. Restore in the same
address order. With a SHRINCS backup, keep the original tree depth and use
stateless signing after losing counters.
See [fees and signing times](BENCHMARKS.md#hashstone).

One [test](tests/hashstone.rs) illustrates [D++’s wallet policy proposal](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789/157).
The offline signer signs and verifies two versions of the same payment. Both send
change to P2MR, but only one keeps the P-521 and SHRINCS spending paths. The
signer also accepts standalone secp256k1 change without checking wallet policy.

The remaining experiments keep their original rules. `cargo run` still follows
the earlier flagged-key draft. The SHRINCSnet example is the only one that broadcasts.

### Reproduce the phone benchmarks

[Benchmark instructions and measured medians](BENCHMARKS.md) cover prepared-key signing,
SHRINCS depth 31 and 255, both SHA-256 builds, address generation and the offline fee tests.
For a quick run on your machine with current stable Rust:

```bash
cargo run --release --locked --features benchmarks,sha2-011 --example benchmarks -- 255
```

The walkthrough keeps depth 31 by default. Use `Signer::new_with_depth(seed, policy, 255)`
for 256 one-time keys. Record the depth alongside the wallet setup. Changing it changes
the SHRINCS public key and any address that includes it, even with the same seed.

### Offline Waystone experiment

Run `cargo test --locked --test waystone` for one P-521 leaf, an optional separate
SHRINCS backup, state loss, and a replacement after state loss. These tests use
synthetic coins. **Never fund these scripts**. An unknown leaf can be anyone-can-spend.

[Waystone](https://delvingbitcoin.org/t/waystone-bitcoin-cryptography-upgrade-proposal/3789)
describes a common leaf type, prefixed keys and 131-byte P-521 signatures.
[src/waystone.rs](src/waystone.rs) makes local assumptions for the remaining details.
It uses leaf version `0xc6`, prefixes `01` and `02`, default sighash, key version zero
and empty SHRINCS context. The existing P-521 signer supplies both 66-byte
values. Their high bits share the first byte of the compact signature.
Key derivation uses a separate test domain. Replay the same optional-backup choices
in order with stateless signing after recovery.

**Mixed addresses and recovery.** The [four-address test](tests/waystone.rs)
compares all 16 backup patterns with all 16 guesses at restore time. Today the
signer advances its SHRINCS index only for addresses with a backup. If addresses
1, 2 and 4 had backups and recovery skips the first one, only address 3 matches.
The test also models reserving a backup index for every address. With that rule
at both creation and restore, the same mistake affects only address 1.

Trying both scripts at each index covers all four addresses in the indexed model
(8 candidates). For existing addresses the test tries every possible earlier
backup count as well (14 candidates). These are script comparisons with a known
range, not a chain scan or a way to recover one-time signing counters. The
experiment leaves the signer's derivation unchanged.

**Independent regtest example.** Run `cargo test --locked --test waystone_vectors`
to reproduce [bruce-104's public P-U31 example](https://github.com/bruce-104/waystone-regtest-replay/tree/168669eeccdba68bc322b188562a5ff9438253a3).
The test checks the stateless transaction and the selected and final PSBTv2
hashes. It uses the example's derivation, leaf version `0xc2`, P-521 prefix
`02`, SHRINCS prefix `01`, key version 1, `Waystone` context and explicit default
sighash byte. Only the public P-521 key is needed. This checks a single
synthetic backup spend offline and leaves the local rules above unchanged.

Before using a node, compare identical public keys, scripts, roots, sighashes,
control blocks and signatures against its implementation. Existing SHRINCSnet
and Hashcover examples continue to use their original rules.

### Walkthrough

Needs Rust 1.85 or newer. The tests in [tests/flow.rs](tests/flow.rs) check the errors and signature
sizes that `cargo run` prints.

`cargo run --example shrincsnet` sends two spends to [shrincsnet](https://shrincsnet.com), a prototype
signet, for its node to check. Two coins are locked the same way, to a P-521 leaf and a SHRINCS leaf, and
one is spent through each.

`cargo run --example shrincsnet -- --hybrid` uses a P-521 + secp256k1 everyday leaf.
Their node refuses the spend if either signature is broken.

`cargo run --example shrincsnet -- --hashcover` keeps the P-521 leaf and uses
[Hashcover](https://hashcover.org)'s [`OP_CHECKSHRINCS`](https://github.com/bitcoin-hashcover/bips/blob/8eb6515/bip-checkshrincs.md)
in a `0xC0` backup leaf. BDK builds the spend the same way, using the signature size the signer reports.

`cargo run --example compare_hashcover` compares standalone Hashcover (secp256k1 + a separate
SHRINCS backup) with both P-521 configurations. It prints fees and minimum input amounts offline.

The [`swift-signer` branch](https://github.com/reez/bdk-shrincs-walkthrough/tree/swift-signer)
connects the Rust signer to the BDK Swift Example Wallet on iOS.

## What works

- [`rust-bitcoin`](https://github.com/rust-bitcoin/rust-bitcoin) builds the `0xC2` leaf script, the control
  block, the P2TR address and the signature hash with no changes.
- [`bdk_chain`](https://github.com/bitcoindevkit/bdk/tree/master/crates/chain) watches the scripts as a plain
  list. It doesn't care what a script means.
- [`bdk_wallet`](https://github.com/bitcoindevkit/bdk_wallet) picks coins, builds the payment and bumps its
  fee, once it's handed each coin as a foreign UTXO and told how big its signature will be.

## What doesn't work

`cargo run` prints what happens at each step, then works around it.

1. **Holding the key.** `tr(…,pk(<SHRINCS key>))` → `Public keys must be 64/66/130 characters`. There's no
   xpub either, so every key comes from the signer.
2. **Receiving.** A `Wallet` only watches scripts its descriptors derive, and there's no descriptor.
3. **Building.** BDK sets the fee from each signature's size, which it normally reads from the descriptor.
   With SHRINCS only the signer knows the size. It's 548 bytes the first time a key signs and about 16 more
   each time after, if the signer has kept count. If it hasn't, or once a key here has signed 32 times, it's
   5777 bytes (6.1× the fee in the demo).
4. **Signing.** The PSBT taproot fields reject the key (`malformed public key`) and the signature
   (`invalid taproot signature size`).
5. **Finishing.** [`rust-miniscript`](https://git.rust-bitcoin.org/rust-bitcoin/rust-miniscript/)'s
   finalizer skips any leaf that isn't version `0xC0` → `CouldNotSatisfyTr`.
6. **Fee bumping.** `build_fee_bump` sets the fee for the old signatures. They've grown since, so the
   signer refuses. If a signer that had lost its count signed anyway, the demo's replacement would pay a
   lower fee rate than the payment it replaces.

SHRINCS's fallback signature (the 5777-byte one) is SLH-DSA with its own parameter set, so that case runs
here. A plain SLH-DSA key isn't tested. The `0xC2` draft has no flag for one, and about half of the 32-byte
ones would get past step 1 as a taproot key and make a Schnorr leaf the signer has no key for. What's
specific to SHRINCS is that the size changes with the signer's counter (steps 3 and 6).

In the [design](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338) wallets must
provide a SHRINCS path, and can spend through a P-521 leaf next to it. A P-521 key stops at steps 1 and 4
with the same errors. Its signature is always 132 bytes, so BDK can set the fee without asking the signer.

## What needs to change where

The work mostly has to happen in this order, since each one builds on the one before it.

1. The specs, which are all still drafts.
   - [BIP 363](https://github.com/bitcoin/bips/pull/2407) specifies SHRINCS. The original
     walkthrough uses an earlier [`shrincs-bip`](https://github.com/SHRINCS/shrincs-bip) revision.
     [`CHECKSIGMUX`](https://github.com/pqc-workgroup/CHECKSIGMUX) and
     [Hashstone](https://github.com/bitcoin-hashstone/bips/pull/4) propose different rules for `0xC2`.
   - [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (P2MR) is in
     [`bips`](https://github.com/bitcoin/bips).
   - Key derivation has a [draft on HackMD](https://hackmd.io/OMxD8JjmSJ-8q6QueWbiDg), written for
     SLH-DSA keys.
   - Descriptors and PSBT fields have an early
     [draft](https://github.com/joseairosa/bitcoin-p2mr-pq/tree/main/doc/p2mr-wallet), not reviewed yet.
     [nadonet](https://nadonet.sprovoost.nl) builds on it.
   - Hashstone has a [P-521 Schnorr draft](https://github.com/bitcoin-hashstone/bips/blob/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-p521-schnorr.md).
     The [SHRINCSnet](https://shrincsnet.com) example keeps its original `0xC4` rules.
2. [`rust-bitcoin`](https://github.com/rust-bitcoin/rust-bitcoin) needs P2MR, and types for the new PSBT
   fields (step 4). With [`CHECKSIGMUX`](https://github.com/pqc-workgroup/CHECKSIGMUX) it also needs a
   signature hash that takes the key's flag byte. Hashstone also needs a configurable
   `key_version`, selected by key length.
3. [`rust-miniscript`](https://git.rust-bitcoin.org/rust-bitcoin/rust-miniscript/) needs these keys,
   `0xC2` leaves and P2MR in descriptors (step 1), and a finalizer that handles them (step 5). Its
   interpreter needs the same, because [`bdk_wallet`](https://github.com/bitcoindevkit/bdk_wallet) `3.2.1`
   runs it on unconfirmed payments that spend the wallet's own coins and drops the ones it can't verify.
   The demo's coins aren't the wallet's, so that check doesn't run here.
4. [BDK](https://github.com/bitcoindevkit) needs a keychain that's a list of keys, for a fresh key per
   address (step 2), and a signature size that comes from the signer (steps 3 and 6). It also needs to take
   a P2MR coin with just its previous output, as it does a P2TR one (today: `Missing non_witness_utxo`).
   [`bdk_tx`](https://github.com/bitcoindevkit/bdk-tx) `0.2.0` already picks among coins it doesn't own,
   given their weights, and builds a replacement from just the old payment's weight and fee.
   `cargo run --example bdk_tx` shows both.

People who make signers have work to do too. A signer needs to tell the wallet how big its next signature
will be, and it needs a way to check that a change output is its own, since there's no xpub to check it
against. And the wallet needs to tell the signer what size it set the fee for, so the signer can refuse
before it uses up a one-time key.

## Hacks to get the demo working

- The coin is an ordinary taproot output (P2TR), because `rust-bitcoin` doesn't have
  [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)'s P2MR yet. P2TR still has a
  key path, so a quantum-safe coin would need P2MR. The
  [`0xC2` draft](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e/leaf-version-0xC2.mediawiki) only puts
  these keys in taproot-style script leaves, so there's no SegWit v0 (`wpkh`/`wsh`) version.
- The BDK wallet itself is an ordinary `wpkh` wallet. It never holds a SHRINCS coin, it's only there to
  build the payments and to have an address to pay.
- The original walkthrough checks spends with its own verifier and assumes the
  [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
  signature hash is unchanged. The demo follows the `0xC2` draft as it was at `ab78e53e`. Its successor,
  [`CHECKSIGMUX`](https://github.com/pqc-workgroup/CHECKSIGMUX), puts the key's flag byte into that hash
  and leaves the flags to other BIPs. `cargo run --example shrincsnet` makes its spends by shrincsnet's
  rules, and its prototype node checks those.
- The signer isn't a real device, it's code in the same program, and the PSBT fields it uses to talk to
  the wallet ([src/psbt.rs](src/psbt.rs)) and the way it makes keys are made up.
- SHRINCS itself is a Rust port written for this demo ([shrincs/](shrincs)), pinned to
  [spec commit `bb0ed460`](https://github.com/SHRINCS/shrincs-bip/tree/bb0ed460). It passes the reference
  vectors and verifies the sample proofs from Foundation's
  [shrincs-signer](https://github.com/Foundation-Devices/shrincs-signer) (commit `774ab615`).
- The SHRINCSnet example uses its node's P-521 Schnorr scheme. That code is written for this demo too
  ([p521-schnorr/](p521-schnorr)), on the [`p521`](https://github.com/RustCrypto/elliptic-curves/tree/master/p521)
  crate's curve math, and passes the test vectors of shrincsnet's node (commit `d8b7845`).
- A few smaller limits are noted in the code, like one coin per key in a payment, a watch list that
  doesn't track spends or confirmations, and only the default sighash type.

## License

[Apache 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. The SHRINCS specification and
reference code that `shrincs/` is ported from are CC0-1.0 or MIT. The two sample proofs in
`shrincs/tests/vectors/foundation/` are Foundation's, under the MIT license kept beside them. The P-521
vectors in `p521-schnorr/tests/vectors/shrincsnet/` and the hybrid and Hashcover vectors in
`tests/vectors/shrincsnet/` are from shrincsnet's node, and the Hashcover vectors in
`tests/vectors/hashcover/` are from Hashcover's, under the MIT license kept beside each set.
The [Hashstone fixtures](tests/vectors/hashstone/) include MIT-licensed transaction
vectors and BSD-2-Clause P-521 vectors.
