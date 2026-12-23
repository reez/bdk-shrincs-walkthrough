# Reproducing the wallet benchmarks

The original workloads behind [the iPhone thread](https://x.com/matthewramsden/status/2133980717767889232)
use SHRINCSnet's x-only P-521 signing scheme and synthetic address scripts.
The [Hashstone run](#hashstone) below uses the December 22 draft.
All keys and coins in these commands are synthetic. Everything runs offline after Cargo downloads
the dependencies. Never fund the example scripts.

## Original signing and addresses

Use current stable Rust, the checked-in lockfile and a release build. Run both commands
on the same machine with other heavy work stopped.

```bash
cargo run --release --locked --features benchmarks --example benchmarks -- 255
cargo run --release --locked --features benchmarks,sha2-011 --example benchmarks -- 255
```

Replace `255` with `31` for the original 32-key tree. Append `--full` after the depth
to include 1,000-address batches. The slower build can take several minutes. All timings
are medians in **milliseconds**, including the time for an entire batch.

* Both builds use RustCrypto `p521 0.14.1` with precomputed tables for public key and nonce
  point generation. The original `p521 0.13.3` scalar arithmetic and verifier stay in place.
  The default walkthrough still builds on Rust 1.85 without the benchmark features.
* The first build uses `sha2 0.10.9` for SHRINCS. The second uses `sha2 0.11.1`, which
  automatically used ARM SHA-256 instructions on both test phones. Other CPUs may accelerate
  both versions or neither. The comparison includes all differences between the two releases.
* [The runner](src/signer/benchmarks.rs) runs one depth and hashing library per invocation.
  The original depth experiment interleaved configurations on each phone. The original
  P-521 experiment also timed two slower implementations. This runner keeps the optimized
  case and BIP340 control. Hardware, temperature, scheduling and run order affect timings.

### Signing

Original phone medians, in ms per signature, at depth 255 for SHRINCS.

| Operation | iPhone 11 Pro Max | iPhone Air |
| --- | ---: | ---: |
| BIP340 (Taproot control) | 0.020666 | 0.008708 |
| P-521 | 0.159417 | 0.074541 |
| P-521 minus BIP340 | 0.138751 | 0.065833 |
| First stateful SHRINCS, sha2 0.10.9 | 29.55 | 15.51 |
| First stateful SHRINCS, sha2 0.11.1 | 6.84 | 4.24 |
| Stateless SHRINCS, sha2 0.10.9 | 377.99 | 199.44 |
| Stateless SHRINCS, sha2 0.11.1 | 84.54 | 53.67 |

Keys and messages are ready before timing. Verification runs afterwards. BIP340 and P-521
sign the same 32-byte messages for 100 warmups and 500 measured pairs. Each SHRINCS mode
has one warmup and 20 samples with fresh keys. First stateful means counter zero with no
cached authentication path. Stateless uses no counter. Divide the two medians for the same
phone and mode to compare hashing builds. These are signing times only.

### Address generation

Original iPhone 11 Pro Max medians. Batch columns here use seconds.

| Configuration | One (ms) | 1,000 sequential (s) | 1,000 with six workers (s) |
| --- | ---: | ---: | ---: |
| Taproot (BDK Swift) | 0.155 | 0.163 | |
| P-521 | 0.161 | 0.157 | 0.057 |
| P-521 + depth-255 SHRINCS, sha2 0.10.9 | 94.71 | 94.70 | |
| P-521 + depth-255 SHRINCS, sha2 0.11.1 | 21.64 | 21.72 | 8.10 |

The Rust experiment derives a fresh P-521 key and optionally a separate SHRINCS key per
address. It constructs synthetic leaves, a witness program and a signet address string.
The tags model local cost only. This does not measure a chain scan or a complete wallet restore.
After warmup, the runner times 21 single addresses and four batches per configuration.
Parallel timings include starting six workers and collecting keys and addresses in order.

The runner checks signatures and compares sequential and parallel address digests. The first
1,000-address batch with a depth-255 backup should give this SHA-256 in either build:

```text
4eec21adb515e4a22930a8453f857d8a8a4cb33965184f3b30ffeff524831626
```

For a smaller check against saved phone hashes at both depths, run:

```bash
cargo test --locked --features benchmarks --lib phone_fixtures_match
cargo test --locked --features benchmarks,sha2-011 --lib phone_fixtures_match
```

## Running on an iPhone

The Rust example runs on the host. To use the same runner on a physical iPhone, build
the static library on a Mac with Xcode. Omit `,sha2-011` for the other build.

```bash
rustup target add aarch64-apple-ios
export IPHONEOS_DEPLOYMENT_TARGET=26.0
cargo rustc --locked --release --lib --target aarch64-apple-ios --crate-type staticlib --features benchmarks,sha2-011
```

Link `target/aarch64-apple-ios/release/libbdk_shrincs_walkthrough.a` in a local iOS
app target with Security, SystemConfiguration and CoreFoundation. Add these declarations
to its Objective-C bridging header:

```c
#include <stdbool.h>
#include <stdint.h>
void walkthrough_benchmark(uint8_t depth, bool full);
void hashstone_benchmark(void);
```

Call `Task.detached { walkthrough_benchmark(255, true) }` once for the original run.
For both Hashstone signing comparisons, call `Task.detached { hashstone_benchmark() }`. Use a
Release build, keep the app in front with Low Power Mode off and read the Xcode console.
Let the phone cool between runs. Rebuild and relink after changing features.

The Taproot address control runs separately. In a Swift target with
[BDK Swift at 0548979](https://github.com/bitcoindevkit/bdk-swift/tree/0548979f4be34d2495a361edd3f54e8e631e159a)
and its 3.2.0 binary, add [TaprootBaseline.swift](examples/ios/TaprootBaseline.swift)
and call `try runTaprootBaseline()` off the main thread. The BIP86 control times ten
fresh in-memory signet wallets after warmup. Each batch includes setup and 1,000
external address strings. Two extra single addresses per wallet exclude setup.

## Fees, recovery and fee bumping

These signet simulations use the original SHRINCSnet and Hashcover-style encodings and
the demo's depth 31. The first stateful and stateless signatures are 548 and 5,777 bytes
at both depths, before any sighash byte. Later stateful signatures can grow.

```bash
cargo test --locked --test payment_split -- --nocapture
cargo test --locked --test shrincsnet bdk_sets_the_fee
cargo test --locked --test shrincsnet a_60k
cargo run --release --locked --example compare_hashcover
cargo test --locked --test released_bump -- --nocapture
```

For one 100,000 sat input, a 60,000 sat P2WPKH payment and change at 4 sat/vB, look for
569 sats (Taproot), 637 (SecpHashcover), 739 (P-521) and 836 (P-521 + secp256k1).
In the CSV, use the rows with `rate=4` and `send=60000`. Backup spends cost 1,139–1,141
sats first stateful and 6,368–6,370 stateless. With only 65,000 sats available, the
stateless payment fails even if the wallet omits change.

The last test repeats the 5 to 10 sat/vB bump for both 20,000 and 60,000 sat payments.
After losing signing state, keeping the previous weight gives 1.7985 sat/vB. Refreshing
it before building the replacement gives 9.9969 sat/vB using rounded-up vsize. These
checks build and verify transactions locally. They do not broadcast or check relay policy.

## Hashstone

Run the [single-input wallet tests](tests/hashstone.rs) and the [signing benchmarks](src/signer/benchmarks.rs)
separately.

```bash
cargo test --locked --test hashstone -- --nocapture
cargo test --locked --features benchmarks,sha2-011 --test hashstone --test hashstone_vectors
cargo run --release --locked --features benchmarks,sha2-011 --example benchmarks -- --hashstone
```

The `benchmarks` feature enables RustCrypto's precomputed P-521 generator
tables for Hashstone verification as well as signing. Both the signer's
self-check and the final input check use the [packed66 verifier](p521-schnorr/src/packed66.rs).
The default build and the original SHRINCSnet verifier are unchanged.

### Wallet fees

BDK 3.2.1 spends one synthetic 100,000 sat signet P2MR coin, pays 60,000 sats to
P2WPKH and returns change to a fresh P2MR output of the same design. The target
is 4 sat/vB. BDK prices the weight before rounding the displayed vsize.
Each row uses default sighash. The two-leaf output uses a depth-31 SHRINCS backup.

| Spend | Signature bytes | Weight (WU) | Size (vB) | Fee (sats) | Fits a 65,000 sat coin? |
| --- | ---: | ---: | ---: | ---: | --- |
| Standalone secp256k1 | 64 | 605 | 152 | 605 | Yes |
| P-521, before or after recovery | 132 | 739 | 185 | 739 | Yes |
| First stateful SHRINCS | 548 | 1,139 | 285 | 1,139 | Yes |
| Stateless SHRINCS after recovery | 5,777 | 6,368 | 1,592 | 6,368 | No |

Standalone secp256k1 saves 134 WU here. Its signature is 68 bytes shorter, its
script is 34 bytes shorter and its [BIP 360 control block](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
is one byte instead of 33. The single leaf has no SHRINCS fallback. Restoring
the same seed and key order reproduces the spend without a depth or counter.

For both 20,000 and 60,000 sat payments the original stateful spend pays
1,425 sats for 285 vB. Losing the counter changes the replacement signature
from the expected 564 bytes to 5,777. The signer refuses the original 548-byte
declaration. Giving it the correct size after building still leaves the fee too low.

| BDK replacement targeting 10 sat/vB | Fee (sats) | Size (vB) | Paid (sat/vB) |
| --- | ---: | ---: | ---: |
| Reuse the previous input weight | 2,860 | 1,592 | 1.7965 |
| Refresh the input weight before building | 15,920 | 1,592 | 10.0000 |

### Prepared P-521 signing

The benchmark uses `packed66`, SHAKE256 and precomputed P-521 tables. It runs
100 warmup pairs and 500 measured pairs with the original synthetic inputs.
Each pair signs the same message with BIP340 and Hashstone P-521. Key preparation
and signature verification are outside the timer.

The next two tables show one Mac run and two runs per phone for each build,
all with Rust 1.96.0. Times are run medians in milliseconds. The last column
below subtracts the BIP340 median from the P-521 median for each run.

| Host | Verifier | BIP340 | Hashstone P-521 | Difference |
| --- | --- | ---: | ---: | ---: |
| Apple M3 Pro, macOS 27.3 | Original | 0.012625 | 0.129875 | 0.117250 |
| Apple M3 Pro, macOS 27.3 | Tables | 0.012416 | 0.113708 | 0.101292 |
| iPhone 11 Pro Max, iOS 27.4 | Original | 0.020667 / 0.020625 | 0.167917 / 0.167750 | 0.147250 / 0.147125 |
| iPhone 11 Pro Max, iOS 27.4 | Tables | 0.020667 / 0.020625 | 0.167959 / 0.167792 | 0.147292 / 0.147167 |
| iPhone Air, iOS 27.3 | Original | 0.008666 / 0.008625 | 0.079083 / 0.079000 | 0.070417 / 0.070375 |
| iPhone Air, iOS 27.3 | Tables | 0.008625 / 0.008625 | 0.079083 / 0.079041 | 0.070458 / 0.070416 |

The verifier runs after this timer stops. Variations in signing alone cannot
be attributed to the verification change.

### Offline signer time per payment

The same command also times the signer from serialized PSBT to checked transaction
for the 100,000 sat example. It reuses the input and change keys, varies the
outpoint per pair and alternates signing order. After 100 warmup pairs it reports
the median of 500 samples per design.

| Host | Verifier | Standalone secp256k1 (ms) | P-521 with SHRINCS backup (ms) |
| --- | --- | ---: | ---: |
| Apple M3 Pro | Original | 0.070834 | 1.948020 |
| Apple M3 Pro | Tables | 0.069959 | 1.341708 |
| iPhone 11 Pro Max | Original | 0.116479 / 0.113292 | 2.802125 / 2.799958 |
| iPhone 11 Pro Max | Tables | 0.115958 / 0.123667 | 1.970167 / 1.971625 |
| iPhone Air | Original | 0.051333 / 0.050770 | 1.269792 / 1.270896 |
| iPhone Air | Tables | 0.052792 / 0.050125 | 0.908583 / 0.905833 |

The timer includes PSBT parsing, sighash calculation, signing, witness assembly
and checking the final spend. P-521 also prepares the public point and verifies
its own signature before the final spend check. The SHRINCS key stays unused.
Key generation, BDK transaction construction and PSBT serialization happen
outside the timer. These are local wallet costs, with no network or device I/O.

### Effect of P-521 verification tables on iPhone

The offline signer took **29.6% less time on the 11 Pro Max** and
**28.6% less on the Air**. Both signature checks stayed enabled. The
signed transaction still weighed 739 WU and paid 739 sats at 4 sat/vB.

| Device | Operation | Original (ms) | Tables (ms) | Time saved |
| --- | --- | ---: | ---: | ---: |
| iPhone 11 Pro Max | Verify only | 1.240 | 0.823 | 33.6% |
| iPhone 11 Pro Max | Sign with self-check | 1.406 | 0.990 | 29.6% |
| iPhone 11 Pro Max | PSBT to checked transaction | 2.801 | 1.971 | 29.6% |
| iPhone Air | Verify only | 0.560 | 0.375 | 32.9% |
| iPhone Air | Sign with self-check | 0.643 | 0.455 | 29.3% |
| iPhone Air | PSBT to checked transaction | 1.270 | 0.907 | 28.6% |

On December 23, 2026, a separate iOS harness compared the
[original wallet](https://github.com/reez/bdk-shrincs-walkthrough/tree/8e34f7b6f4471bbd3eb1fcf584b62f856fad2464)
with the table implementation before integration. Both release builds used
`benchmarks,sha2-011`. At each phase boundary the app was in the foreground
and each phone reported nominal thermal state with Low Power Mode off.

* **Verify only and sign with self-check** were timed directly in the harness.
  Both implementations ran on identical inputs in alternating order, reversed
  on the next run. Each phone contributed four runs of 100 warmups and 500
  measured pairs. The table reports pooled medians over the 2,000 measured
  pairs per phone. Every signature matched byte for byte.
* **PSBT to checked transaction** uses the mean of the two run medians per
  build above. The original wallet ran first on both phones, so run order
  could affect this comparison. Percentages use unrounded times.
