# Reproducing the wallet benchmarks

These are the workloads behind [the iPhone thread](https://x.com/matthewramsden/status/2133980717767889232).
All keys and coins in these commands are synthetic. Everything runs offline after Cargo downloads
the dependencies. Never fund the example scripts.

## Signing and addresses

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
app target with Security, SystemConfiguration and CoreFoundation. Add this declaration
to its Objective-C bridging header:

```c
#include <stdbool.h>
#include <stdint.h>
void walkthrough_benchmark(uint8_t depth, bool full);
```

Call `Task.detached { walkthrough_benchmark(255, true) }` once from the app. Use a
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
