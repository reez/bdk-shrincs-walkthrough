# Hashstone fixtures

All data comes from [bitcoin-hashstone/bips at 621d3bb8](https://github.com/bitcoin-hashstone/bips/tree/621d3bb8e3ccf8643a1313177a997361cb538d52).
No reference code runs in the tests.

* [test-vectors.json](https://github.com/bitcoin-hashstone/bips/blob/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-tapscript-c2/test-vectors.json)
  contains the upstream spends. The local subset keeps zero-based entries 0–17, 26,
  86–88, 92–93, 97–113, 127, 140, 143–144, 180–183 and 186–189 in order.
  The [MIT license](LICENSE) applies. Entry 26 is a consensus success that the
  wallet deliberately refuses because it uses an unknown 49-byte key.
* [test-vectors.csv](https://github.com/bitcoin-hashstone/bips/blob/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-p521-schnorr/test-vectors.csv)
  contains all 23 packed66 signing and verification cases. The
  [P-521 draft by Brandon Black](https://github.com/bitcoin-hashstone/bips/blob/621d3bb8e3ccf8643a1313177a997361cb538d52/bip-p521-schnorr.md#copyright)
  licenses its auxiliary files under [BSD-2-Clause](LICENSE-BSD).
