# SPHINCS+-SM3: C Reference Implementation

**SM3 adaptation and validation:** Gang Liang, ACE-LAB, Shanghai University

Software reference v1.0.1 | [Validation record](cross_check.md)

This package contains the C reference implementation of key generation,
signing and verification for six SM3 parameter sets. All source dependencies
of the C implementation and its regression harness are included.

## What is implemented

The tree and signature framework derives from [SLotH](https://github.com/slh-dsa/sloth).
See Markku-Juhani O. Saarinen, *Accelerating SLH-DSA by Two Orders of Magnitude
with a Single Hash Unit*, CRYPTO 2024. The upstream code targeted the initial
public draft. Comments here use the algorithm numbers in the final
[FIPS 205](https://doi.org/10.6028/NIST.FIPS.205).

The research adaptation binds that framework to SM3 (GB/T 32905-2016)
across six parameter sets. The labels SLH-DSA-SM3-* identify local test
configurations. FIPS 205 specifies SHA-2 and SHAKE, not SM3. Matching the
geometry in Table 2 does not establish equivalent security or conformance.

| Set | n | H_msg bytes | Public key | Secret key | Signature |
| --- | -: | -: | -: | -: | -: |
| 128s | 16 | 30 | 32 | 64 | 7856 |
| 128f | 16 | 34 | 32 | 64 | 17088 |
| 192s | 24 | 39 | 48 | 96 | 16224 |
| 192f | 24 | 42 | 48 | 96 | 35664 |
| 256s | 32 | 47 | 64 | 128 | 29792 |
| 256f | 32 | 49 | 64 | 128 | 49856 |

All sizes are bytes. The s and f variants trade signature size against speed.

## Reproducing the hash inputs

- [slh_dsa.c](slh_dsa.c) implements the signing framework. The API consumes
  raw message bytes M, without the external context or prehash framing.
  For byte comparisons, fix SK.seed, SK.prf, PK.seed and opt_rand in that
  order (n bytes each) and use the same message on both platforms.
- [slh_adrs.h](slh_adrs.h) encodes the 22-byte compressed address ADRSc.
  [slh_sm3.c](slh_sm3.c) caches the SM3 state after one block containing
  PK.seed followed by 64 - n zero bytes. This is not final SM3 padding.
  PRF, F, H and T_l append ADRSc and their input to this block, then take
  the first n digest bytes. PRF uses SK.seed as its input.
- PRF_msg takes the first n bytes of HMAC-SM3(SK.prf, opt_rand || M).
  H_msg expands R || PK.seed || SM3(R || PK.seed || PK.root || M)
  with MGF1-SM3. Append a four-byte big-endian counter starting at zero
  to the seed for each digest, concatenate and truncate to the table length.
  No seed-block padding is applied here. [sm3.c](sm3.c) supplies SM3.

## Build and test

From this directory on a host with GCC and GNU Make, build from source
and run in a fresh output directory:

```sh
make -B
mkdir kat-output
(cd kat-output && ../kat_test)
```

Expect six response files and a final fail count of zero. Use a new output
directory for each run. The default is one vector per set; use
`make -B KATNUM=10` to request additional vectors. The harness generates
local regression data, not official NIST vectors. Its deterministic random
generator and output keys are for tests only.

For independent checks, use Python 3 with SM3 support in hashlib and GCC
on PATH. The second script uses Windows binary I/O and requires MinGW GCC.

```sh
python check_mgf.py
python cross_check.py
```

Both accept a GCC executable path as the first argument. The first compares
H_msg on ten message lengths per set and exercises signature rejection.
The second independently constructs trees in Python and compares keys and
signatures for one fixed input per set, then verifies in both directions.
See [test fingerprints](cross_check.md).

## License and attribution

This software, including the SM3 adaptation and tests, is distributed under
the [BSD 3-Clause License](LICENSE). The [upstream SLotH notice](https://github.com/slh-dsa/sloth/blob/main/LICENSE)
is retained. Commercial use is permitted under the same terms. Keep both
copyright notices, the conditions and the disclaimer in source distributions.
For binaries, reproduce them in the accompanying documentation or materials.
Do not use the names of the copyright holders or contributors to endorse
derived products without prior written permission.

## Suggested citations

If you use this work in research, please cite the relevant work below.
Citation is appreciated, not an additional license condition.

- SM3 adaptation: *High-performance RISC-V acceleration architecture for
  SPHINCS+ based on SM3 hashing* (manuscript).
- Underlying framework: Markku-Juhani O. Saarinen,
  [Accelerating SLH-DSA by Two Orders of Magnitude with a Single Hash Unit](https://eprint.iacr.org/2024/367),
  CRYPTO 2024.
