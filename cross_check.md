# SM3 software cross-check | 2026-12-15

## v1.0.1 release checks

The implementation uses only C for SM3 and signature operations.

The rol32 helper bounds both shift counts, including SM3 rounds 0 and 32.
All six KAT response files matched v1.0.0 byte for byte (MinGW GCC 6.2.0,
-O2 -DNDEBUG -DKATNUM=1). The new run reported zero failures.

check_mgf.py passed 390 rotation cases and 60 H_msg comparisons. The six
independent Python comparisons below passed again.

## Earlier v1.0.0 external comparison

A separate test used
[PQMagic](https://github.com/pqcrypto-cn/PQMagic/tree/05c03afbd226521d9e459e3c43689d4675c056a0)
with the seed prefix padded to 64 bytes for PRF and simple thash, and
SHA2 parameter geometry for 192/256 with SM3 hashes. All 18 adapted
comparisons, 36 cross-verifications and 96 rejection cases passed.
The PQMagic harness is external to this source archive. These checks
do not establish compatibility with unmodified PQMagic.

## Independent Python comparison

Run `python -B cross_check.py` from this directory with MinGW GCC on PATH.
The optional first argument is the compiler path. The driver compiles
slh_dsa.c, slh_sm3.c and sm3.c with -O2. The Python reference uses hashlib
and HMAC, 22-byte compressed addresses, raw messages and MGF1-SM3.

Each set uses one test message (bytes 00 through 80 inclusive, in hex).
Split the first 4n consecutive bytes starting at 00 into equal parts:
SK.seed, SK.prf, PK.seed and opt_rand. Never use these inputs for real keys.

PASS means the keys, R, all FORS components, WOTS+ signatures and XMSS
authentication paths matched byte for byte. Both implementations accepted
each other's signature and rejected separately altered messages, public
keys and signatures. Exit status: 0. Fingerprints identify the full outputs.

```text
Set  Result SignatureBytes SHA256(PK) SHA256(SIG)
128f PASS 17088 0424ade0a57ac57a936f0c8595ce7b2c9df51696319a721c6c64fb60617468ef d537f2d1ee7b5ed02fd5f2226bfe9078632afb605585a363dbfb1de58248eb5e
192f PASS 35664 9b3e60674e762153f51b50c7467c5d6b2798fa5a4723d47acf63782bd50880fc 33573efd3a2d63b29aa33326fae04ee5ab00091538dc366850b4d0b95f2a63f2
256f PASS 49856 7ee4eb0f431afe18113ae8248ed5b3e4209f83dd88026e55aa79e8e3c99925fe 50d82ce930f04e2a000531289b3bbad4f0140f1eb2af6e1370d5c81e09e8d094
128s PASS 7856 a630e95a3214072fcd1ec486d3987ad4b750abf62159a0abc81ded3e49389911 c78da1205bf2881e5c701c76f4e9cf4dd4f1fe50b01d7606e538bbd8469a7b5f
192s PASS 16224 99420026f1b86dfc99b07ebd4c533598f9ae1dfd3a2529a9795a4111c37a8eaf bbd72575f27d166666cf204cdf3897d089a19a80d286b405b12b82333f511e3c
256s PASS 29792 81e72c7a4cc2c679b5aa1eb38cf7a59d903c8be4041026380c9e8c595f954de5 3654a3cf99430a6b7c2e383509986e65d866c7b6920532f6dcc77fd67a436764
```

Documentation regression: rebuilt the C harness with GCC -O2 -DNDEBUG
-DKATNUM=1 before and after the comment changes. Both runs reported zero
failures and all six response files were byte-identical. These are local
software tests, not official vectors.
