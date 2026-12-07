# R214: openssl AES benchmark + R203 top-N (validated)

**Status**: 🟢 DONE (2026-08-03, 18.5s + 1299 findings + top-20 slowest functions reported)
**Round**: 85 (post-R213)
**Goal**: Validate R203 top-N slowest-functions report on openssl AES subdirectory.

## 一、Setup

```
input   = D:\work\benchmarks\oss-srcs\openssl-3.0.5\crypto\aes (9 TUs, 41 functions)
rules   = 31 (all)
cache   = off
flags   = --std c11 --parallel 8 --dfa-parallel 8 --bb-parallel 4 --solver-parallel 8 --dfa-progress --dfa-progress-top 20
memory  = -Xmx6g
```

## 二、Results

- **elapsed**: 18,495 ms (18.5s)
- **findings**: 1,299
- **functions analyzed**: 41
- **R203 top-N report**: 20 slowest functions reported (full output below)

## 三、Top-20 slowest functions (R203)

| # | Function | ms |
|---|----------|---:|
| 1 | AES_encrypt | 7,344 |
| 2 | AES_decrypt | 7,142 |
| 3 | AES_set_decrypt_key | 5,124 |
| 4 | AES_decrypt (TU #2) | 4,918 |
| 5 | AES_encrypt (TU #2) | 4,706 |
| 6 | AES_ige_encrypt | 4,085 |
| 7 | AES_set_encrypt_key | 3,990 |
| 8 | AES_set_encrypt_key (TU #2) | 3,599 |
| 9 | AES_bi_ige_encrypt | 3,500 |
| 10 | AES_set_decrypt_key (TU #2) | 2,223 |
| 11 | prefetch256 | 991 |
| 12 | AES_options | 510 |
| 13 | AES_ofb128_encrypt | 465 |
| 14 | AES_cbc_encrypt | 202 |
| 15 | AES_wrap_key | 141 |
| 16 | AES_cfb8_encrypt | 105 |
| 17 | AES_unwrap_key | 53 |
| 18 | AES_ecb_encrypt | 53 |
| 19 | AES_cfb1_encrypt | 44 |
| 20 | AES_cfb128_encrypt | 16 |

**Total time in top-20**: 49,209 ms (4.7× the wall time, due to parallel overlap)

**Observations**:
- AES_encrypt / AES_decrypt are the hottest (each ~7s; x2 due to multiple TUs)
- AES_set_*_key dominates the top-10 (~14s combined) — the key expansion is the slowest
- IGE variants (AES_ige_encrypt, AES_bi_ige_encrypt) are surprisingly slow — likely due to double AES_encrypt/decrypt calls inside
- prefetch256 (x86 SSE intrinsic wrapper) is at #11 — 991 ms

## 四、Implications for R215+

The hot functions are mostly **standard crypto primitives** where perf is well-known and the algorithms themselves aren't bugs. The 1,299 findings are likely from the surrounding glue (juggling, error handling, mode wrappers).

**R215 candidates** based on this:
1. Profile-guided per-fn optimization on `AES_set_*_key` (the slowest pure function)
2. Use R203 to identify other "AES_set_*_key"-class hot functions in the larger corpus
3. Skip per-fn optimization for the well-known primitives (just document the hot list)

## 五、累计 (post-R214, **85 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **R203 top-N validated** | **1** | **R214 (AES subdir, top-20 reported)** |
| **Curl benchmarks** | **3** | R180b+, R189-R196, R213 |
| **API parity (R209 series)** | **4** | OutOfBounds + Cwe125 + Cwe787 + Cwe415 |
| **FN reduction** | **2** | R171 + R210 |
| **Capability wins** | **27** | R130-R197 + R200 + R208 + R210 |

## 六、接下来 (R215+ 候选)

按 impact 排序:
1. **R215 (~0.5d)**: profile-guided optimization on hot function (e.g. AES_set_*_key, 5s+)
2. **R216 (~0.5d)**: 10-round retrospective
3. **R217 (buffer)**: 修 carry-forward bugs
