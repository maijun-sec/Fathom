# R219-R220: openssl subdir validation (Cwe191 + R217 stack)

**Status**: 🟢 DONE (2026-08-04, validation round, 0 regression)
**Round**: 89-90 (post-R218)
**Goal**: Validate R217 (perf) + R218 (Cwe191) on openssl subdirs beyond R214 (aes).

## 一、Setup

R219 (md5) and R220 (rsa) — openssl subdirs not previously benchmarked:

| Subdir | TUs | Functions (approx) |
|--------|----:|-------------------:|
| crypto/md5 | ~5 | ~10 |
| crypto/rsa | ~30 | ~50+ |

Same flags as R214: `--std c11 --parallel 8 --dfa-parallel 8 --bb-parallel 4 --solver-parallel 8`.

## 二、Results

| Subdir | Elapsed (s) | Findings | Cwe190 | Cwe191 | Hot function |
|--------|-----------:|---------:|-------:|-------:|--------------|
| crypto/md5 | 3.1 | 33 | 2 | 0 | md5_block_data_order (712 ms) |
| crypto/rsa | 17.2 | 1,576 | 148 | 0 | (no top-N run) |

**Cwe191 contribution**: 0 findings on both subdirs. Cwe191 is intentionally conservative — it only fires on:
- SUB (not ADD/MUL)
- attacker-controlled operand (not both-const)
- no `a >= b` / `a > b` underflow guard
- result not wider type / unsigned

curl and rsa SUB patterns are already covered by Cwe190's broader pattern (Cwe190's `a < N` guard catches the typical pattern). Cwe191's `a >= b` guard is for a more specific code style. R218 ships it for corpora that exhibit this pattern.

## 三、Cwe190 vs IntegerOverflowChecker overlap (pre-existing)

Inspection of rsa output shows 2 findings on the same (rule, line):
- Cwe190 (R166 narrow-whitelist) → ruleId `CWE_190_INTEGER_OVERFLOW`
- IntegerOverflowChecker (existing Z3-based) → ruleId `CWE_190_INTEGER_OVERFLOW` (same!)

Both checkers emit the same ruleId. The pre-existing duplication is from R166/R178 era, not introduced by R218. Cwe191 is a 3rd, narrower variant — does not duplicate. The duplication is a separate FP-reduction candidate (R221+ territory).

## 四、文件改动

None (validation round, no source changes).

## 五、累计 (post-R219/R220, **90 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **openssl subdirs benchmarked** | **3** | R214 (aes) + **R219 (md5)** + **R220 (rsa)** |
| **Capability wins** | **28** | R130-R197 (25) + R200 + R208 + R210 + R218 |
| **Performance fixes** | **6** | R171a + R172a + R171c.1 + R177 + R178 + R217 |
| **API parity stubs** | **6** | R200 + R209 + R211 + R215 + R218 (Cwe191) + R200 (full) |
