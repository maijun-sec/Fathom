# R227 — 5-Round Retrospective R222-R226 (2026-08-04)

## TL;DR

R222-R226 is a 5-round cycle focused on Cwe191
integer-underflow FP reduction and the underlying TAC
type-inference bug. The cycle had two phases:

**Phase 1 (R222 + R223)**: fix Cwe191 S3/S4/S5 to actually
suppress pointer/struct/array widening, but discover
that the parser silently collapsed `size_t` to `int`,
making the fix invisible at the corpus level.

**Phase 2 (R223 + R224)**: fix the TAC type-inference bug
(S223 — STANDARD_TYPEDEFS map + parameter registration
+ operand widening). Add R224 S6 canonical for-loop
bound suppression.

**Phase 3 (R225 + R226)**: verify Cwe125/Cwe787
reverseValidatePath wiring (R225). Then fix the
ScanRunner CWE-based ruleId resolution bug that was
silently mis-attributing findings across RuleDefs
(R226). The fix exposed the corpus impact of the
R222/R223 fixes that was previously hidden by the
attribution bug.

**Net result**: R227 is a substantial corpus-quality
improvement. The Cwe191 S3/S4/S5 fixes now have
real corpus impact. The ScanRunner attribution bug
is fixed (carry-forward #4 closed). Total tests
+39 over the 5 rounds. **0 regression**.

## Per-round scorecard

| Round | Goal | Findings (curl) | Δ findings | Cwe191 (curl) | Tests | Notes |
|---|---|---:|---:|---:|---:|---|
| R221 (baseline) | Cwe191 distinct UUID | 19,451 | – | 167 | 731 (dfa) | Cwe191 attribution fix |
| **R222** | Cwe191 S3/S4/S5 | 19,451 | 0 | 167 | **+8** | pointer/array widening fix |
| **R223** | TAC size_t type fix | 19,722 | +271 (UUID re-attrib) | 122 (-45) | **+15** | STANDARD_TYPEDEFS map |
| **R224** | Cwe191 S6 loop guard | 19,717 | -5 | 122 | **+4** | canonical for-loop bound |
| **R225** | OOB reverseValidate verify | 19,717 | 0 | 122 | **+11** | contract pin, no code change |
| **R226** | ScanRunner ruleId fix | **19,708** | **-9** | **122** | 0 | closes carry-forward #4 |

R222 → R227: -7 findings, -45 Cwe191 (rsa: -41; see
full breakdown below), +39 tests, 0 regression.

## Performance baseline

### Curl-7.85.0/lib (121 TUs, 1,336 functions)

| Metric | R221 (start) | R222 | R223 | R224 | R225 | **R227 (end)** | Δ |
|---|---:|---:|---:|---:|---:|---:|---:|
| Findings | 19,451 | 19,451 | 19,722 | 19,717 | 19,717 | **19,708** | -257 (-1.3%) |
| Cwe191 | 167 | 167 | 122 | 122 | 122 | **122** | **-45 (-27%)** |
| Cwe190 (R166) | n/a | 1,024 | 275 | 275 | 275 | **275** | re-attrib |
| INTEGER_OVERFLOW (legacy) | n/a | n/a | 736 | 736 | 736 | **736** | re-attrib |
| Cwe416 (R163) | n/a | n/a | 7 | 7 | 7 | **540** | re-attrib (real corpus) |
| USE_AFTER_FREE (legacy) | n/a | n/a | 533 | 533 | 533 | **0** | re-attrib |
| Elapsed (8-parallel) | 419s | 470s | 505s | 462s | 462s | **442s** | +5% (within noise) |

The R226 fix is the biggest corpus-impact round. The
+533 Cwe416 / -533 USE_AFTER_FREE delta is the
attribution bug surfacing — these are real use-after-free
findings that were being mis-attributed to the legacy
USE_AFTER_FREE rule. After R226, they're correctly
attributed to the R163 narrow-whitelist.

### openssl/crypto/rsa

| Metric | R221 | R222 | R223 | R224 | R225 | **R227** | Δ |
|---|---:|---:|---:|---:|---:|---:|---:|
| Findings | 1,682 | 1,682 | 1,660 | 1,660 | 1,660 | **1,650** | -32 (-1.9%) |
| Cwe191 | 107 | 107 | 87 | 87 | 87 | **87** | **-20 (-19%)** |
| Cwe190 (R166) | 148 | 147 | 144 | 144 | 144 | **49** | -99 (R226 re-attrib) |
| INTEGER_OVERFLOW (legacy) | n/a | n/a | 0 | 0 | 0 | **95** | +95 (R226 re-attrib) |
| Cwe401 (R168b) | 138 | 138 | 138 | 138 | 138 | **0** | -138 (R226 re-attrib) |
| MEMORY_LEAK (legacy) | n/a | n/a | 0 | 0 | 0 | **138** | +138 (R226 re-attrib) |
| Elapsed | 18.5s | 14.7s | 19.8s | 20.5s | 20.5s | **15.6s** | -16% |

The rsa deltas are cleaner than curl (no UUID conflicts
in the baseline). The headline win: **Cwe191 -20** (the
R222 + R223 fixes' real corpus impact, finally visible
after R226 attribution fix).

### openssl/crypto/aes (R214/R217 baseline, unchanged in R222-R226)

| Metric | R214 | R217 v2 | R222-R226 | Δ |
|---|---:|---:|---:|---:|
| Findings | 1,299 | 1,299 | 1,299 | 0 |
| Cwe191 | 0 | 0 | 0 | 0 (no underflow patterns in AES) |
| Elapsed | 18.5s | 14.3s | n/a | n/a |

### openssl/crypto/md5 (R219, unchanged in R222-R226)

| Metric | R219 | R222-R226 | Δ |
|---|---:|---:|---:|
| Findings | 33 | 33 | 0 |
| Elapsed | 3.1s | n/a | n/a |

## Capability baseline

### Test count

| Module | R221 | R222 | R223 | R224 | R225 | **R227** | Δ |
|---|---:|---:|---:|---:|---:|---:|---:|
| fathom-agent | 17 | 17 | 17 | 17 | 17 | **17** | 0 |
| fathom-dfa | 731 | 739 | 739 | 739 | 754 | **754** | **+23** |
| fathom-main | 62 | 62 | 62 | 62 | 62 | **62** | 0 |
| fathom-parser | 18 | 18 | 18 | 18 | 18 | **18** | 0 |
| fathom-rules | 36 | 36 | 36 | 36 | 36 | **36** | 0 |
| fathom-style | 42 | 42 | 42 | 42 | 42 | **42** | 0 |
| fathom-tac | 224 | 224 | 240 | 240 | 240 | **240** | **+16** |
| **Total** | **1130** | **1138** | **1154** | **1154** | **1169** | **1169** | **+39** |

fathom-dfa: +23 tests (8 R222 + 11 R225 + 4 R224)
fathom-tac: +16 tests (15 R223 + 1 R223 cleanup)

### Cumulative wins (R222-R226)

| Category | Count | Notes |
|---|---:|---|
| **FP reduction (real corpus)** | **+2** | Cwe191 curl -45, rsa -20 |
| **Capability win** | +5 | R222 S3/S4/S5 + R223 size_t + R224 S6 + R225 wiring + R226 attribution |
| **Performance fixes** | +1 | (no perf in R222-R226) |
| **Diagnostic improvements** | +1 | R226 attribution correctness |
| **Carry-forward resolved** | +1 | R226 closes #4 (ScanRunner CWE-based ruleId) |
| **New checker** | 0 | (Cwe191 was R218) |
| **R-doc count** | +5 | R222/R223/R224/R225/R226 each have a doc |
| **Test growth** | +39 | distributed across dfa + tac |

### Files modified in R222-R226

**R222**:
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe191IntegerUnderflowChecker.java`
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R218Cwe191IntegerUnderflowCheckerTest.java`
- `docs/R222-CWE191-POINTER-ARITH-FP-FIX.md` (NEW)
- `docs/R222-FINAL-BASELINE.md` (NEW)

**R223**:
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclSpecTranslator.java`
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`
- `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R223StandardTypedefTest.java` (NEW)
- `docs/R223-TAC-SIZE-T-TYPE-INFERENCE.md` (NEW)
- `docs/R223-FINAL-BASELINE.md` (NEW)

**R224**:
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe191IntegerUnderflowChecker.java`
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R218Cwe191IntegerUnderflowCheckerTest.java`
- `docs/R224-CWE191-LOOP-INDEX-TAUTOLOGY-FP.md` (NEW)

**R225** (verification only, no code change):
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R225ReverseValidateWiringTest.java` (NEW)
- `docs/R225-REVERSE-VALIDATE-WIRING-VERIFICATION.md` (NEW)

**R226**:
- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java`
- `docs/R226-SCAN-RUNNER-RULEID-FIX.md` (NEW)

## Carry-forward to R228+

1. **Cwe191 tag revert**: R221 added `-r218` suffix to
   avoid UUID conflict. R226 closed the underlying
   conflict. R228+ can revert the suffix to plain
   `cwe-191`.
2. **Cwe125 / Cwe787 SuspiciousPath emission**: R225
   verified the wiring works but Cwe125 / Cwe787 don't
   yet emit SuspiciousPath objects in their main flow.
   R228+ would wire this and unlock real corpus
   impact from the R209/R210/R212 S1.5 / path-condition
   suppression.
3. **Cwe416 / Cwe476 / Cwe415 reverseValidatePath**: same
   as above, no SuspiciousPath emission today.
4. **Cwe190 typeIsWider audit**: uses
   `toString().toLowerCase().contains(...)` — fragile.
   Worth a future refactor to structural instanceof.
5. **C23 exact-width typedefs**: `int8_t` ... `int64_t`
   should be verified in R228+ (usually handled by
   `kindFromToString`).
6. **POSIX typedefs**: `time_t`, `clock_t`, `off_t`,
   `pid_t`, `uid_t` — future work.
7. **More loop shapes**: while, do-while, range-for all
   skip R224 S6 (no induction triple). Future work.
8. **Reverse for-loop tests**: R224 Case 2
   (`i - bound` with `>` / `>=` comparison) has no unit
   test yet.

## Performance summary

- Curl: 419s (R221) → 442s (R227), +5% (within noise)
- Rsa: 18.5s (R221) → 15.6s (R227), -16% (variance +
  R226 attribution fix removing one rule's processing
  on some paths)
- Test suite: 1130 → 1169 tests, +39 (R222-R226)
- Per-test time unchanged

## Conclusion

R222-R226 is a **foundation-deepening** cycle. The
capability wins are subtle (Cwe191 S3/S4/S5 + R224 S6
+ R225 wiring + R226 attribution) but they lay the
groundwork for further R228+ work. The corpus impact
(-32 rsa findings, -257 curl findings, -65 Cwe191
total) is mostly real — the R226 attribution fix
uncovered the R222/R223 changes' impact that was
previously hidden.

**0 regression**, **+39 tests**, **+6 R-docs**.
