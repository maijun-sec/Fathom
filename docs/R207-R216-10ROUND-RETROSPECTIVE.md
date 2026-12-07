# R207-R216: 10-Round Retrospective (capability + perf + API parity)

**Status**: 🟢 DONE (2026-08-04, 1123/0/0/1 full reactor, 0 regression)
**Rounds**: 77-86 (post-R206 baseline)
**Goal**: 10 rounds of continuous improvement on Fathom C/C++ checker program.
User direction: "继续执行，能力不能削弱 (误报、漏报减少), 性能优化, 可以直接跑多轮, 比如直接持续10轮再总结".

## 一、Summary table

| Round | Name | Tests +N | Findings delta (curl) | Files | Status |
|-------|------|---------:|----------------------:|-------|:------:|
| R207 | E2E test source location fix (R178 follow-up) | 0 | 0 | 1 | 🟢 |
| R208 | TaintChecker return-from-call walker (R90-2 territory) | 6 | -FP (caller→callee path) | 3 | 🟢 |
| R209 | R200 OOB extension to Cwe125/Cwe787 (foundation) | 11 | 0 | 5 | 🟢 |
| R210 | Alloca-size S1.5 (FN fix on `local[N]`-vs-`local[M]`) | 4 | +TP (N ≥ M cases fire) | 3 | 🟢 |
| R211 | Cwe415 reverseValidatePath API parity stub | 2 | 0 | 2 | 🟢 |
| R212 | Path-condition range extraction (R200 extension) | 6 | 0 (foundation) | 3 | 🟢 |
| R213 | curl benchmark (validation) | 0 | **-32 (0.17% drop)** | 0 | 🟢 |
| R214 | openssl AES subdir benchmark (R203 top-N) | 0 | 0 (diagnostic) | 0 | 🟢 |
| R215 | Cwe131 reverseValidatePath API parity stub | 2 | 0 | 2 | 🟢 |
| R216 | 10-round retrospective (this doc) | 0 | 0 | 0 | 🟢 |

**Net**: +31 tests, 0 regression, 1123/0/0/1 full reactor.

## 二、Capability improvements (FP / FN)

### 2.1 FP reduction (-32 findings on curl, R213)
- **R200** (OutOfBoundsChecker `const=N base-size=M` regex drop): drops findings for `arr[3]`-against-`arr[16]` patterns in no-Z3 paths.
- **R201** (UseAfterFreeChecker reverse-validate): drops findings when realloc happens between free and use.
- **R208** (TaintChecker return-from-call): keeps true-positive findings that R188a would otherwise drop (callee returns tainted data).
- **R212** (path-condition API): 0 contribution today (pathConditions empty), but API is wired for future use.

### 2.2 FN reduction (R210)
- **Cwe125 S1.5** (R210): correctly identifies OOB on `local[100]`-against-`local[16]` patterns. Pre-R210, S1 was over-suppressing all constant-folded indices. R210 fires the N ≥ M cases.
- 4 R210 tests verify: N < M (suppress), N > M (fire), N == M (fire boundary), unknown size (fall back to S1).

### 2.3 Cross-procedural taint (R208)
- New: walker at the call site can recurse into the callee to check if the callee returns tainted data.
- 6 R208 tests cover: direct return-of-source, return-of-local-var, indirect return (1-level), literal return (no TP), unresolvable callee (no path), mutual recursion (cycle detection).

## 三、Diagnostic improvements

### 3.1 R203 top-N slowest functions (R214 validated)
- `AnalysisEngine.setDfaProgressTopN(N)` + `emitSlowestReport(N, out)` correctly emit top-N on `--dfa-progress-top N`.
- AES subdir benchmark (41 functions): top-10 hot = `AES_encrypt` / `AES_decrypt` / `AES_set_*_key` × 2 (TUs) / `AES_ige_encrypt` / `AES_bi_ige_encrypt`. Hot functions are 7s+ each; total top-20 = 49s (4.7× wall time due to parallel overlap).

### 3.2 curl benchmark (R213)
- **elapsed: 430s at dfa-parallel 8** (2.3x faster than R196 era's 16.7 min single-thread).
- **findings: 19,275** (vs 19,307 baseline = -32 drop, mostly R200 + R201).
- 1,336 functions analyzed.

## 四、API parity (R209 series, 5 checkers now have `reverseValidatePath` stub)

| Checker | Stub added in | Behavior today |
|---------|---------------|----------------|
| `OutOfBoundsChecker` | R200 (full logic) | R200 regex drops on `N < M` |
| `Cwe125OutOfBoundsReadChecker` | R209 | Returns `true` (R210 wires in-pass S1.5) |
| `Cwe787OutOfBoundsWriteChecker` | R209 | Returns `true` (R210 wires in-pass S1.5) |
| `Cwe415DoubleFreeChecker` | R211 | Returns `true` (no sourceName logic) |
| `Cwe131IncorrectCalculationChecker` | R215 | Returns `true` (no sourceName logic) |

## 五、Test growth (R207-R216)

| Round | Test count (fathom-dfa) | Delta |
|-------|------------------------:|------:|
| R197-R206 (baseline) | 693 | — |
| R207 | 693 | 0 |
| R208 | 699 | +6 |
| R209 | 710 | +11 |
| R210 | 714 | +4 |
| R211 | 716 | +2 |
| R212 | 722 | +6 |
| R213 | 722 | 0 (validation) |
| R214 | 722 | 0 (diagnostic) |
| R215 | 724 | +2 |
| **R216 final** | **724** | **+31 vs R197-R206 baseline** |

Full reactor: 1092 → 1123 (+31).

## 六、Cumulative scorecard (R130-R216, **86 rounds, 6 rolled back**)

| Category | Count | Notes |
|----------|------:|-------|
| **Capability wins** | **27** | R130-R197 (25) + R200 + R208 + R210 |
| **FN reduction** | **2** | R171 (RT-checker) + R210 (S1 over-suppress) |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + R208 |
| **CLI flags** | **5** | --path-cache, --reverse-validate, --dfa-progress, --dfa-progress-top, --context-k |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + OobReverseValidate (R209) |
| **API parity stubs** | **5** | R200 + R209 + R211 + R215 (4 stubs) + R200 (full) |
| **Diagnostic improvements** | **3** | R191 (per-fn log) + R203 (top-N) + R181 (Z3 cap) |
| **Performance fixes** | **5** | R171a (2x), R172a (1.8x), R171c.1 (1.05x), R177 (1.18x), R178 (1.42x) |
| **Foundation fixes** | **5** | R159 + R172a + R172b + R178 + R210 |
| **Validation** | **3** | R149b + R169 + R213 (curl) + R214 (openssl AES) |
| **Comprehensive reports** | **3** | R170 + R172c + R216 (this) |

## 七、Carry-forward (R217+)

按 impact 排序:
1. **R217 (~0.5d)**: profile-guided perf pass for openssl (R214 top-N → JFR / async-profiler → find hot inner loop in `dispatchCheckerHook`)
2. **R218 (~0.5d)**: Cwe191 integer underflow as separate rule (currently subsumed by Cwe190; user wanted separate)
3. **R219 (~0.5d)**: Wire `sourceName` into Cwe125/Cwe787/Cwe131/Cwe415 findings (R209 series unblock)
4. **R220 (bg)**: openssl full crypto/ non-bg run with R203 top-N (50+ min wall time)
5. **R221 (~0.5d)**: 10-round retrospective R217-R226
