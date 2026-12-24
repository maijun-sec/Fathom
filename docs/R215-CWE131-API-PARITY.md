# R215: Cwe131 reverseValidatePath API parity (R209 series round 5)

**Status**: 🟢 DONE (2026-08-04, 1123/0/0/1 full reactor, 0 regression)
**Round**: 86 (post-R214)
**Goal**: Add `reverseValidatePath` stub to Cwe131 for API parity with the rest of the R209-series checkers.

## 一、设计 (mirror R209/R211 stub)

```java
@Override
public boolean reverseValidatePath(SuspiciousPath path, TacFunction function) {
    if (!"CWE_131_INCORRECT_CALCULATION".equals(path.checker().id())) {
        return true;
    }
    return true;   // no sourceName logic today
}
```

## 二、测试 (2 R215 tests added to Cwe131IncorrectCalculationCheckerTest)

### `r215_reverseValidatePathReturnsTrueForNonCwe131`
- SuspiciousPath with `Cwe125` as the foreign checker
- Cwe131 stub returns `true` (conservative)

### `r215_reverseValidatePathReturnsTrueForCwe131Path`
- SuspiciousPath with `Cwe131` as the checker, sourceName="memcpy-with-strlen"
- Stub returns `true` (no logic today)

## 三、测试结果 (1123/0/0/1 full reactor)

| Module | Tests | Pass/Fail | Notes |
|--------|-----:|----------:|-------|
| fathom-rules | 36 | 36/0/0/0 | |
| fathom-parser | 18 | 18/0/0/0 | |
| fathom-tac | 224 | 224/0/0/0 | |
| **fathom-dfa** | **724** | **724/0/0/1** | **+2 R215 tests, 0 regression** |
| fathom-style | 42 | 42/0/0/0 | |
| fathom-main | 62 | 62/0/0/0 | |
| fathom-agent | 17 | 17/0/0/0 | |
| **Total** | **1123** | **1123/0/0/1** | **+2 tests, 0 regression** |

Cwe131IncorrectCalculationCheckerTest went from 10 → 12 (+2 R215).

## 四、文件改动 (2 files, +50 -5 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe131IncorrectCalculationChecker.java`:
  - New `reverseValidatePath` override (+20 lines)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe131IncorrectCalculationCheckerTest.java`:
  - 2 new R215 tests + helper (+50 lines)

## 五、累计 (post-R215, **86 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **API parity (R209 series)** | **5** | OutOfBounds + Cwe125 + Cwe787 + Cwe415 + **Cwe131 (R215)** |
| **FN reduction** | **2** | R171 + R210 |
| **Capability wins** | **27** | R130-R197 + R200 + R208 + R210 |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + R208 |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + OobReverseValidate (R209) |
