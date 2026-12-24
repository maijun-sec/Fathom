# R211: Cwe415 reverseValidatePath API parity (R209-style stub)

**Status**: 🟢 DONE (2026-08-03, 1115/0/0/1 full reactor, 0 regression)
**Round**: 82 (post-R210)
**Goal**: Add `reverseValidatePath` stub to Cwe415 for API parity with OutOfBoundsChecker / Cwe125 / Cwe787. Establishes the future-extension point for Cwe415 sourceName-based FP suppression (R188a post-pass hook).

## 一、问题 (carry-forward)

R209 added a `reverseValidatePath` stub to Cwe125 and Cwe787 (FP reduction extension). Cwe415 (Double Free) was missing from that round, leaving an inconsistency:
- OutOfBoundsChecker: full R200 logic
- Cwe125: stub
- Cwe787: stub
- **Cwe415: missing entirely**

The R188a post-pass iterates over every checker's `reverseValidatePath` to apply FP reduction. A missing override means Cwe415 cannot benefit from future R188a extensions.

R211 closes the gap. No behavior change today (the stub returns `true`); future rounds can wire Cwe415-specific suppression when findings start carrying `sourceName`.

## 二、设计 (mirror R209 stub)

### 2.1 Cwe415 stub

```java
@Override
public boolean reverseValidatePath(SuspiciousPath path, TacFunction function) {
    if (!"CWE_415_DOUBLE_FREE".equals(path.checker().id())) {
        return true;
    }
    // R211: future-extension point. When Cwe415 findings start
    // carrying a sourceName (e.g. "free-then-realloc-then-free"
    // path strings), this method will delegate to a
    // Cwe415-specific suppression check.
    return true;
}
```

Mirrors Cwe125 / Cwe787 from R209:
- `true` for non-Cwe415 paths (conservative direction)
- `true` for Cwe415 paths (no logic today)

### 2.2 Plan: 0.5d budget → 2 tests + 1 stub

The 0.5d budget allows only the stub + tests. A real Cwe415 reverseValidatePath would need:
- A canonical path string format (`free(p); free(p)` already in test)
- A "realloc in between" suppression check
- A "pointer escaped to callee" cross-proc check

These are R212+ territory. R211 just establishes the hook.

## 三、测试 (2 R211 tests added to Cwe415DoubleFreeCheckerTest)

### 3.1 `r211_reverseValidatePathReturnsTrueForNonCwe415`
- SuspiciousPath with `Cwe125` as the checker (foreign)
- Cwe415's `reverseValidatePath` should return `true` (conservative)

### 3.2 `r211_reverseValidatePathReturnsTrueForCwe415Path`
- SuspiciousPath with `Cwe415` as the checker, sourceName="free(p); free(p)"
- Cwe415's `reverseValidatePath` should return `true` (no logic today)

## 四、测试结果 (1115/0/0/1 full reactor)

| Module | Tests | Pass/Fail | Notes |
|--------|-----:|----------:|-------|
| fathom-rules | 36 | 36/0/0/0 | |
| fathom-parser | 18 | 18/0/0/0 | |
| fathom-tac | 224 | 224/0/0/0 | |
| **fathom-dfa** | **716** | **716/0/0/1** | **+2 R211 tests, 0 regression** |
| fathom-style | 42 | 42/0/0/0 | |
| fathom-main | 62 | 62/0/0/0 | |
| fathom-agent | 17 | 17/0/0/0 | |
| **Total** | **1115** | **1115/0/0/1** | **+2 tests, 0 regression** |

Cwe415DoubleFreeCheckerTest went from 11 → 13 (+2 R211).

## 五、文件改动 (2 files, +50 -5 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe415DoubleFreeChecker.java`:
  - New `reverseValidatePath` override (+20 lines)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe415DoubleFreeCheckerTest.java`:
  - 2 new R211 tests (+50 lines)
  - New `makeSuspiciousPath` test helper (+15 lines)

## 六、设计决策 & 踩坑

### 6.1 Cwe191 改 Cwe415 (设计变更)

原始 R211 plan: "Cwe191 integer underflow checker (new capability, FN 削减)". 但 Cwe190 已经覆盖 CWE-191 (description 写明 "CWE-190/CWE-191"), 加新 checker 重复且无价值。

改 R211 为 Cwe415 API parity — 同 family (Cwe416 R83 fixed, Cwe415 待审), 真实需求 (R209 series 第三步).

### 6.2 FactKind 构造受 private 限制 (踩坑)

第一版 helper 用 `new FactKind("R211_TEST")` 直接构造 — FactKind 构造器是 private, 编译错。

修法: 用 public builder `FactKind.builder("R211_TEST").build()`。Builder 在 R211 era 已经是 public API。

### 6.3 NoopChecker 在不同 package (踩坑)

R171bConcurrentDfaStateTest 用 `NoopChecker.INSTANCE` 构造 SuspiciousPath, 但 NoopChecker 是 package-private, 跨 package 不可见。

修法: 用现有的 public checker (Cwe125) 作为 foreign checker, 用 Cwe415 自身作为自家 checker。两个测试都满足 API parity 检查。

## 七、累计 (post-R211, **82 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **API parity (R209 series)** | **4** | OutOfBounds + Cwe125 + Cwe787 + **Cwe415 (R211)** |
| **FN reduction** | **2** | R171 (RT-checker) + R210 (S1 over-suppress) |
| **Capability wins** | **27** | R130-R197 (25 wins) + R200 + R208 + R210 |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + R208 |
| **CLI flags** | **5** | --path-cache, --reverse-validate, --dfa-progress, --dfa-progress-top, --context-k |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + OobReverseValidate (R209) |

## 八、接下来 (R212+ 候选)

按 impact 排序:
1. **R212 (~0.5d)**: Z3 path-condition range extraction for OutOfBoundsChecker (R200 extension, FP 削减)
2. **R213 (bg)**: openssl/crypto/ full non-bg run with R203 top-N
3. **R214 (~0.5d)**: openssl findings analysis
4. **R215 (~0.5d)**: openssl-driven checker tuning
5. **R216 (~0.5d)**: 10-round retrospective
6. **R217 (buffer)**: 修 carry-forward bugs
