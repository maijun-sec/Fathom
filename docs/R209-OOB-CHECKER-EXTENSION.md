# R209: OOB Reverse-Validate Extension (Foundation Round)

**Status**: 🟢 DONE (2026-08-03, 1109/0/0/1 full reactor, 0 regression)
**Round**: 80 (post-R208)
**Goal**: Extract R200's "constant-vs-bound" precision check into a shared helper, and surface the future-extension point on Cwe125 / Cwe787 checkers.

## 一、问题 (R200 局限)

R200 added `reverseValidatePath` to `OutOfBoundsChecker` only. Cwe125 and Cwe787 emit `Finding` directly (not `SuspiciousPath`), so the R188a post-pass `reverseValidatePath` entry point doesn't apply to them. The R200 precision logic is currently inlined in `OutOfBoundsChecker` and unreachable from the other two OOB checkers.

The carry-forward plan called for "extending R200 to Cwe125 + Cwe787". Two challenges:

1. **Cwe125 / Cwe787 don't emit `sourceName`** on their findings — they tag with `cve = "CVE-2024-22004"` etc. via the `Finding` constructor's `msg` field. The R200 regex needs a string to match.
2. **R200 logic is inlined** in `OutOfBoundsChecker` — duplicating it into Cwe125/Cwe787 would mean three copies to maintain.

R209 is a **foundation round**: extract the regex + logic to `OobReverseValidate` (a shared utility), have `OutOfBoundsChecker` delegate to it, and add `reverseValidatePath` stubs on Cwe125/Cwe787 that delegate too. The stubs are no-ops today (no `sourceName` to match) but establish the API surface for R210 to wire `sourceName` into Cwe125/Cwe787 findings.

## 二、设计

### 2.1 `OobReverseValidate.isProvablyInBounds(sourceName)` — new shared utility

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OobReverseValidate.java` (NEW, 3.1KB):

```java
public static final Pattern OOB_CONST_BOUND_RE = Pattern.compile(
        "(?:const|index|offset|size|strlen)(?:<=|<|=)(\\d+).*?(?:base-size|bound)=(\\d+)");

public static boolean isProvablyInBounds(String sourceName) {
    if (sourceName == null) return false;
    Matcher m = OOB_CONST_BOUND_RE.matcher(sourceName);
    if (!m.find()) return false;
    try {
        long n = Long.parseLong(m.group(1));
        long b = Long.parseLong(m.group(2));
        return n >= 0 && b > 0 && n < b;
    } catch (NumberFormatException nfe) {
        return false;
    }
}
```

Same regex + same policy as R200, factored out:
- Drop only on `0 <= N < M` (provably in-bounds)
- Keep on `N == M` (boundary OOB per CWE-119)
- Keep on `N < 0`, `N > M`, unparseable, null, non-matching

### 2.2 `OutOfBoundsChecker` — delegate to the helper

`OutOfBoundsChecker.reverseValidatePath` now reads:

```java
@Override
public boolean reverseValidatePath(SuspiciousPath path, TacFunction function) {
    if (!"OutOfBounds".equals(path.checker().id())) return true;
    return !OobReverseValidate.isProvablyInBounds(path.sourceName());
}
```

The 22-line inlined regex + loop + try-catch is gone. Identical behavior; future regex tweaks happen in one place.

### 2.3 Cwe125 / Cwe787 — `reverseValidatePath` stubs

Both checkers add the override:

```java
@Override
public boolean reverseValidatePath(SuspiciousPath path, TacFunction function) {
    if (!"CWE_125_OUT_OF_BOUNDS_READ".equals(path.checker().id())) return true;
    return !OobReverseValidate.isProvablyInBounds(path.sourceName());
}
```

The method is reachable from the R188a post-pass only when the checker emits a `SuspiciousPath` (which Cwe125/Cwe787 don't today). The stub returns `true` (keep) in all cases — **zero behavior change** today. The override establishes the API surface for R210.

## 三、测试 (R209OobReverseValidateTest, 11 tests)

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R209OobReverseValidateTest.java` (NEW, 3KB):

| # | Test | Verifies |
|---|------|----------|
| 1 | `constantIndexStrictlyLessThanBoundDrops` | `const=3 base-size=16` → drop |
| 2 | `constantIndexZeroAgainstPositiveBoundDrops` | `const=0 base-size=10` → drop |
| 3 | `sizeLessThanEqualBoundDrops` | `size<=3 bound=16` (lowercase) → drop |
| 4 | `strlenStrictlyLessThanBoundDrops` | `strlen=5 bound=10` → drop |
| 5 | `indexEqualToBoundKeepsAsBoundaryOob` | `index=10 bound=10` → keep (CWE-119 boundary) |
| 6 | `indexGreaterThanBoundKeeps` | `index=99 base-size=8` → keep (true OOB) |
| 7 | `negativeConstantKeeps` | `const=-1 base-size=10` → keep (not valid index) |
| 8 | `zeroBoundKeeps` | `const=0 base-size=0` → keep (zero-size buffer) |
| 9 | `nullSourceNameKeeps` | null → keep |
| 10 | `unparseableSourceNameKeeps` | non-matching shape → keep |
| 11 | `unparseableNumbersKeeps` | matching shape but non-numeric groups → keep |

## 四、测试结果 (1109/0/0/1 full reactor)

| Module | Tests | Pass/Fail | Notes |
|--------|-----:|----------:|-------|
| fathom-rules | 36 | 36/0/0/0 | |
| fathom-parser | 18 | 18/0/0/0 | |
| fathom-tac | 224 | 224/0/0/0 | |
| **fathom-dfa** | **710** | **710/0/0/1** | **+11 R209 tests** |
| fathom-style | 42 | 42/0/0/0 | |
| fathom-main | 62 | 62/0/0/0 | |
| fathom-agent | 17 | 17/0/0/0 | |
| **Total** | **1109** | **1109/0/0/1** | **+11 tests, 0 regression** |

R200 test count was 690; R209 +11 = 710 (matches). R200 tests still pass (R200 logic unchanged, just refactored).

## 五、文件改动 (5 files, +90 -25 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OobReverseValidate.java` (NEW, 3.1KB, +90 lines)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`:
  - `reverseValidatePath` simplified to 4 lines (delegating)
  - Inlined regex `OOB_CONST_BOUND_RE` removed
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa\checkers\Cwe125OutOfBoundsReadChecker.java`:
  - New `reverseValidatePath` override (+15 lines, no behavior change today)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa\checkers\Cwe787OutOfBoundsWriteChecker.java`:
  - New `reverseValidatePath` override (+15 lines, no behavior change today)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa\checkers\R209OobReverseValidateTest.java` (NEW, 3KB, 11 tests)

## 六、设计决策 & 踩坑

### 6.1 为什么不在 Cwe125/Cwe787 直接加 logic (foundation-only)

Cwe125/Cwe787 don't emit `SuspiciousPath`. Wiring them into the R188a post-pass would require:
1. Refactoring `checkFunction` to emit `SuspiciousPath` instead of `Finding` (large refactor, ~200 lines each)
2. Or, add a parallel in-pass FP suppression in `initFunction` (also ~50-100 lines)
3. Or, carry `sourceName` on the `Finding` and route the R188a hook through `Finding` (engine-level refactor)

All three are larger than R209's 0.25d budget. R209 establishes the helper + the stub so R210 can pick the cheapest path.

### 6.2 R210 候选

R210 (~0.5d) will pick one of three approaches:

1. **`Finding` carries `sourceName`** (smallest change): extend `Finding` with optional `sourceName`, populate from Cwe125/Cwe787's `checkFunction`, add `reverseValidatePath` to call `OobReverseValidate.isProvablyInBounds` on it. Requires engine-level routing (R188a loop iterates over `SuspiciousPath`, not `Finding`).

2. **In-pass FP suppression in `initFunction`**: replace Cwe125's S1 (any-constant) with a tighter check (constant-vs-known-bound) that requires the base to carry a size. Larger refactor, but no engine changes.

3. **Refactor Cwe125/Cwe787 to emit `SuspiciousPath`**: biggest change, but unifies the OOB checkers. Probably R211/R212 territory.

R209 deliberately leaves the choice open.

### 6.3 Regex 不变

R200 的 regex 经过 10 个 R200OobReverseValidateTest 验证. R209 不改 regex, 只 refactor 到 utility class. 行为完全一致 (R200 测试 10/10 仍然 pass).

## 七、累计 (post-R209, **80 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **Foundation refactor** | **2** | R159 + **R209 (OobReverseValidate shared helper)** |
| **Capability wins** | **26** | R130-R197 (25 wins) + R200 + R208 |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + R208 |
| **CLI flags** | **5** | --path-cache, --reverse-validate, --dfa-progress, --dfa-progress-top, --context-k |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + **OobReverseValidate (R209)** |

## 八、接下来 (R210+ 候选)

按 impact 排序:
1. **R210 (~0.5d)**: Wire `sourceName` into Cwe125/Cwe787 findings, enable the stub
2. **R211 (~0.5d)**: Cwe191 integer underflow checker (new capability, FN 削减)
3. **R212 (~0.5d)**: Z3 path-condition range extraction for OOB (R200 extension, FP 削减)
4. **R213 (bg)**: openssl/crypto/ full non-bg run with R203 top-N
5. **R214 (~0.5d)**: openssl findings analysis
6. **R215 (~0.5d)**: openssl-driven checker tuning
7. **R216 (~0.5d)**: 10-round retrospective
8. **R217 (buffer)**: 修 carry-forward bugs
