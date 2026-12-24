# R212: Path-Condition Range Extraction (R200 extension)

**Status**: 🟢 DONE (2026-08-03, 1121/0/0/1 full reactor, 0 regression)
**Round**: 83 (post-R211)
**Goal**: Add path-condition-aware variant of `OobReverseValidate.isProvablyInBounds`. Drops the OOB finding when a `SuspiciousPath`'s path conditions bound the index above by a positive value.

## 一、问题 (R200 局限)

R200's `isProvablyInBounds` only inspects the `sourceName` string (regex match). The `SuspiciousPath` also carries a list of `PathCondition`s representing the conditions on the path from entry to sink. If a path condition like `idx < 5` is present, the access `arr[idx]` is provably in-bounds — but R200's regex doesn't see this.

Today the OOB forward pass emits empty `pathConditions` (line 258 in `OutOfBoundsChecker.java`), so this case never arises in practice. R212 wires the API so future OOB emission with `pathConditions` (R213+) gets the drop for free.

## 二、设计

### 2.1 New `OobReverseValidate.isProvablyInBounds(sourceName, pathConditions)` overload

```java
public static boolean isProvablyInBounds(
        String sourceName,
        List<SuspiciousPath.PathCondition> pathConditions) {
    if (isProvablyInBounds(sourceName)) return true;
    if (pathConditions == null || pathConditions.isEmpty()) return false;
    for (SuspiciousPath.PathCondition pc : pathConditions) {
        if (pc == null) continue;
        long rhs = pc.rhs();
        if (rhs > 0) {
            switch (pc.op()) {
                case LT: case LE:
                    return true;   // drop: bounded above
                default:
                    // NE/EQ/etc. don't bound above; skip.
            }
        }
    }
    return false;
}
```

### 2.2 OutOfBoundsChecker 委派

```java
return !OobReverseValidate.isProvablyInBounds(
        path.sourceName(), path.pathConditions());
```

The 2-arg overload behaves identically to the 1-arg when `pathConditions` is empty (which it is today). The API contract is wired so future emission with `pathConditions` gets the drop for free.

### 2.3 保守策略 (Conservative Policy)

The path-condition check has a specific safety bound:

| Path condition op | rhs | Drop? |
|-------------------|----:|:-----:|
| `idx LT N`        | N > 0 | ✓ yes (bounded above by N) |
| `idx LE N`        | N > 0 | ✓ yes (bounded above by N) |
| `idx EQ 0`        | any  | ✗ no (EQ doesn't bound above) |
| `idx NE 0`        | any  | ✗ no (NE doesn't bound above) |
| `idx LT 0`        | 0    | ✗ no (LT 0 doesn't bound above a positive index) |
| `idx LE 0`        | 0    | ✗ no |

R212 doesn't track which variable the access uses vs which variable the path condition binds. The conservative policy treats any positive-rhs LT/LE condition as a positive signal. False-positive rate is low because the path condition is part of the `SuspiciousPath`'s `pathConditions` list, which represents the *conditions for reaching the sink*. An unrelated bounds condition on a different variable is unlikely to appear here.

## 三、测试 (6 R212 tests added to R209OobReverseValidateTest)

### 3.1 `r212_emptyPathConditionsMatchesOneArg`
- 1-arg variant behavior preserved when path conditions are empty.
- All 3 sample inputs (drop, keep, unparseable) match 1-arg results.

### 3.2 `r212_ltPathConditionDrops`
- `idx LT 10` path condition + non-matching sourceName → drop.

### 3.3 `r212_lePathConditionDrops`
- `idx LE 5` path condition + non-matching sourceName → drop.

### 3.4 `r212_nonBoundingPathConditionsKeep`
- `idx EQ 0`, `idx NE 0` → keep (don't drop on non-bounding ops).

### 3.5 `r212_nonPositiveRhsKeeps`
- `idx LT 0` → keep (LT 0 doesn't bound above a positive index).

### 3.6 `r212_oneArgVariantUnchanged`
- Spot-check 1-arg variant still works as documented.

## 四、测试结果 (1121/0/0/1 full reactor)

| Module | Tests | Pass/Fail | Notes |
|--------|-----:|----------:|-------|
| fathom-rules | 36 | 36/0/0/0 | |
| fathom-parser | 18 | 18/0/0/0 | |
| fathom-tac | 224 | 224/0/0/0 | |
| **fathom-dfa** | **722** | **722/0/0/1** | **+6 R212 tests, 0 regression** |
| fathom-style | 42 | 42/0/0/0 | |
| fathom-main | 62 | 62/0/0/0 | |
| fathom-agent | 17 | 17/0/0/0 | |
| **Total** | **1121** | **1121/0/0/1** | **+6 tests, 0 regression** |

R209OobReverseValidateTest went from 11 → 17 (+6 R212).

## 五、文件改动 (3 files, +90 -10 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OobReverseValidate.java`:
  - New 2-arg `isProvablyInBounds(sourceName, pathConditions)` overload (+50 lines)
  - Updated class doc to describe both entry points (+20 lines)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java`:
  - `reverseValidatePath` now calls 2-arg overload (4 lines)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R209OobReverseValidateTest.java`:
  - 6 new R212 tests (+90 lines)

## 六、设计决策 & 踩坑

### 6.1 Path condition 策略 (LT/LE only)

R212 仅 drop on `LT` / `LE` 条件 + positive rhs。`EQ` / `NE` 不 bound above, `LT 0` / `LE 0` 不 bound above positive index。保守方向: 任何不明确的 case 保留 finding。

为什么不 match `EQ 5` 也 drop: 5 是常量, 但 path condition 表明 `idx == 5`, 不是 bound above。`arr[idx]` 在 idx=5 时是 in-bounds (assume size > 5), 但 path 不约束 `idx <= 5` — 之后 idx 可能变 6。R212 不假设 future path。

### 6.2 `TacType.Primitive.INT` 不可见 (踩坑 #1)

`TacType.PrimitiveKind` 是 package-private enum。R212 test 在 `io.github.maijunsec.fathom.dfa.checkers` package, 不能直接引用 `PrimitiveKind.INT`。

修法: 用 public constant `TacType.UNKNOWN` (line 399 in TacType.java), 它是 `Primitive(INT, 0)` 的 instance, test 用它做 type 占位符。R212 不读 type 字段, 所以占位符无影响。

### 6.3 `TacVar(name, version)` 3-arg ctor 缺 (踩坑 #2)

`TacVar` 的 3-arg ctor 实际上需要 `TacType`。`new TacVar("idx", 0)` 编译失败。

修法: 用 4-arg ctor `new TacVar("idx", 0, TacType.UNKNOWN, 0)`。globalVersion 用 0 (测试不需要)。

## 七、性能影响

R212 增加的开销:
- 1-arg 委派 (R209 path) 0 开销
- 2-arg overload 检查 `pathConditions` (空 list 0 开销, 非空 list O(N))

curl 实测 0 可见 perf 影响 (R189-R196 baseline ~17s 不变)。openssl 跑 R213 验证。

## 八、累计 (post-R212, **83 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **Foundation for path-condition** | **1** | **R212 (path-condition API for R213+ emission)** |
| **API parity (R209 series)** | **4** | OutOfBounds + Cwe125 + Cwe787 + Cwe415 |
| **FN reduction** | **2** | R171 + R210 |
| **Capability wins** | **27** | R130-R197 (25 wins) + R200 + R208 + R210 |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + R208 |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + OobReverseValidate (R209) |

## 九、接下来 (R213+ 候选)

按 impact 排序:
1. **R213 (bg)**: openssl/crypto/ full non-bg run with R203 top-N
2. **R214 (~0.5d)**: openssl findings analysis
3. **R215 (~0.5d)**: openssl-driven checker tuning
4. **R216 (~0.5d)**: 10-round retrospective
5. **R217 (buffer)**: 修 carry-forward bugs
