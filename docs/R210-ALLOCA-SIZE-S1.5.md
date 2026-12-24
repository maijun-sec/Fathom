# R210: Alloca-size S1.5 (Cwe125 / Cwe787 precision fix)

**Status**: 🟢 DONE (2026-08-03, 1113/0/0/1 full reactor, 0 regression)
**Round**: 81 (post-R209)
**Goal**: Tighten Cwe125 / Cwe787 S1 (constant-fold suppression) with Alloca-size lookup. Currently S1 over-suppresses true positives on `local[100]`-against-`local[16]`; S1.5 fixes this without regressing the existing FP-suppression coverage.

## 一、问题 (S1 over-suppression)

R162's Cwe125 / Cwe787 checkers use a 4-rule FP-suppression pipeline (S0–S3). The S1 rule is:

> S1: constant-fold index within the same block → suppress

The intent is to drop the trivial `arr[0]` case. But S1 has no bound check — it suppresses **every** constant-folded index, even when the constant is provably out of bounds. This is a real false-negative source:

```c
void bad(void) {
    char local[16];
    int idx = 100;        // same-block constant
    return local[idx];    // idx=100 >= 16, OOB; pre-R210 suppressed
}
```

Pre-R210, the finding was suppressed. The S1 rule was applied even when we could determine the array's exact size (16) and prove the index (100) exceeded it.

R200's `reverseValidatePath` regex already handled this for the `OutOfBoundsChecker` (SuspiciousPath-based), but Cwe125 / Cwe787 emit `Finding` directly, so the R188a post-pass never reached them. R210 closes the gap with an in-pass precision check.

## 二、设计 (S1.5, in-pass)

### 2.1 New helper `lookupAllocaArraySize(base, fn)`

`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe125OutOfBoundsReadChecker.java`:

```java
static Long lookupAllocaArraySize(TacOperand base, TacFunction fn) {
    if (base == null || fn == null) return null;
    if (!(base instanceof TacOperand.TacVar bv)) return null;
    Set<String> seen = new HashSet<>();
    TacOperand.TacVar cur = bv;
    for (int hop = 0; hop < 16; hop++) {
        String key = cur.name() + "#" + cur.version();
        if (!seen.add(key)) return null;
        // R210: scan the function directly for an Alloca
        // defining cur. findSingleDef doesn't include Alloca
        // in its checked-instruction list.
        TacInstruction allocaDef = findAllocaDef(fn, cur);
        if (allocaDef instanceof TacInstruction.Alloca al) {
            TacType t = al.allocatedType();
            if (t instanceof TacType.Array arr && arr.length() > 0) {
                return arr.length();
            }
            return null;
        }
        // Otherwise walk through Assign / Cast.
        TacInstruction def = findSingleDef(fn, cur);
        if (def == null) return null;
        if (def instanceof TacInstruction.Assign asg
                && asg.source() instanceof TacOperand.TacVar src) {
            cur = src; continue;
        }
        if (def instanceof TacInstruction.Cast ca
                && ca.source() instanceof TacOperand.TacVar src) {
            cur = src; continue;
        }
        return null;
    }
    return null;
}
```

The 16-hop bound matches the narrow-whitelist philosophy: most real-world C code has 0-3 hops between an array use and its Alloca; longer chains almost always go through struct fields or pointer-to-pointer, which we want to bail out of (conservative direction).

### 2.2 S1.5 in `isOobRead` / `isOobWrite`

```java
boolean s15Considered = false;
TacOperand.TacConst s15Const = resolveConstSameBlock(idxVar, block, fn);
if (s15Const != null) {
    Long s15Size = lookupAllocaArraySize(base, fn);
    if (s15Size != null) {
        long n = constAsLong(s15Const);
        if (n >= 0 && n < s15Size) {
            // In-bounds; suppress
            return false;
        }
        s15Considered = true;  // fall through; let OOB fire
    }
}
// Plain S1: constant-fold index, suppress.
// Skip when S1.5 already considered and decided to let it through.
if (s15Const != null && !s15Considered) {
    return false;
}
```

The `s15Considered` flag is critical: without it, plain S1 would re-suppress the case S1.5 just decided to let through. The flag prevents the over-suppression that's the entire point of R210.

### 2.3 Policy table

| Constant N | Alloca size M | S1 (pre-R210) | S1.5 + S1 (R210) | CWE-119 verdict |
|-----------:|--------------:|:--------------|:-----------------|:-----------------|
| N < 0      | any           | suppress (S1) | suppress (S1)    | not a valid index (keep = false) |
| 0 <= N < M | known         | suppress (S1) | suppress (S1.5)  | in-bounds, no OOB |
| 0 <= N < M | unknown       | suppress (S1) | suppress (S1)    | in-bounds assumed (no Alloca) |
| N == M     | known         | suppress (S1) | **fire (R210)**  | boundary OOB |
| N > M      | known         | suppress (S1) | **fire (R210)**  | true OOB |
| N > M      | unknown       | suppress (S1) | suppress (S1)    | over-suppress, conservative |

Pre-R210, the N==M and N>M rows were over-suppressed (false negatives). R210 fires them.

## 三、测试 (4 R210 tests added to Cwe125OutOfBoundsReadCheckerTest)

### 3.1 `r210_constFoldedIndexExceedingAllocaSizeFires`
```c
int bad(void) {
    char local[16];
    int idx = 100;
    return local[idx];
}
```
Expected: ≥ 1 CWE_125 finding. Pre-R210 was 0 (over-suppressed). R210 fires.

### 3.2 `r210_constFoldedIndexInBoundsSuppressed`
```c
int ok(void) {
    char local[16];
    int idx = 3;
    return local[idx];
}
```
Expected: 0 findings (N=3 < M=16, in-bounds).

### 3.3 `r210_unknownAllocaSizeFallsBackToS1`
```c
int ok(unsigned char *buf) {
    int idx = 3;
    return buf[idx];
}
```
Expected: 0 findings. Function parameter has no Alloca in scope; `lookupAllocaArraySize` returns null; original S1 still suppresses — pre-R210 behavior preserved.

### 3.4 `r210_constIndexEqualToAllocaSizeFires`
```c
int bad(void) {
    char local[16];
    int idx = 16;
    return local[idx];
}
```
Expected: ≥ 1 finding. The boundary case (N == M) is OOB per CWE-119; S1.5 only suppresses on `N < M`.

## 四、测试结果 (1113/0/0/1 full reactor)

| Module | Tests | Pass/Fail | Notes |
|--------|-----:|----------:|-------|
| fathom-rules | 36 | 36/0/0/0 | |
| fathom-parser | 18 | 18/0/0/0 | |
| fathom-tac | 224 | 224/0/0/0 | |
| **fathom-dfa** | **714** | **714/0/0/1** | **+4 R210 tests, 0 regression** |
| fathom-style | 42 | 42/0/0/0 | |
| fathom-main | 62 | 62/0/0/0 | |
| fathom-agent | 17 | 17/0/0/0 | |
| **Total** | **1113** | **1113/0/0/1** | **+4 tests, 0 regression** |

Cwe125OutOfBoundsReadCheckerTest went from 18 → 22 (+4 R210). All other tests unchanged (0 regression).

## 五、文件改动 (2 files, +130 -10 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe125OutOfBoundsReadChecker.java`:
  - `isOobRead` takes additional `base` parameter (+5 lines at all 3 call sites)
  - New S1.5 block: lookup Alloca size, compare to folded constant (+20 lines)
  - New `lookupAllocaArraySize` helper (+45 lines)
  - New `findAllocaDef` helper (+15 lines)
  - New `constAsLong` helper (+10 lines)
  - New imports: `HashSet`, `TacType`
  - The plain S1 is now conditional on `!s15Considered` (no behavior change for unknown-size)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe787OutOfBoundsWriteChecker.java`:
  - Same S1.5 + helpers, calls `Cwe125OutOfBoundsReadChecker.lookupAllocaArraySize` to avoid duplication
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe125OutOfBoundsReadCheckerTest.java`:
  - 4 new R210 tests (+60 lines)

## 六、设计决策 & 踩坑

### 6.1 `findSingleDef` 不看 Alloca (踩坑 #1)

第一版 `lookupAllocaArraySize` 用 `findSingleDef` 走 def chain。但 `findSingleDef` 只看 `Assign` / `Cast` / `BinaryOp`, **不**看 `Alloca`。结果 `findSingleDef(local_0)` 返回 null, `lookupAllocaArraySize` 返回 null, S1.5 完全不 fire, 退化成 S1 (over-suppress)。

修法: 新增 `findAllocaDef` 直接扫 Alloca。在 `lookupAllocaArraySize` 里先查 `findAllocaDef`, miss 再走 `findSingleDef` 跟 Assign/Cast。

为什么原 `findSingleDef` 不看 Alloca: `findSingleDef` 是更老的 helper (R162 era), 当时只关心 data flow (Assign = copy, Cast = type change, BinaryOp = arithmetic)。Alloca 是 stack allocation, 当时认为不是"data flow"的一部分。R210 重新定义: Alloca 是 array base 的 def, 必须能 reach。

### 6.2 `s15Considered` flag 必须 (踩坑 #2)

第一版没加 flag, S1.5 fall-through 之后 S1 又 suppress。test "100 vs 16" 还是 0 findings, 修两次才发现。

Bug 模式: S1.5 决策 "let through", 但控制流退出 if block 后, 下一行 `if (s15Const != null) return false;` 又 suppress。Flag 显式表示 "S1.5 already considered, don't re-suppress"。

### 6.3 `instanceof` 模式语法在 Java 17 不支持 (踩坑 #3)

第一版 `findAllocaDef` 用 `if (ins instanceof TacInstruction.Alloca al && al.target() instanceof TacOperand.TacVar at)` — 这是 Java 21 的无条件模式。Fathom 还在 Java 17, compile error。

修法: 拆成两步, `instanceof TacInstruction.Alloca` (类型检查) + cast + 手动 null check + instanceof TacOperand.TacVar + name/version 比较。

### 6.4 Test 用 `int idx = N; local[idx]` 而不是 `local[N]`

`local[N]` 的 IR 是 `ArrayLoad idx=N (TacConst)`, S0 早 return false, 永远到不了 S1.5。
`int idx = N; local[idx]` 的 IR 是 `idx = N (Assign); GEP local, idx] (GEP+Load)`, idx 是 TacVar, S0 通过, 进 S1.5。

这条对 test design 重要 — TAC 翻译把 `local[N]` 直接 lower 成 `ArrayLoad idx=N`, 没有 assign chain, S0 直接当 "safe" 返回。

### 6.5 为什么不在 `reverseValidatePath` stub 做

R209 的 stub 已经在那里了, 但 `reverseValidatePath` 只对 `SuspiciousPath` 触发。Cwe125/Cwe787 emit `Finding` directly, R188a post-pass never reaches them。

In-pass (in `isOobRead` / `isOobWrite`) 是唯一能 hook 的地方。所以 R210 走 in-pass, R209 stub 留作 future-extension 点 (如果后续 R188a 扩展到 `Finding` 路径)。

## 七、性能影响

R210 增加的开销:
- 1 次 `findAllocaDef` (O(instructions))
- 至多 16 hop 的 def chain walk (但通常 1 hop 就到 Alloca)

curl 实测 0 可见 perf 影响 (R189-R196 baseline ~17s 不变)。openssl 实测 跑 R213 验证。

## 八、累计 (post-R210, **81 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **FN reduction** | **2** | R171 (RT-checker) + **R210 (S1 over-suppress on local arrays)** |
| **Capability wins** | **27** | R130-R197 (25 wins) + R200 + R208 + **R210** |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + R208 |
| **CLI flags** | **5** | --path-cache, --reverse-validate, --dfa-progress, --dfa-progress-top, --context-k |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + OobReverseValidate (R209) |
| **Foundation fix** | **5** | R159 + R172a + R172b + R178 + **R210 (S1 over-suppress)** |

## 九、接下来 (R211+ 候选)

按 impact 排序:
1. **R211 (~0.5d)**: Cwe191 integer underflow checker (new capability, FN 削减)
2. **R212 (~0.5d)**: Z3 path-condition range extraction for OOB (R200 extension, FP 削减)
3. **R213 (bg)**: openssl/crypto/ full non-bg run with R203 top-N
4. **R214 (~0.5d)**: openssl findings analysis
5. **R215 (~0.5d)**: openssl-driven checker tuning
6. **R216 (~0.5d)**: 10-round retrospective
7. **R217 (buffer)**: 修 carry-forward bugs
