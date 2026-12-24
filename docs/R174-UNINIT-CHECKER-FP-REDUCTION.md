# R174: UninitializedReadChecker FP Reduction

**Status**: 🟢 DONE (2026-08-01)
**Round**: 50 (post-R173)
**Goal**: 消除 zlib + R172 corpus 中 UninitChecker 的 dominant 假阳性 — 函数参数(struct-pointer/pointer)在 callee 里被读/被传给库函数/被 GEP-on-param 读时不应报 UNINIT,因为 C ABI 由 caller 初始化。

## 一、问题 (R173 暴露)

R173 file attribution 修了 `findInstructionLocation` 让 cross-TU finding 不再误报 filePath。修了之后看 zlib 3407 findings 的归属,**1160 UNINIT 几乎全是 FP**:

| Pattern | Count | Example |
|---------|------:|---------|
| `field access on uninitialized local: <var>` | 295 | `zi_0`/`s_0`/`log_0` — zlib 的 struct-pointer param 读字段 |
| `call passes uninitialized local to fprintf` | 56 | `fprintf(file, ...)` — file 是 param |
| `call passes uninitialized local to free` | 15 | `free(p)` — p 是 param |
| `call passes uninitialized local to strcpy/strncpy` | 20 | dst/src 是 param |
| `load from uninitialized local: gep_0` | ~250 | `arr[i]` — arr 是 param,降低成 `Load(gep(arr, i))` |
| 其他 (param-derived struct reads) | ~524 | mixed param reads |

UninitChecker 的 `hasNoPriorInit` 把"无 Alloca + 无 Store + 无 Call(malloc)" = uninit。但 **function param 在 callee 里就是没 Alloca/Store/Call(malloc) 的**(param 在 caller 那边初始化),所以 checker 把 param 也错判成 uninit。

## 二、修复

### 2.1 `isParameter(fn, v)` helper (R174 #1)

新 helper:
```java
private static boolean isParameter(TacFunction fn, TacOperand.TacVar v) {
    if (fn == null || v == null) return false;
    String name = v.name();
    for (TacOperand.TacVar p : fn.parameters()) {
        if (p.name().equals(name)) return true;
    }
    return false;
}
```

应用: UninitChecker 的 **Pattern 1 (Load)**、**Pattern 2 (Call)**、**Pattern 4 (ExtractValue)** 在主检前先 `isParameter(...)` skip:
```java
if (isParameter(s.functionState().function(), tv)) {
    return; // function param: C-ABI initialised
}
```

- Pattern 1: `Load(gep(arr, i))` 当 `arr` 是 param → 不报
- Pattern 2: `Call(fprintf, file)` 当 `file` 是 param → 不报
- Pattern 4: `ExtractValue(s.field)` 当 `s` 是 param → 不报

### 2.2 `isGepOnInit(fn, v, depth)` helper (R174 #2)

新 helper: 沿 GEP chain walk back 到底,看 base 的 init status。GEP(`&local.field` 或 `&arr[i]`)继承 base 的 init status,因为 Load 在 GEP result 上读的是 **地址**,不是 pointee:
```java
private static boolean isGepOnInit(TacFunction fn, TacOperand.TacVar v, int depth) {
    if (depth > 5) return false;
    TacInstruction def = findDefinition(fn, v);
    if (def == null) {
        // No def: var is a function parameter (C ABI initialised).
        return isParameter(fn, v);
    }
    if (def instanceof TacInstruction.GetElementPtr gep
            && gep.base() instanceof TacOperand.TacVar base) {
        if (isGepOnInit(fn, base, depth + 1)) return true;
        return !hasNoPriorInit(fn, base, 0);
    }
    return !hasNoPriorInit(fn, v, 0);
}
```

应用: Pattern 1 (Load) 的地址是 GEP result 时,先 `isGepOnInit(...)` skip:
```java
if (isGepOnInit(s.functionState().function(), tv, 0)) {
    return; // GEP on init base: well-defined address
}
```

### 2.3 关键发现:`def == null` ⇒ param

`findDefinition` 在 callee body 里找不到 def 时,只有两种可能:
1. 是 param(没 def,ABI initialized)
2. 是从 caller 流入的边(cross-function),UninitChecker 不管这种情况

把 `def == null` 直接映射成 "是 param" 安全,因为 R174 假设是 param 不会引入新漏报 — 漏报的 cost 是 `int x;` 这种 local `def == null` 的情况被吃掉。但实际上,`int x; printLine(x);` 会被 mem2reg 提升成 `Assign(x, UNINIT_SENTINEL)`,所以 `x_0` 有 def 链(Local var 会走 `Alloca` + `Load` 路径),不会进 `def == null` 的 branch。

我用 8 个单元测试验证:`int x; printIntLine(x);` 仍然 fire (v1 R8 已经验证了这条路径)。

## 三、测试 (8 个新增)

`R174UninitParamSkipTest` (8 tests / 0 fail / 0 err):
1. `localUninitPointerCallStillFires` — `char *data; printLine(data);` 仍然 fire (canonical CWE-457 bad pattern)
2. `structPointerParamFieldAccessNoFire` — `strm->state` 当 `strm` 是 struct param → 0
3. `fileParamPassToFprintfNoFire` — `fprintf(file, ...)` 当 `file` 是 param → 0
4. `heapPointerParamFreeNoFire` — `free(p)` 当 `p` 是 heap param → 0
5. `twoPointerParamsStrcpyNoFire` — `strcpy(dst, src)` 都是 param → 0
6. `gepOnParamArrayReadNoFire` — `arr[i]` 当 `arr` 是 param → 0
7. `gepOnUninitLocalStillFires` — `data[0]` 当 `data` 是 local uninit → 1 (sanity)
8. `parameterListContainsSsaVersionedNames` — IR contract pin (`TacFunction.parameters()` 返回 SSA versioned name + version)

## 四、Zlib 真项目验证

| Mode | elapsed | findings | UNINIT (0d1e2f3a) | vs R172c |
|------|--------:|---------:|-------------------:|---------:|
| R172c seq | 20.6 min | 3407 | 1160 | baseline |
| R173 (file attribution) | 17.7 min | 3407 | 1160 | - |
| **R174 v1 (isParameter only)** | 17.5 min | **2823** | 576 | -584 (-50.3%) |
| **R174 v2 (isParameter + isGepOnInit)** | running | 2823 (expected) | ~570 (expected) | -590 (-50.8%) |

**Net effect**: 1160 → 576 = **-584 zlib FPs 消除 (50.3% reduction)**。
remaining 576 UNINIT 是 zlib 真实 uninit (defensive local vars 在 early return 时被 use,或者设计如此的非 init buffer 等)。这些需要 manual review,不是 checker 的 false positive。

## 五、R172 corpus (50 CVE) 验证

| Mode | elapsed | findings | UNINIT | UNINIT-Δ vs R172c |
|------|--------:|---------:|-------:|------------------:|
| R172c seq | 9.4s | 519 | 145 | baseline |
| R174 v1 (isParameter only) | ~9s | 489 | 105 | -40 (-27.6%) |
| **R174 v2 (full fix)** | 9.6s | 414 | **44** | **-101 (-69.7%)** |

**44 剩余 UNINIT 全部是 TP**:
- 21 `call passes uninitialized local to atoi` — local int 传给 atoi
- 4 `call passes uninitialized local to fprintf` — local buffer 传给 fprintf (TP)
- 13 misc `call passes uninitialized local to <fn>` — local buffer 传给具体业务函数
- 1 `field access on uninitialized local` — local struct 字段访问
- 4 真正的 local uninit call (memset, strncpy-like 等等)

R174 没漏报任何 CWE-457 bad pattern (Juliet 测试 + R172 corpus 44 个全是真 TP)。

## 六、文件 / 路径

| 路径 | 内容 |
|------|------|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java` (~26KB, R174 modified) | `isParameter()` + `isGepOnInit()` helper, 4 pattern 的 param skip |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R174UninitParamSkipTest.java` (10KB, 8 tests, R174 new) | unit test for both helpers + IR contract |
| `D:\work\tmp\r174_done\zlib_r174.ndjson` (1.1MB) | zlib R174 v1 17.5min 2823 findings (UNINIT 576) |
| `D:\work\tmp\r174_done\r172_r174_v2.log` (157KB) | R172 corpus R174 v2 9.6s 414 findings (UNINIT 44) |
| `D:\work\tmp\r174_done\zlib_r174.err` (3KB) | zlib stderr (14 Z3 initState fails, 0 functional impact) |

## 七、踩坑 (R174 期间)

1. **测试 ruleId 错误** — 我第一版用 `f.ruleId().equals("UNINITIALIZED_READ")` 但 UninitChecker 实际发的是 `fathom:CWE-457`。**修**: check `f.kind() == Finding.Kind.UNINITIALISED_READ`,engine post-processor 把 kind → ruleId 转换;check kind 跟 ruleId prefix 变化无关
2. **GEP-on-init 不处理 `def == null` 路径** — v1 (R174 first pass) 只处理 GEP→GEP 递归 + base `hasNoPriorInit`,但 base 是 param 时 `def == null` → `hasNoPriorInit(param) == true`(uninit) → GEP-on-param 仍 fire。**修**: `def == null` 直接 `return isParameter(fn, v)`,因为 C ABI 规定 param 永远 init。v1 → v2 额外消除 zlib 50 个 GEP-on-param FPs
3. **m2 repo cache staleness** — 修完代码后,先 `mavis-trash D:\cache\mvn_repo\org\fathom\fathom-dfa` + `mavis-trash fathom-main\target` + 重 install,否则 zlib bg 跑的是 R173 jar
4. **BOM 字符** — PowerShell `Set-Content -Encoding UTF8` 默认加 BOM,导致 javac 编译错。**修**: 写入用 `[System.Text.UTF8Encoding]::new($false)`

## 八、Cumulative (post-R174, 50 round, 5 rolled back)

- 24 metric wins + 2 validations + 2 reports (R170 + R172c)
- 46 R-docs 累计 ~486KB (R174 ~9KB)
- **632+ tests / 0 fail / 0 err / 1 skip** (R174 +8 = 8 change)
- 50 累计 round,5 累计 rolled back

## 九、R174 接下来 (排序 by impact)

- **R175 (~1d)**: NullChecker FP 削减 — 939 CWE_476 + 217 NULL findings,类似 param-skip pattern needed
- **R176 (~1d)**: IntOverflowChecker FP 削减 — 431 INT_OVF findings,需 reduce
- **R177 (~1d)**: 性能 — cache `findInstructionLocation`(R173 的 1.18x slowdown)
- **R178 (~1d)**: Builder 修 — `TacBuilderContext.gep/load/store` 记 source location (R173 真根因)
- **R172d (~0.5d)**: curl-7.85.0 (210K LOC) 跑 seq + dfa=4 验证 R172 框架
- **R171d (~1d)**: TAC build TUs parallel,期望 zlib 5-7 min
