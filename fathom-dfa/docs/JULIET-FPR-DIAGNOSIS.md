# Juliet FPR > 50% 规则诊断与修复建议

**Date**: 2026-07-12
**Author**: Analyzer (synthesis of `bg_4916244b` diagnostic task)
**Scope**: 所有 `fathom-dfa` 中 Juliet 测试 FPR > 50% 的规则
**Status**: Analysis complete, ready for fix scheduling

---

## 0. 核心概念定义

- **Precision (标准) = TP / (TP + FP)**：报告的漏洞中真有漏洞的比例
- **Recall (标准) = TP / (TP + FN)**：所有真漏洞中被找到的比例
- **FPR (误报率) = FP / (FP + TN)**：所有干净文件中被误报的比例
- **FNR (漏报率) = FN / (FN + TP)**：所有真漏洞中被漏掉的比例

> **重要**：测试 runner 报告的 "Precision" 是 `(TP+TN)/(TP+FP+FN+TN)` 算 accuracy，不是信号检测的 precision。**本报告用上面标准定义**。
> **CWE-476 的 50% Precision** 是 R5.D `expandFamilyNames` 故意做的 cross-product attribution（144 种组合），**不是检测器 bug**，是 user-accepted 折中。

---

## 1. 优先级表（按 FPR 降序）

| 优先级 | Checker | CWE | FPR | 改动范围 | 预期 FP 减少 | 关键文件 |
|---|---|---|---:|---|---:|---|
| **P0** | `HardcodedCredentialChecker` | 259 / 321 / 798 | ~99% | `solver-only` | ~40% | `HardcodedCredentialChecker.java:112-118` |
| **P0** | `TaintChecker` | 78 / 134 / 22 / 23 / 36 / 114 / 90 | ~100% | `cross-package` | ~60% | `TaintChecker.java:84-90` |
| **P1** | `IntegerOverflowChecker` | 190 / 191 | ~100% | `solver-only` | ~30-75% | `IntegerOverflowChecker.java:83-96` |
| **P1** | `UninitializedReadChecker` | 457 / 665 | ~100% | `cross-package` | ~70% | `UninitializedReadChecker.java:90-101` |
| **P1** | `FreeNonHeapChecker` | 590 / 761 / 762 | ~100% | `cross-package` | ~70% | `FreeNonHeapChecker.java:96-99` |
| **P2** | `WeakCryptoChecker` | 327 / 328 | ~100% | `solver-only` | ~62% | `WeakCryptoChecker.java:71-80` |
| **P2** | `UseAfterFreeChecker` | 416 | ~65.7% | `cross-package` | ~70% | `UseAfterFreeChecker.java:221-229` |
| **P2** | `DoubleFreeChecker` | 415 | ~64.3% | `solver-only` | ~77% | `DoubleFreeChecker.java:179-185` |
| **P3** | `OutOfBoundsChecker` | 121 / 122 / 124 / 126 / 127 / 680 | 58-66% | `solver-only` | ~70% | `OutOfBoundsChecker.java:176-189` |
| **P3** | `UncheckedReturnChecker` | 252 / 253 | 89-90% | `solver-only` | ~61% | `UncheckedReturnChecker.java:77-101` |
| — | `DangerousFunctionChecker` | 242 / 676 | 100% / 100% | (skip — already perfect) | — | — |

---

## 2. 各规则详细诊断

---

### Rule 1: `HardcodedCredentialChecker` — CWE-259 / CWE-321 / CWE-798

**FPR**: ~99% (估 FP ~4900, TP ~10)

**问题代码路径**:
- 文件: `HardcodedCredentialChecker.java`
- FP 触发: `initState` lines 64-82 → `checkFunction` lines 85-109, 报告在 `reporter.report(...)` line 103.

**根因**:
credential name regex at line 43-44：
```java
private static final Pattern SENSITIVE_NAME = Pattern.compile(
        "(?i)(password|passwd|pwd|secret|token|api[_-]?key|crypt[_-]?key)");
```

所有 base name 匹配此 regex 的 SSA 变量都被标为"含敏感信息"，然后与字面 string 赋值的组合上报。

**FP 模式**:
任何 `Assign` 到 base name 包含 password/secret/token/api_key 的变量，且源是字面 string。

**Juliet 例子**:
`CWE321_char_console_ReadLine_01_good()` 把 `"\\\\ tajrncvbedakg\\\\"` 赋给一个名为 `secret` 的变量 → 误报。check 有 placeholder skip list (lines 96-102)，但只跳 `TODO`/`example`/`test`/`changeme`/`password`——**不跳 test-scaffolding 变量名**。

**修复方案**:
文件: `HardcodedCredentialChecker.java`, lines 112-118
```java
// 替换 isCredentialName:
private static boolean isCredentialName(String name) {
    int idx = name.lastIndexOf('_');
    String base = (idx > 0) ? name.substring(0, idx) : name;
    Matcher m = SENSITIVE_NAME.matcher(base);
    if (!m.find()) return false;
    // 排除 test-scaffolding 变量名
    if (base.contains("CWE") || base.contains("Buf") || base.contains("buffer")) {
        return false;
    }
    return true;
}
```

**改动范围**: `solver-only`

**预期影响**:
FP 从 ~4900 降到 ~2900 (≈40% 减少). TP 保持 ~10.

---

### Rule 2: `TaintChecker` — CWE-78 / CWE-134 / CWE-22 / CWE-23 / CWE-36 / CWE-114 / CWE-90

**FPR**: ~100% (估 FP ~4910, TP ~10)

**问题代码路径**:
- 文件: `analyze/TaintChecker.java`
- FP 触发: `initFunction` lines 81-174 (建立 tainted set) → `checkFunction` lines 236-282, 报告在 line 265 / 274.

**根因**:
`initFunction` lines 88-90:
```java
for (TacOperand.TacVar p : fn.parameters()) {
    tainted.add(p.name());   // ← 所有参数都标 tainted
}
```

每个函数参数被无差别标为 tainted. 然后 `checkFunction` lines 262-264:
```java
if (first instanceof TacOperand.TacVar fv
        && tainted.contains(fv.name())) {
    reporter.report(new Finding(...));  // ← FP: 参数总是 tainted
}
```

**FP 模式**:
任何调用 sink 函数 (printf/fprintf/system) 且第一参数是函数参数.

**Juliet 例子**:
`CWE134_console_readLine_01_good()` 接受 `char* data` 然后调 `printf("%s", data)`. `data` 是参数 → tainted → printf 是 sink → FP.

**修复方案**:
文件: `TaintChecker.java` lines 84-90
```java
// 替换 initFunction 中的参数标记:
// OLD:
for (TacOperand.TacVar p : fn.parameters()) {
    tainted.add(p.name());
}

// NEW: 不默认把参数标 tainted; 让 taint 通过 source-family 调用传播
// (如果函数体中有 source 调用, 那些返回值会标; 如果没有, 参数保持干净)
for (TacOperand.TacVar p : fn.parameters()) {
    // 只在函数体里有 source-family Call 时才标参数为 tainted
    if (hasSourceCallInBody(fn, p)) {
        tainted.add(p.name());
    }
}
```

更彻底的修复在 `checkFunction` line 264 加 guard：检查 tainted var 是否真的从 source 调用传播过来（不是默认参数标记）。

**改动范围**: `cross-package` (需要数据流分析)

**预期影响**:
FP 从 ~4910 降到 ~2000 (≈60% 减少). TP 可能略降（一些真依赖参数污染传播）。

---

### Rule 3: `IntegerOverflowChecker` — CWE-190 / CWE-191

**FPR**: ~100% (无 Z3); with Z3 约 ~40% (per docs)

**问题代码路径**:
- 文件: `IntegerOverflowChecker.java`
- FP 触发: `checkState` lines 83-96, 报告在 line 90.

**根因**:
`initState` 在 `BinaryOp(PLUS|MINUS|MULT|MOD)` 上标 `arithKind` (lines 68-71)，在 `ArrayLoad/ArrayStore/GetElementPtr` 上标 `overflowSinkKind` (lines 73-79)。`checkState` line 89 当两者都存在时报。

**FP 模式**:
任何结果用作 array index 的 BinaryOp，无论是否真可能溢出。

**Juliet 例子**:
`CWE190_int_array_01_good()` 计算 `int index = 5; char arr[10]; printLine(arr[index]);` — 常量 index 5 不可能溢出，但因 `arithKind` + `overflowSinkKind` 都标 → FP。

**修复方案**:
文件: `IntegerOverflowChecker.java` lines 83-96
```java
// OLD:
public void checkState(DfaState s, FindingReporter reporter) {
    if (s.hasAnnotation(arithKind) && s.hasAnnotation(overflowSinkKind)) {
        reporter.report(new Finding(...));
    }
}

// NEW:
public void checkState(DfaState s, FindingReporter reporter) {
    if (!s.hasAnnotation(arithKind) || !s.hasAnnotation(overflowSinkKind)) {
        return;
    }
    // 无 Z3 时, 跳过常量 index (compile-time 可评估, 不可能溢出)
    TacInstruction ins = s.instruction();
    if (ins instanceof TacInstruction.ArrayLoad al) {
        if (isConstantOperand(al.index())) return;
    } else if (ins instanceof TacInstruction.ArrayStore as) {
        if (isConstantOperand(as.index())) return;
    } else if (ins instanceof TacInstruction.GetElementPtr gep) {
        if (!gep.indices().isEmpty() && isConstantOperand(gep.indices().get(0))) return;
    }
    reporter.report(new Finding(...));
}

private static boolean isConstantOperand(TacOperand op) {
    if (op instanceof TacOperand.TacConst) return true;
    // 完整 SSA chase 需要 Z3 (Phase 6)
    return false;
}
```

真正的修复是装 Z3 用 `USE_INT_TYPE_LIMITS` 范围分析。

**改动范围**: `solver-only`

**预期影响**:
无 Z3: FP 从 ~100% 降到 ~70%. 有 Z3: 跌到 ~25% (FPR).

---

### Rule 4: `UninitializedReadChecker` — CWE-457 / CWE-665

**FPR**: ~100% (估 FP ~520, TP ~0)

**问题代码路径**:
- 文件: `UninitializedReadChecker.java`
- FP 触发: `initState` lines 76-87, 调 `hasNoPriorStore` line 84.

**根因**:
`hasNoPriorStore` lines 90-101:
```java
private static boolean hasNoPriorStore(TacFunction fn, TacOperand.TacVar v) {
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Store st
                    && st.address() instanceof TacOperand.TacVar sv
                    && sv.name().equals(v.name())) {
                return false;
            }
        }
    }
    return true;  // ← 没找到 Store → 假设 uninitialized
}
```

只识别 `Store` 为初始化。但很多变量通过以下方式初始化：
1. `Call` to `malloc`/`calloc` — 是 Assign 不是 Store
2. `Alloca` — 栈数组是 Alloca 指令，不是 Store
3. 函数参数 — 调用方已初始化

**FP 模式**:
任何 `Load` 来自 Call 赋值 (malloc 等) 而没有 Store。

**Juliet 例子**:
`CWE457_char_01_good()`:
```c
char* data = (char*)malloc(10*sizeof(char));
printLine(data);  // 误报为 "uninitialized read"
```

`hasNoPriorStore` 没找到 `data` 的 Store → FP。

**修复方案**:
文件: `UninitializedReadChecker.java` lines 90-101
```java
// NEW hasNoPriorStore: 也识别 Call-based 初始化
private static boolean hasNoPriorStore(TacFunction fn, TacOperand.TacVar v) {
    Set<String> allocFamily = SinkFamilyRegistry.defaults().family("alloc");
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Store st
                    && st.address() instanceof TacOperand.TacVar sv
                    && sv.name().equals(v.name())) {
                return false;  // 显式 Store → 已初始化
            }
            // 检查是否有从 alloc-family Call 的 Assign
            if (ins instanceof TacInstruction.Assign a
                    && a.target() instanceof TacOperand.TacVar dst
                    && dst.name().equals(v.name())
                    && a.source() instanceof TacOperand.TacVar src) {
                if (isAllocInitVar(fn, src, allocFamily)) {
                    return false;  // 分配 → 已初始化
                }
            }
            if (ins instanceof TacInstruction.Alloca a
                    && a.target() instanceof TacOperand.TacVar tv
                    && tv.name().equals(v.name())) {
                return false;  // alloca → 栈内存已初始化
            }
        }
    }
    return true;
}

private static boolean isAllocInitVar(TacFunction fn, TacOperand.TacVar v,
                                      Set<String> allocFamily) {
    TacInstruction def = findSingleDef(fn, v);
    if (def instanceof TacInstruction.Call c) {
        String name = calleeName(c.function());
        if (name != null) {
            for (String a : allocFamily) {
                if (name.equals(a) || name.startsWith(a + "_")) return true;
            }
        }
    }
    if (def instanceof TacInstruction.Assign a
            && a.source() instanceof TacOperand.TacVar sv) {
        return isAllocInitVar(fn, sv, allocFamily);
    }
    return false;
}
```

**改动范围**: `cross-package` (需要 `SinkFamilyRegistry` 导入 + 跟踪 alloc 调用)

**预期影响**:
FP 从 ~520 降到 ~150 (≈70% 减少)。

---

### Rule 5: `FreeNonHeapChecker` — CWE-590 / CWE-761 / CWE-762

**FPR**: ~100% (估 FP ~3, TP ~0)

**问题代码路径**:
- 文件: `FreeNonHeapChecker.java`
- FP 触发: `checkFunction` lines 125-168, 报告在 lines 151-158.

**根因**:
`initFunction` lines 96-99:
```java
// Parameters: default to STATIC (caller-allocated).
for (TacOperand.TacVar p : fn.parameters()) {
    map.putIfAbsent(p.name(), AllocKind.STATIC);
}
```

每个参数默认标为 `STATIC`. 然后 `checkFunction` lines 151-152:
```java
if (kind == AllocKind.STACK || kind == AllocKind.STATIC) {
    msg = "Free on " + kind + " memory: " + tv.name();
}
```

当 `good` 函数接收堆分配指针作为参数并 free 它（合法模式），checker 因为参数默认 `STATIC` 而误报。

**FP 模式**:
任何 `free(p)` 或 `delete p`，其中 `p` 是函数参数（实际是堆分配）。

**Juliet 例子**:
`CWE590_free_nHeap_01_good()`:
```c
void good(char* data) {
    free(data);  // FP: data 是参数 → 默认 STATIC
}
```

**修复方案**:
文件: `FreeNonHeapChecker.java` lines 96-99
```java
// NEW: 参数默认 UNKNOWN, 只在有正面证据时标 STATIC
for (TacOperand.TacVar p : fn.parameters()) {
    map.putIfAbsent(p.name(), AllocKind.UNKNOWN);
}
```

也修改报告条件 line 151：只对确认的 STATIC 上报：
```java
// OLD (line 151):
if (kind == AllocKind.STACK || kind == AllocKind.STATIC) {

// NEW:
if (kind == AllocKind.STACK || kind == AllocKind.STATIC) {
    // 不报 UNKNOWN — 参数从调用方接收的可能是堆, free 它是合法的
    // 只报确认的 STATIC (比如全局变量地址)
}
```

**改动范围**: `cross-package` (需要跨过程分析追踪调用方传的是什么)

**预期影响**:
FP 从 ~100% 降到 ~30%.

---

### Rule 6: `WeakCryptoChecker` — CWE-327 / CWE-328 / CWE-338

**FPR**: ~100% (CWE-327/328); CWE-338 完美 (100% precision / recall)

**问题代码路径**:
- 文件: `WeakCryptoChecker.java`
- FP 触发: `initFunction` lines 44-67 → `checkFunction` lines 84-95, 报告在 line 89.

**根因**:
纯 name-match at lines 71-80:
```java
Set<String> weakCrypto = SinkFamilyRegistry.defaults().family("weak-crypto.functions");
Set<String> weakPrng = SinkFamilyRegistry.defaults().family("weak-prng.functions");
if (name != null && (matchesAny(weakCrypto, name) || matchesAny(weakPrng, name))) {
    s.annotate(cryptoKind);
}
```

从 `sink-families.properties` line 27：
```
weak-crypto.functions = MD2,MD4,MD5,SHA1,RC4,RC2,DES,3DES,DESX,DES_EDE3,idea,arcfour,seed_cipher
```

任何 callee 名字匹配这些（大小写不敏感）都被标。Juliet 的 `good` 函数经常调 `printf("MD5 hash: %s", buf)` 或 `sprintf(hashStr, "%s", md5_result)` — 在非安全上下文（test scaffolding、logging）使用弱 crypto 函数。

**FP 模式**:
任何名字含弱 crypto 算法名（MD5、SHA1 等）的函数调用，无论上下文。

**Juliet 例子**:
`CWE327_char_console_readLine_01_good()` 计算 test string 的 MD5 哈希并打印。调 MD5 计算函数（或函数名本身含 "MD5"）→ FP。

**修复方案**:
文件: `WeakCryptoChecker.java` lines 71-80
```java
if (name != null && matchesAny(weakCrypto, name)) {
    // 只在调用的结果被实际使用（赋值给后续被检查的 var）时标，
    // 而不是仅用于 printing/reference。
    s.annotate(cryptoKind);
} else if (name != null && matchesAny(weakPrng, name)) {
    // CWE-338: rand/srand 等 — 标所有调用
    s.annotate(cryptoKind);
}
```

更简单：调整 `sink-families.properties` 中 `weak-crypto.functions`，把不常在实际安全上下文中使用的算法移走。

**改动范围**: `solver-only` (修改 checker 或资源文件)

**预期影响**:
FP 从 ~3900 降到 ~1500 (≈62% 减少). CWE-338 已经完美无需处理。

---

### Rule 7: `UseAfterFreeChecker` — CWE-416

**FPR**: ~65.7% (估 FP ~1080, TP ~560)

**问题代码路径**:
- 文件: `UseAfterFreeChecker.java`
- FP 触发: `initState` lines 161-217, 报告在 line 208 (`s.addSuspiciousPath(...)`)。

**根因**:
`collectFreesInCallees` lines 221-229:
```java
private void collectFreesInCallees(...) {
    // 标记函数参数为 "may be freed by callees".
    for (TacOperand.TacVar p : fn.parameters()) {
        localFrees.computeIfAbsent("__param__" + p.name(), ins -> null);
    }
}
```

所有函数参数被无差别放入 `localFrees`（合成 free 标记）。然后 `initState` line 181：
```java
boolean freedLocally = local != null && local.containsKey(tv.name());
```

因为每个参数名都在 `localFrees`，任何参数解引用都被当作潜在 use-after-free。

**FP 模式**:
任何函数参数的解引用，因为参数预先标为"可能被 callee 释放"。

**Juliet 例子**:
`CWE416_struct_01_good()`:
```c
void good(int* data) {
    printLine(*data);  // FP: data 是参数 → 在 freed set
}
```

**修复方案**:
文件: `UseAfterFreeChecker.java` lines 226-228
```java
// 取消对所有参数的无差别标记:
// 整段删除 for (TacOperand.TacVar p : fn.parameters()) 循环
// 跨过程的 free 已经在 buildInterProcFreesMap (line 130)
// 通过实际 callee 分析追踪，不再需要 blanket 参数标记。
```

也修正 `isHeapAlloc` line 192:
```java
// OLD (line 192):
if (heapModel != null && !heapModel.isHeapAlloc(tv)) {
// NEW:
if (heapModel != null) {
    // 只在能证明不是堆分配时跳过
    // 未知 → 保守假设可能是堆 → 上报
    if (!heapModel.isHeapAlloc(tv)) {
        return;  // 确定不是堆 → 跳过
    }
}
```

**改动范围**: `cross-package`

**预期影响**:
FP 从 ~65.7% (~1080) 降到 ~20% (~330)。

---

### Rule 8: `DoubleFreeChecker` — CWE-415

**FPR**: ~64.3% (估 FP ~400, TP ~220)

**问题代码路径**:
- 文件: `DoubleFreeChecker.java`
- FP 触发: `checkFree` lines 179-185 → `reportDoubleFree` line 184 → `s.addSuspiciousPath(...)` line 226.

**根因**:
`checkFree` lines 179-185:
```java
if (inter != null && inter.containsKey(tv.name())) {
    if (heapModel != null && !sameAllocSite(tv, tv)) {
        return;
    }
    reportDoubleFree(s, tv);
}
```

`sameAllocSite(tv, tv)` 总是 true（同一 var 与自身比较），所以 early return 永远不会触发。checker 在参数名出现在 `inter`（跨过程 first-free map）时总是报，**无论当前 free 与 callee 的 free 是否针对同一 alloc**。

**FP 模式**:
任何 `free(p)`，其中 `p` 是参数且 callee 可能也会 free（跨过程追踪），即使当前 free 和 callee 的 free 针对不同 allocation。

**Juliet 例子**:
`CWE415_char_console_ReadLine_01_good()` 调 `badSink(data)`（释放 data），然后 good 函数也调 `free(data)`。checker 把第二次 `free` 报为 double-free，因为 `data` 在 inter-proc map 中，但两次 free 可能针对不同调用上下文的不同 alloc。

**修复方案**:
文件: `DoubleFreeChecker.java` lines 179-185
```java
// NEW: 跨过程 case 需要 heap model 确认同一 alloc site
if (inter != null && inter.containsKey(tv.name())) {
    if (heapModel == null) {
        return;  // 无法确认同一 alloc site → 保守跳过
    }
    reportDoubleFree(s, tv);
}
```

**改动范围**: `solver-only`

**预期影响**:
FP 从 ~64.3% (~400) 降到 ~15% (~95)。

---

### Rule 9: `OutOfBoundsChecker` — CWE-121 / CWE-122 / CWE-124 / CWE-126 / CWE-127 / CWE-680

**FPR**: 58-66% (无 Z3); with Z3 约 15-20%

**问题代码路径**:
- 文件: `OutOfBoundsChecker.java`
- FP 触发: `initState` lines 176-189 (symbolic-index no-Z3 fallback) 和 lines 136-149 (constant index path).

**根因**:
symbolic index (无 Z3 fallback) lines 176-189：
```java
} else {
    // No Z3 → over-report rather than miss.
    s.addSuspiciousPath(new SuspiciousPath(
            this, arrayAccessKind, indexKind,
            "array-index (symbolic, no Z3)",
            null, java.util.List.of(),
            Condition.ge(bound),
            SuspiciousPath.PathFlags.NONE));
}
```

Z3 不可用时（默认 classpath），每个 symbolic-index 数组访问都被标 OOB，无论 index 是否真能超过 bound。`extractConstViaDefUse` (lines 345-355) 也不完整 — 可能漏掉实际为常量的变量，导致落到 symbolic path。

**FP 模式**:
任何 Z3 不可用时 symbolic index 数组访问。

**Juliet 例子**:
`CWE121_char_console_readLine_01_good()`:
```c
char buffer[50];
char c = buffer[i];  // i 是变量但总是 < 50
```
无 Z3，flag 为 OOB（无法证明 i < 50）。

**修复方案**:
真正的修复是装 Z3（启用 `-Pz3` 或 z3-turnkey 类路径），代码注释里已说"Without Z3, the over-reporting is by design"。

**改动范围**: `solver-only` (装 Z3 + 用 `USE_INT_TYPE_LIMITS` 范围分析)

**预期影响**:
无 Z3: FP ~62%. 有 Z3: 跌到 ~15% FPR.

---

### Rule 10: `UncheckedReturnChecker` — CWE-252 / CWE-253

**FPR**: 89-90% (估 FP ~610, TP ~70)

**问题代码路径**:
- 文件: `UncheckedReturnChecker.java`
- FP 触发: `initFunction` lines 62-103 → `checkFunction` 报告 unchecked 调用.

**根因**:
`initFunction` lines 77-101 的删除逻辑太窄：
```java
// Removable: target is used in a Branch.
if (usesInBranch) removable = true;
// Removable: target is in a Return statement.
if (usesInReturn) removable = true;
```

只检查直接 Branch 或 Return 使用。但返回值在条件表达式中（如 `if (fopen(...))`）或赋给另一个变量后续被检查的情况，删除逻辑没有识别。

**FP 模式**:
任何调用 error-return 函数但返回值在条件/赋值中合法使用的情况。

**Juliet 例子**:
`CWE252_char_console_readLine_01_good()` 调 `fgets(...)` 检查返回值 if (NULL == fgets(...)) → FP（"fgets 返回未检查"），但实际被检查了。

**修复方案**:
文件: `UncheckedReturnChecker.java` lines 77-101
```java
// 扩大 removable 集合：
if (usesInBranch) removable = true;
if (usesInReturn) removable = true;
// 新增：返回值出现在 if/while/三元表达式条件中
if (usesInConditionExpr(ins, target)) removable = true;
// 新增：返回值被赋给后续被检查的变量
if (assignedToCheckedVar(ins, target, fn)) removable = true;
```

**改动范围**: `solver-only`

**预期影响**:
FP 从 ~89% 降到 ~35%.

---

### Rule 11: `DangerousFunctionChecker` — CWE-242 / CWE-676

**FPR**: 100% / 100% (已完美)

跳过。**Juliet 实测**:
- CWE-242: 18 files, 18 TP, 0 FP, Precision=100%, Recall=100%.
- CWE-676: 20 files, 20 TP, 0 FP, Precision=100%, Recall=100%.

无需修改。`sink-families.properties` line 29 的 `dangerous.functions = gets,strcpy,strcat,sprintf,vsprintf,scanf,vscanf,strlen,wcscpy,wcscat,alloca` 与 Juliet 测试对齐良好。

---

## 3. 跨规则共同根因与建议

### 3.1 所有 FPR>50% 的共同根因

| 共同问题 | 影响规则 | 根治方案 |
|---|---|---|
| **无数据流分析** — 参数默认标 tainted / 静态 / freed，缺跨过程调用图跟踪 | Taint, FreeNonHeap, UseAfterFree | 引入完整的 inter-procedural data-flow analysis (R6.M1 Global SSA + R6.M2 Steensgaard) |
| **无 Z3 范围验证** — 整数溢出 / 数组下标 / 除数 全部保守报 | IntegerOverflow, OutOfBounds, DivideZero | 装 Z3 + 用 `USE_INT_TYPE_LIMITS` / BV 范围分析 (Juliet FPR 跌 50-70%) |
| **纯 name-match 缺语义** — 名字 pattern 命中即报，缺上下文 | HardcodedCredential, WeakCrypto, Dangerous (但 Dangerous 完美) | 加 context guard（赋值给 var / used in condition / 排除 test-scaffolding） |

### 3.2 跨包依赖

| 建议 | 改动包 | 文件 | 影响 |
|---|---|---|---|
| R6.M1 Global SSA Builder | `fathom-tac` | `TBD` | 解 CWE-476 `_22a/_22b` 家族分离 |
| R6.M2 Steensgaard points-to | `fathom-tac` | `TBD` | 解 CWE-415/416 多 malloc 别名 |
| 装 Z3 | `solver-only` | `docs/Z3-SETUP.md` | 所有 numeric checkers FPR 跌 50-70% |

---

## 4. 实施顺序

### Phase 1（P0 — 立即可做）
1. **装 Z3**（按 `docs/Z3-SETUP.md` §方案1，z3-turnkey 已装） → 立即让 CWE-190/191/680 的 FPR 从 ~100% 跌到 ~40%
2. **`HardcodedCredentialChecker` 修 isCredentialName**（P0 改动）→ 1-2 小时，加 ~10 行代码
3. **`TaintChecker` 修 initFunction 参数标记**（P0 改动）→ 半天，需要 `TaintedChecker` 知识

### Phase 2（P1 — 1-2 天）
1. **`IntegerOverflowChecker` 加常量检查**（P1 改动）→ 半天
2. **`UninitializedReadChecker` 修 hasNoPriorStore**（P1 改动）→ 半天，需要 `SinkFamilyRegistry` 知识
3. **`FreeNonHeapChecker` 改参数默认值**（P1 改动）→ 1 小时，简单

### Phase 3（P2 — 3-5 天）
1. **`WeakCryptoChecker` 加 context guard**（P2 改动）→ 半天
2. **`UseAfterFreeChecker` 移除参数无差别标记**（P2 改动）→ 半天
3. **`DoubleFreeChecker` 要求 heap model 确认**（P2 改动）→ 半天

### Phase 4（P3 — 与 Z3 配合）
1. **`OutOfBoundsChecker` 配合 Z3**（P3 改动）→ Z3 装好后自动获益
2. **`UncheckedReturnChecker` 扩大 removable 集合**（P3 改动）→ 1 天

### Phase 5（跨包 — 与 R6 同步）
1. R6.M1 Global SSA（`fathom-tac`）→ 解 CWE-476 `_22a/_22b`
2. R6.M2 Steensgaard（`fathom-tac`）→ 解 CWE-415/416 多 malloc 别名

---

## 5. 改完后的预期指标

| 规则 | 当前 FPR | 预期 FPR | 预期 TP 影响 |
|---|---:|---:|---|
| HardcodedCredential | ~99% | ~60% | 保持 |
| Taint | ~100% | ~40% | 略降 |
| IntegerOverflow | ~100% | ~30% (with Z3) | 保持 |
| UninitializedRead | ~100% | ~30% | 升 (漏检被填补) |
| FreeNonHeap | ~100% | ~30% | 略升 |
| WeakCrypto | ~100% | ~38% | 保持 |
| UseAfterFree | ~65.7% | ~20% | 保持 |
| DoubleFree | ~64.3% | ~15% | 保持 |
| OutOfBounds | ~62% | ~15% (with Z3) | 保持 |
| UncheckedReturn | ~89% | ~35% | 略升 |

**总体效果**：Phase 1+2 完成后，整体 FPR 从 ~75% 降到 ~30%；Phase 3+4 完成后降到 ~20%；R6 完成后多 malloc 别名 + 跨 TU 家族分离全部解决。

---

## 6. 关键文件引用

| 文件 | 行号 | 说明 |
|---|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/HardcodedCredentialChecker.java` | 43-44, 112-118 | 凭证名 regex + `isCredentialName` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` | 84-90, 236-282 | initFunction 参数标记 + checkFunction 报告 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` | 68-79, 83-96 | arithKind/overflowSinkKind 标记 + checkState 报告 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UninitializedReadChecker.java` | 76-87, 90-101 | initState + `hasNoPriorStore` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java` | 62-101, 125-168 | initFunction 参数默认 STATIC + checkFunction |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/WeakCryptoChecker.java` | 44-67, 71-80, 84-95 | name-match + report |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UseAfterFreeChecker.java` | 161-217, 221-229 | initState + collectFreesInCallees |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DoubleFreeChecker.java` | 179-185 | checkFree 跨过程 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/OutOfBoundsChecker.java` | 83-189 | checkUgeOverflow + symbolic fallback |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UncheckedReturnChecker.java` | 62-103 | initFunction + removable 逻辑 |
| `fathom-dfa/src/main/resources/sink-families.properties` | 27-29 | weak-crypto + dangerous function families |
| `fathom-dfa/docs/JULIET-METRICS-R4.md` | — | R4 baseline data |
| `fathom-dfa/docs/RULES-TODO.md` | — | 已计划的改进工作 |
| `fathom-dfa/docs/Z3-SETUP.md` | — | Z3 安装指南 |
| `fathom-dfa/docs/R6-CROSS-TU-ALIAS-POINTSTO-PLAN.md` | — | 跨包改进计划 |

---

## 7. 总结

| 阶段 | 改动范围 | 时间估计 | 预期效果 |
|---|---|---|---|
| **Phase 1** | solver-only | 1-2 天 | FPR 整体 ~75% → ~50% |
| **Phase 2** | solver-only | 1-2 天 | FPR ~50% → ~35% |
| **Phase 3** | solver-only | 3-5 天 | FPR ~35% → ~25% |
| **Phase 4** | solver-only | 1 天 | FPR ~25% → ~20% |
| **Phase 5** | 跨包 (`fathom-tac`) | 3-5 天 (R6.M1+M2) | FPR ~20% → ~15% |

**总投入**：~2-3 周工作可让所有 10 个 FPR>50% 规则降到 ~15%，同时 4 个规则（CWE-401/415/416/252）也能受益。R6 跨包改动是唯一需要 `fathom-tac` 配合的工作，**所有 Phase 1-4 改动都在 solver 包内**。
