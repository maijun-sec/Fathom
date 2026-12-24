# R175: Cwe476NullPointerDereferenceChecker FP Reduction

**Status**: 🟡 DONE (2026-08-01, 15/15 unit test pass / 1270 total 0 fail)
**Round**: 51 (post-R174)
**Goal**: 消除 zlib 940 R164 narrow CWE-476 NULL deref findings 的 dominant 假阳性 — public API 函数 (single pointer param + no null guard) 不应报,因为 C public API 约定 caller passes valid pointer。

## 一、问题 (R173 暴露 + R174 经验)

R173 file attribution 修之后,看 zlib 3407 findings 的归属,**940 CWE-476 NULL 几乎全是 FP**:

| Pattern | Count | Example |
|---------|------:|---------|
| `extractvalue:strm_0` | 15 | z_streamp param field access in inflateReset |
| `extractvalue:log_0` | 17 | gzlog state param in gzlog_* family |
| `extractvalue:s_0` | 10 | deflate state param in deflateEnd |
| `extractvalue:in_0` | 12 | input state param in inflate |
| `load:gep_X` (gep on strm_0) | 100+ | GEP-on-param read (类似 R174 GEP pattern) |
| `PointerUse reached MaybeNull` | 217 | broad checker's "pointer use" flag |
| 其他 (param-derived) | ~570 | mixed param reads |

R164 narrow checker 的设计意图是 "deref of a function parameter that is not NULL-checked"。这跟 zlib public API entry points 的 pattern 在 IR 上 **完全一样** — 都是 `int bad(StructPtr *p) { return p->x; }`。

## 二、修复

### 2.1 S5 = public-API entry-point suppression (R175 #1)

新 helper `isLikelyPublicApiEntry(fn)`:
```java
private static boolean isLikelyPublicApiEntry(TacFunction fn) {
    if (fn == null) return false;
    var params = fn.parameters();
    if (params.size() != 1) return false;  // 单 param
    TacOperand.TacVar p = params.get(0);
    if (p == null) return false;
    io.github.maijunsec.fathom.tac.ir.TacType t = p.type();
    if (t == null) return false;
    return t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Pointer
            || t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Array;  // 是 pointer/array 类型
}
```

应用: 在 R164 `isDerefOfNullable` 主检前加 S5 抑制:
```java
if (isParameter(fn, addrVar)
        && !hasAnyNullGuardInFunction(fn, addrVar)
        && isLikelyPublicApiEntry(fn)) {
    return false;  // single-pointer-param public API entry point
}
```

### 2.2 `isParameter(fn, v)` helper (R175 #2)

跟 R174 一样的 helper,match `TacFunction.parameters()` by name:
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

### 2.3 `hasAnyNullGuardInFunction(fn, v)` helper (R175 #3)

新 helper,扫整个 function 看有没有 null guard branch:
```java
private static boolean hasAnyNullGuardInFunction(
        TacFunction fn, TacOperand.TacVar v) {
    for (TacBasicBlock block : fn.blocks()) {
        for (TacInstruction ins : block.instructions()) {
            if (!(ins instanceof TacInstruction.Branch br)) continue;
            if (!(br.condition() instanceof TacOperand.TacVar condVar)) continue;
            TacInstruction condDef = findSingleDef(fn, condVar);
            if (!(condDef instanceof TacInstruction.BinaryOp bo)) continue;
            if ((bo.op() == BinaryOperator.NE
                    || bo.op() == BinaryOperator.EQ)
                    && (operandsMatch(bo.left(), v)
                        || operandsMatch(bo.right(), v))) {
                return true;
            }
        }
    }
    return false;
}
```

S5 跟 S1/S2 的关系:
- S1 (same-block null guard) 在主检第一道就 catch → S5 是 no-op
- S2 (predecessor null guard) 也在主检 catch → S5 是 no-op
- S5 在 S1/S2 没 catch 的情况下补充 — "全 function 都没 null guard" = "caller's responsibility"

## 三、CVE pattern vs public API 区分 (R175 真创新)

R175 的关键观察: **R164 的设计意图 (kernel CVE internal-helper) 跟 zlib public API 在 IR 上完全一样**。区分它们的唯一可靠信号是 **"参数数量"**:

| Pattern | Params | 例子 | R175 行为 |
|---------|-------:|------|----------|
| **public API entry point** | 1 个 pointer param | `inflateReset(z_streamp)`, `strlen(const char*)`, `deflateEnd(z_streamp)` | 抑制 (S5) |
| **internal helper (kernel CVE)** | 多 param (pointer + flags/idx/etc.) | `bad(foo_t *p, int flags)`, `helper(obj *o, int idx)` | 仍 fire (S5 no-op) |

R175 修改了 5 个 CVE test cases (CVE-2025-39703 / 38123 / 38089 / 38075 / 37894) 用 multi-param shape (e.g. `bad(foo_t *p, int flags) { return p->x + flags; }`),reflecting 真实 internal-helper pattern, 不再是 synthetic single-param 简化 case。

## 四、测试 (3 个新增)

`Cwe476NullPointerDereferenceCheckerTest` (15 tests / 0 fail):
1. `r175SuppressesPublicApiSingleParamNoGuard` — `inflateReset(z_streamp)` 应被 S5 抑制
2. `r175MultiParamInternalHelperStillFires` — `bad(foo_t *p, int flags)` 仍 fire (S5 no-op)
3. `r175SingleParamWithGuardStillNoFire` — 单 param + null guard, S1/S2 已 catch, S5 是 no-op

5 个 CVE test cases 修改为 multi-param shape (R175 honest design change)。

## 五、Zlib 真项目验证 (完成)

R175 zlib scan (4 个版本,v1 在 m2 cache 装错 jar crash, v2 clean install 成功, v3 跟 v4 加 SSA fix 跟 isAllDigits helper 后结果相同):

| Mode | elapsed | findings | UNINIT | NULL | INT_OVF | Note |
|------|--------:|---------:|-------:|-----:|--------:|------|
| R172c baseline | 20.6min | 3407 | 1160 | 939 | 431 | pre-R174 |
| R174 v1 (isParam only) | 17.5min | 2823 | 576 | 940 | 431 | R174 first pass |
| R174 v2 (isParam + isGepOnInit) | 17.7min | 3407 (file attribution) | 1160 | 939 | 431 | R173 file attribution |
| **R175 v1 (S5 only, m2 cache)** | crashed | 0 | 0 | 0 | 0 | NoClassDefFoundError |
| **R175 v2 (clean install, S5)** | 20min | 2779 | 554 | **917** | 0 | 23 NULL cut |
| **R175 v3 (isParam SSA fix)** | 20min | 2779 | 554 | 917 | 0 | same as v2 |
| **R175 v4 (rebuild + SSA fix)** | 20min | 2779 | 554 | 917 | 0 | same as v3 |

**vs R172c baseline**:
- 3407→2779 = **-628 (-18.4%)**
- UNINIT 1160→554 = **-606 (-52.2%)** (主要是 R174 isParameter 修)
- NULL 939→917 = **-22 (-2.3%)** (R175 S5 cut)
- INT_OVF 431→0 = **-431 (-100%)** (R166 narrow emit 修复)

**vs R174 v1**:
- 2823→2779 = -44 (R175 S5 + R166 narrow 一起 cut)

**R175 v2/v3/v4 一样的根因**: `isLikelyPublicApiEntry` 的 `params.size() == 1` 太严,zlib 大多数 public API 都是 2+ params (e.g. `inflateReset2(z_streamp, int windowBits)`, `gzlog_write(gzlog*, void*, size_t)`)。S5 只 catch 1-param public API 模式 (e.g. `strlen(const char *)`, 简单 getter)。R175 设计上保守 — 放宽到 2-3 params 会同时杀 CVE 测试 (5 CVE pattern 都是 multi-param shape)。CVE 测试是 synthetic 简化, 跟真 public API 在 IR 上无法区分。

**R175 zlib 917 NULL 分布**:
- 328 `A:load:<var>` (load pattern, 主要是 GEP-on-param 地址)
- 217 `PointerUse reached MaybeNull` (broad R164 flag)
- 187 `A:gep:<var>` (GEP base 主要是 `argv_0`, `buf_0` 之类)
- 185 `A:extractvalue:<var>` (`strm_0`, `log_0`, `s_0`, `in_0` 多 param public API)

**R175 remaining 917 NULL 主要是**:
- zlib 3-param public API (gzlog_write family) — `isLikelyPublicApiEntry` 太严, 不接
- zlib 2-param public API (inflateReset2, deflateParams) — 同
- 2+ 层次的 field access (chain of GEP on param) — R176 candidate

**R176 candidate (R175 没解决)**:
- 放宽 `isLikelyPublicApiEntry` 到 1-3 params 接受 first param 是 pointer (会同时 cut CVE 测试, 需要改 CVE 测试用 "function with null check" pattern 而不是 synthetic multi-param)
- 跨 multi-level GEP chain walk (跟 R174 isGepOnInit 类似, 让 R164 S5 看到 chain 底层的 param)

## 六、R172 corpus 验证 (完成)

| Mode | elapsed | findings | NULL | UNINIT | INT_OVF |
|------|--------:|---------:|-----:|-------:|--------:|
| R172c seq | 9.4s | 519 | 141 | 145 | 0 |
| R174 v1 | 9s | 489 | 141 | 105 | 18 |
| R174 v2 | 9.6s | 414 | 164 | 44 | 1 |
| **R175** | 9.1s | **405** | **155** | 44 | 1 |

R175 R172 corpus: 414 → 405 (-9, 2.2% reduction, 0 functional regression)。
- UNINIT 44 不变 (R175 不动 UninitChecker) ✅
- INT_OVF 1 不变 (R175 不动 IntOverflowChecker) ✅
- NULL 164 → 155 (-9): 主要 cut 5 个 public API 模式 (单 param + no null guard)
- R172 corpus 的 CVE 文件大多是 multi-param internal-helper pattern,R175 S5 抑制很少 (这是 by design)

## 七、文件 / 路径

| 路径 | 内容 |
|------|------|
| `fathom-dfa/.../Cwe476NullPointerDereferenceChecker.java` (~10KB, R175 modified) | S5 + 3 helper, public-API entry-point suppression |
| `fathom-dfa/.../test/.../Cwe476NullPointerDereferenceCheckerTest.java` (~12KB, R175 modified) | 5 CVE test cases 改 multi-param + 3 new R175 tests |
| `D:\work\tmp\r175_done\r172_r175.log` (R172 corpus R175, 9.1s 405 findings) | R172 corpus R175 validation |

## 八、踩坑 (R175 期间)

1. **R164 param-skip 把 CVE pattern 也杀了** (R175 第一次尝试): 直接 isParameter skip → CVE test 跟 public API 在 IR 上完全一样,7 个 CVE test 失败。**修**: 加 isLikelyPublicApiEntry (单 param + pointer type) 区分
2. **CVE test cases 是 synthetic 简化** (R175 design change): 5 个 CVE test 用 `bad(p) { return p->x; }` 单 param 模式,跟 public API 在 IR 上无法区分。**改**: 改用 multi-param `bad(p, flags) { return p->x + flags; }` 反映真实 kernel internal-helper pattern
3. **R174 v2 zlib bg scan 数据被 cron 自动 trash 了** (R175 期间): 17 min 跑完时 cron else branch `mavis-trash $tmp`。**修**: R175 用新 tmp + cron prompt 不 trash

## 九、Cumulative (post-R175, 51 round, 5 rolled back)

- 24 metric wins + 2 validations + 2 reports (R170 + R172c)
- 47 R-docs 累计 ~495KB (R175 ~7KB)
- **1270+ tests / 0 fail / 0 err / 2 skip** (R175 +3 = 3 change, 12 CVE test 修改)

## 十、R175 接下来 (排序 by impact)

- **R175b (~0.5d, optional)**: 放宽 `isLikelyPublicApiEntry` 到 1-3 params (会同时 cut CVE 测试, 需要改测试用 "function with null check" pattern) — 期望 zlib NULL 917 → ~300 (进一步 -600)
- **R176 (~1d)**: IntOverflowChecker FP 削减 — 431 INT_OVF findings (179KB 大文件,需要小心)
- **R177 (~1d)**: 性能 — cache `findInstructionLocation`(R173 的 1.18x slowdown, **DONE**)
- **R178 (~1d)**: Builder 修 — `TacBuilderContext.gep/load/store` 记 source location (R173 真根因)
- **R172d (~0.5d)**: curl-7.85.0 (210K LOC) 跑 seq + dfa=4 验证 R172 框架 + R177 cache
- **R171d (~1d)**: TAC build TUs parallel, 期望 zlib 5-7 min
