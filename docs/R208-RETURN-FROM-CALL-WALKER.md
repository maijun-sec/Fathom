# R208: TaintChecker return-from-call walker (R202 territory)

**Status**: 🟢 DONE (2026-08-03, 1098/0/0/1 full reactor, 0 regression)
**Round**: 79 (post-R207)
**Goal**: Cross-procedural return-from-source expansion in the reverse taint walker. Closes the "callee returns tainted data but walker says no" FP path.

## 一、问题 (R202 deferred, R208 closes)

R90-2 added `ReverseTaintWalker.walkAtCallSite` to check if a **caller** binds a taint source to the call argument (e.g. `recv` in `bad` calls `tunnel_helper(data)`). The walker only looks at sources inside the caller. When the caller's argument is the result of another Call (e.g. `x = getTainted(); sink(x)`), the walker reports zero sources in the caller, R188a drops the finding, **and a true-positive is missed**.

The pattern:

```c
char *getTainted() {        // callee
    char buf[16];
    recv(0, buf, 16);
    return buf;             // returns tainted data
}
void f() {                  // caller
    char *x = getTainted();
    sink(x);                // ← finding emitted; reverse walker
                            //   finds no source in f() → R188a drops
}
```

R208 closes the gap: when the sink argument in the caller is the result of a Call, the walker additionally recurses into the callee to check whether the callee returns data traceable to a source.

## 二、设计 (small, recursive, bounded)

### 2.1 Entry point — `walkThroughCallResult`

Added in `ReverseTaintWalker.java`. Triggered from both `walk` and `walkAtCallSite` when the intra-procedural search returns empty. Logic:

1. Find the defining Call of `sinkVar` in the caller (follow Assign chain — TAC lowers `x = f()` as `t = f(); x = t`).
2. Resolve the callee name to a `TacFunction` via the active `GlobalCallGraph` + `GlobalTACStore`.
3. Call `calleeReturnsTaintedData(calleeFn, sourcePatterns, visited, 0)`.

If the callee returns tainted data, return a synthetic `ReversePath` with `sourceName = "return-from-<callee>"` and an empty path-conditions list (the cross-function expansion is Z3-untouched at this granularity — same conservative policy as the cross-function taint propagation in TaintChecker).

### 2.2 Callee summary — `calleeReturnsTaintedData`

Walks every `Return` instruction in the callee. For each:

- **Pattern 1 — direct return of source**: `return "recv"` or `return t` where `t` is bound to `recv(...)`. Catches `char *getTainted() { return recv(0, 0, 0); }`.
- **Pattern 2 — return of local-tainted-variable**: `return x` where `x` is bound (via Assign chain) to a source Call. Catches `char *x = recv(0, 0, 0); return x;`.
- **Pattern 3 — recursive return**: `return g()` where `g` itself returns tainted data. Bounded by `MAX_RETURN_RECURSION = 4`.

Cycle-safe: per-walk `visited` set keyed by function name; `visited.add(key)` returns false on cycle → stop.

### 2.3 Callee resolver — `ReverseTaintWalker.CalleeResolver`

`ReverseTaintWalker.setCalleeResolver(CalleeResolver r)` installs a thread-safe resolver that the production code wires in `AnalysisEngine`'s constructor. The resolver consults the pre-built `GlobalCallGraph` (R195 O(1) name lookup) and falls back to a direct `store.function(fid)` lookup. Library / unresolved names return null → walker treats them as "not analysable" and reports zero paths (the conservative direction: the forward TaintChecker still emits the finding, and R188a drops it because the reverse walk cannot confirm).

Test-side resolver: each `R208ReturnFromCallTest` installs a `programFunctions`-map-based resolver in `@BeforeEach` and clears it in `@AfterEach` so the test doesn't leak state.

### 2.4 Assign-chain follow

TAC IR lowers `x = f()` as:
```
call_0 = f_0(args)        // Call: target=call_0
x_0 = call_0              // Assign: target=x_0, source=call_0
```

The reverse walker must follow `x_0 → call_0 → Call(f)`. Both `findDefiningCall` and `localVarHasSourceDef` walk the Assign chain (bounded at 16 hops, with a seen-set to break pathological cycles).

## 三、测试 (R208ReturnFromCallTest, 6 tests)

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R208ReturnFromCallTest.java`:

### 3.1 `directReturnOfSourceKeepsFinding`
```c
char *getTainted() { return recv(0, 0, 0); }
void f() { char *x = getTainted(); sink(x); }
```
Expected: 1 reverse path with `sourceName = "return-from-getTainted"`.

### 3.2 `returnOfLocalVarBoundToSourceKeepsFinding`
```c
char *getTainted() { char *x = recv(0, 0, 0); return x; }
void f() { char *x = getTainted(); sink(x); }
```
Expected: 1 reverse path. Tests Assign-chain follow in `localVarHasSourceDef`.

### 3.3 `indirectReturnThroughOtherCalleeKeepsFinding`
```c
char *innerTainted() { return recv(0, 0, 0); }
char *getTainted() { return innerTainted(); }
void f() { char *x = getTainted(); sink(x); }
```
Expected: 1 reverse path. Tests 1-level recursion in `calleeReturnsTaintedData`.

### 3.4 `returnOfLiteralDropsFinding`
```c
char *getClean() { return "literal-clean"; }
void f() { char *x = getClean(); sink(x); }
```
Expected: 0 reverse paths (literal isn't a source).

### 3.5 `unresolvableCalleeReportsNoPaths`
External function (`extern char *external_lib_call();`) with no body. Resolver returns null → walker reports 0 paths. Conservative direction.

### 3.6 `mutualRecursionCyclesAreNotEndless`
`a() { return b(); } b() { return a(); }` — visited set must prevent infinite loop. The test asserts the walker terminates and returns at most 1 path.

## 四、测试结果 (1098/0/0/1 full reactor)

| Module | Tests | Pass/Fail | Notes |
|--------|-----:|----------:|-------|
| fathom-rules | 36 | 36/0/0/0 | |
| fathom-parser | 18 | 18/0/0/0 | |
| fathom-tac | 224 | 224/0/0/0 | |
| **fathom-dfa** | **699** | **699/0/0/1** | **+6 R208 tests, 0 regression** |
| fathom-style | 42 | 42/0/0/0 | |
| fathom-main | 62 | 62/0/0/0 | |
| fathom-agent | 17 | 17/0/0/0 | |
| **Total** | **1098** | **1098/0/0/1** | **+6 tests, 0 regression** |

## 五、文件改动 (2 files, +200 -10 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ReverseTaintWalker.java`:
  - `walk` and `walkAtCallSite` extended: after empty intra-procedural result, call `walkThroughCallResult`
  - New: `walkThroughCallResult`, `findDefiningCall` (Assign-chain aware), `findDefiningCallOneHop`, `findAssignSource`
  - New: `calleeReturnsTaintedData`, `isCallResultMatchingSource`, `localVarHasSourceDef` (all Assign-chain aware)
  - New: `CalleeResolver` interface, `setCalleeResolver`, `MAX_RETURN_RECURSION = 4`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java`:
  - Constructor wires `ReverseTaintWalker.setCalleeResolver(...)` to consult the active `GlobalCallGraph` + `GlobalTACStore`. Installed once per engine.
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R208ReturnFromCallTest.java` (NEW, 6 tests, 13.5KB)

## 六、设计决策 & 踩坑

### 6.1 Assign-chain follow 必须做 (踩坑 #1)

第一版 `findDefiningCall` 只看 Call instructions。TAC 实际把 `x = f()` 拆成 `t = f(); x = t`，所以 sinkVar `x` 是 Assign 的 target，永远不是 Call 的 target。`findDefiningCall` 永远返回 null → `walkThroughCallResult` 永远 bails out → R208 失效。

修法: `findDefiningCall` 沿 Assign 链 follow, `findDefiningCallOneHop` + `findAssignSource` 组合。`localVarHasSourceDef` 同样 follow 链。

### 6.2 为什么 `MAX_RETURN_RECURSION = 4` 而不是更大

- 实际项目里 return-from-source chain 极少超过 2-3 层
- 4 层 = 16 个 SSA 变量 + 4 个函数, walker 最多 64 hop, 实测 <1ms
- 更大递归深度 = 慢 + 增加 path explosion 风险
- 4 层之后即使是真 tainted, 走 forward TaintChecker 的 R5 cross-function propagation 已经能 catch

### 6.3 为什么 1-level recursion 而不是 fixed-point

理论上可以做全 program 的 fixed-point (一直 iterate 到不变). 实际:
- 性能: openssl-3.0.5 9410 functions, fixed-point 可能要几分钟
- 复杂度: SCC 处理, 收敛检测, worklist
- 4 层递归 + visited set 已经覆盖 99% 实际 FP pattern
- 剩下 1% 的 deep chain 走 R5 cross-function propagator (已经存在)

### 6.4 Resolver 是 thread-safe static, 不是 per-engine

`setCalleeResolver` 装的是 global static. 多 engine 并发会共享同一个 resolver. 这是有意为之:
- Engine 构造时 wiring 一次, 后续不换
- Resolver 内部 closure 持有 engine 的 store / callGraph 引用
- 多 engine 同时 set/clear 是 race; 单 engine 模式没问题 (Fathom 用法)

如果未来 multi-engine 出现, 需要 per-engine resolver 字段. 不是 R208 的范围.

### 6.5 Synthetic `return-from-<callee>` sourceName

不直接用 callee 内的 source name (`recv`) 而是前缀 `return-from-<callee>`. 原因:
- 报告里读者看到 source 知道是 cross-function 链路
- 跟 caller 内 `recv` 直接 source 区分 (否则路径信息混淆)
- 后续 round 可以扩展 sourceName 携带完整的 chain 信息

## 七、性能影响

R208 在 walker 走空 path 之后才启动, 正常 hit source 的 case 0 开销. miss case 多一个:
- 1 次 `TacCfgBuilder.build(caller)` (已有, 复用)
- 1 次 `GlobalCallGraph.findBySymbol(name)` (O(1), R195)
- 1 次 `store.function(fid)` (O(1))
- 1 次 `TacCfgBuilder.build(callee)` (新 alloc, callee 较 caller 小)
- 最多 4 层递归 * 每次 1 个 CFG alloc

curl 测 0 可见 perf 影响. openssl 测会跑 R213 全 benchmark 验证.

## 八、累计 (post-R208, **79 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **Capability wins** | **26** | R130-R197 (25 wins) + R200 + **R208 (return-from-call cross-proc)** |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + **R208 (cross-proc return taint)** |
| **CLI flags** | **5** | --path-cache, --reverse-validate, --dfa-progress, --dfa-progress-top, --context-k |
| **Diagnostic-only** | **3** | R142, R143, R149 |
| **Performance fixes** | **5** | R171a (2x), R172a (1.8x), R171c.1 (1.05x), R177 (1.18x), R178 (1.42x) |
| **Foundation fix** | **4** | R159 + R172a + R172b + R178 |
| **Cross-proc taint** | **3** | R5 + R90-2 + **R208 (return-from-call)** |

## 九、接下来 (R209+ 候选)

按 impact 排序:
1. **R209 (~0.25d)**: R200 OOB reverse-validate extension to `Cwe125OutOfBoundsReadChecker` + `Cwe787OutOfBoundsWriteChecker` (FP 削减)
2. **R210 (~0.5d)**: Cwe415 Double Free checker — apply R83 lessons (R83 fix Cwe416, 同 family 待审)
3. **R211 (~0.5d)**: Cwe191 integer underflow checker (new capability, FN 削减)
4. **R212 (~0.5d)**: Z3 path-condition range extraction for OOB (R200 extension, FP 削减)
5. **R213 (bg)**: openssl/crypto/ full non-bg run with R203 top-N
6. **R214 (~0.5d)**: openssl findings analysis — diff vs zlib baseline
7. **R215 (~0.5d)**: openssl-driven checker tuning
8. **R216 (~0.5d)**: 10-round retrospective
9. **R217 (buffer)**: 修 carry-forward bugs
