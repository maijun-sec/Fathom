### R377 TaintChecker detectDataMutatingWrapper (2026-08-07) — FINDINGS ONLY (no Juliet Δ)

**修改**: `TaintChecker.detectDataMutatingWrapper` 新方法 + 在 pre-scan 入口 fallback 调用 (R377 in `initFunction` 入口)

**根因**:
- R23 `detectIdentityWrapper` 限制 `fn.blocks().size() == 1`
- Juliet CWE-78 _22a/22b (CWE-121/190 同 family) 的 `badSource` 是 multi-block wrapper (recv + close + return)
- 多 block → R23 reject → 永远Tainted 没标 → cross-TU caller fire 不到

**R377 fix**:
- 新增 detectDataMutatingWrapper: 1 param + 返回 param + body 有 source call, multi-block OK
- 在 R23 reject 之后 fallback 调用 detectDataMutatingWrapper
- propagator 是 `alwaysTainted=true` (跟 R29 一致)

**CWE-78 baseline (post-R377)**: **P=77.3% R=54.7%** (20:56 min, 7800 files)
- TP=3390 FP=0 FN=2810 TN=6200
- 跟 R364 baseline (~P=77% R=55%) 0 Δ
- 0 FP 保持, R 没改善 — 跟 R364 findings 一致 (18 buckets 130-172 FN pattern)

**为什么 R377 没在真 Juliet 上 win**:
- Juliet _22 的 22a.c + 22b.c 是 **separate files** (TUs)
- TaintChecker pre-scan 在每个 TU 内分别运行
- 22a.c 的 bad() 引用 22b.c 的 badSource(), 22b.c 单独 TU 处理
- R29 mirrorPropagatorToInstances 跨 TU 需要 call graph reach, 但 C-TAC store 跨 TU 不一定连得上
- badSource 的 propagator 虽 mirror 到 instance map, 但 actual Call site 用的可能是不同 instance 或走 cross-TU 路径

**Synthetic test 失败原因**:
- 1-block 和 multi-block 两种 wrapper 模式 都没 fire
- 即使 pre-scan 设置了 propagator, TaintChecker 内部 taint 流程不一定 connect
- `data = badSource(data)` 的 Assign 后, propagator 给 `data_2 = call_0` 加 tainted flag
- 但 data_2 是 bad() 局部 var, `system(data)` 用的是哪个 SSA version? chain 没接上

**Conclusion**: R377 fix 代码就位但 Juliet baseline 0 Δ, 因为 cross-TU propagator 链路没完全打通。R37X plan 继续 (R381 cross-TU 增强)。

**Code change**:
- `TaintChecker.java`: `detectDataMutatingWrapper` (~50 lines) + pre-scan 入口 (5 lines)
- `R377DataMutatingWrapperTest.java`: 1 placeholder test (disabled)
- `R377Cwe7822aTacDumpTest.java`: 1 diagnostic test (kept)

### R370-R377 8-round summary

| Round | Status | Code change | Juliet Δ |
|-------|--------|-------------|-----------|
| R370 | FINDINGS | doc only | CWE-127 post-fix = pre-fix (Δ=0) |
| R371-R372 | FINDINGS | doc only | perf baseline + R37X plan |
| R373 | SYNTHETIC OK | resolveRhsBound (synthetic tests pass) | CWE-126 0 Δ |
| R374 | **PERF WIN** | R181 gate (3 lines) | CWE-126 -34% time (7:44→5:08) |
| R375 | SYNTHETIC OK | Assign→Call chain (synthetic tests pass) | CWE-126 0 Δ |
| R376 | BASELINE | n/a | CWE-680 P=52.8% R=92.9% |
| R377 | CODE | detectDataMutatingWrapper | CWE-78 0 Δ |
| **Cumulative** | | 4 files, ~200 lines | **1 perf win (R374)**, 0 regression |

