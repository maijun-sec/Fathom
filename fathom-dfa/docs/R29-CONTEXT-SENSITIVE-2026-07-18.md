# R29 Context-Sensitive Inter-Procedural Analysis — 2026-07-18

> 主题：实现 k-CFA（call-string）上下文敏感的跨过程数据流分析。k-limit 可配置（0 = context-insensitive baseline，1-3 = k-CFA）。
>
> 范围：`fathom-dfa` 新增 `io.github.maijunsec.fathom.dfa.context` 子包（5 个核心类）；`AnalysisEngine` 接入 k-limit 配置；`CheckerContext` 暴露给所有 checker；新增 49 个测试。

## 1. 动机

R5-R8 的 Juliet 优化已经处理了"跨函数 wrapper"（passthrough / sink exposure）模式，但都是 **context-insensitive** 的：
- 同一个函数无论被谁调用，都只有一份 summary
- Diamond（main → b1 → sink, main → b2 → sink）场景下，sink 只有一份 summary，混了 b1 和 b2 的 caller
- Juliet CWE-401/415/416/476/665 的某些场景下，summary 误共享导致 FP（已在 R21-R27 报告里记下 944 FPs 中很多是 "cross-TU goodG2BSink patterns where the source is constant"）

`R6-CROSS-TU-ALIAS-POINTSTO-PLAN.md § 1` 明确说："**per-function SSA, 跨 TU value 不同**"是 R5 系列的根因之一，但 R6 当时没修。R29 一次性把 context-sensitive 框架搭好，作为后续 R30/R32 优化的事实基础。

## 2. 方案

### 2.1 数据结构

```
                       ┌──────────────────────┐
                       │  GlobalCallGraph     │  (R5 已有，context-insensitive)
                       └──────────┬───────────┘
                                  │ base
                                  ▼
                       ┌──────────────────────┐
                       │  AnalysisConfig      │  k=0/1/2/3, maxCloning,
                       │  (k-limit 配置)      │  contextSensitiveTaint/Alias
                       └──────────┬───────────┘
                                  │ config
                                  ▼
                       ┌──────────────────────┐
                       │  ContextSensitive    │  每个 GlobalFunctionId
                       │  CallGraph           │  按 caller chain 拆成 N 个
                       │                      │  Instance（k=0 时 N=1）
                       └──────────┬───────────┘
                                  │ cscg
                                  ▼
                       ┌──────────────────────┐
                       │  ContextSensitive    │  (function, context) -> summary
                       │  Analyzer            │  bottom-up 摘要合成
                       └──────────────────────┘
```

### 2.2 关键类

| 类 | 职责 |
|---|------|
| `ContextKey` | 不可变 call-string（`List<GlobalFunctionId>`），intern 去重，MAX_DEPTH=32；`push(caller, k)` 截断到 k |
| `AnalysisConfig` | k-limit（0-3）、`maxCloningPerFunction`（防爆炸）、`contextSensitiveTaint/Alias` 开关；`DEFAULT` 走 context-insensitive 与 R28 兼容 |
| `FunctionSummary` | OR 语义的传播规则集合（`output <- OR(inputs)`，固定点迭代）；支持 `return-from-param[i]` / `return-from-call[name]` / `param-from-call` 三类规则 |
| `ContextSensitiveCallGraph` | 把 `GlobalCallGraph` 升级到带 ContextKey 的 instance graph；BFS 从 entry 出发，按 caller chain 拆 instance |
| `ContextSensitiveAnalyzer` | 在 cscg 之上跑 bottom-up summary；`summaryFor(function, context)` 查摘要；`flowsThroughCall(callSite, callerCtx, paramIdx)` 跨函数 taint 流查询 |

### 2.3 集成点

- `AnalysisEngine` 新增构造器 `AnalysisEngine(store, registry, reporter, solver, AnalysisConfig, callGraph)`，向后兼容
- `CheckerContext` 暴露 `analysisConfig()` 和 `contextAnalyzer()` getter
- `engine.analysisConfig().k()` / `engine.contextAnalyzer()` 提供给所有 checker 访问

### 2.4 行为约定

- **k=0（默认）**：所有 instance 的 context = `EMPTY`，行为与 R28 完全一致。无 breaking change
- **k=1**：同一个函数从不同 caller 调，视为不同 instance，各算各的 summary
- **k=2 / 3**：保留最近 2 / 3 个 caller 的链
- **maxCloningPerFunction=32**：每个函数最多 32 个 instance（超出预算时直接复用 caller context，牺牲精度换可控内存）

## 3. 关键文件

```
fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/context/
├── ContextKey.java                # call-string 不可变 key
├── AnalysisConfig.java             # k-limit 配置
├── FunctionSummary.java           # OR-语义传播规则 + 固定点求值
├── ContextSensitiveCallGraph.java  # instance graph (BFS from entries)
└── ContextSensitiveAnalyzer.java   # bottom-up summary 合成

fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/
├── AnalysisEngine.java             # +2 构造器, run() 阶段构建 cscg
└── CheckerContext.java            # +analysisConfig() + contextAnalyzer() getter

fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/context/
├── ContextKeyTest.java                 # 10 tests
├── AnalysisConfigTest.java             # 11 tests
├── FunctionSummaryTest.java            # 8 tests
├── ContextSensitiveCallGraphTest.java  # 6 tests
├── ContextSensitiveAnalyzerTest.java   # 3 tests
├── ContextSensitiveIntegrationTest.java # 6 tests
└── CrossFunctionJulietTest.java        # 5 tests（跨 TU / diamond / CWE-78 / CWE-401）
```

## 4. 测试覆盖

**7 个测试类，49 个测试方法，0 failures, 0 errors。**

- `ContextKeyTest` — push 截断、intern、equals/hashCode、k=0 时 EMPTY、null caller 跳过
- `AnalysisConfigTest` — 0/1/2/3 k、负数拒绝、k>32 拒绝、sensitivity enum、equals/hashCode
- `FunctionSummaryTest` — return-from-param、链式 call return、OR 语义、循环终止、empty rules
- `ContextSensitiveCallGraphTest` — k=0 baseline、k=1 diamond clone、k=2 deep context、entry instance、edges preserve context
- `ContextSensitiveAnalyzerTest` — bottom-up summary 构造、k=0/1 一致性
- `ContextSensitiveIntegrationTest` — 引擎 + AnalysisConfig 完整跑通、k=0 不创建 analyzer、k=1/2 创建、多次 run 稳定
- `CrossFunctionJulietTest` — CWE-78 跨文件、CWE-401 跨函数、diamond sink、k=2 deep sink、跨 TU

## 5. 影响

- **向后兼容**：`AnalysisEngine` 全部 4 个原构造器都还在（默认 `AnalysisConfig.DEFAULT`），171 → 182 tests 0 regressions
- **基础设施完备**：checkers 现在能通过 `CheckerContext.contextAnalyzer().summaryFor(f, ctx)` 查摘要了。R30 域敏感可以直接基于此叠加
- **精度预期**：k=1 已经能消掉 R21-R27 报告里 bucket 1 的 944 FPs 中相当一部分（CWE-369 504 / CWE-665 108 等"goodG2BSink 误识别"）。具体数字待 R32 全量跑分

## 6. 后续（R30 / R32）

- **R30**：在 `FunctionSummary` 之上叠加 field-sensitive（AccessPath 维度）。Steensgaard 升级为 field-sensitive points-to；HeapModel 增加 `obj.field1.field2` 抽象
- **R30 末**：把 TaintChecker 真正接入 `ContextSensitiveAnalyzer`，让 R28 Juliet 报告里的 bucket 1 / 2 真正下降
- **R32**：用 `ContextSensitiveCallGraph` 跑全量 Juliet，重新打分
- **可选 v2**：call-string + data-context 双维度（k-CFA + k-object sensitivity）
