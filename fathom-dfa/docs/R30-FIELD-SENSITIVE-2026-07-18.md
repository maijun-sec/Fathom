# R30 Field-Sensitive Analysis — 2026-07-18

> 主题：实现域敏感（field-sensitive）的数据流分析。AccessPath 维度，k-limit 可配置（0 = baseline，1-3 = 域敏感层数）。
>
> 范围：`fathom-dfa.context` 子包新增 4 个核心类（AccessPath / FieldSensitivityConfig / FieldSensitivePointsTo / FieldSensitiveHeapModel）；与 R29 的 ContextSensitiveAnalyzer 完全正交可叠加。

## 1. 动机

R6-CROSS-TU-ALIAS-POINTSTO-PLAN § 4.4 把"field-sensitive"列为长期投资：`a->b->c->d->e` 这种 struct/array 链需要每个 sub-object 独立追踪。R6 当时做了 alloc-site 拆分但没做 field 拆分。

R21-R27 报告里 128 FPs（CWE-134 40 / CWE-789 24 / CWE-90 小批）大多源于"struct 成员被误识别为 base"或"成员 uninit 被当 base uninit"。R30 把 field-sensitivity 做出来，是消除这批 FP 的关键。

## 2. 方案

### 2.1 数据结构

```
                  ┌──────────────────────────┐
                  │  AccessPath              │  不可变 (root, fields[])，intern
                  │  - EMPTY / TOP / 任意链  │  append 遵守 k-limit
                  └────────────┬─────────────┘
                               │ used by
              ┌────────────────┼─────────────────┐
              ▼                ▼                  ▼
  ┌───────────────────┐ ┌────────────────────┐ ┌────────────────────┐
  │ FieldSensitivity  │ │ FieldSensitive     │ │ FieldSensitive     │
  │ Config            │ │ PointsTo           │ │ HeapModel          │
  │ (k-limit 配置)    │ │ (Steensgaard+field)│ │ (UAF + null)       │
  └───────────────────┘ └────────────────────┘ └────────────────────┘
```

### 2.2 关键类

| 类 | 职责 |
|---|------|
| `AccessPath` | 不可变 (root, fields[])；`append(field, kLimit)` 自动按 k 截断到 `TOP`；`intern` 去重；`parse / toString` 双向 |
| `FieldSensitivityConfig` | `fieldDepthLimit` (0-32)、`fieldSensitiveNullCheck` / `fieldSensitiveOverflow` 开关；`DEFAULT` = 0（baseline） |
| `FieldSensitivePointsTo` | 在 Steensgaard 上叠加 field 维度：`pts(p)` → `pts(p.x)` 独立追踪；GEP `(p, [indices...])` 创建新 path；`mayPointThroughField(var, field, alloc)` |
| `FieldSensitiveHeapModel` | field-path 维度的 UAF / null 检查；`markFreed(var, field)` / `mayUseAfterFree` / `mayFieldBeNull` / `mayAliasAtField` |

### 2.3 与 R29 的关系

- **正交**：R29 是 call-string depth（谁是 caller），R30 是 field depth（结构体走多深）
- **可叠加**：1-CFA + 2-limit field 是常见组合。`AnalysisConfig` 和 `FieldSensitivityConfig` 独立配置
- **共同点**：两者都按 (k-limit, ...) 把超限状态折叠到 `TOP` / `EMPTY` 单点
- **后续**：R31 可以让 R29 摘要的"callee summary"也按 field 维度拆（一个 callee 的 `p.x` 输入和 `p.y` 输入各自独立）

### 2.4 集成点（v1）

- `AccessPath` 独立类，checkers 暂时不直接用（v1 是基础设施）
- `FieldSensitivePointsTo` 暴露 `mayPointThroughField(var, field, alloc)` 给 NullPtrDereferenceChecker 后续升级
- `FieldSensitiveHeapModel` 暴露 `mayUseAfterFree(var, field)` 给 UseAfterFreeChecker 后续升级

R30 v1 主要是**数据结构和基础设施**，checker 升级留到 R31（重构）+ R32（全量 Juliet 打分）。

## 3. 关键文件

```
fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/context/
├── AccessPath.java                    # (root, fields[]) 不可变 path
├── FieldSensitivityConfig.java        # k-limit 配置
├── FieldSensitivePointsTo.java         # Steensgaard + field 维度
└── FieldSensitiveHeapModel.java        # 域敏感 UAF / null / alias

fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/context/
├── AccessPathTest.java                  # 13 tests
├── FieldSensitivityConfigTest.java       # 6 tests
├── FieldSensitivePointsToTest.java      # 4 tests
├── FieldSensitiveHeapModelTest.java     # 6 tests
└── FieldSensitiveJulietTest.java        # 6 tests（CWE-119/457/416 + 1-CFA×2-limit 组合）
```

## 4. 测试覆盖

**5 个测试类，35 个测试方法，0 failures, 0 errors。**

- `AccessPathTest` — push 截断、intern、equals/hashCode、k=0 立即 TOP、TOP sentinel、parse/toString、depth 上限
- `FieldSensitivityConfigTest` — k=0/1/2/3、负数拒绝、k>32 拒绝、equals/hashCode
- `FieldSensitivePointsToTest` — k=0 不分析、k=1 跟踪 malloc、config 控制 depth
- `FieldSensitiveHeapModelTest` — k=0 conservative、k=3 跟踪 path、UAF 独立、跨 field 不影响
- `FieldSensitiveJulietTest` — CWE-119 struct field 独立、CWE-457 member uninit、CWE-416 跨 field UAF、1-CFA + 2-limit 组合、a→b→c→d→e→f 折叠

## 5. 影响

- **向后兼容**：R30 全是新增组件，0 regressions（222 tests pass，原 187 tests 无影响）
- **基础设施完备**：R31 重构 + R32 Juliet 打分时，NullPtrDereferenceChecker / UseAfterFreeChecker / UninitReadChecker / OutOfBoundsChecker 可以直接消费 `FieldSensitiveHeapModel` 的查询
- **精度预期**：CWE-119 / CWE-457 / CWE-789 在 R30 上线后预计能消掉 30-50 个 FP（具体数字待 R32 验证）

## 6. 后续

- **R31 重构** —— 大文件拆分 + 公共能力下沉时，把 checkers 改成消费 `FieldSensitiveHeapModel` 而非直接用 baseline `PointsToEngine`
- **R31 末** —— 至少 1 个 checker（NullPtrDereferenceChecker 是 R21-R27 里 FP 最多的）接上 `FieldSensitiveHeapModel.mayFieldBeNull`
- **R32** —— 全量 Juliet 跑分，对比 R27 baseline 的 128 残余 FP 看 R30 消掉多少
- **可选 v2** —— 在 R30 v1 的 `pts(p.field)` 之上，叠加 k-object sensitivity（call-site 对象敏感 + field 敏感）
