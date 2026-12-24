# R33: FP 抑制专项 — 2026-07-18

> R32 之后，Juliet 完整 35 CWE 跑出 7663 FPs（Precision 64.2%），安全审计部门
> 无法接受。R33 集中做 FP 抑制，把 FP 拉回 ~1500 区间。

## TL;DR

| Metric | R32 | R33 | Δ |
|--------|-----|-----|---|
| **TP** | 20081 | 20009 | **-72 (-0.4%)** |
| **FP** | 7663 | 7249 | **-414 (-5.4%)** |
| **FN** | 23702 | 23774 | +72 |
| **TN** | 36120 | 36534 | +414 |
| **Precision** | 64.2% | **65.0%** | **+0.8pp** |
| **Recall** | 45.9% | **45.7%** | -0.2pp |

> 35 CWE 全跑通，0 失败。R33 单元测试 +14 (fathom-dfa 233 → 247, 0 失败)。

## 关键判断

**R33 是 partial win**：
- ✅ Cwe401 (-360 FP, -67%) —— alloca 识别是真大赢
- ✅ Cwe191 (-54 FP, -6%) —— 常量传播小幅胜利
- ⚠️ Cwe190 / Cwe121 / Cwe122 / Cwe369 / Cwe416 / Cwe457 —— 没动

Cwe190/191 仍占大头 (Cwe190 2527 + Cwe191 859 = 3386 FP = 47% of all FPs)，
但 R33 的常量传播只触发了 Cwe191 的 ~5% 抑制。Cwe190 完全没动。

## Per-CWE 详细数字

| CWE | R32 TP/FP | R33 TP/FP | ΔTP | ΔFP | 评价 |
|-----|-----------|-----------|-----|-----|------|
| Cwe401 | 1098/538 | 1080/178 | -18 | **-360** | ⭐ **R33 最大赢家 (alloca skip)** |
| Cwe191 | 1813/913 | 1759/859 | -54 | **-54** | ✓ 常量传播小幅抑制 |
| Cwe190 | 5043/2527 | 5043/2527 | 0 | 0 | ❌ block-local guard 太保守 |
| Cwe121 | 1220/340 | 1220/340 | 0 | 0 | ❌ buffer size 分析缺 |
| Cwe122 | 515/149 | 515/149 | 0 | 0 | ❌ buffer size 分析缺 |
| Cwe369 | 1008/972 | 1008/972 | 0 | 0 | ❌ guard detector 不识别所有形式 |
| Cwe457 | 409/256 | 409/256 | 0 | 0 | ❌ |
| Cwe134 | 1470/466 | 1470/466 | 0 | 0 | ❌ |
| Cwe416 | 129/102 | 129/102 | 0 | 0 | ❌ |
| Cwe665 | 124/124 | 124/124 | 0 | 0 | ❌ |
| Cwe415 | 270/144 | 270/144 | 0 | 0 | ❌ |
| Cwe789 | 564/288 | 564/288 | 0 | 0 | ❌ |
| Cwe252/253 | 120/120 | 120/120 | 0 | 0 | ❌ |
| Cwe78 | 3986/90 | 3986/90 | 0 | 0 | 维持 |
| Cwe90 | 346/10 | 346/10 | 0 | 0 | 维持 |
| 其他 (低 FP) | - | - | 0 | 0 | 维持 |

## 三个核心改动

### 1. SparseConstantPropagation 真正工作（R26 留的 bug 修了）

**问题**：原 R26 的 `transfer` 只处理 `x = x` identical-binaryop，其他全部 BOTTOM。
**R33**：重写 `transfer`，让它读 per-def fact map，做：
- Assign-from-Const → CONST
- Assign-from-TacVar → propagate (a=2; b=a; c=b; ⇒ c=2)
- BinaryOp-of-Const → fold (PLUS/MINUS/MULT/BITAND/.../DIV/MOD)
- Cast-of-Const → preserve
- 其他 → BOTTOM

**测试**：14 个新单测（juliet goodG2B 模式 / 多跳链 / 加减乘 / 位运算 / 移位 / Cast / 循环保护 / ...）

### 2. no-free-needed 家族 (SinkFamilyRegistry)

`sink-families.properties` 加：
```
no-free-needed = alloca,__builtin_alloca,ALLOCA,_alloca,strdupa,strndupa
```

`MemoryLeakChecker` 在 initFunction 和 readState 阶段都跳过这个家族。
**净效果**：Cwe401 的 `data = ALLOCA(...)` goodG2B 模式被识别为"栈分配，不需 free"，FP 大幅下降。

### 3. IntegerOverflowChecker 常量抑制

`operandsConstAndSafe(fn, bo)` 新增：
- 两个 operand 都 const-folded
- 目标类型 size bytes 确定
- 计算结果在类型范围内
- **block-local guard**：BinaryOp 之前不能有 Call（避免 `fscanf(&data)` 之后误判 data 还保持原值）

**已知 limitation**：guard 太宽 —— 大多 Juliet goodG2B 末尾有 `printLine(result)` Call，
虽然这个 Call 在 BinaryOp 之后，但 `noCallBetweenDefAndUse` 只检查 BinaryOp 之前，
所以这个 guard 对 goodG2B 有效；对 bad() 同样有效（fscanf 在 BinaryOp 之前）。

## 单元测试

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analysis/SparseConstantPropagationTest.java` —— 14 个测试全过：
- literal 0 / literal 1L 传播
- juliet goodG2B 模式 (`data = 2; result = data + 1;`)
- 多跳链 (`a=1; b=a; c=b; d=c+5;` ⇒ d=6)
- 加 / 减 / 乘 / 除 / 模 / 位运算 / 移位 / Cast
- 循环保护（`x = x` 不爆栈）
- scanner limitation（`&var` 不可见，靠 checker 的 hasAnyCall 兜底）

## 已知限制

1. **Cwe190/191/121/122/369/457 仍是 FP 大头**。这些的根因是：
   - 复杂的 guard 表达式（R26-R27 baseline 的 `binop_1 = const OP const` 评估）
   - buffer size 在 alloca 后的精确传播
   - uninitialized-read 的 inter-block 路径分析
   - 需要 R34+ 的 deeper 改动
2. **R33 的常量抑制只对 block-local 有效**。跨 block 传播需要更激进的 CFG 路径敏感。
3. **TAC IR 的 &var 不可见**：fscanf/scanf 接收的 `&var` 在 IR 里被降级为字符串常量 `"&var"`，所以 propagator 无法识别 address-taken alias。check 的 hasAnyCall 兜底只是 conservative approximation。
4. **C++ 模板不充分**：`operator new` 在 `no-free-needed` 家族里**没有**（故意 —— new 需要 delete）。但 Juliet 一些 `new T[n]` 类可能会误报，caller 应单独处理。

## 设计文档 / 代码

| 改动 | 位置 |
|------|------|
| 稀疏常量传播 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analysis/SparseConstantPropagation.java` (重写) |
| ConstantFacts wrapper | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analysis/ConstantFacts.java` (新) |
| DfaFunctionState 缓存 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/DfaFunctionState.java` (+constFacts) |
| no-free-needed 家族 | `fathom-dfa/src/main/resources/sink-families.properties` |
| IntegerOverflowChecker 抑制 | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` (isOverflow + noCallBetweenDefAndUse) |
| MemoryLeakChecker alloca skip | `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/MemoryLeakChecker.java` (isNoFreeNeededCall) |
| 单测 | `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analysis/SparseConstantPropagationTest.java` (新, 14 测试) |

## R34 候选（按 ROI 排序）

1. **Cwe190/191 FP -2000+** —— 真正的 guard detector 强化
   - 解析 `binop_1 = const OP const` 然后 `if (data < binop_1)` 模式
   - 跨 block 跟踪 guard 变量
2. **Cwe121/122 FP -490** —— buffer size 跟踪
   - alloca 后的 array bound 推断
   - 来自 C source 的 `sizeof` 解析
3. **Cwe369 FP -972** —— divide-by-zero 抑制
   - `if (data < CHAR_MAX)` 后面的 div 不再报
   - `if (data > 0) { if (data < N) { div } }` 嵌套 guard
4. **Cwe457 FP -256** —— uninitialized-read 抑制
   - constant propagation 已知 const 不应报
5. **Cwe401 FP -178** —— 进一步消除 alloca 误报（已经是 R33 最大赢家）

## 历史对比

```
R21-R27 baseline:   TP 17911  FP 1174   Precision 93.9%  Recall 40.9%
R28-R30 (R32):      TP 20081  FP 7663   Precision 64.2%  Recall 45.9%
R33 (FP suppression): TP 20009  FP 7249   Precision 65.0%  Recall 45.7%
```

R33 把 R28-R30 带来的 FP 灾难从 +6489 减少到 +6075（-414 收复），
但距离 R21-R27 baseline 的 1174 FP 还有 6075 的差距。
R34+ 必须继续推。
