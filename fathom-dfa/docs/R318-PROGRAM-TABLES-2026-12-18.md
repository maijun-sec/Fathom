# R318 — 全程序表只建一次；能力矩阵第五版（4 条规则线 × 5 个维度 + 组合维度）

## 1. 这一轮改了什么

### 1.1 问题：同一张全程序表被重复建，而且同时活着

有三张表是**程序**的属性，不是「分析走到哪个函数」的属性：

| 表 | 旧侧的建造点 | 一次建造的代价 |
|---|---|---|
| `GlobalVarScopes`（文件作用域变量的作用域键） | **6 个检查器各建一次** | 扫全部单元 + 全部函数，`O(U + F)` |
| `PointsToEngine`（指向分析） | 引擎 + 重复释放检查器 + 释放后使用检查器，**3 份** | 急切的全程序分析，`O(V · vars)` |
| `HeapModel`（堆模型） | 同上，**3 份** | 指向分析之上的第二遍 |

`GlobalVarScopes.of(store)` **没有内部缓存**（它是纯函数式的工厂，每次调用重扫一遍），
所以那 6 次调用就是真的建了 6 张表；指向分析那 3 份则是三份**同时在内存里**的全程序数据。

实测（`tmp/r318/probe/R318ResourceProbe.java`，用**身份**而不是相等来数）：

| 口径 | 旧侧（HEAD） | 新侧（R318） |
|---|---|---|
| 堆模型对象数 | 3 | 3（**是同一批对象**） |
| **不同的指向分析** | **3** | **1** |
| 作用域表的持有者 | 6 | 6 |
| **不同的作用域表** | **6** | **1** |

### 1.2 修法：`analyze/pointer/ProgramTables`（新增）

一个 run 一个持有者，三个惰性 accessor：

```java
public final class ProgramTables {
    public synchronized GlobalVarScopes scopes()   { ... }
    public synchronized PointsToEngine pointsTo()  { ... }
    public synchronized HeapModel       heap()      { ... }
}
```

- **持有者挂在 `CheckerContext` 上。** 引擎每 run 建一个 context，并把它交给每个检查器，
  所以「每 run 一个」是构造上保证的，不是约定。
- **不是静态缓存。** 静态缓存会跨 run 活着，会用上一个 store 的表回答下一个 store 的问题。
- **accessor 是 synchronized 的。** 逐函数分析可能多线程跑，表必须**只建一次**；
  锁在建造期间持有，所以第二个线程等第一个，而不是自己建一份。
- **共享是安全的**，因为三张表建好之后都不再变：
  - `GlobalVarScopes` 只持两个 final map，不引用 store；
  - `PointsToEngine` 的构造函数里就 `analyze()` 完，公开方法全是只读查询；
  - `HeapModel` 的构造函数里建完分配点，之后只读。

### 1.3 接上的建造点

| 文件 | 原来的写法 | 现在 |
|---|---|---|
| `analyze/AnalysisEngine` | `new PointsToEngine(store)` + `new HeapModel(pts, store)` | `context.programTables().heap()` |
| `checkers/memory/DoubleFreeChecker` | `ensureHeapModel` 自己建一份 | `context.programTables().heap()` |
| `checkers/memory/UseAfterFreeChecker` | `ensureHeapModel` 自己建一份 | `context.programTables().heap()` |
| `checkers/taint/TaintChecker` | `GlobalVarScopes.of(ctx.store())` | `ctx.programTables().scopes()` |
| `checkers/memory/NullPtrDereferenceChecker` | `ensureGlobalVarScopesBuilt(store)` | 改成收 `CheckerContext` |
| `checkers/memory/FreeNonHeapChecker` | `ensureGlobalScopeTables(store)` | 改成收 `CheckerContext` |
| `checkers/resource/LockOrderChecker` | `GlobalVarScopes.of(ctx.store())` | `ctx.programTables().scopes()` |
| `checkers/memory/DoubleFreeChecker` | `GlobalVarScopes.of(store)` | `context.programTables().scopes()` |
| `analyze/pointer/FileScopeReleases` | 构造里自己建一张作用域表 | 由调用方传入共享的那张 |

**「我要这张表」的样子不一样，接法就不一样。** 有的检查器手里只有 `CheckerContext`
（`initEngine`），有的有 `DfaFunctionState`（它带 `context()`），
而原来那两个**只有 store** —— store 到不了持有者，所以签名改了，
而不是再加一条「从 store 摸进去」的路。

### 1.4 删掉的那条建造路径

`FileScopeReleases.of(store, cg)` 这个重载删掉了，只留 `of(store, cg, scopes)`。
全程序表不该有第二条建造路径：留着的后果不是「多一个没人用的方法」，
而是**下一个调用者会顺手用它**，于是又有一份副本活起来。

## 2. 能力矩阵第五版

### 2.1 形状

规则线（漏洞类） × 分析维度：

| | 跨文件 | 跨过程 | 域敏感 | 指向分析 | 流敏感 | 跨文件 + 域敏感 |
|---|---|---|---|---|---|---|
| **CWE-78 污点** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| **CWE-119 数组越界** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| **CWE-369 除零** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| **CWE-476 空指针解引用** | ✓ | ✓ | ✓ | ✓ | ✓ | — |

23 格 × 两态（报告侧 + 安静侧）= **46 个自写用例**，每格都有：
- **报告侧**：该报的那份；
- **安静侧**：紧挨着的那份**不该报**。

安静侧是让矩阵有价值的一半：一个见谁报谁的检查器能通过所有报告侧，
却把整张矩阵答错。

### 2.2 实测（46 例，逐格）

| 格子 | 报告侧 | 安静侧 | 判定 |
|---|---|---|---|
| `c78-r318-cross-file` | 1（`r318_taint_cf`） | 0 | 符合预期 |
| `c78-r318-cross-proc` | 1（`r318_taint_cp`） | 0 | 符合预期 |
| `c78-r318-domain` | 1（`r318_taint_bad`） | 0 | 符合预期 |
| `c78-r318-points-to` | 1（`r318_taint_pt`） | 0 | 符合预期 |
| `c78-r318-flow-sensitive` | 1（`r318_taint_fs`） | 0 | 符合预期 |
| `c119-r318-cross-file` | 1（`r318_oob_cf`） | 0 | 符合预期 |
| `c119-r318-cross-proc` | 1（`r318_oob_cp`） | 0 | 符合预期 |
| `c119-r318-domain` | 1（`r318_oob_small`） | 0 | 符合预期 |
| `c119-r318-points-to` | 1（`r318_oob_pt`） | 0 | 符合预期 |
| `c119-r318-flow-sensitive` | 2（`r318_oob_fs`） | 0 | 符合预期 |
| `c369-r318-cross-file` | 1（`r318_div`） | 0 | 符合预期 |
| `c369-r318-cross-proc` | 1（`r318_div`） | 0 | 符合预期 |
| `c369-r318-domain` | 1（`r318_div`） | 0 | 符合预期 |
| `c369-r318-points-to` | 1（`r318_divp`） | 0 | 符合预期 |
| `c369-r318-flow-sensitive` | 1（`r318_div0_fs`） | 0 | 符合预期 |
| `c476-r318-cross-file` | 1（`r318_null_cf`） | **1** | **已知误报** |
| `c476-r318-cross-proc` | 1（`r318_null_cp`） | 0 | 符合预期 |
| `c476-r318-domain` | 1（`r318_null_bad`） | 0 | 符合预期 |
| `c476-r318-points-to` | 1（`r318_null_pt`） | **1** | **已知误报** |
| `c476-r318-flow-sensitive` | 1（`r318_null_fs`） | 0 | 符合预期 |
| `c78-r318-cross-file-domain` | 1（`r318_taint_xf_bad`） | 0 | 符合预期 |
| `c119-r318-cross-file-domain` | 1（`r318_oob_xf_small`） | 0 | 符合预期 |
| `c369-r318-cross-file-domain` | 1（`r318_div`） | 0 | 符合预期 |

### 2.3 矩阵查出来的两个真误报

两格都出在 **CWE-476 空指针**上，而且是同一个机制：
**指针的值只要是从 load 里读出来的，就被保守地当成 maybe-null，不管它被初始化成什么。**

用形状探针（`tmp/r318/probe/R318ShapeProbe.java`）量出来的判据：

| 形状 | 结果 |
|---|---|
| `char *p = buf;` 然后 `*p` | **不报**（赋值来的） |
| `char *p = make();`（helper 返回本地数组）然后 `*p` | **不报**（返回值来的） |
| `if (p != 0) { *p }` | **不报**（有守卫） |
| `char *g = &storage;`（同一单元的文件作用域变量）然后 `*g` | **报**（误报） |
| `box.p = buf;` 然后 `*box.p`（成员） | **报**（误报） |
| `slots[0] = buf;` 然后 `*slots[0]`（数组单元） | **报**（误报） |
| `char **pp = &p;` 然后 `**pp`（指针的指针） | **报**（误报） |

⇒ 下一轮的靶子：**「从 load 里读出来的指针」也要分「这个地方是不是刚被写过非空」**。
`analyze/pointer/NullPlaces` 已经知道「一个地方持有 null」，
它需要再知道「一个地方持有**确定的非空**」—— 有了这一条，上面四行就都不报了。

这两格在矩阵里记成 `KNOWN_FALSE_POSITIVE`，套件的摘要会把它们数出来。

## 3. 测量

| 口径 | 旧侧（HEAD 引擎） | 新侧（R318） |
|---|---|---|
| **资源：不同的指向分析** | **3** | **1** |
| **资源：不同的作用域表** | **6** | **1** |
| 能力矩阵 A/B（46 例） | 46 例 | **SAME 46 / CHANGED 0** |
| `fathom-dfa` 单元套件 | 2165 found / 3 skipped / **2159 成功 / 0 失败** | 2165 found / 3 skipped / **2159 成功 / 0 失败** |
| 语料抽样（20 文件 / 11 家族） | 439 条 | **439 条（added 0 / removed 0）** |
| **全量语料** | — | **没跑**（用户协议：≤20 文件用例） |

矩阵两侧逐格相同，是因为这一轮**只改表在哪里建，不改表说什么**——
这正是资源轮该有的证据形态。

抽样覆盖了会动的家族（CWE-415 重复释放、CWE-416 释放后使用、CWE-476 空指针、
CWE-590 非堆释放、CWE-78 命令注入、CWE-134 格式串）和不该动的家族
（CWE-121 栈溢出、CWE-190 整数溢出、CWE-369 除零、CWE-23 相对路径穿越、
CWE-36 绝对路径穿越）；每个文件的发现条数与规则分布两侧逐条相同，
所以「零位移」不是「检查器没跑」——那些文件上确实报出了
`DOUBLE_FREE`、`NULL_POINTER_DEREFERENCE`、`FREE_NON_HEAP`、`OUT_OF_BOUNDS_*`。

## 4. 产物

| 文件 | 说明 |
|---|---|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/ProgramTables.java` | 新增：每 run 一个的全程序表持有者 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CheckerContext.java` | 新增 `programTables()` |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/AnalysisEngine.java` | 堆模型改为共享 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/FileScopeReleases.java` | 删掉自建作用域表的重载 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/DoubleFreeChecker.java` | 堆模型与作用域表改为共享 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/UseAfterFreeChecker.java` | 堆模型改为共享 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/FreeNonHeapChecker.java` | 作用域表改为共享 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/NullPtrDereferenceChecker.java` | 作用域表改为共享 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/resource/LockOrderChecker.java` | 作用域表改为共享 |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/taint/TaintChecker.java` | 作用域表改为共享 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R318MatrixCases.java` | 新增：能力矩阵第五版（23 格 × 两态 = 46 例） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线第五版矩阵 |

测量工具（不入库）：

| 文件 | 说明 |
|---|---|
| `tmp/r318/probe/R318ResourceProbe.java` | 数「不同的指向分析 / 不同的作用域表」 |
| `tmp/r318/probe/R318MatrixProbe.java` | 逐格跑矩阵，量出每个格子的真实条数 |
| `tmp/r318/probe/R318ShapeProbe.java` | 13 个空指针形状的候选，用来挑矩阵里的形状 |
