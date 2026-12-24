# R375：释放摘要要穿过整条调用链

> 本轮的结论：**「被调方释放了哪个形参」必须是闭包，不是一层**。
> 被调方**只把形参传下去**、由链上更深处释放 ⇒ 它一样释放了调用方的实参；
> 但它**自己函数体里没有释放** ⇒ 一层摘要看不见 ⇒ 链断 ⇒ 整族沉默。
> 修法是**递归到定点**（带 memo 与环保护），链上更深的释放按**形参序号**映射回本层。

## 一、缺口：链形状整族沉默

CWE-415 家族里有一族**释放穿过两三个调用边**（语料自己叫它
「data passed as an argument from one function to another to another in three different source files」，
本轮叫它**流 52**）：

```c
/* 52a.c */          void bad() { char *data = malloc(100); free(data); badSink(data); }
/* 52b.c */          void badSink(char *data) { badSink_c(data); }     // 中间那一层
/* 52c.c */          void badSink_c(char *data) { free(data); }        // 释放在这里
```

坏侧在调用方**释放一次**、链尾**再释放一次** ⇒ 两次释放 ⇒ 该报。
好侧两个孪生各只释放一次（goodG2B：调用方不释放；goodB2G：释放函数不释放）⇒ 不该报。

本轮之前的引擎**一个都不报**：释放摘要只读**被调方自己的函数体**，
而中间那一层**自己没有释放** ⇒ 它的摘要是空的 ⇒ 链断在那里。

## 二、机制：摘要只读了一层

`MemoryOps.freedParamsOf(callee)` 回答的是「**callee 自己的函数体**释放了它的哪个形参」。
这是**一跳**的答案，而它被当成了**整条链**的答案：

| 环节 | 一跳摘要看到的 | 真相 |
| --- | --- | --- |
| `bad()` → `badSink` | `badSink` 自己不释放 ⇒ 空 | `badSink` 把形参传给了 `badSink_c` |
| `badSink` → `badSink_c` | `badSink_c` 释放形参 0 ⇒ **它自己这一跳是有的** | 但 `bad()` 这一跳看到的是「`badSink` 不释放」 |

⇒ **链的每一跳都得问「这一层传下去的东西，最后有没有被释放」**，而不是「这一层自己释放了什么」。

## 三、修法：递归闭包 + 形参序号映射

`DoubleFreeChecker.boundReleasesOf` 把一跳改成**闭包**：

```java
// (a) 被调方自己释放形参
Map<Integer, ParamPath> freedParams = calleeFreesParamByFunction
        .computeIfAbsent(callee, k -> MemoryOps.freedParamsOf(k));
// (b) 被调方把形参传下去，链上更深处释放它
Map<TacInstruction, List<BoundRelease>> deeper =
        boundReleasesOf(callee, cs.callee(), fs, visiting);
for (List<BoundRelease> rel : deeper.values()) {
    for (BoundRelease d : rel) {
        Integer k = MemoryOps.paramIndex(calleeParams, d.place().root());
        ...
    }
}
```

* **闭包**：递归 + memo（`boundReleasesMemo`）+ 环保护（`visiting`）⇒ 定点、不会跑不完。
* **映射按形参序号**：位置在链上不变 ⇒ 序号是稳的；名字不是（链上每一层的同名形参是不同的 SSA 变量）。
* **映射在本层函数内算**：更深处释放的那个变量，先用 `ParamReads.placeOf` 还原成**本层的形参**
  （`d.place().root()` 就是本层的形参变量），再和本层的形参表比
  ⇒ **跨函数按名字配对**（会碰运气的那种）不会出现。
* **路径逐层传递**：更深处释放的是形参里的**哪个位置**，用 `d.place().path()` 一路带上去，
  两边叫的是同一个地方。

### 一跳的答案没有被改

`MemoryOps.freedParamsOf` 仍然是那个共享读取器，它回答的还是「被调方自己释放了哪个形参」。
本轮只是把**调用方的读取**从「一跳」换成「闭包」⇒ **一个形状一个读取器**这条纪律没有被破坏。

## 四、用例：3 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R375MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r375-chain-cross-file-quiet` | 0 | 0 |
| `c415-r375-chain-cross-file-report` | 0 | 1 |
| `c415-r375-chain-second-parameter-quiet` | 0 | 0 |
| `c415-r375-chain-second-parameter-report` | 0 | 1 |
| `c415-r375-chain-two-hops-quiet` | 0 | 0 |
| `c415-r375-chain-two-hops-report` | 0 | 1 |

* **旧侧恰好红在 3 个报告半边上**，新侧 6 个半边全绿 ⇒ 用例精确钉住了新能力。
* 每个安静半边都是报告半边的**同形状孪生**：同一段代码，只把**决定判定的事实**换掉
  —— 调用方**不释放** ⇒ 整个桶最多释放一次 ⇒ 沉默（这正是语料的 goodG2B 形状）。
* 第三格钉的是**位置**：被释放的形参是**第二个** ⇒ 映射必须按序号，
  按名字会答成第一个形参 ⇒ 第一个实参是**另一块内存** ⇒ 沉默。
* 跨 TU 那一格钉的是**链能穿过文件边界**：跨文件链里的函数必须是**外部可见**的
  （`static` 的函数在下一个 TU 里是另一个函数 ⇒ 链会断在那里）。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2620 | 3 | 2614 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2620 | 3 | 2610 | 4 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上，其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`92d35b7`）的**引擎**（本轮只改了检查器，前端没动 ⇒ 旧侧的前端就是 HEAD
的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族只有挂了 **double free** 注册表的那些：CWE-415（本轮的靶子，**全桶**）。
CWE-590 / CWE-762 跑的是 **free** 注册表的检查器，CWE-401 跑的是 **leak** 检查器 ⇒
它们是**对照组**，不该动（抽样跑，写明采样步长）。

```
  CWE-415                     962 buckets  SAME   902 CHANGED   60   TP +240  FP 0  FN −240  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1643 buckets  SAME  1583 CHANGED   60   TP +240  FP 0  FN −240  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 42      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 43      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 44      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 52      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 53      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 54      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 61      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 62      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 63      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 64      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 65      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 66      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 67      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 68      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 72      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 73      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 74      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 83      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 84      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 902 | 60 | +240 | 0 | −240 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1643** | **1583** | **60** | +240 | 0 | −240 | 0 |

**CWE-415 按流号**（本轮的机制级数字）：

| 流号 | 桶数 | SAME | CHANGED | 旧侧静默 | 新侧静默 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 01 | 22 | 22 | 0 | 0 | 0 | 0 | 0 |
| 02 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 03 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 04 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 05 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 06 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 07 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 08 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 09 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 10 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 11 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 12 | 20 | 20 | 0 | 20 | 20 | 14 | 14 |
| 13 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 14 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 15 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 16 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 17 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 18 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 21 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 22 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 31 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 32 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 33 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 34 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 41 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 42 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 43 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 44 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 45 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 53 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 54 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 61 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 62 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 63 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 64 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 65 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 66 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 67 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 68 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 72 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 73 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 74 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 81 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 82 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 83 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 84 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`DoubleFreeBucketProbe`，R374 新增，double free 注册表）
重放流 52 / 53 / 54 的 **60** 个桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 桶数 | 60 | 60 |
| **静默**的桶 | **60** | **0** |
| 有坏侧 finding 的桶 | 0 | 18 |
| 有好侧 finding 的桶 | 0 | 0 |
| 落在**坏侧**函数上的 finding | 0 | 18 |
| 落在**好侧**函数上的 finding | 0 | 0 |
| 每桶 finding 数直方图 | `{0=60}` | `{0=42, 1=18}` |

**两条读法都要读**（R374 的遗留：探针的 qualified 路径不回退短名）：

| 读法 | 旧侧 坏/好 | 新侧 坏/好 |
| --- | --- | --- |
| OLD rule（普通名） | 0 / 0 | **60 / 0** |
| NEW rule（qualified 名） | 0 / 0 | 18 / 0 |

⇒ **普通名**那条读法下：60 个桶**每个都出 1 条 finding，落在坏侧函数上**，好侧 0 条。
⇒ qualified 那条只有 18，是因为另外 42 个桶是 **C++ 命名空间**变体
（finding 落在 `CWE415_..._52::bad` 上，桶的名字展开里没有这个拼法）——
这是**探针的已知局限**，不是引擎的：runner 自己算出来是 ΔTP +240 / ΔFP 0。
⇒ 引擎级真值：**60 条坏侧 finding 从 0 变成 60，好侧一条也没多**。
runner 层：**ΔTP +240 / ΔFP 0 / ΔFN −240**（60 个桶 × 4 行）。

## 八、闸门

```
suite: tests=1156 failures=0 errors=0 skipped=0
  cases                    1122
  as-expected              1089
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **链上「先拷到局部再传下去」仍不建模**：中间那一层把形参先拷进自己的局部变量再传下去时，
   那个变量**不是形参** ⇒ 映射停在那里 ⇒ 链断（少报，不会误报）。
2. **按地址传（`char **`）的链式推进未建模**（R354/R355/R356 的遗留）。
3. **CWE-415 还剩的静默桶**分属别的机制：返回值携带已释放（流 42）、引用形参释放（流 43/62）、
   文件作用域全局（流 45/68）、跨文件返回值（流 61）、容器（流 72/73/74）等。
4. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
5. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
6. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
