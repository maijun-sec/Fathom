# R374：成员调用到达接收者的类拥有的那一个重写

> 本轮的结论：**一个成员调用给的是方法名，不是类**。
> 调用图按**名字**建边 ⇒ 那个调用点到达**所有**同名重写 ⇒ 引擎读出
> 「这个调用释放了实参」⇒ 于是**好侧的调用方**被判成 double free。
> 修法是问「**接收者的类拥有哪一个重写**」（`MemberDispatch.definitionsOf`）——
> 接收者的类**不确定**时不能收窄：它可能持有几个类的对象。

## 一、缺口：CWE-415 的虚方法变体整族误报

本轮先做了一次 **CWE-415 全桶普查**（962 个桶，每桶 4 个文件）：**420** 个桶一个
真阳性都没有，**54** 个桶有误报。误报的分布很整齐：

| 流号 | 桶数 | 无真阳性 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- |
| 81 | 20 | 0 | 20 | 0 |
| 82 | 20 | 0 | 20 | 0 |
| 12 | 20 | 20 | 14 | 14 |

⇒ **流 81 / 82 是两个形状**：坏侧**对**（有真阳性），好侧**也报**（每个桶都误报）。
流 12 是另一种缺口（本轮没动）。

流 81 的坏侧与好侧只差**谁释放**：

```cpp
// 坏侧：调用方释放 + 重写也释放 ⇒ 两次释放 ⇒ double free（该报）
void Bad::action(char *data) const { free(data); }
void bad() {
    char *data = (char *)malloc(100);
    free(data);
    const Base &object = Bad();
    object.action(data);
}

// 好侧一（goodG2B）：调用方不释放 + 重写释放 ⇒ 一次 ⇒ 不该报
// 好侧二（goodB2G）：调用方释放 + 重写不释放 ⇒ 一次 ⇒ 不该报
```

## 二、机制：成员调用给的是方法名，不是类

三个类各有一个 `action`，而**调用图按名字建边** ⇒ `object.action(data)` 这个调用点
到达**三个**重写。引擎读「这个调用释放了实参」时，只要**有一个**目标释放形参就算数
⇒ 好侧二（调用方释放一次、重写不释放）被算成「调用方释放 + 调用释放」= **两次释放**
⇒ **误报**。

⇒ 症状：**单独跑每个 TU 都对，三个 TU 合在一起才错**：

| 跑法 | 旧侧 | 新侧 |
| --- | --- | --- |
| 坏侧一个 TU | 1（对） | 1（对） |
| 好侧一（重写释放）一个 TU | 0（对） | 0（对） |
| 好侧二（重写不释放）一个 TU | 0（对） | 0（对） |
| **三个 TU 合起来** | **2（多一条好侧）** | **1（对）** |

⇒ 这就是 AGENTS.md 里那条老教训的现场：**「一个成员调用给的是方法名，而不是类
——视图仅按方法名匹配调用点时，会把调用者的指针交给两个重写」**。接收者说哪个对象，
**程序**说哪个类。

## 三、修法：接收者的类选出一个重写

`DoubleFreeChecker.buildCalleeFreedArgsMap` 原来直接用调用图给出的被调方。现在先问
**接收者的类**（`MemberDispatch.definitionsOf`，一个已有的共享读取器）：

```java
// 接收者的类确定 ⇒ 调用只到达那个重写
List<TacFunction> defs = MemberDispatch.definitionsOf(
        fn, call, qualifiedIndex, programClassNames::contains);
if (defs.size() == 1) out.put(call, defs.get(0));
```

* 接收者的类**确定**（恰好一个重写）⇒ 只看那一个重写释放不释放形参；
* 接收者的类**不确定**（几个类）或**不知道**（0 个）⇒ 调用**仍然**到达每个重写，
  仍然按「可能释放」处理 ⇒ **少报优于误报**，不会把一个真实的 double free 变成沉默。

接收者的类是怎么知道的：

* 引用接收者（`const Base &object = Bad();`）⇒ 构造调用的**类名**就是接收者的类；
* 指针接收者（`Base *object = new Bad();`）⇒ 分配的类型就是接收者的类；
* 两者都不确定（两个分支各一个类）⇒ 回到「到达每个重写」。

### 顺带修好一个读取器

`ProgramFunctions`（新增，`analyze` 包）给出**全程序函数**的两种读法：

* `all(store)`：走 store 的**函数 id 索引**（带源文件）⇒ 每个 TU 的每个函数都在；
* `byTranslationUnit(store)`：走 **catalog**（按内容哈希建条目）⇒ 两个 TU 里同名同体的
  函数会并成一条，**一个 TU 会从程序里消失**。

⇒ **问「这个类有哪些方法」和问「这个程序有哪些重写」是两个问题，要两个读取器。**
本轮的成员分派用的是前者（R343 的类方法表用的是后者，本轮没有改它）。

## 四、用例：3 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R374MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r374-virtual-method-class-uncertain-quiet` | 0 | 0 |
| `c415-r374-virtual-method-class-uncertain-report` | 2 | 1 |
| `c415-r374-virtual-method-pointer-quiet` | 0 | 0 |
| `c415-r374-virtual-method-pointer-report` | 2 | 1 |
| `c415-r374-virtual-method-reference-quiet` | 0 | 0 |
| `c415-r374-virtual-method-reference-report` | 2 | 1 |

* **旧侧恰好红在 3 个报告半边上**（各报 2 条而不是 1 条），新侧 6 个半边全绿
  ⇒ 用例精确钉住了新能力。
* 每个安静半边都是报告半边的**同形状孪生**：同一段代码，只把**决定判定的事实**换掉
  ——重写**不释放**形参 ⇒ 整个桶最多释放一次 ⇒ 沉默。
* 第三格钉的是**接收者的类不确定**：两个分支各一个类 ⇒ 调用到达两个重写 ⇒ 仍要报
  （坏的那个重写就在其中）⇒ 这一格钉住「修复没有把不确定变成漏报」。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2613 | 3 | 2607 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2613 | 3 | 2603 | 4 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上，其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`4ca2d59`）的**引擎**（本轮只改了检查器，前端没动 ⇒ 旧侧的前端就是 HEAD
的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族只有挂了 **double free** 注册表的那些：CWE-415（本轮的靶子，**全桶**）。
CWE-590 / CWE-762 跑的是 **free** 注册表的检查器，CWE-401 跑的是 **leak** 检查器 ⇒
它们是**对照组**，不该动（抽样跑，写明采样步长）。

```
  CWE-415                     962 buckets  SAME   922 CHANGED   40   TP 0  FP −160  FN 0  TN +160
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1643 buckets  SAME  1603 CHANGED   40   TP 0  FP −160  FN 0  TN +160
  CWE-415 by flow:
    flow 01      22 buckets  SAME    22 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 02      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 03      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 04      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 05      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 06      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 07      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 08      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 09      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 10      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 11      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 13      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 14      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 15      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 16      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 17      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 18      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 21      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 22      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 31      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 32      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 33      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 34      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 41      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 42      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 43      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 44      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 51      20 buckets  SAME    20 CHANGED    0   old silent    0  new silent    0  old FP    0  new FP    0
    flow 52      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 53      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 54      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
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
    flow 81      20 buckets  SAME     0 CHANGED   20   old silent    0  new silent    0  old FP   20  new FP    0
    flow 82      20 buckets  SAME     0 CHANGED   20   old silent    0  new silent    0  old FP   20  new FP    0
    flow 83      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 84      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 922 | 40 | 0 | −160 | 0 | +160 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1643** | **1603** | **40** | 0 | −160 | 0 | +160 |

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
| 52 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 53 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 54 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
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
| 81 | 20 | 0 | 20 | 0 | 0 | 20 | 0 |
| 82 | 20 | 0 | 20 | 0 | 0 | 20 | 0 |
| 83 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 84 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`DoubleFreeBucketProbe`，本轮新增，double free 注册表）
重放流 81 / 82 / 12 的 **60** 个桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 落在**坏侧**函数上的 finding | 40 | 40 |
| 落在**好侧**函数上的 finding | **54** | **14** |

⇒ 引擎级真值：**40 条落在好侧的 finding 消失**，坏侧的 40 条**一条没少**。
runner 层：**ΔFP −160 / ΔTP 0 / ΔFN 0**（40 个桶 × 4 行）。

⇒ 剩下的 14 条好侧 finding 全在**流 12**（本轮没动那个形状）。

## 八、闸门

```
suite: tests=1150 failures=0 errors=0 skipped=0
  cases                    1116
  as-expected              1083
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **CWE-415 还剩 420 个静默桶**（无真阳性）：流 12（20 桶）、42 / 43 / 44 / 45（80 桶）、
   52 / 53 / 54（60 桶）、61…68（160 桶）、72 / 73 / 74（60 桶）、83 / 84（40 桶）。
   ⇒ 这些是**另一种机制**，下一轮逐个流号看。
2. **流 12 还剩 14 个误报桶**：本轮的成员分派没有触及它。
3. **catalog 的 TU 集合不可靠**（内容哈希把同名同体的 TU 并成一条）：R343/R344 的
   **类方法表**用的就是它 ⇒ 那些形状可能漏了 TU。下一轮把 `byTranslationUnit` 也换成
   完整读法，并单独测量。
4. **桶探针的 qualified 路径不回退到短名**（R373 的遗留）：CWE-415 的 finding 落在
   命名空间作用域的 helper（`NS::badSink`）上 ⇒ 探针把它们全归进 `OTHER`，
   只有「按普通名」的分类还用得上 ⇒ 桶级数字要**两边都读**。
5. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
6. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
7. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
