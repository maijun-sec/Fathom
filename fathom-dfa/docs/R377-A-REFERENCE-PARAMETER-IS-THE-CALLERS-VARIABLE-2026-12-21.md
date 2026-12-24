# R377：引用形参就是调用方的变量

> 本轮的结论：**C++ 引用形参**就是**调用方的变量**。
> 被调方写进去的东西落在调用方的变量里 ⇒ 被调方写进去一个**它已经释放过的对象**
> ⇒ 调用方那个变量里躺着一个**已释放指针** ⇒ 调用方再释放它 ⇒ 第二次释放。
> ★前端把**引用绑定降成拷贝** ⇒ 那个写回**在 IR 里没了** ⇒ 引用只活在**形参的类型**里
> （`char*&`）⇒ **类型**是这条机制唯一能用的判据。

## 一、缺口：C++ 引用形状整族沉默

语料自己给这一族起了名字：**流 43**「data flows using a C++ reference from one function to
another in the same source file」与**流 62**「…in different source files」：

```cpp
/* 流 43 */
void badSource(char * &data)
{
    data = new char;
    delete data;          // 释放在被调方里面
}

void bad()
{
    char * data;
    data = NULL;
    badSource(data);      // 调用方的变量现在装着一个已释放的指针
    delete data;          // 第二次释放
}
```

好侧两个孪生各只释放一次（goodG2B：被调方**不**释放；goodB2G：调用方**不**释放）⇒ 不该报。

## 二、机制：写回丢了，而且释放的是形参的**新版本**

**IR 里看到的**（R377 的探针实测）：

```
function badSource params=[data_0]        (mangled=r377::badSource(char*&))
    Alloc : alloc_0 = new char()
    Assign : data_1 = alloc_0             ← 写进了形参（新版本）
    Free : delete data_1                  ← 释放的是**新版本**
function bad params=[]
    Assign : data_1 = cast_0              ← 调用方的变量（还是 NULL）
    Call : call_0 = badSource_0(data_1)   ← 引用传参
    Free : delete data_1                  ← 调用方的释放
```

两处断链：

1. **写回丢了**：前端把引用绑定降成拷贝 ⇒ 调用方的 `data_1` **没有**被更新
   ⇒ 调用方释放的是它**原来**那个值（NULL）⇒ IR 上看不是第二次释放。
   ⇒ 但**引用还活在形参的类型里**（`char*&`）⇒ 类型是唯一能用的判据。
2. **释放的是形参的新版本**：`freedParamsOf` 按**名字 + 版本**比形参表
   ⇒ 形参是 `data_0`、释放的是 `data_1` ⇒ **匹配不上** ⇒ 释放摘要为空。

⇒ 修法要回答的问题是：**被调方把一个「它已经释放过的对象」写进了引用形参吗？**

## 三、修法：类型 + 版本

**共享读取器**（`analyze/pointer/MemoryOps`）：

```java
/**
 * R377: does the callee write a RELEASED object into a reference
 * parameter?
 * ...
 * <p>The discriminator is the parameter's TYPE. ...</p>
 */
public static Set<Integer> releasedReferenceWrites(TacFunction callee) {
    ...
    if (!(p.type() instanceof TacType.Reference)) continue;
    ...
    if (!v.name().equals(p.name())) continue;
    if (v.version() <= p.version()) continue;   // 一个**新版本**才是写进去的值
```

**检查器**（`DoubleFreeChecker`）把它绑到**调用方传进去的那个变量**上：

```java
// R377: the releases the call sites of a function carry in their
//       REFERENCE PARAMETERS.
private Map<TacInstruction, List<BoundRelease>> buildCalleeFreedReferenceMap(
        TacFunction fn, DfaFunctionState fs) { ... }
```

* 绑定点是**那次调用**：写发生在被调方**里面**，在调用返回之前 ⇒ 调用方**后面**那次释放
  才是第二次释放 ⇒ 顺序天然对。
* 绑定的是**调用方自己的变量**（就是它传进去的那个）⇒ 调用方后面释放的正是它 ⇒ 同一个对象。

### 区分点：**类型**

| 形参 | 被调方写进去并释放 | 调用方的变量 | 判定 |
| --- | --- | --- | --- |
| `char * &data`（引用） | 是 | **被改写成已释放指针** | **该报** |
| `char *data`（按值） | 是 | **没被动过**（那是是被调方自己的副本） | 不该报 |

⇒ 这一条就是「真阳性」与「假阳性」的分界，用例第一格的安静半边钉的就是它。

## 四、用例：3 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R377MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r377-reference-cross-file-quiet` | 0 | 0 |
| `c415-r377-reference-cross-file-report` | 0 | 1 |
| `c415-r377-reference-parameter-quiet` | 0 | 0 |
| `c415-r377-reference-parameter-report` | 0 | 1 |
| `c415-r377-reference-second-parameter-quiet` | 0 | 0 |
| `c415-r377-reference-second-parameter-report` | 0 | 1 |

* **旧侧恰好红在 3 个报告半边上**，新侧 6 个半边全绿 ⇒ 用例精确钉住了新能力。
* 第一格的安静半边是**按值形参的孪生**：同一段代码，只把形参的**类型**换掉 ⇒
  被调方释放的是**它自己的副本** ⇒ 调用方的变量没被动过 ⇒ 沉默。
* 第二格的安静半边是**调用方不释放**的孪生 ⇒ 整个块只释放一次。
* 第三格钉的是**位置**：引用形参是**第二个** ⇒ 绑定必须按序号。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2634 | 3 | 2628 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2634 | 3 | 2624 | 4 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上，其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`50fc15d`）的**引擎**（本轮只改了检查器与一个共享读取器，前端没动 ⇒
旧侧的前端就是 HEAD 的前端），新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、
**同样的采样**。

会动的家族只有挂了 **double free** 注册表的那些：CWE-415（本轮的靶子，**全桶**）。
CWE-590 / CWE-762 跑的是 **free** 注册表的检查器，CWE-401 跑的是 **leak** 检查器 ⇒
它们是**对照组**，不该动（抽样跑，写明采样步长）。

```
  CWE-415                     962 buckets  SAME   922 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1643 buckets  SAME  1603 CHANGED   40   TP +60  FP 0  FN −60  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 12      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP   14  new FP   14
    flow 43      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 44      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 45      20 buckets  SAME    20 CHANGED    0   old silent   20  new silent   20  old FP    0  new FP    0
    flow 62      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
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

| **CWE-415** | all buckets | 962 | 922 | 40 | +60 | 0 | −60 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1643** | **1603** | **40** | +60 | 0 | −60 | 0 |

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
| 42 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 43 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 44 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 45 | 20 | 20 | 0 | 20 | 20 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 53 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 54 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 61 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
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
重放流 43 / 62 的桶，按**函数名**给每一条 finding 归类：

| | 旧侧 | 新侧 |
| --- | --- | --- |
| 桶数 | 40 | 40 |
| **静默**的桶 | **40** | **0** |
| 有坏侧 finding 的桶 | 0 | 0 |
| 有好侧 finding 的桶 | 0 | 0 |
| 落在**坏侧**函数上的 finding | 0 | 0 |
| 落在**好侧**函数上的 finding | 0 | 0 |
| 每桶 finding 数直方图 | `{0=40}` | `{0=40}` |

**两条读法都要读**（R374 的遗留：探针的 qualified 路径不回退短名）：

| 读法 | 旧侧 坏/好 | 新侧 坏/好 |
| --- | --- | --- |
| OLD rule（普通名） | 0 / 0 | 40 / 0 |
| NEW rule（qualified 名） | 0 / 0 | 0 / 0 |

⇒ 这一族的 **40 个桶全是 C++ 命名空间变体**（finding 落在
`CWE415_..._43::bad` 上，桶的名字展开里没有这个拼法）⇒ **qualified 那条读法数不到**，
数得到的是**普通名**那条 —— 而**普通名正是 runner 自己回退去用的那条规则**。
⇒ 引擎层真值：**40 个桶每个都出 1 条 finding，落在坏侧函数上；好侧一条都没多**。
runner 层：**ΔTP +60 / ΔFP 0 / ΔFN −60**（流 43 的桶 1 个文件、流 62 的桶 2 个文件）。

## 八、闸门

```
suite: tests=1168 failures=0 errors=0 skipped=0
  cases                    1134
  as-expected              1101
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **引用写回在 IR 里仍然没有**：前端降成拷贝 ⇒ 调用方的变量在 IR 里仍是旧值。
   本轮是**分析侧**用形参的**类型**补上的；**前端**那一侧（clang）能不能留住引用绑定，
   仍待单独测（R233 审计 S14）。
2. **被调方把「已释放的对象」写进引用形参、而释放发生在链上更深处**（R375 的链形状 +
   本轮的引用）本轮看不见 ⇒ 少报，不会误报。
3. **CWE-415 还剩的静默桶**分属别的机制：函数指针（流 44 / 65）、全局变量（流 45 / 68）、
   指针 / void 指针（流 63 / 64）、数组（流 66）、结构体（流 67）、容器（流 72 / 73 / 74）、
   构造析构（流 83 / 84）、控制流（流 12）。
4. **clang 前端仍然读不到放置实参**（R371 的遗留）：那一侧只会少报，不会误报。
5. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
6. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
