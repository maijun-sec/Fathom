# R384：释放穿过一个容器

> 本轮的结论：**一次释放可以不走参数，走一个容器**。
> ⇒ 第一次释放在**调用方**里，第二次释放在**被调方**里，
> ⇒ 而被调方释放的是**容器的一个元素**，不是形参本身；
> ⇒ ⇒ 调用方必须自己说一句：**「我把已经释放过的值放进了这个容器的这个元素」**。
> ⇒ 这一句是**对「地方」的一次写**——和 `store` / `insertvalue` 同一族，只是写它的
> 是**容器的成员调用**（`push_back` / `emplace_back` / `insert`）。

## 一、缺口：流 72 / 73 整族沉默（40 桶）

语料自己给这两族起了名字：

* **流 72**「Data Types: vector」——`std::vector`；
* **流 73**「Data Types: list」——`std::list`。

坏侧的形状（实测的语料 TAC，R384 的探针）：

```c
void bad()
{
    char *data = NULL;
    vector<char *> dataVector;
    data = (char *)malloc(100);
    free(data);                                  /* ★第一次释放（调用方里） */
    dataVector.insert(dataVector.end(), 1, data);  /* ★把已释放的值放进容器 */
    dataVector.insert(dataVector.end(), 1, data);
    dataVector.insert(dataVector.end(), 1, data);
    badSink(dataVector);                         /* ★被调方释放容器的一个元素 */
}
```

被调方（好侧与坏侧**同一个形状**，只是传入的值不同）：

```c
void badSink(vector<char *> dataVector)
{
    char *data = dataVector[2];                 /* ★取容器的一个元素 */
    free(data);                                 /* ★第二次释放 */
}
```

★**这一族当时是「40 个桶一个都不报」**：坏侧全沉默（漏报），好侧也不报。
⇒ 机制层面的原因是：**被调方早就会说「我释放形参 0 的第 2 个元素」**
（`MemoryOps.freedParamsOf` 给出 `{0 = param[i:2]}`，流 73 则是 `{0 = param[i:last]}`），
**缺的是调用方那句**——「我放进容器这个元素的值，已经被释放过」。

## 二、机制：调用方的那句话，缺的是「容器 append」这一种写

R380 已经把这件事拆成了两句，各由各的人说：

| 谁 | 说什么 | 在哪 |
| --- | --- | --- |
| **被调方** | 「我释放了形参 0 的第 2 个元素」 | `MemoryOps.freedParamsOf(callee)` ⇒ `ParamPath` |
| **调用方** | 「我传给形参 0 的第 2 个元素的值，是 `data`」 | `DoubleFreeChecker.bindRelease` ⇒ `ParamReads.valueAtPlace(...)` |

★**第二句的读取器只认三种写**：

```java
// ParamReads.valueWrittenInto，R384 之前
if (ins instanceof TacInstruction.InsertValue iv) { ... }
if (ins instanceof TacInstruction.ArrayStore as)  { ... }
if (ins instanceof TacInstruction.Store st)       { ... }
```

而容器的 append **不是**这三种里的任何一种——它是一个**成员调用**
（`Call`，目标是 `ExtractValue` 出来的成员名）⇒ `valueAtPlace` 读不到它
⇒ 「调用方把已释放的值放进容器」这句话**从来没被说出来过** ⇒ 整族沉默。

⇒ 修法：**给「地方」的写入补上第四种形状——容器的 append**，
而且**编号必须与污点侧一致**（同一个元素，两边才说得上是同一个地方）。

## 三、修法：一个共享读取器 + 一个分支

### 共享读取器（`ContainerElements`，容器词汇表的唯一读取器）

```java
// ContainerElements: R384
public record Append(String container, int index, boolean last,
                     TacOperand value) { }
public static Map<TacInstruction, Append> appendsOf(TacFunction fn,
        Map<String, TacInstruction> producers, TacInstruction before)
```

★**三条规则，逐条都有理由**（这三条是**污点侧早就遵守的**，R281 那一轮定的）：

1. **容器必须「还什么都没装」**——一个作为形参进来的容器、一个被赋过值的容器、
   一个活在文件作用域的容器，**已经装了分析数不出来的元素** ⇒ append 填的是
   第几个元素**没有已知编号** ⇒ 这条 append 不参与。
2. **append 必须落在末尾**——`push_back` / `emplace_back` 总是；
   `insert` 只有在被告知的位置是**容器自己的 `end()`** 时才是
   （位置是别的成员 ⇒ 后面所有元素都移位）。
3. **元素编号＝容器当时的长度**——第一次 append 填元素 0，第二次填元素 1，
   而**最后一次 append 填的正是 `back()` 读的那个元素** ⇒ 额外的 `last` 键。

★**为什么编号要与污点侧一致**：这是 AGENTS.md 里那条老规矩——
**同一个地方，两边必须用同一套词汇**。污点侧早就按「空容器 + 末尾 + 顺序编号」
数元素；释放侧若另起一套，两边说的就不是同一个元素 ⇒ 链断在调用方
（**静默，不是噪声**）。

### `ParamReads`：给「写进地方」补一个分支

```java
// ParamReads.valueWrittenInto，R384 新增
if (ins instanceof TacInstruction.Call call) {
    ContainerElements.Append append = appends.get(call);
    if (append == null) return null;
    if (!append.container().equals(root.name())) return null;
    boolean positional = ParamPath.indexStep(String.valueOf(append.index())).equals(step);
    boolean last = append.last()
            && ParamPath.indexStep(ContainerElements.LAST).equals(step);
    if (!positional && !last) return null;
    return append.value();
}
```

★**检查器本体一行没动**——被调方那一句早就在了，绑定机制（R380）也早就在了，
缺的只是「调用方那一句里的一种写」⇒ **这是本轮最省事的一处缺口**。

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R384MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c415-r384-container-back-quiet` | 0 | 0 |
| `c415-r384-container-back-report` | 0 | 1 |
| `c415-r384-container-element-quiet` | 0 | 0 |
| `c415-r384-container-element-report` | 0 | 1 |
| `c415-r384-container-other-element-quiet` | 0 | 0 |
| `c415-r384-container-other-element-report` | 0 | 1 |
| `c415-r384-container-parameter-quiet` | 0 | 0 |
| `c415-r384-container-parameter-report` | 0 | 1 |

* **旧侧红在 4 格上**（4 个报告半边：新能力——调用方的容器 append 被认成
  「对地方的一次写」），安静半边两侧都绿。
* 第一格是**语料形状**（流 72：`insert` 到 `end()`，被调方取第 2 个元素），
  安静孪生把**第一次释放**去掉（放进容器的值没有被释放过 ⇒ 不该报）。
* 第二格是**流 73 形状**（`push_back` + `back()` ⇒ 末位元素），
  安静孪生同样换掉「值已经被释放过」这个事实。
* 第三格钉**另一个元素**：被调方读的是元素 1，而被释放的值放进的是元素 0
  ⇒ 两个不是同一个地方 ⇒ 不该报（**安静半边**）。
  ⇒ 这一格钉的是「元素编号要对得上」，不是「容器里有过一次释放就算」。
* 第四格钉**容器是形参**：容器的元素数**数不出来**（它已经装了东西）
  ⇒ 元素编号没有已知值 ⇒ 沉默（**安静半边**）。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2697 | 3 | 2691 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2697 | 3 | 2686 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧红在：**5 个失败**（本轮的新格子 + 读它们的矩阵回归方法），
其余逐条相同。新侧 0 个失败。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`b019503`）的**引擎**（本轮只改了容器词汇表的读取器与
`ParamReads` 的一个分支，前端没动 ⇒ 旧侧的前端就是 HEAD 的前端），
新侧带本轮改动；两侧跑**同一个 runner**、**同一组家族**、**同样的采样**。

会动的家族：

* **CWE-415**（double free 注册表）——本轮的靶子，**全桶**；
* **CWE-590 / CWE-762 / CWE-761**（free 注册表）——**共用释放摘要**
  ⇒ 原则上会动，跑出来是**零位移**才算干净；
* **CWE-401**（leak 注册表）——对照组。

```
  CWE-415                     962 buckets  SAME   922 CHANGED   40   TP +80  FP 0  FN −80  TN 0
  CWE-590                     383 buckets  SAME   383 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                     275 buckets  SAME   275 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                      23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-761                     192 buckets  SAME   192 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                      1835 buckets  SAME  1795 CHANGED   40   TP +80  FP 0  FN −80  TN 0
  CWE-415 by flow (the flows that moved or that have a gap):
    flow 72      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
    flow 73      20 buckets  SAME     0 CHANGED   20   old silent   20  new silent    0  old FP    0  new FP    0
```

| **CWE-415** | all buckets | 962 | 922 | 40 | +80 | 0 | −80 | 0 |
| CWE-590 | stride 7 | 383 | 383 | 0 | 0 | 0 | 0 | 0 |
| CWE-762 | stride 13 | 275 | 275 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-761 | stride 3 | 192 | 192 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **1835** | **1795** | **40** | +80 | 0 | −80 | 0 |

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
| 12 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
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
| 43 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 44 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 45 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 51 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 52 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 53 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 54 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 61 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 62 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 63 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 64 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 65 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 66 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 67 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 68 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 72 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 73 | 20 | 0 | 20 | 20 | 0 | 0 | 0 |
| 74 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 81 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 82 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 83 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |
| 84 | 20 | 20 | 0 | 0 | 0 | 0 | 0 |

★**顺带记一个家族级的事实**：本轮之后，**CWE-415 的 48 个流号逐流看下来，
静默桶 0、误报桶 0**（本轮之前是流 12 / 45 / 68 / 72 / 73 五个流号有缺口）。
⇒ 「释放」这条机制在 CWE-415 上已经走完一遍
（摘要穿链 → 返回值 → 引用 → 间接调用 → 来源 → 地方 → 文件作用域对象 →
分支 → 容器）⇒ 下一个靶子要换家族。

## 七、桶级真值（引擎层，不是 runner 层）

runner 的数字是**文件 × 规则**配对（桶级归属：一条落在坏侧函数上的 finding 把整个桶
的文件都算成真阳性）。桶探针（`DoubleFreeBucketProbe`，R374 新增，double free 注册表）
重放流 72 / 73 的桶，按**函数名**给每一条 finding 归类：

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

⇒ 引擎层：**落在好侧函数上的 finding 必须一条不多**。

★**这一族是「命名空间」族，qualified 读法在这一族上永远是 0/0**：

```cpp
namespace CWE415_Double_Free__malloc_free_char_72   /* ★两侧共用，没有 _bad 标记 */
{
    void bad()      { ... }        /* 坏侧 */
    void goodG2B()  { ... }        /* 好侧 */
}
```

命名空间**不带 `_bad` / `_good` 标记** ⇒ 命名空间本身**分不出边**
⇒ 探针的 qualified 规则（`qualifiedMatches`）永远匹配不上
⇒ 40 条 finding 全部落进 `OTHER` ⇒ **「有坏侧 finding 的桶 = 0」是探针的
读法问题，不是引擎的问题**。
⇒ 这一族的判据是**普通名**（`bad` / `badSink` 对 `goodG2B` / `goodG2BSink` / …）
⇒ 普通名读法给出 **40 坏 / 0 好** ⇒ 发现**确实落在坏侧函数上**，好侧一条不多。
⇒ 探针的 qualified 路径**应当在命名空间不带边标记时回退到普通名**
（R374 的遗留，本轮没有改探针）。
⇒ **上面那张「每桶 finding 数直方图」只数 qualified 规则认成坏侧的 finding**
⇒ 它在这一族上必然是 `{0=40}`；真实的分布是**每个桶 1 条**，
落在 `CWE415_Double_Free__malloc_free_char_72::bad` 上（探针的 `OTHER` 行）。
⇒ **40 桶 × 1 条 = 40 条引擎级 finding**；runner 层是 **40 桶 × 2 个文件 = 80 行**
（每个桶有 C++ 的 a/b 两个文件）。

## 八、闸门

```
suite: tests=1224 failures=0 errors=0 skipped=0
  cases                    1190
  as-expected              1157
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 九、遗留

1. **append 编号只在「容器还什么都没装 + append 在末尾」时可靠**：
   一个从别处来的容器（`v = other;`）、或者 `insert` 到中间位置，
   元素编号就没有已知值 ⇒ 沉默（**不猜**）。
2. **容器元素的身份仍靠基名兜底**：堆模型不穿 phi，
   一个经过 phi 的容器元素仍可能被认成另一个。
3. **污点侧与泄漏侧各有一套 append 编号**：R384 新增的
   `ContainerElements.appendsOf` 是**共享读取器**，但两侧的旧编号逻辑
   还没迁过去 ⇒ 两处仍是两份。
4. **`UseAfterFreeChecker` / `UseAfterFreeNarrowChecker` 各有自己的一份
   `isReallocatedAfter`**：本轮只把**重复释放**这一侧换成了共享读取器，
   那两份仍是旧的按指令流走的读法（四份读取器漂移的欠账少了一份）。
5. **桶探针的 qualified 路径在「命名空间族」上永远是 0/0**：
   命名空间不带 `_bad` / `_good` 标记 ⇒ 分不出边 ⇒ 全部落进 `OTHER`
   ⇒ 这一族只能靠普通名读法（R374 的遗留，本轮没改探针）。
6. **CWE-415 这一族现在是干净的**：48 个流号逐流看下来，
   **静默桶 0、误报桶 0**（本轮之前是流 12 / 45 / 68 / 72 / 73 五族）
   ⇒ 下一个靶子要换家族（释放摘要与释放绑定的机制在 CWE-415 上已经走完一遍）。
7. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
8. **文件作用域变量的地址**（`&globalVar`）与**形参的地址**（`&param`）仍读不出存储期。
