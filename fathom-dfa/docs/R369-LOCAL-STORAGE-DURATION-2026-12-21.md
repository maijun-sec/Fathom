# R369：局部变量的存储期要进 IR

> 本轮的结论：**一个块作用域变量住在哪儿，是前端的事实**。IR 以前只给**聚合类型**的
> 声明降了一条 `Alloca`，**标量**声明什么都不降 ⇒ 标量局部的存储期在 IR 里**根本
> 不存在** ⇒ 分析侧问"`&x` 指向哪儿"时无从回答，一个栈对象和一个堆对象长得一模一样。

## 一、缺口：CWE-590 的静默桶

先做**普查**，再谈缺口。口径是**按 Juliet 变体分组**（不是按文件名字典序取前 N
个——那样只会拿到 `binary_if` 这一种形状）。

普查用**真实 runner** 跑整个家族（2680 个桶），逐桶看「一个发现都没有」的桶：

| 形状 | 桶数 | 旧侧静默 |
| --- | --- | --- |
| `delete_<类型>_declare` | 800 | 293 |
| `delete_<类型>_static` | 800 | 293 |
| `delete_<类型>_placement_new` | 280 | 280 |
| `delete_<类型>_alloca` | 800 | 20 |
| **合计** | **2680** | **886** |

**按机制分开数**（AGENTS.md：「同一个缺陷有两个机制时，先把机制分开数」）：

* `declare` + `static`（**586** 个静默桶）——缓冲区是**块作用域的局部变量**
  （一个是标量，一个是 `static`）⇒ **同一个机制**：局部变量的存储期；
* `placement_new`（**280**）——缓冲区是**栈上的数组**，但对象是 **placement new**
  ⇒ **另一个机制**：placement new 的**放置实参**被前端丢掉，降成了一个普通的 `new`；
* `alloca`（**20**）——既有的一小撮，与本轮无关。

⇒ 本轮修第一个机制，第二个机制留作下一轮。

## 二、机制：标量局部在 IR 里没有 Alloca

探针把四种形状的 TAC 打出来：

```
===== delete_char_declare_01 =====
FUNC bad
  cast_0 = (int*) 0
  data_1 = cast_0
  dataBuffer_1 = 'A'          ← 标量局部：没有 Alloca
  data_2 = &dataBuffer        ← 唯一的线索：取地址
  deref_0 = *(data_2)
  delete data_2               ← 释放一个栈地址

===== delete_char_static_01 =====
FUNC bad
  cast_0 = (int*) 0
  data_1 = cast_0
  dataBuffer_1 = 'A'          ← 与上面逐字节相同：static 也没了
  data_2 = &dataBuffer
  deref_0 = *(data_2)
  delete data_2
```

**`declare` 与 `static` 的 TAC 完全一样**——`static` 关键字在前端被丢掉了。而
`alloca` 那一族能报出来，因为它走的是**调用**路径（`ALLOCA` 落在 alloc 家族里 ⇒
STACK），跟声明路径无关：

```
===== delete_char_alloca_01 =====
  call_0 = ALLOCA_0(1)
  cast_1 = (char*) call_0
  dataBuffer_0 = cast_1       ← 有 Alloca（数组）/ 有 STACK 的调用（alloca）
  data_2 = dataBuffer_0       ← 值的传递 ⇒ 种类跟着走
  delete data_2
```

⇒ 根因是**IR 缺口**：局部变量的存储期没有被记下来。前端对**聚合类型**降 `Alloca`
（`DeclarationTranslator.needsAlloca`），对**标量**什么都不降 ⇒ 分析侧看到一个
`&dataBuffer`，却不知道 `dataBuffer` 住在栈上还是堆上。

## 三、修法

### 3.1 IR：前端发布块作用域变量的存储期

* `TacFunction.localStorage()`：函数声明的每个块作用域变量 ⇒ 它的存储期
  （`StorageDuration.AUTOMATIC` / `STATIC`），键是**源码名**；
* `TacBuilderContext.noteLocalStorage(name, staticLocal)`：声明翻译器在**块作用域
  声明**处调用；`publishLocalStorage(fn)` 在函数结束（声明齐了）时发布——与 R296 的
  `publishGlobalRefs` 同一时刻；
* `DeclarationTranslator`：块作用域声明里调 `noteLocalStorage`。

**为什么是前端**：属性属于**声明**。与 R296 的 `globalRefs()`（「是否文件作用域」是
前端事实）同一纪律：分析侧**重建**不出来——IR 里根本没有这条信息。

**记录所有块作用域变量（含指针）**：C++ 里指针变量**也是对象**，它有自己的槽，
`&p` designates 的是**那个槽**。所以不做类型过滤。

### 3.2 分析侧：地址指向的是**变量自己的槽**

`FreeNonHeapChecker` 读地址那一支：

```java
String root = TacAddresses.rootVariable(a.source());   // &x -> x
AllocKind objKind = root == null ? null : localStorage.get(root);
if (objKind != null) {
    map.put(dst.name(), objKind);   // 指针指向一个 STACK / STATIC 的对象
}
```

**两个问题必须分开**：

| 问题 | 答案在哪 |
| --- | --- |
| 这个**指针变量**里装的是什么？ | `map`（值的种类） |
| 这个**变量**住在哪儿？ | `localStorage`（存储期） |

⇒ 存储期这条事实只落在**指针**的名字下，**绝不**落在变量自己的名下——**值的一份
拷贝不是那个变量**（R317 的老规矩）。R295 那条「`*dst` 处的值是什么」的读法**原样
保留**：那是另一个问题。

## 四、用例：4 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R369MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c590-r369-pointer-local-address-quiet` | 0 | 0 |
| `c590-r369-pointer-local-address-report` | 0 | 1 |
| `c590-r369-scalar-local-address-quiet` | 0 | 0 |
| `c590-r369-scalar-local-address-report` | 0 | 1 |
| `c590-r369-static-local-address-quiet` | 0 | 0 |
| `c590-r369-static-local-address-report` | 0 | 1 |
| `c590-r369-struct-local-address-quiet` | 0 | 0 |
| `c590-r369-struct-local-address-report` | 0 | 1 |

* 旧侧：4 个**报告半边全红**（引擎一条都看不见），4 个**安静半边全绿** ⇒ 用例精确
  钉住了新能力，不是「本来就会过」。
* 每个安静半边都是报告半边的**同形状孪生**：同一段代码，只把「被释放的指针指向的
  对象」从栈挪到堆。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2574 | 3 | 2568 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2574 | 3 | 2563 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上（1 个矩阵方法 + 4 个报告半边），其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`0cba72e`）的**引擎**与**前端**（本轮改了 IR，旧侧必须把前端也换回
HEAD，否则量的是一个没人跑过的混合体），新侧带 R369 的改动；两侧跑**同一个 runner**、
**同一组家族**、**同样的采样**。

会动的家族只有挂了 `free` 注册表的那些：CWE-590（本轮的靶子，**全桶**）、CWE-761、
CWE-762；CWE-401（leak）与 CWE-415（double free）跑的是**另一个检查器**，作为
**对照组**，它们不该动。

```
  CWE-590                        2680 buckets  SAME  2260 CHANGED  420   TP +532  FP 0  FN −532  TN 0
  CWE-761                          45 buckets  SAME    45 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                          97 buckets  SAME    97 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                          23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-415                          15 buckets  SAME    15 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                          2860 buckets  SAME  2440 CHANGED  420   TP +532  FP 0  FN −532  TN 0
  CWE-590 by shape:
    alloca           800 buckets  SAME   800 CHANGED    0   TP 0  FP 0  FN 0  TN 0
    declare          800 buckets  SAME   590 CHANGED  210   TP +266  FP 0  FN −266  TN 0
    placement_new    280 buckets  SAME   280 CHANGED    0   TP 0  FP 0  FN 0  TN 0
    static           800 buckets  SAME   590 CHANGED  210   TP +266  FP 0  FN −266  TN 0
```

| **CWE-590** | all buckets | 2680 | 2260 | 420 | +532 | 0 | −532 | 0 |
| **CWE-761** | stride 13 | 45 | 45 | 0 | 0 | 0 | 0 | 0 |
| **CWE-762** | stride 37 | 97 | 97 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 65 | 15 | 15 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **2860** | **2440** | **420** | +532 | 0 | −532 | 0 |

**CWE-590 按形状**（本轮的机制级数字）：

| 形状 | 桶数 | SAME | CHANGED | ΔTP | ΔFP | ΔFN | ΔTN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alloca | 800 | 800 | 0 | 0 | 0 | 0 | 0 |
| declare | 800 | 590 | 210 | +266 | 0 | −266 | 0 |
| placement_new | 280 | 280 | 0 | 0 | 0 | 0 | 0 |
| static | 800 | 590 | 210 | +266 | 0 | −266 | 0 |

**CWE-590 按形状的沉默数**（哪一族还沉默）：

| 形状 | 桶数 | 旧侧静默 | 新侧静默 | 变化的桶 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- |
| alloca | 800 | 20 | 20 | 0 | 0 | 0 |
| declare | 800 | 293 | 83 | 210 | 0 | 0 |
| placement_new | 280 | 280 | 280 | 0 | 0 | 0 |
| static | 800 | 293 | 83 | 210 | 0 | 0 |

## 七、闸门

```
suite: tests=1116 failures=0 errors=0 skipped=0
cases                    1082
as-expected              1049
known-gaps               26
known-false-positives    7

复核跑（不带 --update-baseline）：
  suite: tests=1116 failures=0 errors=0 skipped=0
  cases                    1082
  as-expected              1049
  known-gaps               26
  known-false-positives    7
  GATE PASSED: the suite is green and nothing moved
```

## 八、遗留

1. **`placement_new` 那 280 桶还没修**：placement new 的**放置实参**在前端被丢掉了，
   降成了一个普通的 `new` ⇒ 分析侧以为对象在堆上。⇒ 这是**另一个机制**，下一轮。
2. **`declare` / `static` 里还有 166 个桶仍沉默**（各 83 个）：事实本身已经进 IR 了，
   但它**走不到释放点**——按 Juliet 的变体看是三种形状（桶数见上表）：
   * **跨函数**（流 41 / 44 / 51 / 52 / 53 / 54 / 65，**98 桶**）：释放发生在**被调方**
     （`badSink`），⇒ 分配种类这条事实要**过调用边**传过去——这是「摘要 vs 绑定」
     （R301）那条线在**分配种类**上的对应物；
   * **虚方法**（流 81 / 82，**28 桶**）：经引用 / 指针传给虚方法；
   * **控制流**（流 12，**40 桶**）：事实的**定义**在一个分支里，释放在分支外面 ⇒
     合并点要继承这个自由度。
   ⇒ 三种都是「事实要**走路**」的机制，与本轮修的「事实**不在**」是两回事。
3. **文件作用域变量的地址**（`&globalVar`）仍读不出存储期——本轮的表只覆盖**块作用域**
   变量。
4. **形参的地址**（`&param`）仍读不出：形参不是函数自己声明的变量，它的存储期属于
   调用方。
5. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
6. 旧的**聚合路径**（`&arr`）此前也不报（`Alloca` 的种类没走到指针名下），本轮顺带
   修好了；对应的家族没有在语料里出现，所以语料数字看不出这一条。
