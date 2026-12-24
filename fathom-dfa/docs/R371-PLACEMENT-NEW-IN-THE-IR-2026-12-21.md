# R371：placement new 的放置实参要进 IR

> 本轮的结论：**placement new 并不分配内存**。`new (buf) T` 在调用方给的**缓冲**
> 里原地构造对象 ⇒ 对象的内存**就是缓冲的内存** ⇒ 对象的分配种类**继承缓冲的种类**。
> 前端以前把放置实参丢掉，于是这次分配长得和普通 `new` **一模一样**——分析侧无从区分
> 「对象在堆上」与「对象在栈上的缓冲里」，后者被释放时只能沉默。

## 一、缺口：CWE-590 的 280 个 placement_new 桶沉默

R369 把 CWE-590 的 2680 个桶逐个普查过，886 个桶一条发现都没有；按 Juliet 变体
分组后是**三种机制**：

| 形状 | 桶数 | R369 修好后的静默 |
| --- | --- | --- |
| `delete_<类型>_declare` | 800 | 83 |
| `delete_<类型>_static` | 800 | 83 |
| `delete_<类型>_placement_new` | 280 | **280** |
| `delete_<类型>_alloca` | 800 | 20 |

本轮修**第三种**：placement new。

## 二、机制：放置实参在前端被丢掉

坏侧与好侧的**唯一**区别就是这次分配是不是 placement new，而 IR 里看不出来：

```
===== 坏侧：delete_char_placement_new_01 =====
  buffer_0 = alloca char[1], buffer      ← 栈上的缓冲
  alloc_0 = new char()                   ← 放置实参没了：长得像普通 new
  dataBuffer_0 = alloc_0
  *(dataBuffer_0) = 'A'
  data_2 = dataBuffer_0
  delete data_2                          ← 释放一个栈地址

===== 好侧：goodG2B =====
  alloc_0 = new char()                   ← 没有缓冲，就是普通 new
  dataBuffer_0 = alloc_0
  *(dataBuffer_0) = 'A'
  data_2 = dataBuffer_0
  delete data_2                          ← 正确：对象在堆上
```

源码就是这两行：

```cpp
char buffer[sizeof(char)];
char * dataBuffer = new(buffer) char;   // 放置实参 = buffer
```

⇒ 根因是**IR 缺口**：`TacInstruction.Alloc` 只带**类型名**与**构造参数**，不带
**放置实参**，前端也从来没读过它（CDT 的 `ICPPASTNewExpression.getNewPlacement()`
就在手边）。

## 三、修法

### 3.1 IR：分配带上它构造所在的缓冲

`TacInstruction.Alloc` 多一个 `placement` 操作数：

* `placement != null` ⇒ 这是 placement new，对象**在调用方给的缓冲里**；
* `placement == null` ⇒ **没有**放置实参（前端读了 new-expression，确实没有），
  **不是**「不知道」——读不到放置实参的前端就**不把它放进 IR**，分析侧把这次分配
  当成普通分配，这是**保守**的读法（只会少报，不会误报）。

IR 的形状变了 ⇒ `TacProgram.IR_VERSION` 随轮次走（`r362` → `r370`）。

### 3.2 前端：CDT 读 `getNewPlacement()`

`ExpressionTranslator.translateNew` 读 `ne.getNewPlacement()` 并翻译它；C++ 先求值
放置实参，所以它排在构造参数**前面**。翻译出来的操作数一定在 `Alloc` 之前定义。

### 3.3 检查器：对象继承缓冲的种类

`FreeNonHeapChecker` 读分配那一支：

```java
AllocKind kind;
if (al.isPlacement()) {
    kind = placementKind(al.placement(), map);   // 缓冲的种类
} else {
    kind = isArrayAllocType(al.typeName())
            ? AllocKind.NEW_ARRAY : AllocKind.NEW;
}
```

`placementKind` 按**名字**查种类表（这个检查器里所有种类都这么走）：栈数组 ⇒
`STACK`，块作用域 `static` 数组 ⇒ `STATIC`，C 分配器给的块 ⇒ `MALLOC`。**种类不知道
就留在 `UNKNOWN`**——`UNKNOWN` 的分配**不判定**，猜错会误报一个正确的程序。

于是释放的判定还是老规矩：对着**它归还的那块内存的种类**判。栈缓冲里的对象被
`delete` ⇒ 「free() called on STACK memory」；C 堆块里的对象被 `delete` ⇒ 种类不
匹配（`delete` 对 `malloc` 的指针），被 `free` ⇒ 正确。

## 四、用例：3 格 × 报告/安静两半

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R371MatrixCases.java`

| 格子 | 旧侧 | 新侧 |
| --- | --- | --- |
| `c590-r371-placement-heap-buffer-quiet` | 1 | 0 |
| `c590-r371-placement-heap-buffer-report` | 0 | 1 |
| `c590-r371-placement-stack-buffer-quiet` | 0 | 0 |
| `c590-r371-placement-stack-buffer-report` | 0 | 1 |
| `c590-r371-placement-static-buffer-quiet` | 0 | 0 |
| `c590-r371-placement-static-buffer-report` | 0 | 1 |

* **旧侧恰好红在 4 个半边上**（3 个报告半边 + 堆缓冲那格的安静半边），新侧 6 个半边
  全绿 ⇒ 用例精确钉住了新能力，不是「本来就会过」。
* 每个安静半边都是报告半边的**同形状孪生**：同一段代码，只把**决定判定的事实**换掉
  ——要么对象改由分配器构造（栈缓冲格、静态缓冲格），要么释放形式对上缓冲的分配器
  （堆缓冲格）。

## 五、模块套件（两侧）

两侧跑**同一个** runner（把 `checkers.juliet` 包与两个整族扫描语料的语料跑批类排除
掉——它们不是单元测试，而且在这台机器上会把 JVM 拖到被外部终止）。

新侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2590 | 3 | 2584 | 0 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧：

| 模块 | 找到 | 跳过 | 成功 | 失败 |
| --- | --- | --- | --- | --- |
| fathom-dfa | 2590 | 3 | 2579 | 5 |
| fathom-main | 105 | 0 | 105 | 0 |

旧侧恰好红在本轮新格上，其余逐条相同。

## 六、语料 A/B（真实 runner、逐桶）

旧侧 = HEAD（`3055da0`）的**引擎**与**前端**（本轮改了 IR，旧侧必须把前端也换回
HEAD，否则量的是一个没人跑过的混合体），新侧带本轮改动；两侧跑**同一个 runner**、
**同一组家族**、**同样的采样**。

会动的家族只有挂了 `free` 注册表的那些：CWE-590（本轮的靶子，**全桶**）、CWE-761、
CWE-762；CWE-401（leak）与 CWE-415（double free）跑的是**另一个检查器**，作为
**对照组**，它们不该动。

```
  CWE-590                        2680 buckets  SAME  2407 CHANGED  273   TP +434  FP 0  FN −434  TN 0
  CWE-761                          45 buckets  SAME    45 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-762                          97 buckets  SAME    97 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-401                          23 buckets  SAME    23 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  CWE-415                          15 buckets  SAME    15 CHANGED    0   TP 0  FP 0  FN 0  TN 0
  total                          2860 buckets  SAME  2587 CHANGED  273   TP +434  FP 0  FN −434  TN 0
  CWE-590 by shape:
    alloca           800 buckets  SAME   800 CHANGED    0   TP 0  FP 0  FN 0  TN 0
    declare          800 buckets  SAME   800 CHANGED    0   TP 0  FP 0  FN 0  TN 0
    placement_new    280 buckets  SAME     7 CHANGED  273   TP +434  FP 0  FN −434  TN 0
    static           800 buckets  SAME   800 CHANGED    0   TP 0  FP 0  FN 0  TN 0
```

| **CWE-590** | all buckets | 2680 | 2407 | 273 | +434 | 0 | −434 | 0 |
| **CWE-761** | stride 13 | 45 | 45 | 0 | 0 | 0 | 0 | 0 |
| **CWE-762** | stride 37 | 97 | 97 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 74 | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 65 | 15 | 15 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **2860** | **2587** | **273** | +434 | 0 | −434 | 0 |

**CWE-590 按形状**（本轮的机制级数字）：

| 形状 | 桶数 | SAME | CHANGED | ΔTP | ΔFP | ΔFN | ΔTN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alloca | 800 | 800 | 0 | 0 | 0 | 0 | 0 |
| declare | 800 | 800 | 0 | 0 | 0 | 0 | 0 |
| placement_new | 280 | 7 | 273 | +434 | 0 | −434 | 0 |
| static | 800 | 800 | 0 | 0 | 0 | 0 | 0 |

**CWE-590 按形状的沉默数**（哪一族还沉默）：

| 形状 | 桶数 | 旧侧静默 | 新侧静默 | 变化的桶 | 旧侧误报桶 | 新侧误报桶 |
| --- | --- | --- | --- | --- | --- | --- |
| alloca | 800 | 20 | 20 | 0 | 0 | 0 |
| declare | 800 | 83 | 83 | 0 | 0 | 0 |
| placement_new | 280 | 280 | 7 | 273 | 0 | 0 |
| static | 800 | 83 | 83 | 0 | 0 | 0 |

## 七、闸门

```
suite: tests=1130 failures=0 errors=0 skipped=0
  cases                    1096
  as-expected              1063
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 八、遗留

1. **CWE-590 还剩 193 个静默桶**，按 Juliet 的变体分成**三种机制**：
   * **控制流**（流 12，**67** 桶：`alloca` 20 + `declare` 20 + `static` 20 +
     `placement_new` 7）：事实的**定义**在一个分支里，释放在分支外面 ⇒
     **合并点要继承这个自由度**（与另一条线上的 CWE-416「merge 继承自由度」是同一件事）；
     其中 `alloca` 那 20 个是既有的形状，与本轮无关；
   * **跨函数**（流 41 / 44 / 51 / 52 / 53 / 54 / 65，**98** 桶）：释放发生在**被调方**
     ⇒ 事实要**过调用边**传过去；
   * **虚方法**（流 81 / 82，**28** 桶）：经引用 / 指针传给虚方法。
2. **clang 前端仍然读不到放置实参**：它的 sidecar 把放置实参当成一个普通「构造
   参数」，本轮没有动它（那一侧在本机没有 libclang，改了也验不了）。⇒ 那一侧的
   placement new 仍然被当成普通分配，**只会少报，不会误报**。
3. **文件作用域变量的地址**（`&globalVar`）仍读不出存储期——R369 的表只覆盖**块作用域**
   变量。
4. **形参的地址**（`&param`）仍读不出：形参不是函数自己声明的变量，它的存储期属于
   调用方。
5. `fathom-style` 模块里另有一份 `FreeNonHeapChecker`，本轮没有同步。
