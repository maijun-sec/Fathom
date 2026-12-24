# R295 — 指针在容器里过一手：跨函数路径感知的分配种类

> 目标：补上「调用方没有把指针交出去，而是把**装着指针的东西**交出去」
> 这一类调用 —— 被调方从形参里读出那个指针时，要知道它是谁分配的。
> 这一轮只动引擎，**runner 不动**；IR 形状不变，**不升 `IR_VERSION`**。

---

## 1. 缺口定位（实测，不是推理）

分配种类的跨函数视图已经能看见「调用方把指针交给被调方」这条链
（R291–R294）。但有一类调用它**根本走不过去**：调用方交出去的不是一个指针，
而是一个**装着指针的容器**，被调方再从容器里把指针读出来。

三种形态，本质是同一件事 —— **被调方在形参里的某个「位置」上读出那个指针**：

| 形态 | 调用方 | 被调方 | Juliet flow |
|---|---|---|---|
| 地址 | `badSink(&data)` | `char *data = *dataPtr;` | CWE-762 的 63 / 64 |
| 数组元素 | `dataArray[2] = data; badSink(dataArray);` | `delete[] dataArray[2];` | CWE-762 的 66 |
| 结构体成员 | `myStruct.structFirst = data; badSink(myStruct);` | `delete[] myStruct.structFirst;` | CWE-762 的 67 |

CWE-762 合计 **592** 条；CWE-590 有同样的形态。

### 1.1 IR 里长什么样（探针实测）

探针：`tmp/r295/run_ir_probe.py`（打印完整 TAC + 形参类型）。

**地址形态（flow 63）** —— 调用方：

```
call_3 = badSink_0(&data)          /* 实参是地址 */
```

被调方：

```
--- function badSink params=[dataPtr_0] paramTypes=[char**]
    deref_0 = *(dataPtr_0)         /* 解引用 */
    data_0 = deref_0
    delete[] data_0
```

**数组元素形态（flow 66）** —— 调用方：

```
dataArray_0 = alloca char*[5], dataArray
gep_0 = gep dataArray_0, 2
*(gep_0) = data_2                  /* 存进第 2 个元素 */
call_3 = badSink_0(dataArray_0)
```

被调方：

```
--- function badSink params=[dataArray_0] paramTypes=[char*[0]]
    gep_0 = gep dataArray_0, 2
    load_0 = *(gep_0)              /* 读第 2 个元素 */
    data_0 = load_0
    delete[] data_0
```

**结构体成员形态（flow 67）** —— 调用方：

```
myStruct_1 = insertvalue myStruct_0, data_2, 0
call_3 = badSink_0(myStruct_1)
```

被调方：

```
--- function badSink params=[myStruct_0] paramTypes=[struct _structType{char* structFirst}]
    field_0 = extractvalue myStruct_0, 0
    delete[] field_0
```

三种形态在 IR 里是三种形状，但**说的是同一句话**：*被调方在形参的某个位置上
读出一个值*。那个「位置」就是**路径**。

### 1.2 为什么原来的视图看不见

- `CallArgRef` 只记录 **TacVar** 实参 ⇒ `&data` 这种实参**根本没进表**；
- 分配种类表是 `变量名 → 种类` 的**扁平**表 ⇒ 容器里的那个元素看不见；
- 实参的种类按**被调方**合并 ⇒ 两个调用点给不同种类时，取第一个。

---

## 2. 改动

### 2.1 路径：复用污点侧已有的词汇

路径用 `io.github.maijunsec.fathom.dfa.analyze.ParamPath`（R280 起就在，R285 补了成员步）：

- `ParamPath.DEREF`（`*`）—— 解引用；
- `ParamPath.index(i)`（`i:2`）—— 数组元素；
- `ParamPath.member(k)`（`m:0`）—— 结构体成员。

**三种步不是同一种东西**：调用方填了 `dataArray[2]`，被调方读 `dataArray[3]`
⇒ 什么也没传过去。判别用例 `c762-r295-array-other-element-quiet` 钉住这条。

### 2.2 两侧要指出同一个位置

| 侧 | 取什么 |
|---|---|
| 被调方 | 形参被读在哪个位置 —— `Load` / `GetElementPtr` / `ExtractValue` 决定 |
| 调用方 | 实参里那个位置上放着什么 —— `Store`（元素）/ `InsertValue`（成员）/ 实参本身 |

实参有两种走法：

- **按地址传**（`&x`）：传过去的是**被指的那个变量**，被调方用一次解引用读它；
- **按值传**（容器本身）：传过去的是容器，被调方读容器的哪个位置，调用方
  就得在**同一个位置**上放过指针。

### 2.3 「从指针读」和「从元素地址读」不是一回事

- 从**指针**读 ⇒ 读到的是它**指向的东西**（路径往下走一步解引用）；
- 从**元素地址**读 ⇒ 读到的是**那个元素本身**（元素是一个独立的位置）。

判据是类型：`TacType.Array` 是数组，`TacType.Pointer` 是指针。猜错就会造出误报。

### 2.4 域敏感：两个调用点是两个上下文

调用方给出的种类按**调用点**收集（一个参数位置上的一个**集合**），
不是一个合并后的答案：

- 集合里只有一个种类 ⇒ 就是它；
- 集合里有多个 ⇒ **不合并**：逐个判，只要有一个和释放方式矛盾就报出来。

所以「一个 helper 被两个调用方以不同分配器调用」时，**配错的那个会被报出来**，
配对的那个不会把它变成误报 —— 用例 `c762-r295-domain-two-callers-report` 钉住这条。

### 2.5 实现落点

**`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java`**

- `initFunction` 记录三样新事实：
  - 每个变量**从哪个形参的哪个位置**读出来（`paramReadsByFunction`）；
  - 每个变量的**每个位置上放着什么种类**（`containerKindsByFunction`）；
  - 调用点的实参**是值还是地址**（`CallArgRef.form`）。
- `resolveKinds` 的同一个不动点里多走一条边：
  「调用方在那个位置上放的种类」→「被调方形参的那个位置」。
- `reportContainerMismatches` 在被调方的释放点报出来。

**复用而不是重写**：地址的识别用已有的 `TacAddresses`（`&x` 是
`TacConst` 里装的 `AddressOf`，不是一种操作数）和已有的 cell 模型
`AddressCells`（它已经知道「这个地址指向哪个对象」）——
`AddressCells` 是 R617 写的，本来就在那里。

---

## 3. 测量

### 3.1 自写用例（这一轮的主证据）

新增 12 条（`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R295ContainerPathCases.java`），
按用户要求**自己写**，覆盖三个维度：

| 维度 | 用例 |
|---|---|
| 跨过程 | 地址 / 数组元素 / 结构体成员三条 report 形态 + 一条**跨文件** |
| 指向分析 | `&data` 解析到调用方的变量；元素必须**逐个**对上 |
| 域敏感 | 一个 helper 两个调用方：一个配错（要报）、两个都对（要安静） |

**两侧对比（同一批用例，两套引擎）**：

| 侧 | 引擎 | 结果 |
|---|---|---|
| 旧侧 | HEAD（`1957a68`） | **471 tests / 5 failures** |
| 新侧 | 工作树 | **471 tests / 0 failures** |

旧侧失败的**恰好是 5 条 report 用例**，全是「期望 1 条、得到 0 条」：

```
c762-r295-address-delete-array-report        expected 1 but got 0
c762-r295-array-element-delete-array-report  expected 1 but got 0
c762-r295-struct-member-delete-array-report  expected 1 but got 0
c762-r295-domain-two-callers-report          expected 1 but got 0
c762-r295-cross-file-address-delete-array-report  expected 1 but got 0
```

7 条 quiet 用例**两侧都安静** ⇒ 这一轮没有造出新的误报。

> 这一条是本轮的关键纪律：**新侧全绿不证明新代码起了作用** ——
> 旧侧必须在那几条用例上失败，失败的那些才钉住了新能力。

套件库存：基线（R294）457 / 418 / 32 / 7 → **R295 469 / 430 / 32 / 7**
（`fathom-dfa/scripts/r270_mini_case_baseline.txt`）。

### 3.2 语料 A/B（定向，不跑全量）

**这一轮不跑全量语料**（用户要求）。跑的是**原理上会动的家族**：

改动只在 `FreeNonHeapChecker` 里，而每个 driver 用**家族专属**的 registry
（`DefaultCheckerRegistry.freeNonHeapOnly()` / `all()` …），所以只有挂了
这个 checker 的家族会动。在 21 个 driver 里是 **762 / 590 / 761 / 773** 四个。

隔离 classpath：两侧共用同一份快照，只有引擎类不同（旧侧 = HEAD 的引擎编进
新侧快照的副本）；资源用 HEAD 的副本。

---

## 4. 结果

### 4.1 会动的家族（4 个里动了 2 个）

| 家族 | TP old → new | FP old → new | FN old → new | TN |
|---|---|---|---|---|
| **CWE-762** | 3626 → **4218** (+592) | 0 → **0** | 2466 → **1874** (−592) | 6092 → 6092 |
| **CWE-590** | 1794 → **2162** (+368) | 0 → **0** | 2427 → **2059** (−368) | 4221 → 4221 |
| CWE-761 | 312 → 312 | 0 → 0 | 624 → 624 | 936 → 936 |
| CWE-773 | 212 → 212 | 185 → 185 | 22 → 22 | 49 → 49 |

CWE-761 与 CWE-773 **逐位相同** —— 它们的 flow 形状不在本轮的机制里。

> 口径说明：这一轮**不跑全量 21 个 driver**（用户要求）。跑的是**原理上会动
> 的家族**：改动只在 `FreeNonHeapChecker` 里，而每个 driver 用**家族专属**的
> registry，所以只有挂了那个 checker 的 driver 会动 —— 在 21 个 driver 里是
> 762 / 590 / 761 / 773 四个，其余 17 个**原理上不可能动**，没有跑。
> 这个数字与前几轮的「21 driver 合计」**不可比**（家族集合不同）。

### 4.2 缺口确实是那几条 flow

| 家族 | flow | FN old | FN new | |
|---|---|---|---|---|
| CWE-762 | 63 / 64 / 66 / 67 | 各 148 | **各 0** | 四条全清零 |
| CWE-590 | 63 / 64 / 66 / 67 | 各 134 | **各 42** | 堆的部分修好，栈的部分没修 |

CWE-590 每条 flow 还剩的 42 条是**另外的形状**（逐个文件核对过）：

- `declare` —— 指针**根本没分配过**，种类是「不知道」，不是「错配」；
- `static` —— 静态变量，IR 里**没有全局标记**；
- `placement_new` —— 就地构造，落在调用方自己的缓冲区上。

三种都不属本轮的机制（见第 5 节）。

### 4.3 误报

**+0。** 两侧的 FP 都是 0，且 7 条 quiet 用例在两侧都安静。
判别用例 `c762-r295-array-other-element-quiet` 钉住「元素必须逐个对上」：
调用方填第 2 个元素、被调方读第 3 个元素时，什么都不报。

### 4.4 模块测试

在快照 classpath 上跑 surefire 会选的那批测试类（语料 driver 不在内）：
**1772 tests，0 failures，0 errors，3 skipped**（R294 是 1760，多出的 12 条
是本轮新增的用例）。

### 4.5 性能

762 driver（两侧顺序跑，各两轮，取第二轮 —— 第一轮是冷启动）：

| 侧 | 第 1 轮 | 第 2 轮（取这个） |
|---|---|---|
| 旧侧 | 4.90 min | **1.45 min** |
| 新侧 | 1.64 min | **1.26 min** |

**没有回退**（新侧还快一点）。新加的解析只发生在两处：每个函数算一次
「每个变量从哪个形参的哪个位置读出来」（函数体内的不动点），以及跨函数边
上按调用点查一次种类 —— 两者都与函数体大小同量级。

> 口径说明：**绝对值与 R294 的那一轮不可比**（R294 记的是 0.70 / 0.67 min）。
> 同一台机器上这段时间有别的会话在构建，绝对值整体抬高；这里可比的是
> **两侧在同一条件下的相对值**。

---

## 5. 边界：还有什么没做

- **CWE-590 每条 flow 还剩 42 条**：那些是**另外的形状** ——
  `declare`（指针根本没分配过）、`static`（静态变量，IR 里**没有全局标记**）、
  `placement_new`（就地构造）。不是本轮的机制。
- **CWE-762 的 45 / 68**：静态全局变量 ⇒ 要给翻译器加全局标记 ⇒ 改 IR ⇒ 单独一轮。
- **CWE-762 的 72 / 73 / 74**：vector / list / map。
- **CWE-762 的 81–84**：虚方法、构造析构（finding 落在 `action` 上，归属也缺）。
- **写回只走一跳**：中间函数把自己的容器转手传给下一个时，路径不跟着走。

---

## 6. 下一步

- **静态 / 全局变量**（CWE-762 的 45 / 68、CWE-590 的 `static` 变体）：
  要在 TAC 里给变量加全局标记 ⇒ **改 IR ⇒ 升 `IR_VERSION`**，单独一轮。
- **placement new**（CWE-590 的 `placement_new` 变体）：就地构造落在调用方
  自己的缓冲区上 ⇒ 种类是 STACK，但那个缓冲区不是形参 ⇒ 需要「地址指向谁」。
- **容器（72 / 73 / 74）**：vector / list / map 的元素路径。
