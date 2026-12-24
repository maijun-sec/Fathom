# R294 — 跨函数的两种「看不见」：函数指针调用、引用形参写回

> 目标：补上 CWE-762 剩下缺口里的两类 —— **调用点看不见被调方**（函数指针）
> 和 **被调方写回调用方的变量**（C++ 引用形参）。
> 这一轮只动引擎，**runner 不动**；IR 形状不变，**不升 `IR_VERSION`**。

---

## 1. 缺口定位（实测，不是推理）

R291–R293 把「调用方 → 被调方」这条链做通了：指针交给谁、谁分配、谁返回，
分配种类都能跨函数传。但还有两类调用，跨函数视图**根本走不过去**。

### 1.1 形状一：调用点看不见被调方（函数指针）

```cpp
static void badSink(char * data) { delete [] data; }
void bad() {
    char * data = (char *)calloc(100, sizeof(char));
    void (*funcPtr) (char *) = badSink;   /* 函数指针 */
    funcPtr(data);                        /* 调用点 */
}
```

探针实测的 TAC（`tmp/r294/probe/ProbeR294Ir.java`）：

```
--- function bad params=[]
    funcPtr_0 = "badSink"
    // limited: rawSig-hack: funcptr funcPtr = badSink
    call_0 = calloc_0(100, 1)
    cast_1 = (char*) call_0
    data_2 = cast_1
    call_3 = funcPtr_0(data_2)          /* 被调操作数是变量，不是函数名 */
```

被调操作数是**变量** `funcPtr_0`，`FreeNonHeapChecker.calleeName()` 只会把数字后缀
剥掉，返回 `"funcPtr"` —— 这个名字不对应任何函数，调用点于是**接不上被调方**，
被调方里的 `delete[] data_0` 拿不到调用方的 `MALLOC` 种类，整条流静默。

前端并没有把信息丢掉：`funcPtr_0 = "badSink"` 这条赋值里，**目标函数的名字就是
字符串常量本身**。

### 1.2 形状二：被调方写回调用方的变量（C++ 引用形参）

```cpp
void badSource(char * &data) {          /* 引用形参 */
    data = (char *)calloc(100, sizeof(char));
}
void bad() {
    char * data = NULL;
    badSource(data);                    /* 调用点 */
    delete [] data;                     /* 调用方释放 */
}
```

实测的 TAC：

```
--- function badSource params=[data_0] paramTypes=[char*&]
    call_0 = calloc_0(100, 1)
    cast_0 = (char*) call_0
    data_1 = cast_0                    /* 写的是形参 */
--- function bad params=[] paramTypes=[]
    cast_0 = (int*) 0
    data_1 = cast_0
    call_0 = badSource_0(data_1)
    delete[] data_1                    /* 调用方释放 */
```

C++ 的引用形参**就是调用方那个变量**（`char * &`）：被调方赋值给它，调用方的
`data` 就换了内容。所以缺的是一条边：**被调方写引用形参 → 调用方实参变量拿到
那个种类**。

关键在于**前端把引用留在了形参的类型里**（`paramTypes=[char*&]`，即
`TacType.Reference`）。前端把引用绑定降成了拷贝（赋值是普通 `Assign`），但
**类型**还留着，所以「这是不是引用形参」在 IR 里可判，不必猜。

### 1.3 这两类对应哪些 Juliet flow

| flow | 形状 | FN |
|---|---|---|
| 43 | 引用形参，同一文件 | 74 |
| 62a / 62b | 引用形参，跨文件 | 148 |
| 44 | 函数指针，同一文件 | 74 |
| 65a / 65b | 函数指针，跨文件 | 148 |

CWE-762 合计 **444** 条；CWE-590 另有同形状的 flow 44 / 65a / 65b（**138** 条）。

---

## 2. 改动

### 2.1 抽出共享的「调用目标解析」

**新增 `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/CalleeTargets.java`**

R44 给内存泄漏检查器写过同一套解析（顺着 `Assign` 链找 `funcPtr = <函数名>`），
但它是 `MemoryLeakChecker` 的私有方法。R294 把它提到共享的一处，
`MemoryLeakChecker` 改为委托（**逐字搬移，行为不变**），
`FreeNonHeapChecker` 用同一套解析。

### 2.2 `FreeNonHeapChecker` 的两条新边

**`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java`**

1. **调用点解析函数指针**：记录调用点时用
   `CalleeTargets.resolveCalleeNames(call, fn)` 取代 `calleeName(call.function())`。
   解析不出时退回原行为（剥掉 SSA 后缀的变量名），所以**风险面不扩大**。

2. **引用形参写回**：
   - `initFunction` 里识别**引用到指针**的形参
     （`TacType.Reference` 的 referent 是 `TacType.Pointer`），并记下被调方
     把哪个变量写进了它；
   - `resolveKinds()` 的同一个不动点里多走两条边：
     「被调方写进引用形参的种类」→「调用方实参变量的种类」。

   写回只加「调用方自己还不知道」的种类（`null` / `UNKNOWN` 时才加），
   与已有的形参边一致，所以**不会把调用方自己算对的种类改错**；
   而且 `reportCrossFunctionMismatches` 原本就跳过「函数自己已经知道种类」
   的释放点，所以**不会重复报**。

### 2.3 判别用例：按值形参**不**写回

引用和按值必须分得开，否则就会凭空造误报。IR 里形参类型是
`char*`（按值）还是 `char*&`（引用）**直接可判**，所以判据不靠猜。

---

## 3. 测量

### 3.1 mini-case 基准

新增 8 条（`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R294IndirectCallReferenceCases.java`）：

| 用例 | 期望 |
|---|---|
| `c762-r294-funcptr-delete-array-report` | 1 条（函数指针 → `delete[]` 打在 malloc 上） |
| `c762-r294-funcptr-free-quiet` | 0 条（配对正确） |
| `c762-r294-funcptr-new-array-delete-array-quiet` | 0 条（配对正确） |
| `c762-r294-reference-delete-array-report` | 1 条（引用写回 → `delete[]` 打在 calloc 上） |
| `c762-r294-reference-new-array-delete-array-quiet` | 0 条（配对正确） |
| `c762-r294-reference-malloc-free-quiet` | 0 条（配对正确） |
| **`c762-r294-by-value-parameter-quiet`** | **0 条 —— 判别用例**：按值形参的赋值**不**回到调用方 |
| `c762-r294-reference-two-hops-gap` | KNOWN_GAP（写回只走一跳，见第 5 节） |

套件在新侧**全绿**（快照 classpath 上跑，见 `tmp/r294/run_mini.py`）：
**459 tests，0 failures，0 errors**。

| | cases | as-expected | known-gaps | known-false-positives |
|---|---|---|---|---|
| 基线（R293） | 449 | 411 | 31 | 7 |
| R294 | **457** | **418** | **32** | **7** |

基线已按新库存更新（`fathom-dfa/scripts/r270_mini_case_baseline.txt`）。

### 3.2 模块测试

在快照 classpath 上跑 surefire 会选的那批测试类（语料 driver 不在内 ——
那是语料测量，不是单元测试）：

- **1760 tests，0 failures，0 errors，3 skipped**（246 个测试类）。

另外单跑了与本轮改动直接相关的 11 个类：**518 tests，0 failures**。

### 3.3 语料 A/B

- 隔离 classpath：**两侧共用同一份快照**，只有引擎类不同
  （`tmp/r294/build_sides.py` 会把差异列出来并核对，差异超出引擎类就中止）；
- 旧侧 = **HEAD 的引擎类**（把 `git show HEAD:<file>` 编译进快照），
  新侧 = 工作树；
- 两侧都用 **HEAD 的资源文件** —— 同一工作树里另一个会话改了
  `fathom-rules` / `fathom-style` 的资源，那些不是本轮的活，
  不该混进本轮的数；
- 一个 driver 一个 JVM，3 并行。

**等价性核对（旧侧必须复现上一轮的数字）**：旧侧在**全部 21 个 driver** 上与
R293 的新侧**逐位相同**（7 个会动的家族 + 14 个不会动的家族，全部 identical）。

---

## 4. 结果

### 4.1 会动的家族（7 个）

| 家族 | TP old → new | FP old → new | FN old → new |
|---|---|---|---|
| **CWE-762** | 3182 → **3626** (+444) | 0 → **0** | 2910 → **2466** (−444) |
| **CWE-590** | 1656 → **1794** (+138) | 0 → **0** | 2565 → **2427** (−138) |
| CWE-761 | 312 → 312 | 0 → 0 | 624 → 624 |
| CWE-401 | 2334 → 2334 | 766 → 766 | 370 → 370 |
| CWE-404 | 498 → 498 | 140 → 140 | 126 → 126 |
| CWE-416 | 126 → 126 | 0 → 0 | 394 → 394 |
| CWE-457 | 540 → 540 | 251 → 251 | 539 → 539 |

### 4.2 不会动的家族（14 个）

CWE-121、CWE-122（含 S01 / S05 两个子语料）、CWE-126、CWE-127（含 S01）、
CWE-134、CWE-190、CWE-191、CWE-23、CWE-36、CWE-773、CWE-78 ——
**逐位相同**，一个数都没动。

### 4.3 合计（21 个 driver，按 driver 合计）

| | files | TP | FP | FN |
|---|---|---|---|---|
| 旧侧 | 74013 | 46123 | 10951 | 27890 |
| 新侧 | 74013 | **46705** | **10951** | **27308** |
| 差 | 0 | **+582** | **+0** | **−582** |

> 口径说明：这里**按 driver 合计**，不按家族 slug 折叠。CWE-122 与 CWE-127
> 各有三个 driver 落在同一个家族上，按 slug 合计会只算一个、丢掉另外两个
> （约 2800 个文件）。早几轮打印的「18 家族合计」是按 slug 折叠的，
> **与这张表不可比**。

### 4.4 缺口确实是那几条 flow（CWE-762）

| flow | FN old | FN new | |
|---|---|---|---|
| 43 | 74 | **0** | 引用形参，同文件 |
| 62a / 62b | 74 / 74 | **0 / 0** | 引用形参，跨文件 |
| 44 | 74 | **0** | 函数指针，同文件 |
| 65a / 65b | 74 / 74 | **0 / 0** | 函数指针，跨文件 |
| 其余 27 个 flow | 不变 | 不变 | |

合计 −444，与家族总数一致。

CWE-590 动的是 flow 44 / 65a / 65b（各 −46，合计 −138）；这三个 flow 里剩下的
21 条是**栈地址**形状（`data = &dataBuffer`，指向栈上的局部变量），
属另一个缺口（见第 5 节）。

### 4.5 误报

**+0。** 判别用例 `c762-r294-by-value-parameter-quiet` 把「按值形参不得写回」
钉住了：若实现忽略了引用与按值的区别，这个用例会变成误报。

### 4.6 性能

762 driver（机器空闲，两侧顺序跑，预热后取第二次）：

| 侧 | 时间 |
|---|---|
| 旧侧 | 0.70 min |
| 新侧 | **0.67 min** |

**没有回退**。新增的解析只发生在调用点记录时，而每个函数的调用点数量很小；
不动点里多走的两条边与已有的边同量级。

---

## 5. 边界：还有什么没做

- **引用写回只走一跳。** 中间函数把自己的引用形参**转手**传给下一个引用形参时，
  写回不跟着走（`c762-r294-reference-two-hops-gap` 钉住了这个沉默）。
- **函数指针只认常量目标。** 目标来自运行期计算时解析不出来，退回原行为。
- **「局部变量的地址」还没有种类。** IR 里 `data = &dataBuffer` 的源是
  `TacOperand.AddressOf`，检查器不认它，所以 `data` 的种类是未知的，
  `delete` 它看不见「这是栈地址」。
- **CWE-762 还剩下的 flow**：
  - 45 / 68：静态全局变量 —— IR 里**没有全局标记**
    （`TacVar.globalVersion` 在 Fathom 的 TAC 里从未被赋值），
    同一文件里同名变量出现在多个函数也不足以区分全局 ⇒ 要改 IR，单独一轮；
  - 63 / 64：指针到数据（`badSink(&data)`，被调方 `*dataPtr`）；
  - 66：数组（`dataArray[2] = data; badSink(dataArray)`）；
  - 67：结构体（`myStruct.structFirst = data; badSink(myStruct)`）；
  - 72 / 73 / 74：vector / list / map；
  - 81–84：虚方法、构造析构（finding 落在 `action` 上，归属也缺）。

---

## 6. 下一步

- R295 候选一（**便宜**）：**「局部变量的地址 ⇒ 栈」**。
  `TacOperand.AddressOf` 已经点名了被取址的对象，判断它是不是本函数的局部变量
  就够。CWE-590 的 flow 44 / 65a / 65b 各剩 21 条是这个形状。
- R295 候选二（**贵**）：**被调方释放的是「调用方放进内存里的那个值」**
  （指针到指针 / 数组元素 / 结构体成员）—— flow 63 / 66 / 67 形状不同，
  但根子是一个：调用点的实参指向调用方自己的内存，被调方从那里读出指针再释放。
- 全局变量（45 / 68）需要给翻译器加全局标记 ⇒ 改 IR ⇒ 升 `IR_VERSION`，单独一轮。
