# R293 — 分配种类要能「往回传」（返回值形状）

> 目标：补上 R291 跨函数视图的**反方向** —— 被调方分配、调用方释放。
> 这一轮只动引擎，**runner 不动**。

---

## 1. 缺口定位（实测，不是推理）

R291 把「调用方 → 被调方」这条链做通了：调用方把指针交给被调方，被调方释放，
种类能传过去。但**反方向**还看不见：被调方分配了指针并**返回**给调用方，
调用方释放它时，指针的种类仍然是未知的。

Juliet CWE-762 的 flow 42 与 61 就是这个形状：

```cpp
static char * badSource(char * data) {
    data = new char;          /* 分配在被调方 */
    return data;              /* 指针往回走 */
}
void bad() {
    char * data = badSource(data);
    delete [] data;           /* 释放在调用方 —— 错配 */
}
```

R291 结束时这 74 + 148 条 FN 就是这么丢的。

### 1.1 IR 长什么样（探针实测）

`tmp/r293/probe/ProbeR293Ir.java` 把 Juliet 原文件的 TAC 完整打出来：

```
--- function badSource params=[data_0]
    alloc_0 = new char()
    data_1 = alloc_0
    return data_1
--- function bad params=[]
    cast_0 = (int*) 0
    data_1 = cast_0
    call_0 = badSource_0(data_1)
    data_2 = call_0
    delete[] data_2
```

三段信息都在 IR 里，只是分析层没串起来：

1. 被调方 `return data_1`，而 `data_1` 的种类是 `new`（标量）；
2. 调用点的**结果变量**是 `call_0`；
3. 调用方把 `call_0` 拷进 `data_2`，然后释放 `data_2`。

拷贝这一步已经有了（R291 的 `effectiveKinds` 就在做），缺的只是
「被调方返回什么」和「调用点接到什么」。

---

## 2. 改动

**`fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/FreeNonHeapChecker.java`**

R291 的 `resolveParamKinds()` 变成 `resolveKinds()`，同一个不动点里多走两条边：

| 方向 | 记什么 | 怎么传 |
|---|---|---|
| **参数**（R291） | `callArgsByFunction`：调用点的实参变量名 | 调用方实参种类 → 被调方形参种类 |
| **返回值**（R293） | `returnSourceByFunction`：函数返回的那个指针变量 | 被调方返回的指针种类 |
| **调用结果**（R293） | `callResultsByFunction`：调用点的结果变量 | 被调方返回种类 → 调用方结果变量 |

新增的两个记录点在 `initFunction` 里：

* `Return(value)` 的 `value` 是个变量 → 记下这个变量名（**只记变量**，
  种类留到 `postPass` 再解 —— 被调方自己可能也是从它的调用方那里才知道种类）；
* `Call` 的目标是变量 → 记下「被调方 + 结果变量」。

解种类时按这个顺序找（`kindOf`）：**本函数体内的种类 → 形参的种类 →
调用结果的种类 → 这个变量是从哪个变量拷来的**。最后一条是给
`p = q; return p;` 这种形状准备的。

报告点仍然落在**释放发生的地方**（调用方），因为错配在那里。

**没有动的**：IR 形状没变（`IR_VERSION` 仍是 `r291`）、runner 没动、
`effectiveKinds` 的拷贝传播规则没动。

---

## 3. 测量

### 3.1 定向探针

`tmp/r291/probe/ProbeR291.java` 跑 Juliet 原文件：

| 文件 | R291 | R293 |
|---|---|---|
| `new_delete_array_char_42.cpp` | 0 | **1**（`delete[] called on non-array new allocation` @ `bad`） |
| `new_free_char_42.cpp` | 0 | **1**（`free() called on C++ new/new[] allocation` @ `bad`） |

两个文件里 good 侧（`new[]`+`delete[]`、`malloc`+`free`、`new`+`delete`）
全部沉默。

### 3.2 mini-case 套件

新增 `R293ReturnValueAllocatorCases`（6 条）：返回值带回来的标量 `new` 被
`delete[]` 释放（报）、同一指针被 `delete` 释放（静默）、数组 `new[]` 被
`delete[]` 释放（静默）、`malloc` 带的指针被 `free` 释放（静默）、被
`delete` 释放（报）、以及穿过两个函数才回来（报）。

模块测试：**1852 tests / 0 failures / 6 skipped，BUILD SUCCESS**
（其中 mini-case 套件 451 条，6 条新用例一次全中）。

### 3.3 语料 A/B

隔离 classpath，**旧侧直接复用 R292 的新侧** —— R292 提交之后 HEAD 就是
「R291 引擎 + R292 的 runner」，那正是 `tmp/r292/cp_new`，而且已经量过了。
所以这一轮只跑新侧。

（见第 4 节的表。）

---

## 4. 结果

隔离 classpath，21 个 driver，18 个家族，两侧家族集合**完全一致**。
**旧侧 = R292 的新侧**（R292 提交后 HEAD 就是那批类），所以只跑了新侧。

| slug | TP 旧 → 新 | FP 旧 → 新 | FN 旧 → 新 | TN 旧 → 新 |
|---|---|---|---|---|
| **CWE762_Mismatched_Memory_Management_Routines** | **2960 → 3182** | **0 → 0** | **3132 → 2910** | 6092 → 6092 |
| CWE590_Free_Memory_Not_on_Heap | 1656 → 1656 | 0 → 0 | 2565 → 2565 | 4221 → 4221 |
| CWE122_Heap_Based_Buffer_Overflow | 429 → 429 | 200 → 200 | 507 → 507 | 736 → 736 |
| CWE121_Stack_Based_Buffer_Overflow | 2670 → 2670 | 1305 → 1305 | 5201 → 5201 | 6566 → 6566 |
| CWE126_Buffer_Overread | 577 → 577 | 395 → 395 | 1715 → 1715 | 1897 → 1897 |
| CWE127_Buffer_Underread | 129 → 129 | 335 → 335 | 829 → 829 | 623 → 623 |
| CWE134_Uncontrolled_Format_String | 4794 → 4794 | 0 → 0 | 126 → 126 | 4920 → 4920 |
| CWE190_Integer_Overflow | 5814 → 5814 | 2934 → 2934 | 630 → 630 | 3510 → 3510 |
| CWE191_Integer_Underflow | 4368 → 4368 | 1464 → 1464 | 354 → 354 | 3258 → 3258 |
| CWE23_Relative_Path_Traversal | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE36_Absolute_Path_Traversal | 3680 → 3680 | 0 → 0 | 220 → 220 | 3900 → 3900 |
| CWE401_Memory_Leak | 2334 → 2334 | 766 → 766 | 370 → 370 | 1938 → 1938 |
| CWE404_Improper_Resource_Shutdown | 498 → 498 | 140 → 140 | 126 → 126 | 484 → 484 |
| CWE416_Use_After_Free | 126 → 126 | 0 → 0 | 394 → 394 | 520 → 520 |
| CWE457_Use_of_Uninitialized_Variable | 540 → 540 | 251 → 251 | 539 → 539 | 828 → 828 |
| CWE761_Free_Pointer_Not_at_Start_of_Buffer | 312 → 312 | 0 → 0 | 624 → 624 | 936 → 936 |
| CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle | 212 → 212 | 185 → 185 | 22 → 22 | 49 → 49 |
| CWE78_OS_Command_Injection | 6980 → 6980 | 0 → 0 | 820 → 820 | 7800 → 7800 |
| **合计** | **41759 → 41981 (+222)** | **7975 → 7975 (+0)** | **18394 → 18172 (−222)** | **52178 → 52178 (+0)** |

### 4.1 动了哪些格子

**18 个家族里只有 CWE-762 动**，其余 17 个逐位相同 —— 引擎改动只作用在走
`freeNonHeapOnly()` 的家族上，这个作用面与预期一致。

CWE-762 内部：

```
flow       FN old   FN new    delta
42             74        0      -74   <== fixed
61a            74        0      -74   <== fixed
61b            74        0      -74   <== fixed
total         3132     2910     -222
```

**flow 42 / 61a / 61b 三个格子清零，合计 222 条**，与家族层面的减少量
逐位对上。其余 45 个 flow 一条未动。

flow 61a / 61b 是「返回值跨文件」的形状：分配在被调方（另一个翻译单元），
释放在调用方 —— 跨 TU 也一样能传回来。

**新增误报 0**：这一轮放宽的是「种类怎么传」，不是「什么算错配」，
配对矩阵一个字没动。

### 4.2 代价

跑批时间比上一轮多 20 % 左右（762 那一个 driver 从 1.1 分钟到 1.4 分钟）——
不动点里多走两条边、每次查种类还要扫一遍拷贝来源。可以接受。

---

## 5. 边界：这一轮没有做什么

* **全局变量形状没做**（flow 45 / 68：`static char * badData;`）。
  探针实测的 IR 里，全局变量就是一个普通的 `Assign`（`badData_0 = data_2`），
  TAC 里**没有任何标记**能把它和局部变量区分开 —— `TacVar.globalVersion`
  在 Fathom 的 TAC 里从来没被赋过值。所以要么在翻译器里给文件作用域的
  static 打标记（又一次 IR 改动 + `IR_VERSION` 升级），要么在分析层用
  「这个名字在几个函数里出现过」这种**靠不住**的启发式。前者是对的做法，
  但它是独立的一轮。
* **引用、函数指针、数组、结构体、容器**（flow 43 / 44 / 63–67 / 72–74）
  各自的传播机制都还没做。
* **虚方法**（flow 81–84）没做：finding 落在 `action` 上，那个名字既不是
  `bad*` 也不是 `good*`，归属问题也没解决。

---

## 6. 经验

1. **跨函数视图是双向的** —— R291 只做了「传下去」就以为做完了一件事。
   指针往回走的形状（分配在深处、释放在浅处）在真实代码里同样常见。
2. **先把 IR 打印出来再设计机制** —— 探针一打，`return data_1` /
   `call_0 = badSource_0(...)` / `data_2 = call_0` 三行就把要接的线指出来了，
   不用猜「返回值的污点该怎么传」。
3. **复用上一轮的旧侧** —— R293 的旧侧就是 R292 的新侧，语义上完全等价，
   于是省掉整整一轮跑批。这要求每一轮都把两侧的 class 树**留下来**，
   而不是跑完就删。
