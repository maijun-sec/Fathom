# R358：穿过别名的写，要到达**被指向对象的成员**

## 缺口

R282 留下了一笔欠账：`c78-r282-struct-reference-write-gap` —— 「穿过引用的写」到不了
**成员**。

```cpp
struct S { char *f; };
void f(void) {
  char buf[64];
  struct S s;
  struct S &r = s;        // 引用绑定到 s
  read(0, buf, 64);       // buf 变脏
  r.f = buf;              // 穿过引用写成员
  system(s.f);            // sink 读的是 s.f
}
```

探针实测（**修复前**）：直接写 `s.f = buf` 报 **1** 条；穿过引用写报 **0** 条 ⇒ 漏报。

## TAC 形状

**两种写法降成不同的形状**，这是本轮的关键：

```
/* 引用 */
r_0 = &s
load_0 = *(r_0)                     // 穿过引用读出整个结构体
r_1 = insertvalue load_0, buf_0, 0  // 写成员 0
field_0 = extractvalue s_0, 0       // sink 读的是 s_0 的成员 0
//   ★ 没有写回 —— 写只活在新值 r_1 里，s_0 在 IR 里没变

/* 指针 */
sp_0 = &s
load_0 = *(sp_0)
field_assign_f_0 = insertvalue load_0, buf_0, 0
*(sp_0) = field_assign_f_0          // ★ 写回了，但回来的只有「字段」
field_0 = extractvalue s_0, 0
```

（指针写法在 **R357** 之后其实已经会报了 —— R357 的 store 规则把整个对象标脏了。
R358 把它细化成**字段级**：只有被写的那个成员变脏 ⇒ 同一对象的**另一个**成员保持干净。）

## 根因

两条规则，缺一不可：

1. **穿过引用的写根本没有写回** ⇒ 规则必须自己**顺着别名**走到对象。
2. **写回去的是聚合值**，它带的是**字段**的污点 ⇒ 污点必须落到**字段**上，而不是
   把整个对象拖进来（那会把没写过的成员也拖进来 ⇒ 误报）。

## 改法

### 引擎（`TaintChecker`，污点不动点内）

**规则一（`insertvalue` 穿过别名）**：`insertvalue` 的**聚合体**是一次「穿过地址的
load」（`load_0 = *(r_0)`）⇒ 用共享读取器把那个地址解析回**被指向的对象**
（`AddressOfResolver.designatedVariableFollowingAssigns` + `producerMap`）⇒ 被写的
那个**字段序号**记到那个对象的字段表上。

**规则二（聚合值穿过别名写回）**：`store` 的值是一个**带字段表的聚合** ⇒ 它的字段
污点合并到被指向对象的字段表上。

**共用写入器** `mergeFieldsInto`：

* 写进的是对象的**存储** ⇒ 落在 **Alloca 产出的那一版**上。后面那些版本是**从存储
  派生出来的值**（`s_1 = insertvalue s_0, ...`），写在那里会跟计算它们的规则打架。
* 文件作用域对象跳过（另一个名字空间，交给全局表）。

### 测试

* 探针 7 个形状（引用 / 指针 / 直接写 / 另一个对象 / 另一个成员）。
* 矩阵新增 3 格（`MATRIX_CELLS` 253 → **256**）：

| 格 | 形状 | 安静孪生 |
| --- | --- | --- |
| `c78-r358-member-through-reference` | 别名是**引用** | 别名绑到**另一个对象** |
| `c78-r358-member-through-pointer` | 别名是**指针** | 别名指向**另一个对象** |
| `c78-r358-member-other-field` | 写**一个**成员 | sink 读**另一个**成员 |

* `c78-r282-struct-reference-write-gap` 从 `R282ReferenceMiniCases` 移出（欠账已付）。

## 测量

### 探针（7 个形状）

| 形状 | 旧侧（HEAD=R357） | 新侧 |
| --- | --- | --- |
| `r358_member_through_reference` | **0** | **1** |
| `r358_other_field_clean`（sink 读**另一个**成员） | **1** | **0** |
| `r358_member_direct`（对照组：直接写） | 1 | 1 |
| `r358_member_through_pointer` | 1 | 1 |
| `r358_member_through_reference_other` | 0 | 0 |
| `r358_other_field_dirty` | 1 | 1 |
| `r358_ref_other_field_clean` | 0 | 0 |

⇒ **SAME 5 / CHANGED 2**：一条是**新能力**（穿过引用的写到达成员），一条是**误报
消除**（写一个成员不再拖进整个对象），其余逐条不变 ⇒ **没有回退**。

### 矩阵（`MATRIX_CELLS` 253 → **256**）

矩阵 A/B（两侧共用同一棵测试树，旧侧 = HEAD 的引擎 + 新侧测试树）：

```
cells: 528
SAME 526 / CHANGED 2
  c78-r358-member-through-reference-report   OLD=0   NEW=1 | f/Taint
  c78-r358-member-other-field-quiet          OLD=1   NEW=0
```

第一格是新能力，第二格是误报消除；其余 526 个半格逐位相同 ⇒ **没有回退**。

### 语料

规则在**污点检查器**里 ⇒ 只有挂了污点检查器的 6 个家族能动（CWE-78 / 134 / 36 / 23
/ 114 / 90）。

**能动的语料文件，按源码形状圈定是 0 个**（实测：6 个家族里「指针到对象 + 穿过它写
成员」和「引用到对象 + 穿过它写成员」两种形状**一个都没有**）：

| 家族 | 文件 | 指针形状 | 引用形状 |
| --- | --- | --- | --- |
| CWE-78 | 7813 | 0 | 0 |
| CWE-134 | 4929 | 0 | 0 |
| CWE-36 | 3907 | 0 | 0 |
| CWE-23 | 3907 | 0 | 0 |
| CWE-114 | 937 | 0 | 0 |
| CWE-90 | 781 | 0 | 0 |

⇒ 形状人口是**空的**，语料动不了。所以语料这一轮证明的是「**没有回退**」，新能力由
**自写用例**（矩阵格）承担。

作为对照：**别的**家族里有这个形状（CWE-121：88 个文件、CWE-122：46、CWE-123：144、
CWE-364：18），但它们**不挂污点检查器** ⇒ 原理上就动不了。

那 6 个会动的家族，各抽 **20 个文件**（按流铺开，不按文件名字典序），两侧各跑一遍：

| 家族 | 桶 | SAME | CHANGED | 新增坏侧 | 丢失坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- | --- |
| CWE-78 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-134 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-36 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-23 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-114 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-90 | 20 | **20** | 0 | 0 | 0 | 0 |
| **合计** | **120** | **120** | **0** | 0 | 0 | 0 |

> 抽样属按用户协议的常规证据；普查（全部家族、全部流）没有跑。

### 模块套件与闸门

两侧共用同一棵测试树；旧侧 = HEAD 的引擎（R357）+ 新侧测试树，新侧 = 工作树：

| 套件 | 旧侧（HEAD=R357） | 新侧 |
| --- | --- | --- |
| fathom-dfa | 2531 found / 3 skipped / 2522 successful / **3 failed** | 2531 / 3 / 2525 / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / 0 failed | 105 / 0 / 105 / 0 |

旧侧的 3 条红**正是**本轮钉住的两件事：

* `MatrixRegressionTest.theFortyFifthEditionCellsAreGreen`（新矩阵方法）；
* `MiniCaseSuiteTest.theCaseHasThePinnedVerdict` × 2 ——
  `c78-r358-member-through-reference-report`（**新能力**：旧侧 0 条）、
  `c78-r358-member-other-field-quiet`（**误报**：旧侧 1 条）。

闸门：1079 例 0 失败；基线 cases 1040 → **1045**、as-expected 1005 → **1011**、
known-gaps 28 → **27**（R282 那条欠账用例被移除）、known-false-positives 7 不变
⇒ **GATE PASSED**。

## 遗留

1. **文件作用域的引用绑定**（`c78-r282-file-scope-reference-gap`）仍未付。
2. **全局对象经别名的写**没有进全局污点表（R357 遗留）。
3. **穿过引用的写，跨函数还没有**：被调方拿到的是**引用形参**时，它写的是**调用方
   的对象**，这条边还不存在。
4. **数组元素的成员**（`arr[i].f = v`）到不了数组 —— 「整对象污点没有元素粒度」
   （R324 遗留）。
