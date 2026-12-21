# R359：闸门要看见**在被调方里**的源

## 缺口

R274 那轮留下了一笔欠账：`c78-layer-struct-member-callee-report` —— 「被调方自己
制造污点、把它装进结构体再返回」。

```c
struct box { char *text; };
static struct box mk(void) {
  struct box b; char buf[64];
  read(0, buf, 64);        // 源在被调方体内
  b.text = buf;
  return b;
}
void f(void) { struct box b; b = mk(); system(b.text); }
```

探针实测（**修复前**）：报 **0** 条 ⇒ 漏报。

## 根因：**不是**分析，是**闸门**

逐层排查的结果：

| 层 | 状态 |
| --- | --- |
| 返回摘要（`ReturnTaintCauses`） | **对**：`fieldCauses={0=FieldShape[paramCauses=[], fromElsewhere=true]}` |
| 调用点的字段污点（`taintFromReturnValue`） | 对：调用结果的字段 0 变脏 |
| 字段拷贝（`b_1 = call_0`） | 对 |
| 成员读（`field_0 = extractvalue b_1, 0`） | 对：`field_0` 变脏 |
| **闸门（`functionHasReachableSinkSource`）** | **断在这里** |

闸门问的是「源能不能到达 sink 的实参」。它的前向兜底（R383）走一条**前向链**，
链只跟 `Assign`：

```
field_0  = extractvalue b_1, 0   ← 成员读，链在这里断了
b_1      = call_0                ← 链走不到这里
call_0   = mk_0()                ← 源在被调方 mk 里
```

链断在**成员读**上 ⇒ 兜底问不到源 ⇒ 闸门判定「这个函数是隧道」⇒ **整个函数被跳过**
⇒ 发现根本没机会发生。

对照实验（只差一处）：让**调用方**也读一次源，污点路径完全相同 ⇒ 报 **1** 条。
⇒ 断点确认在闸门，不在分析。

## 改法

### 读取器：`ReverseTaintWalker.findMemberReadAggregate`

`field_0 = extractvalue box_1, 0` 读的是聚合体的一个成员 ⇒ 成员的值是**聚合体**的
值 ⇒ 链继续到聚合体。

这是**另一个形状**：赋值读取器答的是「谁给这个变量赋了值」，这个读取器答的是「这个
成员是从哪个聚合体读出来的」⇒ 两者并列放在同一处。

### 闸门：前向链接上这一跳

`TaintChecker.forwardTaintReachesSource` 的「推进」步骤：`findAssignSource` 拿不到下一
跳时，先试成员读这一跳；两跳都拿不到，才落到 R387 的兜底。

### 为什么这次放宽是**安全方向**的

闸门只决定「这个函数值不值得扫」；**报不报仍由 sink 实参的污点决定**。⇒ 放宽闸门
**不会制造发现**，只会解开一个**分析已经算出来、却被闸门挡住的**发现。与放宽污点规则
不是一回事。

## 测量

### 探针（6 个形状）

| 形状 | 旧侧（HEAD=R358） | 新侧 |
| --- | --- | --- |
| `r359_returns_dirty_member`（被调方自己读源，调用方读脏成员） | **0** | **1** |
| `r359_struct_returned_selfmade`（同一形状，换个函数名） | **0** | **1** |
| `r359_returns_clean_member`（安静孪生：被调方交回**干净**成员） | 0 | 0 |
| `r359_returns_other_member`（精度孪生：调用方读**另一个**成员） | 0 | 0 |
| `r359_returns_from_param`（对照组：污点来自调用方的实参） | 1 | 1 |
| `r359_struct_returned_caller_source`（对照组：调用方自己也读源） | 1 | 1 |

⇒ **SAME 4 / CHANGED 2**：变的两条正是本轮补上的形状，安静孪生、精度孪生与两个对照组
逐条不变 ⇒ **没有回退**。

### 矩阵（`MATRIX_CELLS` 256 → **258**）

新增 2 格：

| 格 | 形状 | 安静孪生 |
| --- | --- | --- |
| `c78-r359-struct-returned-selfmade` | 被调方自己读源，结构体带脏成员回来 | 被调方交回**干净**成员 |
| `c78-r359-struct-returned-other-member` | 调用方读**被写脏**的成员 | 调用方读**另一个**成员 |

矩阵 A/B（两侧共用同一棵测试树，旧侧 = HEAD 的引擎）：

```
cells: 532
SAME 530 / CHANGED 2
  c78-r359-struct-returned-selfmade-report        OLD=0   NEW=1 | f/Taint
  c78-r359-struct-returned-other-member-report    OLD=0   NEW=1 | f/Taint
```

变的正是两个**报告半边**；两个安静半边两侧都是 0 ⇒ **没有新误报**，其余 530 个半格
逐位相同 ⇒ **没有回退**。

* `c78-layer-struct-member-callee-report` 从 `LayeredMiniCases` 移出（欠账已付）。

### 语料 A/B（6 个挂污点检查器的家族）

这一轮改的是**闸门**，不是形状 ⇒ 语料能动的面比形状更大，所以抽样按流铺开
（每家族 20 个文件，不按文件名字典序）：

| 家族 | 桶 | SAME | CHANGED | 新增坏侧 | 丢失坏侧 | 新增好侧 |
| --- | --- | --- | --- | --- | --- | --- |
| CWE-78 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-134 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-36 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-23 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-114 | 20 | **20** | 0 | 0 | 0 | 0 |
| CWE-90 | 20 | **20** | 0 | 0 | 0 | 0 |
| **合计** | **120** | **120** | **0** | 0 | 0 | 0 |

> 抽样属按用户协议的常规证据；全量语料普查没有跑。

### 模块套件与闸门

两侧共用同一棵测试树；旧侧 = HEAD 的引擎（R358）+ 新侧测试树，新侧 = 工作树：

| 套件 | 旧侧（HEAD=R358） | 新侧 |
| --- | --- | --- |
| fathom-dfa | 2535 found / 3 skipped / 2526 successful / **3 failed** | 2535 found / 3 skipped / 2529 successful / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / **0 failed** | 105 found / 0 skipped / 105 successful / **0 failed** |

旧侧那 3 条红**正是本轮新加的东西**：矩阵回归方法（`theFortySixthEditionCellsAreGreen`）
+ 两个新报告格（`c78-r359-struct-returned-selfmade-report`、
`c78-r359-struct-returned-other-member-report`）⇒ **旧侧在新用例上红**。
两个安静半边在旧侧也是绿的 ⇒ 新加的两格**有鉴别力**（旧侧本来就不会报安静的那两格）。

闸门：1082 例 0 失败；cases 1045 → **1048**、as-expected 1011 → **1015**、known-gaps 27 → **26**、
known-false-positives 7 不变 ⇒ **GATE PASSED**。

> 少了的那条：`c78-layer-struct-member-callee-report` 从清单里移出（欠账已付，
> 它变成了矩阵里的 `c78-r359-struct-returned-selfmade`）。

## 遗留

1. **闸门问「源能不能到达」，前向链还有别的断点**：链只跟 `Assign` 与**成员读**；经
   **数组元素**（`arr[i]`）的链仍会断 ⇒ 「元素粒度」的欠账（R324）。
2. **被调方通过**引用形参**写调用方的对象的成员**（R358 遗留）：跨函数的别名写边还不
   存在。
3. **文件作用域的引用绑定**（`c78-r282-file-scope-reference-gap`）仍未付。
4. **全局对象经别名的写**没有进全局污点表（R357 遗留）。
