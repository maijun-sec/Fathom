# R365：归属层——**行外定义的类成员（`..._82_bad::action`）要够得着桶的 canonical 名**

## 缺口

R364 遗留第 2 条：**真实 runner 口径**下 CWE-761 **流 82** 的 12 个桶仍然是漏报
（TP=0、FN>0），而自由侧的探针说引擎「全坏侧命中」
⇒ **两个口径不一致**，根因在归属层。

探针实测（`tmp/r365/flow82.txt`）：

```
FN name=action qualified=CWE761_Free_Pointer_Not_at_Start_of_Buffer__char_connect_socket_82_bad::action enclosingClass=null
FN name=bad   qualified=CWE761_Free_Pointer_Not_at_Start_of_Buffer__char_connect_socket_82::bad              enclosingClass=null
FINDING plain=action qualified=..._82_bad::action enclosingClass=null inBad=false inGood=false
```

引擎**报了**（就报在 `action` 上），但桶的名字集合里没有能接住它的名字
⇒ **没人算它** ⇒ 记成 FN。

## 根因：桶的 canonical 坏侧**够不到**那个限定名

归属是**按函数名**做的，Juliet 的流 82 把数据交给一个类，成员**行外定义**：

```c
void CWE761_..._char_connect_socket_82_bad::action(char * data)   /* 行外定义 */
{
    for (; *data != '\0'; data++) { ... }
    free(data);                       /* 缺陷在这里 */
}
```

桶的 canonical 坏侧由 `AbstractJulietTestRunner` 的「带 CWE 前缀的名字」扫描决定，
那条模式是：

```java
(CWE\d+_\w+?)_(\d+)([a-z]?)_?(\w*)\(          /* 要求 '(' 紧跟 kind */
```

行外成员是 `..._82_bad::action(` ⇒ **kind 后面跟的是 `::action` 而不是 `(`**
⇒ 扫不到 ⇒ 桶的 canonical 坏侧退回**短名 `bad`**（R266 兜底）。

而发现的两个名字都对不上：

| 名字 | 为什么对不上 |
| --- | --- |
| plain `action` | 两侧的成员**同名** ⇒ 不分侧别 |
| qualified `CWE761_..._82_bad::action` | 名字**是对的**，但桶这一侧只有短名 `bad` |

R298 早就有了 `qualifiedMatches`（`qualified.startsWith(name + "::")`），
缺的**不是机制，是桶这一侧的名字**。

### 前端这一侧不用动

`enclosingClass()` 为 `null`：前端把 `Class::method` 当成命名空间限定
（`DeclarationTranslator` 的 R151 step-2 兜底只认析构/构造两种形状）。
但**限定名里已经带着类名** ⇒ 归属层只要读限定名就够了
⇒ **本轮不改 IR**，只改归属层。

## 改法（1 个文件，测试层）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/AbstractJulietTestRunner.java`

1. **新增第二条模式**（不是改已有的那条 —— 改它会把副作用带进既有形状）：

   ```java
   private static final Pattern CWE_PREFIXED_MEMBER =
           Pattern.compile("(CWE\\d+_\\w+?)_(\\d+)([a-z]?)_?(\\w*)::\\w+\\(");
   ```

2. **新增共享读取器** `prefixedNames(String src)`：两个形状（普通声明 / 限定成员定义）
   都在这里读；`runOne` 与 `runFamily` 的桶标志与逐文件扫描**都改用它**
   ⇒ **一个形状一个读取器**（AGENTS.md 硬约束）。

3. **只认带侧别的 kind**：`bad` / `good*` 才算数。

   原因是构造函数的行外定义（`Class::Class(...)`）的 kind 是**空的**：
   它说不清自己属于哪一侧。而 `bucketHasPrefixedName` 一旦被它点亮，
   **短名兜底就关掉** ⇒ 桶可能一个 canonical 名都不剩。

## 安全性（先查后改）

全语料扫描 **101231 个文件**（`tmp/r365/r365_blast.txt`、`tmp/r365/r365_filter_impact.txt`）：

* 成员模式命中 **60 个家族 / 2481 个桶**；
* 新增名字的 kind 分布：**(空) 180256**、`bad` 2370、`goodG2B` 2254、`goodB2G` 924
  ⇒ **绝大多数命中是空 kind**（构造函数），必须过滤；
* 加了 kind 过滤之后，「唯一前缀名只来自空 kind」的桶只剩 **16 个家族 / 59 个文件**，
  而这 59 个文件**全是 `main.cpp` / `main_linux.cpp`**（runner 本来就跳过）
  ⇒ **过滤在语料上零影响**。

## 新增测试

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R365MemberAttributionTest.java`

端到端地跑**真实 runner**（`runFamily`）在一个三文件桶上：
坏类与好类各一个**行外成员定义**（`..._bad::action` / `..._goodG2B::action`）
+ 一个入口文件（`baseObject->action(data)`）。

* 报告格：缺陷在**坏侧**成员上（指针走缓冲区 ⇒ 释放点不在块首，CWE-761 的形状）
  ⇒ 必须记成**真阳性**；
* 孪生格：同一份代码，缺陷在**好侧**成员上 ⇒ 必须记成**误报**，坏侧不得记成真阳性。

⚠ 这个测试**只用 HEAD 已有的 API**（`runFamily`），所以旧侧也能编译 ⇒ 旧侧必红
（这正是鉴别力）；若它调用本轮新加的 API，旧侧会**编译失败**，两侧都跑不起来。

## 测量

### 归属单测（两侧）

| 侧 | 结果 |
| --- | --- |
| 旧侧（HEAD 的 runner） | 2 found / **0 successful / 2 failed** —— 桶的判定是 `[0, 0, 0, 3, 3]`（TP=0、FP=0、FN=3） |
| 新侧 | 2 found / **2 successful / 0 failed** |

⇒ 旧侧在新用例上红 ⇒ 新用例有鉴别力。

### 语料：真实 runner 逐桶判定（两侧，桶集一致）

用**真实 runner**（`runFamily`，与语料 driver 调的是同一个）跑，每桶打印
`{parseFail, tp, fp, fn, tn}`。

> 口径说明：桶内**共享一个 reporter**，而 `countFile` 对**桶内每个文件**各算一次
> ⇒ 「坏侧命中」让桶内每个文件都记一次 TP，「好侧命中」让桶内每个文件都记一次 FP。
> 判读时按**桶**读，不要按文件读。

| 家族 | 取样 | 桶 | SAME | CHANGED | TP Δ | FP Δ | FN Δ | TN Δ |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **CWE-761** | 全家族 | 576 | 564 | **12** | **+36** | 0 | **−36** | 0 |
| **CWE-590** | 全家族 | 2680 | 2634 | **46** | **+138** | 0 | **−138** | 0 |
| **CWE-762** | 全家族 | 3564 | 3490 | **74** | **+296** | **+296** | **−296** | **−296** |
| CWE-78 | stride 13 | 370 | 370 | 0 | 0 | 0 | 0 | 0 |
| CWE-190 | stride 13 | 305 | 302 | **3** | 0 | **+12** | 0 | **−12** |
| CWE-191 | stride 13 | 228 | 225 | **3** | **+4** | **+12** | **−4** | **−12** |
| CWE-134 | stride 13 | 222 | 222 | 0 | 0 | 0 | 0 | 0 |
| CWE-36 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-23 | stride 13 | 185 | 185 | 0 | 0 | 0 | 0 | 0 |
| CWE-114 | stride 13 | 45 | 45 | 0 | 0 | 0 | 0 | 0 |
| CWE-90 | stride 13 | 37 | 37 | 0 | 0 | 0 | 0 | 0 |
| CWE-121 | stride 13 | 381 | 381 | 0 | 0 | 0 | 0 | 0 |
| CWE-122 | stride 13 | 456 | 453 | **3** | **+10** | **+10** | **−10** | **−10** |
| CWE-126 | stride 13 | 112 | 112 | 0 | 0 | 0 | 0 | 0 |
| CWE-127 | stride 13 | 158 | 158 | 0 | 0 | 0 | 0 | 0 |
| CWE-124 | stride 13 | 158 | 158 | 0 | 0 | 0 | 0 | 0 |
| CWE-401 | stride 13 | 128 | 128 | 0 | 0 | 0 | 0 | 0 |
| CWE-415 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-404 | stride 13 | 30 | 30 | 0 | 0 | 0 | 0 | 0 |
| CWE-690 | stride 13 | 74 | 74 | 0 | 0 | 0 | 0 | 0 |
| CWE-416 | stride 13 | 36 | 36 | 0 | 0 | 0 | 0 | 0 |
| CWE-789 | stride 13 | 74 | 73 | **1** | **+4** | **+4** | **−4** | **−4** |
| CWE-369 | stride 13 | 67 | 66 | **1** | 0 | **+4** | 0 | **−4** |
| CWE-843 | stride 13 | 7 | 7 | 0 | 0 | 0 | 0 | 0 |
| **合计** | — | **10152** | **10009** | **143** | **+488** | **+338** | **−488** | **−338** |

**143 个变化的桶全部落在 flow 82**（`data passed in a parameter to a virtual method
called via a pointer`）—— 这就是本轮改动的边界，一处不多。

### 模块套件与闸门

| 套件 | 旧侧 | 新侧 |
| --- | --- | --- |
| fathom-dfa | 2550 found / 3 skipped / 2544 successful / **0 failed** | 2550 found / 3 skipped / 2544 successful / **0 failed** |
| fathom-main | 105 found / 0 skipped / 105 successful / **0 failed** | 105 found / 0 skipped / 105 successful / **0 failed** |

⚠ R365 的归属测试在 `checkers.juliet` 包里，模块套件排除了该包
（`--exclude-classname=.*checkers\.juliet\..*`）⇒ 它不在套件里，单独跑：
新侧 2 found / 2 successful，旧侧 2 found / **2 failed**。

闸门：`suite: tests=1094 failures=0 errors=0 skipped=0
  cases                    1060
  as-expected              1027
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved`

基线未动 —— 与 R364 逐位相同。

## 取舍：归属修好后，引擎在好侧成员上的**既有误报**显性化了

CWE-762 全家族：TP +296 **但 FP 也 +296**。照实数出来，**不藏**（R292 先例）。

### 机理（`tmp/r365/cwe762_82.txt`、`tmp/r365/cwe762_goodG2B.txt`）

流 82 的家族长这样（`.h` 里三个类共用一个成员名 `action`）：

```c
class ..._82_base  { public: virtual void action(int * data) = 0; };
class ..._82_bad   : public ..._82_base { public: void action(int * data); };
class ..._82_goodG2B: public ..._82_base { public: void action(int * data); };
```

* `bad()` 入口：`new int[100]` ⇒ `baseObject->action(data)` ⇒ 成员里 `free(data)`
  ⇒ **真缺陷**；
* `goodG2B()` 入口：`malloc(...)` ⇒ `baseObject->action(data)` ⇒ 成员里 `free(data)`
  ⇒ **正确**（`goodG2B::action` 的函数体与 `bad::action` **逐字节相同**）。

两边的成员调用都是 `baseObject->action(data)`，**接收者的静态类型是基类**，
但它在每个入口里都被 `new` 成**一个具体的派生类**（`new ..._bad` / `new ..._goodG2B`）
⇒ **这一次调用实际到达哪个覆盖体是确定的**。

而引擎没有把接收者的类钉住 ⇒ 调用按**叶子名 `action`** 落到**所有覆盖体**上
⇒ `goodG2B::action` 的形参来源里混进了 `bad()` 的 `new[]`
⇒ 在 `free(data)` 上报「分配/释放不匹配」。

### 这不是本轮引入的缺陷

引擎**一直**在报这两条（坏侧一条、好侧一条）。本轮之前，归属层够不着这两个名字
⇒ **既没算 TP，也没算 FP** ⇒ 桶记成 FN。

| CWE-762 `new_array_free_int_82` 桶 | TP | FP | FN | TN |
| --- | ---: | ---: | ---: | ---: |
| 旧侧 | 0 | 0 | **4** | 4 |
| 新侧 | **4** | **4** | 0 | 0 |

⇒ 本轮把归属修好 ⇒ 坏侧那条变 **TP**，好侧那条变 **FP**。
本轮是**纯测试层**改动，引擎的发现集合两侧逐条相同 ⇒
**每一个 FP 增量都对应一条本来就报出来、只是没人算的发现。**

### 下一个靶子

**按接收者类分派虚调用**（R347/R350/R351 遗留）：把接收者的**实际类**钉住，
让这次调用只到达那一个覆盖体 ⇒ 好侧成员的形参来源只有 `malloc`
⇒ 那 +338 误报应当归零，而本轮的 +488 真阳性留下。

本轮**没有**去核实引擎为什么没钉住（是接收者的类没算出来，还是算出来了但键对不上
覆盖体的限定名）—— 那是下一轮的事，本轮只把「误报在那里」这件事量出来。

## 遗留

1. **引擎在好侧成员上的既有误报**：CWE-762/122/789 流 82、CWE-190/191/369 流 82，
   共 **+338 FP**（照实计数，未隐藏）⇒ 下一个靶子＝按接收者类分派虚调用。
2. **CWE-590 流 81 的 88 个桶仍然是漏报**（指针种类 = 被指向对象种类，R361/R362 遗留同族；
   本轮修好的是流 **82**）。
3. **CWE-114 的 w32 流 32/34 两个桶仍然是漏报**（R363 遗留同族）。
4. **好侧成员的限定名**（`..._goodG2B::action`）现在能接住发现了，但**好侧成员本身
   正确时**引擎不该报 ⇒ 与第 1 条是同一件事。
5. 本轮**没有跑全量语料**：CWE-761/590/762 是**全家族**，
   其余 21 个家族是 **stride 13 的系统抽样**（按变体铺开，不是取前 N）。
6. 前端把限定成员定义当成命名空间限定（`enclosingClass()` 为 `null`）——
   本轮**不需要**它（限定名里已带类名），但**别的**分析要它时仍是个缺口。
