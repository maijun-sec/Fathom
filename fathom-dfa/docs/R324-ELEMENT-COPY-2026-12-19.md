# R324 同函数内的逐元素拷贝循环：污点走在元素上

## 1. 这一轮改了什么

R323 结束时能力矩阵上没有债务。本轮问的是一个**拷贝**的问题：

```c
char buf[64];
if (fgets(buf, 64, stdin) == 0) { return; }
char copy[64];
int n = 0;
while (n < 63 && buf[n] != 0) { copy[n] = buf[n]; n = n + 1; }
copy[n] = 0;
system(copy);
```

拷贝是**逐元素**做的，于是污点坐在 `copy` 的**某一个元素**上，而 `copy` 作为一个
值是干净的 —— 这正是引擎把元素污点记在元素上的理由（其它元素是干净的，不能被
一起拖进发现）。

| 形状 | 改前 | 改后 |
|---|---|---|
| 同函数内逐元素拷贝 → sink（真阳性） | **0（漏）** | 1 |
| 常量下标的逐元素拷贝 → sink（真阳性） | **0（漏）** | 1 |
| 拷贝在**被调方**、sink 也在被调方（真阳性） | 1 | 1（**仍只报一次**） |
| 拷贝在**被调方**、调用方给的是干净数据（正确程序） | 0 | 0 |
| 原位消毒循环后进 sink（正确程序） | 1（误报） | 1（误报，**记为债务**） |
| 拷贝链再深一跳（三单元） | 0（漏） | 0（漏，**记为债务**） |

改动全在分析侧，**IR 未动**（`IR_VERSION` 仍是 `r321`）：

1. `TaintChecker` 的**同函数 sink 扫描**多问一句「这个实参指向的对象里有没有
   脏元素」；
2. `TaintChecker` 的 **`Store` 分支**补上 R290 已经写给 `ArrayStore` 分支的
   那条规则：「值来自形参 ⇒ 这不是本函数建立的污点」。

顺带**还掉一笔旧债**：套件里那条 `c78-taint-switch-report`（见第 4 节）。

---

## 2. 缺口一：同函数内的逐元素拷贝（真阳性漏报）

### 2.1 形状

拷贝循环降级成：

```
gep_1 = gep buf_0, n_0
load_1 = *(gep_1)
gep_2 = gep copy_0, n_0
*(gep_2) = load_1
Call :: system_0(copy_0)
```

`sink` 的实参是 `copy_0`（类型 `char[64]`）。污点在**元素**上：`copy` 的第 n 个
单元脏。作为一个**值**，`copy` 是干净的。

### 2.2 为什么模型看不见

`TaintChecker.checkFunction` 的同函数 sink 扫描，对每个实参只问一件事：

```java
if (arg instanceof TacOperand.TacVar av && tainted.contains(av.toString())) {
```

也就是「这个**变量**在不在污点集合里」。元素污点坐在**另一张表**上
（`taintedElementByBase`，根 = 对象的 SSA 名，键 = 下标路径），所以扫描看不见它。

跨函数那一侧看得见，因为它走的是**路径**（`taintedPathsOfArgument` →
`addElementPathsOf`）：调用方知道「污点在 `*param`」或者「在 param 指向的象的
第 i 个单元」，被调方的摘要说的是同一件事，两边对上。

### 2.3 修法：同函数扫描也问元素

新增 `TaintChecker.argumentCarriesElementTaint`，**复用跨函数侧同一个读者**
（`addElementPathsOf` + `elementTaintByFunction` + `elementProducerByFunction`），
这样两侧对「哪个单元脏」不可能有分歧。实参本身是某个更大对象的一个单元时，
只算它**下面**的单元 —— 读者本来就把这两者分开。

命中时 `taintedArgName` 取该实参名，发现落在**拥有这条污点的函数**上（本例是
`top`），规则 id 与消息与整值路径完全一致。

---

## 3. 缺口二：跨文件时同一条缺陷被报两次

### 3.1 形状

```c
/* a.c */
void top(void) {
  char buf[64];
  if (fgets(buf, 64, stdin) == 0) { return; }
  mid(buf);
}
/* b.c */
void mid(char *in) {
  char buf[64];
  int n = 0;
  while (n < 63 && in[n] != 0) { buf[n] = in[n]; n = n + 1; }
  buf[n] = 0;
  system(buf);
}
```

`mid` 的形参 `in` 被引擎**自动加污**（R91 规则：「调用方可能递过来脏东西」）。
拷贝循环把 `in` 的元素搬进 `buf` 的元素，于是 `buf` 的元素脏。改前的引擎报
**两条**：

* `mid: Tainted value flows into system`（同函数扫描）；
* `top: Tainted value flows into system via mid`（跨函数机制）。

同一条缺陷报两次。

### 3.2 根因：同一条语句有两种降级，规则只写在一种上

R290 已经把这条规则写进了**元素污点表**的 `ArrayStore` 分支：

```java
// A value that comes from a formal parameter is not a taint this
// function established.  The parameter is auto-tainted (R91) as a
// blanket "the caller may have passed something dirty" ...
boolean fromParameter = as.value() instanceof TacOperand.TacVar avs3
        && derivesFromParameter(avs3, fn, elementProducerByName);
if (!fromParameter && (valueFieldsDirty || valueWhole)) { ... }
```

而**同一条 C 语句**还有另一种降级：

| C 语句 | TAC |
|---|---|
| `char *args[] = {a, b, c};`（初始化列表） | `TacInstruction.ArrayStore` |
| `args[2] = c;`（语句） | `GetElementPtr` + `TacInstruction.Store` |

**拷贝循环走的是后者**，而 `Store` 分支没有这条规则 ⇒ `mid` 的元素污点被记下来了
⇒ 被调方把调用方的缺陷又报了一遍。

### 3.3 修法：把同一条规则补到另一种降级上

`Store` 分支补上与 `ArrayStore` 分支**逐字对应**的判断（`derivesFromParameter`），
容器 `push_back` 那条路径（`applyContainerAppend`）同样补上。

补上之后：

* `mid` 的元素污点**不再被记录**（值来自形参 ⇒ 不是 `mid` 建立的污点）；
* `mid` 的同函数扫描因此不再命中；
* 发现仍然落在 `top` 上 —— 跨函数机制那一侧本来就能报（它走的是
  **结构**追踪 `traceElementStoresToParam`，与元素污点表无关）。

「同函数扫描看得见元素污点」与「元素污点表不记来自形参的值」这两件事合起来，
才让「同函数内报」与「跨函数时归调用方报」这两条路径不再撞车。

---

## 4. 还掉的一笔旧债：`c78-taint-switch-report`

套件里那条用例一直钉成 `KNOWN_GAP`，注释写的是「分支写进局部变量的污点过不了
分支之后的 sink」：

```c
void f(int k) { char buf[64]; char cmd[64];
  switch (k) { case 1: read(0, buf, 64); cmd[0] = buf[0]; break;
           default: cmd[0] = 'x'; break; }
  system(cmd); }
```

本轮它**报出来了**，而且注释的诊断是错的：让它沉默的不是**分支**，是**元素** ——
`cmd[0] = buf[0]` 是逐元素拷贝，污点坐在 `cmd` 的第 0 个单元上，而本轮之前
同函数 sink 扫描看不见元素污点。

⇒ 用例从 `KNOWN_GAP` 改成 `AS_EXPECTED`（期望 1 条），**分支**这个问题另立一条
用例钉住（见第 7 节）。

---

## 5. 债务一：原位消毒循环（误报）

```c
char buf[64];
if (fgets(buf, 64, stdin) == 0) { return; }
int n = 0;
while (n < 63 && buf[n] != 0) { buf[n] = 'x'; n = n + 1; }
system(buf);
```

程序是**对的**：串在 NUL 之前的每一个字节都被换成了 `'x'`。引擎仍然报，因为
`fgets` 把 `buf` **整体**加污了，而**整体加污没有元素粒度**：循环把每个单元
覆盖成常量，引擎看不见「这个单元已经不脏了」。

这不是污点传播的问题，是**粒度**的问题：要把这条误报消掉，引擎得能说
「循环覆盖了 sink 能读到的每一个单元」，那是循环覆盖分析，本轮做不了。

⇒ 记为债务：`c78-r324-sink-buffer-quiet`（`KNOWN_FALSE_POSITIVE`，期望 1 条，
实际 1 条）。

## 6. 债务二：拷贝链再深一跳（漏报）

```c
/* a.c */  top: fgets(buf) → mid(buf)
/* b.c */  mid: 拷贝循环 → low(buf)
/* c.c */  low: system(in)
```

`top` 的污点是关于**整个对象**的事实（`buf` 整体脏），`mid` 的摘要说的是
「你那个对象的**第 i 个单元**到了 sink」，两边的**地方**对不上。

`ParamPath.reaches` 里「整体 ⇒ 解引用」是规则，「整体 ⇒ 单元」**不能**是规则：
整体加污还有第二个来源 —— 别名规则（`arr[2]` 脏 ⇒ `arr` 整体脏），那时其余单元
是干净的 ⇒ 「整体 ⇒ 单元」会造出误报。要让这两边对上，得把「元素下标」变成
调用方也能命名的**未解析下标**，那是共享路径模型的改动，本轮不做。

⇒ 记为债务：`c78-r324-three-units-report`（`KNOWN_GAP`，期望 0 条，实际 0 条）。

---

## 7. 下一轮的靶子：污点过不了 `Phi`

第 4 节那条用例的「分支」问题另立了一条用例钉住：

```c
void f(int k) { char buf[64]; char *cmd;
  switch (k) { case 1: read(0, buf, 64); cmd = buf; break;
           default: cmd = "x"; break; }
  system(cmd); }
```

它仍然沉默，而 TAC 说清了原因：

```
cmd_1 = buf_0                     （arm 里）
cmd_2 = phi(cmd_0@entry, cmd_1@if_then_1)
Call :: system_0(cmd_2)
```

`sink` 读的是**合并值** `cmd_2` —— TAC 的 `Phi`。引擎的污点传播是**按 SSA 名**
做的，`cmd_1` 脏了不等于 `cmd_2` 脏：**污点过不了 `Phi`**。

对照：同一个赋值如果不带条件（`cmd_1 = buf_0` 直接进 sink），引擎**能**报 ——
所以缺口不是「分支」，是**合并**。

⇒ 这条用例以 `KNOWN_GAP` 入库（`c78-taint-switch-pointer`），是下一轮的第一个
靶子：`TacInstruction.Phi` 的 incoming 里只要有一个脏，phi 的结果就脏。

另外两个靶子：

1. **「整体 ⇒ 单元」不能成为规则，但「未解析下标」可以** —— 把跨调用时元素下标
   变成未解析形态（`i:?`），债务二就有路可走。
2. **整体加污的元素粒度** —— 债务一要靠它；元素污点表已经是记录「哪个单元脏」
   的地方，源写入整个缓冲区时可以记成「未解析下标的单元」。

再往后：CWE-121/122（缓冲区溢出）、190/191（整数溢出）、23/36（路径穿越）、
457/761/787/788（未初始化 / 越界 / 缓冲区溢出）、资源泄漏、并发、MISRA。

---

## 8. 测量

### 8.1 自写用例（两侧对照）

10 条候选（`tmp/r324/probe/Candidates324.java`、`Candidates324b.java`、
`Candidates324c.java`、`Candidates324d.java`），旧侧 = HEAD `8ea5503` 的引擎，
新侧 = 工作树。

| 用例 | 旧侧 | 新侧 |
|---|---|---|
| `cand78-copy-loop-one-file` | **0（漏）** | 1 |
| `cand78-copy-const-index` | **0（漏）** | 1 |
| `cand78-copy-whole-one-file` | 1 | 1 |
| `cand78-sanitize-fresh-array` | 0 | 0 |
| `cand78-sanitize-in-place` | 1（误报） | 1（误报） |
| `cand78-copy-loop-two-files` | 1 | 1（**没有重复**） |
| `cand78-copy-loop-clean-caller` | 0 | 0 |
| `cand78-copy-loop-three-files` | 0 | 0（债务） |
| `cand78-copy-loop-sink-in-caller` | 1 | 1 |
| `cand78-copy-loop-whole-value` | 1 | 1 |
| `cand78-switch-element` | **0（漏）** | 1 |
| `cand78-switch-pointer` | 0 | 0（`Phi` 缺口） |
| `cand78-single-assign-pointer` | 1 | 1 |
| `cand78-if-assign-pointer` | 0 | 0（`Phi` 缺口） |

### 8.2 能力矩阵（第十一版，5 格 / 10 例）

矩阵探针 A/B：**SAME 274 / CHANGED 2 / NEW_ONLY 0 / MISSING 0**，两处变化全是
靶子（`c78-r324-copy-loop-report` 0→1、`c78-r324-copy-const-report` 0→1）。
其余 274 例逐例相同。

矩阵规模：133 → **138 格**（266 → 276 例）。债务集合由空变为 2 条。

### 8.3 模块套件与语料抽样

**模块套件（`fathom-dfa`，同一批测试类，两侧只差引擎）：**

| 侧 | 找到 | 跳过 | 成功 | 失败 |
|---|---|---|---|---|
| 新侧（工作树） | 2216 | 3 | **2210** | **0** |
| 旧侧（HEAD `8ea5503`） | 2216 | 3 | 2206 | 4 |

旧侧那 4 处失败**全是本轮的新能力**：`c78-r324-copy-loop-report`、
`c78-r324-copy-const-report`、矩阵里的 `theEleventhEditionCellsAreGreen`，以及
被还掉的那笔债 `c78-taint-switch-report`。除此之外两侧逐例相同。

**语料抽样（20 个文件 / 9 个家族，CWE-78 是会动的家族）：**

| 抽样 | 旧侧 | 新侧 | 增 | 减 |
|---|---|---|---|---|
| CWE-78 × 8（会动）+ 8 个对照家族 × 12 | 469 | **469** | **0** | **0** |
| CWE-476 × 8（会动）+ 8 个对照家族 × 12 | 373 | **373** | **0** | **0** |

两次抽样都是**零位移**：新引擎在这 40 个文件上没有多报一条，也没有少报一条。

> 口径声明：按约定**没有跑全量语料**，只跑了这两次 ≤20 文件的抽样；因此上面的
> 数字与前几轮的全量口径**不可比**。

### 8.4 全仓编译

全仓 10 个模块 `mvn -o test-compile`：**BUILD SUCCESS**（exit 0）。

`IR_VERSION` 未变（仍是 `r321`）—— 本轮没有动 TAC。
