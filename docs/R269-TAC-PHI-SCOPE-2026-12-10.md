# R269：TAC 的 merge Phi 在「同一文件的第二个函数起」丢失 —— 跨函数的标签泄漏

## 0. 一句话

`TacBuilderContext` 里有两个按**块标签**索引的集合（已 seed 的块、被判为循环头的块），它们是 **context 的字段、跨函数从不清空**，而**标签计数器每个函数都从 0 重来**。于是同一个文件里第二个函数开始，`if_then_1` / `if_merge_2` 这类标签与前一个函数重名，被误判成「循环头的后继」⇒ **merge 块不建 Phi、另一条路径上的值被静默丢弃**。

这是 TAC 层面的正确性缺陷，不是某个规则的缺陷；它同时是 CWE-190 那一大批误报的根因之一。

---

## 1. 怎么发现的：从一批误报倒着查

CWE-190 有 **3123 条误报**（全语料最大的误报池）。R267 那轮的 runner 已经会打印 finding 消息，于是日志里直接写着：

```
CWE190_Integer_Overflow__char_fscanf_add_08.c ->goodG2B1,goodG2B1,goodG2B2,goodG2B2
    [Integer overflow: assignment stores risky arithmetic that may overflow into char
     | Integer overflow: arithmetic result flows into printHexCharLine | ...]
```

误报落在 Juliet 的 **`goodG2B*`** 变体上。读源码（`CWE190_Integer_Overflow__char_max_add_08.c`）：

```c
static void goodG2B1() {
    char data;
    data = ' ';
    if (staticReturnsFalse()) {          /* 恒为 0 —— 这个分支永不执行 */
        printLine("Benign, fixed string");
    } else {
        data = 2;                        /* 真正生效的赋值 */
    }
    if (staticReturnsTrue()) {
        char result = data + 1;          /* data 恒为 2，加 1 安全 */
        printHexCharLine(result);
    }
}
```

文件头注释写得很明白：*"The two function below always return the same value, so a tool should be able to identify that calls to the functions will always return a fixed value."*

⇒ 这类误报**不是靠守卫消掉的**（`goodB2G*` 才有 `if (data < CHAR_MAX)` 这样的守卫），而是靠**分支不可达**：只有把 `staticReturnsFalse()` 求成常量 0，才知道 `data = 2` 是唯一生效的赋值。

---

## 2. 量出来的东西：TAC 里 merge 处没有 Phi，而且**没有 Phi 的原因很奇怪**

同一个文件里，两个**结构完全相同**的函数，TAC 长得不一样：

```
==== CWE190_Integer_Overflow__char_max_add_08_bad ====
--- block if_merge_2  preds=[entry, if_then_1] ---
  data_3 = phi(data_1@entry, data_2@if_then_1)      ← 有 Phi
  ...

==== goodG2B1 ====
--- block if_merge_3  preds=[if_then_1, if_else_2] ---
  call_2 = staticReturnsTrue_0()                     ← 没有 Phi
  ...
--- block if_then_4 ---
  binop_0 = data_2 + 1                               ← 直接读 else 分支的局部量
```

⇒ 同一个文件、同一种形状，一个有 merge Phi、一个没有；而且**没有 Phi 的那个读的是另一条路径上的局部量**（`data_2` 只在 else 分支被定义）。

插桩（给 `TacBuilderContext` 临时加打印，编译到 TEMP，不动仓库）给出的原因是：

```
[PROBE] seedBlockDefs if_merge_3 preds=[if_then_1, if_else_2] | if_then_1->exit=4 | if_else_2->exit=3
                                          ↑ 没有任何一条 name 级的打印
```

`seedBlockDefs` 在算 incoming 之前就 return 了。它前面只有一个早退点：

```java
for (String p : preds) {
    if (loopHeaderLabels.contains(p)) {      // ← 这里
        seededBlockLabels.add(block.label());
        return;                              // 直接返回：不 seed、不建 Phi
    }
}
```

而 `loopHeaderLabels` 里装的是：

```
loopHeaders=[if_merge_4, if_merge_2, if_then_1, if_then_3]
```

**这四个标签全都来自别的函数**（`bad` / `goodB2G1` / `goodB2G2` 等）。`if_then_1` 是上一个函数的 then 块，和本函数的 `if_then_1` 根本不是同一个块。

---

## 3. 根因：两个集合跨函数不清，标签计数器却每函数重置

```java
// TacBuilderContext.enterFunction
versions.clear();
scopes.clear();
breakLabels.clear();
continueLabels.clear();
pendingPhis.clear();
blockExitDefs.clear();
currentDefs.clear();
pendingWires.clear();
astStack.clear();
locationStack.clear();
labelCounter = 0;                    // ← 标签计数器每个函数从 0 重来
// seededBlockLabels / loopHeaderLabels 没有清
```

`labelCounter = 0` 意味着**每个函数的块标签都从 `if_then_1` 重新编号**；而 `seededBlockLabels` / `loopHeaderLabels` 却带着上一个函数的标签继续用。两个集合的**作用域不一致**，标签一撞名就出事。

碰撞是怎么变成「循环头」的：

```java
private void wireEdge(String fromLabel, String toLabel) {
    currentFunction.wire(fromLabel, toLabel);
    if (seededBlockLabels.contains(toLabel)) {
        // 认为这是回边
        loopHeaderLabels.add(toLabel);
    }
}
```

`seededBlockLabels` 里残留着上一个函数的 `if_then_1` ⇒ 某个 `wireEdge` 指向 `if_then_1` 时，它被当成回边 ⇒ `if_then_1` 进 `loopHeaderLabels` ⇒ **下一个函数里，凡是以 `if_then_1` 为前驱的 merge 块都被误判成「循环头的后继」**，于是在 seed 之前就 return 了。

后果有两层：

1. **TAC 不正确**：merge 处没有 Phi，另一条路径上的值被丢掉。`goodG2B1` 里 `data` 在 merge 处本应是 `phi(' ', 2)`，实际却是 `2`。
2. **分析被喂了错的 TAC**：常量传播是「平铺扫描」，merge 处少了 Phi ⇒ 它看到的是一个单独的值，而不是两个值的汇合。

---

## 4. 修复

### 4.1 TAC 侧：两个集合按函数清

```java
// TacBuilderContext.enterFunction
seededBlockLabels.clear();
loopHeaderLabels.clear();
```

修复后同一个文件里两个函数的 TAC 一致了：

```
==== goodG2B1 ====
--- block if_merge_3  preds=[if_then_1, if_else_2] ---
  data_3 = phi(data_1@if_then_1, data_2@if_else_2)   ← Phi 回来了
  call_2 = phi(call_1@if_then_1, call_0@if_else_2)
  ...

==== goodB2G1 ====
--- block if_merge_2  preds=[entry, if_then_1] ---
  data_3 = phi(data_1@entry, data_2@if_then_1)        ← 之前也缺
```

### 4.2 分析侧：常量传播要认识 Phi，还要认识「死边」

TAC 修好之后，merge 处多了 Phi ⇒ 常量传播必须能处理它，否则**精度反而会退**（Phi 的目标不在 map 里 ⇒ 恒为 UNKNOWN）。于是同一个 PR 里补了三处：

1. **Phi 折叠**：`ConstantPropagation.computeValue` 遇到 `Phi` 时，把各条 incoming 的常量折叠结果取交集 —— 全都相同则合并值就是那个常量，否则是 UNKNOWN。
2. **常量分支的死边**：`ConstantPropagation` 的前向扫描里，碰到条件为常量的 `Branch`，把**不可达的那条边**记下来；merge 的 Phi 忽略来自死边的 incoming。
3. **关系运算符折叠**：`ConstantPropagation.foldBinaryOp` 原来只折算术运算符，C 的比较结果（`5 == 5` ⇒ 1、`5 != 5` ⇒ 0）落在 UNKNOWN 上 ⇒ 第 2 条的「条件为常量」对**字面量比较**这一大类根本识别不出来。补上 `EQ` / `NE` / `LT` / `LE` / `GT` / `GE` / `LOGICAL_AND` / `LOGICAL_OR`，布尔值沿用 `foldUnaryOp` 对逻辑非已有的编码（`INT` 0/1）。

第 2 条正是第 1 节想要的那个能力：在 `goodG2B1` 里，`call_0 = staticReturnsFalse_0()` 的返回值由跨函数常量传播给出 `INT(0)` ⇒ `if call_0` 的 false 边是死的 ⇒ merge 的 Phi 只看 `data_2 = 2` ⇒ `data` 恒为 2 ⇒ `data + 1` 折成 3 ⇒ 不再报溢出。

第 3 条是同一件事的另一半：Juliet 语料里大量「常量条件」写的是**字面量比较**而不是「调用恒返回常量的函数」：

```c
if (5 != 5) { ... } else { data = 7; }   /* CWE-369 / CWE-191 的 03~15 变体 */
```

`5 != 5` 在 TAC 里是 `binop_0 = 5 != 5`（一条 BinaryOp），条件变量是 `binop_0`。不折比较运算符 ⇒ `binop_0` 恒为 UNKNOWN ⇒ 分支不被认成常量 ⇒ 死边不剪 ⇒ merge 把 `7` 和 `-1` 合成 UNKNOWN ⇒ 合并变量彻底丢值 ⇒ 除零/下溢检查退回 Z3 ⇒ **误报**。

⇒ 三条是一串：**(3) 让条件是常量 → (2) 剪掉死边 → (1) Phi 只看活的那条臂 → 合并变量保住常量**。缺任何一环，merge 处的值就丢。

**为什么是「边」而不是「块」**：`if` 没有 else 时，分支的另一条目标**就是 merge 块本身**（`Branch(cond, thenLabel, mergeLabel)`）。把 merge 标成死块会把另一条臂也一起丢掉。边级剪枝只砍掉那一条不可达的边，merge 仍然活着。

**「边」还要能传递，而且判定要落到边上**（这一处第一版写错了，见 5.2）：

* 分支杀掉的边是 `entry->if_then_1`（从**分支所在的块**出发）；
* 而 merge 的 Phi 的 incoming 记的是**跳转过来的那块**（`if_then_1->if_merge_3`）。

两者不是同一条边。所以判定要分两层：

1. **边被直接杀掉** ⇒ 该 Phi 的这条 incoming 丢弃；
2. **前驱块本身不可达**（它的所有入边都是死的）⇒ 该 Phi 的这条 incoming 也丢弃。

第 2 条用一次带记忆化的递归算出来（遇到环就当它是活的 —— 循环不会因为回边被砍就变成死块）。

实测（`goodG2B1`，`CWE190_Integer_Overflow__char_max_add_08.c`）：

```
phi data_3 incoming=[if_then_1->data_1, if_else_2->data_2]
constants:
  call#0  = INT(0)        ← staticReturnsFalse() 的返回值（跨函数传播给的）
  data#2  = INT(2)        ← else 臂的 data = 2
  data#3  = INT(2)        ← merge 的 Phi：死的那条 incoming 被丢掉 ⇒ 仍是 2
  binop#0 = INT(3)        ← data + 1 折成 3
  result#0= INT(3)
```

同一个文件里的 **bad 变体**方向相反，也保住了真阳性：

```
phi data_3 incoming=[entry->data_1, if_then_1->data_2]
  call#0  = INT(1)        ← staticReturnsTrue() ⇒ then 臂活、else 边死
  data#3  = INT(127)      ← entry 那条 incoming 被丢掉 ⇒ 127（CHAR_MAX）
  binop#0 = INT(128)      ← 128 超出 char ⇒ 仍然报溢出
```

---

### 4.3 TAC 修好之后，下游有三处不认识 Phi —— 一并补上

这是本轮花的最多力气的地方：**TAC 一改，凡是「顺着定义链走」的分析都会在 Phi 处断掉**。量出来的三处：

| 下游 | 原来怎么走 | Phi 之后断在哪 | 补法 |
|---|---|---|---|
| `TacToZ3.instruction` | Assign / BinaryOp / UnaryOp / Return / Branch | 遇到 Phi 返回 null ⇒ 合并变量的定义约束被丢掉，Z3 认为它可以是任意值 | **本轮补上**：把 Phi 编成「取各 incoming 之一」（见 4.4） |
| `IntegerOverflowChecker.findSingleDefForVar` / `OutOfBoundsChecker.findSingleDefForVarOOB` | Assign / UnaryOp / BinaryOp / GEP / Cast / Call | 两个 helper 都**不认 Phi** ⇒ 合并变量压根没有定义 ⇒ 定义链在那里断掉 | 两个 helper 都加 Phi 分支，定义链递归进 Phi 的 incoming |
| `Cwe190IntegerOverflowChecker.isConstTransitive` | Assign / Cast / BinaryOp | 定义链止于 Phi ⇒「不是编译期常量」⇒ 不抑制 | 改成**值式**判定（见下） |
| `IntegerOverflowChecker` 的两条上报路径 | 从不查常量 | —— | 两条路径都补上 `operandsConstAndSafe` |

**「值式」和「布尔式」的区别很要紧**。`isConstTransitive` 回答的是「这个操作数是不是编译期常量」；但 merge 之后需要回答的是「这个操作数的**所有可能取值**是不是都安全」。对 Phi 回答「是常量」是不够的：

* `goodG2B1` 的 merge 是 `phi(' ', 2)` ⇒ 两个取值都安全 ⇒ 应当抑制；
* `bad` 变体的 merge 是 `phi(' ', 127)` ⇒ 127+1 溢出 char ⇒ 应当报。

⇒ 所以 `isConstTransitive` **不能**简单地让 Phi 返回 true（那会把 bad 变体一起抑制掉，制造漏报）。改成在两个溢出检查器里都走**同一个值式判定**：

```java
// IntegerOverflowChecker（package-private，Cwe190 检查器同包可用）
static boolean arithmeticFitsInNarrowTarget(TacFunction fn, TacInstruction.BinaryOp bo) {
    // 找到把这条算术结果存进去的那个赋值，用它的（更窄的）类型做范围
    // 判定；没有就退回算术自身的类型。
    ...
    return operandsConstAndSafe(fn, bo, dest);
}
```

`operandsConstAndSafe` 会去查跨函数常量传播的结果（`TaintChecker.r91PropagatedView(fn)`），两个操作数都是已知常量时把结果折出来，对着**目标类型的范围**判。

* `Cwe190IntegerOverflowChecker.isOverflowingBinop`：在最前面加这条判定（值式、知道窄类型）。
* `IntegerOverflowChecker` 的「assignment stores risky arithmetic」与「arithmetic result flows into」两条路径：同样加上这条判定。

⇒ 顺带把「溢出检查器挂在 `TaintChecker` 副作用上」这条耦合也暴露出来了（见 5.1）：常量传播的结果是 `TaintChecker.initEngine` 填的，只跑溢出检查器的驱动等于把常量折叠整条关掉了。

### 4.4 Z3 侧：把 Phi 编成「取各 incoming 之一」

只补检查器层不够。Z3 那一层的定义链是**独立**的一套（`IntegerOverflowChecker.addDefConstraints`、`OutOfBoundsChecker.addIndexDefConstraints`），它们各自调 `TacToZ3.instruction(def, ...)` 拿 def 的值：

* `TacToZ3.instruction` 遇到 Phi **返回 null** ⇒ `defValue == null` ⇒ 「`lhs == defValue`」这条约束**根本没被加进公式** ⇒ 合并变量在 Z3 里是个**自由位向量** ⇒ Z3 可以给它取任何值 ⇒ 「`data * 2` 会不会下溢」这种查询自然报 SAT。

CWE-191 的 `goodG2B1` 就是这么变成误报的：

```c
char data;  data = ' ';
if (5 != 5) { printLine("..."); } else { data = -2; }   /* data 恒为 -2 */
if (5 == 5) { if (data < 0) { char result = data * 2; } }  /* -4，不下溢 */
```

⇒ 合并变量在 Z3 里自由 ⇒ Z3 取 `data = -1000` ⇒ `-1000 * 2 = -2000 < -128` ⇒ 报「integer multiply may underflow below -128」。

补法是标准的 SSA-Phi 编码：**每条 incoming 一个新鲜的无约束布尔选择子 + 一串 `mkITE`**：

```java
// TacToZ3.translatePhi
Object result = values.get(values.size() - 1);
for (int i = values.size() - 2; i >= 0; i--) {
    Object sel = freshBoolSelector(varCache, key + ":" + i);   // mkBoolConst
    Object ite = Z3Solver.invokeContext("mkITE", sel, values.get(i), result);
    result = ite;
}
```

选择子**故意不加约束**：走哪条边由路径决定，不由值决定；路径条件在公式的别处。

但**光有 ite 不够** —— ite 的两个分支是 incoming 变量（`data_1` / `data_2`），它们本身还是自由的。所以定义链必须**递归进 Phi 的 incoming**，把每条 incoming 自己的定义约束也加上：

```java
// IntegerOverflowChecker.addDefConstraints
} else if (def instanceof TacInstruction.Phi ph) {
    for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
        addDefConstraints(inc.source(), fn, varCache, out, visited, taintWritten, bitWidth);
    }
}
```

⇒ 合起来才是完整的约束：`data_3 == ite(s0, data_1, ite(s1, data_2, data_1))`、`data_1 == 32`、`data_2 == -2` ⇒ `data_3 ∈ {32, -2}` ⇒ Z3 自己就能证明 `data_3 * 2` 不会下溢。

**Z3 API 上的两个细节**（都是查 `javap` 查出来的，不是猜的）：

* 方法名是 **`mkITE`**（全大写 ITE），不是 `mkIte`；
* 布尔选择子用 **`mkBoolConst(String)`** —— 不用 `mkConst(String, Sort)`：现有的 `Z3Solver.paramTypesInLoader` 把每个 `com.microsoft.z3.*` 参数都映射成裸 `Expr` 类，而 `Sort` 不是 `Expr`，走 `mkConst` 会查不到方法。`mkBoolConst` 只收一个 `String`，绕开了这个问题。

**同样的处理补给了 `OutOfBoundsChecker`**：它的 `findSingleDefForVarOOB` 同样不认 Phi（⇒ 索引变量在公式里是自由的 ⇒ 越界查询误报），另外两处沿定义链走的 helper（`defChainReachesCall`、`walkForCallResultBounds`）也各自补了 Phi 分支。

### 4.5 单文件端到端验证

`CWE190_Integer_Overflow__char_max_add_08.c`（一个文件里同时有 bad / goodB2G / goodG2B 四类变体），完整注册表，两侧对照：

| | TP | FP | FN | TN | goodG2B1 / goodG2B2 上的溢出误报 |
|---|---|---|---|---|---|
| 旧侧（HEAD） | 1 | 1 | 0 | 0 | 无 |
| 新侧 | 1 | 1 | 0 | 0 | **无**（修复前是 2 条） |

⇒ 修好之前，这个文件上的新侧会多报 2 条溢出误报（`goodG2B1`、`goodG2B2` 各一条，消息是 `Integer overflow (...A:binop:PLUS)`），修好之后两侧的**文件级计分完全一致**。

（两侧的发现条数不同：旧侧 8 条、新侧 12 条，多出来的 4 条是 `Result of this expression is never used` 这条代码质量规则 —— TAC 变详细之后它多报了几处。**文件级计分不受影响**，但这一条变化本身记在这里。）

### 4.6 追下去的四层根因：Phi 建出来之后，还有四处在漏

4.1～4.5 修完「merge 处该有 Phi」，单家族复测**仍然低于 HEAD**：

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| 旧侧（HEAD） | 4092 | 1496 | 630 | 3226 | 77.5% | 86.7% |
| 修完 4.1～4.5 | 4084 | **1284** | 638 | 3438 | 79.6% | 86.5% |

⇒ 误报掉了 212 条，真阳性却还差 8 条。把 FN 集合做差分，**新丢的 28 条全部是 `short_min_multiply_02..15` 与 `short_min_sub_02..15`**，形状完全一样。逐层追下去，找到四个独立的成因。

#### 4.6.1 第四层：死臂的判定有三份实现，三份不一致

R269 把「分支条件是常量 ⇒ 那条边是死的」这个判定分别实现进了三个地方：稀疏常量传播、检查器跨块 BFS 的死边剪枝、Z3 的 Phi 编码。三份各自算「死边」，**口径不一样**：

* 稀疏常量传播按「分支条件是**字面量常量**」判；
* 检查器的跨块 BFS **没有**这个判定，于是 BFS 从 merge 块继续往前走，走进了一个**死臂**，看见死臂里的 `call_0 = printLine(...)`，判定「定义与使用之间有 Call」⇒ 关掉常量折叠 ⇒ 落到 Z3；
* Z3 的 Phi 编码把**所有** incoming（包含死臂的）做成并集 ⇒ Z3 可以挑死臂那个值。

结果：`unsigned int data = 0; data - 1` 这个本该安全的 good 变体被报了误报。

**修法**：死臂判定收成**一份共享实现** —— 新增 `fathom-dfa/.../analyze/CfgLiveness.java`：

| 能力 | 说明 |
|---|---|
| `reachableLabels()` | 从 entry 出发做可达性遍历 |
| `liveSuccessors(block)` / `isLiveIncoming(pred, merge)` / `liveIncoming(phi)` | 边级判定：某个前驱到 merge 的这条边是不是活的 |
| `blockOf(ins)` / `blockByLabel(label)` | 指令 ↔ 块 |
| `terminatorOf(block)` | 块的终结指令 |
| `cfgClosed()` | **安全阀**：CFG 不闭合（有块没有后继且不是 Return/Resume 收尾）时 `reachableLabels()` 返回**全部块**，一律不剪枝 |

三个消费者（`SparseConstantPropagation`、`IntegerOverflowChecker` 的跨块 BFS 与 Z3 编码、`TacToZ3.phiValue`）全部改为委托这一份。

**为什么要有 `cfgClosed()` 这个安全阀**：可达性分析的前提是 CFG 完整。TAC 的 CFG 在少数形态下不闭合（见 4.6.2），此时若照样剪枝，就会把**活着的块判成死的** ⇒ 丢真阳性。宁可留误报也不丢真阳性，所以不闭合时一律不剪。

#### 4.6.2 第五层之一：do-while 的落边丢了，整个循环体「不可达」

TAC 的 `do-while` 降级（`StatementTranslator.translateDo`）**没有发显式的 `Goto(bodyLabel)`**，而 `translateWhile` / `translateFor` 都发了。⇒ CFG 缺了 `if_then_1 → do_body_3` 这条边 ⇒ 从 entry 出发走不到循环体 ⇒ **整个循环体被判成不可达** ⇒ 循环体里被合并的变量被钉在入口值 ⇒ 丢了 **124 个 `connect_socket` 家族的真阳性**。

补上 `Goto(bodyLabel)` 后实测：`if_then_1 succ=[do_body_3]`，可达集合覆盖整个循环，真阳性回来。

#### 4.6.3 第五层之二：TAC 把「不带 `int` 字面量的整型写法」全降级成 UNKNOWN

这是本轮**最大的一个 TAC 准确度缺陷**，而且一直存在。

CDT 把整型声明的形状报成「一个类型码 + 若干修饰位标志」。实测（对 26 种整型写法逐个打印 `getType()` 与修饰位）：

| 写法 | CDT 类型码 | 修饰位 |
|---|---|---|
| `short` / `signed short` / `unsigned short` | `t_unspecified(0)` | `isShort`（±`isSigned`/`isUnsigned`） |
| `signed` / `unsigned` | `t_unspecified(0)` | `isSigned` / `isUnsigned` |
| `long` / `signed long` / `unsigned long` | `t_unspecified(0)` | `isLong`（±signed） |
| `long long` / `signed long long` / `unsigned long long` | `t_unspecified(0)` | `isLongLong`（±signed） |
| `short int` / `unsigned int` / `long int` / `long long int` | `t_int(3)` | 对应修饰位 |
| `char` / `signed char` / `unsigned char` | `t_char(2)` | signed/unsigned |
| `long double` | `t_double(5)` | `isLong` |
| `double` / `float` | `t_double(5)` / `t_float(4)` | —— |

⇒ **只要源码里没写 `int` 这个词，CDT 给的类型码就是 `t_unspecified`**，宽度全靠修饰位表达。

而 `DeclSpecTranslator.translateSimple` 只有 `t_int` 分支会去看修饰位 ⇒ **所有裸 `short` / `long` / `unsigned` / `long long` 声明全部落进 default 分支，降级成 `TacType.UNKNOWN`（宽度 0）**。

后果链条（本轮实测）：

1. `short data;` 的声明类型是 UNKNOWN ⇒ `DeclarationTranslator` 把 `declaredType("data")` 记成 UNKNOWN；
2. `ExpressionTranslator.translateId` 里 `declaredType` 非 null 就直接用 ⇒ `data` 的**每次使用**都是宽度未知的类型；
3. `TacBuilderContext.currentVersion` 用这个调用方类型**另造**一个变量 ⇒ 出现「同名同版本、不同类型」的两个变量（见 4.6.4）；
4. CWE-190/191 的窄化判定拿不到源类型 ⇒ 问的是 int 的下界而不是 `SHRT_MIN` ⇒ **28 个 `short_min_*` 真阳性丢失**。

**修法**（`DeclSpecTranslator.translateSimple`）：补 `t_unspecified` 分支，按修饰位走与 `t_int` 相同的整型阶梯（`long long` → `long` → `short` → `unsigned` → `signed`），并把阶梯抽成共用的 `integerType` helper。

**顺带**：`ExpressionTranslator.translateId` 也补了一条 —— 声明类型**宽度未知**时不再直接采用，改成继续往后的回退（`memberType` → CDT 的表达式类型）去找真正有宽度的那个。

**顺带二**：CWE-190/191 这一族之外，Juliet 语料里 `unsigned` / `long` / `long long` 的局部变量此前也全是 UNKNOWN —— 也就是说，**整个语料的窄整型分析一直在「类型宽度未知」的保守模式下跑**。

#### 4.6.4 第五层之三：`currentVersion` 造出「同名同版本、不同类型」的两个变量

`TacBuilderContext.currentVersion` 命中已有定义时，原来是这样返回的：

```java
TacOperand.TacVar known = currentDefs.get(name);
if (known != null) {
    return new TacOperand.TacVar(name, known.version(), type);   // ← 用调用方推断的类型
}
```

`TacOperand.TacVar` 是 **record**，`equals` 按 `(name, version, type)` 结构比较。于是这一行造出了**第二个变量**：SSA 名与版本相同、类型不同 ⇒ 两个变量**不相等** ⇒ 凡是按变量查的表（稀疏常量传播的事实表、Z3 的变量缓存、Phi 的 incoming 匹配）全部**查不中定义**。

实测（`CWE191_Integer_Underflow__short_min_sub_02.c` 的 `_bad`，修 4.6.3 之前）：

```
PHI target = data_3 : short/SHORT/2 (id=297602875)
BINOP MINUS left=data_3 : int/INT/0 (id=510063093)   ← 另一个对象，宽度未知
```

**修法**：定义是 SSA 里该名字的类型权威 ⇒ 命中时**直接返回那个定义变量本身**：

```java
if (!isWidthUnknown(known.type())) {
    return known;                       // 用定义自己的类型
}
return new TacOperand.TacVar(name, known.version(), type);   // 定义本身没宽度时才用调用方的
```

只有「定义本身宽度未知」这一种情况才允许两者不同 —— 那时调用方是唯一还有信息的地方。修完之后同一个文件里：

```
PHI target = data_3 : short/SHORT/2 (id=2044215423)
BINOP MINUS left=data_3 : short/SHORT/2 (id=2044215423)   ← 同一个对象
```

#### 4.6.5 第五层之四：Java 侧的常量折叠没有按目标类型的域重新解释

`unsigned int data = 0; data - 1` 这一类：TAC 里 `data` 记的值是**模 2^32 的无符号值**（`4294967294`），而检查器按**有符号**去算 `-2 - 1 = -3`，再按 unsigned 的范围判越界 ⇒ 判断反了。

补了三个 helper（`IntegerOverflowChecker`）：

| helper | 作用 |
|---|---|
| `reinterpretInType(long, TacType)` | 把一个常量按目标类型的宽度与符号性重新解释 |
| `toArithmeticDomain(long, TacOperand, TacType)` | 从操作数的存储类型转到算术域 |
| `arithmeticTypeOf(BinaryOp)` | 决定一条二元运算的算术类型 |

`operandsConstAndSafe` 与 `longConstOverflows` 都改成先做域转换，范围判定用**目标类型的正确符号性**（unsigned 用 `[0, 2^W-1]`）。

#### 4.6.7 第六层：语料的常量条件住在另一个翻译单元里，测试桩没有复现

CWE-369 这一族在 R269 的前几轮里一直是**精度回归**：修好 TAC 之后误报不降反升。逐条差分把新增的误报定位到同一组形状 —— `_09`~`_15` 这些「常量分支」变体上的 `goodG2B1` / `goodG2B2`：

```
+FP CWE369_Divide_by_Zero__int_zero_divide_09.c :: goodG2B1
```

把 TAC 打出来，条件根本不是常量：

```
BLOCK entry
  Assign :: target=data_1 : int/INT/4 source=const(-1)
  Branch :: cond=GLOBAL_CONST_FALSE_0 : int/INT/0 then=if_then_1 else=if_else_2
BLOCK if_merge_3
  Phi :: target=data_3 : int/INT/4 | if_then_1->data_1 | if_else_2->data_2
```

`GLOBAL_CONST_FALSE` 是一个**没被解析出来**的标识符 —— 条件因此留成变量 ⇒ 死臂剪不掉 ⇒ merge 的两条 incoming（`-1` 与 `7`）不相等 ⇒ 合并值 UNKNOWN ⇒ `100 / data_3` 报了「可能除以零」。

而 `GLOBAL_CONST_TRUE` / `GLOBAL_CONST_FALSE` / `GLOBAL_CONST_FIVE` 来自 Juliet 的支持文件：

```c
/* std_testcase.h */
extern const int GLOBAL_CONST_TRUE;  /* true */
extern const int GLOBAL_CONST_FALSE; /* false */
extern const int GLOBAL_CONST_FIVE;  /* 5 */

/* testcasesupport/io.c */
const int GLOBAL_CONST_TRUE  = 1;
const int GLOBAL_CONST_FALSE = 0;
const int GLOBAL_CONST_FIVE  = 5;
```

定义在 **`io.c`**（另一个翻译单元）里，测试用例自己的 `.c` 文件里**根本没有定义**。头文件还写明了意图：*"The variables below are declared 'const', so a tool should be able to identify that reads of these will always return their initialized values."*

⇒ **测试桩 `JulietSupport.C_HEADER` 少了这一段**。桩是 `std_testcase.h` + `std_testcase_io.h` 的替身，把 `io.c` 里的这六个定义补上之后：

* `const` 的三个：`TAC` 的 `constantGlobalCondition` 认出「文件作用域的 const 且初值是字面量」⇒ **分支条件直接被物化成字面量**（`Branch(cond=const(0), ...)`）⇒ 死臂可剪；
* 非 const 的三个（`globalTrue` / `globalFalse` / `globalFive`，`io.c` 里也是这么定义的）：`ConstantPropagation.globalConstantsOf` 把**任何带字面量初值的全局**收进全局常量表 ⇒ 分支条件（变量）由 R91 传播折成常量 ⇒ 死臂同样可剪。函数内自己定义过这个名字时，全局表被 `GlobalConstants.shadowed` 排除，所以「被写过」的全局不会被误折。

补齐之后 CWE-369 的误报增量从 **+108 降到 +72**，再补上非 const 的三个之后归零（见第 6 节）。

**为什么这算「量具的缺陷」而不是「引擎的缺陷」**：引擎侧的两条通路（TAC 的常量条件物化、R91 的全局常量表 + 死臂剪枝）本来就在，缺的是**被分析的程序里根本没有这些定义**。跑批器分析的程序 = 测试用例 + 桩；桩不声明它们，被分析的程序里就不存在它们 —— 引擎无从知道。

> 口径提醒：桩属于「非引擎类」，两侧共用。改了桩之后**两侧的基线都要重测**，否则 A/B 就是在比两套不同的桩。

---


#### 4.6.6 这四层修完之后的单家族结果

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| 旧侧（HEAD） | 4092 | 1496 | 630 | 3226 | 77.5% | 86.7% |
| 修完 4.1～4.5 | 4084 | 1284 | 638 | 3438 | 79.6% | 86.5% |
| **修完 4.6 全部** | **4170** | **1284** | **552** | **3438** | **80.6%** | **88.3%** |

⇒ 相对 HEAD：**TP +78、FP −212、FN −78**，精度 +3.1 个点、召回 +1.6 个点。

其中 4.6.3（decl-spec）与 4.6.4（SSA 身份）两处贡献了全部 86 个新增真阳性 —— 它们是同一根因链的两端：**声明类型错了 ⇒ 使用处的类型也错 ⇒ 变量身份对不上 ⇒ 定义链断掉**。

（上表是 4.6.7 的桩修正**之前**的数字；补上语料的常量全局之后两侧都要重测，最终数字见第 6 节。）

#### 4.6.8 第七层之一：定义处的类型没有用声明类型 ⇒ 定义与使用分裂成两个变量

CWE-789 的 `goodG2B` 变体被报「Uncontrolled memory allocation」。把 TAC 打出来：

```
Assign target=data_1 : int/INT/0 source=const(0)       ← 定义处宽度未知
Assign target=data_2 : int/INT/0 source=const(20)
BinaryOp MULT left=data_2 : ulong/ULONG/8 right=const(1)   ← 使用处是 ulong
```

`data_2` 的**定义**记的是 `int`（宽度 0 = 未知），**使用**记的是 `ulong`（8 字节）。`TacVar` 的相等性含类型 ⇒ 这两个是**两条不同的记录** ⇒

* 常量表按 `TacVar` 查 ⇒ 查不到 `data_2` 的常量 20 ⇒ 「分配量是很小的常量」这条抑制失效 ⇒ 误报；
* 定义链也断在中间 ⇒ 后面所有「顺着定义链走」的推理都拿不到这个值。

根因：C 的语义里**对象的类型在声明处就固定** —— `size_t data;` 之后 `data = 20;` 的类型是 `size_t`，不是「赋值表达式推导出来的类型」。而 TAC 的 `translateAssign` 用的是**赋值表达式自身的类型**；CDT 在这个位置给不出 `size_t`（`DeclSpecTranslator` 对 `size_t` 只拿到 `raw=size_t`、binding 解析失败，宽度靠 `standardTypedef` 兜到 `ULONG(8)`），于是表达式的类型宽度未知 ⇒ 定义处记成 `int/0`。

修法（`ExpressionTranslator.definitionType`）：**赋值表达式类型宽度未知时，改用声明处记录的类型**（`ctx.recordDeclaredType` 里已经有的那条）。

实测（`CWE789_Uncontrolled_Mem_Alloc__malloc_char_fgets_01.c`）：定义与使用同型（`ulong/ULONG/8`），SSA 分裂数 3 → 0，`goodG2B` / `goodB2G` 的误报消失，只剩 `bad` 的那一条真阳性。

#### 4.6.9 第七层之二：文件作用域常量的分支没有在 TAC 里折叠

CWE-127 的 `_05`~`_15` 变体上出现 78 条误报（`goodG2B1` / `goodG2B2`）。TAC：

```
static int staticFalse = 0;      /* 文件作用域、非 const、带字面量初值 */
...
Branch cond=staticFalse_0 : int/INT/4 then=if_then_1 else=if_else_2
if_merge_3: Phi data_2 = phi(data_0@if_then_1, data_1@if_else_2)
strcpy(dest_0, data_2)
```

条件在 TAC 里还是一个**变量** ⇒ 死臂剪不掉 ⇒ merge 的 Phi 有两条 incoming ⇒ 其中一条是**从未初始化**的 `data_0` ⇒ 合并后的指针有两个候选 ⇒ 指针歧义 ⇒ 「string-copy-no-bound」误报。

HEAD 在 merge 处**没有** Phi（直接读另一条臂的局部量）⇒ 不误报。⇒ 又一次「**TAC 更准确，误报反而变多**」，与 5.0.2 同一形状。

修法（新增 `fathom-tac/.../translate/ConstantBranchFolder.java`，在 `TacBuilder.build()` 收尾时跑一次）：把「条件读的是文件作用域常量」的 `Branch` 条件**折成字面量**。

规则与分析层 `ConstantPropagation.GlobalConstants` 一致：初值是字面量、非 `volatile`、该函数没有自己定义同名（局部遮蔽）。⇒ 折叠之后死臂由 `CfgLiveness` 剪掉，merge 的 Phi 只剩活着的那一条。

实测：CWE-127 的 `_02`~`_15` 逐文件对比 HEAD 与新侧 ⇒ 全部只剩 `bad`（真阳性），`goodG2B1` / `goodG2B2` 误报全部消失。

#### 4.6.10 第七层之三：常量 switch 的死臂没有剪

`switch (5) { case 6: ...; default: ... }` 里只有一个 case 可达。`CfgLiveness.liveSuccessors` 原来只处理 `Branch`，`Switch` 的所有 case 都算活的 ⇒ default 之外、值不等于选择值的那些 case 也留着 ⇒ merge 的 Phi 多带 incoming。

修法：`CfgLiveness` 增加 `Switch` 的常量处理 —— 选择值是字面量时只保留命中的 case（一个都不命中则保留 default）；default 的可达性由可达性遍历经 fall-through 边判定。

实测（`CWE127_Buffer_Underread__char_alloca_cpy_15.c`）：`cfgClosed=true`，可达块为 `entry / switch_dispatch_4 / default_body_3 / switch_exit_1`，Phi 只剩 `default_body_3->data_1`。

#### 4.6.11 收尾前的最后两处：都是新门禁自己揪出来的

1. **volatile 的全局被当成了常量**：`R269ConstantBranchFolderTest.aVolatileGlobalIsNotFolded` 报红 —— `static volatile int flag = 0;` 的分支仍然被折成字面量。查下来是**信息在 TAC 里就没了**：`TacProgram.GlobalVariable` 有 `isVolatile` 字段，但 `TacBuilderContext.addGlobal` 一直传 `false` ⇒ 每个全局看起来都不可变。修法：把 `IASTSimpleDeclSpecifier.isVolatile()` 一路传到全局记录（`DeclarationTranslator.isVolatileSpec` → `addGlobal`），分析层的 `CrossFunctionConstantPropagation.globalConstantsOf` 同步排除 volatile ⇒ 两层口径一致。

2. **反向 taint 不认字面量条件**：`R90ReverseTaintTest.sourceOnInfeasibleBranchDropsPath` 报红 —— `if (1 == 0)` 的不可行路径没被丢掉。原因是 TAC 现在把常量比较折成字面量条件（4.2 的第 3 条），而 `ReverseTaintWalker.addBranchCondition` 只处理「条件是 `TacVar`」的情形，它自带的「两个字面量的 BinaryOp」折叠因此失效。修法：先认字面量条件 —— 条件的真值与走向不一致 ⇒ 该方向不可行。

#### 4.6.12 第八层：文件作用域常量在「比较」里的取值没有解析 ⇒ 死臂照样剪不掉

4.6.9 修的是「条件**就是**那个常量」的形状（`if (staticFalse)`）。但语料里更常见的是**拿常量去比**：

```c
static const int STATIC_CONST_FIVE = 5;   /* 4.6.9 的形状：const */
static int staticFive = 5;               /* 语料的形状：非 const，但从未被赋值 */
...
if (staticFive == 5) { ... } else { data = 2.0F; }
if (staticFive != 5) { ... } else { data = 2.0F; }
```

TAC 里这个条件是**一条运行时 BinaryOp**：

```
BinaryOp :: EQ left=staticFive_0 : int/INT/4 right=const(5) target=binop_0 : bool/BOOL/1
Branch  :: cond=binop_0 : bool/BOOL/1 then=if_then_1 else=if_merge_2
```

⇒ 分支条件是**变量** ⇒ 死臂剪不掉 ⇒ merge 的 Phi 带着死臂写的那个值（`-1` 与 `2.0` 不相等）⇒ 合并值不再是常量 ⇒ 下游（除零检查、越界检查、taint 事实）全部退化成「可能为零」⇒ 误报。

实测（`CWE369_Divide_by_Zero__float_connect_socket_07.c` 的 `goodG2B2`）：`100.0 / data` 的除数有两个候选 ⇒ 报「Division by potentially zero value」。

**修法分两处**：

1. **表达式层**（`ExpressionTranslator`）：比较的两个操作数里，凡读的是**文件作用域 `const`** 变量，就把那个读替换成它的值（`TacBuilderContext.constantGlobalOperand`）。`const` 对象的值在语言层面就是固定的 ⇒ 这一步是**语言保证**的，不依赖任何约定。替换之后 `staticFive == 5` 变成「两个字面量的比较」，4.2 的第 3 条折叠直接生效 ⇒ 分支条件成为字面量。

2. **TAC 收尾层**（`ConstantBranchFolder`）：非 `const` 的那三个（语料的 `staticFive` / `globalTrue` …）靠的是语料自己写明的约定 —— *"The variables below are not defined as const, but are never assigned any other value, so a tool should be able to identify that reads of these will always return their initialized values."*。收尾的那一遍折叠因此扩展成：

   * 分支条件是**比较的结果**时，把比较的两个操作数各自解析成字面量（操作数是字面量，或者读的是文件作用域常量）⇒ 折成字面量；
   * 「文件作用域常量」的判定加一条：**这个全局在整个翻译单元里从未被赋值**（扫全部函数里的定义指令）。文件作用域变量的**初值**不算赋值 —— TAC 在文件作用域没有块可写，初值那条 `Assign` 根本不会进 IR（`TacBuilderContext.emit` 在没有当前块时把它丢掉）。⇒ 一旦有函数给它赋过值，它就不再是常量，折叠不生效。

   局部的同名定义仍然遮蔽全局（`definedNames(fn)`），所以「局部同名」这条门禁也钉住了。

实测（定点跑三个家族，新侧 vs HEAD 同一口径）：

| 家族 | HEAD | 只到 4.6.9 | 到 4.6.12 |
|---|---|---|---|
| CWE369_Divide_by_Zero | FP 270 | FP 294（+24） | **FP 282（+12）** |
| CWE127_Buffer_Underread | FP 585 | FP 628（+43） | **FP 614（+29）** |
| CWE789_Uncontrolled_Mem_Alloc | FP 659 | FP 601（−58） | **FP 591（−68）** |

⇒ 这一层把 CWE-369 与 CWE-127 的新增误报砍掉了一多半，但**没有归零** —— 剩下的 12 + 29 见第 8 节。

#### 4.6.13 第九层：反向 taint 的反向搜索把「一条死边」当成了「整条路径不可达」

这一层不是自己撞出来的，是**全语料 A/B 量出来的**：CWE-134 少 180 个 TP、CWE-78 少 300 个 TP，两个家族都是 taint 家族。

**量到的形状很整齐**：CWE-134 的每个来源类别（console / file / environment / connect_socket / listen_socket × char / wchar_t）**固定少 12 个 TP**，每个 `w32` 变体固定少 6 个；文件级看，全部落在流程变体 `_02` `_04` `_05` `_09` `_10` `_16` 上 —— 语料把它们标注为 *"Flow Variant: 02 Control flow: if(1) and if(0)"*。

**定位过程**（三步，每步都排掉一层）：

1. **先分 TAC / DFA**：把旧引擎与新引擎的 `fathom-tac/target/classes` 和 `fathom-dfa/target/classes` 交叉组合跑同一个文件 —— 「旧 DFA + 新 TAC」有 finding，「新 DFA + 旧 TAC」没有 ⇒ 差异**全在 DFA 层**，与 TAC 无关。（本例中 `_02_bad` 这个函数的 TAC 在两侧**逐字节相同**，只有 good 函数因为合并 Phi 的出现而不同。）
2. **再单类二分**：把 HEAD 的**一个 class** 复制到一个覆盖目录，放到 classpath **最前面**（Java 先命中先赢），其余 class 用新的 ⇒ 只有覆盖 `ReverseTaintWalker` 能让 finding 回来。
3. **再看形状**：`ReverseTaintWalker.collectPathConditions` 从 sink 往回走，对每条跨过的边问「这个分支条件允许这个方向吗」。

**根因**：条件为真的分支会**决定**走哪一边，所以另一边的边是死的。语料的这个形状：

```c
void CWE134_..._02_bad() {
    char *data; char dataBuffer[100] = "";
    data = dataBuffer;
    if (1) { ... fgets(data + dataLen, ...); ... }   /* 源 */
    if (1) { badVaSinkB(data, data); }               /* 汇 */
}
```

TAC 里：

```
BLOCK entry succ=[if_then_1, if_merge_2]
    ...
    if 1 goto if_then_1 else goto if_merge_2     <-- 条件恒真 ⇒ 假边是死的
BLOCK if_merge_2 succ=[if_then_13, if_merge_14]  <-- 汇所在的前驱块
```

反向 walk 从汇所在的 `if_then_13` 往回走，走到 `if_merge_2` —— 它有**两个**前驱：`entry`（经由上面那条**死掉的假边**）与 `if_merge_4`（活边）。原来的代码在遇到 `entry → if_merge_2` 这条死边时，**直接 `return null` 终止整条搜索** ⇒ 另一条活边根本没被走到 ⇒ 源到汇的路径丢失 ⇒ 报不出 finding。

**为什么 HEAD 没有这个问题**：HEAD 的 `addBranchCondition` 只处理「条件是 `TacVar`」的情形，遇到**字面量**条件返回 `null`（不可判定 ⇒ 保守当作可行）⇒ 这条死边被当作可行边走过去了。4.6.11 的第 2 条让字面量条件**变得可判定**，把这个一直都在、但被「不可判定」掩盖住的缺陷暴露了出来。

⇒ 这就是本轮的第条教训：**把一个「不可判定」改成「可判定」，等于把下游的假设掀开重查**。R269 之前写下的每一处「遇到判断不了就保守放行」，都要问一句「放行之后，下游拿这个结论做什么用」。

**修法**：死边只**跳过那一条边**，不再终止整条搜索；被跳过的前驱**不再占用 `visited` 标记**，这样它从别的边再到达时仍能被走到。搜索栈空 ⇒ 仍然报告「无路径」——和原来一样的结论，但理由对了。

**这不是新发明，是把两处口径对齐**：`GuardCollector`（R39）**早就是对的**——它的注释写着 *"The skip is one-sided — if a block is reached both through a dead edge and a live one, it is still walked"*，举的例子还是同一个形状（*"the else side is the only live predecessor of the merge block"*）。同一个「合并块的多前驱」问题，两个组件给了两个答案 ⇒ 本轮修的这个缺陷，本质上是**把 `ReverseTaintWalker` 改成 `GuardCollector` 已经有的那套语义**。这与 4.6.1 把三份死臂判定收成 `CfgLiveness` 是同一条纪律：**同一件事只能有一个答案**。

**为什么不破坏 R90 的 `sourceOnInfeasibleBranchDropsPath`**：`if (1 == 0) sink(buf)` 的汇在死臂里 ⇒ 那条边被跳过 ⇒ 栈空 ⇒ 0 条路径 ⇒ 门禁仍然绿。

**门禁**：新增 `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R269ReverseTaintMergeEdgeTest.java`（**3 项**）：

| 组 | 钉住的东西 |
|---|---|
| 汇在合并之后 | 源在 `if (1)` 的活臂里、汇在合并之后 ⇒ **必须**找到路径（死边不许吃掉活路） |
| 汇在活臂里 | `if (1) { sink(buf); }` ⇒ 必须找到路径 |
| 汇在死臂里 | `if (1 == 0) { sink(buf); }` ⇒ 必须 **0** 条路径（死边仍然要丢路径） |

---

## 5. 门禁

新增 `fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/translate/R269PerFunctionPhiScopeTest.java`（**8 项**），全部针对「跨函数」这一条：

| 组 | 钉住的东西 |
|---|---|
| 同形两函数 | 同一文件里两个结构相同的函数**都要**有 merge Phi，且 incoming 是两条臂 |
| 合并语义 | 第二个函数 merge 处返回的必须是 **Phi 的目标**，不是某一条臂的值 |
| 单臂赋值 | 只有一条臂赋值时，**没赋值的那条臂也必须是一条 incoming**（否则那条路径上的值被丢） |
| 循环头不串 | 前一个函数里有循环，不能让下一个函数的 merge 被当成「循环头的后继」 |
| 循环仍正确 | 清集合不能破坏循环携带值（循环头的快照早于循环体） |
| 第三个函数 | 泄漏是累积的：第三个函数也必须不受影响 |
| 形参 | 形参是入口处的定义，没赋值的那条臂的 incoming 必须是形参 |

**既有 R607 的 merge-Phi 测试为什么没抓住这个缺陷**：它们每个测试只翻译**一个函数**（`build("int f(...) {...}")`），标签从不与别的函数撞名。⇒ 「多函数一个 TU」这个维度此前没有任何门禁覆盖。

### 5.0 下游侧的门禁：值式判定与 Z3 编码

TAC 侧的门禁只能证明「Phi 建出来了」。**Phi 建出来之后，下游还得看得见它** —— 这一半没有门禁就会重演「修了 TAC、精度反而退」。本轮补了两个测试类：

| 测试类 | 项数 | 钉住的东西 |
|---|---|---|
| `fathom-dfa/.../analyze/R269MergePhiValueTest.java` | 9（另 1 项禁用） | 关系运算符折叠（`5 == 5` ⇒ 1、`5 != 5` ⇒ 0；非常量比较仍是 UNKNOWN）；merge Phi 在**常量条件**下保住存活臂的值（`INT(7)`）；在**非常量条件**下是 UNKNOWN；两条臂一致时保住常量；端到端：`goodG2B1` 形态**不报下溢**、bad 变体**仍然报** |
| `fathom-dfa/.../solver/R269PhiEncodingTest.java` | 2 | Phi 的 Z3 翻译非空且是 `ite` 形状；**合并变量取不到 incoming 之外的值**（`data_3 == 99` 在 Z3 里 UNSAT）；同一 Phi 在一次查询内翻译结果稳定 |
| `fathom-tac/.../translate/R269IntegerTypeLadderTest.java` | 5 | 17 种整型写法各自的类型与宽度（`short`/`unsigned short`/`long`/`unsigned long long`/…）；`long double` 仍然是浮点类型而不是 `long`；use 引用的是**定义变量本身**（`assertSame`）；`short` 操作数在 use 处仍然是 `short`；do-while 的循环体**从入口可达**且有入边 |
| `fathom-dfa/.../analyze/R269DeadArmAndTypeDomainTest.java` | 6 | 常量分支的一条臂**不可达**、未知条件两条臂都可达、merge 只保留活的 incoming；unsigned 的值按**无符号域**读（`-2` → `4294967294`，不下溢）；unsigned 最小值减一**仍然报**；`short` 最小值减一**仍然报** |
| `fathom-tac/.../translate/R269ConstantBranchFolderTest.java` | 11 | 文件作用域常量的分支**折成字面量**（值为 0 与为 1 两种）；局部遮蔽**不折**；**volatile 不折**；非常量初值不折；形参不折；折叠**不改变分支的两条臂**；与 **`const` 全局**比较 ⇒ 折成字面量；与**被局部遮蔽**的常量比较 ⇒ 保持运行时运算；与**从未被赋值**的全局比较 ⇒ 折成字面量；与**被赋值过**的全局比较 ⇒ 保持运行时运算 |
| `fathom-dfa/.../analyze/R269ReverseTaintMergeEdgeTest.java` | 3 | 源在 `if (1)` 的活臂、汇在合并之后 ⇒ **必须**找到路径（死边不许吃掉活路）；汇在 `if (1)` 的活臂里 ⇒ 必须找到路径；汇在 `if (1 == 0)` 的死臂里 ⇒ 必须 **0** 条路径 |

端到端那两条用的是**完整注册表**（含 `TaintChecker`），因为常量传播挂在 `TaintChecker.initEngine` 上（见 5.1）。

### 5.0.1 负控制：门禁对着「只修 TAC」的变体必须会红

「门禁全绿」本身不能证明门禁有分辨力 —— 钉不住的东西也会全绿。所以把当前源码**回退掉本轮补的下游两处**（关系运算符折叠、Z3 的 Phi 编码），编译到 `%TEMP%\r269neg`，把它的 class 放在 classpath 最前面，跑同一批新门禁：

```
Failures (5):
  R269MergePhiValueTest.constantComparisonFoldsToItsBooleanValue
      expected: <INT(1)> but was: <UNKNOWN>
  R269MergePhiValueTest.mergePhiUnderConstantConditionKeepsSurvivingArmValue
      expected: <INT(7)> but was: <UNKNOWN>
  R269MergePhiValueTest.goodSourceBehindAJoinIsNotReportedAsUnderflow
      expected no underflow finding, got:
      [Integer underflow (CWE-191): integer multiply may underflow below -128 model=<empty>]
  R269PhiEncodingTest.phiTranslatesToAnIteOverItsIncomingValues
      the merged variable must not be able to take a value outside its incoming values
  R269PhiEncodingTest.phiTranslationIsCachedPerQuery
      the same Phi must translate to the same expression within one query
```

⇒ 端到端那条报出来的消息**正是语料里那条误报的原文** ⇒ 门禁钉的确实是同一个机制。

另外 4 项仍然绿，而且**就该绿**：坏变体仍然被报（负控制本身）、非常量比较仍是 UNKNOWN、两条臂一致时保住常量 —— 这些是修复**不该**改变的行为。

### 5.0.2 「只修 TAC」是净亏：这是本轮最重要的中间测量

修完 TAC、**还没**补下游两处时，全语料 A/B 跑完了（118 家族，闸门 COMPLETE）。结果是**净亏**：

| | TP | FP | FN | TN | 精度 | 召回 |
|---|---|---|---|---|---|---|
| 旧侧（HEAD） | 54449 | 25222 | 35283 | 64510 | 66.3% | 60.7% |
| 新侧（只修 TAC） | 54357 | 26450 | 35375 | 63282 | **65.6%** | 60.6% |

8 个家族有差值：

| 家族 | 旧 TP/FP/FN/TN | 新 TP/FP/FN/TN | 差 |
|---|---|---|---|
| CWE121_Stack_Based_Buffer_Overflow | 2457/1171/5414/6700 | 2457/**1187**/5414/6684 | FP+16 |
| CWE124_Buffer_Underwrite | 160/337/3152/2975 | 160/**353**/3152/2959 | FP+16 |
| CWE126_Buffer_Overread | 542/357/1750/1935 | 542/**373**/1750/1919 | FP+16 |
| CWE127_Buffer_Underread | 122/297/836/661 | 122/**327**/836/631 | FP+30 |
| CWE190_Integer_Overflow | 5501/3123/943/3321 | **5409**/**3351**/**1035**/3093 | TP−92、FP+228 |
| CWE191_Integer_Underflow | 4092/1496/630/3226 | 4094/**2208**/628/2514 | FP+712 |
| CWE369_Divide_by_Zero | 1042/270/434/1206 | 1044/**468**/432/1008 | FP+198 |
| CWE789_Uncontrolled_Mem_Alloc | 682/659/958/981 | **678**/671/962/969 | TP−4、FP+12 |

⇒ **TAC 更准确了，检查能力反而下降**：CWE-190 掉了 92 个真阳性。

逐条差分把新增的误报定位到同一个形状上：**全部是 `goodG2B1` / `goodG2B2`**，也就是「常量分支 + 好值」那一类。例：

```
+FP CWE191_Integer_Underflow__char_fscanf_multiply_03.c :: goodG2B1
    Integer underflow (CWE-191): integer multiply may underflow below -128 model=<empty>
+FP CWE369_Divide_by_Zero__int_fgets_divide_03.c :: goodG2B1
    Division by potentially zero value
```

把新旧两侧的 TAC 打出来对读，差异一目了然：

```
==== goodG2B1（只修 TAC）====
--- block if_merge_3 ---
  data_3 = phi(data_1@if_then_1, data_2@if_else_2)   ← Phi 建出来了
--- block if_then_4 ---
  binop_2 = 100 / data_3                             ← 除数变成合并变量
```

⇒ **合并变量在下游是「不认识的值」**：常量传播折不出（比较运算符不折 ⇒ 死边不剪 ⇒ 两条臂的值不同 ⇒ UNKNOWN），Z3 也折不出（Phi 没有编码 ⇒ 定义链断掉 ⇒ 自由位向量）。

⇒ 结论不是「TAC 别修」，而是「**TAC 一改，凡是顺着定义链走的分析都会在 Phi 处断掉**」。这正是 4.3 / 4.4 补的那些东西。

**实测**：

| 套件 | 结果 |
|---|---|
| `fathom-tac` 全套（48 个测试类） | **326 项全绿**，0 失败 |
| `fathom-dfa` 相关门禁（43 个测试类） | **323 项全绿**，0 失败 |
| 新门禁的负控制（对着「只修 TAC」变体） | **5 项红**（如上），另有 4 项保持绿 |

### 5.1 一次「量具没测到该测的路」的教训

先做了一个小切片上的定向 A/B（`mini-cwe190` 语料，540 个文件，跑 `JulietMiniCwe190`）：

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧 | 522 | 207 | 18 | 333 |
| 新侧 | 522 | 207 | 18 | 333 |

**逐项完全相同** —— 改动在这个测量里**一点效果都没有**。

原因不在改动，在**这个驱动没有跑那条路**：`JulietMiniCwe190` 用的是 `DefaultCheckerRegistry.integerOverflowOnly()`，注册表里**只有 `IntegerOverflowChecker`**。而溢出检查器要用常量，是通过 `TaintChecker.r91PropagatedView(fn)` 去拿**跨函数**常量传播的结果 —— 那个 map 是 `TaintChecker.initEngine` 填的。**没有 TaintChecker 参与 ⇒ map 是空的 ⇒ 常量折叠这条路根本没被走到**（连本该有的旧行为也没有）。

⇒ 两个结论：

1. **这个定向测量不成立**，只能以全语料 A/B 为准（全语料用的是完整注册表，TaintChecker 在跑）。
2. 顺带记下一条**架构耦合**：`IntegerOverflowChecker` 的常量折叠能力**挂在 `TaintChecker` 的副作用上**。一个只跑溢出检查器的驱动，等于把常量折叠整条关掉了。这条耦合是「把 Plumb 的守卫/常量机制搬到 Fathom 时」该顺手拆掉的东西 —— 常量传播应该是引擎级的一遍，而不是某个检查器的副产品。

### 5.2 剪枝的第一版实现是坏的，而量具立刻指出来了

死边剪枝的第一版把死边记成「**分支所在块** → 目标块」，Phi 判定时拿「**Phi 的 incoming 前驱块** → merge 块」去查 —— 两者不是同一条边，**一次都匹配不上** ⇒ 剪枝从未生效。

全语料 A/B 跑了 95 个家族就给出了信号（这一版是**精度回归**，不是中性）：

| 家族 | 旧 TP/FP/FN/TN | 新 TP/FP/FN/TN |
|---|---|---|
| CWE191_Integer_Underflow | 4092 / **1496** / 630 / 3226 | 4094 / **2336** / 628 / 2386 |
| CWE369_Divide_by_Zero | 1042 / **270** / 434 / 1206 | 1044 / **504** / 432 / 972 |
| CWE124_Buffer_Underwrite | 160 / 337 / 3152 / 2975 | 160 / 353 / 3152 / 2959 |

⇒ **误报大幅上涨**。原因很清楚：TAC 修好之后 merge 有了 Phi，Phi 折叠把「两个值不同」判成 UNKNOWN，原先靠**不健全的 TAC**（merge 处丢了一条路径的值）侥幸成立的常量折叠失效了 ⇒ 一大批本该被常量折叠抑制的发现冒了出来。

⇒ 这说明**剪枝必须真的生效**，否则 TAC 修复就是净损失。改对之后（死边传递 + 边级判定，见 4.2）同一个文件的两个方向都验过：goodG2B1 被抑制、bad 变体仍报。

**教训**：这一版量具没有坏 —— 它照实报出了回归。坏的是实现，而实现坏了的表现是「该涨的地方涨了」。如果当时只跑那三个家族（CWE-476/690/457），这个回归完全看不见。

---

### 5.3 `DONE` 标记不等于「跑完了」

跑批脚本在所有 JVM 退出后写一个 `DONE` 标记。**但把 JVM 杀掉，它们也会退出** —— 于是脚本照样走到写标记那一步，标记看起来是「跑完了」，实际上那一轮的日志只写了一半。

本轮就撞上了：前两轮因为实现有 bug 被我停掉，`DONE` 标记留在了磁盘上；第三次跑批开始后，我的等待脚本一看到标记就以为跑完了 —— 而那一刻只有 10 个 JVM 还在跑，`b04`（CWE-190 家族）的日志只有最终大小的 12%。

⇒ **完成判据只能是完整性闸门**（两侧家族集合必须完全相同），标记只能当「脚本收尾了」的信号。本项目的闸门本来就查这件事（`abcheck.py`），这轮它照常把「少跑」挡下来了。

⇒ 操作上的教训：**每次重跑前把上一轮的 `DONE` 标记删掉**，否则等待脚本会立刻误判。

### 5.4 一条与代码无关的门禁失败：磁盘满了

`fathom-clang` 的模块门禁报了 **43～49 条**失败，错误是 `ModeledHeaders.materialize` 抛 `UncheckedIOException`（「Failed to materialize the modeled system headers」）。**单个测试类跑是绿的，整套扫描才红** ⇒ 不是断言问题。

查下来是**环境**：C 盘只剩 **31 MB** 空闲，`Files.createTempDirectory` 直接失败。

⇒ 判定「是不是 R269 引入的」，用的判据是**同一套扫描换引擎 class 重跑**：把 classpath 上的 TAC/DFA 换成 **HEAD** 的那两份，其余（`fathom-clang` 自己的 class、runner、语料）不变 ⇒ 失败数一样（43 条）⇒ **同样的现象 ⇒ 与本轮改动无关**。

处理：清掉本仓自己产生的临时物（6150 项、76.7 MB），并把本轮跑批的工作区挪到 D 盘（`java.io.tmpdir` 随 `TEMP` 环境变量一起过去）。

⇒ 教训：**门禁红先分清「代码坏了」和「环境坏了」**。这里的判据是「同一套量具换被测代码重跑」—— 现象相同就不是被测代码的问题。这一条与 5.0.1 的负控制是同一族：**先证明量具有分辨力，再信它的结论**。

### 5.5 「换一个 class 重跑」：把「哪个文件改坏了」变成一次可二分的事

4.6.13 定位根因时用到的办法值得单独记一笔，因为它把「几十个文件、几千行 diff」这种没法用眼睛扫的问题，变成了**可以二分的**。

做法：把 **HEAD** 的某一个 class（连同它的嵌套 class）复制到一个覆盖目录，把这个目录放到 **classpath 的最前面**，其余 class 全部用工作树的新版本。

* Java 的 classpath 是**先命中先赢** ⇒ 覆盖目录里的那个 class 赢，其余仍然测的是新代码。
* 一个文件 ⇒ 若干个 class（`Outer.class` + `Outer$Inner.class` …）⇒ 覆盖时要**按简单名匹配、带上 `$` 后缀**，漏掉嵌套 class 会得到一个编译期或运行期都很难看的错误。
* 效果是**单类粒度**的 A/B：覆盖哪个 class，finding 就回来 ⇒ 那个 class 就是嫌疑对象。

配套的第一刀是**模块粒度**的交叉：旧 `fathom-tac` + 新 `fathom-dfa`、旧 `fathom-dfa` + 新 `fathom-tac` 各跑一遍，一刀就能把「TAC 侧还是 DFA 侧」分开。

⇒ 这一条与 5.4 是同一族判据：**「换被测代码重跑」是一个可以复用的量具**。它不只回答「是不是我改坏的」，还回答「是哪一个文件改坏的」——**只要被测代码能按 class 切开**。

⇒ 反过来说：**当一个 bug 的定位成本高到要靠「读 diff」时，先问「能不能把被测代码按可覆盖的粒度切开」**。能切，二分；不能切（比如改动全在一个巨大的生成文件里），才需要别的办法。

### 5.6 另一个会话在我跑批期间重建了 `target/`：症状是「类发现失败」，不是「断言失败」

全语料跑批期间，另一个会话在同一工作区跑了一次根构建。Fathom 的 `target/classes` 在这台机器上是被**共享**的，那次构建把 `fathom-dfa/target/test-classes` 清空重建了一遍 —— 正好是我跑批的 classpath 的一部分。

**症状很有迷惑性**：DFA 门禁报的不是断言失败，而是

```
org.junit.platform.commons.JUnitException: TestEngine with ID 'junit-platform-suite' failed to discover tests
  Caused by: ClassNotFoundException: io.github.maijunsec.fathom.dfa.solver.R269PhiEncodingTest
```

⇒ 第一眼像是「我刚加的门禁类没编进去」。实际上那个 class **在磁盘上好好地躺着**（`javap` 能读、能反编译出两个方法）—— 它只是在被重写的那个瞬间被**读不到**了。11 条失败里全是同一个 `NoClassDefFoundError`，**没有一条是断言失败**。

**判定「是不是我改坏的」的办法**：先看失败的**种类**。类发现失败 ⇒ 环境；断言失败 ⇒ 代码。再用 5.5 的覆盖法交叉验证一次（把 HEAD 的 class 放最前面重跑，现象不变 ⇒ 与被测代码无关）。

**测量有没有被污染，要查的是「被测代码」有没有被动过**，而不是「classpath 上的目录有没有被动过」：

| 目录 | 最后写入时间 | 结论 |
|---|---|---|
| `fathom-dfa/target/classes`（**被测引擎**） | 21:36:48（我自己那次构建） | 没被动过 ⇒ **测量有效** |
| `fathom-tac/target/classes`（**被测引擎**） | 19:42:08（本轮之前） | 没被动过 ⇒ **测量有效** |
| `fathom-dfa/target/test-classes`（**非引擎类**） | 21:50:52（对方的构建） | 被动过，但内容等价（源没变） |

⇒ 这也解释了为什么「跑批期间禁止 rebuild」这条纪律不能只当耳边风：**被污染的不一定是你测的那部分**。这次侥幸只是测试桩被等价重写；下一次如果对方改了 `JulietSupport`，两侧的基线就会不一致，而**这种不一致在报告上完全看不出来**（两侧都跑完了、闸门也过了）。

⇒ 操作上的做法：**跑批前把非引擎 class 拷成一份快照**，重跑任何一批都用快照那份，不依赖工作区的 `target/`。

**这件事真的发生了，不是演练**：跑批的后半程，`b09` / `b10` / `b11` 三批**两侧全部死于类发现失败** —— 对方的构建正好在那三个 JVM 启动的瞬间清空了 `target/test-classes`：

```
Caused by: java.lang.ClassNotFoundException: io.github.maijunsec.fathom.dfa.checkers.juliet.JulietTestRunnerCwe620
```

（这一次的日志只有 **8674 字节**，正是 JUnit 打印用法错误的长度 —— 8674 这个数字本身就是个信号：**日志太短 = 根本没跑起来**。）

⇒ 这三批用**快照**重跑（`D:\fathom_tmp\tc_snap`，444 个 class、121 个 runner 类），两侧各重跑一遍，日志覆盖回原来的文件名；重跑前先把这三个坏日志留档成 `*.discoveryfail`。

⇒ 顺带一条：**完整性闸门不够**。两侧同时死掉同一批时，两侧的家族集合**依然相等** ⇒ 「两侧集合相同」这个判据看不出问题。⇒ 闸门还要加一条**绝对数量**的判据：每批的家族块数必须等于该批 runner 的个数（b01=3、b02=1、b03=6 …），两侧逐批核对。

### 5.7 根构建（9 个模块）：R269 的 7 个模块全绿，红在**别人的**范围里

跑批结束之后跑了一次根构建 `mvn -o -DskipTests test-compile`（跑批期间禁止 rebuild，见 5.6）：

```
[INFO] fathom ............................................. SUCCESS
[INFO] fathom-rules ....................................... SUCCESS
[INFO] fathom-parser ...................................... SUCCESS
[INFO] fathom-tac ......................................... SUCCESS
[INFO] fathom-clang ....................................... SUCCESS
[INFO] fathom-reporter .................................... SUCCESS
[INFO] fathom-dfa ......................................... SUCCESS
[INFO] fathom-style ....................................... FAILURE
[INFO] fathom-main ........................................ SKIPPED
[INFO] fathom-agent ....................................... SKIPPED
```

⇒ **R269 动过的模块（`fathom-tac` / `fathom-dfa`）与它们的下游（`fathom-parser` / `fathom-clang` / `fathom-reporter` / `fathom-rules`）全部编译通过。**

红的是 `fathom-style`，原因**不在本轮**：那个模块有 **43 个已改文件 + 一批新增文件**，是**另一个会话**的在途工作（它把 `AbstractStyleCheck` 的钩子签名换成了 `visit(IASTNode, StyleContext)`，而生成出来的那批 checker 还在实现旧的 `visit(IASTNode)`）：

```
[ERROR] .../checks/MutatingOverlappingRangeChecker.java:[42,22]
        io.github.maijunsec.fathom.style.checks.MutatingOverlappingRangeChecker is not abstract and does not
        override abstract method visit(IASTNode, StyleContext) in AbstractStyleCheck
```

⇒ **归属判定**（用 5.5 的办法）：失败文件**全部**落在对方的改动集合里（`?? fathom-style/src/main/java/io/github/maijunsec/fathom/style/checks/` 与 `M fathom-style/.../AbstractStyleCheck.java`），本轮**一行都没有动过** `fathom-style` ⇒ 与 R269 无关。

⇒ `fathom-main` / `fathom-agent` 的 SKIPPED 是 Maven 的**连带**（`-rf :fathom-style` 之后不再往下走），不是它们自己的问题。

⇒ 本轮**没有**去动对方的代码。理由与 5.6 相同：**别人的在途改动不是本轮的范围**，替他们改会让 diff 里混进无法审阅的东西。

---

## 6. 全语料 A/B

**两侧的量具**：同一套 runner（`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/` 下的
`AbstractJulietTestRunner` 子类），同一份语料（Juliet C/C++ 118 个 CWE 家族），
**只有被测引擎不同**：

| 侧 | 引擎代码 | 怎么来的 |
|---|---|---|
| 旧侧 | **完整 HEAD** | `git archive HEAD` 解出的干净树 + Maven 构建（引擎 class 在 classpath 最前） |
| 新侧 | 工作树 | HEAD + 本轮改动（21 个已改文件 + 2 个新增主类 `CfgLiveness` / `ConstantBranchFolder` + 7 个新门禁 + 测试桩的语料常量补全 + 本轮文档） |

> **两侧共用非引擎类**：runner、判定口径、以及测试桩 `JulietSupport` 都是**同一份**
> （来自仓库的 `fathom-dfa/target/test-classes`）。本轮改了测试桩
> （补上 Juliet `io.c` 里的六个常量定义，见 4.6.7），所以**两侧的基线都重测过**。
>
> **为什么旧侧又测了一遍**：本轮修到第九层（4.6.13）之后，工作树的 `target/test-classes`
> 又变了一次（新增 `R269ReverseTaintMergeEdgeTest`）。为了让两侧**共用同一份非引擎类**，
> 旧侧也用同一份 `test-classes` 重测了一遍 —— 旧侧日志是 `r269f4-old-bNN.log`，
> 新侧是 `r269f4-new-bNN.log`。
>
> **旧侧测了两次，两次逐家族一致**：`r269f3-old-*` 与 `r269f4-old-*` 的 **118 个家族
> 的 TP/FP/FN/TN 全部相同** ⇒ 这次测量是可复现的（跑批期间另一个会话重建过共享的
> `target/`，见 5.6）。

**闸门**：两侧各 11 批，三条判据同时成立才算 COMPLETE（`r269_gate_final.py`）：

1. 每批的家族块数**必须等于该批的 runner 个数**（b01=3、b02=1、b03=6、b04=6、b05=5、
   b06=21、b07=16、b08=37、b09=16、b10=6、b11=4）—— 只比「两侧家族集合是否相同」
   **看不出两侧同时死掉同一批**（见 5.6）；
2. 两侧的家族集合完全相同；
3. 不同家族数达到 118。

> **合并规则**：一个家族可能在两个批次里各有一个块（CWE-122 在 b02 与 b03、
> CWE-127 在 b03 与 b04 —— 「整目录」runner 与「子目录」runner），
> 取**文件数最多的那个块**。这条规则必须在**同一侧的全部日志之间**比较；
> 逐日志比较再让后一个日志覆盖前一个，会取到**小的那一块**（CWE-127 会从 3312 个文件
> 掉到 958 个文件）。

### 6.1 总数

| | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| 旧侧（HEAD） | 56938 | 26662 | 43842 | 74118 | 65.0% | 56.5% |
| 新侧（本轮） | 57716 | 25977 | 43064 | 74803 | 65.7% | 57.3% |
| **差值** | **+778** | **-685** | **-778** | **+685** | | |

家族数：118；**有差值的家族：16**。

### 6.2 有差值的家族

| 家族 | 旧侧 TP/FP/FN/TN | 新侧 TP/FP/FN/TN | 差值 | 取自 |
|---|---|---|---|---|
| CWE121_Stack_Based_Buffer_Overflow | 2457/1171/5414/6700 | 2538/1184/5333/6687 | TP+81, FP+13, FN-81, TN-13 | r269f4-old-b01.log |
| CWE122_Heap_Based_Buffer_Overflow | 2495/1224/7135/8406 | 2563/1252/7067/8378 | TP+68, FP+28, FN-68, TN-28 | r269f4-old-b02.log |
| CWE124_Buffer_Underwrite | 160/337/3152/2975 | 455/350/2857/2962 | TP+295, FP+13, FN-295, TN-13 | r269f4-old-b03.log |
| CWE126_Buffer_Overread | 542/357/1750/1935 | 541/370/1751/1922 | TP-1, FP+13, FN+1, TN-13 | r269f4-old-b03.log |
| CWE127_Buffer_Underread | 417/585/2895/2727 | 415/614/2897/2698 | TP-2, FP+29, FN+2, TN-29 | r269f4-old-b03.log |
| CWE134_Uncontrolled_Format_String | 3280/0/1640/4920 | 3430/0/1490/4920 | TP+150, FP+0, FN-150, TN+0 | r269f4-old-b04.log |
| CWE190_Integer_Overflow | 5501/3123/943/3321 | 5508/2628/936/3816 | TP+7, FP-495, FN-7, TN+495 | r269f4-old-b04.log |
| CWE191_Integer_Underflow | 4092/1496/630/3226 | 4170/1266/552/3456 | TP+78, FP-230, FN-78, TN+230 | r269f4-old-b05.log |
| CWE369_Divide_by_Zero | 1042/270/434/1206 | 1042/282/434/1194 | TP+0, FP+12, FN+0, TN-12 | r269f4-old-b07.log |
| CWE391_Unchecked_Error_Condition | 39/54/15/0 | 41/54/13/0 | TP+2, FP+0, FN-2, TN+0 | r269f4-old-b07.log |
| CWE416_Use_After_Free | 72/0/448/520 | 126/0/394/520 | TP+54, FP+0, FN-54, TN+0 | r269f4-old-b07.log |
| CWE563_Unused_Variable | 585/722/169/32 | 601/722/153/32 | TP+16, FP+0, FN-16, TN+0 | r269f4-old-b08.log |
| CWE675_Duplicate_Operations_on_Resource | 279/267/49/61 | 281/267/47/61 | TP+2, FP+0, FN-2, TN+0 | r269f4-old-b09.log |
| CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle | 206/180/28/54 | 208/180/26/54 | TP+2, FP+0, FN-2, TN+0 | r269f4-old-b10.log |
| CWE789_Uncontrolled_Mem_Alloc | 682/659/958/981 | 678/591/962/1049 | TP-4, FP-68, FN+4, TN+68 | r269f4-old-b10.log |
| CWE78_OS_Command_Injection | 5688/0/2112/7800 | 5718/0/2082/7800 | TP+30, FP+0, FN-30, TN+0 | r269f4-old-b10.log |

### 6.3 其余家族

其余 102 个家族逐项零差（TP/FP/FN/TN 全部相同）：

> CWE114_Process_Control、CWE123_Write_What_Where_Condition、CWE15_External_Control_of_System_or_Configuration_Setting、CWE176_Improper_Handling_of_Unicode_Encoding、CWE188_Reliance_on_Data_Memory_Layout、CWE194_Unexpected_Sign_Extension、CWE195_Signed_to_Unsigned_Conversion_Error、CWE196_Unsigned_to_Signed_Conversion_Error、CWE197_Numeric_Truncation_Error、CWE222_Truncation_of_Security_Relevant_Information、CWE223_Omission_of_Security_Relevant_Information、CWE226_Sensitive_Information_Uncleared_Before_Release、CWE23_Relative_Path_Traversal、CWE242_Use_of_Inherently_Dangerous_Function、CWE244_Heap_Inspection、CWE247_Reliance_on_DNS_Lookups_in_Security_Decision、CWE252_Unchecked_Return_Value、CWE253_Incorrect_Check_of_Function_Return_Value、CWE256_Plaintext_Storage_of_Password、CWE259_Hard_Coded_Password、CWE272_Least_Privilege_Violation、CWE273_Improper_Check_for_Dropped_Privileges、CWE284_Improper_Access_Control、CWE319_Cleartext_Tx_Sensitive_Info、CWE321_Hard_Coded_Cryptographic_Key、CWE325_Missing_Required_Cryptographic_Step、CWE327_Use_Broken_Crypto、CWE328_Reversible_One_Way_Hash、CWE338_Weak_PRNG、CWE364_Signal_Handler_Race_Condition、CWE366_Race_Condition_Within_Thread、CWE367_TOC_TOU、CWE36_Absolute_Path_Traversal、CWE377_Insecure_Temporary_File、CWE390_Error_Without_Action、CWE396_Catch_Generic_Exception、CWE397_Throw_Generic_Exception、CWE398_Poor_Code_Quality、CWE400_Resource_Exhaustion、CWE401_Memory_Leak、CWE404_Improper_Resource_Shutdown、CWE415_Double_Free、CWE426_Untrusted_Search_Path、CWE427_Uncontrolled_Search_Path_Element、CWE440_Expected_Behavior_Violation、CWE457_Use_of_Uninitialized_Variable、CWE459_Incomplete_Cleanup、CWE464_Addition_of_Data_Structure_Sentinel、CWE467_Use_of_sizeof_on_Pointer_Type、CWE468_Incorrect_Pointer_Scaling、CWE469_Use_of_Pointer_Subtraction_to_Determine_Size、CWE475_Undefined_Behavior_for_Input_to_API、CWE476_NULL_Pointer_Dereference、CWE478_Missing_Default_Case_in_Switch、CWE479_Signal_Handler_Use_of_Non_Reentrant_Function、CWE480_Use_of_Incorrect_Operator、CWE481_Assigning_Instead_of_Comparing、CWE482_Comparing_Instead_of_Assigning、CWE483_Incorrect_Block_Delimitation、CWE484_Omitted_Break_Statement_in_Switch、CWE500_Public_Static_Field_Not_Final、CWE506_Embedded_Malicious_Code、CWE510_Trapdoor、CWE511_Logic_Time_Bomb、CWE526_Info_Exposure_Environment_Variables、CWE534_Info_Exposure_Debug_Log、CWE535_Info_Exposure_Shell_Error、CWE546_Suspicious_Comment、CWE561_Dead_Code、CWE562_Return_of_Stack_Variable_Address、CWE570_Expression_Always_False、CWE571_Expression_Always_True、CWE587_Assignment_of_Fixed_Address_to_Pointer、CWE588_Attempt_to_Access_Child_of_Non_Structure_Pointer、CWE590_Free_Memory_Not_on_Heap、CWE591_Sensitive_Data_Storage_in_Improperly_Locked_Memory、CWE605_Multiple_Binds_Same_Port、CWE606_Unchecked_Loop_Condition、CWE615_Info_Exposure_by_Comment、CWE617_Reachable_Assertion、CWE620_Unverified_Password_Change、CWE665_Improper_Initialization、CWE666_Operation_on_Resource_in_Wrong_Phase_of_Lifetime、CWE667_Improper_Locking、CWE672_Operation_on_Resource_After_Expiration_or_Release、CWE674_Uncontrolled_Recursion、CWE676_Use_of_Potentially_Dangerous_Function、CWE680_Integer_Overflow_to_Buffer_Overflow、CWE681_Incorrect_Conversion_Between_Numeric_Types、CWE685_Function_Call_With_Incorrect_Number_of_Arguments、CWE688_Function_Call_With_Incorrect_Variable_or_Reference_as_Argument、CWE690_NULL_Deref_From_Return、CWE758_Undefined_Behavior、CWE761_Free_Pointer_Not_at_Start_of_Buffer、CWE762_Mismatched_Memory_Management_Routines、CWE775_Missing_Release_of_File_Descriptor_or_Handle、CWE780_Use_of_RSA_Algorithm_Without_OAEP、CWE785_Path_Manipulation_Function_Without_Max_Sized_Buffer、CWE832_Unlock_of_Resource_That_is_Not_Locked、CWE835_Infinite_Loop、CWE843_Type_Confusion、CWE90_LDAP_Injection

### 6.4 文件级的翻转普查

上表是**家族级**的差值。家族级会把「同一个家族里有的文件变好、有的文件变差」压成一行，
所以另做了一次**文件级**普查：把两侧每个家族里「命中集合」与「误报集合」都拉出来做集合差。

| | 个数 |
|---|---|
| 新增命中（HEAD 漏检 → 新侧报出） | **804** |
| 新增漏检（HEAD 报出 → 新侧不报） | **26** |
| 新增误报（HEAD 不报 → 新侧报出好变体） | **113** |
| 修好的误报（HEAD 报出好变体 → 新侧不报） | **798** |

⇒ 净效果：**TP +778 / FP −685 / FN −778 / TN +685**，与 6.1 的总数一致。

有翻转的家族共 16 个（与 6.2 一致），逐个家族的文件级计数：

| 家族 | 新增漏检 | 新增命中 | 新增误报 | 修好的误报 |
|---|---|---|---|---|
| CWE121_Stack_Based_Buffer_Overflow | 1 | 82 | 13 | 0 |
| CWE122_Heap_Based_Buffer_Overflow | 14 | 82 | 28 | 0 |
| CWE124_Buffer_Underwrite | 2 | 297 | 13 | 0 |
| CWE126_Buffer_Overread | 1 | 0 | 13 | 0 |
| CWE127_Buffer_Underread | 2 | 0 | 29 | 0 |
| CWE134_Uncontrolled_Format_String | 0 | 150 | 0 | 0 |
| CWE190_Integer_Overflow | 0 | 7 | 0 | 495 |
| CWE191_Integer_Underflow | 0 | 78 | 3 | 233 |
| CWE369_Divide_by_Zero | 2 | 2 | 12 | 0 |
| CWE391_Unchecked_Error_Condition | 0 | 2 | 0 | 0 |
| CWE416_Use_After_Free | 0 | 54 | 0 | 0 |
| CWE563_Unused_Variable | 0 | 16 | 0 | 0 |
| CWE675_Duplicate_Operations_on_Resource | 0 | 2 | 0 | 0 |
| CWE773_Missing_Reference_to_Active_File_Descriptor_or_Handle | 0 | 2 | 0 | 0 |
| CWE789_Uncontrolled_Mem_Alloc | 4 | 0 | 2 | 70 |
| CWE78_OS_Command_Injection | 0 | 30 | 0 | 0 |

这 113 个新增误报与 26 个新增漏检**逐个归因**在 8.1。

---

## 7. 与 Plumb 移植的关系

这一轮**没有**直接搬 Plumb 的代码，但它是那些移植的前置条件：

* Plumb 的守卫机制（`GuardTracker` + `GuardStore` + 谓词求解器）要在 CFG 上做「守卫 ⇒ 路径可达性」的推理，**前提是 CFG/SSA 是对的**。在 merge 处丢值的 TAC 上，任何路径敏感的分析都建不起来。
* 反过来，Plumb 的 `PathCondition` 是**谓词串**形状（`x >= 1`），Fathom 的 `PathCondition` 是**区间**形状（var → Range）。两者不通用；Fathom 这边真正缺的是「分支条件求常量 + 剪枝」，也就是本轮 4.2 补的那两行级别的能力。

⇒ 顺序是：**先修 TAC ⇒ 再把 Plumb 的守卫抑制机制搬到 Fathom 的求解器上**。

---

## 8. 本轮没有做的

* **没有**把 Plumb 的 `StructuralImply` / `GuardStore` / `GuardPredicateTranslator` 搬进来。它们依赖 Plumb 的谓词串 DSL 与直连 Z3，而 Fathom 的 Z3 层是「TAC 直连 Z3 AST（反射）+ 位向量」——两层不能互换。搬它们的前提是先把 Fathom 侧的「守卫 ⇒ 可达性」通路建起来（就是 4.2 做的这件事）。
* **没有**做完整的路径敏感数据流（逐块入口状态 + 多前驱 join + 不可达边传播）。现在做的是「平铺扫描 + 常量分支剪枝 + Phi 折叠」，够覆盖 Juliet 的 `staticReturnsTrue/False` 与 `5 == 5` 这一大类，但还不是真正的路径敏感。
* **没有**单独测量 4.1 与 4.2 各自的贡献 —— 两处是耦合的（Phi 折叠与死边剪枝只在有 Phi 之后才有意义），本轮按一个整体测量，文档里如实标注。
* **没有**把常量传播从 `TaintChecker` 的副作用里拆出来。溢出检查器要查常量，得先让 `TaintChecker` 跑过一轮（见 5.1）—— 这条耦合是「常量传播应该是引擎级的一遍」这件事的下一个着手点。
* **没有**把 Phi 编码做成**路径敏感**的。现在的编码是「每个 incoming 一个无约束布尔选择子」⇒ Z3 看到的是两条路径的**并集**。Juliet 那一大类里两条路径的值不同且一条不安全的形态（`phi(' ', 127)`）仍然会被报出来 —— 这是**保守**的方向（宁可多报不漏报），但代价是精度。要再进一步，得让选择子受路径条件约束（哪条边走 ⇒ 哪个 incoming 生效），那属于「真正的路径敏感数据流」。
* **没有**给别的检查器补 Phi 感知。本轮补了**量出来的**那几处（`IntegerOverflowChecker`、`OutOfBoundsChecker`，以及**事实引擎本身**：`DataFlowEngine.phiFact` 让 merge 变量的事实按**活边**合并）—— 另有若干检查器各自有一份私有的 `findSingleDef`（`Cwe190IntegerOverflowChecker`、`Cwe191IntegerUnderflowChecker`、`Cwe787OutOfBoundsWriteChecker`、`Cwe476NullPointerDereferenceChecker`、`Cwe125OutOfBoundsReadChecker`、`Cwe131IncorrectCalculationChecker` …），它们用 Phi 的方式都是「定义链止于 Phi ⇒ 判为非常量 ⇒ 保守不抑制」，**不会新增误报**，但会漏掉「Phi 目标恰好是守卫条件变量」的那类机会。这些是下一轮「把定义链查找收成一处共享实现」的候选。
* **没有**给 `OutOfBoundsChecker.resolveIndexConst` 加 Phi 分支。越界检查器这一侧本轮接了 `CfgLiveness` 的**四处** Phi 分支（`resolvePointerChain` / `defChainReachesCall` / `walkForCallResultBounds` / `addIndexDefConstraints`），**唯独漏了常量折叠这一处** —— 而这一处恰好是 78 个新增误报的来源（见 8.1 回归二）。下一轮补上时要带自己的 A/B。
* **没有**修 `ExpressionTranslator.widenByArithmeticOperands` 忽略**常量操作数类型**这件事：`widerPrimitive` 只看 `TacVar` 的类型，右操作数是 `TacConst` 时它当作「没有类型」，于是 `short - 1` 的结果类型被算成 `short` 而不是 C 语义里的 `int`（整型提升）。这是 TAC 的准确度缺陷，但**现有的检查器就是按现在这个「窄域算术」模型标定出来的**（`char` / `int` 家族一直如此），改它是一次语义变更，需要自己的 A/B 和一轮检查器重标定 ⇒ 单独排一轮，不夹在 R269 里。
* **没有**做「跨翻译单元的全局常量解析」。本轮补的是测试桩里的**语料常量**（`GLOBAL_CONST_*` / `global*`），它们在 Juliet 的 `io.c` 里定义、在被分析的 `.c` 里没有定义；引擎侧靠「全局常量表 + 函数内同名定义则遮蔽」来解决。**真正的**跨 TU 解析（分析整个程序再回灌每个 TU）还没有做 —— 跑批器一次只分析一个文件，跨文件的常量要等「引擎级的一遍常量传播」那件事（见 5.1 与 R270 计划）。
* **没有**把 `TacProgram.IR_VERSION` 之外的东西纳入版本管理：`IR_VERSION` 已从 `r251` 升到 `r269`（merge 的 Phi、整型宽度、do-while 的落边、全局表的字段都改了指令的含义），但它只是 `ScanRunner` 的**缓存键**，不参与任何判定 ⇒ 本轮的测量不受它影响。

### 8.1 剩下的四处已知回归（本轮量到了、定位到具体文件，没有修）

第 6 节的全语料 A/B 之后，相对 HEAD 一共剩下 **4 处已知回归**：**113 个新增误报** 与 **26 个新增漏检**（净效果仍是 **误报 −685 / 漏检 −778**）。四处的根因都已定位到**具体文件与具体流变体**，如实记在这里：

| 回归 | 机制 | 新增误报 | 新增漏检 |
|---|---|---|---|
| 一 | 条件是**函数调用**而不是常量 ⇒ 死臂没人知道 ⇒ merge 的 Phi 带着死臂的值 | 32 | 0 |
| 二 | `OutOfBoundsChecker.resolveIndexConst` **没有 Phi 分支** ⇒ 合并后的下标折不出常量 | 78 | 0 |
| 三 | 守卫是**二元表达式** ⇒ `CfgLiveness` 剪不掉那个块 ⇒ 路径条件层没把合并变量解成活边常量 | 3 | 0 |
| 四 | 合并后的值从「未知」变成「两个已知候选」⇒ 检查器跟着变精确 ⇒ 坏变体不再报 | 0 | 26 |

---

#### 回归一：条件是「调用」而不是常量 ⇒ 死臂根本没人知道（32 个误报）

语料的两个流变体把常量条件写成**函数调用**：

```c
/* 08 */ static int staticReturnsTrue() { return 1; }   if (staticReturnsTrue()) { ... }
/* 11 */ int globalReturnsTrue() { return 1; }           if (globalReturnsTrue()) { ... }
```

TAC 里条件是 `call_0 = staticReturnsTrue_0()` ⇒ 一个**调用结果**，不是常量 ⇒ 4.6.9 / 4.6.12 的折叠都碰不到它 ⇒ 死臂照旧是活的 ⇒ merge 的 Phi 依旧带着死臂的值。

落点（32 个）：

| 家族 | 个数 | 落点 |
|---|---|---|
| CWE369_Divide_by_Zero | 12 | `float_connect_socket_08/11`、`float_fgets_08/11`、`float_fscanf_08/11`、`float_listenSocket_08/11`、`float_rand_08/11`、`float_zero_08/11`（全是 `float_*`） |
| CWE127_Buffer_Underread | 16 | `char_alloca_cpy_08/11`、`char_declare_cpy_08/11`、`malloc_char_cpy_08/11`、`malloc_wchar_t_cpy_08/11`、`new_char_cpy_08/11.cpp`、`new_wchar_t_cpy_08/11.cpp`、`wchar_t_alloca_cpy_08/11`、`wchar_t_declare_cpy_08/11` |
| CWE122_Heap_Based_Buffer_Overflow | 2 | `CWE135_08.c`、`CWE135_11.c` |
| CWE789_Uncontrolled_Mem_Alloc | 2 | `malloc_char_fscanf_08.c`、`malloc_char_fscanf_11.c` |

⇒ 缺的是「**同一翻译单元内，返回常量的函数的摘要**」：函数体只有一条路径、返回一个字面量 ⇒ 它的返回值已知 ⇒ 调用点可以折成那个字面量。这件事本轮**没做**（它要一个函数级的摘要机制，比「折一个比较」大一个量级）。

⇒ `_11` 那一半还多一层：这几个 helper 定义在 Juliet 的 `io.c` 里，被分析的程序里**没有定义** ⇒ 就算做了摘要也认不出它。要让它可解，得把 `io.c` 的定义补进测试桩 `JulietSupport.C_HEADER` —— 而桩是**两侧共用的非引擎类**，改了它**两侧基线都要重测**。

---

#### 回归二：`OutOfBoundsChecker.resolveIndexConst` 没有 Phi 分支（78 个误报）

这一族语料（`CWE129_*` / `CWE839_*`）把「同一个文件里把各种常量条件各写一遍」做成了一族。它的好变体是 **goodG2B1 / goodG2G2** 形状：**好源 + 坏汇** —— 源给的是一个**合法**下标（`data = 7`），汇只检查下界（`if (data >= 0)`）。要让检查器闭嘴，就得知道下标**就是 7** ⇒ `7 < 10` ⇒ 在界内。

两侧的差别正好卡在这个「知道下标是 7」这一步上：

* **HEAD**：merge 处**没有 Phi** ⇒ 下标在使用点上没有「单一定义」⇒ 这一整条常量折叠路径**根本不被评估** ⇒ 不报（是蒙对的）。
* **新侧**：merge 处**有 Phi** ⇒ 下标有定义了 ⇒ `resolveIndexConst` 接手；但它只处理 `BinaryOp` / `Assign` / `Cast` / `UnaryOp(MINUS)`，**没有 Phi 分支** ⇒ 折不出常量 ⇒ 落到 Z3 的符号路径 ⇒ Z3 可以取 `data = 100` ⇒ 报越界。

落点（78 个）：

| 家族 | 个数 | 落点 |
|---|---|---|
| CWE121_Stack_Based_Buffer_Overflow | 13 | `CWE129_fgets_01/31`、`CWE129_fscanf_02..07,09,10,13,14,15` |
| CWE122_Heap_Based_Buffer_Overflow | 26 | 上面那 13 个的 `c_` 与 `cpp_` 两套 |
| CWE124_Buffer_Underwrite | 13 | `CWE839_fgets_01/31`、`CWE839_negative_02..07,09,10,13,14,15` |
| CWE126_Buffer_Overread | 13 | `CWE129_fgets_01/31`、`CWE129_fscanf_02..07,09,10,13,14,15` |
| CWE127_Buffer_Underread | 13 | `CWE839_fgets_01/31`、`CWE839_negative_02..07,09,10,13,14,15` |

⇒ 修法与越界检查器里**已经接上活边**的那四处同一形状：给 `resolveIndexConst` 加 Phi 分支 + 只跟 `CfgLiveness` 判出来的**活边**。这一族的好变体里活边只有一条（`data = 7`）⇒ 下标折成 7 ⇒ 在界内 ⇒ 不报。本轮**没做**。

---

#### 回归三：守卫是二元表达式 ⇒ `CfgLiveness` 剪不掉 ⇒ 路径条件层没把合并变量解成活边常量（3 个误报）

落点：`CWE191_Integer_Underflow__int64_t_min_postdec_15.c` / `int64_t_min_predec_15.c` / `int64_t_min_sub_15.c`（`switch(6)` / `switch(7)` 变体），误报在 `goodB2G1` 与 `goodB2G2` 两个函数上。

TAC dump 出来的形状（实测）：

```
BLOCK switch_exit_1 succ=[switch_dispatch_10]
    data_3 = phi(data_2@case_body_2, data_1@default_body_3, data_1@after_break_6)
BLOCK case_body_8 succ=[if_then_11, if_else_12]
    binop_0 = data_3 > -9223372036854775808
    if binop_0 goto if_then_11 else goto if_else_12
BLOCK if_then_11 succ=[if_merge_13]
    binop_1 = data_3 - 1
```

* `CfgLiveness` 按常量选择值把 `default_body_3` / `after_break_6` 判为死臂 ⇒ 活边只剩 `case_body_2` ⇒ `data_3` 的值 = `LLONG_MIN`。
* 但守卫 `binop_0 = data_3 > -9223372036854775808` 是**二元表达式**、不是字面量 ⇒ `CfgLiveness` 剪不掉 `if_then_11` ⇒ 「`data - 1` 会不会真的执行」**完全取决于路径条件这一层**能否把守卫消解。
* HEAD 没有这个 Phi，`data` 在使用点上是一个普通赋值 ⇒ 守卫直接可算 ⇒ 不报。

⇒ 与回归二**同源**：**「消费 Phi 的那一层只认 `Assign` / `Cast` / `UnaryOp` / `BinaryOp`，没有把 Phi 解成活边的常量」**。越界检查器缺的是 `resolveIndexConst`，溢/下溢检查器缺的是路径条件里对 Phi 的解包。本轮**没做**。

---

#### 回归四：合并后的值从「未知」变成「两个已知候选」⇒ 坏变体不再报（26 个漏检）

**22 个是 `_12` 流变体**（`Flow Variant: 12 Control flow: if(globalReturnsTrueOrFalse())`）：

| 家族 | 个数 | 落点 |
|---|---|---|
| CWE122_Heap_Based_Buffer_Overflow | 14 | `CWE135_02..07,09,10,12,13,14,15`、`c_CWE129_fscanf_12.c`、`cpp_CWE129_fscanf_12.cpp` |
| CWE124_Buffer_Underwrite | 2 | `CWE839_fscanf_12.c`、`CWE839_negative_12.c` |
| CWE127_Buffer_Underread | 2 | `CWE839_fscanf_12.c`、`CWE839_negative_12.c` |
| CWE121_Stack_Based_Buffer_Overflow | 1 | `CWE129_fscanf_12.c` |
| CWE126_Buffer_Overread | 1 | `CWE129_fscanf_12.c` |
| CWE369_Divide_by_Zero | 2 | `int_fscanf_divide_12.c`、`int_fscanf_modulo_12.c` |

这个 helper **返回 true 或 false（不是常量）**，所以两条臂都真的可达，合并后的值本来就有两个候选。

HEAD 报它们、新侧不报，是因为 HEAD 的 merge 处**没有 Phi**（值是「未知」⇒ 检查器只能按「可能越界」处理 ⇒ 报了）；新侧有了 Phi 之后，值变成「两个具体候选」⇒ 检查器反而能判出「两个候选都不越界/都不为零」⇒ 不报了。

⇒ 这一处是 **Phi 让精度提高之后的副作用**：合并值从「未知」变成「两个已知候选」之后，检查器的判断跟着变精确了，而 Juliet 期望的是「坏变体必须报」。真正的修法是**让检查器知道这两个候选各自的前置条件**（哪个分支写进去的），也就是 8 节第一条说的「路径敏感数据流」—— 本轮没有做。

> 其中 `CWE135_02` 这一条的机制已经用 **classpath 覆盖法**钉死到 `StringBoundTracker.phiBound`：R269 新增的 `phiBound` 让合并指针拿到界（活边最小界），于是索引被证明「在界内」而不报；但那个界把 **`wchar_t` 缓冲区的元素个数当成了 `strlen` 的返回值**（`strlen` 读宽缓冲区在第一个 NUL 字节处停下，返回 1 而非 50）⇒ 分配被算大 ⇒ 真实堆溢出被掩盖。⇒ 需要**元素类型建模**（`strlen` 的返回单位是字节，缓冲区的长度单位是元素），本轮未改。

**另外 4 个在 CWE789_Uncontrolled_Mem_Alloc**：`new_char_connect_socket_17.cpp`、`new_char_listen_socket_17.cpp`、`new_wchar_t_connect_socket_17.cpp`、`new_wchar_t_listen_socket_17.cpp`（`for` 循环变体）。这 4 个在 HEAD 侧**是误报**（只报了 good 变体），新侧一个都不报 ⇒ 净效果是「误报变成漏检」。同族的 C 版本（`malloc_char_*_17.c`）在两侧都被修好了 ⇒ 差异落在 **C++ 命名空间 + `new char[data]` + `size_t`** 这条组合上；**具体断点本轮没有查清**，如实标注。

---

#### 一句话

四处回归里，**回归二与回归三是同一个病**：R269 让 merge 处有了 Phi，而**消费 Phi 的那一层**（越界检查器的常量折叠、溢/下溢检查器的路径条件）只认 `Assign` / `Cast` / `UnaryOp` / `BinaryOp`，**没有把 Phi 解成活边的常量**。⇒ 下一轮的第一件事是给这两处补 Phi 分支 + 接活边；回归一要的是函数级常量返回摘要；回归四要的是真正的路径敏感数据流。
