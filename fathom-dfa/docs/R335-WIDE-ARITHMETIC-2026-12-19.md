# R335 宽侧要认指针算术

## 1. 这一轮改了什么

R334 结束的时候，矩阵里留了一笔账：宽侧（`NullPtrDereferenceChecker`）
**看不见指针算术**。

同一个形状有两种降法：

```c
char c = data[0];      /*  gep_0 = gep data_0, 0      load_0 = *(gep_0)  */
char c = *(data + 1);  /*  binop_0 = data_0 + 1       load_0 = *(binop_0) */
```

宽侧的 sink 只认 `GetElementPtr` 那种降法 ⇒ **第二种形状根本没走到
sink** ⇒ 整条缺陷**消失**（不是「报错」，是「不报」）。

窄侧能报：它问的是**读经过的那个指针**，而解析基址的读取器
（`analyze/pointer/AddressBases`）**两种降法都认**。

⇒ R335 的任务：**宽侧也用那个读取器**。

### 1.1 改法：读取器调一次，两个问题各问各的

宽侧要问的两件事：

1. 「这个地址的**基址**是不是空指针？」⇒ 该报。
2. 「这个地址的**基址**是不是已知非空？」⇒ 不该报（R334 的那件事）。

⇒ 基址**只解析一次**，两个问题共用这个答案：

```java
TacOperand through = AddressBases.pointerThrough(fn, tv);
// 1. 基址在空集合里 ⇒ 这是一次空指针解引用
if (through instanceof TacOperand.TacVar baseVar
        && !baseVar.toString().equals(tv.toString())
        && nulls != null && nulls.contains(baseVar.name())) {
    nullCheckPassed = true;
}
// 2. 基址在 safe 集合里 ⇒ 程序自己守住了 ⇒ 不报
if (through instanceof TacOperand.TacVar baseVar
        && safe != null && safe.contains(baseVar.toString())) {
    return;
}
```

⚠️ **一个指针不是「由指针造出来的」时，它就是它自己的基址**
（`through == tv`）⇒ 第一问跳过 ⇒ 这类指针的空性由**事实表**
（`own` / `places`）回答，**行为不变**。

### 1.2 探针实测（10 个形状，`tmp/r335/probe/Shapes335.java`）

| 形状 | 旧侧（宽侧） | 新侧（宽侧） | 判读 |
|---|---|---|---|
| 1. `data = NULL; c = *(data + 1);` —— 算术，**没有检查** | **不报** | **报** | ✚ **新真阳性** |
| 2. `data = NULL; if (data != NULL) { c = *(data+1); }` | 不报 | 不报 | 被守住的读，仍然安静 |
| 3. `char **p = NULL; c = p[0][1];` —— **嵌套**步 | 报 2 | 报 2 | 不变 |
| 4. `char *arr[2]; arr[0] = NULL; c = arr[0][1];` —— **地方**里的空 | 报 1 | 报 1 | 不变 |
| 5. `data = malloc(4); c = *(data + 1);` —— 分配器，**没有检查** | **不报** | **报** | ✚ **新真阳性** |
| 6. `data = NULL; c = data[0];` —— GEP 形状 | 报 1 | 报 1 | 不变 |
| 7. `data = NULL; if (data != NULL) { c = data[0]; }` | 不报 | 不报 | 对照 |
| 8. `data = NULL; c = data[1];` —— GEP，下标 1 | 报 1 | 报 1 | 不变 |
| 9. `char **p = NULL; if (p != NULL) { c = p[0][1]; }` | 报 1 | 报 1 | 不变 |
| 10. `data = NULL; c = data[0]; d = *(data + 1);` —— 两种形状 | 报 1 | 报 **2** | ✚ 算术那一条也报出来了 |

**SAME 7 / CHANGED 3** —— 三处变化**全是新增真阳性**，**没有一条误报
被带进来**（形状 2 仍然安静）。

---

## 2. 缺口与边界

### 2.1 嵌套步：里面的指针值未知

```c
char **p = NULL;
char c = p[0][1];
```

宽侧报 2 条（`p[0]` 那个读 + `p[0][1]` 那个读）。第二条的基址是
`load_0` —— **一个读出来的值**，不是名字 ⇒ 它不在空集合里 ⇒ 宽侧
按「可能为空」报。

这条**说得过去**：`p[0]` 的值未知，`p[0][1]` 就是一次**可能**的空指针
解引用。窄侧也报（4 条）。

### 2.2 地方里的空：宽侧看不见

```c
char *arr[2];
arr[0] = NULL;
char c = arr[0][1];
```

`arr[0]` 的**值**是空 ⇒ `arr[0][1]` 是真的空指针解引用。

**窄侧看得见**（它有**地方模型** `NullPlaces`：一个地方持有的空会流到
从它读出来的值）—— 报 2 条。

**宽侧看不见**：第二条的基址是 `load_0`，一个**读出来的值**；宽侧的
空集合是**按名字**记的，`load_0` 不在里面。

⇒ 这是宽侧的**建模缺口**（它没有地方模型），不是本轮该补的。

### 2.3 剩下的 4 个宽侧误报（约定分歧）

`null_check_after_deref` 好侧的 `good1` / `good2`：**不检查 malloc 的
结果就解引用**。引擎说「malloc 可能返回 null」——这是对的；Juliet 的
好侧约定是「没到这里就说明指针不是 null」。⇒ **不动**。

---

## 3. 测量

### 3.1 矩阵（第二十二版，4 格 / 8 例）

矩阵：**190 格**（第二十二版新增 4 格 / 8 例）。

| 格 | 报告半边 | 安静半边 | 旧侧 |
|---|---|---|---|
| `c476-r335-wide-arithmetic` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r335-wide-arithmetic-alloc` | 1 ✔ | 0 ✔ | ✘ |
| `c476-r335-wide-mixed-forms` | 2 ✔ | 0 ✔ | ✘ |
| `c476-r335-wide-arithmetic-store` | 1 ✔ | 0 ✔ | ✘ |

**第二十一版的账还掉了**：`c476-r334-wide-arithmetic-report` 从
**KNOWN_GAP** 变成 **AS_EXPECTED / 1 条** —— R334 写下的那个「宽侧
看不见算术形状」的沉默，现在没了。

矩阵的欠账集合从 3 条缩回 **2 条**。

### 3.2 单元测试

新增 3 条（`NullPtrDereferenceCheckerTest`）：算术形状的**读**要报、
**被守住的**算术读要安静、算术形状的**写**要报。

### 3.3 CWE-476 家族测量（**宽侧**单独跑，16 文件 / 6 变体）

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧（HEAD `6a4ba0e`） | 16 | 4 | 0 | 12 |
| **新侧（工作树）** | 16 | 4 | 0 | 12 |


⇒ **两侧逐位相同**：这个家族里**没有指针算术形状**（Juliet 的 CWE-476
写的都是 `data[0]`），所以宽侧家族数字**不动**。

### 3.4 窄侧家族测量（不变）

| | TP | FP | FN | TN |
|---|---|---|---|---|
| 旧侧（HEAD `6a4ba0e`） | 16 | 7 | 0 | 9 |
| **新侧（工作树）** | 16 | 7 | 0 | 9 |


⇒ 两侧逐位相同：窄侧本来就能看见算术形状，本轮没碰它。

### 3.5 语料抽样（19 文件 / 8 家族）

  findings: old=258 new=258
  by finding (file + message): added=0 removed=0


⇒ **old=258 → new=258，added=0 / removed=0** —— 19 个文件**逐条相同**。

⚠️ 这**不是**增益的证据，是**不回退**的证据：这段语料里**没有**指针
算术的空指针解引用（Juliet 的 CWE-476 用的是 `data[0]`），所以新能力
在这里**无事可做**。

增益的证据在**自写用例**上：10 个形状的探针（SAME 7 / CHANGED 3，三处
变化全是新真阳性）、矩阵第二十二版的 4 格 / 8 例、3 条单元测试，
以及旧侧在它们上面**9 处红**。

⇒ 这一轮的性质与前几轮不同：前几轮是「**减**误报」（语料数字会动），
这一轮是「**加**真阳性」，而语料里没有这个形状。

### 3.6 旧侧构造与模块套件

这一轮**只改了 1 个检查器**（IR 没动）⇒ 旧侧是 **HEAD 的 1 个文件**
（`NullPtrDereferenceChecker`）编进新树的副本。两棵树的 class 差异
**3 个**（外加两个内部 record），`build_old_side.py` 会核对。

| | 找到 | 跳过 | 成功 | 失败 |
|---|---|---|---|---|
| 新侧（工作树） | 2362 | 3 | 2356 | 0 |
| 旧侧（HEAD `6a4ba0e`） | 2362 | 3 | 2347 | 9 |

旧侧的红，全部落在新能力上：

* org.opentest4j.AssertionFailedError: case c476-r335-wide-arithmetic-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c476-r334-wide-arithmetic-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: a dereference through `data + 1` of a null pointer must be reported ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: a write through `data + 1` of a null pointer must be reported ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c476-r334-wide-arithmetic-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c476-r335-wide-arithmetic-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
* org.opentest4j.AssertionFailedError: case c476-r335-wide-arithmetic-alloc-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0
* org.opentest4j.AssertionFailedError: case c476-r335-wide-mixed-forms-report (CWE-476) expected 2 finding(s) but got 1: PointerUse reached MaybeNull ==> expected
* org.opentest4j.AssertionFailedError: case c476-r335-wide-arithmetic-store-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0


### 3.7 mini-case 库存与门禁

suite: tests=950 failures=0 errors=0 skipped=0
cases                    916
as-expected              879
known-gaps               30
known-false-positives    7
GATE PASSED: the suite is green and nothing moved


基线已刷新（`r270_mini_case_baseline.txt`，保持 **LF** 行尾）：
916 / 879 / 30 / 7。

+8 = 第二十二版的 4 格 × 2 半边；而**缺口从 31 缩回 30** —— R334 写下的
那个「宽侧看不见算术形状」被**还掉**了。

### 3.8 全仓编译

`mvn.cmd -o -f pom.xml test-compile` ⇒ **BUILD SUCCESS**（全仓 10 个模块）。


---

## 4. 下一轮的靶子

1. **宽侧没有地方模型**：地方里持有的空（`arr[0] = NULL; arr[0][1]`）
   宽侧看不见，窄侧看得见 ⇒ 宽侧要一份「地方」的视图。
2. **初始化在别的块里**：S3（就地非空初始化）只看**同一个块**，所以
   `data = "Good";` 在别的块里时看不见 ⇒ 窄侧还剩 **2 个**误报
   （`char_02` / `wchar_t_02` 的 `goodG2B1` / `goodG2B2`）。
3. **一个缺陷报在两条指令上**：窄侧的元素读在**步**和**读**各报一次
   （`A:gep:` 与 `A:load:`）—— 同一个地方，只该有一条。
4. **前端 `sizeof(<指针类型>)` 大小算错**：`sizeof(char *)` 被算成 1。
5. CWE-191 / 404 / 338 家族「该出的规则没出」；121/122 缓冲溢出、
   23/36、457/761/787/788、资源泄漏、并发、MISRA、符号执行、性能方向。
