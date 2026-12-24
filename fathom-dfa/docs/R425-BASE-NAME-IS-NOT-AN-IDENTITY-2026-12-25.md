# R425：*基名不是身份* —— 循环守卫与长度表都按**名字**认变量

> 轮次：R425。日期：2026-12-25。上一轮：[R424](./R424-STRING-LENGTH-COPY-SIZE-2026-12-24.md)
> 主题：字符串长度的那个读取器，有**两处**把变量的**基名**
> （`TacVar.name()`）当成了变量的**身份**：
> 一处是**走链的循环守卫**，一处是**长度表**。
> ⇒ 一处让走链**提前断了**（于是**分配点**的大小拿不到），
> 一处让**两个不同的局部变量共用一条界**（长的那个被短的量）。
>
> 本轮动的是**读取器**（IR 形状**不变** ⇒ **IR 版本不动**），
> 两侧**各带各的引擎**（旧侧是 R424 的引擎）。
> R424 的留账里写着的下一步机制（**`alloca` 出来的宽缓冲区，
> 元素数没人知道**）**不在本轮**：它需要的是**另一个**机制
> （**字节数 ⇒ 元素数**），本轮只把**身份**这件事钉死。

## 1. 观察：**同一个基名**，**两个变量**

### 1.1 探针一：走链**提前断了**

```c
// tmp/r425/probe/r425_wide_alloca.c
void r425_narrow_alloca(void) {
    char *data = (char *)alloca(100);   /* 一百个字符 */
    char dest[50] = "";
    strncat(dest, data, strlen(data));  /* 拷一百个字节进五十字节 */
}
```

拷贝的大小是 `strlen(data)`，而 `data` 的长度就是**那次分配的大小**
⇒ 这是一条**该报的**溢出。

| | 旧侧（R424 引擎） | 新侧（R425 引擎） |
| --- | --- | --- |
| `FINDINGS` | **0** | **1** |
| `r425_narrow_alloca`（一百进五十） | 无 ❌ | ✅ |
| `r425_narrow_alloca_fits`（四十进五十） | 无 ✔ | 无 ✔ |

★ 两个孪生只差**分配的大小** ⇒ 旧侧**两个都不报**
⇒ 「长度不可知」⇒ 静默。

### 1.2 形状：**长度要从**分配点**拿**

TAC（探针 `tmp/r425/probe/r425_wide_alloca.c`）：

```
call_0 = ALLOCA_0(100)
cast_0 = (char*) call_0
data_0 = cast_0
dest_0 = alloca char[50], dest
call_1 = strlen_0(data_0)          ← ★ 大小是这次调用的结果
call_2 = strncat_0(dest_0, data_0, call_1)
```

要回答「`data_0` 有多长」，走链得**穿过** `call_1` ⇒ 走到 `data_0`
⇒ 走到 `cast_0` ⇒ 走到 `call_0`（那次 `alloca`）⇒ 那里有**一百**。

### 1.3 ★ 循环守卫**按基名** ⇒ 把**第二次调用**当成了回头路

走链的**循环守卫**（`StringBoundTracker` 的 `visited` 集合）
记的是 `v.name()` —— **基名**。

而 **TAC 给每个调用结果起同一个基名 `call`**：

```
call_1 = strlen_0(data_0)     ← 走链从这里进来，先把 "call" 记进 visited
...
call_0 = ALLOCA_0(100)        ← 走到这里，基名也是 "call"
                              ⇒ ⇒ 守卫说「回头了」⇒ 走链在这里断掉
```

⇒ 走链**差一步**就到了分配点 ⇒ 长度不可知 ⇒ 静默。

★ 这和 R424 那条是**同一个根因的两面**：
R424 是**调用结果**共用基名 `call`（撞出来的报告），
R425 是**循环守卫**共用基名 `call`（**走链提前断**）。

### 1.4 探针二：**两个局部变量**，**一条界**

```c
// tmp/r425/probe/r425_shadow.c
void r425_shadow(void) {
    char data[100];
    memset(data, 'A', 99);      /* 九十九个字符 */
    data[99] = '\0';
    {
        char data[10];          /* ← 同名，但**不是同一个变量** */
        memset(data, 'B', 9);
        data[9] = '\0';
    }
    char dest[50] = "";
    memcpy(dest, data, strlen(data));   /* 拷九十九个字节进五十字节 */
}
```

TAC 给它们 `data_0` 和 `data_1` —— **基名相同，版本不同**。

| | 旧侧 | 新侧 |
| --- | --- | --- |
| `r425_plain`（没有遮蔽） | **报** ✅ | 报 ✅ |
| `r425_shadow`（有遮蔽） | **无** ❌ | **报** ✅ |

★ 长度表**按基名建键** ⇒ 两个变量**共用一条界**
⇒ 而**一个集合的界是最紧的那条** ⇒ 九十九个字符的那条
被**九条**量 ⇒ 真的溢出**没报**。

## 2. 诊断与修法（**读取器**，IR 版本不动）

### 2.1 两处诊断

| # | 诊断 | 位置 |
| --- | --- | --- |
| ① | **循环守卫按基名** ⇒ **所有调用结果**共用一个身份 ⇒ 走链**提前断** | `StringBoundTracker` 的 `visited` |
| ② | **长度表按基名建键** ⇒ **两个同名**的局部变量共用一条界 ⇒ 长的那个被短的量 | `StringBoundTracker` 的 `strlenByName` / `wcslenByName` |

★ ② 是 R424 那条（**基名碰撞**）的**下一层**：
R424 治的是「**由调用定义的值**不许退回那张表」，
**长度表本身**还是按基名建键的 ⇒ **同名**的局部变量仍然共用一条界。

### 2.2 修法：**身份要带版本**

- **变量在一个函数里的身份是「基名 + 版本」**（`name_version`）
  —— 这正是 TAC 自己打印的形式（`TacVar.toString()`，
  但**不用**它：它还带着跨 TU 的全局版本号，而**同一函数里**
  版本号就够了）。
- **循环守卫**改记 `name_version`
  ⇒ 第二次调用**不再**是回头路 ⇒ 走链能走到**分配点**。
- **长度表**加一张**带版本的**孪生表（`strlenByVar` / `wcslenByVar`），
  **先问它**；**按基名的那张留作兜底**
  ⇒ **今天报的今天还报**（兜底那张答的仍是老答案）。

## 3. ★ 两处是**同一个机制**的两面

| | 谁共用基名 | 后果 |
| --- | --- | --- |
| R424 | **调用结果**（`call`） | 撞出来的报告（**误报**） |
| R425 ① | **调用结果**（`call`） | 走链提前断（**漏报**） |
| R425 ② | **同名局部变量**（`data`） | 共用一条界（**漏报**） |

⇒ 判据：**凡是用名字当身份的地方，都要问「这个名字下有几个东西？」**
⇒ 答案不止一个 ⇒ 那就不是身份。

## 4. 测量

### 4.1 能力矩阵：928 半格，SAME 926 / CHANGED 2

本轮两格（CWE-119，**越界侧**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c119-r425-alloca-buffer` | 大小是**一次分配**的字符串的长度 | 1 | 0 | 0 ❌ |
| `c119-r425-shadowed-local` | 源是**两个同名**局部变量里的**外面**那个 | 1 | 0 | 0 ❌ |

- 两个报告半边 **0→1**（找回两条真阳性：
  **分配点**的大小第一次走到了拷贝的大小上；
  **同名**的两个变量第一次各拿各的界）；
- **安静半边 0→0**（同形状孪生：只差**分配的大小**／**写了多少字符**）；
- 本轮占 **4 个半格**（两格 × 两半）⇒ 其余 **924 半格逐格未动**。

★ 本轮的变动全部落在**本轮的格**上，其余 924 半格逐格未动。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      3115 tests found           ]
[         3 tests skipped         ]
[      3102 tests successful      ]
[         7 tests failed          ]
```

红项（7 条）：

```
=> org.opentest4j.AssertionFailedError: case c119-r425-alloca-buffer-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the buffer holds a hundred characters and the destination holds fifty, so the copy overflows - and the length of an allocated buffer is the size of the allocation, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the outer buffer holds ninety-nine characters and the destination holds fifty, so the copy overflows - and the inner buffer's nine characters say nothing about it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the buffer holds a hundred characters and the destination holds fifty, so the copy overflows - and a name that a loop gives several versions to still carries one bound, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-allocabuffer-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r425-alloca-buffer-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c119-r425-shadowed-local-report (CWE-119) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      3115 tests found           ]
[         3 tests skipped         ]
[      3109 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       383 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 新 侧**：

```
[       383 tests found           ]
[         0 tests skipped         ]
[       383 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 4.3 家族普查

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
CWE121_OOB        495        260        258         44         45       2       1
CWE122_OOB        593        324        324         77         77       0       0
CWE124_OOB        205        154        154          1          1       0       0
CWE126_OOB        146        103        103         11         11       0       0
CWE127_OOB        205        172        172         17         17       0       0
CWE247_ALL         18          0          0          0          0       0       0
CWE256_ALL         96          0          0         44         44       0       0
CWE390_ALL         90          0          0         18         18       0       0
CWE400_ALL        720          0          0        327        327       0       0
CWE427_ALL        480          0          0        230        230       0       0
CWE459_ALL         36          0          0          0          0       0       0
CWE476_NULL       348          0          0          0          0       0       0
CWE506_ALL        158          0          0          0          0       0       0
CWE534_ALL         36          0          0          0          0       0       0
CWE606_ALL        480          0          0        220        220       0       0
CWE675_ALL        192         27         27         72         72       0       0
CWE690_NULL       960          0          0          0          0       0       0
CWE773_ALL        144          6          6         49         49       0       0
CWE775_ALL        144          0          0         50         50       0       0
FLOW17_ALL       1603         10         10        403        403       0       0
--------------------------------------------------------------------------------------------
TOTAL            7149       1056       1054       1563       1564       2       1
lost a TP: 0   lost an FP: 0
```

**7149 个桶**：+TP=2、+FP=1、丢 TP=0、丢 FP=0。

**语料上动的家族**（1 个）：CWE121_OOB。

本轮的新判定在语料上**确实触发**了。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

★ **两个桶动了**（CWE121），都是 `alloca` 出来的缓冲区：

| 桶 | 旧侧 | 新侧 | 机制 |
| --- | --- | --- | --- |
| `CWE806_char_alloca_memmove_21` | 沉默 | **TP=1、FP=0** | 填充**在本文件**里 ⇒ 长度**精确** ⇒ **好侧不报** |
| `CWE806_char_alloca_memcpy_43` | 沉默 | **TP=1、FP=1** | 填充在**另一个函数**里（流 43：C++ 引用）⇒ 只看得见**容量** ⇒ 报的是**最坏情况** ⇒ **好侧也被报** |

⇒ 一条**干净的**真阳性（好侧安静），
一条**最坏情况**的（换回来一条真阳性，也换来一条误报）
⇒ **数出来，不藏**。
⇒ 这和 R424 的**窄侧**跨文件族是**同一种交换**：
**看得见容量**的族，报的是**最坏情况**。

### 4.4 口径等价

```
families compared: 20   identical: 20
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1503 failures=0 errors=0 skipped=0
  cases                    1469
  as-expected              1437
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **`alloca` 出来的宽缓冲区，它的**元素数**仍然没人知道**：
  表里只有**字节数**（`ALLOCA(400)`），而**元素大小只有 cast 之后才知道**
  ⇒ 宽侧的 `wcslen` 仍然不可知 ⇒ R424 记下的那两个桶（CWE121 的
  `CWE806_wchar_t_alloca_ncat_62`、`CWE806_wchar_t_alloca_ncpy_43`）
  仍然是**沉默**的。
  ⇒ 下一步的机制：**`alloca` 的字节数 ⇒ 缓冲区的元素数**，
  记进**宽的那张表** ⇒ **宽侧**就能像**窄侧**那样被量。
  ★ 本轮把**走链**修通了（分配点**够得着**了），
  差的就是**那一步换算** ⇒ 这两件事是**两件事**。
- **长度表仍然按基名建键**（诊断②只治了**先问带版本的**那一层）：
  带版本那张**没有**答案时，兜底那张**仍**按基名答
  ⇒ 两个同名变量**只有一条**记录时，答的**仍**是那一条
  ⇒ 那是**保守**方向（取最紧）⇒ 留账。
- **`strnlen(x, n)` 不算**：它给的是「长度**封顶**在 n」⇒ 那是**两个事实**的合流
  ⇒ 本轮**不算** ⇒ 那一族**仍然沉默** ⇒ 留账。
- **上界是上界**：跟踪器给的是**最多**多长 ⇒ 报告的判据是
  「**最坏情况装不下**」⇒ 与**同函数**的检查**同一把尺子**。
- **跟踪器的 `upperBoundForMemcpy` 是死代码**（全仓没有调用者）⇒ 留账。

## 6. 落点

| 文件 | 作用 |
| --- | --- |
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/StringBoundTracker.java` | 循环守卫与长度表改用**带版本**的身份；带版本的表**先问**，基名那张**兜底** |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R425MatrixCases.java` | **新**：矩阵第一百一十二版（2 格） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R425BaseNameIsNotAnIdentityTest.java` | **新**：本轮的定向用例（6 例） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/RuleMiniCases.java` | CWE-119 规则用例（大小是**分配点**的长度） |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/MiniCases.java` | 接线新格 |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java` | 格数 454→456、本轮绿断言 |
| `fathom-dfa/scripts/r270_mini_case_baseline.txt` | 闸门基线 |
