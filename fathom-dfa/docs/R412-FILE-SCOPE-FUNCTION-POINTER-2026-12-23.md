# R412：*回调住在**文件作用域** —— 缺口不在分析侧，在**前端***

> 轮次：R412。日期：2026-12-23。上一轮：[R411](./R411-FUNCTION-POINTER-RESULT-2026-12-23.md)
> 主题：回调是一个**文件作用域**的函数指针 ⇒ 它是**整个程序的一个对象** ⇒
> 绑定与调用可以**分属两个函数**（甚至两个 TU）——而这条形状的缺口**不在分析侧**，
> 在**前端**：那条声明被**丢弃**了。

## 1. 观察：同一根指针的第四个头

R401 覆盖**函数自己持有的局部**函数指针（绑定与调用在**同一个函数**）。
R408 换成**形参**，R409/R410/R411 覆盖那根指针**带回来的值**的三种去处。

本轮换的是**对象本身**：回调住在**文件作用域**。

```c
// r412_callback_global.c
extern void r412_print(int v);

static int *r412_target(void) {
  return 0;                       // **可能返回空**
}

static int *(*r412_get)(void);    // **文件作用域**的回调

void r412_apply(void) {
  int *p = r412_get();            // 在这里**调用**
  r412_print(*p);                 // 结果可能为空
}

void r412_badPath(void) {
  r412_get = r412_target;          // 在**另一个函数**里**绑定**
  r412_apply();
}
```

含 R411 的引擎下：**`FINDINGS: 0`** ⇒ 缺口确认。

**孪生对照**（同一轮探针，新旧两侧各跑一遍）：

| 探针 | 形状 | 旧侧 | 新侧 |
| --- | --- | --- | --- |
| `r412_callback_global.c` | 绑定在**另一个函数** | `0` ❌ | `1` ✅ |
| `r412_callback_global_apart.c` | 绑定在**第三个函数**（既不是调用方也不是被调方） | `0` ❌ | `1` ✅ |
| `r412_callback_crossfile_a.c` + `_b.c` | 绑定在**另一个 TU**（外链） | `0` ❌ | `1` ✅ |
| `r412_callback_global_safe.c` | 绑定的是**不**返回空的目标 | `0` ✅ | `0` ✅ |
| `r412_callback_global_guarded.c` | 调用方**先检查**再读 | `0` ✅ | `0` ✅ |
| `r412_callback_global_same.c` | 绑定与调用在**同一个函数**（控制） | `1` ✅ | `1` ✅ |
| `r412_callback_global_same_safe.c` | 同上 + 安全目标 | `0` ✅ | `0` ✅ |
| `r412_callback_in_member.c` | 回调住在**结构体成员**里 | `0` ❌ | `0` ❌（**前端缺口，留账**） |

### 1.1 TAC 形状

```
FUNCTION r412_apply  params=[?_0]
  call_0 = r412_get_0()        // 通过**全局**回调发起调用
  p_0 = call_0
  deref_0 = *(p_0)              // 读它
FUNCTION r412_badPath  params=[?_0]
  r412_get_0 = r412_target_0   // 绑定在**另一个函数**里
  call_0 = r412_apply_0()
```

★ TAC 里**有**这个变量（`r412_get_0`），**有**那次调用，**有**那次绑定 ——
**IR 里没有的只是「它是个文件作用域的对象」这一条事实**。

### 1.2 全局表里没有它

探针 `DumpGlobals`（`tmp/r412/probe/DumpGlobals.java`）打印该程序的全局表与作用域键：

```
TU ...\r412_callback_global.c
  GLOBAL r412_print  linkage=EXTERNAL  type=void
FUNCTION r412_apply  file=...  key(r412_get)=null      ← **键是 null**
```

★ 全局表里**只有**函数 `r412_print`，**没有** `r412_get` ⇒
`GlobalVarScopes.keyOfInFile("r412_get", file)` 答 **null**。

## 2. 诊断：缺口在**前端**

`NullPtrDereferenceChecker.scanFuncPtrAssignments` 早就支持这件事了：它按**对象的
作用域键**存绑定 ⇒ 键相同 ⇒ 绑定与调用在**哪个函数**、**哪个 TU** 都不影响。
**分析侧零改动就能用**。

前端为什么没有把那条声明登记成全局？三步：

1. `DeclarationTranslator` 用 `DeclaratorTranslator.name(dtor)` 读声明器的名字 ——
   而指针到函数的声明器，名字在**嵌套**声明器上 ⇒ 外层读到的是**空**：

   ```
   DECL raw=[*(*r412_get)(void)]  outerName=[]  chainName=[r412_get]
   ```

2. 于是走 `parseFuncPtrDecl(raw)` —— 它**要求有 `=` 初始化器**
   （`if (eqIdx < 0) return null;`）⇒ **没有初始化器** ⇒ 返回 null。

3. 于是走「匿名声明器」分支 ⇒ **整条声明被丢弃**。

⇒ 不进 `TacProgram.globals()` ⇒ 没有作用域键 ⇒ 赋值被记进**局部表**
⇒ 只有**绑定它的那个函数**查得到 ⇒ 跨函数、跨 TU 一律静默。

★ 顺带查出第二个洞：`parseFuncPtrDecl` 走通的**文件作用域**分支把 linkage 写死成
`EXTERNAL` ⇒ 一个 `static` 的文件作用域函数指针会被当成**全程序一个对象**。

## 3. 修法（**前端**）

### 3.1 用**链式读取器**找回名字

`DeclaratorTranslator.declaratorName(dtor)`（R276 立的）走**整条声明器链**，
在 `r412_get` 这一列上答得出来 ⇒ **不新写第二个读名字的**。

```java
private String fileScopeFunctionPointerName(IASTDeclarator dtor) {
    if (ctx.currentFunction() != null) return null;
    if (!declaresFunctionPointer(dtor)) return null;
    String nested = DeclaratorTranslator.declaratorName(dtor);
    if (nested == null || nested.isEmpty() || nested.equals("?")) return null;
    return nested;
}
```

### 3.2 形状判据与**类型读取器**同一条

`declaresFunctionPointer` 的判据（外层是函数声明器 ＋ 链里有指针操作符）与
`DeclaratorTranslator.wrapType` 读成**函数指针类型**的那条**完全一样**
⇒ 「我恢复的形状」与「我推导的类型」永远一致。

### 3.3 只在**文件作用域**恢复

块作用域的函数指针，**用它的赋值**已经把名字引进来了 ⇒ 补声明没有收益，
反而会给所有这类局部**重新编号 SSA 版本**（旧侧 SSA ⇒ 新侧 SSA 不一致）。
文件作用域的对象则相反：**声明是它唯一的存在证明**。

### 3.4 linkage 用**声明自己的**

`declSpecs.inferLinkage(spec)`：`static` ⇒ `INTERNAL`（每个 TU 一个对象），
无存储类 ⇒ `EXTERNAL`（全程序一个对象）。顺手修掉 §2 查出的那个写死的洞。

### 3.5 `IR_VERSION` r370 → **r412**

新形状进了**全局表** ⇒ 降法变了 ⇒ 缓存键要变。
★ 升版会作废 TAC 缓存 ⇒ 跑批变慢，
    **但判定不变**。

### 3.6 **分析侧零改动**

`scanFuncPtrAssignments` / `funcPtrTargetsOf` / `calleeCandidates` 一行未动 ——
它们本来就在等一个**作用域键**。

## 4. 测量

### 4.1 能力矩阵：846 半格，SAME 842 / CHANGED 4

本轮五格：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c476-r412-funcptr-global-cross-function` | 绑定在**另一个函数** | 1 | 0 | 0 ❌ |
| `c476-r412-funcptr-global-cross-function-guarded` | 同上，但**调用方先检查** | 1 | 0 | 0 ❌ |
| `c476-r412-funcptr-global-apart` | 绑定在**第三个函数** | 1 | 0 | 0 ❌ |
| `c476-r412-funcptr-global-cross-file` | 绑定在**另一个 TU**（外链） | 1 | 0 | 0 ❌ |
| `c476-r412-funcptr-global-same-function` | **控制格**：绑定与调用同函数 | 1 | 0 | 1 ✅ |

- 四个报告半边 **0→1**（找回四条真阳性）；
- 五个安静半边 **0→0**（安全目标 / 调用方先检查 ⇒ 不报）；
- **控制格 1→1** —— 早就覆盖的形状**没被改坏**；
- 其余 836 半格**逐格未动**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      2927 tests found           ]
[         3 tests skipped         ]
[      2913 tests successful      ]
[         8 tests failed          ]
```

红项（8 条）：

```
=> org.opentest4j.AssertionFailedError: case c476-r412-funcptr-global-cross-function-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the binding sits in a function that is neither the caller nor the callee, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the target the program binds may return null and another function reads the value it got, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the callback has external linkage, so it is one object for the whole program, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r412-funcptr-global-cross-function-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r412-funcptr-global-cross-function-guarded-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r412-funcptr-global-apart-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c476-r412-funcptr-global-cross-file-report (CWE-476) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      2927 tests found           ]
[         3 tests skipped         ]
[      2921 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       367 tests found           ]
[         0 tests skipped         ]
[       364 tests successful      ]
[         3 tests failed          ]
```

红项（3 条）：

```
=> org.opentest4j.AssertionFailedError: the declaration should be in the global table; globals: [] ==> expected: not <null>
=> org.opentest4j.AssertionFailedError: the declaration should keep the name the source spells; globals: [] ==> expected: <true> but was: <false>
=> org.opentest4j.AssertionFailedError: the declaration should be in the global table; globals: [] ==> expected: not <null>
```

**fathom-tac / 新 侧**：

```
[       367 tests found           ]
[         0 tests skipped         ]
[       367 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 4.3 家族普查（15 家族，额外证据）

```
family         buckets    TP0 old    TP0 new   FP>0 old   FP>0 new     +TP     +FP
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
TOTAL            5505         43         43       1413       1413       0       0
lost a TP: 0   lost an FP: 0
```

**5505 个桶**：+TP=0、+FP=0、丢 TP=0、丢 FP=0。

**为什么语料不动**：Juliet 语料里**没有**文件作用域的函数指针声明（顶格的 `(*name)(...)` 声明一个也没有）⇒ 前端的修复在语料上**一次也没有触发** ⇒ 两侧**逐字节相同**。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1396 failures=0 errors=0 skipped=0
  cases                    1362
  as-expected              1329
  known-gaps               26
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **回调住在结构体成员里**：前端把 `ops->get()` 降成**成员调用**（不是「调用成员里那个
  函数指针」），而且**字段序号解析不了** ⇒ 这是**前端/IR 的缺口**，修法在前端；
  该形状在 Juliet 语料里罕见。
- **函数指针的**类型推导顺序**：声明器 `*(*fp)(void)`（函数**返回**指针）里，
  外层的指针操作符按 C 的读法应当落在**返回类型**上，而 `wrapType` 把它落在了
  **整个类型**上 ⇒ 记下来的类型是 `int (*)()**`（真值是 `int* (*)()`）。
  本轮新增的能力**不读这个类型**（作用域键只靠**名字**）⇒ 记下来，不在本轮修
  ——改了它会动到**每一个返回指针的函数**的类型。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★缺口可能在**前端**，不在分析侧 —— 先证明引擎读到的事实是不是**存在**。**
    R412：分析侧**已经**支持跨函数查找全局函数指针（按**作用域键**存），
    缺的只是**前端把那条声明登记为全局** ⇒ **分析侧零改动**。
    ★ 动手写分析逻辑之前，先打印 `TacProgram.globals()` 与
    `GlobalVarScopes.keyOfInFile(name, file)`：**键为 null** ⇒ 事实压根没进 IR
    ⇒ 修**前端**。
2. **★★★声明器的名字可能在**嵌套声明器**上 —— 读名字用**链式读取器**，别新写一个。**
    R412：`IASTDeclarator.getName()` 在指针到函数的声明器上是**空的**；
    `DeclaratorTranslator.declaratorName(dtor)`（R276 立的）走**整条链**才拿得到。
3. **★★形状判据要与**类型读取器**用同一条。**
    R412：`declaresFunctionPointer` 与 `wrapType` 的那条判据**完全一样**
    ⇒ 恢复的形状与推导的类型永远一致。
4. **★★文件作用域的东西，**声明**是它唯一的存在证明；块作用域不是。**
    R412：块作用域的函数指针，**用它的赋值**已经把名字引出来了 ⇒ 补声明没有收益，
    反而会**重新编号 SSA 版本** ⇒ 只在**文件作用域**恢复。
5. **★★前端的修复会让 **IR 版本**变 —— 升版，并写明变了什么。**
    R412：`IR_VERSION` r370 → r412。★ 升版会作废 TAC 缓存 ⇒ 跑批变慢，
    **但判定不变** ⇒ 别拿耗时说事。
6. **★★两侧都红 ⇒ 是**测试**抄错了，不是引擎回退。**
    R412：跨文件的**单测**漏了目标函数的**定义** ⇒ 旧侧红、**新侧也红** ⇒ 而同一形状的
    **矩阵格**（**有**那个定义）是绿的 ⇒ 结论：**单测**自己写错了。
    ★ 判据是**新侧 0 红**；旧侧红是**期望**，两侧都红是**抄错** ⇒ 矩阵格与单测是
    **两份抄写**，其中一份写错了只有跑新侧才看得出来。
