# R415：*直接声明器 + `&func`* —— 前端把**整条声明**丢掉了

> 轮次：R415。日期：2026-12-23。上一轮：[R414](./R414-FUNCTION-POINTER-ADDRESS-2026-12-23.md)
> 主题：R414 让引擎认「函数地址」这个**绑定值**，但只覆盖了**声明还在**的那种写法。
> 另一种写法里，**声明本身**在前端就丢了 ⇒ 指针压根没有绑定。

## 1. 观察：同一种「取地址」，两种写法，两种命运

```c
// tmp/r415/probe/r415_direct_addr.c
extern int read(int fd, void *buf, unsigned long n);
extern int system(const char *cmd);

void r415_direct_addr(void) {
  char buf[64];
  int (*fp)(const char *) = &system;   // ← 直接声明器 + 取地址
  read(0, buf, 64);
  fp(buf);
}
```

R414 覆盖的是 **typedef 写法**（`cmd_fn fn = &system;`）—— 那种写法的**声明在 IR 里**
（TAC 是 `fn_0 = &system`）⇒ 丢它的是**分析侧** ⇒ R414 修了分析侧。

★ **直接声明器写法**的**声明不在 IR 里** ⇒ 丢它的是**前端** ⇒ 这是**另一个机制**。

### 1.1 探针对照

`tmp/r415/probe/r415_direct_addr.c` 里四个函数：

| | 旧侧（R414 引擎） | 新侧（R415 引擎） |
| --- | --- | --- |
| `FINDINGS` | **2** | **3** |
| `r415_direct_addr`（直接声明器 + `&system`） | 无 | ✅ `Tainted value flows into system` |
| `r415_direct_addr_safe`（`&r415_safe`，不是 sink） | 无 | 无 ✔ |
| `r415_direct_plain`（直接声明器 + `= system`） | ✅ | ✅ |
| `r415_direct_call`（直接调用） | ✅ | ✅ |

## 2. 诊断：前端的**声明恢复**只认**纯标识符**

`fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/DeclarationTranslator.java`
的 `parseFuncPtrDecl(String raw)` —— 它从**原始签名**里恢复
（变量名, 初值），因为类型化的 AST 读不出这两样：

```java
String initRhs = raw.substring(eqIdx + 1).trim();
// Init RHS: currently only support simple identifier (function name)
if (!initRhs.matches("[A-Za-z_][A-Za-z0-9_]*")) return null;
```

`&system` **不匹配纯标识符** ⇒ 返回 null ⇒ 调用方落到「anonymous declarator」
分支 ⇒ **整条声明被丢弃** ⇒ 指针**没有绑定** ⇒ 调用处看不见 sink。

★ 判据本身是对的（初值确实应该是一个**名字**），错的是它**没接受「取地址」这个写法**。

## 3. 修法（**前端**，分析侧零改动）

`parseFuncPtrDecl` 在判别之前**剥掉 `&`**：

- `&system` ⇒ `system` ⇒ 恢复出来的名字就是**函数的名字**；
- 这条路产出的是**字符串常量**（`Assign(fp_0, TacConst("system"))`）
  ⇒ 共享读取器（`FunctionPointerTargets`）**已经认得**这个形状
  ⇒ **分析侧零改动**。

★ 函数的**地址**与函数**本身**指的是同一个函数 ⇒ 同一个绑定值。

`TacProgram.IR_VERSION` r413 → **r415**（声明的存废变了 ⇒ 缓存键要变）。

## 4. 测量

### 4.1 能力矩阵：866 半格，SAME 865 / CHANGED 1

本轮两格（CWE-78，**直接声明器 + 取地址**）：

| 格 | 形状 | 报告半边 | 安静半边 | 旧侧 |
| --- | --- | --- | --- | --- |
| `c78-r415-funcptr-addr-direct-local` | **局部**指针，直接声明器，持有 `&system` | 1 | 0 | 0 ❌ |
| `c78-r415-funcptr-plain-direct-control` | **控制格**：同一声明器，**不取地址**（R413 已覆盖） | 1 | 0 | 1 ✅ |

- 报告半边 **0→1**（找回一条真阳性）；
- 安静半边 **0→0**（**同形状孪生**：同一份源、同一根指针、同一次调用，
  只把指针持有的**目标**换成一个**不是 sink** 的函数 ⇒ 不报）；
- **控制格 1→1** —— R413 覆盖的形状**没被改坏**；
- 其余 862 半格**逐格未动**。

★ **文件作用域**的同一种声明**不在矩阵里**：它的报告半边是 0（前端**不发 Assign**，
初值 deferred ⇒ 绑定不在程序里）⇒ **纯负例不占矩阵格** ⇒ 由
`R415FunctionPointerDirectAddressSinkTest` 的第四条**钉住这个沉默**。

### 4.2 模块套件

**fathom-dfa / 旧 侧**：

```
[      2971 tests found           ]
[         3 tests skipped         ]
[      2961 tests successful      ]
[         4 tests failed          ]
```

红项（4 条）：

```
=> org.opentest4j.AssertionFailedError: case c78-r415-funcptr-addr-direct-local-report produced 0 finding(s) but is pinned at 1: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: the pointer holds the address of a sink and the tainted buffer reaches it, got: [] ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-taint-funcptr-addr-direct-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
=> org.opentest4j.AssertionFailedError: case c78-r415-funcptr-addr-direct-local-report (CWE-78) expected 1 finding(s) but got 0: <none> ==> expected: <1> but was: <0>
```

**fathom-dfa / 新 侧**：

```
[      2971 tests found           ]
[         3 tests skipped         ]
[      2965 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 旧 侧**：

```
[       372 tests found           ]
[         0 tests skipped         ]
[       372 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。

**fathom-tac / 新 侧**：

```
[       372 tests found           ]
[         0 tests skipped         ]
[       372 tests successful      ]
[         0 tests failed          ]
```

红项：**无**。


### 4.3 家族普查

### 4.3.1 桶级：**NULL 侧**的 15 个家族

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

★ **这 15 个家族挂的是 null 检查器** —— 桶级这一段量的是**空指针侧**有没有回退（空指针侧也读**函数指针的目标**，那张表是**共享**的 ⇒ 逐字节相同说明**没有改坏**空指针侧）。
★ 本轮的新能力在**污点侧**（sink 藏在**函数指针**后面，而指针持有的是**地址**）⇒ 桶级这 15 个家族**不是**它的证据⇒ 见 §4.3.2（driver 级，**挂污点检查器**的家族）。
⇒ 本轮的效果由**自写用例**承担（§4.1），语料只作「没有回退」的额外证据。

### 4.3.2 driver 级：**污点侧**的 6 个家族

```
family                                   TP old   TP new | FP old FP new | FN old FN new | TN old TN new
CWE114_Process_Control                      780      780 |      0      0 |    156    156 |    936    936
CWE134_Uncontrolled_Format_String          4794     4794 |      0      0 |    126    126 |   4920   4920
CWE23_Relative_Path_Traversal              3680     3680 |      0      0 |    220    220 |   3900   3900
CWE36_Absolute_Path_Traversal              3680     3680 |      0      0 |    220    220 |   3900   3900
CWE78_OS_Command_Injection                 7800     7800 |      0      0 |      0      0 |   7800   7800
CWE90_LDAP_Injection                        615      615 |      0      0 |    165    165 |    780    780
------------------------------------------------------------------------------------------------
TOTAL                                     21349    21349 |      0      0 |    887    887 |  22236  22236
```

**6 个家族**：+TP=0、+FP=0、−FN=0、−TN=0；动的家族：**无**。

★ **CWE-78 这个家族在旧侧就已经没有漏报了**（每个变体 `TP=8 FN=0`）⇒ 本轮新增的能力在语料上**无处可补** ⇒ 两侧相同。
★ 语料里经函数指针的调用指向的都是**程序自己的** helper，而那些 helper 早就被 R147 的**暴露摘要**那条路覆盖；本轮修的是**前端丢掉的声明**（`int (*fp)(...) = &sink;`这种写法）⇒ 那个形状在语料里**不存在**⇒ 本轮的效果由**自写用例**承担（§4.1）。

### 4.4 口径等价

```
families compared: 15   identical: 15
THE OLD SIDE REPRODUCES THE PREVIOUS ROUND BYTE FOR BYTE
```

### 4.5 闸门链

```
suite: tests=1421 failures=0 errors=0 skipped=0
  cases                    1387
  as-expected              1355
  known-gaps               25
  known-false-positives    7
GATE PASSED: the suite is green and nothing moved
```

## 5. 留账

- **文件作用域**的同一种声明：`int (*fp)(const char *) = &system;` 放在文件作用域时，
  前端**注册了全局变量**，但**不发 Assign**（文件作用域没有函数体来承载它，
  注释里写的是 `init='...' deferred`）⇒ **绑定不在程序里** ⇒ 静默。
  这是**另一个缺口**（前端要能记录**文件作用域函数指针**的初值），
  本轮**不修**，由**单测**钉住这个沉默。
- **函数指针的**类型推导顺序**（R412 已记）**：本轮能力**不读那个类型**。
- **未跑全量语料**（按协议：只跑会动的家族普查 + 自写用例）。

## 6. 本轮新增的纪律

1. **★★★「同一个形状」可能**分属不同机制** —— 写留账时问「**丢它的是哪一层**」。**
    R414：R413 的留账把「`&system` 那个形状」写成**一笔**，其实**声明还在**的是
    typedef 写法（分析侧），**声明没了**的是直接声明器写法（前端）⇒ 差一个机制，
    差一个地方修。★ 同一句源码**换个写法**就换一个机制 ⇒ 形状要按**写法**分。
2. **★★★判据不该因为「多了一种写法」而放宽成「什么都能认」。**
    R415：判据仍是「初值是一个**名字**」⇒ 只是**先剥掉取地址的 `&`**。
    ★ 放宽判据（什么初值都收）会把**别的东西**也认成绑定。
3. **★★★前端丢的东西要在**前端**修 —— 而且要先问「分析侧是不是已经会读了」。**
    R415：剥掉 `&` 之后产出的是**字符串常量** ⇒ 共享读取器（R413 立的）**已经认得**
    ⇒ **分析侧零改动**。
    ★ 「分析侧零改动」是**结论**，不是前提 ⇒ 先看共享读取器认哪几种形状。
4. **★★★前端改动 ⇒ **IR 版本要升** —— 升的是**落盘的 TAC artifact**的缓存键。**
    R415：`IR_VERSION` r413 → r415 ⇒ 声明的存废变了 ⇒ 缓存键要变。
    ★ 走**源文件**解析的**跑批不受影响**（那一层的缓存按**源文件**）⇒ 本轮普查的
    速度与上一轮**一样**（CWE-400 新侧 3m32s → 3m45s）⇒ 「升版 ⇒ 跑批慢一倍」
    是**错的**。
    ★ 两侧的**口径**仍要核（`check_caliber.py`）：旧侧必须逐字节复现上一轮的新侧。
