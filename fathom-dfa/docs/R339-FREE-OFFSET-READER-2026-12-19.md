# R339：释放的指针不在缓冲区的开头（自由侧的读取器换了键空间）

日期：2026-12-19
上一轮：R338（`7c7f1fc`）

## 主题

CWE-761「释放的指针不是缓冲区的开头」。本轮把这条规则从**整族沉默**变成
**整族报出**，并且修掉了测量工具里两处会把「引擎报了」读成「引擎沉默」的
归属错误。

## 起点：一次普查，和两次被证伪的结论

R339 的原主题是「CWE-762 分配器失配召回」。为了找缺口，先做了一次多家族普查
（11 个家族 / 132 个桶 / 约 270 个文件），用家族 driver 自己的窄注册表跑，
每桶一个 store、每桶新建注册表、解析用 `JulietSupport.withHeader`。

普查给出的「沉默桶」列表看起来很惊人：CWE-190/191/761/762/401/404/415/680
都有整片沉默。**但这份列表是错的**，错在普查自己的归属层：

1. **归属按「函数名 → 文件」建映射。** Juliet 的每个变体都声明自己的 `bad`
   和自己的 `badSink`，映射只留下最后一个文件，所有发现都被记到它头上，其余
   文件看起来一片沉默 —— 而引擎其实报了。
   runner 的口径是：**一个桶一个 reporter，发现按桶的坏/好名字集合匹配**。
2. **kind marker 当成了后缀。** C 变体把入口点命名成
   `CWE401_..._01_bad`，C++ 变体把它放进命名空间叫 `bad`，辅助函数把 marker
   放在**中间**（`..._54e_badSink`）。只认结尾的规则会把「引擎报了的桶」读成
   沉默桶。

把这两处修好之后重跑普查：**132 个桶里只剩 16 个沉默桶**。原先的
CWE-191「缺口」（实测 TP=12 / FP=0）、CWE-401 `new_array_int64_t`「整族沉默」
（实测能报）、flow 41「跨过程缺口」（实测 3 条命中在 `badSink` 上）**全部
证伪** —— 它们都是测量口径的产物。

> 教训：先证明测量口径对，再谈缺口。

## 真正的缺口：两个读者，两个键空间

剩下的 16 个沉默桶里，最大的一簇是 **CWE-761 的 flow 17 与 flow 54**
（8 个桶，4 个 shape × 2 个 flow）。

flow 17 的坏侧形状是：

```c
data = (char *)malloc(100 * sizeof(char));
for (; *data != '\0'; data++) {   /* 指针在循环头里自增 */
    if (*data == SEARCH_CHAR) { break; }
}
free(data);                        /* 释放的不是缓冲区开头 */
```

好侧的孪生体用下标走同一个缓冲区（`for (i = 0; ...; i++) data[i]`），
所以 `free(data)` 释放的仍然是开头。

自由侧从 R84 起就有这条规则的读取器：一个被**自身指针算术**赋值的变量
（`p = p + k`）是「被推进过的指针」，释放它就是缺陷。读取器要回答
「这个变量的产生指令是什么」，它查的是一张 producer map。

**这张表是自由侧自己抄的一份，键是基名。** 而 TAC builder 在一个函数里为
**同类表达式复用同一个临时名**：

```
for_step_15:
    BinaryOp :: incdec_0:char* = data_1:char* PLUS 1:char*   ← 指针自增
    Assign   :: data_2:char* = incdec_0:char*
...
for_step_11:
    BinaryOp :: incdec_1:int = j_1:int PLUS 1:int              ← 计数器自增
```

`incdec_0` 与 `incdec_1` 的基名都是 `incdec`。基名做键的表**只留下最后一个**，
于是「指针被推进过」这件事永远读不到，`free(data)` 于是被当成「释放了缓冲区
开头」而沉默。`binop_N`、`gep_N` 同理。

**同一个形状有两个读者，而两个读者的键空间不同**：污点侧
（`TaintChecker`）早就是按 `TacVar.toString()`（`name_version`，SSA 的规范
身份）建表的，注释里写得很清楚 —— 「correctly distinguishes binop_2 from
binop_5」；自由侧按基名。**一个看得见、一个看不见，而看不见的那一边不报错，
只是安静。**

### 修法

1. 自由侧改用**共享读取器**
   （`analyze/pointer/AddressOfResolver#producerMap`，按 `TacVar.toString()`
   建键），不再保留私有的副本。共享读取器本来就带着一条警告：
   「do not mix key conventions — a lookup with the wrong key shape silently
   misses」。
2. 「释放的不是开头」这个判定从 `checkFunction` 里抽成**一个读取器**
   （`FreeNonHeapChecker#offsetReleaseMessage`），跨函数那条路
   （`reportCrossFunctionMismatches`）也调它。

第 2 条是必要的：flow 54 是**四个文件**的链，坏侧在**最后一个文件**里推进
指针并释放它，而那个指针的分配器种类是**跨函数**才确定的（`malloc` 在第一个
文件里）。跨函数那条路以前根本没有偏移判定，所以链上的缺陷看不见。

### 第三处：R84 文档里那条形状从来没生效过

矩阵的第二格是 `free(p + 1)` —— R84 的注释里写着这条形状由
`isPointerArithmeticArg` 处理。**它从来没有生效过**：

* 释放的是**临时变量** `binop_0`，不是 `p`；
* 分配器种类是按**临时变量的名字**查的，而临时变量没有种类
  ⇒ `map.get("binop")` 是空 ⇒ 释放点在判定之前就被跳过了。

于是 R84 的偏移判定是一段**死代码**：它能算出来，但没人走到它。

修法是把这个形状问对：释放点的种类先按临时名查，查不到就顺着
**producer 表**找到这个算术表达式的**基址**（`p`），用基址的种类。偏移的
判定也从「名字前缀是 `binop`/`gep`」改成**结构判定** —— 这个操作数的
producer 就是一个 BinaryOp 或 GetElementPtr。

一步必须是**已知的非零常量**：`free(&data[0])` 释放的是缓冲区**开头**，是
合法的；步长未知也可能为零，所以两种都不报。

名字前缀判定随之成为死代码，删掉。

## 测量

### 自写用例（主证据）

`fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R339MatrixCases.java`，
矩阵第二十六版，2 格 × 两态 = 4 例：

| 格 | 报告侧 | 安静侧（孪生体） |
| --- | --- | --- |
| `c761-r339-loop-pointer-advance` | 循环头里推进指针，事后释放（1 条） | 同形状但用下标走缓冲区（0 条） |
| `c761-r339-offset-argument` | `free(p + 1)`（1 条） | `free(p)`（0 条） |

两侧对照（**同一份测试树**，引擎不同 —— 旧侧 = HEAD 的
`FreeNonHeapChecker` 编进新树的副本，其余 class 与资源两侧逐个相同）：

| 格 | 旧侧（HEAD 引擎） | 新侧（工作树） |
| --- | --- | --- |
| `c761-r339-loop-pointer-advance-report` | **红**（0 条） | 绿（1 条，`advanced pointer`） |
| `c761-r339-loop-pointer-advance-quiet` | 绿（0 条） | 绿（0 条） |
| `c761-r339-offset-argument-report` | **红**（0 条） | 绿（1 条，`offset pointer`） |
| `c761-r339-offset-argument-quiet` | 绿（0 条） | 绿（0 条） |

矩阵自身的断言（`MatrixRegressionTest`，27 个测试）：

| | 找到 | 成功 | 失败 |
| --- | --- | --- | --- |
| 旧侧 | 27 | 26 | 1（`c761-r339-loop-pointer-advance-report`） |
| 新侧 | 27 | 27 | 0 |

dfa 模块套件（排除 Juliet corpus runner）：**2411 找到 / 3 跳过 / 2405 成功 /
0 失败**（R338 是 2406 / 3 / 2400 / 0，多出的 5 个就是本轮的 4 个用例和
1 个矩阵断言）。

### 语料 A/B（28 个文件 / 15 个桶）

只跑挂了自由侧检查器的家族：CWE-761（`freeNonHeapOnly`）、
CWE-762（`freeNonHeapOnly`）、CWE-680（`oobAndIntegerOverflow`）。
抽样按 shape × flow 铺开，目标 flow（17 / 54）与已经在报的基线 flow（01）
放在一起，这样**丢一个 TP** 和**多一个 TP** 都会显形。

| 桶 | 旧侧 | 新侧 | |
| --- | --- | --- | --- |
| `char_connect_socket_17` | 沉默 | `FreeNonHeap` ×1 | 变 |
| `char_connect_socket_54` | 沉默 | `FreeNonHeap` ×1 | 变 |
| `char_file_17` | 沉默 | `FreeNonHeap` ×1 | 变 |
| `char_file_54` | 沉默 | `FreeNonHeap` ×1 | 变 |
| `wchar_t_connect_socket_17` | 沉默 | `FreeNonHeap` ×1 | 变 |
| `wchar_t_file_17` | 沉默 | `FreeNonHeap` ×1 | 变 |
| 其余 9 个桶 | — | 逐条相同 | 同 |

**6 个桶从沉默变成报出，9 个桶逐条相同，好侧 0 条新增误报。**

（`wchar_t_connect_socket_54` 与 `wchar_t_file_54` 不在这次抽样里；它们与
`char_*_54` 是同一种形状。）

### 没跑的

按用户协议，本轮**没有跑全量语料**。只跑了上面 28 个文件；CWE-191/190/404/
775/23/36/415 这些家族**没跑** —— 它们的 driver 注册表里没有自由侧检查器
（`integerOverflowOnly` / `memoryLeakOnly` / `taintOnly` / `doubleFreeOnly` /
`all`），原理上不会动；其中 CWE-775 的 `all` 注册表**含**自由侧检查器，
本轮没跑，是明确的遗漏。

## 遗留

1. **CWE-762 的类成员形状**（`calloc_delete_00`）：构造器 `this->name =
   calloc(...)` 被降成 `insertvalue`（只带字段序号 0），析构器 `delete name`
   只带成员名，两侧接不上 —— 疑为 IR 缺口（成员写要带字段名）。
2. **CWE-404 的 `open_fclose`**：资源家族的「用哪个函数关」判定缺失。
3. **CWE-415 的 `new_delete_int64_t` / `no_copy_const`**：重复释放检查器
   不认 `new` 出来的对象。
4. **「推进过」这个事实还不随指针旅行**：调用方推进了指针再交给被调方，
   被调方释放时看不到这一点（当前只有被调方**自己**推进过才算）。
5. **CWE-761 flow 54 之外的跨文件链**：链长超过一轮解析时仍有边界。

## 相关文件

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/memory/FreeNonHeapChecker.java`
  —— `initFunction` 的 producer map、`offsetReleaseMessage`、
  `reportCrossFunctionMismatches`。
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/pointer/AddressOfResolver.java`
  —— 共享的 producer map 读取器（版本化键）。
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/minicases/R339MatrixCases.java`
  —— 本轮的矩阵格。
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/MatrixRegressionTest.java`
  —— 矩阵的回归断言与格数（202 → 204）。
