# R610 — Clang 后端 TAC 形状对齐 CDT：常量折叠 / 临时量命名 / LoopPhi / 封块 / switch 分派

**日期**: 2026-11-16
**状态**: DONE
**影响模块**: `fathom-clang`（后端实现 + 新增一致性门禁）
**测试**: `fathom-clang` 25 tests / 0 失败（基线 20，+5 一致性门禁）；`fathom-tac` 290 / 0；`fathom-main` 62 / 0；`fathom-dfa` 1200 / 0（5 skipped）
**语料**: CWE-416（150 文件）双后端对比，见 §6

---

## 0. 本轮的起点：一处被证伪的判断，和一把新量尺

R609 收尾时留下的判断是：

> 「Clang 侧把直接调用的被调函数表达成 `TacVar`（打印成 `free_0`），CDT 表达成 `TacConst("free")`
> ⇒ `InMemoryGlobalTACStore.extractCallees` 对 TacVar 造 `GlobalFunctionId("indirect", name)`
> ⇒ `GlobalCallGraphBuilder.resolveToRealFunction` 只解析 `TacConst`
> ⇒ Clang 侧所有直接调用都成了间接调用，调用图没有边 ⇒ 跨函数分析断链 ⇒ LOOP_BOUND 0。」

**本轮用实测证伪了这个判断。** 探针直接打印两后端 `Call.function()` 的操作数类型与取值：

```
=== CDT functions=14 ===
  ..._bad | TacVar | malloc_0 | value=-
  ..._bad | TacVar | free_0   | value=-
=== CLANG functions=4 ===
  ..._bad | TacVar | malloc_0 | value=-
  ..._bad | TacVar | free_0   | value=-
```

两后端的 callee 形状**本来就一致**（都是 `TacVar`）。而且 `GlobalCallGraphBuilder.addCallSite`
对 `TacVar` callee **也会**调 `resolveToRealFunction(calleeName, nodeSet)` 按名字解析到真实函数
（`GlobalCallGraphBuilder.java:398`），所以调用图并没有断。

⇒ **原判断的三个前提（callee 形状不同 / 只解析 TacConst / 因此调用图断裂）全部不成立。**

真正的差异在别处：同一份 TU 里 CDT 侧有 14 个函数、Clang 侧只有 4 个，差的 7 个是
`move` / `forward` / `thread` / `mutex` / `lock_guard` / `once_flag` / `operator =`
—— 来自建模头，**不是语法缺失**。

**教训**：从「告警数量差」反推「TAC 形状差」是不可靠的路径。本轮换了做法 ——
**直接比 TAC 本身**，而不是比告警。

---

## 1. 新量尺：双后端 TAC 级 diff

`ProbeTacDiff`（临时探针）把同一份源文件分别经 CDT 后端与 Clang 后端降低，
然后逐函数、逐指令比对（SSA 版本号归一化）：

```
CDT functions=11  CLANG functions=4
-- only in CDT (7) --  forward / lock_guard / move / mutex / once_flag / operator = / thread
== DIFF ..._bad  cdt=23 clang=23
   [1] CDT  : Assign | data = NULL
   [1] CLANG: Assign | data = 0
```

第一版 diff 跑出来，**指令数已经一致，但内容差一大截**：

```
CDT  : call = malloc(100)          CLANG: call = malloc(bin)      ← bin = 100 * 1
CDT  : call = memset(data,'A',99)  CLANG: call = memset(data,'A',bin)
CDT  : gep = gep data, 99]         CLANG: gep = gep data, bin]
```

⇒ **Clang 后端缺常量折叠**。这一条直接解释了三件事：

1. CDT 侧 `malloc(100)` 的实参是字面量，Clang 侧是一个运行期 `binop_0`；
2. 下游的越界检查器因此无法证明下标合法 ⇒ Clang 侧凭空多出
   `BUFFER_OVERFLOW` 696 / `CWE_125` 176 / `CWE_787` 176 / `TAINTED_SCALAR` 88 / `fathom:PATH` 352；
3. 这五类规则在 Clang 侧**全部是误报**（同一个源文件，CDT 侧一条都不报）。

---

## 2. 门禁：跨后端 TAC 一致性测试

新增 `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangBackendParityTest.java`
（5 个用例）+ 夹具 `fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/parity.c`。

**为什么必须有它**：下游分析是照着 CDT 的 IR 形状写的，而且**允许按临时量名字前缀做启发式**：

- `TaintChecker.java:2567` —— `v.startsWith("binop")` 展开指针运算的基变量；
- `TaintChecker.java:4173` —— `startsWith("cast") || startsWith("binop")` 识别临时量；
- `FreeNonHeapChecker.java:577` —— `startsWith("binop") || startsWith("gep")`。

Clang 侧若把 BinaryOp 临时量叫 `bin_*`，这三处**全部静默失效** —— 不报错，
只是污点流凭空消失。所以两后端的临时量命名必须一致，这一条必须被机器守住。

门禁做三件事：

1. 两后端**降低出的函数集合**必须一致；
2. 两后端**每个函数的指令列表**必须逐条一致；
3. 常量折叠与临时量命名各自单独钉一条断言（防止将来有人在一致性夹具里绕开它们）。

**两处归一化**（都是**拼写**差异，不是降低差异）：

| 差异 | CDT | Clang | 处置 |
|---|---|---|---|
| 空指针常量 | `NULL`（未解析标识符） | `0`（整数常量） | 归一化 |
| `(void)` 参数表 | `f(void)` | `f()` | 归一化 |

> **NULL**：CDT 后端用 C++ 解析器解析 C 文件，C 的 `NULL` 在 C++ 里是 `__null`，
> 于是留在 AST 里是个未解析标识符 ⇒ `TacVar("NULL")`；Clang 后端按 C 解析，
> `NULL` 就是整数 0 ⇒ `TacConst(0)`。
> 两种形状 `NullSourceDetector.isNullSource` 都认（字面量 0 / 名为 NULL 的变量），
> 所以对分析**没有影响**，只是拼写不同。
>
> **`(void)`**：CDT 把 `void` 当成一个参数记下来，mangled name 是 `f(void)`；
> Clang 不记，是 `f()`。**Clang 的写法与自己的调用点一致**（无参调用 mangled 成 `f()`），
> 所以跨 TU 的重载消解在 Clang 侧是自洽的；CDT 侧反而 `f(void)`（定义）对 `f()`（调用点），
> 匹配不上。这一处按 Clang 走，并在 §5 记为已知差异。

---

## 3. 本轮修掉的 6 处 TAC 形状差异

### 3.1 常量折叠（对齐 CDT 的 R108）

`ClangTranslator.binary()` / `unary()` 补上与
`ExpressionTranslator.translateBinary` / `translateUnary` 逐算子一致的折叠：

- 二元：两侧都是数值 `TacConst` 且算子是算术类
  （`+ - * / % << >> & | ^`）⇒ 折叠，不发 `BinaryOp`；
- 一元：`+` / `-` / `~` 作用于数值 `TacConst` ⇒ 折叠，不发 `UnaryOp`。

**只折算术，不折比较**：折掉的比较结果不携带原来的符号信息，而那正是比较要表达的东西。
除零时不折（保留运行期指令）。

> CDT 的折叠是 R108 引入的，动机是 `LLONG_MIN = (-LLONG_MAX - 1)` 这类宏展开
> 会产生运行期 `UnaryOp` + `BinaryOp`，被整数溢出检查器当成溢出 sink 误报。

### 3.2 临时量命名：`binop` / `unop` / `ternary`

| 临时量 | CDT | Clang（改前） | Clang（改后） |
|---|---|---|---|
| 算术运算 | `binop_*` | `bin_*` | `binop_*` |
| 一元运算 | `unop_*` | `un_*` | `unop_*` |
| 三元 | `ternary_*`（块标签 `ternary_then/else/merge`） | `cond_*` | `ternary_*` |

`bin_*` → `binop_*` 这一条有**实际功能后果**，见 §2。

### 3.3 `return` / `break` / `continue` 之后封块

CDT 的 `translateReturn` 在 `emit(Return)` 之后 `sealCurrentBlock(newLabel("after_return"))`，
`translateBreak` / `translateContinue` 同理（`after_break` / `after_continue`）。
Clang 侧原来不封 ⇒ 函数末尾少一条 `return`，每个函数少一条指令。

封块的语义作用：函数体内 `return` 之后的代码不可达，封块把不可达部分与
「函数隐式结尾的 return」分开，后者落在 `after_return` 块里。

### 3.4 R135 `LoopPhi` + R132-loop 注释

CDT 在 `for` / `while` / `do` 的测试块上会发一条**无操作 `LoopPhi`**（两条入边带同一个归纳变量），
作为「循环重入点」的结构标记，供 R136 / R137 的消费者识别；`for` 循环还会发一条
`// R132-loop: header=... body=... step=... exit=... induction=... init=... bound=... op=... step=...` 注释。

Clang 侧原来两样都没有。补齐后：
- canonical `for`：归纳变量取 `detectCanonicalFor` 的三元组，回边是 `for_step`；
- 非 canonical `for`：取条件的**最左标识符**（`leftmostRefName`，对齐 CDT 的
  `leftmostIdExpression` 的深度优先 / 从左到右走法），回边是 `for_body`；
- `while`：测试块前驱是循环入口，回边是 `while_body`；
- `do`：测试块只有一个前驱（body 的回边），前驱与回边都是 `do_body`。

> **归纳三元组只检测一次**：CDT 检测两次（LoopPhi 一次、LoopInfo 一次），
> 第二次会把 init / bound / step 再翻译一遍 —— 对字面量与普通标识符不产生指令，
> 但如果初始化式是个函数调用，就会把这次调用**发两遍**。
> Clang 侧检测一次并复用，两后端因此一致，且不比 CDT 多发指令。

### 3.5 函数头注释

CDT 在每个函数入口发 `// function <名> entry (qualified=..., mangled=...)`。
Clang 侧补上同一条 —— 它让「按函数逐条比对指令」这个操作成为可能（否则两边差一条注释，
diff 噪声盖住真实差异）。

### 3.6 `switch` 分派 —— 本轮最大的一处缺口

Clang 侧原来的 `switchStatement` 是这样的：

```java
String bodyLabel = ctx.newLabel("switch_body");
emit(new TacInstruction.Goto(bodyLabel));
ctx.sealCurrentBlock(bodyLabel);
statement(s.node("body"));        // ← 整个 switch 体按直线代码走
```

**case 分派根本没有实现**：没有 `Switch` 指令，case 体没有分块，
所有 case 的代码被当成一条直线路径。

后果在 Juliet 上尤其严重：Juliet 的「flow variant」文件正是用
`switch (variant) { case 5: ...; case 6: ...; default: ...; }` 在 bad / good 变体之间选择的。
直线化之后：

- 每个 case 的代码都被发一遍 ⇒ **同一段代码重复出现**；
- 分派丢失 ⇒ 分析器看不出这些代码是互斥的分支。

实测（`CWE416_Use_After_Free__malloc_free_int_15.c`）：

```
改前：CDT 54 条指令 vs Clang 33 条
      CDT: goto switch_dispatch / switch 6 { 6 -> case_body; default -> default_body }
      Clang: goto switch_body        ← 没有分派
改后：CDT 54 条指令 vs Clang 54 条   ← 逐条一致
```

修法完全对齐 CDT 的 `StatementTranslator.translateSwitch`：

1. 翻译判别式（scrutinee）；
2. 扫描 switch 体的直接子节点，给每个 `case` 分配 `case_body` 标签、给 `default` 分配 `default_body` 标签；
3. 有 case 时：`goto switch_dispatch` → 封块 → 发 `Switch(scrutinee, defaultLabel, cases)`；
   只有 default 时：`goto switch_dispatch` → 封块 → `goto defaultLabel`；
4. 遍历子节点：`case` → 封 case 标签并翻译 case 体；`default` → 封 default 标签并翻译 default 体；
   其它语句（如 case 末尾的 `break;`）翻译到当前块里；
5. `goto switch_exit` → `popLoop` → 封 `switch_exit`。

`break` 的目标是 `switch_exit`（`pushLoop(exitLabel, exitLabel)`），与 CDT 一致。

---

## 4. 门禁第一次跑出来就抓到的差异（按发现顺序）

门禁不是事后补的文档，是**逐条抓 bug 的工具**。它的第一次运行依次报出：

| # | 差异 | 处理 |
|---|---|---|
| 1 | `malloc(100)` vs `malloc(bin)` | §3.1 常量折叠 |
| 2 | `binop_0` vs `bin_0` | §3.2 命名 |
| 3 | 函数末尾少一条 `return` | §3.3 封块 |
| 4 | 少 `loop_phi@for_test(...)` | §3.4 LoopPhi |
| 5 | 少 `// R132-loop: ...` 注释 | §3.4 注释 |
| 6 | 少 `// compound assignment PLUS_ASSIGN lowered via PLUS` 注释 | §3.4 注释 |
| 7 | `switch` 没有分派 | §3.6 switch |

第 7 条是**语料级 TAC diff**才暴露的 —— 一致性夹具里当时还没有 `switch`。
补进夹具后，门禁把这条差异永久钉住。

---

## 5. 已知差异与未完成项

| 编号 | 差异 / 限制 | 状态 |
|---|---|---|
| K1 | C 的 `NULL`：CDT 记成未解析标识符 `NULL_0`，Clang 记成整数 `0` | **刻意保留**。`NullSourceDetector` 两种形状都认，对分析无影响 |
| K2 | `(void)` 参数表：CDT 的 mangled name 是 `f(void)`，Clang 是 `f()` | **刻意保留**。Clang 的写法与自己的调用点一致，跨 TU 重载消解自洽 |
| K3 | 建模头函数（`move` / `thread` / `mutex` …）只进 CDT 的 TU | 建模策略差异，非语法缺失。纯 C 语料影响为 0 |
| K4 | `sizeof(typedef)`：CDT 的 C++ 解析器把 `sizeof(int64_t)` 当成 type-id，降成 `"typeid(...)"` 占位常量；Clang 正确算出 8 | Clang 侧更准，但这是一处**两后端 TAC 不同**（`malloc(400)` 对 `malloc(binop)`）。修它要改 CDT 侧，属 CDT 的 bug |
| K5 | 存储层 `GlobalFunctionId` 的 symbol 仍是裸名 | 刻意未改。跨 TU 身份层会折叠同名方法，影响面仅 C++ 同名方法 |
| K6 | 剩余的规则级差异（CWE_476 / CWE_401 / CWE_119 / UNINITIALIZED_READ） | **数据流层面的差异，按用户指示后置**。本轮只保证 TAC 形状对齐 |

---

## 6. 语料证据（CWE-416，150 文件）

`--no-cache` 全量重跑，两后端各扫一遍：

| 规则 | Clang（R609 末） | Clang（R610 后） | CDT | R610 后与 CDT 之差 |
|---|---|---|---|---|
| CWE_476_NULL_POINTER_DEREFERENCE | 1590 | 1637 | 1737 | -100 |
| CWE_401_MEMORY_LEAK | 375 | 375 | 798 | -423 |
| **LOOP_BOUND** | **0** | **704** | 352 | +352 |
| CWE_119_BUFFER_ERROR | 502 | 336 | 344 | -8 |
| fathom:PATH | 352 | **0** | 0 | **0** |
| CWE_125_OUT_OF_BOUNDS_READ | 176 | **0** | 0 | **0** |
| CWE_787_OUT_OF_BOUNDS_WRITE | 176 | **0** | 0 | **0** |
| BUFFER_OVERFLOW | 696 | **0** | 0 | **0** |
| TAINTED_SCALAR | 88 | **0** | 0 | **0** |
| UNINITIALIZED_READ | 66 | 81 | 89 | -8 |
| CWE_416_USE_AFTER_FREE | 24 | 24 | 20 | +4 |
| CWE_415_DOUBLE_FREE | 6 | 6 | 6 | 0 |

**要点**：

- **Clang 侧凭空多出的 5 类规则（共 1488 条）全部归零** —— 它们是常量折叠缺失的
  连带后果，不是真实的漏洞差异；
- **LOOP_BOUND 从 0 变成 704**：Clang 侧此前因为 `LoopInfo` 缺失 + 下标不可证，
  这条规则根本不可能触发；现在能触发了。

---

## 7. 本轮改动文件清单

```
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java
    · binary() / unary()：常量折叠（§3.1）
    · "binop" / "unop" / "ternary" 命名（§3.2）
    · ternary 块标签 ternary_then/else/merge（§3.2）
    · Return / Break / Continue 之后封块（§3.3）
    · for / while / do 的 R135 LoopPhi + R132-loop 注释（§3.4）
    · leftmostRefName() / emitLoopPhi() / caseValue() 三个新 helper
    · switchStatement()：真正的 case 分派（§3.6）
    · 函数入口注释（§3.5）
    · compoundAssign()：复合赋值注释

fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangBackendParityTest.java   （新增，5 用例）
fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/parity.c                  （新增）
fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangBackendEndToEndTest.java  （断言改名 bin_ → binop_）
fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangCppEndToEndTest.java      （同上）
```

---

## 8. 可复现命令

```powershell
$env:MAVEN_OPTS='-Xmx3g'
$env:FATHOM_CLANG_PYTHON='D:\work\workspace\idea\engine\Fathom\.venv-clang\Scripts\python.exe'
Set-Location 'D:\work\workspace\idea\engine\Fathom'
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -pl fathom-clang test
```

语料双后端对比见 §6 的运行方式（`ScanMain --frontend clang|cdt --input <compile_commands.json>`）。
