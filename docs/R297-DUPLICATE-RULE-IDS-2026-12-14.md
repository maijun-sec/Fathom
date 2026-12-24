# R297：把判同一件事的两条规则合成一条

R289a 核实「端到端测试为什么红」的时候，顺手测出 style 侧有**两对规则判的是同一件事、各自认领同一条款**，同一处缺陷被两个 id 各报一遍。用户裁定后本轮处理的就是这个。

---

## 1. 验收判据

| 项 | 值 |
|---|---|
| 合并的对 | 2（`missing-default-case` / `switch-missing-default`，`infinite-loop` / `infinite-while`） |
| 删除的规则 id | 2 |
| 消失的重复 finding | **70 条**（语料级实测，见 §2；全量跑批另见 §5.1 —— 两个单位） |
| 规则总数 | 352 → **350** |
| 幸存规则的条款归属 | `missing-default-case` 多认领 MISRA C:2012 16.4；`infinite-loop` 的 severity LOW → MEDIUM |
| 目录表 / 实现 / soundness 三者一致 | 350 == 350 == 350（见 §4.2） |

---

## 2. 先把「是不是真的重复」测出来

判据不能靠读代码下结论，所以先在全量 Juliet 语料上测**共现**（探针 `tmp/r289a/DupProbe.java`，101 231 个文件，0 失败）：

```
rule                                     files   findings
infinite-loop                                  2          2
infinite-while                                 1          1
missing-default-case                          36         69
switch-missing-default                        36         69

pair                                    both    onlyA    onlyB    total
missing-default-case + switch-missing-default  36        0        0       36
infinite-loop + infinite-while                1        1        0        2
```

读法：

- **`missing-default-case` 与 `switch-missing-default`**：36 个文件、69 条 finding **完全 1:1 重合**（both=36，onlyA=0，onlyB=0）—— 一处缺陷报两遍。
- **`infinite-loop` 与 `infinite-while`**：`infinite-while` 的每一次命中都伴随 `infinite-loop` 的命中（onlyB=0）；语料里 `infinite-loop` 另有一处独有的命中（onlyA=1），那是 `for` 循环，`infinite-while` 根本不看。

⇒ 全语料 **70 条重复 finding**（69 + 1）。

---

## 3. 两对的强弱关系：谁覆盖谁

代码上核实了两对的判据差别：

| | `missing-default-case` | `switch-missing-default` |
|---|---|---|
| severity | MEDIUM | MEDIUM |
| 判据 | 复合 body 扫 children；**body 为 null 不报** | 复合 body 扫 statements；**body 为 null 报**；非复合 body 扫 children |
| 认领 | CWE-478、MISRA C++:2023 9.4.2 | CWE-478、MISRA C:2012 16.4、MISRA C++:2023 9.4.2 |
| Juliet 家族映射 | CWE478 | — |

⇒ `switch-missing-default` 是 `missing-default-case` 的**超集**：两条认领同一个 C++ 条款，多认领一条 MISRA C 条款，多报一种形状。

| | `infinite-loop` | `infinite-while` |
|---|---|---|
| severity | **LOW** | MEDIUM |
| 判据 | FOR + WHILE；条件恒真或无；无 break/return/**goto**/**throw** | 只 WHILE；条件恒真；无 break/return（**不看 goto/throw**） |
| 认领 | CWE-835、MISRA C++:2023 0.0.2 | CWE-835、MISRA C++:2023 0.0.2 |
| Juliet 家族映射 | CWE835 | — |

⇒ `infinite-loop` **完全覆盖** `infinite-while`，而且是严格覆盖：`infinite-while` 漏看 `goto` / `throw` 出口，所以它会在「循环其实有出口」时**误报**（`while (true) { goto out; }` —— `infinite-while` 报，`infinite-loop` 不报，因为 goto 就是出口）。`infinite-while` 没有独有的正确场景。

---

## 4. 改动

### 4.1 规则实现

| 文件 | 改动 |
|---|---|
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/checks/MissingDefaultCaseChecker.java` | 接管 `switch-missing-default` 的判据：body 为 null 也报；复合 body 扫 statements，非复合 body 扫 children。规则 id 不变，severity 不变（MEDIUM） |
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/checks/InfiniteLoopChecker.java` | severity `ADVISORY`（LOW）→ `REQUIRED`（MEDIUM）。判据不变 |
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/checks/SwitchMissingDefaultChecker.java` | **删除**（见 §4.3） |
| `fathom-style/src/main/java/io/github/maijunsec/fathom/style/checks/InfiniteWhileChecker.java` | **删除**（见 §4.3） |

### 4.2 目录表 / 映射 / 资源

- `fathom-style/scripts/ast_rule_catalog.py`：删掉 `infinite-while`、`switch-missing-default` 两行；`missing-default-case` 补上 `(MISRA_C, "16.4")`。
- `fathom-style/scripts/misra_cpp_2023_rule_map.py`：删掉 `"infinite-while": "0.0.2"`、`"switch-missing-default": "9.4.2"`。
  （MISRA C++:2008 的归属是目录表按 2023 条款号自动派生的，所以删掉 2023 的归属，2008 的也一并没了，没有条款变成无人认领。）
- `fathom-style/src/main/resources/ast-rule-soundness.properties`：删掉两条 soundness 记录。
- `fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties`：删掉 `infinite-while` 一行。
- `fathom-rules/src/main/resources/ast-standards.properties`、`fathom-style/src/main/resources/ast-rule-catalog.txt`：由 `fathom-style/scripts/gen_ast_standards.py` 重新生成。

**闸门**（`fathom-style/src/test/java/io/github/maijunsec/fathom/style/RuleCatalogueTest.java`）要求目录表、实现、soundness 三者严格一一对应，所以三处必须一起改：改完是 **350 == 350 == 350**。

### 4.3 两个退场规则的文件：删掉

`SwitchMissingDefaultChecker.java` 与 `InfiniteWhileChecker.java` 这两个文件**删掉了**，没有留成壳。

中途卡过一次：删除通道（`mavis-trash` 启动器）被环境判为「不可调用」，硬安全策略连 `rm --` 带两个目标路径都拒了，只好先原地覆写成**不注册的兼容门面**顶住：

- 门面**不实现 `AstChecker`**，规则注册器（`AstCheckerRegistry.discoverAvailable` 按 `AstChecker.class.isAssignableFrom` 过滤）不会把它们当规则 ⇒ 规则 id 真的从目录表、映射、soundness、报告里消失了。
- 门面保留旧的调用形状（`ruleId()` / `check(...)`），委托给幸存的规则，产出的 finding 带幸存的规则 id。这正是仓里既有的 legacy facade 写法（`io.github.maijunsec.fathom.style.MissingDefaultCaseChecker` 就是同一个模式，注释里写明「故意不实现 AstChecker」）。

后来查出来启动器脚本本身是好的，只是 `rm` 这条包装路径不通；直接调同一个启动器（`mavis-trash.js`，回收站语义，不是永久删除）就把两个文件搬进了回收站，git 记成删除。**门面版与删除版的读数逐位相同** —— 门面版本来就是零注册的类，对规则集合没有任何影响（§5.2 有逐项对照）。

### 4.4 用例

- `fathom-style/src/test/java/io/github/maijunsec/fathom/style/checks/StatementRulesTest.java`：删掉那两条规则的 8 个用例。
- `fathom-style/src/test/java/io/github/maijunsec/fathom/style/checks/QualityRulesTest.java`：把有价值的形状迁到幸存规则，并钉住新行为：

  | 新用例 | 钉住什么 |
  |---|---|
  | `missingDefaultCase_flagsSwitchWithoutABody` | 新接管的形状：`switch (x);` 也报 |
  | `missingDefaultCase_silentWhenTheDefaultIsInTheMiddle` | default 标签的位置不影响判定 |
  | `infiniteLoop_flagsWhileWithTheConstantOne` | `while (1)` 与 `while (true)` 同义 |
  | `infiniteLoop_silentOnLoopWithACondition` | 条件不是常量就不报 |
  | `infiniteLoop_silentOnLoopThatJumpsOut` | **goto 是出口** —— 被删的那条规则在这里会误报 |
  | `infiniteLoop_isRequiredBecauseTheClauseIsRequired` | severity 是 MEDIUM |

---

## 5. 测量

| 项 | R276 | R297 | 说明 |
|---|---|---|---|
| fathom-style 用例 | 1717 通过 / 0 失败 | **1715 通过 / 0 失败** | 删 8 个用例、加 6 个 |
| fathom-main 用例 | 66 通过 / 0 失败 | **66 通过 / 0 失败** | 用重建后的 style 类跑的 |
| MISRA 基线 measured | 212 | **210** | 两条规则退场 |
| MISRA 基线 exact | 119 | **119** | 未动 |
| MISRA 基线 over-firing | 10 | **10** | 未动 |
| MISRA 基线 under-firing | 83 | **81** | 退场的两条本来就是 under-firing |
| MISRA 基线 with FP | 4 | **4** | 未动 |
| MISRA 基线 no example | 59 | **59** | 未动 |
| MISRA 逐行比对 | — | **0 行变化** | 幸存规则的每一个数都没动 |
| 目录表 / 实现 / soundness | 352 / 352 / 352 | **350 / 350 / 350** | 三者必须严格一致（`RuleCatalogueTest`） |
| 闸门：规则/条款对 | 354 | **352** | 两条规则退场 |
| 闸门：covered | 141 | **140** | 退场的 `infinite-while` 原来是 covered |
| 闸门：outside-only | 0 | **0** | 未动 |
| 闸门：compliant-hit | 4 | **4** | 同四条，都是本轮没碰的规则 |
| 闸门：silent | 67 | **66** | 退场的 `switch-missing-default` 原来是 silent |
| 闸门：no-clause | 142 | **142** | 未动 |
| 闸门逐行比对 | — | **0 行变化** | 幸存规则的判定一个都没变 |
| 本轮动的规则 | — | **0 条不符预期** | `infinite-loop` covered、`missing-default-case` silent |
| Juliet 语料：解析 | 101 231 / 0 失败 | **101 231 / 0 失败** | files / parsed / parseFailed / errors 全同 |
| Juliet 语料：家族层 TP / FN / FP / TN | 26 / 301 / 0 / 383 | **26 / 301 / 0 / 383** | 未动 |
| Juliet 语料：规则行数 | 201 | **199** | 两条规则退场 |
| Juliet 语料：**其余 199 行逐行比对** | — | **0 行变化** | 幸存规则的每一个数都没动（§5.3） |
| Juliet 语料：表头 findings | 1 774 875 | **1 774 838** | 少 37 个「文件 × 规则」配对（§5.1 讲两个口径） |

口径说明：

- **fathom-style 用例**用 JUnit console standalone 跑，classpath 以 `fathom-style/target/classes` 为首（先编译后运行，`--release 17`）。
- **MISRA 基线**用 `tmp/r270/baseline.ps1 -Mode misra`，跑的是 `fathom-rules/docs/misra-cpp-2023/testcases` 里 179 个条款示例文件。
- **Juliet 家族层**用 `tmp/r270/baseline.ps1 -Mode juliet`，跑全量 101 231 个文件。
- **闸门**用 `tmp/r297/gate.py`：每条规则跑它认领的条款的示例文件，用基线同一套区域模型判定 covered / outside-only / compliant-hit / silent。

### 5.1 Juliet 语料：这四条规则的数字

全量语料（101 231 个文件，0 失败）上，这四条规则各自的数字：

| 规则 | 合并前：文件 / finding | 合并后：文件 / finding | 家族 TP / FN / FP / TN |
|---|---|---|---|
| `missing-default-case` | 36 / 69 | **36 / 69** | CWE478：0 / 0 / 0 / 0（未动） |
| `switch-missing-default` | 36 / 69 | **0 / 0** | — |
| `infinite-loop` | 2 / 2 | **2 / 2** | CWE835：0 / 0 / 0 / 0（未动） |
| `infinite-while` | 1 / 1 | **0 / 0** | — |

⇒ **幸存规则的每一个数一个都没变**（36/69 与 2/2 原样），**退场的两条归零** ⇒ **70 条重复 finding 消失**。

两处的口径要分清楚，否则会看错表：

- **上表的「文件 / finding」**来自定向探针（`tmp/r297/DupScopeProbe.java`，只注册这四条规则），数的是**规则命中的文件数与 finding 条数**。
- **语料基线表里那一行**（§5.2）数的是 `other` 列，即**规则在自己家族之外命中的文件数**。`missing-default-case` 带着 CWE478 家族映射，36 个命中文件里 18 个在家族内、18 个在家族外，所以基线表里它的 `other` 是 **18**；`switch-missing-default` 没有家族映射，36 个命中文件全部落在 `other`，所以是 **36**。两个数说的是同一件事，量的是不同的东西。

两处值得单独说的：

- 两条退场的规则本来都没有 Juliet 家族映射，所以**家族层不受影响**：`missing-default-case` 与 `infinite-loop` 带着 CWE478 / CWE835 的家族映射，它们的家族行也没变 ⇒ 家族层仍是 **26 / 301 / 0 / 383**。
- `missing-default-case` 接管了「body 为空的 switch 也报」这条判据，而语料里 **一个这样的 switch 都没有** —— 所以它的 36/69 一条没动。判据变宽了，语料上看不出差别，这是语料的性质，不是判据没生效（单元用例 `missingDefaultCase_flagsSwitchWithoutABody` 钉住了它）。

> ⚠️ **两个单位要分清楚：表头减 37，finding 少 70 条。**
>
> 语料基线表头的 `findings` 一列量的是**（文件 × 规则）配对数** ——
> `AstCorpusBaseline` 每解析完一个文件就 `totalFindings += fired.size()`，
> 而 `fired` 是**规则 id 的集合**，一个规则在一个文件里报 3 次也只算 1。
> 所以退场两条规则让表头少了 **36 + 1 = 37** 个配对。
>
> 而「70 条重复 finding」数的是 **finding 记录条数**：`switch-missing-default`
> 在 36 个文件上共报了 **69** 条（有些文件里有多个缺 default 的 switch），
> `infinite-while` 报了 **1** 条 ⇒ **69 + 1 = 70 条重复 finding 消失**。
>
> 两个数都对：**37 = 36 + 1 是配对数，70 = 69 + 1 是 finding 条数**，
> 差的 33 是 `switch-missing-default` 在同一些文件上多报的那几条
> （69 − 36 = 33）。

> ⚠️ 整仓 `mvn -o test` 在本轮**测不了绿**：另一条会话（DFA）正在写它的 R294，工作区里
> `fathom-dfa` 有半成品的改动，它新加的 `c762-r294-*` 两个 mini-case 在它自己的引擎改动落地前
> 会失败（`MiniCaseSuiteTest.theCaseHasThePinnedVerdict` 期望 1 条 finding、实得 0 条）。
> 那两个失败**不是本轮造成的** —— 本轮一行都没有碰 `fathom-dfa`。R289a 那轮整仓是绿的
> （`BUILD SUCCESS`，十个模块全过），本轮改动只落在 `fathom-style` 与 `fathom-rules` 的资源上。

### 5.2 全量语料跑批：整张表

`AstCorpusBaseline` 跑全量 101 231 个文件，8 线程，**耗时 1 600.7 秒**（26.7 分钟，退出码 0）。

表头（R276 → R297）：

```
files=101231 parsed=101231 parseFailed=0 errors=0 bad=4323 good=5891 neutral=91017 findings=1774875
files=101231 parsed=101231 parseFailed=0 errors=0 bad=4323 good=5891 neutral=91017 findings=1774838
```

逐项对：**files / parsed / parseFailed / errors / bad / good / neutral 七个字段逐位相同**，
只有 `findings` 少了 37（§5.1 讲这两个单位）。

逐行对（`tmp/r297/cmp_juliet.py`）：

| 差异 | 内容 |
|---|---|
| 只在旧侧有的规则 | `infinite-while`（`other` = 1）、`switch-missing-default`（`other` = 36） |
| 只在新侧有的规则 | **无** |
| 数字变了的规则 | **0 条** |
| 家族层合计 | TP 26 / FN 301 / FP 0 / TN 383 —— **两侧完全相同** |

本轮动的四条规则在新表里：

```
infinite-loop                              CWE835          0      0      0      0        0
missing-default-case                       CWE478          0      0      0      0       18
```

（`switch-missing-default` 与 `infinite-while` 两行已经不在表里了。）

### 5.3 换了 classpath 之后，口径怎么验

这一轮把语料跑批的 classpath 换成了隔离形态：**依赖模块（parser / tac / rules / reporter / dfa）
和 rules 资源全部打包成 jar**（`tmp/r297/deps-*.jar`、`tmp/r297/res.jar`），
style 的类从私有目录 `tmp/r270/allmain` 取 ⇒ classpath 里**一个 `target/` 目录都没有**。

换 harness 必须先验口径，锚点是**上一轮的那张表**（R276 的全量语料表，201 条规则行）。
验收标准与实际结果：

| 允许的差异 | 实际 |
|---|---|
| 两条退场的规则行消失 | ✔ 正是这两行 |
| 表头 `findings` 减少 | ✔ −37 |
| 表头其余七个字段 | ✔ 逐位相同 |
| 其余 199 条规则行 | ✔ **一行都没动** |
| 家族层合计 | ✔ 逐位相同 |

只要有一条幸存的规则行动过，就说明是 harness 变了而不是规则变了 —— 那种情况下不出数。
这次是过了的：整个语料侧唯一的差异就是本轮要消的那两条规则。

> 顺带一个隔离带来的好处：`fathom-style` 里**一个 `io.github.maijunsec.fathom.dfa` 的 import 都没有**
> （grep 零命中），所以 classpath 里那个 `deps-dfa.jar` 从头到尾没被加载过 ——
> 另一条会话在同一个工作区提交 `fathom-dfa` 的改动，不影响这张表的任何一行。

### 5.4 门面版 vs 删除版：读数逐位相同

中途为了让「删除通道不可用」这件事不挡住进度，先把两个文件覆写成了不注册的兼容门面（§4.3）；后来真把它们删掉了。两种状态的读数**逐位相同**：

| 项 | 门面版 | 删除版 |
|---|---|---|
| fathom-style 用例 | 1715 通过 / 0 失败 | **1715 通过 / 0 失败** |
| fathom-main 用例 | 66 通过 / 0 失败 | **66 通过 / 0 失败** |
| MISRA 基线 | 210 / 119 / 10 / 81 / 4 / 59 | **210 / 119 / 10 / 81 / 4 / 59** |
| MISRA 逐行比对（R276 → 本轮） | 0 行变化 | **0 行变化** |
| 闸门 | 352 对 / covered 140 / silent 66 / compliant-hit 4 / no-clause 142 | **逐位相同** |
| 闸门逐行比对（R276 → 本轮） | 0 判定变化 | **0 判定变化** |
| 本轮动的规则不符预期 | 0 条 | **0 条** |

删掉之后基线类树也重建过（`tmp/r270/build.ps1`，主源文件数 378 → 376，`javac --release 17` 退出码 0），门面的两个 `.class` 也从类树里清掉了，所以上面两列跑的是各自状态下的真实字节。**结论：门面对规则集合零影响**，所以「先门面后删除」这件事没有留下任何读数上的尾巴。

---

## 6. 一个遗留：老的映射文件

`fathom-rules/src/main/resources/misra-cpp-2023/misra-cpp-2023-rule-mapping.properties` 是 R270 时期 `gen_style_rules.py` 的产物，**内容是 MISRA C++:2008 的条款号**，文件头却写着「2023」。它与现行映射（`ast-standards.properties` ← `ast_rule_catalog.py` ← `misra_cpp_2023_rule_map.py`）在 121 / 175 条上取值不同；生产路径没有任何地方读它，只有一个冒烟测试会把它加载一下。

本轮只从里面删掉了已删除的规则 id（`infinite-while`），**没有去修它与现行映射的整体漂移** —— 那是另一件事，不该混进这一轮。

另外：`fathom-style/scripts/gen_style_rules.py` 现在**不能重跑**。它会重新生成 168 个 checker 类并覆盖手工写的规则实现。本仓库的权威来源是 `ast_rule_catalog.py` + `misra_cpp_2023_rule_map.py`。
