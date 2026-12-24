# R289a：让端到端测试认内容派生 id

DFA 会话在 R288 收尾时反馈：整仓 `mvn -o test` 红 6 个，失败点全在 `fathom-main` 的两个端到端测试上 —— 它们还在按旧约定写死 `fathom:CWE-<n>`。

本轮处理的就是这个。先说结论：**错的是测试的期望，不是 style 管线**，所以改的是测试，没有回退 style 管线的 id 约定。

---

## 1. 验收判据

| 项 | 值 |
|---|---|
| 失败的测试 | 6（`StyleEndToEndTest` 5 个 + `MixedPipelineEndToEndTest` 1 个） |
| 失败存在的时间 | **自 R270 起**（不是 R288 引入的，见 §2） |
| 改动的文件 | 2（都在 `fathom-main/src/test/java/io/github/maijunsec/fathom/cdtmain/`） |
| 两个测试类 | **10 通过 / 0 失败** |
| 整仓 `mvn -o test` | 见 §5 |
| 引擎行为 | **零改动** —— 一行产品代码都没动 |
| 规则 / 判据 / 条款映射 | 全部不变 |

---

## 2. 前提核实

动手之前先把三条前提查清楚，因为「是测试错了还是管线错了」决定了改哪一边。

**其一：那两个测试类确实没跟上。**
`StyleEndToEndTest` 与 `MixedPipelineEndToEndTest` 自初始提交 `2e03b91` 起没有被改过，里面的断言一直写死 `fathom:CWE-676` / `fathom:CWE-478` / `fathom:CWE-835` / `fathom:CWE-690`。

**其二：style 管线在 R270 换了 id 约定。**
`fathom-style` 自 R270（`e3cd2bc`）起改为内容派生 id —— `dangerous-function`、`missing-default-case`、`infinite-loop`、`unchecked-malloc`；规则所属的标准（CWE、MISRA 章节）由外部映射放在 id 旁边，不再编进 id 里。`fathom-style` 自己的用例（`StyleCheckerTest`）断言的就是 `assertEquals("dangerous-function", …)`。

**其三：混合管线里 style finding 不会被改写。**
`AnalysisEngine.enrichRuleIds` 只给 `ruleId == null` 的 finding 补 id（按 Kind→CWE 表），**不覆盖已有 id**。所以 style finding 在混合管线里保持内容派生 id。

⇒ 三条合起来：**这 6 个失败自 R270 起就一直存在**，是那次改约定时漏掉的两个测试类，不是 R288 引入的回归。

---

## 3. 判定：改测试，不改管线

让 style 管线吐回 `fathom:CWE-NNN` 看起来能让测试原样通过，但那是**倒着走**：

1. 它撤销 R270 的约定 —— 那个约定的内容是「id 说清是哪条规则，标准另放一处」，本身就是为了让 id 与 CWE 解耦；
2. 它会打破 `fathom-style` 自己的 id 断言（`StyleCheckerTest` 断言内容派生 id）。

两条管线共用一个 reporter，id 不同是允许的：`fathom-dfa` 保留它自己的 `fathom:CWE-NNN` / R113 UUID 约定，`fathom-style` 用内容派生 id。**同一份报告里两种 id 并存，是设计，不是缺陷。**

⇒ 改测试。

---

## 4. 改动清单

### 4.1 `fathom-main/src/test/java/io/github/maijunsec/fathom/cdtmain/StyleEndToEndTest.java`

- 辅助方法 `hasRuleId(findings, prefix)`（前缀匹配）改为 `hasRule(findings, ruleId)`（精确匹配）。前缀匹配在内容派生 id 下没有意义 —— 精确匹配才能断「这个 id 是不是这一条规则」。
- 5 处断言改为内容派生 id：`dangerous-function`（gets、strcpy、snprintf 的否定断言各一处）、`missing-default-case`、`infinite-loop`、`unchecked-malloc`。
- 断言消息同步改写（原来写的是 `CWE-676 DangerousFunction finding` 这类）。
- 类 javadoc 写清约定：style finding 的 `ruleId` 是触发它的那条规则的名字，标准在 id 旁边。

### 4.2 `fathom-main/src/test/java/io/github/maijunsec/fathom/cdtmain/MixedPipelineEndToEndTest.java`

- style 断言 `fathom:CWE-676` → `dangerous-function`。
- data-flow 断言 `fathom:CWE-401` **保持不变** —— 那是 data-flow 管线自己的约定，改它就改错了东西。
- 类 javadoc 里「两类 finding 都带 CWE-NNN id」改为「data-flow 带 `fathom:CWE-NNN`、style 带内容派生名」。

两个文件都保持原有的 CRLF 行尾。

---

## 5. 测量

- **两个测试类**：直接用 JUnit console standalone 跑（classpath 以 `fathom-main` 为首）⇒ **10 tests / 0 failures**。
- **整仓 `mvn -o test`**：**BUILD SUCCESS**，10 个模块全绿。

  | 模块 | 结果 | 测试数 | 耗时 |
  |---|---|---|---|
  | fathom-rules | SUCCESS | 36 | 4.024 s |
  | fathom-parser | SUCCESS | 47 | 8.135 s |
  | fathom-tac | SUCCESS | 356 | 8.393 s |
  | fathom-clang | SUCCESS | 134 | 58.913 s |
  | fathom-reporter | SUCCESS | — | 0.065 s |
  | fathom-dfa | SUCCESS | 1827（skipped 6） | 19:42 min |
  | fathom-style | SUCCESS | 1717 | 23.364 s |
  | fathom-main | SUCCESS | 66 | 34.749 s |
  | fathom-agent | SUCCESS | 21 | 7.535 s |

  其中 `StyleEndToEndTest` 7 通过、`MixedPipelineEndToEndTest` 3 通过。

  ⚠️ `fathom-dfa` 那一档的 19 分 42 秒几乎全在 `R449Cwe190FpscandumpTest`（963.6 s）上 —— 那是该模块自己的 Juliet 家族扫描用例，与本轮改动无关（`fathom-dfa` 是数据流管线的模块，本轮一行都没碰）。

---

## 6. 遗留：两对规则判同一件事

本轮核实前提时顺带测出来的（`tmp/r289a/DupProbe.java`，跑全量 Juliet 语料）：

| 对 | 判的是 | 认领的标准 | 实测共现 |
|---|---|---|---|
| `missing-default-case` / `switch-missing-default` | switch 没有 default 标签 | CWE-478；MISRA C++ 9.4.2 与 MISRA C 16.4 | 同一批文件**两条同时触发**，没有只触发一条的 |
| `infinite-loop` / `infinite-while` | 循环没有出口 | 都是 MISRA 0.0.2 + CWE-835 | `infinite-while` 是 `infinite-loop` 的真子集 |

⇒ 同一处缺陷被两个 id 各报一遍。这是 **id 层面的产品决定**（保留哪个 id、还是合并），本轮不擅自动手。

⚠️ **耦合点**：如果保留的是 `switch-missing-default` / `infinite-while`，`StyleEndToEndTest` 里 `missing-default-case` 与 `infinite-loop` 两处断言要跟着改。

---

## 7. 与 DFA 会话的边界

本轮只动了 `fathom-main` 的两个测试文件，**没有碰 `fathom-dfa` 任何文件**，与该会话的 R289（sink 家族）工作无交集。
