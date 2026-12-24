# R264：从 Plumb 移植「路径上的消毒/守卫」工具

日期：2026-12-09
相关：[R262/R263 成员调用分派](R262-MEMBER-DISPATCH-2026-12-09.md)

---

## 1. 为什么移植它

Plumb 是同一套架构的另一个实现（多语言 TAC + DFA + 污点），它的
`plumb-ai` 里有一个工具，被它自己的注释称为「**降误报最有用的一个工具**」：

> A SQL_INJECTION finding where the variable is actually escaped by
> `setString()` in between is a false positive; this tool tells the LLM that.

⇒ 一条「这个值没有经过检查就到了 sink」的结论，只要在源到 sink 之间有
**守卫分支 / 消毒调用 / 常量覆盖**，它就可能是错的 —— 而分析器跨不过
函数边界自己看见这些。

Fathom 侧原本**没有这个能力**：`fathom-agent` 的工具清单里只有
`ast_grep` / `grep` / `read_file` / `inspect_tac` / `list_findings` /
`verify_finding` / `confirm_verdict` —— 复核一条发现时，模型可以看 TAC，
但没有一个工具直接回答「这段路径上有没有东西把这个值处理掉」。

---

## 2. 移植时改了什么

Plumb 的工具是按 **Plumb 的 TAC 形状**写的，Fathom 的 IR 不一样，
所以不是照抄：

| | Plumb | Fathom | 移植时怎么办 |
|---|---|---|---|
| 指令 | 一个扁平的 `TacInstruction`，带 `kind` 字段（`MOVE` / `BRANCH` / `CALL`） | 多个 record（`Assign` / `Branch` / `Call` / `BinaryOp` …） | 按 record 分派 |
| 行号 | 指令自带 `line` 字段 | 指令**不带行号**，行号在 `SourceMap` 里 | 用 `SourceMap.instructionLocation(ins)` 取 |
| 分支条件 | `ins.lhs1` | `Branch.condition()` 指向一个变量，变量来自 `BinaryOp(target, op, left, right)` | 顺着 `BinaryOp` 追一跳 |
| 常量覆盖 | `MOVE` + `Const` | `Assign(target, source)` + `source instanceof TacConst` | 直接判 record |
| 被调用名 | `ins.calleeSig` | `Call.function()` 是 `TacConst` 或 `TacVar` | 取名字并剥掉 `::` 后的最后一段 |
| 工具接口 | `id()` / `definition()` / `execute(ctx, JsonNode)` | `id()` / `parametersSchema()` / `execute(JsonObject, ToolContext)` | 按 Fathom 的约定重写 |

另外两处是 Fathom 自己的取舍：

* **参数多了 `path` 和 `function`。** Plumb 的工具用「当前 finding」隐含
  指明上下文；Fathom 的 `ToolContext` 里没有当前 finding，
  而 `inspect_tac` 已经是「给路径、现 lower 一次」的形状 ⇒ 沿用同一形状，
  不引入第二套上下文。
* **消毒函数名单保守。** 名单抄 Plumb 的，但名单外的名字一律报成
  「什么都没找到」—— 宁可让复核者多看一眼，也不要用一个猜的名字去
  否掉一条真发现。

「分支涉及这个变量」的判据只追**一跳**（条件是比较的结果时，看比较
用了哪个操作数）。再深的链条不追：一个隔了三次赋值的守卫，是复核者该
读的东西，不是工具该断言的东西。

---

## 3. 落地

* `fathom-agent/src/main/java/io/github/maijunsec/fathom/agent/tool/sanitizer/HasSanitizerOnPathTool.java`
* 注册进 `FindingTriager.defaultTools`（`fathom-agent/.../triage/FindingTriager.java`）
* 测试 `fathom-agent/src/test/java/io/github/maijunsec/fathom/agent/tool/sanitizer/HasSanitizerOnPathToolTest.java`
  （4 项：守卫 + 消毒都能找到 / 常量覆盖能找到 / 干净路径上如实说「没有」/ 缺参数被拒）

工具的输出形如：

```
Found 2 potential guard(s) for data between the whole function in handler:
L5: branch on data (possible guard: binop_0)
L7: call escapeHtml (known sanitiser)
```

---

## 4. 本轮没有做的

* **把消毒函数做成配置而不是硬编码名单。** 现在名单在源码里。
  Plumb 也是硬编码的（注释里说「用户可以改源码扩展」）。
* **让工具直接读分析器的结论**，而不是自己 lower 一遍文件。
  复核一次就 lower 一次，和 `inspect_tac` 一样的代价。
* **把「路径上有没有守卫」接进规则本身**（让引擎在报出发现之前先问一次）。
  那会改判定，不只是改复核工具。
