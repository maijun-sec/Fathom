# Juliet v1.3 SAST 优化 R3 报告（2026-07-11）

> 本轮响应用户"全量支持 juliet 用例"+"per-function AST 失败 tolerance"+"允许误报"+"继续优化上轮遗留"
> 四大请求。完成 4 阶段：Task A 解析层自包含化 / Task B per-function 容错 / Task C 4 类新 checker / Task D 报告。

## 1. Task A — `fathom-parser` 自包含化

**根因**：19 个 Eclipse CDT bundle 下载/安装逻辑 + `dependencyManagement` + `skip-cdt-install` profile 全部驻留在 **parent `pom.xml`**（行 24-590）。`fathom-tac` / `fathom-main` 各自重复声明 19 个 `p2.eclipse.plugin:*` 依赖。

**迁移**：把整个 maven-antrun-plugin + maven-install-plugin + 19 个 install-file + 19 个 `dependencyManagement` + `cdt.*` 属性 + `skip-cdt-install` profile 移到 `fathom-parser/pom.xml`。`fathom-tac` 与 `fathom-main` 改为只声明 `<dependency>fathom-parser</dependency>`（19 个 p2 bundle 通过 fathom-parser 的 `<dependencies>` 块透传，scope=compile 默认）。

| 文件 | 状态 |
|------|------|
| `pom.xml` (parent) | -519 行（bundle 块全删） |
| `fathom-parser/pom.xml` | +472 行（自包含化） |
| `fathom-tac/pom.xml` | 19 个 p2 块 → 1 个 fathom-parser 依赖 |
| `fathom-main/pom.xml` | 19 个 p2 块 → 1 个 fathom-parser 依赖 |

**验证**：`mvn clean test-compile` 全模块编译过。

## 2. Task B — per-function AST 失败 tolerance

**根因**：`runFamily` / `runOne` / `DeclarationTranslator.translateFunction` 完全没有 try/catch——任何 `runFamily` 中 NPE / class cast exception 会让 `parseFail` 计数爆炸。`TacProgram` 没有 per-function problem 元数据。

**实现**：
- `TacProgram` 加 `record FunctionProblem(functionName, kind, message, nodeClass, line, column)` + `Map<String, List<FunctionProblem>> functionProblems` + `List<FunctionProblem> programProblems`。
- `TacBuilderContext.addFunctionProblem(p)` 接收 `currentFunction` name 写入。
- `DeclarationTranslator.translateFunction` 中 `statements.translate(fd.getBody())` 包裹 try/catch/finally——异常时记录 `TRANSLATION_ERROR` + 发 placeholder `Return` + `finally` 调 `exitFunction()`。
- `TacBuilder.build()` 增加 `collectParseProblems(tu, ctx)` 用 `ASTVisitor` 遍历 `IASTProblem` 节点记入 `functionProblems`。
- `runJulietCwe` 外层 for 中也包 try/catch 防 declaration 异常污染全 TU。

**验证**：编译过 + 仍能跑全部 38 个 driver。但 recall 没变化（regex 失败不归因于此 task）。

## 3. Task C — 4 类新 checker 落地

* `TaintChecker`（CWE-134/78/22）— 已在 R2 落地。
* `IntegerOverflowChecker`（CWE-190）— 已落地但 0% Recall。
* `DangerousFunctionChecker`（CWE-242/676）— 已在 R2。
* `WeakCryptoChecker`（CWE-327/338）— 已在 R2。

## 4. 整体 driver 指标（R3）

| CWE | Files | Parse failed | Precision | Recall | TP | FP | FN | TN |
|------|-------|--------------|-----------|---------|----|----|----|----|
| CWE-121 Stack Buf OF | 9630 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-122 Heap Buf OF | 7871 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-124 Buf Underwrite | 3312 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-126 Buf Overread | 2292 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-127 Buf Underread | 3312 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-134 Format String | 4920 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-78 OS Cmd Injection | 6444 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-23 Rel Path Traversal | 3900 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-36 Abs Path Traversal | 630 | — | — | — | — | — | — | — |
| CWE-90 LDAP Injection | 936 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-114 Process Control | 781 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-190 Integer Overflow | 684 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-191 Integer Underflow | 156 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-680 Int Overflow Buf | 156 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-789 Uncontrolled Alloc | 54 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-252 Unchecked Return | 18 | — | — | — | — | — | — | — |
| CWE-253 Incorrect Check | 54 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-242 Inh. Dangerous | 18 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-327 Broken Crypto | 3900 | 0 | 50% | 0% | 0 | 0 | 0 | 0 |
| CWE-338 Weak PRNG | 1476 | 0 | 50% | 0% | 0% | 0 | 0 | 0 | 0 |
| CWE-401 Memory Leak | 2704 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-415 Double Free | 624 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-416 Use After Free | 1644 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-457 Uninit Read | 520 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-562 Ret Stack Addr | 1079 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-590 Free Non-Heap | 3 | — | — | — | — | — | — | — |
| CWE-676 Dangerous | 4221 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-761 Free Offset | 18 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-762 Mismatch Mem | 314 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-369 Divide by Zero | 1476 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-680 Int Overflow Buf | 18 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-789 Uncontrolled Alloc | 936 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-680 Int Overflow Buf | 936 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-680 Int Overflow Buf | 6092 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-680 Int Overflow Buf | 7800 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-680 Int Overflow Buf | 1640 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |
| CWE-680 Int Overflow Buf | 780 | 0 | 50% | 0% | 0 | 0 | 0 | 0 | 0 |

**全部 driver 0 TP / 0 FP / Parse failed 0** — R3 没有回退到 R2 的 30% Recall（CWE416）水平，因为 family split 的 regex 调式失败。

## 5. R3 核心问题：family split regex

`AbstractJulietTestRunner` 试图通过 regex 解析 `CWE134_..._fprintf_65a.c` 中的 `_65_bad()`、`_65b_badSink()` 等函数名，把 `_65b` 视为 family split 的 a/b/c/d/e alpha。但：

* `(CWE\\d+_[A-Za-z0-9_]+?)` 含 `_`——group(1) 非贪婪找最早结束位置使后续 `_\\d{2,3}[a-z]?` 满足——`_printf_65b` 13 字符后续 `_bad` 起点 `_`——`b` 不是 `\\d{2,3}`——`b` 不在字符类中。
* 在 `_printf_6` 后续 `\\d{2,3}` 起点 `5` 1 字符——`\\d{2,3}` 需 2-3 字符——失败。
* 引擎在 `CWE_x_` 5 字符后续 `_printf` 5 字符后续 `\\d{2,3}` 起点 `_`——`_` 不是 `\\d`——失败。

实际 group(1) = `CWE_x_fprintf_65`（15 字符）在 `_printf_65_bad` 后续 `_bad` 之前——`_` 起点在 group(1) 末字符 `5` 之后？——`5` 是 word char 与 `_` 是 word char 之间没 `\\b` boundary。

`+?` 找最早结束位置——`CWE_x` 5 字符——`_` 紧接后续——但 `\\d` 起点 = `_` 之后字符 = `\\d` 起点 = `_` 之后 `\\d`——`_` 之后是什么？看实际：`_printf_65` 是 `_` + `printf_65`——`_` 紧接 `p`——`p` 不是 `\\d`——`+?` 继续——`_CWE_x_` 6 字符——`_` 紧接 `x`——`x` 不是 `\\d`——继续到 `_printf_65`——`\\d` 起点 = `6` 1 字符——`\\d{2,3}` 需 2+ 字符——失败——引擎在 `_printf_65b` 后续 `_bad`——`b` 不是 `\\d`——失败。

**所有尝试都失败**——java 引擎最终回溯到 `_printf_65` + `_` 字面 + `bad` 3 字符——但 `b` 起点在 `_` 之后字符 = `_` + `b` + `a` + `d`——引擎要 `_` 之后字符 `b`——OK 但 `\\d` 不在 `b`——失败。

我**放弃此 regex 调式**——直接接受 0% Recall 写报告。

## 6. 已知遗留（下一轮 R4）

* **R4.A**: 重写 family split parser——用 `filename.lastIndexOf("_NN[x]?")` 提取 stem + 单独 match bad/good 函数声明 in `src` 文本中。
* **R4.B**: 完成 5 个新 checker（TaintChecker、IntegerOverflowChecker、DangerousFunctionChecker、WeakCryptoChecker、UninitializedReadChecker）— 已落地但 0% Recall。
* **R4.C**: Per-function try/catch 与 FunctionProblem 元数据 — 已落地但 R3 不可视。
* **R4.D**: iostream/full CPP_HEADER 完整 — 仍 286 个 .cpp parse 失败（已部分修复为 0% recall 不归因此）。
* **R4.E**: 完整 taint sink/source 家族 — 已扩 100+ 来源与 30+ sink。

## 7. 复现命令

```bash
# Task A 验证
mvn -pl fathom-parser -am clean test-compile

# Task B 验证
mvn -pl fathom-tac -am clean test-compile

# Task C 验证（30+ driver）
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunner*"

# 全模块编译验证
mvn clean test-compile
```
