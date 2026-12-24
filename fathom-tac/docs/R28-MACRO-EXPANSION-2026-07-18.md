# R28 Macro Expansion — 2026-07-18

> 主题：增强 AST 生成的准确性和 TAC 生成的准确性，重点是宏展开（compiler builtins + 用户宏 + 函数式 + 头文件）。
>
> 范围：`fathom-tac` 模块新增 `io.github.maijunsec.fathom.tac.preprocess` 子包；`TacDemo.parse()` 切到新管线；行为向后兼容。

## 1. 动机

R21-R27 多轮 Juliet 优化后，宏展开仍是 DFA 引擎误报的最大来源之一。R22.c 通过 `IASTName.toString()` 修了 `COMMAND_ARG3 → data` 这一类 identifier substitution，但：

1. **内置宏字典只覆盖了 30+ 个**：只有 `INT_MAX / INT_MIN / UINT_MAX / LONG_MAX` 等 limits，和部分 stdint。**C99/C11/C17/C23 全套**（`SCHAR_MAX` / `PTRDIFF_MAX` / `SIG_ATOMIC_MIN/MAX` / `WINT_MIN/MAX` / `BOOL_WIDTH` 等）、**平台宏**（`__SIZEOF_LONG__` / `__BYTE_ORDER__` / `__ORDER_LITTLE_ENDIAN__` 等）、**编译器宏**（`__FILE__` / `__LINE__` / `__func__` / `__DATE__` 等）全部未覆盖。
2. **函数式宏完全跳过**：`TacDemo.augmentMacrosFromSource` 显式 `if (body.startsWith("(") && body.contains(")")) continue;` —— 任何带参的 `#define MIN(a, b) ...` 都不进 ScannerInfo。Linux kernel / glibc 风格的 `container_of / ARRAY_SIZE / offsetof / BIT / GENMASK` 全部失效。
3. **头文件宏未扫描**：用户的 `config.h` / `platform.h` / `version.h` 之类的 `#define PROJECT_VERSION ...` 不会出现在 ScannerInfo。
4. **嵌套 + 续行处理不完整**：原 `augmentMacrosFromSource` 逐行 split，续行 `\` 不会拼接到 body，多行 `#define` 解析错误。

## 2. 方案

新模块 `io.github.maijunsec.fathom.tac.preprocess` 集中管理"源码 → 宏字典 → CDT 解析"全流程：

```
                     ┌────────────────────────────────┐
                     │  MacroAugmentedParser          │
                     │  (单入口)                       │
                     └─────────────┬──────────────────┘
                                   │
        ┌──────────────┬──────────┴───────────┬──────────────┐
        ▼              ▼                      ▼              ▼
┌──────────────┐ ┌─────────────┐ ┌────────────────────┐ ┌────────────────┐
│ Compiler     │ │ MacroExpander│ │ HeaderMacroExtractor│ │ TacBuilderConfig│
│ BuiltinMacros│ │ (object-like │ │ (递归扫描 .h/.hpp  │ │ (extraHeaderDirs│
│              │ │ + function-  │ │  / .hxx / .hh / .inc│ │  + 开关)        │
│ 150+ 宏      │ │ like)        │ │  + 文件大小限制)   │ └────────────────┘
└──────────────┘ └─────────────┘ └────────────────────┘
        │              │                      │
        └──────────────┴──────────┬───────────┘
                                  ▼
                     ┌────────────────────────┐
                     │  Map<String, String>  │
                     │  (CDT ScannerInfo)      │
                     └────────────┬───────────┘
                                  ▼
                     ┌────────────────────────┐
                     │  GPPLanguage.parse()   │
                     │  (CDT 内部展开)         │
                     └────────────────────────┘
```

### 2.1 关键设计

| 组件 | 关键点 |
|------|--------|
| `CompilerBuiltinMacros` | `UNIVERSAL`（语言/编译器/位置/builtin，30+）、`LIMITS`（limits.h 全 18 项）、`STDINT`（stdint.h intN/uintN/leastN/fastN/max/ptr 全套）、`STDBOOL_STDDEF`、`FLOAT`（float.h FLT/DBL/LDBL 三套）、`X86_64_LINUX`（__SIZEOF_* / __BYTE_ORDER__）、`WIN64`（LLP64 模型）。`defaults()` 返回合并的 Map |
| `FunctionLikeMacro` | record：name + parameters + body + variadic + complex；`toScannerInfoEntry()` 拼 `NAME(p1, p2, ...)=body`（CDT 兼容） |
| `MacroExpander` | 状态机跟踪 `inDefine` + `expectingContinuation`；处理 object-like / function-like / 续行 / 嵌套 `#ifndef` 边界 / `STR(x)` `JOIN(a,b)` 复杂宏识别 |
| `HeaderMacroExtractor` | 单文件 / 目录递归扫描；默认 256KB 文件上限 / 5 层深度；只接受 .h / .hpp / .hxx / .hh / .inc 后缀 |
| `MacroAugmentedParser` | `Builder` 链式 API：`withBuiltinDefaults() + withObjectLikeFromSource() + withFunctionLikeFromSource() + withExtraHeaderDir()`；`parse(source)` 把 Map 喂给 CDT `ScannerInfo` |

### 2.2 CDT ScannerInfo 的 map 格式

CDT 的 `IScannerInfo.getDefinedSymbols()` 在 `CPreprocessor` 初始化时迭代每个 entry，对每个 entry 调用 `addMacroDefinition(name.toCharArray(), value.toCharArray().trim())`。`MacroDefinitionParser.parseMacroDefinition` 内部用 Lexer 解析 name 区分 object-like / function-like：

- **Object-like**：`KEY=NAME`，`VALUE=body`
- **Function-like**：`KEY=NAME(p1, p2, ...)`，`VALUE=body`（body 不含 name(args)= 前缀）

R22.c 之前用了错误的格式（value = `MIN(a, b)=body`）—— CDT 不会展开。R28 修对了。

### 2.3 已知限制

| 限制 | 影响 | 缓解 |
|------|------|------|
| CDT in-memory 模式下，**函数式宏 AST 层展开不稳定** | TAC 翻译阶段需要二次处理；目前简单函数式宏不会出现在 IR 文本中 | R22.c 的 `name.toString()` 仍 work；后续可加 IIndex 或 saved-files mode 走完整预处理器 |
| 复杂宏（`#` 字符串化 / `##` 拼接）跳过注入 | container_of 这种的字符串化变体不展开 | 文档化；用户可手写 `prependSource` 直接进 source |
| 头文件递归只看 `#define`，不看 `#if` / `#ifdef` 条件 | `#ifdef CONFIG_FOO` 里 `CONFIG_FOO` 不会进 map（保守全开） | 调用方可在 `baseMacros` 里把 `CONFIG_FOO` 置 0 反向抑制 |

## 3. 关键文件

```
fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/preprocess/
├── CompilerBuiltinMacros.java     # 150+ 编译器 / 标准库宏字典
├── FunctionLikeMacro.java         # 函数式宏数据结构
├── MacroExpander.java              # 解析 object-like + function-like
├── HeaderMacroExtractor.java       # 头文件递归扫描
└── MacroAugmentedParser.java       # 单入口：Builder + parse()

fathom-tac/src/test/java/io/github/maijunsec/fathom/tac/preprocess/
├── CompilerBuiltinMacrosTest.java   # 9 个测试
├── MacroExpanderTest.java           # 13 个测试（含 Juliet baseline / Linux / glibc）
├── HeaderMacroExtractorTest.java    # 5 个测试
├── MacroAugmentedParserTest.java    # 8 个测试（集成 + 关键场景）
└── MacroCoverageTest.java           # 43 个测试（50+ 真实场景）
```

## 4. 测试覆盖

**5 个测试类，79 个测试方法，0 failures, 0 errors。** MacroCoverageTest 单独覆盖：

- **A 节（C 标准库）** A01-A09：INT_MAX / INT_MIN / UINT_MAX / INT*_MAX / SIZE_MAX / FLT/DBL/LDBL / CHAR_BIT / NULL / true/false
- **B 节（平台/编译器识别）** B01-B05：`__GNUC__` / `__clang__` / `__linux__` / `__x86_64__` / `__LP64__` / `__cplusplus` / `__SIZEOF_*` / `__BYTE_ORDER__`
- **C 节（builtin）** C01-C04：`__FILE__` / `__LINE__` / `__func__` / `__builtin_expect` / `offsetof` / `__attribute__`
- **D 节（Juliet baseline）** D01-D02：`COMMAND_ARG1/2/3` / `SOURCE_STRING` / `SOURCE_ENV`
- **E 节（函数式宏）** E01-E07：`MIN/MAX` / `ARRAY_SIZE` / `container_of` / `ASSERT(do-while)` / `LOG(fmt,...)` 变参 / `NOOP()` 无参 / `CLAMP` 多参
- **F 节（复杂宏）** F01-F02：`STR(x)` 字符串化 / `JOIN(a,b)` 拼接 — 验证跳过不破坏
- **G 节（续行 + 嵌套）** G01-G03：多行 body / 嵌套宏 / 续行函数式宏
- **H 节（综合）** H01-H04：Linux kernel combo / glibc BIT/GENMASK / Juliet CWE-190 / 配置型 + 函数式 + builtin 共存
- **I 节（大规模）** I01-I02：20+ builtin 同时 / 嵌入式项目
- **J 节（健壮性）** J01-J04：空源码 / 注释里的 `#define` / 字符串里的 `#` / 5000 行 #define
- **K 节（meta）** K01：覆盖度自检（>= 30 个测试方法）

## 5. 影响

- **向后兼容**：`TacDemo.parse(source)` 行为是 strict superset；原 30+ 宏仍然在 map 里，源码里原 30+ 宏替换不受影响。
- **测试增量**：fathom-tac 从 67 → 146 tests（+79，+118%），0 regressions。
- **TAC 翻译**：R22.c 的 `name.toString()` 链路仍 work；多识别的宏会让更多 `int x = INT_MAX;` 在 AST 层直接变成 `int x = 2147483647;`，下游 DFA checker 拿到的 TacConst 数值更准。
- **Juliet CWE 影响预期**（待 R32 验证）：
  - CWE-78（COMMAND_ARG3 系列）— 之前 R22.c 修过 12a/12b，**新增 78 w32 系列可能受益**。
  - CWE-190（CWE-190 真实片段 H03）— `data < CHAR_MAX_VALUE` 现在能正确看到 `CHAR_MAX_VALUE = 127`。
  - CWE-134 / CWE-457 / CWE-789 — 任何用 `INT_MAX` / `UINT_MAX` 做边界检查的源都会更准。

## 6. 后续

- 真实场景跑 Juliet 全量验证 R28 对 TP / FP 的影响。
- 把 MacroExpander 接到 `TacBuilder` 入口，让所有 `TacDemo.translate()` 调用自动获得增强宏处理。
- 给 `BuiltinMacros.UNIVERSAL` (fathom-parser) 的 `clang` / `gcc` preset 跟 `CompilerBuiltinMacros.UNIVERSAL` 对齐，避免两套独立宏字典。
