# fathom-parser / docs

设计/调研文档，与 `fathom-parser` 模块的源代码同仓。源码在本仓下，见 `../src/main/java/com/example/cdtparser/`。

| 文档 | 写给谁 | 写什么 |
| --- | --- | --- |
| [`compile-database-integration.md`](./compile-database-integration.md) | 给 CDT 跑在独立 SAST 工具里的工程师 | 用 clang `compile_commands.json` 驱动 `GPPLanguage.getDefault().getASTTranslationUnit` 全流程：缺什么、怎么补、单 TU / 多 TU（PDOM）的升级路径、用户头 vs 系统头 FAQ。 |
| [`project-parser-design.md`](./project-parser-design.md) | 想用"文件夹即输入"做工程级扫描的工程师 | 新增了 `io.github.maijunsec.fathom.cdtparser.project` 包设计：统一门面、自动判定模式、建模系统头文件（真实 `.h` 资源）、文件夹扫描与 `-I` 自动构造、CLI 入口、已知限制、FAQ。**构建系统集成（§10，CMake/Makefile 自动解析）**。 |

## 源码对照表

| 源文件 | § |
| --- | --- |
| `src/main/java/com/example/cdtparser/ParserExample.java` | 现有 demo（最小示例） |
| `src/main/java/com/example/cdtparser/compiledb/CompilationDatabase.java` | §6 的 JSON 模型 |
| `src/main/java/com/example/cdtparser/compiledb/CompilationDatabaseLoader.java` | §6 的 flag → `IScannerInfo` |
| `src/main/java/com/example/cdtparser/compiledb/BuiltinMacros.java` | §4.4 的 clang/gcc 内建宏兜底 |
| `src/main/java/com/example/cdtparser/compiledb/CompileDbParserExample.java` | §7 的 端到端可执行 demo |
| `src/main/java/com/example/cdtparser/project/SystemHeadersModel.java` | project-parser-design.md §3.1 |
| `src/main/java/com/example/cdtparser/project/FolderScanner.java` | project-parser-design.md §3.2 |
| `src/main/java/com/example/cdtparser/project/HeaderSearchBuilder.java` | project-parser-design.md §3.3 |
| `src/main/java/com/example/cdtparser/project/ParseOptions.java` | project-parser-design.md §3.4 |
| `src/main/java/com/example/cdtparser/project/ParseResult.java` | project-parser-design.md §3.4 |
| `src/main/java/com/example/cdtparser/project/ProjectSummary.java` | project-parser-design.md §3.4 |
| `src/main/java/com/example/cdtparser/project/CdtProjectParser.java` | project-parser-design.md §3.5 + §10.4 |
| `src/main/java/com/example/cdtparser/project/ProjectParserMain.java` | project-parser-design.md §3.6 + §10.5 |
| `src/main/resources/com/example/cdtparser/project/modeled_system_headers.h` | project-parser-design.md §3.1（真实 C/C++ 资源） |
| `src/main/java/com/example/cdtparser/project/BuildConfig.java` | project-parser-design.md §10.3 |
| `src/main/java/com/example/cdtparser/project/CmakeScanner.java` | project-parser-design.md §10.3 |
| `src/main/java/com/example/cdtparser/project/CmakeScriptParser.java` | project-parser-design.md §10.3 |
| `src/main/java/com/example/cdtparser/project/MakefileScanner.java` | project-parser-design.md §10.3 |
| `src/main/java/com/example/cdtparser/project/BuildConfigExtractor.java` | project-parser-design.md §10.3 |
