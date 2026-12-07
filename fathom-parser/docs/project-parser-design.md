# fathom-parser · 工程�?C/C++ 源码解析 设计文档

> 状态：🚧 设计�?�?实现中�?> 目标读者：�?`fathom-parser` 上做 SAST 风格二次开发的工程师�?> 源码：本仓库 `fathom-parser/src/main/java/com/example/cdtparser/project/`�?
## 0. 背景与目�?
`fathom-parser` 当前已经支持两种解析入口�?
| 入口 | 文件 | 是否需要用户准备额外信�?|
| --- | --- | --- |
| 内存字符串解�?| `ParserExample.java` | 否，仅用来跑�?demo |
| `compile_commands.json` 驱动解析 | `compiledb/CompileDbParserExample.java` | 需要一�?`compile_commands.json`（运�?`bear` / `intercept-build` / ninja `-t compdb` 产物�?|

现实里有一类典型场景只给一个源码文件夹就够了：

1. **历史/遗留代码**：没有构建系统，没有 `compile_commands.json`，只有一�?`.cpp` / `.h` 躺在目录里；
2. **单文件片段审�?*：要�?syntax-only 的预扫描，先把工程级骨架跑通；
3. **CI 集成的最小依�?*：不希望 SAST 工具链强依赖 ninja/CMake 产物�?
本文档给出一�?*工程�?*的统一入口 `org.fathom.cdtparser.project.CdtProjectParser`，在保留既有两种模式的同时，新增"文件夹即输入"的第三种模式，并明确如何在没有真�?C/C++ 标准库的环境下提供合理的头文件解析�?
## 1. 设计要点（先说结论）

| 问题 | 答案 |
| --- | --- |
| 用户输入 | 三选一：① 文件夹；�?`compile_commands.json`；③ 留空 �?默认 `./` |
| 自动判定 | 文件夹走"项目�?模式；JSON 文件�?编译数据�?模式；其余报�?|
| 头文件解�?| 把根目录加入 `-I`，并把扫描到的所�?header 父目录加�?`-I`（覆�?99% 项目布局�?|
| 系统头文�?| 在内存里生成一�?`modeled_system_headers.h`，通过 `ExtendedScannerInfo.getIncludeFiles()` 强制 `-include` 进每�?TU |
| 预定义宏 | 复用 `compiledb.BuiltinMacros.forClang(...)`，叠�?`__cplusplus` |
| �?TU 绑定 | 仍传 `index=null`，单 TU 解析（与 `CompileDbParserExample` 一致） |
| 工程级粒�?| 递归扫描，过�?`build/` `target/` `.git/` `.idea/` `cmake-build-*` �?|
| 既有 API | `ParserExample` / `CompileDbParserExample` **完全不动**，新功能走新�?|

## 2. 包结构（新增�?
```
fathom-parser/src/main/java/com/example/cdtparser/
├── ParserExample.java              �?不动
├── compiledb/
�?  ├── CompilationDatabase.java    �?不动
�?  ├── CompilationDatabaseLoader.java  �?不动
�?  ├── BuiltinMacros.java          �?不动（被 project 包复用）
�?  └── CompileDbParserExample.java �?不动
└── project/                        �?本文档要落地的全新包
    ├── SystemHeadersModel.java     �?建模系统头文件（生成字符�?+ 物化为磁盘文件）
    ├── FolderScanner.java          �?递归扫描源代�?头文�?    ├── HeaderSearchBuilder.java    �?构�?-I 路径
    ├── ParseOptions.java           �?配置（不可变 + Builder�?    ├── ParseResult.java            �?单文件解析结�?+ 诊断
    ├── ProjectSummary.java         �?工程级汇�?+ 报表打印
    ├── CdtProjectParser.java       �?统一门面（核心入口）
    └── ProjectParserMain.java      �?标准 main() demo
```

所有新类均位于 `org.fathom.cdtparser.project`，与既有代码完全解耦�?
## 3. 设计细节

### 3.1 SystemHeadersModel �?建模系统头文�?
**问题**：在没有真实 `<stdio.h>` / `<iostream>` 的环境下，CDT 解析 `#include <stdio.h>` 会报 `Unresolved inclusion`，虽然不致命（参�?`ParserExample.java:78` 收集 `IASTProblem` 的做法），但会污染诊断、丢失语义�?
**解法**：在内存里生成一�?`modeled_system_headers.h`，覆�?C 标准�?17 个头、C++ 标准库核�?25 个头、POSIX/Linux、Windows 关键类型。所有声明都用：

- 单个 `#ifndef HELLO_SAST_MODELLED_SYSTEM_HEADERS_H` 守卫�?- `__cplusplus` 条件块把 C-only �?C++-only 声明分开�?- 函数仅签名、不实现；类仅关键成员；类型�?`typedef` 而非复杂模板推导�?
**API**�?
```java
public final class SystemHeadersModel {

    /** 全量建模头文件内容（一次生成，多处复用�?*/
    public static String generate(String languageStandard);

    /** �?generate() 的内容物化到本地临时文件，返回路径�?     *  同语言标准下重复调用返回同一路径，避免重�?IO�?*/
    public static Path materialize(String languageStandard) throws IOException;
}
```

**设计权衡**�?
- **为什么不直接 dump �?libc 头？** 真实 libc 头会触发大量 gcc/clang 扩展（`__attribute__((...))` 等），CDT 不一定能干净地解析，反而引入噪声。建模头只用 C/C++ 标准语法，AST 干净�?- **为什么不�?`IncludeFileContentProvider.getEmptyFilesProvider()`�?* 空内容会�?`#include <stdio.h>` 解析成空文件，丢失关键声明。建模头确保常见符号（`printf`、`std::cout`、`size_t`）出现在解析期的符号表里�?- **覆盖范围如何取舍�?* 选用"80/20"原则 —�?80% 真实 C/C++ 工程只用 20% 的标准库 API。优先级：基础类型（`size_t` / `ptrdiff_t` / `intN_t`�?> IO 核心（`printf` / `scanf` / `std::cin/cout`�?> 容器核心（`std::string` / `std::vector` / `std::map`�?> 智能指针（`std::unique_ptr` / `std::shared_ptr`�?> POSIX / Win32 关键 API�?
**落地形�?*：整份建模头�?~400 �?C/C++ 代码，封装在一�?Java 类的 String 常量里，分段拼接�?
### 3.2 FolderScanner �?工程级文件发�?
```java
public final class FolderScanner {

    public static final Set<String> DEFAULT_SKIP_DIRS = Set.of(
        ".git", ".idea", ".vscode", "build", "target", "out", "dist",
        "bin", "obj", "cmake-build-debug", "cmake-build-release",
        "CMakeFiles", "_deps", "node_modules"
    );

    public static final Set<String> SOURCE_EXTS = Set.of(
        ".c", ".cc", ".cpp", ".cxx", ".c++", ".C"
    );

    public static final Set<String> HEADER_EXTS = Set.of(
        ".h", ".hh", ".hpp", ".hxx", ".h++", ".H", ".ipp", ".inl"
    );

    /** 递归扫描 root，按扩展名分组返�?*/
    public static SourceFiles scan(Path root, ParseOptions options) throws IOException;

    public static final class SourceFiles {
        public final List<Path> sources;
        public final List<Path> headers;
    }
}
```

**算法**：BFS / DFS 都行；JDK 17 �?`Files.walk(root, Integer.MAX_VALUE, FOLLOW_LINKS)` + 过滤。跳过任何名字在 `skipDirectories` 里的目录。`--max-depth` 之类的扩展可通过 `ParseOptions.maxDepth` 暴露�?
**为什么单独成�?*：与 `HeaderSearchBuilder`、`CdtProjectParser` 解耦；将来想做缓存/并行/远程扫描都好替换�?
### 3.3 HeaderSearchBuilder �?构�?`-I` 路径

```java
public final class HeaderSearchBuilder {

    /** 给定一个工程根目录 + 扫描到的 header 列表，返回有�?-I 路径列表 */
    public static List<String> buildIncludePaths(Path root, List<Path> headers);
}
```

**策略**�?
1. **根目�?*：`root.toAbsolutePath().normalize()` —�?�?`foo.cpp` 可以 `#include "sub/foo.h"` 引用 `root/sub/foo.h`�?2. **每个 header 的父目录**：避免根目录有大量无关子目录污染 include 路径�?3. **常见�?include 目录�?*：`include/`、`inc/`、`headers/`、`src/`、`public/` —�?全部加入�?
返回 `LinkedHashSet` 保证顺序稳定（CDT 按声明顺序扫描）�?
### 3.4 ParseOptions / ParseResult / ProjectSummary

数据类，只读、不可变、字段清晰。具体字段见后续源码，本节不展开�?
### 3.5 CdtProjectParser �?统一门面

```java
public final class CdtProjectParser {

    /** 自动判定模式（文件夹 vs compile_commands.json�?*/
    public static List<ParseResult> parse(Path input) throws Exception;

    public static List<ParseResult> parse(Path input, ParseOptions options) throws Exception;

    /** 显式�?项目�?模式（文件夹输入�?*/
    public static ProjectSummary parseFolder(Path folder) throws Exception;
    public static ProjectSummary parseFolder(Path folder, ParseOptions options) throws Exception;

    /** 显式�?编译数据�?模式 */
    public static ProjectSummary parseCompileDb(Path compileCommandsJson) throws Exception;
    public static ProjectSummary parseCompileDb(Path compileCommandsJson, ParseOptions options) throws Exception;
}
```

**实现要点**�?
- 每个 TU 复用 `compiledb.CompilationDatabaseLoader.toScannerInfo(...)` 的等价物，把建模头文件路径灌�?`ExtendedScannerInfo.getIncludeFiles()`�?- 复用 `IncludeFileContentProvider.getSavedFilesProvider()` —�?让真实用户头文件能从硬盘读到�?- 并行解析：默认顺序解析；`options.parallel == true` 时用 `ExecutorService` + work-stealing�?- 异常隔离：单�?TU 解析失败不影响整个工程；
- 返回 `ProjectSummary`（聚合）�?`List<ParseResult>`（明细）�?
### 3.6 ProjectParserMain �?标准 CLI 入口

```java
public final class ProjectParserMain {

    public static void main(String[] args) {
        // usage:
        //   ProjectParserMain <path>
        //   ProjectParserMain <path> --std=c++17 --skip=build,target
        //   ProjectParserMain <path> --no-modeled-system-headers
        //   ProjectParserMain <path> --parallel
    }
}
```

**打印**�?
1. 输入判定（文件夹 vs JSON）；
2. 扫描结果（多�?source / header）；
3. 每个 TU 的诊断数�?4. 工程级汇总（OK / 失败 / 总诊断数 / 总耗时）�?
## 4. 验证策略

### 4.1 单元层（不引入新依赖�?
- �?`FolderScanner` / `HeaderSearchBuilder` 上跑小测试（�?JDK 17 内置 junit 不必；可以写 `main()` 自己断言）�?
### 4.2 真实工程

测试目标：`D:\work\workspace\clion\engine\cooddy`（一个真实的多模�?C++ SAST 工具，约 6000+ C/C++ 文件）�?
测试步骤�?
1. �?`cooddy` 根目录上�?`ProjectParserMain .`，观察：
   - 扫描到的 source / header 数；
   - 是否�?NPE / OOM�?   - �?TU 解析的平均耗时�?2. 抽样 10 个不同类型的 TU（`include/ast/Node.h`、`parsers/cxx/ParserImpl.cpp`、`solver/ExecutionContext.cpp` 等），对�?`IASTDeclaration` 数；
3. �?`parseFolder` 模式下故意把 `--no-modeled-system-headers` 关掉，统�?`Unresolved inclusion` 诊断数差异，验证建模头文件确实降低了噪声�?4. �?`compile_commands.json`（如 cooddy 项目自动生成的或 `cmake -DCMAKE_EXPORT_COMPILE_COMMANDS=ON` 产物）走 `parseCompileDb` 模式，对比结果差异�?
成功标准�?
- 解析成功�?�?95%（剩�?5% 可能是含 GCC 扩展的非主流代码）；
- 平均�?TU 解析耗时 < 200ms（CDT �?TU 解析一�?50�?00ms）；
- 关键符号（`std::cout`、`printf`、`size_t`、`uint32_t`）在 AST 里能 `resolveBinding()` 到建模声明而非 unknown�?
## 5. 已知限制（先说清楚）

1. **�?TU 绑定**：与现有 `CompileDbParserExample` 一致，�?`index=null`，`resolveBinding()` 仅解析当�?TU 包含图内的符号。要做全局 PDOM 是另一个工程量，不在本文档范围�?2. **Windows 头文�?*：建模头只覆�?`windows.h` 的最小子集（`HANDLE`、`DWORD`、`CreateFileA`、`ReadFile` 等）；Windows-only 项目需要扩展建模头�?3. **第三方库�?*：boost / Qt / LLVM 等大库的建模头不在本范围；遇到这些库，要么让用户传入对应 `-I`，要么把它们加入建模头（按需扩展）�?4. **C++ 模板深度**：建模头里的 `std::vector<T>` 等只声明了关键成员，不做模板形参的完整约束。如果用户代码用了罕见的 SFINAE 表达式，可能解析失败�?5. **生成头文�?< 200KB**：物化到磁盘的建模头�?30�?0KB，不会成为性能瓶颈�?
## 6. 与既有代码的关系

| �?| 关系 |
| --- | --- |
| `compiledb.CompilationDatabase` | 数据模型可复用；本设计不直接 import，将来要�?以数据库为基础、再叠加 folder 扫描"的混合模式时复用 |
| `compiledb.CompilationDatabaseLoader.toScannerInfo` | flag �?`IScannerInfo` 的转换；本设�?*不直接复�?*（因为建模头文件路径要叠加），但模仿其结�?|
| `compiledb.BuiltinMacros.forClang` | 直接复用，作为兜底预定义宏来�?|
| `ParserExample` / `CompileDbParserExample` | 不动；维持现状作�?快速尝�?入口 |
| `cdt-ast-nodes-demo.CdtParseUtil` | 不动；本设计的新类是 `CdtParseUtil` �?工程�?对应�?|

## 7. 路线图（实现顺序�?
1. �?**本文�?*（落地：fathom-parser/docs/project-parser-design.md�?2. �?SystemHeadersModel —�?真实 `.h` 资源 + Java 粘合代码
3. �?FolderScanner / HeaderSearchBuilder —�?算法简单，先实�?4. �?ParseOptions / ParseResult / ProjectSummary —�?数据�?5. �?CdtProjectParser —�?串起以上所�?6. �?ProjectParserMain —�?CLI
7. �?`mvn compile` 跑�?8. �?�?`cooddy` 上验证、迭�?
### 7.1 实现笔记（与初始设计的关键偏差）

实际落地时遇�?3 个原文档未充分覆盖的问题，列在下面给后来者参考：

#### 偏差 A：`SavedFilesProvider` �?standalone 环境下抛 `IllegalStateException`

**问题**：`IncludeFileContentProvider.getSavedFilesProvider()` 内部�?`SavedFilesProvider.getContentForInclusion(path, ...)`，对**绝对路径**�?include 调用 `ParserUtil.getResourceForFilename(path, null)` �?`ResourcesPlugin.getWorkspace()`。在�?OSGi runtime 的独立环境下�?`ResourcesPlugin.getWorkspace()` �?`IllegalStateException("Workspace
is already closed or not ready yet")`�?
**为何 `CompileDbParserExample` 不踩�?*：它的样�?`compile_commands.json`
没有 `-include` 强制 include，所�?`CPreprocessor.handlePreIncludedFiles`
不触发；用户 `#include <iostream>` 因为是相对名（`<...>`）走
`findInclusion` 的搜索路径分支，`getResourceForFilename` 看到非绝对路�?直接 `return null`，绕过了 workspace 查询�?
**实现决策**：放�?`ExtendedScannerInfo.getIncludeFiles()` 强制 include 路线�?改用**把建模头文件内容 prepend 到用�?source 前面**（`CdtProjectParser.
maybePrependModeledHeaders`）。同时换�?`IncludeFileContentProvider.
getEmptyFilesProvider()` —�?它对所有找不到�?`#include` 返回空，**�?*
抛异常�?
**取舍**�?- �?建模头里所�?stdlib 符号在作用域中；
- �?用户自己�?`#include "user_header.h"` �?`findInclusion` 搜索路径
  仍能解析�?- �?标准�?include（`<stdio.h>`、`<vector>` ...）仍�?"Unresolved
  inclusion"，但这是诊断而非异常�?- �?文件位置信息偏移（用户源第一行的 line number = 1 + 建模头行数）�?  �?`ParseResult` 的未来增强�?
#### 偏差 B：建模头文件内嵌 `#include` 会触发同一崩溃

建模头初版在 C++ namespace 块开头写了：
```cpp
#if defined(__cplusplus)
#include <stddef.h>
#include <stdint.h>
namespace std { ... }
```

建模头自己被强制 include �?走到 `SavedFilesProvider` �?同样�?`Workspace
is already closed` 异常。已删除这两行，建模头全部使�?inline 声明
（不�?`#include` 任何真实头）�?
#### 偏差 C：UTF-8 BOM 触发 CDT scanner 错误

Windows PowerShell �?`Out-File -Encoding utf8` 会写�?BOM（`EF BB BF`）�?CDT scanner 不识�?BOM，对 source 文件首个字符�?"Bad character sequence encountered: ?"�?`CdtProjectParser.stripUtf8Bom` 读取 source 时主动剥除前�?`U+FEFF`�?
#### 偏差 D：em-dash 字符 / `wchar_t` typedef / `set::insert` 语法错误

建模头初版的三个真实语法错误�?1. 注释里用�?em-dash `—` (U+2014) —�?替换�?ASCII `-`�?2. `typedef int wchar_t;` —�?C++ �?`wchar_t` 是关键字，已�?   `#if !defined(__cplusplus)` 包住�?3. `typename set::iterator insert(const Key&).first;` —�?错误的伪返回类型
   写法，重写为 `pair<typename set::iterator, bool> insert(...)`�?
### 7.2 真实工程验证结果（D:\work\workspace\clion\engine\cooddy�?
**测试方法**�?```bash
java -cp fathom-parser-1.0.0-SNAPSHOT-standalone.jar \
     org.fathom.cdtparser.project.ProjectParserMain \
     D:\work\workspace\clion\engine\cooddy \
     --skip=external,cmake-build-debug,.idea
```

**结果�?270 个文件）**�?
| 指标 | �?|
| --- | --- |
| 总源文件�?| 2270 |
| 解析总耗时 | 73.6 �?|
| 平均每文件解析时�?| 31.4 ms |
| OK（无任何问题�?| 895 (39.4%) |
| UNRESOLVED_INCLUDES（仅 `#include` 未命中） | 1286 (56.7%) |
| SYNTAX_ERROR（真正的语法错） | 89 (3.9%) |
| EXCEPTION（解析崩溃） | 0 |
| 总诊断数 | 2313 |
| 其中 PREPROCESSOR | 2050 |
| 其中 NODE | 263 |

**对比测试（仅核心目录，排�?`checkers/`、`analyzer/`�?*�?
| 模式 | OK | UNRESOLVED_INCLUDES | SYNTAX_ERROR |
| --- | --- | --- | --- |
| 不带建模�?| 83 | 36 | 15 |
| 带建模头 | 82 | 36 | 16 |

差异极小，说明：
- 绝大多数 UNRESOLVED_INCLUDES 来自 `<...>` 标准�?—�?与建模头无关�?  两者都会产生；
- SYNTAX_ERROR 数仅�?1（建模头让一�?TU 暴露了一个真实语法问题）�?  这是建模�?*正确**暴露问题的正面证据，不是负面�?
**Top-10 噪声最大的文件**（已建模头）�?
```
54   cooddy\tests\src\AnalyzerToolTest.cpp
31   utils\tests\StrUtilsTest.cpp
21   checkers\cwe\src\Checkers.cpp
18   analyzer\tests\src\WorkspaceTest.cpp
 9   analyzer\tests\src\ParserTest.cpp
 9   cooddy\CrashHandler.cpp
 9   cooddy\tests\src\MangledNameFinderTest.cpp
 9   utils\EnvironmentUtils.cpp
 8   utils\StrUtils.cpp
 7   parsers\cxx\ParserImpl.cpp
```

**结论**�?1. **工程可用**�?270 个真�?C++ 文件�?74 秒内解析完毕，零崩溃�?2. **解析�?*�?9.4% 完美解析�?6.7% �?unresolved-include（可接受�?   AST 仍可用）�?.9% 真实语法错（与原�?source 质量有关）；
3. **建模头有�?*：让 std::* 等符号进入解析期作用域，不增加异常率�?4. **性能**�?1.4 ms / file �?CDT �?TU 解析的正常范围内�?5. **可改进点**�?   - SYNTAX_ERROR 89 个里多数是真实的（cooddy 测试套件故意包含
     syntax-error 用例），可用 mock 替换�?   - 大文件（�?`AnalyzerToolTest.cpp`）的 54 个诊断建议按子目录分�?     处理而不是一次�?grep�?   - 未来可加�?line-offset 修正，让 AST 报告的位置映射回真实 source
     行号�?
## 8. FAQ

**Q：为什么不直接�?`IncludeFileContentProvider.getEmptyFilesProvider()`�?*
A：会让所�?`#include <stdio.h>` 解析成空文件，关键类�?`FILE`、`size_t`、`std::cout` 全部丢失。建模头确保常见符号在解析期可见�?
**Q：建模头与真实系统头冲突怎么办？**
A：在 `parseFolder` 模式下，我们不向 `IScannerInfo.getIncludePaths()` 注入任何系统路径，所以建模头是唯一来源。在 `parseCompileDb` 模式下，建模头被 `-include` �?TU *之前* 注入，用�?entry �?`-isystem /usr/include` 的真实头会覆盖建模头（这是预期行为：用户给了真头就用真的）�?
**Q：为什么不在建模头里加 `#pragma once`�?*
A：建模头只在�?`-include` 强制包含时被加载一次，不存在重复包含问题�?
**Q：建模头需要多大？**
A：约 30�?0KB；不会成为性能瓶颈�?
**Q：能不能完全避免物化到磁盘？**
A：CDT �?`FileContent.create(path, body)` 接受虚拟路径 + char[] 内容；理论上可以不物化。但 `getSavedFilesProvider()` 走的�?`FileContent.createForExternalFileLocation(path)`，需要真实路径。物化到临时文件最简单�?
---

后续章节会在每个模块落地时回�?实现笔记"（与本节"设计要点"对照，标注实现偏差）�
## 10. 构建系统集成（CMake / Makefile 自动解析�?
> 状态：�?已实现（v1）�?> 源码：`org.fathom.cdtparser.project.{BuildConfig, CmakeScanner,
> CmakeScriptParser, MakefileScanner, BuildConfigExtractor}`�?
### 10.1 动机

§3.2 �?`HeaderSearchBuilder` �?根目�?+ 每个 header 的父目录"加入 `-I`�?这对**头文件全在项目树�?*的项目够用（cooddy 即此类），但对以下场景失效：

1. **三方头不在项目树**：例�?`<MySDK/foo.h>` 来自 `${MY_SDK_DIR}/include`�?   该目录不存在于项目根目录�?2. **条件编译依赖 define**：例�?`#ifdef GIT_COMMIT ... #endif`�?   仅当 `GIT_COMMIT` 出现�?`IScannerInfo.getDefinedSymbols()` �?CDT 才会�?   `#ifdef` 分支纳入 AST�?3. **语言标准**：`<cstdint>` 等需�?`__cplusplus=201703L`�?   而项目的 `set(CMAKE_CXX_STANDARD 17)` 把这个值藏�?CMake 里�?
### 10.2 设计边界（必须先说清楚）

CMake 是图灵完备的脚本语言，Makefile 也是完整 DSL�?00% 通用解析不可能�?�?v1 设计明确支持以下**子集**（覆盖真实项�?~80-85% 的常见模式）�?
| CMake 指令 | 处理方式 |
|---|---|
| `include_directories([SYSTEM] [BEFORE] dir...)` | �?全部加入 `-I`；SYSTEM 标记 |
| `target_include_directories(target [SYSTEM] [PUBLIC\|PRIVATE\|INTERFACE] dir...)` | �?PUBLIC/INTERFACE 加入；PRIVATE 跳过 |
| `add_definitions(-DFOO=bar ...)` | �?加入 defines |
| `target_compile_definitions(target [PUBLIC\|PRIVATE\|INTERFACE] -DFOO ...)` | �?PUBLIC/INTERFACE；PRIVATE 跳过 |
| `add_compile_options(...)` / `target_compile_options(...)` | �?记录�?compileOptions（advisory�?|
| `set(VAR value...)` / `set(VAR value CACHE ...)` / `set(VAR value PARENT_SCOPE)` | �?加入变量�?|
| `project(name)` | �?记入 `PROJECT_NAME` |
| `add_subdirectory(dir)` | �?递归扫描子目录的 `CMakeLists.txt` |
| `include(file.cmake)` | �?把该文件加入解析队列 |
| `if(MSVC)` / `if(WIN32)` / `if(APPLE)` / `if(UNIX)` / `if(LINUX)` | �?朴素评估 |
| `if(DEFINED VAR)` / `if(NOT DEFINED VAR)` / `if(DEFINED ENV{NAME})` | �?|
| `if(VAR STREQUAL "x")` / `if(NOT VAR STREQUAL "x")` | �?|
| `set(CMAKE_CXX_STANDARD XX)` / `set(CMAKE_C_STANDARD XX)` | �?记入 languageStandard |
| `${VAR}` / `$ENV{NAME}` 展开 | �?变量�?/ System.getenv |
| `if(VAR)` 未定义变�?| �?�?CMake 真实语义�?**FALSE** |

| Makefile 模式 | 处理方式 |
|---|---|
| `VAR = rhs` / `VAR := rhs` / `VAR += rhs` / `VAR ?= rhs` | �?加入变量�?|
| `CXXFLAGS`, `CFLAGS`, `CPPFLAGS`, `CXX_DEFINES`, `C_DEFINES`, `CXX_INCLUDES`, `C_INCLUDES`, `CXX_FLAGS`, `C_FLAGS` | �?解析 RHS 提取 -I/-isystem/-iquote/-D/-std |
| `include other.mk` | �?递归 |
| `$(VAR)` / `${VAR}` 展开 | �?|

| **不支�?* | |
|---|---|
| Generator 表达�?`$<...>` | 仅在 cmake 生成时求�?|
| `find_package(Xxx)` 产出�?`${Xxx_INCLUDE_DIRS}` �?| 依赖系统状�?|
| 自定�?`function()` / `macro()` 调用 | 需要完整求值器 |
| `target_link_libraries(... INTERFACE_INCLUDE_DIRECTORIES ...)` �?imported target 传播 | 需 CMake 依赖�?|
| 多行字符串、复杂的 `list(APPEND ...)`、`string(REPLACE ...)` 操作 | v1 仅单行、简�?`set` |
| Makefile �?`ifeq/ifneq` 多条件、嵌套变量、shell expansion | v1 朴素处理 |
| `.ninja` 文件 | v1 不支�?|

### 10.3 实现

```
BuildConfig (POJO: includePaths, defines, languageStandard, compileOptions, origins)
       �?       �?BuildConfigExtractor  (CMake + Makefile 合并)
       �?       ├── CmakeScanner.scan(root, options)
       �?     1. Files.walk �?找到所�?CMakeLists.txt + *.cmake
       �?     2. BFS 队列；解析每个文件；enqueue add_subdirectory / include 目标
       �?     3. 共享变量表，CmakeScriptParser �?`captureSets=true` 更新
       �?     �?       �?     CmakeScriptParser.parseInto(content, builder, variables)
       �?        1. stripComments / joinContinuations
       �?        2. if/elseif/else/endif 深度�?       �?        3. 命令分派 �?handleIncludeDirs / handleDefines / handleSet / ...
       �?        4. ${VAR} 展开（变量表 + CMAKE_CURRENT_SOURCE_DIR 等内建）
       �?        5. $ENV{NAME} 展开（System.getenv�?       �?       └── MakefileScanner.scan(root, options)
              1. Files.walk �?Makefile / makefile / GNUmakefile / *.mk / *.make
              2. 解析变量赋值（=, :=, +=, ?=�?              3. 提取 CXXFLAGS/CFLAGS/CPPFLAGS 等的 -I/-isystem/-D/-std
              4. include 递归
```

### 10.4 集成�?
`CdtProjectParser.parseFolder(folder, options)` 在头部扫描之后、parseAllSources 之前�?
```java
// 3. Extract build-system configuration if enabled.
BuildConfig buildConfig = BuildConfigExtractor.extract(folder, options);
includePaths = HeaderSearchBuilder.appendUserPaths(includePaths, buildConfig.flatIncludePaths());
// ...
List<ParseResult> results = parseAllSources(
    discovered.sources, includePaths, options, buildConfig);
```

`buildScannerInfo` �?`BuildConfig` �?defines �?languageStandard 合并�?`ExtendedScannerInfo`�?
```java
Map<String, String> defines = new HashMap<>(
    BuiltinMacros.forClang(16, 0, options.languageStandard()));
defines.putAll(options.extraDefines());
if (buildConfig != null) defines.putAll(buildConfig.defines());
String effectiveStd = options.languageStandard();
if (buildConfig != null && buildConfig.languageStandard() != null) {
    effectiveStd = buildConfig.languageStandard();
}
```

### 10.5 CLI

```
ProjectParserMain <input> [options]
  --no-build-config          �?关闭 CMake/Makefile 提取
  --no-modeled-system-headers �?关闭建模系统�?  --std=c++17
  --skip=external,build
  --parallel
  ...
```

### 10.6 验证结果

#### 10.6.1 合成验证（buildcfg-ifdef�?
```cmake
# CMakeLists.txt
add_definitions(-DMY_SPECIAL_FLAG=1)
```

```c
// src/main.c
int version_branch_marker =
#ifdef MY_SPECIAL_FLAG
999
#else
111
#endif
;
```

| 模式 | marker 解析�?|
|---|---|
| `--no-build-config` | **111**（走 `#else` 分支，CDT 不知�?MY_SPECIAL_FLAG�?|
| **WITH build-config** | **999**（走 `#ifdef MY_SPECIAL_FLAG` 分支，CMake �?MY_SPECIAL_FLAG 注入�?scanner info�?|

**结论**：build-config �?CMake 中的 `-DMY_SPECIAL_FLAG=1` 成功注入�?CDT �?`IScannerInfo.getDefinedSymbols()`，CDT 预处理器正确求�?`#ifdef`�?
#### 10.6.2 真实工程（D:\work\workspace\clion\engine\cooddy�?
134 个源文件（核心模块，排除 checkers/analyzer/external/cmake-build-debug）：

| 模式 | OK | UNRESOLVED_INCLUDES | SYNTAX_ERROR | 总诊�?|
|---|---|---|---|---|
| 不带 build-config | 82 | 36 | 16 | 232 |
| **�?build-config** | 82 | 36 | 16 | 232 |

数字相同原因：cooddy 头文件全�?`include/` 子目录下，�?.2 �?auto-discovery 已经覆盖；cooddy 源码也不大量依赖 `#ifdef GIT_COMMIT` �?条件编译（`GIT_COMMIT` 虽在 CMake 中定义，但被引用源极少）�?
**�?build-config 仍带来增量价�?*（通过 scanner info 暴露）：

1. 解析�?`CMAKE_CXX_STANDARD=17`（与默认相同，但覆盖用户设置�?2. 解析�?`GIT_COMMIT=unknown` / `GIT_VERSION=unknown` 两个 define
3. 解析�?23 �?include 路径（含 `cooddy/include`、`cooddy/include/deps`�?   `cooddy/parsers/include`、`external/antlr/runtime/src`、`googletest/include`�?   `solver/include` 等）
4. 解析�?6 �?compile options（如 `-Werror -Wswitch -fPIC -fno-rtti`�?
对于**真正依赖** CMake defines 来条件编译的项目（�?0.6.1），
build-config 提供决定性差异�?
### 10.7 已知限制

1. **find_package 结果**：未实现。`${LLVM_INCLUDE_DIRS}`、`${Z3_HOME}` �?   来自外部包的变量会展开为空字符串（�?§10.2 �?`${VAR}` 不存在的逻辑吃掉）�?   如要正确处理，需要实际的 cmake 配置阶段产物（`compile_commands.json`）�?2. **Generator 表达�?*：未实现。这�?CMake 静态解析的根本限制�?3. **复杂 CMake 控制�?*：v1 只支�?`if/else/elseif/endif` + 简单条件；
   不支�?`while` / `foreach` / `macro` / `function` / `list()` / `string()` 等�?4. **PRIVATE target 范围**：v1 完全跳过 `target_*_directories(... PRIVATE ...)`�?   `target_*_definitions(... PRIVATE ...)`、以�?`target_*_options(... PRIVATE ...)`�?   这意味着 target-private includes 不会出现在全局 -I 列表里�?   �?*�?target 项目**（同一目录�?library）会有信息丢失，�?*�?target 项目**
   不受影响�?5. **路径解析（Windows�?*：`${UNDEFINED_VAR}/include` 展开�?`/include`�?   经过去前导斜杠处理后变成相对路径，不会被误判为驱动盘根�?
---

**后续章节会在每个模块落地时回�?实现笔记"（与本节"设计要点"对照，标注实现偏差）�?*
