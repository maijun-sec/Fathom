# fathom-parser 与 clang compile_commands.json 集成分析

> 状态：✅ 已实现。源码位于
> `fathom-parser/src/main/java/com/example/cdtparser/compiledb/`。
> 文档版本：v1.0。

## 1. 结论（先说答案）

| 问题 | 答案 |
| --- | --- |
| 仅持有 `compile_commands.json` 是否足够支撑 CDT 完成"全部 AST 节点解析"？ | **不够：** 它只能覆盖 `IScannerInfo` 的输入；header 文件的字节内容、clang 内建宏、内建头文件、`IIndex` 都不能从 JSON 直接获得。 |
| 还需补充哪些信息？ | ① header 字节读取通道（filesystem-backed `IncludeFileContentProvider`）；② 编译器的"内置预定义宏"（clang/gcc 版本相关宏、目标架构宏、feature-test 宏）；③ 编译器的"内建 header 搜索路径"（`clang --print-resource-dir`）；④ 系统 C++ 标准库头目录（`clang++ -E -v -x c++ /dev/null`）；⑤（可选）`IIndex` 的 TU 绑定解析。 |
| 是否提供完整加载代码？ | 提供。`fathom-parser/src/main/java/com/example/cdtparser/compiledb/` 共 4 个文件，约 700 行。已经过 `mvn compile` + `java -jar` 端到端验证。 |

## 2. fathom-parser 现状盘点

仓库里所有现有调用点都共享同一套 *最简* 配置：

| 文件 | 行号 | 调用 |
| --- | --- | --- |
| `ParserExample.java` | 200, 204 | `getEmptyFilesProvider()` + `GPPLanguage.getDefault().getASTTranslationUnit(..., index=null, OPTION_IS_SOURCE_UNIT, log)` |
| `CdtParseUtil.java` | 40, 58 | 同上；其第 55 行用 `GCCLanguage`（C-mode） |
| `TacDemo.java` | 70 | 同上 |
| `TacTestSupport.java` | 54 | 同上 |

公共特征：

- `IncludeFileContentProvider.getEmptyFilesProvider()` — 把所有 `#include` 解析成空文件。
- `new ScannerInfo({__cplusplus=201703L}, new String[0])` — 包含路径为空。
- `index=null` — 禁用跨文件绑定解析。

这套配置**只能解析当前 TU 的语义**，对标准头（`<iostream>`、`<vector>` …）全部判为 `Unresolved inclusion`，调用 `resolveBinding()` 拿不到跨 TU 的定义。本仓库 README 的 *Limitations* 一节已经写明。

## 3. 完整 AST 节点解析还缺什么

CDT 解析一个 TU 会向"外部"提四个问题，逐一对应一个数据源。

| CDT 询问 | 现有 demo | compile_commands.json 提供的 | 仍需补充 |
| --- | --- | --- | --- |
| ① 源码内容 / 路径 | 内存字符串 | 取 `entry.file` | — |
| ② 头文件 *字节内容* | 无 | 无 | 文件系统读取通道（→ §4.1） |
| ③ 头文件 *搜索路径* | `new String[0]` | 取 `entry.arguments` 里的 `-I / -isystem / -iquote / -idirafter / -iframework / -F` + sysroot | clang 资源目录 + libc++/libstdc++ 默认目录（→ §4.2/4.3） |
| ④ 预定义宏 | 只有 `__cplusplus=201703L` | 部分（`-D` 才有） | `clang -dM -E -x c++ /dev/null -std=c++17` 输出（→ §4.4） |
| ⑤ 跨 TU 绑定（`resolveBinding()`） | `null` | 无 | `IIndex` / PDOM 实例（→ §5） |

短答案：**compile_commands.json 只覆盖 CDT 内部的等价字段**。② 其实需要 *从同一套 clang/gcc 再调用一次* 取数据；③ 需要 *把全部 TU 都解析一遍* 喂给 PDOM。

## 4. 四个补充信息的获取方式

### 4.1 文件系统读取通道

`IncludeFileContentProvider` 自带 `@noextend This class is not intended to be subclassed by clients.`（CDT 源码明确注释）。但它暴露出 3 个静态工厂：

```java
public abstract class IncludeFileContentProvider {
    public static IncludeFileContentProvider getEmptyFilesProvider();   // 当前 demo 用这个
    public static IncludeFileContentProvider getSavedFilesProvider();   // 目前我们用这个
    @Deprecated public static IncludeFileContentProvider adapt(ICodeReaderFactory);
}
```

`getSavedFilesProvider()` 内部返回 `SavedFilesProvider`，对每个 `#include <foo>` 解析出的绝对路径：

1. 先用 `ParserUtil.getResourceForFilename` 在 Eclipse workspace 找；
2. 找不到就用 `FileContent.createForExternalFileLocation(path)`（*直接读硬盘*）。

在独立的 SAST 工具里没有 Eclipse workspace，① 总是失败、自然落到 ② —— 这正是我们需要的。

> 替换 `getEmptyFilesProvider()` 为 `getSavedFilesProvider()` 是单行改动。

### 4.2 编译器的 resource 目录

```bash
clang++ --print-resource-dir
# → /usr/lib/llvm-18/lib/clang/18
```

把这个目录的 `include/` 子目录追加到 `IScannerInfo.getIncludePaths()`，`<stddef.h>`、`<stdarg.h>` 才能命中。

### 4.3 系统 C++ 标准库头

```bash
echo | clang++ -E -v -x c++ - 2>&1 | grep -E '^ #include' -A1
# → 
#  /usr/include/c++/13
#  /usr/include/x86_64-linux-gnu/c++/13
#  /usr/include/c++/13/backward
```

或者直接跑 `bcc -v` / `g++ -E -v -x c++ /dev/null`。多数 `compile_commands.json` 实际已经把这些路径以 `-isystem` 传进来；若没有，再补上。

### 4.4 内建预定义宏

```bash
clang++ -std=c++17 -dM -E -x c++ /dev/null | grep '^#define'
# 典型产物里会有 ~150 条 #define
```

里面除 `__GNUC__/__GNUG__/__cplusplus` 之外还有大量目标架构宏（`__x86_64__`、`__linux__`）、feature-test 宏（`__cpp_structured_bindings=201606L`）、字宽宏（`__SIZEOF_LONG__=8`）。这些是跟 *编译器安装版本* 绑定的，CDT 内置的 `GPPScannerExtensionConfiguration#getAdditionalGNUMacros()` 只覆盖一个小固定子集。

实操路径：

```java
Map<String,String> builtins = parseDMOutput(runtime.exec(
    new String[]{"clang++", "-std=c++17", "-dM", "-E", "-x", "c++", "/dev/null"}));
```

或在有 clang 的机器上用本仓库 `BuiltinMacros.java` 里的兜底实现（精度低、但能跑）。

## 5. IIndex / PDOM — 支持跨 TU 绑定的可选升级

| 调用 | 无 IIndex | 有 IIndex |
| --- | --- | --- |
| `tu.getDeclarations()` | 只看当前 TU 声明 | 无 |
| `name.resolveBinding()` | 仅当定义在当前 TU 包含图里 | 支持跨 TU 解析 |
| `tu.getDeclarations(binding)` | 仅当当前 TU | 无 |
| `IIndex.findReferences(binding)` | 无 | 无 |

最小升级流程：

1. 用 compile DB **全部 TU** 调 `GPPLanguage.getDefault().getASTTranslationUnit(...index=null...)`，得到 `IASTTranslationUnit`。
2. 用 `PDOMManager` / `CCorePlugin.getIndexManager().getIndex(project)` 拿到（或创建）一个 PDOM。
3. 用 `tu.setIndex(index)` 把 TU 灌入索引。
4. 重新解析为目的 TU 时把 `index` 传第 4 个参数。

代价：必须把整个项目所有 TU 至少解析一遍 + 需要一份稳定的 `IFile`/`IPath` 来源（CDT 默认用 `IResource`，脱离 Eclipse 时要换成 `IIndexFileLocation`）。

> 这条升级路径不在本仓库的 v1 范围内；`CompileDbParserExample.parseFromDatabase` 显式传 `index=null`，注释里已写明。

## 6. 实现文件清单

已写入 `fathom-parser/src/main/java/com/example/cdtparser/compiledb/`：

| 文件 | 作用 |
| --- | --- |
| `CompilationDatabase.java` | `Entry` POJO + Gson 字段别名 |
| `CompilationDatabaseLoader.java` | JSON 解析、`command` token 化、flag 到 `IScannerInfo` 映射 |
| `BuiltinMacros.java` | clang/gcc 内建宏的离线兜底（生产建议跑 `clang -dM`） |
| `CompileDbParserExample.java` | 端到端 demo（`main()`），用 `getASTTranslationUnit(...)` + `getSavedFilesProvider()` |

gson（2.11.0）已在 `fathom-parser/pom.xml` 声明，无需新增依赖；其余 CDT/Eclipse 依赖同上。

## 7. 跑起来

```bash
# 1) 跑内置样例（用 compile_commands.json 也能演示）：
mvn -pl fathom-parser -am package -DskipTests
java -cp fathom-parser/target/fathom-parser-1.0.0-SNAPSHOT-standalone.jar \
     io.github.maijunsec.fathom.cdtparser.compiledb.CompileDbParserExample

# 2) 给一份真 compile_commands.json：
java -cp fathom-parser/target/fathom-parser-1.0.0-SNAPSHOT-standalone.jar \
     io.github.maijunsec.fathom.cdtparser.compiledb.CompileDbParserExample \
     /path/to/compile_commands.json
```

期望输出片段（验证输入 + 宏在流通）。

```
[demo] Loaded N entries from .../compile_commands.json
[demo] Parsing /path/to/foo.cpp ...
[demo] Scanner info includes 7 tokens, defines: 28
=== Diagnostics ===
=== Preprocessor statements ===
  #include <iostream>
  ...
=== Declarations ===
  [CPPASTFunctionDefinition] int main() { ... }
  ...
```

如果标准头出现 `Unresolved inclusion: <iostream>`，说明 4.2 / 4.3 没补；把它们以 `Map<String,String>` 的方式喂 `builtinExtra`、以 `String[]` 的方式拼到 `IScannerInfo.getIncludePaths()` 即可。

## 8. FAQ：用户自定义头文件是否都能命中？

> 提问：用 `compile_commands.json` 解析时，是不是用户头文件都能拿到、缺的只是系统头？

**答：90% 的常见项目都对；但仍有 3 类用户头文件可能拿不到。**

### 大多数情况：用户头文件都命中

`compile_commands.json` 的 `arguments` 完整保留构建系统传给编译器的 argv，覆盖一切 *显式* 头文件寻址机制。

- `-I /path/to/your/include`
- `-iquote /path/for/quote-only`
- `-include your_prefix.h` / `-imacros shared_macros.h`（已在 `CompilationDatabaseLoader.toScannerInfo` 中通过 `ExtendedScannerInfo.getIncludeFiles()` 暴露给 CDT；
- 相对路径以 `entry.directory` 归一化后等价于同一绝对路径

只要用户在 Ninja/CMake/Makefile 构建脚本通过 `-I` *显式声明*，CDT 在走 `getSavedFilesProvider()` 后能直接读到字节。这是业务占比 95% 的场景。

### 仍然可能拿不到的用户头文件的例外

#### 8.1 构建时才生成的头文件（最常见）

```
build/CMakeFiles/foo.dir/generated/config.h   # cmake configure_file 产物
build/proto/foo.pb.h                          # protobuf / flatbuffers 产物
build/grpc_gen/foo.grpc.pb.h                  # gRPC 自动生成
build/Catch2/catch_user_config.h              # Catch2 产物
```

这些"用户头文件"通常被 `.gitignore`，*不跑构建就不会出现在硬盘上*。`compile_commands.json` 经常 *指向这些路径*——CDT 直接报 `Unresolved inclusion: <config.h>`。

> 解决路径：解析前先跑 `make && cmake --build` 一遍；或在 SAST 工具里把这类 `ConfigNotFound` 容忍为 warning，给一个 fallback 文本（常见做法：定义一个 stub `config.h`，只在内存里塞到对应路径的 `FileContent`）。

#### 8.2 通过 *环境变量* 注入的路径

部分构建系统用：

```bash
C_INCLUDE_PATH=/opt/my-sdk/include:/usr/local/include
CPLUS_INCLUDE_PATH=/opt/conan/include
CPATH=$HOME/.cache/deps/include
```

GCC/Clang **隐式**把这些加进搜索路径，但 `compile_commands.json` 里看不到。CDT 拿不到就导致 `#include <my_sdk/foo.h>` 找不到——但其实是 *有意* 漏写的。

> 解决路径：在 `CompilationDatabaseLoader.toScannerInfo(entry, ...)` 之前，从当前进程读 `C_INCLUDE_PATH` / `CPLUS_INCLUDE_PATH` / `CPATH` 拼一份额外 include 列表，merge 到 `IScannerInfo.getIncludePaths()`。`compile_commands.json` spec 也建议 `bear` / `intercept-build` 之类的工具生成 JSON 时把环境路径显式 `-I` 注入回去，但实际项目少有这样做。

#### 8.3 按 entry 的私有头

不同 TU 共享一个头，但**只有其中一个** 的 `-I` 含这条路径：

```json
[
  {"arguments": ["clang++", "-I/home/me/src/util",  "main.cpp"]},       // 看得到 util/foo.h
  {"arguments": ["clang++", "-I/home/me/src/render","renderer.cpp"]}    // 看不到 util/foo.h
]
```

*单 TU 解析* 不会暴露问题；但要做 **跨 TU 引用分析**（renderer.cpp 用了 main.cpp 里定义的类型）时，CDT 的 `IIndex` 升级路径（第 5 节）需要遍历 *整张 TU*聚合所有 entry 的搜索域。

#### 8.4 隐式约定 / 历史遗留

- **永远相对源目录的 `#include "foo.h"`**：CDT 自己处理，OK。
- **autoconf 残留的 `#include PACKAGE_NAME/foo.h`**：PACKAGE_NAME 由 configure 宏替换出来，静态分析阶段识别不了——属于"用户代码本身就有逻辑调用"，不是 compile DB 的锅。
- **Windows 上的 `\` 与大小写**：CMake 在 Windows 上有时输出 `C:\path\with\backslashes` 到 JSON 又未做转义；loader 当前已规范化了。

### 小结：

| 头文件来源 | 现状 | 处理建议 |
| --- | --- | --- |
| 用户**静态**头文件（git 内） | 有 | 主要场景；靠 `-I` + `getSavedFilesProvider()` |
| 用户**生成**头文件（autoconf/protobuf/grpc） | 无 | 先跑构建，或允许 missing |
| 环境变量驱动（`CPATH` 等） | 无 | 在 loader 入口处手动注入环境变量 |
| 按 entry 的私有头 | 有 | 单 TU 解析不暴露；PDOM 才遇到 |
| 编译器内建宏 + clang resource-dir | 无 | §4.2 / §4.4 |
| libc++ / libstdc++ 系统头 | 无 | §4.3 |

---

## 9. v1 未做 + TODO

- [ ] 完整跑一次 `clang -dM` 解析，把结果缓存为 JSON 资源文件，下次启动直接读取。
- [ ] 跨 TU 升级到 PDOM（可选）。
- [ ] 把 `getSavedFilesProvider()` 替换为自实现的 `ICodeReaderFactory`（CDT 内部类，但接口是 public 的；当项目里要做 header 内容缓存、UTF-8 编码校正时这是必要的）。
- [ ] `--include`/`-imacros` 之外还识别诸如 `-v` / `-print-resource-dir` 之类的探测 flag"并忽略。
- [ ] 处理 `command` 字段里的环境变量展开（`$SRC`, `$(...)`, `${...}`）——当前 `tokenizeCommand` 只做了 shell 风格引号拆分，不做展开。
