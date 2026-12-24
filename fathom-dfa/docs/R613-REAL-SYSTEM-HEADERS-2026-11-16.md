# R613 — 真实系统头、AST 体积、诊断分类

> 起点：R612 把验收语料从合成的 Juliet 换成真实工程的编译数据库（zlib / curl /
> libxml2），并用**独立于两个后端的第三方 oracle**（`gcc -E` + Universal Ctags）
> 验收 TAC 生成质量。R612 在 zlib 上收口（149 = 149 = 149），在 curl 上跑到第 43
> 个文件就崩了。崩之前，量尺已经留下了两个「少函数」的信号。
>
> 本轮把这两个信号查到底，发现它们是**同一个根因**；顺带挖出另外两个把真实语料
> 挡在门外的问题（AST 爆炸、诊断分类缺失），一并修掉。

---

## 0. 结论速览

| 项 | R612 结束时 | R613 之后 |
|---|---|---|
| **curl 全量（198 TU）** | 跑到第 43 个文件 OOM 崩掉 | **oracle 1374 = TAC 1374，missing 0、empty 0、项目错误 0、多余 0** |
| **zlib 全量（15 TU）** | 149 = 149 = 149 | 149 = 149 = 149，**零诊断** |
| `curl/lib/curl_addrinfo.c` | oracle 6 / TAC 5，**少 1 个函数** | 6 / 6，**missing 0** |
| `curl/lib/asyn-thread.c` | 23 / 23 但**名字对不上**（missing 1） | 23 / 23，missing 0 |
| `curl/lib/http.c` | oracle 50（raw）/ TAC 47，missing 3、32 个错误 | 47 / 47，**missing 0、错误 0** |
| `curl/lib/ftp.c` 的 AST JSON | **215 546 086 字节** / 77.6 s | **2 135 954 字节** / 7.0 s |
| curl 每个 TU 的项目级错误 | 1（`winsock2.h` fatal） | **0** |
| Juliet 跨端 diff（150 文件） | 文件 64/150、函数 427 | **文件 64/150、函数 427（一条没动）** |
| `fathom-parser` 回归 | 2 个用例长期红（本轮才发现） | **41 / 41 全绿** |
| 全工程回归 | 未跑 fathom-parser | **1799 个测试，0 失败 0 错误** |

---

## 1. 症状：两个「少函数」的信号

R612 的 curl 量尺在第 43 个文件（`lib/ftp.c`）上 OOM 崩掉，但崩之前的 TSV 已经
记下了两个异常：

```
curl_addrinfo.c   6 preproc  5  5  1  0  1     ← oracle 6 个函数，TAC 只有 5 个
asyn-thread.c    23 preproc 23 23  1  0  1     ← 数量对得上，但有一个名字对不上
```

`asyn-thread.c` 那一行值得注意：**oracle 23 / AST 23 / TAC 23**，却报 missing 1。
数量相同而集合不同 ⇒ 有一对函数的名字不一样。

---

## 2. 根因一：建模头 ≠ 构建环境 ⇒ 差异表现为「代码消失」

### 2.1 链条

`curl/lib/config-win32.h` 里，`HAVE_GETADDRINFO` 是这样定义的：

```c
#if defined(HAVE_WS2TCPIP_H)
#  if defined(__POCC__)
#    define HAVE_GETADDRINFO            1
#  elif defined(_WIN32_WINNT) && (_WIN32_WINNT >= 0x0501)
#    define HAVE_GETADDRINFO            1
#  elif defined(_MSC_VER) && (_MSC_VER >= 1200)
#    define HAVE_GETADDRINFO            1
#  endif
#endif
```

`_WIN32_WINNT` **不在这个仓库里**，它由编译器自己的 `<_mingw.h>` 给出：

```
D:\development\w64devkit\include\_mingw.h:255  #ifndef _WIN32_WINNT
D:\development\w64devkit\include\_mingw.h:256  #define _WIN32_WINNT 0xa00
```

而 Fathom 的 `<_mingw.h>` **模型**（`ModeledHeaders`）只给了版本号：

```c
#define __MINGW32_MAJOR_VERSION 3
#define __MINGW32_MINOR_VERSION 11
```

⇒ `_WIN32_WINNT` 未定义 ⇒ `HAVE_GETADDRINFO` 未定义 ⇒ `curl/lib/curl_addrinfo.c`
里整个 `Curl_getaddrinfo_ex()`（在 `#ifdef HAVE_GETADDRINFO` 里）在 TAC 中**消失**。

同时 `<winsock2.h>` 根本不在模型里（`curl/include/curl/system.h:408` 包含它）⇒
每个 TU 一个 `file not found` 的 **fatal**，把包含它的头从那一行截断。

`asyn-thread.c` 的名字错配是同一个原因：该文件有 4 处 `#ifdef HAVE_GETADDRINFO`
分支，宏一假，函数集合就换了一套。

### 2.2 这里的关键教训

> **建模头与真实环境不一致时，差异不会表现为诊断，而会表现为代码消失。**

R612 修的是**宏**（target 三元组 ⇒ `__MINGW32__` / `__STDC__`），那是编译器**内建**
的宏；这一轮暴露的是**头文件提供的宏**（`_WIN32_WINNT`），建模头猜不到。
⇒ 凡是「模型代替真实头」的地方，模型的偏差都是**静默的**。

### 2.3 修法：把编译器自己的头搜索路径交给 libclang

新增 `fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/parse/CompilerIncludePaths.java`：

- 用 `<cc> -E -Wp,-v -x c <空文件>` 触发编译器打印自己的 include 搜索列表，
  解析 stderr 里 `#include <...> search starts here:` 那一段（尖括号段才是系统
  目录；引号段是「当前目录优先」的那一套）。
- **只认绝对路径的编译器**：裸名字（`cc`）按 `PATH` 解析，可能指向另一套编译器。
  这与 `TargetTriples` 是同一条规则。
- 目录归一化（gcc 打印的路径带 `..`）、去重、拒绝相对路径（相对路径依赖探测时的
  工作目录，进缓存会失真）。
- 结果按编译器路径缓存。

接线：

| 位置 | 改动 |
|---|---|
| `CompileCommandTranslator.toRequest` | 把这些目录以 `-isystem` 交给 libclang |
| `ClangProjectParser.toRequest` | 真实目录存在时**不再挂模型**（模型与真实头会重复声明同一批类型）、加 `-nostdinc`（让搜索路径完全确定）、加 `-ferror-limit=0`（见 §4） |

**合成语料不受影响**：Juliet 的编译数据库把编译器写成 `cc`（裸名字）⇒ 探测不
生效 ⇒ 走模型路径 ⇒ **基线一条不动**（§6 复核）。

---

## 3. 根因二：AST 指数膨胀（215 MB / 一个 .c 文件）

### 3.1 现象

R612 的量尺崩在 `lib/ftp.c`：

```
java.lang.OutOfMemoryError: Java heap space
  at com.google.gson.JsonParser.parseReader(...)
  ... path $.ast.decls[643].body.children[2]...type.to.fields[14].type.to.fields[22].type.
```

量尺侧直接量（`repro/ast_size.py`）：

```
ftp.c    ast=215546086 bytes   77.6s   decls=611   diags=1
```

**611 个声明 ⇒ 215 MB JSON**（≈350 KB/声明）。

### 3.2 根因：命名记录的字段布局在每个类型引用处重复展开

worker 的 `encode_record_type()` 过去把一个记录的**整个字段列表**内联到每一个
引用它的类型上：

```python
seen = seen | {key}
fields = []
for f in _record_fields(decl):
    fields.append({"name": f.spelling, "type": encode_type(f.type, seen)})
return {"t": "record", "name": name, "kind": kind, "fields": fields, ...}
```

类型图是 **DAG**（菱形）而不是树：`struct A` 有两个 `struct B` 字段，`struct B`
有两个 `struct C` 字段……每展开一层就翻一倍 ⇒ 展开量随深度**指数增长**。
curl 的 `struct ftp_parms` / `struct connectdata` 正好是这种形状。

### 3.3 修法：命名记录的布局只报一次

Java 侧**本来就是**这么解析的（`ClangTypeMapper.record()` 先查 `layouts`
映射，映射里没有才回落到类型上的内联 `fields`）。所以只需要改 worker：

```python
if name:
    # 命名记录的布局在 TU 的 "records" 映射里报一次
    return {"t": "record", "name": name, "kind": kind, "fields": [], "size": size}
# 匿名记录没有名字可查，布局必须跟着类型走
```

### 3.4 效果

| 文件 | 修前 | 修后 | 倍数 |
|---|---:|---:|---:|
| `curl/lib/ftp.c` | 215 546 086 B / 77.6 s | **2 135 954 B / 7.0 s** | 100× / 11× |
| `curl/lib/http.c` | — | 2 022 036 B / 6.8 s | — |

**Juliet 基线不动**（§6）——因为 Java 侧本来就走 `layouts`，两条路径给出同一份
TAC。

---

## 4. 根因三：pip 版 libclang 没有 resource dir ⇒ 解析被 20 错误上限截断

### 4.1 现象

接入真实系统头之后，curl 每个 TU 仍有 1 个**项目级**错误：

```
[fatal] too many errors emitted, stopping now  @0:0  sys=false
```

而同一批诊断里有 19 条来自 gcc 的 intrinsics 头：

```
[error] invalid conversion between vector type '__m128' ... @156:10
        file=D:\development\w64devkit\lib\gcc\x86_64-w64-mingw32\15.2.0\include\xmmintrin.h
```

### 4.2 根因

PyPI 的 `clang` 包**只带 `libclang.dll`，不带 clang 自己的内置头**（`stddef.h`、
`immintrin.h` 等）。所以：

- `<xmmintrin.h>`、`<emmintrin.h>`、`<ia32intrin.h>` …… 落到了 **gcc 的 130 个
  intrinsics 头**上；
- 那些头是为 gcc 写的，用 `__builtin_ia32_*`，clang 对其中每一处都报错 ——
  一个 curl TU 就是 **2991** 条错误；
- clang 默认的错误上限是 20 ⇒ 触发 `too many errors emitted, stopping now`
  （**fatal**）⇒ **解析就此停止**。

实测（`repro/syshdr_probe.py`，`curl/lib/curl_addrinfo.c`）：

| 配置 | 错误数 | fatal | 主文件函数 |
|---|---:|---:|---:|
| gcc 内部目录 + MinGW SDK | 20 | 1（截断） | 6 |
| gcc 内部目录 + MinGW SDK + `-ferror-limit=0` | 2991 | 0 | 6 |
| 只有 MinGW SDK | 1（`x86intrin.h` 找不到） | 1（截断 `winnt.h`） | 6 |
| 只有 MinGW SDK + intrinsics 桩头 | 1（下一个变成 `mm_malloc.h`） | 1 | 6 |

「只有 SDK + 桩头」那条路走不通：补掉 `x86intrin.h` 之后，MinGW 的
`malloc.h:138` 又要 `mm_malloc.h`，再补又会露出下一个 —— 桩头是无底洞。

### 4.3 修法

1. **保留编译器的完整搜索路径**（含 gcc 内部目录）：这样每个头都能找到，**不会有
   fatal 截断**。
2. **`-ferror-limit=0`**：解析不再因为错误太多而停止。这是关键 —— 截断会**静默
   丢掉文件后半部分**。
3. **诊断分类**：worker 上报每条诊断的**所在文件**，并标出它是否落在系统 include
   目录里（`-isystem` / `-idirafter`）；Java 侧据此把「构建环境在自言自语」和
   「被分析代码有问题」分开：
   - `AstTranslationUnit.Diagnostic` 增加 `file` / `system` 两个分量，并新增
     `isProjectError()`；
   - `ClangParseResult.Status` 只按**项目级**错误判定（`UNRESOLVED_INCLUDES` /
     `SYNTAX_ERROR`）；
   - TAC 程序的诊断里系统诊断用 `clang-system ` 前缀区分。
4. **系统诊断封顶**：worker 最多发 20 条系统诊断，多出来的折叠成一条
   「N further diagnostics in system headers (not shown)」—— **计数照实报**，
   只是不把几千条噪声塞进 AST。

### 4.4 效果

```
curl_addrinfo.c   6 preproc  6  6  0  0  0  21   ← 项目错误 0；系统诊断 20+1
zlib 每个 TU      …                    0   0      ← zlib 不拉 intrinsics 头，诊断 0
```

---

## 4.5 量尺侧的一个陷阱：编译数据库缺了工程自己的宏

跑全量量尺时 `lib/http.c` 报了 32 条项目错误，全部指向同一个符号：

```
[error] too few arguments provided to function-like macro invocation  @1558:63
        file=...\curl-7.85.0\lib\http.c
[error] use of undeclared identifier 'Curl_dyn_addn'                   @1558:14
```

`Curl_dyn_addn` 在 `lib/dynbuf.h:56` 是个**三参数**函数
（`CURLcode Curl_dyn_addn(struct dynbuf *, const void *, size_t)`），
而调用点写的是**两个**参数：

```c
result = Curl_dyn_addn(&req, STRCONST("PROXY UNKNOWN\r\n"));
```

`STRCONCT` 展开成 `x, sizeof(x)` 两个参数，所以展开后是三个 —— **前提是
`Curl_dyn_addn` 不是宏**。而 `lib/dynbuf.h:27` 里有一个三参数的**同名宏**：

```c
#ifndef BUILDING_LIBCURL
#define Curl_dyn_addn(a,b,c) curlx_dyn_addn(a,b,c)
#endif
```

⇒ 也就是说：**构建 libcurl 自身时 `BUILDING_LIBCURL` 是定义的**
（`lib/Makefile.am:74`：`AM_CPPFLAGS += -DBUILDING_LIBCURL`；
`CMakeLists.txt:101` 同），而我们合成的编译数据库里没有它。

**判定方法**（这一条值得单独记）：把同一份源码交给**工程自己的编译器**：

```
$ gcc -std=gnu11 -I include -I lib -E -o NUL lib/http.c
lib/http.c:1558:63: error: macro 'Curl_dyn_addn' requires 3 arguments, but only 2 given
```

⇒ **gcc 报的是同一个错** ⇒ 这不是 Clang 的问题，是**编译数据库不完整**。
若没有这一步，很容易把「工程配置缺失」误判成「前端解析错了」。

修法：给编译数据库生成器加**按目录作用域**的宏（curl 的 `lib/`、`vauth/`、
`vquic/`、`vssh/`、`vtls/` 是 libcurl 的一部分，用 `-DBUILDING_LIBCURL`；
`src/` 是命令行工具，用 `-DBUILDING_CURL_EXE`）：

```
mk_compile_db.py <root> <out> <std> <incs> --compiler=<cc>
                 --define-for=lib:BUILDING_LIBCURL
                 --define-for=vauth:BUILDING_LIBCURL
                 ...
                 --define-for=src:BUILDING_CURL_EXE
```

修后：

```
http.c   47 preproc  47  47  0  0  0  21    ← 之前：50 raw / 47 / 47 / missing 3 / 32 错
```

`50` → `47` 是另一处修正：之前 gcc -E **失败**，量尺回落到了「不求值 `#ifdef` 的
原始 oracle」，它会把工程**根本不编译**的函数也算进去（`raw` 那一列）。

**推广**：自己合成编译数据库时，工程自己的 `-D` 宏是最容易漏的一环；
**判据是「工程自己的编译器也报同样的错吗」** —— 是，就不是前端的锅。
---

## 5. 顺带修掉的既有失败：CDT 的每个 .c 文件都报 SYNTAX_ERROR
### 5.1 现象

全工程回归第一次跑，`fathom-parser` 红了 2 个用例：

```
CdtProjectParserR86Test.parseFolderExpandsObjectLikeFromSource
  expected: <OK> but was: <SYNTAX_ERROR>
```

（**这不是本轮引入的**：把 R612 对建模头的改动逐条退回，错误依旧。R612 的回归
清单里没有 fathom-parser，所以一直没被发现。）

### 5.2 根因

CDT 报的错误位置是「合并文本」的第 11 行。CDT 的建模头是**前置**到用户源码前面的
（`CdtProjectParser.maybePrependModeledHeaders`），而 `tu.getRawSignature()` 给
出的正是合并后的文本：

```
 7: [typedef unsigned long size_t ;]
 8: [typedef long ptrdiff_t ;]
 9: [typedef long ssize_t ;]
10: []
11: [typedef int wchar_t ;]        ← 语法错在这里
```

建模头里这一段是：

```c
/* wchar_t is a built-in keyword in C++; only typedef in C mode. */
#if !defined(__cplusplus)
typedef int            wchar_t;
#endif
```

`ParseOptions` 的默认 `languageStandard` 是 `null` ⇒ `__cplusplus` 没被定义 ⇒
走进「C 模式」分支 ⇒ 输出 `typedef int wchar_t;`。

而 **CDT 9.3 的 legacy 扫描器就是 GNU C++ 解析器**：它没有语言 id
（`IScannerInfo` 只有 `getDefinedSymbols()` / `getIncludePaths()`），`.c` 文件也按
C++ 解析 ⇒ `wchar_t` 是关键字 ⇒ 给关键字写 typedef 是语法错 ⇒ **每个 .c 文件
都 SYNTAX_ERROR**。

⇒ 这是「宏说我是 C、解析器说我是 C++」的**环境不一致**，和 §2 是同一类病。

### 5.3 修法

- 建模头加一个守卫：`#if !defined(__cplusplus) && !defined(FATHOM_MODELLED_SKIP_WCHAR_T)`；
- **CDT 侧**定义 `FATHOM_MODELLED_SKIP_WCHAR_T`（它的解析器就是 C++，`wchar_t`
  本来就是内建类型，正是代码想要的）；
- **Clang 侧不定义**（C 里 `wchar_t` 不是关键字，typedef 要留着）。

修后 `fathom-parser` **41 / 41 全绿**。

---

## 6. 基线不动（复核）

Juliet 150 文件的跨端逐指令 diff（`ProbeTacDiffAll`，`cdb-416.json`）：

| 指标 | R611 记录 | R613 之后 |
|---|---:|---:|
| 完全一致的文件 | 64 / 150 | **64 / 150** |
| 完全一致的共享函数 | 427 | **427** |
| 有差异的共享函数 | 362 | **362** |

worker 的类型编码改动（§3）**没有动**这条基线 —— 因为 Java 侧本来就优先用
`records` 映射里的布局，两条路径给出同一份 TAC。

回归：

| 模块 | 测试数 / 失败 / 错误 | 备注 |
|---|---:|---|
| `fathom-clang` | **43** / 0 / 0 | 含新增 10 个门禁用例 |
| `fathom-parser` | **41** / 0 / 0 | R86 两个用例由红转绿 |
| `fathom-tac` | **290** / 0 / 0 | |
| `fathom-dfa` | **1268** / 0 / 0（5 skipped） | |
| `fathom-main` | **62** / 0 / 0 | |
| `fathom-rules` / `fathom-style` / `fathom-agent` | 36 / 42 / 17，0 失败 | |
| **合计** | **1799 / 0 失败 / 0 错误** | `mvn -o test` BUILD SUCCESS |

---

## 7. 新增门禁

`fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangSystemHeaderAlignmentTest.java`
（10 个用例，自足，不依赖外部语料）：

| 用例 | 断言 |
|---|---|
| `theAngledSearchListIsTheOneThatCounts` | 只取尖括号段；引号段不算 |
| `aRelativeDirectoryIsRefused` | 相对路径被拒（否则缓存与工作目录有关） |
| `theListEndsAtTheEndMarker` | 到 `End of search list.` 为止 |
| `aBareCompilerNameIsNotResolved` | `cc` 不按 `PATH` 解析 ⇒ 合成语料继续用模型 |
| `aMissingCompilerYieldsNoDirectories` | 编译器不存在 ⇒ 空 |
| `theRealSystemHeadersReplaceTheModel` | 真实目录在请求里、**模型不在** |
| `theModelStaysWhenTheCompilerIsUnknown` | 未知编译器时模型保留、模型自己的宏在 |
| `theCompilerDirectoryIsNotAddedTwice` | 重复目录去重 |
| `aSystemDiagnosticIsNotAProjectError` | 系统诊断不算项目错误 |
| `theCompileCommandTranslatorCarriesTheSystemHeaders` | 裸名字不产生 `-isystem` |

「替身编译器」在 Windows 上是 `.cmd`（Unix 上是 `.sh`）：Windows 的 `cmd` 会把
`<` `>` 当成重定向，必须转义成 `^<` `^>`。

---

## 8. 改动清单

产品代码：

```
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/parse/CompilerIncludePaths.java   （新增）
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/parse/CompileCommandTranslator.java  （加 -isystem）
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/parse/ClangProjectParser.java       （真实头 vs 模型、-ferror-limit=0）
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/parse/ModeledHeaders.java          （模型降级为 fallback 的说明）
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/ast/AstTranslationUnit.java         （诊断带 file/system）
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/parse/ClangParseResult.java        （诊断带 file/system）
fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java      （clang-system 前缀）
fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py       （诊断分类+封顶、命名记录不内联展开）
fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangSystemHeaderAlignmentTest.java（新增 10 用例）

fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/project/CdtProjectParser.java（定义 FATHOM_MODELLED_SKIP_WCHAR_T）
fathom-parser/src/main/resources/io/github/maijunsec/fathom/cdtparser/project/modeled_system_headers.h（wchar_t 守卫）
```

探针 / 量尺侧（不进产品）：

```
repro/mk_compile_db.py   （新增 --define-for=<dir>:<NAME>，按目录作用域的宏）
repro/ast_size.py        （量 AST JSON 体积：定位 215MB 膨胀）
repro/syshdr_probe.py    （四种系统头布局对比：gcc / gcc+limit0 / sdk / sdk+stub）
repro/syshdr_time.py     （各布局的解析耗时与诊断量）
repro/realsys_probe.py   （libclang 能否消化真实 MinGW 头）
repro/inc_list.py        （libclang 实际搜索的 include 路径）
ProbeRealTac.java        （新增 --resume；诊断分「项目/系统」两列）
ProbeTacDiffAll.java     （改为直接读条目，绕开 compile_commands.json 的文件名约定）
```

产物：

```
$tmp\r613c-curl-quality.tsv   curl 198 TU：oracle 1374 = TAC 1374，missing 0
$tmp\r613b-zlib-quality.tsv   zlib 15 TU：oracle 149 = TAC 149，missing 0
```

---

## 9. 遗留

1. **libxml2 语料**仍缺 autoconf 生成的 `config.h`（树里没有 preset 版，也没有
   `configure` 脚本）⇒ 本轮仍未纳入。
2. **openssl** 的编译数据库还没生成。
3. **分析层在真实代码上不可用**：zlib 只有 149 个函数，端到端扫描跑满 20 分钟零
   产出（CPU 全在 Z3）。这是下一阶段的事。
4. **CDT 的两处已知降级**（`sizeof(typedef)` 占位、`decl-spec` 认不出 `long` /
   `struct`）仍未修 —— 修它们会动 CDT 基线，要单独一轮。
5. **每个 curl TU 仍有 21 条系统诊断**（gcc intrinsics 头，2991 条里的前 20 条 + 1 条计数）。它们已被分类、封顶、计数，
   但**根因**还在：pip 版 libclang 不带 clang 自己的内置头。彻底解决要么换一个
   带 resource dir 的 libclang，要么给 intrinsics 头做一层适配。
6. 真实语料上 `CWE-121` 等 356 条发现的真报/误报尚未判定。
