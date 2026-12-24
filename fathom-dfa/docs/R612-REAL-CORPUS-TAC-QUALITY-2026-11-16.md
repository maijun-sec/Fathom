# R612 — 真实 OSS 语料上的 TAC 质量：target 三元组对齐 + 一个独立验收基准

> 日期：2026-11-16
> 范围：`fathom-clang`（target 推导、建模头）、`fathom-parser`（建模系统头）、
> `fathom-main`（CLI `--target`）
> 目标：把测试从**合成的 Juliet 语料**换到**真实工程的编译数据库**，并用
> **独立于被测实现的第三方 oracle** 验收 TAC 生成质量。

---

## 0. 本轮的起点

R611 结束时，跨后端一致性是在 **150 个 Juliet 文件**上量的。那是合成语料：
每个文件都带一份手工造的编译数据库，宏由 `CompilerBuiltinMacros.UNIVERSAL`
提供，头文件是 Juliet 自带的 `std_testcase.h`。

用户指出：

> 继续优化，你测试的时候，应该是有编译数据库的吧

于是本轮转向 `D:\work\benchmarks\oss-srcs` 下的四个真实工程
（curl-7.85.0 / libxml2-2.9.10 / openssl-3.0.5 / zlib-1.2.11），
自建编译数据库，重跑 TAC 级对比。

**第一个结论就推翻了 R611 的一个前提**：在真实语料上，CDT 后端几乎不产出任何函数。

---

## 1. 先把事实摆出来：zlib 上两个后端的产出

在 zlib 的 15 个 TU 上，两后端产出的 TAC 函数**集合**几乎不重叠：

```
CDT functions=9    CLANG functions=148
```

CDT 那 9 个函数是 `move` / `forward` / `thread` / `mutex` / `lock_guard` /
`once_flag` / `operator =` —— **全是 C++ 标准库的名字**，一个 zlib 自己的函数都没有。

### 1.1 CDT 侧：15 个 TU 产出的 TAC 完全一样

`ProbeCdtTu`（本轮新增探针）逐 TU 打印 CDT 的解析结果：

```
adler32.c   status=SYNTAX_ERROR diag=16  tacFns=10  tacIns=26
            fns: move, forward, forward, thread, operator =, mutex, operator =, lock_guard, operator =, once_flag
compress.c  status=SYNTAX_ERROR diag=7   tacFns=10  tacIns=26
            fns: move, forward, forward, thread, operator =, mutex, operator =, lock_guard, operator =, once_flag
...15 个文件全是这 10 个函数...
```

**每个 TU 都吐出同一组函数** ⇒ 它们不来自 zlib 的源码，而来自 CDT 侧
`maybePrependModeledHeaders()` 预置的**建模系统头**（`std::move`、`std::mutex` …）。
zlib 自己的函数，**一个都没进 TAC**。

### 1.2 三个根因

把 CDT 实际看到的源码 dump 出来（`ProbeCdtTu --dump-source`）后，三个根因都能逐条对上：

**(A) 项目头文件根本没被读进来。**
CDT 侧的 include provider 是 `IncludeFileContentProvider.getEmptyFilesProvider()`
⇒ 每一个 `#include` 都解析成**空文件**。
zlib 的 `zutil.h`（定义 `OF`、`local`、`ZEXPORT`）因此完全不存在：

```c
/* dump 出来的第 1501 行 */
local uLong adler32_combine_ OF((uLong adler1,uLong adler2,z_off64_t len2));
```

`OF` 没展开 ⇒ 这行是语法错误 ⇒ `CPPASTProblemDeclaration` ⇒ 函数丢失。

**(B) 文本宏展开器把 `#include <x.h>` 改坏了。**
`MacroTextualExpander` 重建源码时按 token 拼接，尖括号被拆开：

```
[PREPROCESSOR] gzwrite.c: Unresolved inclusion: < stdarg . h >
```

`< stdarg . h >` 是一个**完全不同的头文件名**。同理，反斜杠续行也会被破坏：

```
[PREPROCESSOR] deflate.c: Bad character sequence encountered: \
```

**(C) CDT 的 GNU C++ parser 不支持 K&R 老式函数定义。**
zlib 是 1995 年的代码，用的是 C89 K&R 风格：

```c
uLong ZEXPORT adler32_z(adler,buf,len)
uLong adler ;
const Bytef * buf ;
z_size_t len ;
{
    ...
}
```

Clang 认这种定义（并把它规范化成原型形式），**CDT 的 parser 直接报语法错误**，
函数体整个变成 `CPPASTProblemDeclaration`。

> 附带一条：CDT 也不求解头文件里的条件宏链（`#ifdef __STDC_VERSION__ → #define STDC`），
> 于是保留了标准 C 下**根本不会被编译**的代码（zlib 的 `tr_static_init` 函数体）。
> R611 曾把这一条记成「Clang 剔除、CDT 保留 ⇒ CDT 错」，本轮用 MinGW gcc 的
> `__STDC_VERSION__=201112L` 复核，**结论不变**：Clang 对，CDT 错。

### 1.3 结论：CDT 后端不能作为真实语料上的参照

| | Juliet 合成语料 | 真实 OSS 工程 |
|---|---|---|
| CDT 能否解析 | 能（头文件是自带的 `std_testcase.h`） | **不能**（K&R + 项目头不解析） |
| CDT 能否当参照 | 能 | **不能** |

⇒ 「凡与 CDT 参考实现冲突，以 CDT 为准」这条约定**只在 Juliet 语料上成立**。
真实语料上需要一个**独立于两个后端**的基准 —— 这就是本轮第二部分要做的事。

---

## 2. 独立验收基准：预处理器 + 第三方 parser

R611 的量尺是「Clang TAC vs CDT TAC」。CDT 在真实语料上不可用 ⇒ 需要第三个基准。

**选型**：**Universal Ctags**（独立实现的 C parser）+ **工程自己的编译器**（预处理）。

```
源码 ──gcc -E──▶ 预处理输出 ──ctags──▶ 函数定义集合
                     │
                     └──# N "file" 行标记──▶ 把每个函数归属回原文件
```

这样做的好处：

1. **预处理器感知**：只编译进目标程序的函数才算数。`#ifdef DYNAMIC_CRC_TABLE`
   里的函数不会被算成「构建会产生」——而纯文本 parser（ctags 直接读源码）
   会把它算进去。
2. **解析器独立**：ctags 不是 libclang，也不是 CDT。它认 K&R 老式定义
   （这正是 CDT 不认、Clang 认的那一类）。
3. **不需要完整构建**：`gcc -E` 只需要头文件能解析。

实现中踩到的四个坑（都在 `ProbeRealTac.java` 里）：

| 坑 | 现象 | 解法 |
|---|---|---|
| 行标记带尾标志 | `# 11 "zutil.c" 2` 用 `matches()` 全串匹配 → **整张映射表错位** | 改用 `find()` |
| 路径被转义 | 标记里是 `D:\\work\\...` | 反转义 `\\` → `\` |
| 标记是相对路径 | `"zutil.c"` vs 编译数据库里的绝对路径 | 按 entry 的 `directory` 解析 |
| **「0 个函数」被当成「预处理失败」** | 整个文件都在 `#if defined(USE_SSH)` 里 ⇒ `gcc -E` 成功但输出为空 ⇒ 量尺误判为失败 ⇒ 回退到**不求值 `#ifdef`** 的 raw oracle ⇒ 报出「Clang 丢了 N 个函数」 | 区分「预处理失败」与「预处理成功但没有函数」；只有前者才回退 |

> 这四个都是**量尺自身的 bug**，不是被测代码的问题 —— 但如果不修，量尺给出的
> 「Clang 多出 4 个函数」和「Clang 丢了 6 个函数」都是假的。
> 第四个尤其阴险：它把**正确**的行为（条件编译掉的代码不进 IR）报成**丢失**。
>
> **教训**：验收量尺的失败模式必须和被测对象区分开。量尺说「被测方有问题」时，
> 先问「量尺自己有没有可能错」，并且用**另一个口径**复核。

### 2.2 量尺本身的工程要求

真实语料上，量尺必须满足：

1. **流式落盘**：每个文件算完一行就写进报告文件并 flush。curl 的 198 个 TU
   跑满一小时会超时，若不是逐行落盘，前面的功夫全丢（第一版就是这样丢掉的）。
2. **内存有界**：一次只持有一个 TU 的 AST。第一版把 198 个 TU 的 AST 全留在
   内存里 ⇒ 3.4 GB。
3. **区分失败与空结果**：见上表第四行。

### 2.1 量尺口径

| 列 | 含义 |
|---|---|
| `oracle` | 构建会产生的函数定义数（gcc -E + ctags） |
| `oracleKind` | `preproc`（预处理器感知）/ `raw`（只读源码，会高估） |
| `clangAst` | Clang AST 里有函数体的声明数 |
| `clangTac` | Clang 后端降下来的 TAC 函数数 |
| `cdtTac` | CDT 后端降下来的 TAC 函数数 |
| `missingInClang` | **oracle 有、Clang TAC 没有**（= 丢失，最重要的指标） |
| `emptyInClang` | TAC 函数但 0 条指令（= 空壳） |
| `diagErr` | Clang 错误级诊断数 |

---

## 3. zlib 的结果：完全对齐

```
file            oracle  oracleKind  clangAst  clangTac  cdtTac  missingInClang  emptyInClang  diagErr
adler32.c       5       preproc      5         5         0       0               0              0
compress.c      3       preproc      3         3         0       0               0              0
crc32.c         10      preproc      10        10        0       0               0              0
deflate.c       28      preproc      28        28        0       0               0              0
gzclose.c       1       preproc      1         1         0       0               0              0
gzlib.c         18      preproc      18        18        0       0               0              1
gzread.c        15      preproc      15        15        0       0               0              0
gzwrite.c       13      preproc      13        13        0       0               0              0
infback.c       4       preproc      4         4         0       0               0              0
inffast.c       1       preproc      1         1         0       0               0              0
inflate.c       22      preproc      22        22        0       0               0              0
inftrees.c      1       preproc      1         1         0       0               0              0
trees.c         21      preproc      21        21        0       0               0              0
uncompr.c       2       preproc      2         2         0       0               0              0
zutil.c         5       preproc      5         5         0       0               0              0
TOTAL           149     0            149       149       0       0               0              1
```

**oracle = clangAst = clangTac = 149，`missingInClang = 0`，`emptyInClang = 0`。**

在真实工程上，Clang 后端**不多不少**：构建会产生的每一个函数都在 TAC 里，
TAC 里没有一个空壳函数。

（唯一残留的 1 个错误诊断是 `gzlib.c` 调用 `_wopen` 未声明 —— 建模头缺
Windows CRT 的低层 I/O 声明，本轮已补，见 §5.3。）

---

## 4. Clang 侧的两个真 bug

量尺对齐的过程中暴露出两个 Clang 后端自己的缺陷。它们在 Juliet 语料上**完全看不出来**，
因为 Juliet 的编译数据库是合成的、目标平台与宿主一致。

### 4.1 Bug #1：target 三元组没钉住 ⇒ 宿主平台的预定义宏泄漏进来

**现象**：zlib 的 `gzlib.c` 报 fatal：

```
[fatal] 'io.h' file not found  @39:12
```

**定位**：libclang 总是预定义**它被编译时的那个 target** 的宏。本机是 Windows，
pip 版 libclang 的默认 target 是 **MSVC**。而 zlib 的代码这样写：

```c
/* gzlib.c:8 */
#if defined(_WIN32) && !defined(__BORLANDC__) && !defined(__MINGW32__)
#  include <io.h>
#endif
```

编译数据库里的编译器是 **MinGW-w64 gcc**（`__MINGW32__` **有定义**），
所以正确分支是 `#else`。但 libclang 的 MSVC target 预定义了 `_WIN32` 却**没有**
`__MINGW32__` ⇒ 走进了 MSVC 分支 ⇒ `<io.h>` 不在建模头里 ⇒ fatal。

用 `#error` 探针实测各 target 的预定义宏集：

| 宏 | MinGW gcc 15 | libclang 默认(MSVC) | `-target x86_64-w64-windows-gnu` | `-target x86_64-unknown-linux-gnu` |
|---|---|---|---|---|
| `__MINGW32__` / `__MINGW64__` | ✔ | **✘** | ✔ | ✘ |
| `__STDC__` | ✔ | **✘** | ✔ | ✔ |
| `_MSC_VER` | ✘ | **✔** | ✘ | ✘ |
| `__GNUC__` | ✔ | ✘ | ✔ | ✔ |
| `__linux__` | ✘ | ✘ | ✘ | ✔ |

⇒ **默认 target 下，Clang 看到的项目和构建它的编译器看到的不是同一个程序。**
受影响的不是「诊断好不好看」，而是**哪些分支存在** —— 也就是哪些函数进 TAC。

> 顺带修正 R611 的一处记录：R611 把 zlib `tr_static_init` 函数体被剔除归因为
> 「Clang 预定义 `__STDC__`」。实测**默认 target 下 `__STDC__` 根本没定义**
> （是 `__STDC_VERSION__` 起了作用）。结论（Clang 对、CDT 错）不变，但归因要改。

**修法**（`fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/parse/TargetTriples.java`）：

1. 编译数据库的 `argv[0]` 就是编译器。**只有绝对路径**才会被查询
   （裸名字 `cc` 会按 PATH 解析，可能指向别的编译器 ⇒ 保守地保持宿主默认）。
2. 问编译器自己的三元组：`<cc> -dumpmachine` ⇒ `x86_64-w64-mingw32`
   ⇒ 归一化成 Clang 拼法 `x86_64-w64-windows-gnu`。结果按编译器路径缓存。
3. 数据库自带 `-target` / `--target` 时以它为准。
4. 认不出的平台**不猜**（返回 `null`，保持宿主默认）—— 猜错会静默改变分支。

CLI 新增 `--target TRIPLE` 强制指定（`ScanConfig.target` /
`ScanConfig.Builder.target` / `ScanMain` 参数解析 / `ScanRunner` 传参）。

### 4.2 Bug #2：建模头的 `size_t` 假设「Clang 总是预定义它」

`size_t` 是 Clang 的内建类型**只对部分 target 成立**（MSVC 系有，MinGW / Linux 没有）。
R608 的建模头因此用 `FATHOM_MODELLED_SKIP_SIZE_T` 让 Clang 侧跳过自己那份 typedef。

一旦把 target 钉到 MinGW，`size_t` 立刻**消失** ⇒ 建模头里所有用到 `size_t` 的
声明（`fread`、`malloc`、`snprintf` …）全变成「未知类型名」：

```
[error] unknown type name 'size_t'  @185:1
[error] type specifier missing, defaults to 'int'  @185:33
[error] redefinition of parameter 'size_t'  @185:41
```

⇒ **15 个 TU 每个 20 个错误**（修复前 zlib 的 `diagErr` 是 0/1）。

**修法**（`fathom-parser/src/main/resources/io/github/maijunsec/fathom/cdtparser/project/modeled_system_headers.h`）：

```c
#if !defined(FATHOM_MODELLED_SKIP_SIZE_T)
#  if defined(__SIZE_TYPE__)
typedef __SIZE_TYPE__   size_t;
#  else
typedef unsigned long  size_t;
#  endif
#endif
```

`__SIZE_TYPE__` 是**该 target 真正用的 `size_t` 类型**
（Windows x64 → `unsigned long long`，Linux x64 → `unsigned long`），
所以这一个 typedef 在所有 target 下都正确。Clang 侧不再定义
`FATHOM_MODELLED_SKIP_SIZE_T`；CDT 侧没有 `__SIZE_TYPE__` ⇒ 走 fallback ⇒ **CDT 行为不变**。

实测三种 target 下 `typedef __SIZE_TYPE__ size_t;` 都不产生重定义冲突
（与 Clang 自带的 `size_t` 同类型，C11 允许）。

### 4.3 Bug #3（潜在）：一个非法的 `-target` 会让**整个 TU 静默消失**

`-target gnu11`（把 C 标准当成 target 传）会让 libclang **完全无法加载该 TU**：

```
TranslationUnitLoadError: Error parsing translation unit.
```

整个文件变成零函数，**没有任何诊断**。⇒ 加了 `TargetTriples.isValidTriple()` /
`requireValidTriple()`：显式指定的 target 非法时**直接报错**，而不是让分析悄悄变空。

---

## 5. 顺带补齐的东西

### 5.1 建模系统头的覆盖范围

`ModeledHeaders.NAMES` 从 25 个扩到 **38 个**，补上：

```
complex.h  fenv.h  inttypes.h  io.h  iso646.h  stdnoreturn.h
sys/time.h  uchar.h  wchar.h  wctype.h
```

### 5.2 Windows CRT 的低层 I/O 声明

zlib 的 `gzlib.c` 用 `_wopen` 打开文件，模型里没有 ⇒ 隐式声明 ⇒ C99 下是错误。
建模头新增：

```c
int      _open(const char*, int, ...);
int      _wopen(const wchar_t*, int, ...);
int      _close(int);
long     _lseek(int, long, int);
long long _lseeki64(int, long long, int);
int      _read(int, void*, unsigned int);
int      _write(int, const void*, unsigned int);
int      _commit(int);
long     _tell(int);
long long _telli64(int);
int      _fileno(void*);
```

### 5.3 `<_mingw.h>`：target 修对之后才被走到的那条分支

curl 的 `lib/curl_setup.h:33`：

```c
#ifdef __MINGW32__
#include <_mingw.h>
#endif
```

修复前 `__MINGW32__` 没定义 ⇒ 这条分支不走 ⇒ 没人发现建模头缺这个文件。
修复后（target 钉到 MinGW）分支被走到 ⇒ 每个 curl TU 都报
`[fatal] '_mingw.h' file not found`。

⇒ 建模头新增 `<_mingw.h>`，**内容独立**（不是共享模型）：它只定义 MinGW 的版本宏，
因为项目会用这些宏**选择自己源码的分支**，值必须和工具链一致
（本机 MinGW-w64 是 `__MINGW32_MAJOR_VERSION 3` / `MINOR 11`）。

> 这是 target 修复的一个**副作用收益**：把 target 钉对之后，原本被跳过的分支
> 开始被走到，于是建模头的缺口暴露出来。跳过它们并不等于没有缺口。

### 5.4 仍然缺的：`<winsock2.h>`

curl 的下一个 fatal 是 `'winsock2.h' file not found`。建模头**没有** Winsock 的声明
（socket / sockaddr / WSAStartup …），补它是一份不小的模型，而且**会动 Juliet 基线**
（Juliet 的 252 个文件也 `#include <winsock2.h>`）。

实测**这个 fatal 没有造成函数丢失**（`curl_range.c`：oracle 1 / clangTac 1），
所以本轮只记录为已知建模缺口，不在本轮修。

### 5.5 编译数据库生成器（探针侧）

`repro/mk_compile_db.py` 重写，修掉两个 Windows 特有的问题：

- include 列表用 `;` 分隔 —— 原来的 `:` 会把盘符 `D:` 切开，
  于是 `-I` 指向了一个不存在的 `Fathom\D`；
- `argv[0]` 用**编译器绝对路径**（否则 target 推导无从下手）。

### 5.6 三个真实语料各自需要什么

| 语料 | 能不能直接用 | 缺什么 |
|---|---|---|
| zlib-1.2.11 | ✔ 直接可用 | 无（自带 `zconf.h`） |
| curl-7.85.0 | ✔ 直接可用 | **不要**定义 `HAVE_CONFIG_H` —— `curl_setup.h` 在没有它时用自己的平台默认值；定义了它就需要 configure 生成的 `curl_config.h` |
| libxml2-2.9.10 | ✘ | 需要 autoconf 生成的 `config.h`（树里没有 preset 版，也没有 `configure` 脚本）。本轮用 `gen_xmlversion.py` 补出了 `xmlversion.h`，但 `config.h` 无解 ⇒ **本轮放弃 libxml2 语料** |

---

## 6. 门禁

新增 `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangTargetAlignmentTest.java`
（6 个用例）+ 夹具 `fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/target.c`：

| 用例 | 断言 |
|---|---|
| `theMinGwTargetSelectsTheMinGwBranch` | MinGW target 下 TAC 里是 `r612_mingw_only`，**没有** `r612_msvc_only`；`__STDC__` 分支取「已定义」那一支 |
| `theLinuxTargetSelectsTheLinuxBranch` | Linux target 下 TAC 里是 `r612_linux_only`，没有 MSVC / MinGW 分支 |
| `sizeTIsAvailableUnderEveryTarget` | 三种 target 下都没有 `size_t` 相关诊断，且 `r612_size_of_int` 在 TAC 里 |
| `gccMachineTriplesMapToTheClangSpelling` | `-dumpmachine` 的拼法 → Clang 拼法的映射表 |
| `anUnknownPlatformKeepsTheHostDefault` | 认不出的平台返回 `null`（不猜） |
| `anInvalidTripleIsRejected` | 非法三元组被拒（不会静默清空 TU） |

门禁**不依赖 CDT 正确性**，也不依赖外部语料。

---

## 7. CLI 行为验证

`--target` 是用户能直接控制的口子，所以它的失败方式必须**响亮**：

```
$ fathom-scan --frontend clang --target gnu11 --input cdb-zlib/compile_commands.json
[fathom-scan] clang parse failed: java.lang.IllegalArgumentException:
    not a Clang target triple: 'gnu11' (expected something like x86_64-unknown-linux-gnu)
exit=2
```

对比修复前的行为：`-target gnu11` 会让 libclang **完全无法加载该 TU**，
整个文件变成零函数，**没有任何诊断** —— 分析看起来"成功"，但结果是空的。

---

## 8. 回归

| 模块 | 结果 |
|---|---|
| `fathom-clang` | **33** / 0 / 0（原 27 + 新 6） |
| `fathom-tac` | **290** / 0 / 0（不变） |
| `fathom-main` | **62** / 0 / 0（不变） |
| `fathom-dfa` | **1200** / 0 / 0 / 5 skipped（不变） |

建模系统头是 CDT / Clang **共享**的，所以 §4.2 的 `size_t` 改动必须确认
CDT 基线没动 —— `fathom-tac` 290、`fathom-main` 62、`fathom-dfa` 1200 全绿即是证据。
（CDT 侧不定义 `__SIZE_TYPE__`，走 `unsigned long` 的 fallback ⇒ 行为逐字不变。）

---

## 9. 顺带暴露的性能问题（属于下一阶段）

真实语料上量到的三件事，都不是 TAC **正确性**问题，但是「能不能真的跑起来」的问题：

1. **worker 把整棵 AST 序列化成 JSON。** libxml2 的单个 TU（`parser.c` /
   `xmlschemas.c` 一类）让 python worker 烧掉数百秒 CPU；curl 的
   `lib/curl.c` / `lib/url.c` 同类。
2. **内存**。curl 的 198 个 TU 在 Java 侧累积到 **3.4 GB**，python worker
   每个 **1.2 ~ 1.7 GB**。
3. **分析层在真实代码上极慢。** zlib 只有 149 个函数，端到端扫描
   （`ScanMain --frontend clang`）跑了 **20 分钟仍未产出任何 finding**，
   CPU 全在 Z3 求解上。

这三项决定了「真实工程可扫」这件事目前**还没成立**；但它们属于分析层与
基础设施，不影响本轮要交付的 TAC 生成质量。

---

## 10. 结论与后续

**本轮结论**

1. **CDT 后端在真实语料上不可用**（3 个根因：项目头不解析、文本宏展开器改坏
   `#include <x.h>`、parser 不支持 K&R 定义）⇒ 「以 CDT 为准」只限 Juliet 语料。
2. **Clang 后端在真实语料上曾经分析的不是构建的那个程序**（宿主 target 泄漏）
   ⇒ 已修：target 三元组从编译数据库的编译器推导。
3. **zlib 上 oracle = Clang AST = Clang TAC = 149，零丢失、零空壳。**

**后续（本轮未做）**

- [ ] curl-7.85.0（198 TU）与 libxml2-2.9.10（76 TU）的量尺结果收口
      （libxml2 缺 `libxml/xmlversion.h`，`gcc -E` 失败 ⇒ 退回 raw oracle）
- [ ] openssl-3.0.5（1283 TU）的编译数据库
- [ ] §9 的三条性能问题
- [ ] CDT 侧：项目头文本内联（R87C 的 `HeaderInclusionExpander` 已有，未启用）、
      K&R 定义支持
- [ ] CDT 两处已知降级：`sizeof(typedef)` 占位、`decl-spec` 认不出 `long`/`struct`
- [ ] 356 条 `fathom:CWE-121` 的真报/误报判定
- [ ] `CWE_476` / `UNINITIALIZED_READ` / `CWE_416` 残余差异（分析层）
