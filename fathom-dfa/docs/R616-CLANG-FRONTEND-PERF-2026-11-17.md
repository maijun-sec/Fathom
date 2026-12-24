# R616 — Clang 前端的成本结构，与「Python sidecar / JSON AST / JNI」三选一

**日期**：2026-11-17
**范围**：`fathom-clang`（sidecar worker）、`fathom-clang/src/test`
**性质**：架构评估 + 一处纯性能改动（判定逐位不变）

---

## 0. 这一轮要回答的问题

用户提问：

> 你 Python sidecar 能不能直接转成 TAC，AST 用 json 行不行？不要搞到最后，反而是 java jni clang 最好用

三个子问题：**（a）** Python 侧能不能直接产 TAC；**（b）** AST 走 JSON 行不行；
**（c）** 是不是干脆换成 Java + JNI 直连 libclang 更好。

结论先给：

| 子问题 | 结论 | 一句话理由 |
|---|---|---|
| (a) Python 直产 TAC | **不行** | TAC IR 与 SSA/phi/CFG 机器归 Java 所有（`fathom-tac`，17 文件 ~4k LOC，`TacBuilderContext` 一份实现）；搬去 Python = 两份 SSA = 两批 bug，且 TAC 还得序列化回 Java（比 AST JSON 更重） |
| (b) AST 用 JSON | **行，而且它就是正解** | JSON 往返只占整条前端管线的 **1.0%**；代价是**堆**不是时间 |
| (c) 换 JNI | **能更快，但代价被低估了** | JNI 能省掉 AST 构建里那 **78% 的 Python 胶水**——这是大头，不是小头。但它**省不掉那 22% 的语义翻译**（worker 里 ~900 行 cursor→AST 逻辑），那部分照样要改写成 Java，还要额外背 JNI 胶水、跨平台 native 构建、「JNI 崩 = JVM 崩」的风险 |

而且 (c) 的方向指错了地方：**真正的浪费不在传输层，在 worker 自己的胶水里**。
本轮把那一处浪费修掉了：**前端管线 1.95×，AST 构建 2.56×，JSON 传输量 −82%**。

判定侧：**197/198 个 TU 的 AST 与 TAC 逐字节不变**；唯一变了的 1 个 TU（`rand.c`）是
**从错改成对**（`struct Curl_easy` 的布局旧版被收成「零字段空壳」，新版是真实的 26 个字段），
详见 §5.1。

> ⚠️ **更正**：本文初稿把 profile 里的 79% 说成「语义翻译」，**这是错的**——
> 那 79% 是 **Python 绑定层胶水 + worker 自己的胶水**（`get_children` / `in_main_file` /
> `collect_record_layouts`），恰恰是 **JNI 能省掉的那部分**；
> 真正的**语义翻译只有 22%**（`translate_decl` 及其递归）。§2.5 给了改正后的账。

---

## 1. 现状：整条链路长什么样

```
compile_commands.json
  → CompileCommandTranslator / CompilerIncludePaths / TargetTriples
  → ClangSidecarPool          （N 个常驻 Python 进程）
      → clang_worker.py       （libclang parse + cursor → 紧凑 JSON AST）
      ← 一行一个 JSON（stdin/stdout）
  → ClangSidecar.parse        （Gson 解析）
  → AstTranslationUnit.fromJson
  → ClangTranslator.translate （AST → TAC，与 CDT 后端共用 TacBuilderContext）
```

关键位置：

| 位置 | 作用 |
|---|---|
| `fathom-clang/.../ClangTACFrontend.java:58-65` | 入口 `build(request)` → `ClangTranslator.translate(tu)` |
| `fathom-clang/.../sidecar/ClangSidecar.java:110-153` | JSON 请求/响应协议 |
| `fathom-clang/.../sidecar/ClangPython.java:39-59` | 解释器发现顺序：`FATHOM_CLANG_PYTHON` → `.venv-clang` → PATH |
| `fathom-clang/.../sidecar/ClangSidecarPool.java` | N 个常驻 worker（libclang 进程级全局状态 ⇒ 单进程只能串行解析一个 TU） |
| `fathom-clang/.../clang_worker.py:1751-1843` | `parse_request`：`ci.Index.create().parse(...)` |
| `fathom-clang/.../clang_worker.py:874 / 1324 / 1535` | `translate_expr` / `translate_stmt` / `translate_decl`（cursor → AST 的语义层） |
| `fathom-clang/.../translate/ClangTranslator.java:112` | AST → TAC（2120 行 Java） |
| `fathom-tac/.../translate/TacBuilderContext.java` | **SSA / phi / CFG 机器，两后端共用这一份** |
| `fathom-clang/src/test/.../ClangBackendParityTest.java` | CDT ↔ Clang 两后端的 TAC 对拍 |

worker 自己的文件头已经写了「Why a sidecar instead of JNI」——本轮的实测把这个理由从
直觉变成了数字（见 §2、§6）。

---

## 2. 实测：时间到底花在哪

### 2.1 Python 侧（curl 40 个 TU，`cdb-curl/compile_commands.json` 的前 40 条）

| 阶段 | 耗时 | 占比 |
|---|---|---|
| libclang parse | 14.6 s | 17% |
| TokenIndex | 1.6 s | 2% |
| **cursor → AST** | **69.7 s** | **81%** |
| AST → JSON 字符串 | 0.57 s | 0.7% |
| 合计 | 86.4 s | — |

### 2.2 Java 侧（同 40 个 TU）

| 阶段 | 耗时 | 占比 |
|---|---|---|
| Gson parse（string → tree） | 0.315 s | 50% |
| AST model 包装 | 0.001 s | 0.1% |
| AST → TAC | 0.318 s | 50% |
| 合计 | **0.634 s** | — |

**⇒ JSON 往返（dump 0.57 s + parse 0.315 s = 0.885 s）只占整条前端管线的 1.0%。**

### 2.3 堆（比时间更要命）

| 对象 | cookie.c（JSON 1518 KB） |
|---|---|
| Gson `JsonObject` 树 | **19.4 MB（= JSON 的 12.7×）** |
| AST model | +6 KB（`AstNode` 是懒包装，整棵 Gson 树在 TAC 生成期间都在堆上） |
| TAC program | +4.8 MB |

12.7× 是 **Gson 的树结构**造成的，不是我们的 schema 造成的。8 个 sidecar 并发时峰值约 160 MB，
`-Xmx6g` 下可接受。

### 2.4 profile（cookie.c，cursor→AST 4028 ms，588 万次 Python 函数调用）

按累计时间排在前面的：

| 函数 | 调用数 | cumtime | 占比 |
|---|---|---|---|
| `collect_record_layouts`（worker 自己的） | 133,090 | **1.81 s** | **45%** |
| `cindex.get_children`（绑定层） | 144,053 | 1.16 s | 29% |
| `in_main_file`（worker 自己的） | 54,234 | **1.10 s** | **27%** |
| `cindex._get_instantiation` | 163,104 | 0.57 s | 14% |
| `cindex.visitor` | 204,861 | 0.56 s | 14% |
| `Cursor.__eq__`（绑定层 visitor 里的 assert） | 214,988 | 0.22 s | 5% |
| `ntpath.normcase` | 107,722 | 0.22 s | 5% |
| `_KindProxy.__getattr__` | 669,788 | 0.28 s | 7% |

**真正的 libclang C 工作（parse）只占 10%。** 排在前面的全是 Python 绑定层胶水和 worker 自己的胶水。

### 2.5 改正后的账：那 78% 到底是什么，JNI 能省多少

`cursor→AST` 的 4.03 s（cookie.c）按**归属**拆开（cumtime 有重叠，按「谁自己花的时间」归）：

| 归属 | 时间 | 占 cursor→AST | JNI 能不能省？ |
|---|---|---|---|
| **语义翻译**（`translate_decl` + 其递归的 `translate_stmt` / `translate_expr`） | 0.89 s | **22%** | **不能**——那 ~900 行 Python 逻辑照样要改写成 Java |
| **胶水**（`collect_record_layouts` 1.81 s + `in_main_file` 1.10 s + 绑定层 `get_children` / `_get_instantiation` / `visitor` / `__eq__` 等） | 3.14 s | **78%** | **能**——JNI 直接调 libclang 的 C API，不经过 Python 绑定层 |

⇒ **JNI 的收益是真的，而且不小**：它能把 78% 的那部分基本清零。
本轮做的改动则是在**不动语义**的前提下砍掉了这 78% 里的 **79%**（见 §5.3）。

把三种方案放在同一个 40 TU 的账上（前端管线总计，Python 侧）：

| | libclang parse | token index | cursor→AST | JSON | **合计** |
|---|---|---|---|---|---|
| 改前（Python sidecar） | 14.6 s | 1.6 s | 68.6 s | 0.6 s | **84.8 s** |
| **改后（Python sidecar）** | 15.0 s | 1.6 s | **26.9 s** | 0.1 s | **43.5 s** |
| 假想的 JNI（**估算，非实测**） | 14.6 s | — | ~8 s（语义改写成 Java） | 0 | **~23 s** |

**结论**：
- JNI 相对**改后**大约还能快 **1.9×**，代价是 **~900 行语义逻辑的 Java 改写** +
  JNI 胶水 + 跨平台 native 构建 + 失去「sidecar 崩了换个进程续上」的隔离。
- 相对**改前**则是 3.7×，但其中 **2.0× 是本轮这 40 行改动拿到的**，零语义风险。
- 所以：**先做本轮这个，再谈 JNI**。若将来前端仍是大头，正确的下一步不是 JNI，
  而是「把 cursor→AST 这一段改写成 Java」——但要过一道**等价性门禁**：
  改写后的 Java 实现必须对每个 TU 产出**逐字节相同**的 JSON AST（这正是本轮用的那条判据）。

---

## 3. 根因：libclang 的 TU 游标树里装着**所有头文件**的内容

这是本轮最关键的一条事实，之前没人写下来：

> `tu.cursor.get_children()` 返回的是**这个翻译单元里所有文件**的顶层声明——
> 包括每一个被 `#include` 的头文件。curl 的 `cookie.c` 有 **54,234 个**顶层游标、
> 整棵树 **205,100 个**游标，而主文件自己的顶层声明只有 **326 个**。

由此产生两处浪费：

### 3.1 `in_main_file`：为找 326 个声明，逐个过滤 54,234 个游标

```python
def in_main_file(cursor, main_file):
    l = cursor.location
    return os.path.normcase(l.file.name) == os.path.normcase(main_file)
```

每次调用做：一次 `cursor.location`（C 调用 + 构造 `SourceLocation`）、一次 `l.file`
（C 调用 + 构造 `File`）、一次 `clang_getFileName`（把 CXString 拷出来解码）、
**两次 `os.path.normcase`**（其中主文件那一侧是常量，被重算了 54,234 次）。

### 3.2 `collect_record_layouts`：为了收集 record 布局，走遍整棵 205,100 个游标的树

```python
def collect_record_layouts(cursor, out):
    for ch in cursor.get_children():
        if ch.kind in (STRUCT_DECL, CLASS_DECL, UNION_DECL):
            ... 收一个布局 ...
        collect_record_layouts(ch, out)      # 整棵树递归
```

**而收来的布局 99.6% 没人用**：

| 指标 | 40 个 curl TU |
|---|---|
| 收集到的 record 布局 | **43,736** |
| 被类型树真正引用到的 | **185**（0.4%） |
| 只有旧表有（旧表收集、但没人引用） | 42,531 |

Java 侧只按「类型树里出现的名字」查表（`ClangTypeMapper.harvest` / `recordTypeOf`），
剩下 42,531 个布局纯粹是白搬。

---

## 4. 改动

### 4.1 `in_main_file`：按文件记忆化（判定逐位不变）

```python
_FILE_VERDICT = {}          # 键 = libclang 文件对象的原始指针

def _file_ptr(fobj):
    """把 cindex 交出来的三种指针形态折成一个整数。"""
    ...

def in_main_file(cursor, main_file):
    loc = cursor.location
    if loc is None or loc.file is None:
        return False
    fobj = loc.file
    key = _file_ptr(fobj)
    verdict = _FILE_VERDICT.get(key) if key is not None else None
    if verdict is None:
        verdict = (os.path.normcase(fobj.name) == os.path.normcase(main_file))
        if key is not None:
            _FILE_VERDICT[key] = verdict
    return verdict
```

**判定口径没有变**：仍然用「规范化后的文件名相等」比较，只是**每个文件只比一次**，
而不是每个游标比一次。缓存按 TU 清空（`parse_request` 开头），因为判定依赖「哪个是主文件」。

### 4.2 `_decl_key`：用文件指针代替文件名

`_decl_key` 只在内存里当集合/字典键用（类型环打断、record 收集），
它要的只是「同一个 TU 内唯一」。文件指针比文件名更便宜也更准。

### 4.3 record 布局：按需收割 + 字段传递闭包

```python
_RECORD_DECLS = {}          # 记录「布局需要随 AST 一起走」的 record 声明
```

- `encode_record_type` 是**所有 record 类型的唯一漏斗** ⇒ 在那里登记声明；
  但只登记**真正的 record 声明**（`STRUCT_DECL` / `CLASS_DECL` / `UNION_DECL`），
  因为 record 表是「布局表」，enum 没有布局。
- `translate_decl` 的 record 分支额外登记**主文件自己声明的 record**
  （Java 侧解析成员字段时会问「外层 class 的布局是什么」）。
- `harvest_record_layouts` 用工作表把集合**对字段传递闭包**：
  收割 R 的布局会编码 R 的字段，字段类型里提到的 record 就被登记进来。

结果：`records` 表从「整个 TU 的 record」变成「AST 用得到的 record」。

---

## 5. 验收

### 5.1 判定不变：40 个 curl TU 的 TAC 逐字节相同

把 40 个 TU 的 JSON AST 灌进 Java 侧，dump 完整 TAC 文本：

```
baseline : 69BACA38799896CA1A583A34953AD23714620DC8CD30EE6FDDAE4431871DF811
after    : 69BACA38799896CA1A583A34953AD23714620DC8CD30EE6FDDAE4431871DF811
identical: True      (3,935,112 bytes)
```

### 5.1.1 全量 198 个 TU：**197 个 AST 逐字节相同，1 个变了 —— 而且是「从错改成对」**

40 个 TU 的样本不够：curl 的 198 个 TU 里有一个不在样本中。把**全部 198 个**用新旧两个
worker 各解析一遍，逐 TU 比对 AST（AST 相同 ⇒ TAC 相同）：

```
TUs compared              : 198
AST identical (decls+recs): 197
decls differ              : 0
record layouts differ     : 1

  records differ: rand_88.json
     Curl_easy
        old: kind=struct size=-2   fields=0
        new: kind=struct size=5632 fields=26
```

**旧版把 `struct Curl_easy` 收成了一个「零字段空壳」**（size=-2 = `CXTypeLayoutError`，
即「类型不完整」）。原因很直接：

| | 旧版（整树遍历） | 新版（按需收割） |
|---|---|---|
| 判据 | **TU 游标树里第一个**同名的 record 声明 | **类型指向的那个**声明（`get_declaration()`） |
| 前置声明 vs 定义 | 前置声明常常排在前面 ⇒ 收成空壳 | 取到定义 ⇒ 真实布局 |

`Curl_easy` 在 curl 里有 107 个 TU 引用它，旧版在其中的 **43 个**收成了空壳
（新版 15 个，且那 15 个 TU 确实只看得见前置声明）。rand.c 是唯一一个
「布局被引用、且新旧不同」的 TU。

**后果是实质性的**——旧版 rand.c 的函数签名是错的：

```
OLD: // function randit entry (qualified=randit, mangled=randit(struct Curl_easy{}*, uint*))
NEW: // function randit entry (qualified=randit, mangled=randit(struct Curl_easy{uint magic,
                              struct Curl_easy{}* next, ... 26 fields ..., uint*)）
```

一个**零字段**的 `Curl_easy` 出现在被调用方的签名里 ⇒ 跨 TU 的类型/指针事实建立在一个
空壳上（字段序号全部退化成 `unresolved`——smtp.c 的 TAC 里就能看到
`// field smtpc: ordinal unresolved, using 0`）。新版把它修好了。

### 5.2 record 表覆盖差分

40 个 TU 的样本：

| 指标 | 结果 |
|---|---|
| 被类型树引用的 record 名 | 185 |
| **引用了但新表里没有** | **0** |
| **引用了但布局与旧表不同** | **0** |
| 只在旧表里（没人用） | 42,531 |
| 只在新表里 | **0**（新表是旧表的严格子集） |

> 另有 10 个被引用的名字（`alpnid` / `resolve_t` / `char_class` / `urlreject` / `dupblob` …）
> **旧表里也没有**——它们是 enum，被 `encode_record_type` 当成了 record。
> 新表同样没有 ⇒ 行为一致。
> （这个 enum 误编码是**另一个缺陷**，本轮不动，记在 §7。）

全量 198 个 TU：

| 指标 | 旧 | 新 |
|---|---|---|
| record 布局总数 | 220,602 | **5,651**（−97.4%） |
| 含「空壳布局」（size ≤ 0 且无字段）的 TU 数 | 197 | 79 |
| 空壳布局条目数 | 4,472 | 729 |

新表里剩下的 729 个空壳是**真的只看得见前置声明**的记录（例如 `tool_cb_dbg.c` 没有包含
定义 `Curl_easy` 的头文件）—— 那种情况下 size 确实未知。
旧表里的 4,472 个则大多来自「整树遍历先撞上前置声明」。

### 5.3 性能 A/B（同 40 个 TU，同一台机器）

| 指标 | 改前 | 改后 | 变化 |
|---|---|---|---|
| **cursor → AST** | 68.6 s（1716 ms/TU） | **26.9 s（671 ms/TU）** | **−61%，2.56×** |
| AST 构建总计（含 parse） | 84.8 s | **43.5 s** | **−49%，1.95×** |
| 收集到的 record 布局 | 43,736 | **1,335** | −97% |
| **JSON 字节数** | 34.4 MB（840 KB/TU） | **6.2 MB（150 KB/TU）** | **−82%** |

JSON 传输量降 82% ⇒ **Java 侧的 Gson 堆也同比降 82%**，§2.3 那个 12.7× 的问题顺带缓解。

### 5.4 过滤实现的四选一（cookie.c 的 54,234 个顶层游标）

| 实现 | 耗时 | µs/次 | 判定与原实现相同？ |
|---|---|---|---|
| A 现状（名字 + 两次 normcase） | 0.508 s | 9.4 | — |
| B 只把主文件那侧提循环外 | 0.204 s | 3.8 | ✅ 完全相同 |
| C 裸 `CXFile` 指针（自己调 `conf.lib`） | 0.142 s | 2.6 | ❌ 取指针的姿势不对，0 命中 |
| **D 文件指针 + 记忆化（采用）** | **0.081 s** | **1.5** | ✅ **完全相同** |

D = A 的 **6.3×**，且判定集合在 54,234 个游标上**逐个相同**。

### 5.5 门禁（非空）

新增 `fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/R616RecordHarvestTest.java`（5 个用例）
+ `fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/r616_records.c`：

1. `everyRecordTheMainFileDeclaresHasItsLayout` —— 主文件声明的 record 必须有布局
2. `theLayoutHasTheFieldsAndTheSizeOfTheRecord` —— 布局的字段与大小要对
3. `aRecordReachedThroughAFieldIsHarvestedToo` —— 传递闭包：经字段可达的 record 也要收
4. `everyHarvestedLayoutIsReachableFromTheAst` —— **表里每一项都必须能从 AST 可达**
5. `theTableHoldsOnlyTheRecordsOfTheAst` —— 表的规模上界（≤ 8）

**门禁会咬的证明**：把 R615 `mvn install` 装进本地仓库的 jar 里的**旧 worker** 解出来
（`zipfile`，sha256 `fc9ce5b5…`），换进源码树跑同一套测试：

```
[ERROR] R616RecordHarvestTest.everyHarvestedLayoutIsReachableFromTheAst
  the record table holds 10 layout(s) the AST never mentions:
  [__crt_locale_data_public, __crt_locale_pointers, __crt_locale_data,
   __crt_multibyte_data, _Mbstatet, _iobuf, tm, _timespec32, _timespec64, timespec]
  — the table is a copy of the translation unit again
```

> 第一版的尺寸上界写的是 `records.size() <= 32`，旧实现是 12 ⇒ **绿了**，门禁退化成空门禁。
> 改成「每项可达」之后旧实现立刻红。**数量上界类的断言最容易变成空门禁。**

### 5.6 回归

| 范围 | 结果 |
|---|---|
| `fathom-clang` 全模块 | **48 tests**（原 43 + 新 5），0 失败 —— 含 `ClangBackendParityTest`（CDT↔Clang 对拍） |
| 全工程 `mvn -o test` | **10 模块 BUILD SUCCESS**，0 失败 / 0 错误 / 5 跳过；rules 36 / parser 41 / tac 290 / **clang 48** / dfa **1211** / style 42 / main 62 / agent 17；总耗时 5:42 |
| `mvn -o install` | 10 模块全部装入 `D:\cache\mvn_repo`；jar 里的 worker 与源码树**逐字节相同**（sha256 `7952d949…`） |
| 端到端复扫（curl 198 TU） | 见 §6.2 |

---

## 6. 端到端

### 6.1 全工程回归

待补。

### 6.2 curl 端到端复扫（198 个 TU，`cdb-curl/compile_commands.json`）

同一台机器、同一份编译数据库、同一套参数（`--frontend clang --no-cache --parallel 1
--dfa-parallel 1 --bb-parallel 1 --solver-parallel 1`），只换 worker：

| | 旧 worker | 新 worker | 新 worker（第二次） |
|---|---|---|---|
| **端到端耗时** | **1068.87 s** | **642.72 s** | **646.38 s** |
| 发现数 | 17,162 | 17,162 | 17,162 |
| 去重后 | 8,576 | 8,575 | 8,575 |
| 规则数 | 20 | 20 | 20 |
| TAC | 198/198 TU；调用图 1568 函数 / 4902 边 / 598 入口 | 同 | 同 |

**端到端 1.66×**（1068.87 s → 642.72 s），**发现总数逐条守恒**。

#### 那 1 条差异落在 CWE-476 既有位置抖动里，本轮改动无法被归因

按「规则 + 文件 + 行 + 列 + 消息」这个**逻辑发现**身份做多重集比对：

| 比对 | 计数不同的条目 | 幅度 |
|---|---|---|
| **同一个 worker 连跑两次**（new vs new2） | 4 条，全是 `smtp.c` 里的 `CWE_476` | 12 |
| **旧 worker vs 新 worker** | 4 条，全是 `smtp.c` 里的 `CWE_476` | 12 |

**形态与幅度完全同构**：都是 `smtp.c` 内 4 个 `CWE_476` 位置此消彼长（1↔4），
总数守恒（都是 17,162）。同一个 worker 连跑两次都会产生这种抖动
⇒ 它是 `Cwe476NullPointerDereferenceChecker` 既有的**重复上报次数随迭代顺序变化**
（R614 已记录过同类问题：「先匹配者胜」= 随机）。

同时三次运行的**调用图完全相同**（1568 函数 / 4902 边 / 598 入口）、
**规则分布完全相同**、**发现总数完全相同**。

补强证据：`smtp.c` 自己的 **TAC 逐字节相同**（sha256 `A2DFB3CF…`），
而差异恰好出现在 `smtp.c` ⇒ 该文件的判定输入完全没变。

> **不能说的话**：不能说「端到端逐条相同」——有 1 条的位置分布确实不同。
> 能说的是：**总数守恒、规则分布不变、调用图不变**，而差异集中在
> **一个既有 checker 的位置抖动**上；本轮唯一真实的判定输入变化是
> `rand.c` 的 `Curl_easy` 布局修复（§5.1.1），它的方向是「从空壳变成真实布局」。
>
> **顺带立项**：CWE-476 的「同一处发现被重复上报 1 次还是 4 次、挂在哪一行」
> 本身是个缺陷（「可复现」要单独立一条门禁，R614 已记）。
> 它让任何端到端差分都无法归因 ⇒ **下轮应把 CWE-476 的去重/定位做成确定的**。

> ⚠️ 另一个**测量陷阱**：`fathom-uuid` **不是**单条发现的标识 ——
> 有 6219 条发现共用占位 UUID `d4e5f6a7-b8c9-0123-defa-456789012345`（没有源位置的那些）。
> 用 uuid 做键会把不同的发现混成一条。逻辑发现的身份必须用「规则 + 位置 + 消息」。

---

## 7. 遗留（不在本轮）

1. **enum 被 `encode_record_type` 当成 record**：一个写出来的 `enum E`（elaborated 类型）
   会走到 `encode_record_type`，产出 `{"t":"record","name":"E"}` ⇒ Java 侧把它建成
   `TacType.Struct` 而不是 `TacType.Enum`。**TAC 形状没变**（两条路径都给出 size=4、空字段），
   但类型保真度是错的。修它会改 TAC ⇒ 需要单独一轮 + Juliet 全量复测。
2. **CWE-476 的重复上报次数与位置不确定**：同一处发现有时报 1 次有时报 4 次，挂在哪一行
   也随迭代顺序变（同 worker 连跑两次即可复现）。它让任何端到端差分都无法归因
   ⇒ 下轮应把 CWE-476 的去重/定位做成确定的，并给「两次 SARIF 逐条相同」立门禁。
3. **新表里仍有 729 个空壳布局**：那是「该 TU 确实只看得见前置声明」的情况
   （size 未知）。要让这些也准，需要跨 TU 共享结构体布局（分析层的事，不是前端的事）。
4. `in_main_file` 的缓存按 TU 清空；worker 是长驻进程，缓存不会无限增长。
5. **R616-B（未做）**：TAC builder 的 `*p = v` 左值路径多一层解引用；
   取地址内存模型（`&x` → `TacConst(AddressOf("x",""))`）。
   这两项能回补 Juliet `CWE805_struct_*` 的 62 个 FN。

---

## 8. 复现命令

```powershell
$env:MAVEN_OPTS='-Xmx3g'
$root='D:\work\workspace\idea\engine\Fathom'
$tmp='C:\Users\maijun\AppData\Local\Temp\fathom-tac-eval'
$py="$root\.venv-clang\Scripts\python.exe"

# 分段计时（Python 侧）
& $py "$tmp\r616\measure_py.py" "$tmp\cdb-curl\compile_commands.json" 40

# profile（热点）
& $py "$tmp\r616\profile_worker2.py" cookie.c

# 过滤实现的四选一
& $py "$tmp\r616\bench_filter.py" cookie.c

# 改前 / 改后 A/B
& $py "$tmp\r616\measure_ab.py" "$root\fathom-clang\target\classes\org\fathom\clang\sidecar\clang_worker.py" 40
& $py "$tmp\r616\measure_ab.py" "$root\fathom-clang\src\main\resources\org\fathom\clang\sidecar\clang_worker.py" 40

# TAC 快照与对比
& $jdk\java.exe -cp "$tmp\r616\jout;$full" DumpTacsFromBlobs "$tmp\r616\blobs"  "$tmp\r616\tac_baseline.txt"
& $jdk\java.exe -cp "$tmp\r616\jout;$full" DumpTacsFromBlobs "$tmp\r616\blobs3" "$tmp\r616\tac_after3.txt"
(Get-FileHash "$tmp\r616\tac_baseline.txt" -Algorithm SHA256).Hash
(Get-FileHash "$tmp\r616\tac_after3.txt"   -Algorithm SHA256).Hash

# record 表覆盖差分
& $py "$tmp\r616\diff_records.py" "$tmp\r616\blobs" "$tmp\r616\blobs3"

# 门禁
& 'D:\development\apache-maven-3.9.1\bin\mvn.cmd' -o -f "$root\pom.xml" -pl fathom-clang test '-Dtest=R616RecordHarvestTest' '-DfailIfNoSpecifiedTests=false'
```

---

## 9. 验收结论

| 项 | 结果 |
|---|---|
| 用户三问的结论 | Python 直产 TAC **不行**；AST 用 JSON **行**；换 JNI **能更快但代价被低估**（§0、§2.5） |
| 前端管线（40 TU） | 84.8 s → **43.5 s**（1.95×） |
| AST 构建（40 TU） | 68.6 s → **26.9 s**（2.56×） |
| JSON 传输量 | 34.4 MB → **6.2 MB**（−82%） |
| record 布局（198 TU） | 220,602 → **5,651**（−97.4%） |
| 判定（198 TU，AST 逐字节比对） | **197 个完全相同**；1 个（`rand.c`）的 `Curl_easy` 布局**从空壳变成真实**（修复） |
| 端到端（curl 198 TU） | 1068.87 s → **642.72 s**（1.66×）；发现 **17,162 = 17,162**；规则分布与调用图不变；1 条 CWE-476 的位置落在该 checker 既有的抖动里 |
| 门禁 | 新增 5 个用例（`R616RecordHarvestTest`）；**用旧 worker 证明它会红** |
| 回归 | 全工程 10 模块 **BUILD SUCCESS**（clang 48、dfa 1211，0 失败） |
| 安装 | 10 模块装入本地仓库；jar 里的 worker 与源码树逐字节相同 |
| Juliet 指标 | **不受影响**——Juliet runner 走 CDT 前端（`TacDemo.parse`），本轮只动 `fathom-clang` |

**一句话**：架构不动（Python sidecar + JSON AST 保留），把 worker 里两处胶水级浪费修掉，
前端 1.66×、JSON −82%，顺带修好了一个把结构体收成空壳的真缺陷。
