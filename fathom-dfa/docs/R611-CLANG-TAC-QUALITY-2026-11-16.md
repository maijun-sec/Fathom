# R611 — Clang TAC 后端：四个真 bug + 跨后端一致性收敛

> 日期：2026-11-16
> 范围：`fathom-clang`（Python libclang sidecar + Java 翻译器）、`fathom-dfa`（`GuardCollector`）
> 目标：把 Clang 后端的 TAC 生成质量提到「与 CDT 参考实现逐条可比」，并把两后端在
> **TAC 层**的差异压到只剩 CDT 自身的降级。

---

## 0. 本轮的起点：R610 留下的三件事

R610 建立了跨后端 TAC 一致性门禁（`ClangBackendParityTest`）与逐指令 diff 量尺，
并在**语料**上量到两个大缺口：

| 现象 | R610 末的状态 |
|---|---|
| `CWE_401_MEMORY_LEAK` | Clang 399 vs CDT 798（**少一半**） |
| `CWE_119_BUFFER_ERROR` | Clang 1056 vs CDT 344（**多 712**） |
| `LOOP_BOUND` | Clang 0 vs CDT 352（**完全哑火**） |
| TAC 逐条一致的文件 | 59 / 150 |
| TAC 逐条一致的共享函数 | 413 / 789 |

R610 的记录里写着两个待查项：「worker 的运算符恢复多了一个等号」和
「显式转型取错了子节点」。本轮把这两条逐一查证，**一条是真的，一条是假的**。

---

## 1. 证伪：运算符恢复没有多等号

R610 的结论是从 worker 的 AST dump 里读出来的，dump 的一行形如

```
ExprStmt Bin op== t=ptr
```

其中 `op=` 是**打印格式的一部分**，后面的值是 `==`。把它读成「`=` 被恢复成 `==`」
是误读。

用最小样例直接验证（`repro/min.c`）：

```c
int64_t *data = NULL;
data = (int64_t *)malloc(100 * sizeof(int64_t));
if (data == NULL) { return 1; }
```

worker dump 出来的 `op` 字段是：

```
"op": "="      ← 赋值，正确
"op": "=="     ← 比较，正确
```

**运算符恢复一直是对的。** `TokenIndex.operator_token`（`clang_worker.py:452`）的
逻辑（取第一个不在操作数范围内的 `PUNCTUATION` token）在赋值、比较、算术、
复合赋值上都正确。

> 教训（已进记忆）：**不要把探针输出的格式当成数据**。dump 里
> `op==` 可能是 `op=` + `==` 两个字段拼在一起。下次读 dump 前先确认格式。

---

## 2. Bug B1：显式转型取了类型引用，被转型值整个丢失（真 bug）

### 2.1 现象

`(int64_t *)malloc(...)` 在 Clang TAC 里变成了：

```
cast_0 = (struct int64_t{}*) "int64_t"
```

**`malloc` 调用整个不见了。** 于是 `p = (T *)malloc(n)` 这一族语句在 TAC 里
没有分配动作 ⇒ 所有基于「分配点」的规则（内存泄漏、双重释放）全部失准。
这就是 `CWE_401_MEMORY_LEAK` 少一半（399 vs 798）的直接原因。

### 2.2 根因

这个 libclang 绑定里，**转型游标有两个子节点**：

```
CSTYLE_CAST_EXPR '' [4:12 - 4:52] type=int64_t *
  TYPE_REF 'int64_t' [4:13 - 4:20]     ← 目标类型
  CALL_EXPR 'malloc' [4:23 - 4:52]     ← 被转型值
```

worker 取的是 `kids[0]`，也就是**类型引用**：

```python
# clang_worker.py（修前）
sub = translate_expr(kids[0], toks) if kids else None
return node("Cast", cursor, cast="explicit", sub=sub, ...)
```

类型引用不是值 ⇒ 被转型值被丢掉。

### 2.3 修法

新增 `_value_child(kids)`（`clang_worker.py:832`）：取第一个**不是**
`TYPE_REF` 的子节点；全是类型引用时退回最后一个。三处调用点统一改用它：

- `CSTYLE_CAST_EXPR` / `CXX_*_CAST_EXPR` 分支 —— 显式转型；
- `UNEXPOSED_EXPR` 分支 —— 隐式转换的判据也要用「值」那一侧；
- `cast_name()` —— 数组/函数衰减的判据同样基于值那一侧。

修后：

```
"k": "Cast", "cast": "explicit",
"sub": { "k": "Call", "callee": malloc,
         "args": [ { "k": "Bin", "op": "*",
                     "lhs": 100, "rhs": { "k": "SizeOf", "value": 8 } } ] }
```

### 2.4 效果

`CWE_401_MEMORY_LEAK`：**399 → 798**，与 CDT 的 798 完全一致。

---

## 3. Bug B2：指向 typedef 的指针被伪造成 struct（真 bug）

### 3.1 现象

修完 B1 之后，`(int64_t *)malloc(...)` 的转型目标类型是

```
Clang: cast_0 = (struct int64_t{}*) call      ← 源码里根本没有这个 struct
CDT  : cast_0 = (longlong*) call
```

`int64_t` 是 `typedef signed long long int64_t;`，却被编码成一个**匿名结构体**。

### 3.2 根因

这个 libclang 对「指向 typedef 的指针」报告的是 `ELABORATED` 类型：

```
VAR 'mine' : myint64 *
   type.kind = POINTER
   pointee.kind = ELABORATED        ← 不是 TYPEDEF
   pointee.decl.kind = TYPEDEF_DECL  ← 但它的声明是 typedef
   pointee.canonical.kind = LONGLONG
```

而 worker 的 `encode_type` 把 `ELABORATED` 一律当 record 编码：

```python
if kind == _TK.ELABORATED:
    decl = t.get_declaration()
    if decl is not None:
        return encode_record_type(decl, seen)   # ← 把 typedef 当成了 struct
```

### 3.3 修法

`ELABORATED` 分支里先看声明的种类：是 `TYPEDEF_DECL` 就按 typedef 编码，
底层类型取 canonical（`clang_worker.py:351`）。

修后两后端的转型目标类型一致（都是 `longlong*`），且 typedef 不再凭空
变成结构体 —— 依赖类型的规则（缓冲区大小、元素宽度）拿到的类型是对的。

---

## 4. Bug B3：goto 指向不存在的块，标签后的代码不可达（真 bug，最严重）

### 4.1 现象

Clang TAC 里：

```
block entry    succ=[]   pred=[]
    goto label_                       ← 目标块不存在
block label_source  succ=[...]  pred=[]   ← 没有前驱：不可达
```

CDT TAC 里：

```
block entry    succ=[source]  pred=[]
    goto source
block after_goto_1  succ=[source]  pred=[]
    goto source
block source   succ=[...]  pred=[entry, after_goto_1]
```

三处差异：

1. **goto 目标错了**：`label_` 应该是 `source`；
2. **goto 之后没有封块**：CDT 会 `sealCurrentBlock(after_goto)`，让 goto 成为
   它所在块的最后一条指令，并把 goto 跳过的那段代码放进独立块；
3. **标签用裸名**：CDT 用源标签名（`source`），Clang 用 `label_source`。

### 4.2 根因（三个独立的坑）

**(a) goto 的目标不在游标的 spelling 里。** 这个 libclang 对 `GOTO_STMT` 报告
空 spelling，真实目标是它的 `LABEL_REF` 子节点：

```
GOTO_STMT spelling='' [3:12 - 3:23]
  LABEL_REF spelling='source' [3:17 - 3:23]
```

worker 读的是 `cursor.spelling` ⇒ 拿到空串 ⇒ `"label_" + ""` = `label_`。

**(b) goto 之后没有封块。** Clang 侧 `case "Goto"` 只发了一条 `Goto`，没有
`sealCurrentBlock`；CDT 侧 `translateGoto` 发完 `Goto` 还会
`ctx.sealCurrentBlock(ctx.newLabel("after_goto"))`。

**(c) 标签命名不一致。** Clang 侧写死了 `"label_" + name`，CDT 用裸名。

### 4.3 修法

- worker：`GOTO_STMT` 的目标改从 `LABEL_REF` 子节点取（`clang_worker.py:1391`），
  取不到才回落到 spelling。
- `ClangTranslator`（`ClangTranslator.java:576`）：
  - `Goto`：`Goto(裸标签名)` + `sealCurrentBlock(newLabel("after_goto"))`；
  - `Label`：当前块未终止时先补一条落边 `Goto(标签名)`，再
    `sealCurrentBlock(标签名)`，与 CDT 的 `translateLabel` 逐步对齐。

### 4.4 效果

两后端的 **CFG 逐块一致**（块名、前驱、后继、指令全同）：

```
block entry        succ=[source]  pred=[]
block after_goto_1 succ=[source]  pred=[]
block source       succ=[if_then_2, if_merge_3]  pred=[entry, after_goto_1]
```

规则层效果：`CWE_119_BUFFER_ERROR` **1056 → 344**，与 CDT 的 344 完全一致
（此前 Clang 多报 712 条）。

---

## 5. Bug B4：模板函数体从来没有被解析过（真 bug）

### 5.1 现象

`features_cpp.cpp` 里的模板函数出现在 TAC 里，但**函数体是空的**：

```json
{ "k": "Template", "name": "feat_cpp_tmpl_add",
  "fn": { "k": "Function", "name": "feat_cpp_tmpl_add",
          "params": [ {...}, {...} ],
          "body": null,          ← 没有体
          "isDefinition": false } }
```

R609 的语法覆盖门禁只断言「每个函数都进了 TAC」，空函数照样通过 ⇒ 这个洞
一直没人看见。

### 5.2 根因

Clang 对**依赖型**模板体是**延迟解析**的：模板体只在模板被实例化时才被解析。
未实例化的模板在 AST 里根本没有体：

```
FUNCTION_TEMPLATE 'tmpl_add' [2:1 - 2:43]      ← extent 只到参数列表
  TEMPLATE_TYPE_PARAMETER 'T'
  PARM_DECL 'a'
  PARM_DECL 'b'
                                              ← 没有 COMPOUND_STMT
```

加上一行实例化，body 就出现了：

```
template <typename T> T tmpl_add(T a, T b) { return a + b; }
int use() { return tmpl_add<int>(1, 2); }       ← 这里
```

⇒ 结论：**模板体在「模板被实例化」时才可见**。

### 5.3 修法

Clang 有开关 `-fno-delayed-template-parsing`：关掉延迟解析，模板体就在**定义点**
被解析。实测（`repro/flag_tpl.py`）：

```
default                                -> body=False
-fno-delayed-template-parsing          -> body=True
```

类模板的成员函数同样受益（`CXX_METHOD 'get'` 的 extent 从只到参数列表变成
覆盖整个函数体）。

worker 在 `parse_request`（`clang_worker.py:1698`）里统一加上这个开关 ——
放在 worker 而不是 Java 侧，是因为 worker 才是真正调 libclang 的地方，
这样**所有**调用路径（项目解析器、单文件扫描、测试）都一致生效。

### 5.4 效果 + 新门禁

模板函数从「空函数」变成「有体的函数」。因为 R609 的门禁抓不住这种洞，本轮
加了一条**自足断言**（`ClangFeatureCoverageTest.templateBodiesAreLoweredNotJustTheirNames`）：
模板函数里必须有 `Assign` / `BinaryOp` / `Return` 指令，空函数判失败。

---

## 6. Bug B5：只有声明、没有函数体的函数被降成了 TAC 函数（真 bug）

### 6.1 现象

Clang 侧把 `void *malloc(unsigned long n);` 这种**纯声明**也降成了一个 TAC 函数
（空体）。CDT 不降：它的 `DeclarationTranslator` 只处理
`IASTFunctionDefinition`，声明一律跳过。

⇒ 两后端对「函数集合」的看法不一致，Clang 侧还往调用图里塞了 30 个不存在的
函数（793 vs 763）。

### 6.2 修法

`ClangTranslator.function(...)`（`ClangTranslator.java:207`）开头加一条：
**没有体就不是定义，不降级。**

注意不能用 `isDefinition` 判断 —— 这个 libclang 对模板 pattern 报
`is_definition() == false`，用它会把模板全部误杀。判据是「有没有体」。

修后参与分析的函数数：**793 → 757**（CDT 764），差距从 +30 缩到 −7。

---

## 7. Bug B6（规则侧）：等值比较被当成了「边界守卫」

这一条不是 TAC 缺陷，但它是 `LOOP_BOUND` 在 Clang 侧**完全哑火**的原因，
而且暴露了一个更普适的问题。

### 7.1 现象

Clang 侧 `LOOP_BOUND` = 0，CDT 侧 = 352。用探针复刻 checker 的判定过程：

```
CDT   ... index=i#1 candidates=[data, incdec_post] guarded=false => report=true
CLANG ... index=i#1 candidates=[data, incdec_post] guarded=true  => report=false
```

两边的 `LoopInfo`、GEP 下标、candidates **完全一样**，只有 `guarded` 不同。

### 7.2 根因

`GuardCollector.isInGuardedBlock`（R606-B / R460-15）把「变量与**任意常量**的
比较」都当成守卫。Juliet 的 CWE416 模式里有：

```c
data = (int *)malloc(400);
if (data == NULL) { exit(-1); }
for (i = 0; i < 100; i++) { data[i] = 5; }
```

`data == NULL` 是**空指针检查**，不是**长度守卫**，却被当成了守卫 ⇒ 数组访问被
抑制 ⇒ `LOOP_BOUND` 不报。

而 CDT 侧不报，是因为 **CDT 的 `NULL` 是未解析标识符**（`TacVar("NULL")`），
拿常量去比的操作数根本不是 `TacConst` ⇒ 不算守卫。

⇒ **规则的判定取决于「前端有没有把 NULL 解析成常量」** —— 这显然不成立。

### 7.3 修法

`GuardCollector.branchGuardsAnyVar`（`GuardCollector.java:391`）加一条判据：
只把**关系比较**（`LT` / `LE` / `GT` / `GE`）当守卫，**等值比较**
（`EQ` / `NE`）不算。

理由有两条：

1. **语义**：这条守卫的用途是「循环上界可证不超过数组大小」
   （R460-15 的 `if (n < MAX) { for (i = 0; i < n; i++) }`），
   等值比较表达的是相等/空指针检查，不是边界检查。
2. **不依赖前端**：规则不能因为一个前端解析了 `NULL` 宏、另一个没解析就改变判定。

**影响面**：该方法在全仓**只有一个调用方**
（`LoopBoundArrayAccessChecker.isGuardedByDifferentVar`），所以改动只影响
`LOOP_BOUND` 这一条规则。

### 7.4 效果

`LOOP_BOUND`：**0 → 352**，与 CDT 的 352 完全一致，**且 CDT 侧的 352 一条没变**
（基线不动）。

> 顺带修掉一个隐患：CDT 侧 `NULL` 是变量、Clang 侧是常量，这个差异此前只被
> 记成「K-item：对分析无影响」。本轮证明它**确实影响分析**。

---

## 8. 跨后端一致性：现在还差什么

### 8.1 量尺

`ProbeTacDiffAll`（逐函数逐指令 diff，全语料）：

| 指标 | R610 末 | **R611 末** |
|---|---|---|
| 完全一致的文件 | 59 / 150 | **64 / 150** |
| 有差异的文件 | 91 | **86** |
| 共享函数 | 789 | 789 |
| 完全一致的函数 | 413 | **427** |
| 有差异的函数 | 376 | **362** |
| 指令数（CDT / Clang） | 24547 / 23425 | 24547 / **23811** |
| 指令数差 | −1122 | **−736** |
| 参与分析的函数数 | 793 vs 763 | **757 vs 764** |

### 8.2 剩余 362 个差异函数的成因分类

`ProbeTacDiffClassify` 按「第一个不同的指令对」归类：

| 桶 | 数量 | 含义 |
|---|---|---|
| `sizeof-placeholder` | 172 | CDT 的 `sizeof(typedef)` 退化成 `"typeid"` 占位常量 |
| `instruction-kind` | 101 | **函数签名里的类型名**：CDT `int**` vs Clang `long**` / `struct _twoIntsStruct{...}**` |
| `cdt-degraded` | 89 | CDT 输出 `// simple decl-spec code 0 -> UNKNOWN` 注释，Clang 正常降级 |

**362 / 362 全部是 CDT 侧的降级**，Clang 侧都是正确的：

```
CDT  : // function ...badSink entry (..., mangled=...badSink(int**))
CLANG: // function ...badSink entry (..., mangled=...badSink(long**))
```

CDT 的 decl-spec 翻译器把 `long` 和 `struct` 都降成了 `int`
（`// simple decl-spec code 0 -> UNKNOWN`），Clang 侧保留真实类型。

> **结论**：Clang 后端在 TAC 层面已经**比 CDT 参考实现更准确**。
> 剩余差异不是 Clang 的缺陷，而是 CDT 的两处已知降级
> （`sizeof(typedef)` 占位、`decl-spec` 认不出 `long`/`struct`）。
> 按既定决策「不在本轮动 CDT 基线」，这两项留待单独一轮处理。

---

## 9. 规则层对照（CWE416 语料，150 文件）

产品路径（`ScanMain --frontend clang|cdt`）：

| 规则 | CDT | Clang | Δ |
|---|---|---|---|
| `CWE_119_BUFFER_ERROR` | 344 | 344 | **0** |
| `CWE_401_MEMORY_LEAK` | 798 | 798 | **0** |
| `LOOP_BOUND` | 352 | 352 | **0** |
| `CWE_415_DOUBLE_FREE` | 6 | 6 | **0** |
| `CWE_476_NULL_POINTER_DEREFERENCE` | 1737 | 1681 | −56 |
| `UNINITIALIZED_READ` | 89 | 93 | +4 |
| `CWE_416_USE_AFTER_FREE` | 20 | 24 | +4 |
| `BUFFER_OVERFLOW` | 0 | 356 | +356 |

探针口径（把全部 TU 注册进同一个 store，把每条 finding 归属到函数）：

| 规则 | CDT | Clang | Δ |
|---|---|---|---|
| `CWE_119_BUFFER_ERROR` | 344 (86 fn) | 344 (86 fn) | **0** |
| `CWE_401_MEMORY_LEAK` | 204 (9 fn) | 204 (9 fn) | **0** |
| `LOOP_BOUND` | 352 (86 fn) | 352 (86 fn) | **0** |
| `fathom:CWE-401` | 594 (3 fn) | 594 (3 fn) | **0** |
| `fathom:CWE-415` | 6 (1 fn) | 6 (1 fn) | **0** |
| `CWE_476` (uuid) | 946 (150 fn) | 840 (112 fn) | −106 |
| `fathom:CWE-476` | 791 (144 fn) | 841 (144 fn) | +50 |
| `fathom:CWE-457` | 89 (48 fn) | 93 (50 fn) | +4 |
| `fathom:CWE-416` | 20 (20 fn) | 24 (24 fn) | +4 |
| `fathom:CWE-121` | **0** | 356 (26 fn) | **+356** |

### 9.1 那 356 条 `fathom:CWE-121` 是什么

Clang 侧多出的 356 条 CWE-121 落在 `goodB2G1` / `goodB2G2` / `goodB2G`
这些**GOOD 案例**上（`goodB2G1 x52`、`goodB2G2 x52`、`goodB2G x32` …），
CDT 侧一条都没有。

原因与 §8.2 同源：这些是 `malloc_free_long_*` 系列，**CDT 把 `long` 降级成
`int`**（函数签名都是 `int**`），缓冲区大小/元素宽度算错 ⇒ CWE-121 不触发。
Clang 侧类型正确 ⇒ 规则触发。

⇒ 这 356 条**不是 Clang 后端引入的误报**，而是 CDT 侧类型降级掩盖掉的一批
告警在 Clang 侧显形。要判定它是真报还是误报，需要在 CWE-121 规则本身
（而不是后端）上单独一轮 —— 属于数据流分析层，本轮不处理。

### 9.2 剩下的四项小差

`CWE_476` −56 / +50、`UNINITIALIZED_READ` +4、`CWE_416` +4：都是数据流
层面的差异，TAC 形状已经对齐（见 §8.2 的分类：没有一项落在
`operand-value` / 纯控制流桶里），留给后续分析轮次。

---

## 10. 回归

| 模块 | 结果 |
|---|---|
| `fathom-clang` | **27 / 0**（7 + 6 + 7 + 7） |
| `fathom-dfa` | **1200 / 0 / 0**（5 skipped） |
| `fathom-main` | **62 / 0** |
| `fathom-tac` | **290 / 0** |

新增门禁：

| 门禁 | 守住什么 |
|---|---|
| `ClangBackendParityTest.aGotoReachesALabelThatExists` | goto 必须指向存在的块；标签块必须有前驱（**不依赖 CDT 正确性**） |
| `ClangBackendParityTest`（夹具加 `widen` / `allocation` / `jumpy`） | 转型保住被转型值；`malloc` 不丢；goto/label 降级逐条一致 |
| `ClangFeatureCoverageTest.templateBodiesAreLoweredNotJustTheirNames` | 模板函数体**非空**（不能是空壳） |

---

## 11. 改动清单

```
fathom-clang/src/main/resources/io/github/maijunsec/fathom/clang/sidecar/clang_worker.py
  · _value_child()                       新增：转型/隐式转换取「值」而非类型引用
  · CSTYLE_CAST_EXPR / CXX_*_CAST_EXPR   改用 _value_child
  · UNEXPOSED_EXPR / cast_name()          改用 _value_child
  · encode_type() ELABORATED 分支         typedef 不再编码成 record
  · GOTO_STMT                             目标改从 LABEL_REF 子节点取
  · parse_request()                       统一加 -fno-delayed-template-parsing

fathom-clang/src/main/java/io/github/maijunsec/fathom/clang/translate/ClangTranslator.java
  · function(...)                          无函数体的声明不再降成 TAC 函数
  · case "Goto"                           裸标签名 + goto 后封块（after_goto）
  · case "Label"                          裸标签名 + 落边 goto（对齐 CDT）

fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/GuardCollector.java
  · branchGuardsAnyVar()                  只把关系比较当边界守卫，排除等值比较
  · isBoundComparison()                   新增

fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangBackendParityTest.java
fathom-clang/src/test/resources/io/github/maijunsec/fathom/clang/parity.c
fathom-clang/src/test/java/io/github/maijunsec/fathom/clang/ClangFeatureCoverageTest.java
```

---

## 12. 下一轮入口

1. **CDT 侧的两处降级**（`sizeof(typedef)` 占位、`decl-spec` 认不出
   `long`/`struct`）—— 修它们会把 CDT 基线往上推，需要单独一轮，
   而且会让 Clang/CDT 的 TAC 一致率从 64/150 大幅上升。
2. **356 条 `fathom:CWE-121`** 需要在规则层面判定真报/误报。
3. `CWE_476` / `UNINITIALIZED_READ` / `CWE_416` 的残余差异（分析层）。
4. `InMemoryGlobalTACStore.newId` 仍用裸名作 GlobalFunctionId symbol
   （跨 TU 同名方法会折叠；纯 C 影响 0）。
5. 建模头缺口：`io.h` / `fcntl.h` / `sys/types.h` / `sys/stat.h` / `wchar.h` /
   `new` 未覆盖 ⇒ `std_testcase.h` 会报 `'io.h' file not found`。
