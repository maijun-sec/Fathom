# R270：AST 规则在 MISRA C++:2023 示例语料上的基准

> **⚠ 本文的数据已被 R271 订正，请勿再引用本文的总数。**
>
> 本文的口径与计数器有两处缺陷，会让基线**虚高**：
>
> 1. **规则之间串味** —— `MisraBaseline` 在**文件**循环外建 `StyleContext`，却在**规则**循环内读累积的
>    `ctx.findings()`。同一章节里第一条产出 findings 的规则之后，每条规则都把别人的 findings 算成自己的。
> 2. **真值数错 + 误报轴半盲** —— 语料里的实例有「题注块」与「行内标记」两种写法，旧计数器只认行内标记，
>    漏掉约一半实例；合规侧只收标记所在单行，落在合规**代码块**里的 findings 不算误报。
>
> 订正后的权威数字见 [`R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md`](R271-AST-STYLE-BASELINE-MISRA-2026-12-11.md)
> （被测 215 / 吻合 93 / 多报 9 / 少报 113 / 沉默 99 / 有误报 10）。
> 下文表格**保留原样**作为订正前的历史记录，不再更新。

- 日期：2026-12-10
- 语料：`fathom-rules/docs/misra-cpp-2023/testcases/`（179 个 `.cpp`，每个文件一个章节）
- 工具：`fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/MisraBaseline.java`
- 命令：`java -cp <fathom-style classes> io.github.maijunsec.fathom.style.ast.MisraBaseline <repo> <report>`

## 口径

| 列 | 含义 |
|---|---|
| `expected` | 该章节示例文件里**带代码的** `// Non-compliant` 标记行数（文件头的标题行不算实例） |
| `actual` | 该规则在这份文件上产生的 findings 数 |
| `onCompliant` | 落在 `// Compliant` 标记行上的 findings 数 —— **误报轴** |

一条规则认领一个章节时被测；几个规则认领同一章节时，每个都单独测一遍。

## 总数

| 项 | 值 |
|---|---|
| 被测规则 | 215 |
| 计数吻合 | 114 |
| 多报（actual > expected） | 37 |
| 少报（actual < expected） | 64 |
| 在章节示例上完全沉默的规则 | 54 |
| 其中「同章节另有规则完全吻合」⇒ 缺陷候选 | 19 |
| 有误报（onCompliant > 0）的规则 | 1 |

### 误报明细

| 规则 | 章节 | 落在合规行上的 findings |
|---|---|---|
| `logical-and-side-effect` | 8.14.1 | 1 |

`logical-and-side-effect` 在 8.14.1 的示例上留 1 个误报：示例把 `++g_count > 0` 标成 Compliant，
但那个自增就是右操作数里的副作用。规则按条款原文（8.14.1「右操作数不应有持久副作用」）判定，
与示例的标记不一致 —— 记在这里，不为了对齐示例而改规则。

## 逐章节

`exact` 是计数吻合的规则数；`silent` 是在这份示例上完全没报的规则数。
**候选**列是「同章节另有规则完全吻合」的那些 —— 那一节确实被示例考到了，
而这些规则没报，是要查的缺陷候选。

| 章节 | 实例 | 认领规则 | 吻合 | 多报 | 少报 | 沉默 | 缺陷候选 |
|---|---|---|---|---|---|---|---|
| 0.0.1 | 2 | 7 | 1 | 5 | 1 | 0 | — |
| 0.0.2 | 2 | 6 | 0 | 5 | 1 | 0 | — |
| 0.1.1 | 3 | 2 | 2 | 0 | 0 | 0 | — |
| 0.1.2 | 2 | 2 | 2 | 0 | 0 | 0 | — |
| 0.2.1 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 0.2.2 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 0.2.3 | 0 | 1 | 0 | 1 | 0 | 0 | — |
| 0.2.4 | 0 | 1 | 1 | 0 | 0 | 0 | — |
| 0.3.1 | 2 | 1 | 0 | 0 | 1 | 1 | — |
| 10.0.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 10.2.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 10.2.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 10.3.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 11.3.1 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 11.3.2 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 11.6.1 | 2 | 2 | 0 | 0 | 2 | 2 | — |
| 11.6.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 11.6.3 | 0 | 1 | 0 | 1 | 0 | 0 | — |
| 12.2.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 12.2.2 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 12.2.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 12.3.1 | 1 | 2 | 2 | 0 | 0 | 0 | — |
| 13.1.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 13.3.1 | 1 | 3 | 1 | 2 | 0 | 0 | — |
| 13.3.4 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 14.1.1 | 1 | 3 | 3 | 0 | 0 | 0 | — |
| 15.0.1 | 0 | 6 | 6 | 0 | 0 | 0 | — |
| 15.0.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 15.1.1 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 15.1.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 16.5.1 | 1 | 2 | 1 | 1 | 0 | 0 | — |
| 17.8.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 18.3.1 | 0 | 1 | 0 | 1 | 0 | 0 | — |
| 18.3.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 18.4.1 | 1 | 2 | 0 | 0 | 2 | 2 | — |
| 18.5.1 | 1 | 4 | 0 | 0 | 4 | 4 | — |
| 18.5.2 | 2 | 2 | 1 | 0 | 1 | 0 | — |
| 19.0.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 19.0.4 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 19.1.2 | 0 | 2 | 2 | 0 | 0 | 0 | — |
| 19.2.1 | 0 | 1 | 1 | 0 | 0 | 0 | — |
| 19.3.1 | 1 | 2 | 2 | 0 | 0 | 0 | — |
| 19.3.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 19.3.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 19.3.4 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 19.3.5 | 0 | 1 | 1 | 0 | 0 | 0 | — |
| 19.6.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 21.10.1 | 0 | 1 | 1 | 0 | 0 | 0 | — |
| 21.10.2 | 0 | 1 | 0 | 1 | 0 | 0 | — |
| 21.10.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 21.2.1 | 2 | 2 | 1 | 0 | 1 | 0 | — |
| 21.2.2 | 1 | 2 | 0 | 0 | 2 | 2 | — |
| 21.2.3 | 1 | 2 | 1 | 1 | 0 | 0 | — |
| 21.6.1 | 1 | 3 | 2 | 0 | 1 | 1 | `new-in-loop` |
| 21.6.2 | 1 | 7 | 4 | 1 | 2 | 2 | `new-delete-mismatch` `new-without-delete` |
| 21.6.4 | 1 | 3 | 0 | 2 | 1 | 1 | — |
| 22.3.1 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 22.4.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 25.5.1 | 2 | 1 | 0 | 0 | 1 | 0 | — |
| 25.5.2 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 25.5.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 26.3.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 28.3.1 | 1 | 3 | 0 | 0 | 3 | 3 | — |
| 28.6.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 30.0.1 | 1 | 2 | 1 | 0 | 1 | 1 | `cstdio-mixed` |
| 30.0.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 4.1.2 | 3 | 1 | 1 | 0 | 0 | 0 | — |
| 4.1.3 | 5 | 2 | 0 | 0 | 2 | 2 | — |
| 4.6.1 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 5.0.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 5.10.1 | 3 | 2 | 1 | 1 | 0 | 0 | — |
| 5.13.2 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 5.13.3 | 3 | 1 | 1 | 0 | 0 | 0 | — |
| 5.13.4 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 5.13.5 | 3 | 2 | 2 | 0 | 0 | 0 | — |
| 5.7.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 5.7.2 | 0 | 1 | 0 | 1 | 0 | 0 | — |
| 5.7.3 | 0 | 1 | 0 | 1 | 0 | 0 | — |
| 6.0.1 | 0 | 1 | 1 | 0 | 0 | 0 | — |
| 6.0.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 6.2.4 | 1 | 2 | 0 | 0 | 2 | 2 | — |
| 6.4.1 | 1 | 2 | 1 | 0 | 1 | 1 | `local-var-hiding` |
| 6.4.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 6.5.1 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 6.5.2 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 6.7.2 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 6.8.1 | 2 | 1 | 0 | 0 | 1 | 0 | — |
| 6.8.2 | 2 | 2 | 1 | 0 | 1 | 0 | — |
| 6.8.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 7.0.1 | 2 | 1 | 0 | 0 | 1 | 1 | — |
| 7.0.2 | 1 | 3 | 3 | 0 | 0 | 0 | — |
| 7.0.3 | 1 | 2 | 1 | 1 | 0 | 0 | — |
| 7.0.4 | 2 | 4 | 4 | 0 | 0 | 0 | — |
| 7.0.5 | 2 | 3 | 0 | 1 | 2 | 0 | — |
| 7.0.6 | 2 | 13 | 1 | 1 | 11 | 11 | `implicit-narrowing` `implicit-integral` `implicit-floating` `narrowing-initializer` `implicit-conversion-return` `implicit-conversion-arg` `implicit-conversion-overload` `implicit-conversion-template` `narrowing-assignment` `cast-to-inappropriate-type` `wider-essential-type-assignment` |
| 7.11.1 | 2 | 2 | 1 | 1 | 0 | 0 | — |
| 7.11.2 | 2 | 3 | 0 | 0 | 3 | 3 | — |
| 8.0.1 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 8.14.1 | 1 | 1 | 0 | 1 | 0 | 0 | — |
| 8.18.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 8.19.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 8.2.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 8.2.10 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 8.2.11 | 1 | 2 | 1 | 0 | 1 | 1 | `incorrect-number-of-arguments` |
| 8.2.2 | 2 | 2 | 0 | 2 | 0 | 0 | — |
| 8.2.3 | 2 | 3 | 1 | 1 | 1 | 0 | — |
| 8.2.4 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 8.2.5 | 1 | 2 | 1 | 1 | 0 | 0 | — |
| 8.2.6 | 1 | 2 | 0 | 1 | 1 | 1 | — |
| 8.2.7 | 1 | 1 | 0 | 0 | 1 | 1 | — |
| 8.7.1 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 8.7.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 9.3.1 | 2 | 1 | 1 | 0 | 0 | 0 | — |
| 9.4.1 | 1 | 3 | 3 | 0 | 0 | 0 | — |
| 9.4.2 | 1 | 10 | 7 | 1 | 2 | 2 | `duplicate-case-label` `case-outside-switch` |
| 9.6.1 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 9.6.2 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 9.6.3 | 1 | 1 | 1 | 0 | 0 | 0 | — |
| 9.6.5 | 1 | 3 | 1 | 2 | 0 | 0 | — |

## 缺陷候选清单

下列规则在**被示例考到的**章节上完全没报：

- `new-in-loop`
- `new-delete-mismatch`
- `new-without-delete`
- `cstdio-mixed`
- `local-var-hiding`
- `implicit-narrowing`
- `implicit-integral`
- `implicit-floating`
- `narrowing-initializer`
- `implicit-conversion-return`
- `implicit-conversion-arg`
- `implicit-conversion-overload`
- `implicit-conversion-template`
- `narrowing-assignment`
- `cast-to-inappropriate-type`
- `wider-essential-type-assignment`
- `incorrect-number-of-arguments`
- `duplicate-case-label`
- `case-outside-switch`

其中最大的一组是 7.0.6 的 11 条转换规则。原因不是规则写错了，是**解析层面的限制**：
示例用 `int32_t` / `int16_t`，这两个类型来自 `<cstdint>`；AST 专用解析器把 `#include` 解析成空文件，
于是 `int32_t` 是未解析类型，CDT 给不出变量的类型 —— 任何靠「目标类型 vs 源类型」判定的规则
在这个语料上都无法触发。要测这一族，要么给解析器一条真实的 include 路径，要么把类型信息从别的来源喂进来。

## 逐规则

```
rule                                     section  expected   actual onCompliant
unreachable-statement                    0.0.1           2        1          0
unreachable-code-after-exit              0.0.1           2        2          0
dead-code-after-return                   0.0.1           2        3          0
dead-code-after-break                    0.0.1           2        3          0
dead-code-after-continue                 0.0.1           2        3          0
dead-code-after-goto                     0.0.1           2        3          0
else-after-return                        0.0.1           2        3          0
infinite-while                           0.0.2           2        1          0
invariant-controlling-expression         0.0.2           2        3          0
constant-condition                       0.0.2           2        5          0
expression-always-true                   0.0.2           2        7          0
expression-always-false                  0.0.2           2        7          0
infinite-loop                            0.0.2           2        8          0
unnecessary-local-write                  0.1.1           3        3          0
unnecessary-parameter-write              0.1.1           3        3          0
return-value-unused                      0.1.2           2        2          0
unchecked-return-value                   0.1.2           2        2          0
unused-variable                          0.2.1           1        0          0
unused-parameter                         0.2.2           2        2          0
unused-type                              0.2.3           0        1          0
unused-function                          0.2.4           0        0          0
loop-floating-counter                    0.3.1           2        0          0
multiple-declaration                     10.0.1          1        1          0
unscoped-enum                            10.2.1          1        1          0
unscoped-enum                            10.2.2          1        1          0
anonymous-namespace                      10.3.1          1        1          0
array-parameter-size                     11.3.1          1        0          0
pointer-nesting-depth                    11.3.2          1        0          0
array-brace-initializer                  11.6.1          2        0          0
partial-array-init                       11.6.1          2        0          0
uninitialized-variable                   11.6.2          1        1          0
enum-duplicate-value                     11.6.3          0        1          0
bit-field                                12.2.1          1        1          0
bitfield-inappropriate-type              12.2.2          1        0          0
single-bit-signed-field                  12.2.3          1        1          0
union                                    12.3.1          1        1          0
dtor-union-like                          12.3.1          1        1          0
virtual-base-class                       13.1.1          1        1          0
override-without-keyword                 13.3.1          1        1          0
final-method-non-final                   13.3.1          1        2          0
virtual-in-final-class                   13.3.1          1        2          0
pmf-comparison-non-nullptr               13.3.4          1        1          0
public-data-member                       14.1.1          1        1          0
protected-data-member                    14.1.1          1        1          0
protected-access                         14.1.1          1        1          0
copy-ctor-without-copy-op                15.0.1          0        0          0
copy-op-without-copy-ctor                15.0.1          0        0          0
dtor-non-polymorphic                     15.0.1          0        0          0
special-memfn-side-effect                15.0.1          0        0          0
implicit-copy-assignment                 15.0.1          0        0          0
base-dtor-not-virtual                    15.0.1          0        0          0
throwing-move                            15.0.2          1        1          0
virtual-call-in-ctor                     15.1.1          2        2          0
explicit-constructor                     15.1.3          1        1          0
logical-operator-overload                16.5.1          1        1          0
overload-logical                         16.5.1          1        2          0
template-specialization                  17.8.1          1        1          0
catch-all-no-rethrow                     18.3.1          0        1          0
catch-by-value                           18.3.2          1        1          0
exception-spec                           18.4.1          1        0          0
dynamic-exception-spec                   18.4.1          1        0          0
throwing-dtor                            18.5.1          1        0          0
throw-from-ctor                          18.5.1          1        0          0
throw-from-dtor                          18.5.1          1        0          0
throw-from-swap                          18.5.1          1        0          0
exit-call                                18.5.2          2        1          0
abort-call                               18.5.2          2        2          0
include-not-at-top                       19.0.3          1        1          0
undef-directive                          19.0.4          1        1          0
else-without-endif                       19.1.2          0        0          0
else-after-else                          19.1.2          0        0          0
include-guard-missing                    19.2.1          0        0          0
token-pasting-macro                      19.3.1          1        1          0
hash-in-macro                            19.3.1          1        1          0
hash-hash-adjacent                       19.3.2          1        1          0
nested-macro-expansion                   19.3.3          1        1          0
macro-param-not-parenthesised            19.3.4          1        1          0
directive-in-macro-arg                   19.3.5          0        0          0
pragma-directive                         19.6.1          1        1          0
variadic-args-used                       21.10.1         0        0          0
setjmp-used                              21.10.2         0        1          0
signal-header-used                       21.10.3         1        1          0
atof-call                                21.2.1          2        1          0
atoi-family-call                         21.2.1          2        2          0
strtok-call                              21.2.2          1        0          0
cstring-in-std-string                    21.2.2          1        0          0
system-call                              21.2.3          1        1          0
system-command                           21.2.3          1        2          0
new-in-loop                              21.6.1          1        0          0
stdlib-alloc-used                        21.6.1          1        1          0
memory-leak                              21.6.1          1        1          0
new-delete-mismatch                      21.6.2          1        0          0
new-without-delete                       21.6.2          1        0          0
new-no-exc-safety                        21.6.2          1        1          0
raw-new-in-ctor                          21.6.2          1        1          0
free-non-heap                            21.6.2          1        1          0
double-free                              21.6.2          1        1          0
mismatched-management                    21.6.2          1        2          0
new-overload                             21.6.4          1        0          0
delete-overload                          21.6.4          1        3          0
global-new-delete                        21.6.4          1        6          0
assert-side-effects                      22.3.1          1        0          0
errno-direct-access                      22.4.1          1        1          0
setlocale-multithreaded                  25.5.1          2        1          0
localeconv-call                          25.5.2          1        0          0
ctime-pointer-reuse                      25.5.3          1        1          0
vector-bool                              26.3.1          1        1          0
mutating-overlapping-range               28.3.1          1        0          0
predicated-find                          28.3.1          1        0          0
predicated-count                         28.3.1          1        0          0
moved-from-state                         28.6.3          1        1          0
cstdio-mixed                             30.0.1          1        0          0
stdio-used                               30.0.1          1        1          0
fstream-positioning                      30.0.2          1        1          0
obsolete-function                        4.1.2           3        3          0
implementation-defined                   4.1.3           5        0          0
unspecified-behaviour                    4.1.3           5        0          0
data-race                                4.6.1           2        2          0
trigraph                                 5.0.1           1        1          0
identifier-leading-underscore            5.10.1          3        3          0
identifier-reserved-word                 5.10.1          3        5          0
unterminated-octal-escape                5.13.2          2        2          0
octal-constant                           5.13.3          3        3          0
integer-literal-suffix                   5.13.4          2        2          0
long-literal-suffix                      5.13.5          3        3          0
floating-suffix-mixing                   5.13.5          3        3          0
nested-comment                           5.7.1           1        1          0
commented-out-code                       5.7.2           0        2          0
line-splice-in-comment                   5.7.3           0        1          0
declaration-after-statement              6.0.1           0        0          0
global-function                          6.0.3           1        1          0
static-member-in-header                  6.2.4           1        0          0
function-defined-in-header               6.2.4           1        0          0
local-var-hiding                         6.4.1           1        0          0
parameter-shadowing                      6.4.1           1        1          0
virtual-function-hiding                  6.4.2           1        1          0
extern-c-in-implementation               6.5.1           1        0          0
static-at-namespace-scope                6.5.2           1        0          0
global-variable                          6.7.2           2        2          0
use-after-free                           6.8.1           2        1          0
return-local-reference                   6.8.2           2        1          0
return-local-pointer                     6.8.2           2        2          0
initializer-local-reference              6.8.3           1        1          0
implicit-bool                            7.0.1           2        0          0
implicit-conversion-to-bool              7.0.2           1        1          0
implicit-conversion-cond                 7.0.2           1        1          0
conversion-to-bool                       7.0.2           1        1          0
plain-char-arithmetic                    7.0.3           1        1          0
char-type-arithmetic                     7.0.3           1        2          0
bitwise-on-signed                        7.0.4           2        2          0
shift-negative-operand                   7.0.4           2        2          0
shift-out-of-range                       7.0.4           2        2          0
inappropriate-operand-type               7.0.4           2        2          0
signed-unsigned-comparison               7.0.5           2        1          0
mixed-essential-types                    7.0.5           2        1          0
signed-unsigned-mismatch                 7.0.5           2        3          0
implicit-narrowing                       7.0.6           2        0          0
implicit-integral                        7.0.6           2        0          0
implicit-floating                        7.0.6           2        0          0
narrowing-initializer                    7.0.6           2        0          0
implicit-conversion-return               7.0.6           2        0          0
implicit-conversion-arg                  7.0.6           2        0          0
implicit-conversion-overload             7.0.6           2        0          0
implicit-conversion-template             7.0.6           2        0          0
narrowing-assignment                     7.0.6           2        0          0
cast-to-inappropriate-type               7.0.6           2        0          0
wider-essential-type-assignment          7.0.6           2        0          0
numeric-truncation                       7.0.6           2        2          0
incorrect-conversion                     7.0.6           2        3          0
bare-zero-literal                        7.11.1          2        2          0
integer-null-pointer-constant            7.11.1          2        4          0
implicit-array-decay                     7.11.2          2        0          0
array-to-pointer-cast                    7.11.2          2        0          0
array-decay-in-arg                       7.11.2          2        0          0
redundant-parentheses                    8.0.1           1        0          0
logical-and-side-effect                  8.14.1          1        2          1
assignment-result-used                   8.18.2          1        1          0
comma-operator                           8.19.1          1        1          0
static-cast-polymorphic                  8.2.1           1        1          0
no-recursion                             8.2.10          2        2          0
incorrect-number-of-arguments            8.2.11          1        0          0
variable-as-argument                     8.2.11          1        1          0
c-style-cast                             8.2.2           2        4          0
function-style-cast-on-class             8.2.2           2        4          0
const-cast                               8.2.3           2        1          0
const-cast-removal                       8.2.3           2        2          0
cast-removes-const                       8.2.3           2        4          0
function-pointer-cast                    8.2.4           1        0          0
reinterpret-cast                         8.2.5           1        1          0
reinterpret-cast-pointer                 8.2.5           1        2          0
integer-to-pointer-cast                  8.2.6           1        0          0
reinterpret-cast-to-pointer              8.2.6           1        2          0
pointer-to-integer-cast                  8.2.7           1        0          0
pointer-scaling                          8.7.1           2        2          0
pointer-subtraction-size                 8.7.2           1        1          0
compound-statement-body                  9.3.1           2        2          0
if-without-else                          9.4.1           1        1          0
empty-else-branch                        9.4.1           1        1          0
dangling-else                            9.4.1           1        1          0
duplicate-case-label                     9.4.2           1        0          0
case-outside-switch                      9.4.2           1        0          0
switch-fallthrough                       9.4.2           1        1          0
empty-switch                             9.4.2           1        1          0
default-not-first-or-last                9.4.2           1        1          0
switch-single-clause                     9.4.2           1        1          0
switch-missing-default                   9.4.2           1        1          0
case-in-nested-block                     9.4.2           1        1          0
missing-default-case                     9.4.2           1        1          0
omitted-break                            9.4.2           1        2          0
goto-statement                           9.6.1           1        1          0
goto-into-block                          9.6.2           1        1          0
backward-goto                            9.6.3           1        1          0
missing-return                           9.6.5           1        1          0
exit-path-no-return                      9.6.5           1        2          0
inconsistent-return-type                 9.6.5           1        2          0
--- totals ---
rules measured: 215
exact match:   114
over-firing:   37
under-firing:  64
with FP:       1
no example:    60
```
