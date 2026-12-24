# R271：AST 规则在 MISRA C++:2023 示例语料上的基准（订正口径）

- 日期：2026-12-11
- 语料：`fathom-rules/docs/misra-cpp-2023/testcases/`（179 个 `.cpp`，每个文件一个章节）
- 工具：`fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/MisraBaseline.java`
- 取代：`docs/R270-AST-STYLE-BASELINE-MISRA-2026-12-10.md`（那份文档的尺子有两处坏，见下）

## 为什么是第二份

R270 的基准报的是「吻合 114 / 多报 37 / 少报 64 / 误报 1」。复查时发现**尺子本身**有两处缺陷：

1. **规则之间串味。** `MisraBaseline` 在**文件**循环外建了一个 `StyleContext`，却在**规则**循环内读
   `ctx.findings()` —— 那个列表是累积的。于是同一章节里，第一条产出 findings 的规则之后，
   每一条规则都把前面规则的 findings 算成自己的。9.4.2 有 9 条规则认领：`switch-fallthrough`
   产出 1 条，后面的 `empty-switch`、`default-not-first-or-last`、`switch-single-clause`、
   `switch-missing-default`、`case-in-nested-block`、`missing-default-case` **自己一条都没产出**，
   却各记 1；`omitted-break` 自己产出 1 条，却记 2。
2. **真值数错。** 实例计数只接受「标记与代码同行」的写法，而语料里 **203/426（47%）** 的标记
   单独占一行（题注），于是这些实例没被数；合规侧同样只收标记所在单行，落在合规**代码块**里的
   findings 不算误报 —— 误报轴只看得见单行，不是全盲。

⇒ 原来的「多报 37」大半是尺子的毛病，「吻合 114」大半是别人的 findings，「误报 1」是漏看的。
修掉之后数字反而更难看，但是真的。

## 口径

| 列 | 含义 |
|---|---|
| `expected` | 该章节示例文件里**非合规块**的个数 |
| `actual` | 该规则在这份文件上**自己**产生的 findings 数（每条规则跑在自己的 context 上） |
| `onCompliant` | 落在**合规块**里的 findings 数 —— 误报轴 |

语料里一个实例有两种写法：

- **题注**：标记单独占一行，引入它下面的那一块代码，那一块一直延伸到下一个题注；
- **行内标记**：标记与代码同行，标注那一行代码。若它在题注块内，它细化的是同一个构造，不另计一个实例。

文件头的连续注释块是**标题**不是标记：标题里是条款原文，而条款原文常含 "compliant" 一词。

## 总数

| 项 | 值 |
|---|---|
| 被测规则 | 215 |
| 计数吻合 | 93 |
| 多报（actual > expected） | 9 |
| 少报（actual < expected） | 113 |
| 在章节示例上完全沉默的规则 | 99 |
| 其中「同章节另有规则报出过」⇒ 示例考的是别人的形状 | 53 |
| 其中「同章节没有任何规则报出过」⇒ 待查 | 46 |
| 有误报（onCompliant > 0）的规则 | 10 |

### 误报明细

| 规则 | 章节 | 落在合规块里的 findings |
|---|---|---|
| `invariant-controlling-expression` | 0.0.2 | 1 |
| `constant-condition` | 0.0.2 | 1 |
| `expression-always-true` | 0.0.2 | 1 |
| `catch-all-no-rethrow` | 18.3.1 | 1 |
| `delete-overload` | 21.6.4 | 2 |
| `global-new-delete` | 21.6.4 | 2 |
| `identifier-leading-underscore` | 5.10.1 | 1 |
| `logical-and-side-effect` | 8.14.1 | 1 |
| `c-style-cast` | 8.2.2 | 3 |
| `reinterpret-cast-to-pointer` | 8.2.6 | 1 |

### 沉默规则的两种含义

**示例考的是别人的形状**（同章节有别的规则报出过）—— 这些规则没有被证伪，只是这份示例没考到它们：

| 规则 | 章节 | 同章节报出过的规则 |
|---|---|---|
| `dead-code-after-break` | 0.0.1 | `unreachable-statement`, `unreachable-code-after-exit`, `dead-code-after-return` |
| `dead-code-after-continue` | 0.0.1 | `unreachable-statement`, `unreachable-code-after-exit`, `dead-code-after-return` |
| `dead-code-after-goto` | 0.0.1 | `unreachable-statement`, `unreachable-code-after-exit`, `dead-code-after-return` |
| `else-after-return` | 0.0.1 | `unreachable-statement`, `unreachable-code-after-exit`, `dead-code-after-return` |
| `expression-always-false` | 0.0.2 | `infinite-while`, `invariant-controlling-expression`, `constant-condition`, `expression-always-true`, `infinite-loop` |
| `unnecessary-parameter-write` | 0.1.1 | `unnecessary-local-write` |
| `unchecked-return-value` | 0.1.2 | `return-value-unused` |
| `dtor-union-like` | 12.3.1 | `union` |
| `virtual-in-final-class` | 13.3.1 | `override-without-keyword`, `final-method-non-final` |
| `protected-data-member` | 14.1.1 | `public-data-member` |
| `protected-access` | 14.1.1 | `public-data-member` |
| `hash-in-macro` | 19.3.1 | `token-pasting-macro` |
| `new-in-loop` | 21.6.1 | `stdlib-alloc-used` |
| `memory-leak` | 21.6.1 | `stdlib-alloc-used` |
| `new-delete-mismatch` | 21.6.2 | `new-no-exc-safety`, `mismatched-management` |
| `new-without-delete` | 21.6.2 | `new-no-exc-safety`, `mismatched-management` |
| `raw-new-in-ctor` | 21.6.2 | `new-no-exc-safety`, `mismatched-management` |
| `free-non-heap` | 21.6.2 | `new-no-exc-safety`, `mismatched-management` |
| `double-free` | 21.6.2 | `new-no-exc-safety`, `mismatched-management` |
| `new-overload` | 21.6.4 | `delete-overload`, `global-new-delete` |
| `cstdio-mixed` | 30.0.1 | `stdio-used` |
| `floating-suffix-mixing` | 5.13.5 | `long-literal-suffix` |
| `implicit-conversion-cond` | 7.0.2 | `implicit-conversion-to-bool` |
| `conversion-to-bool` | 7.0.2 | `implicit-conversion-to-bool` |
| `shift-negative-operand` | 7.0.4 | `bitwise-on-signed` |
| `shift-out-of-range` | 7.0.4 | `bitwise-on-signed` |
| `inappropriate-operand-type` | 7.0.4 | `bitwise-on-signed` |
| `mixed-essential-types` | 7.0.5 | `signed-unsigned-comparison`, `signed-unsigned-mismatch` |
| `implicit-narrowing` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `implicit-integral` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `implicit-floating` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `narrowing-initializer` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `implicit-conversion-return` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `implicit-conversion-arg` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `implicit-conversion-overload` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `implicit-conversion-template` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `narrowing-assignment` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `cast-to-inappropriate-type` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `wider-essential-type-assignment` | 7.0.6 | `numeric-truncation`, `incorrect-conversion` |
| `incorrect-number-of-arguments` | 8.2.11 | `variable-as-argument` |
| `function-style-cast-on-class` | 8.2.2 | `c-style-cast` |
| `integer-to-pointer-cast` | 8.2.6 | `reinterpret-cast-to-pointer` |
| `empty-else-branch` | 9.4.1 | `if-without-else` |
| `dangling-else` | 9.4.1 | `if-without-else` |
| `duplicate-case-label` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `case-outside-switch` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `empty-switch` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `default-not-first-or-last` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `switch-single-clause` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `switch-missing-default` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `case-in-nested-block` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `missing-default-case` | 9.4.2 | `switch-fallthrough`, `omitted-break` |
| `inconsistent-return-type` | 9.6.5 | `missing-return`, `exit-path-no-return` |

**同章节无人报出** —— 这些是真正待查的：

| 规则 | 章节 | 示例里的实例数 |
|---|---|---|
| `unused-variable` | 0.2.1 | 2 |
| `unused-function` | 0.2.4 | 1 |
| `loop-floating-counter` | 0.3.1 | 2 |
| `array-parameter-size` | 11.3.1 | 1 |
| `pointer-nesting-depth` | 11.3.2 | 1 |
| `array-brace-initializer` | 11.6.1 | 1 |
| `partial-array-init` | 11.6.1 | 1 |
| `bitfield-inappropriate-type` | 12.2.2 | 1 |
| `copy-ctor-without-copy-op` | 15.0.1 | 1 |
| `copy-op-without-copy-ctor` | 15.0.1 | 1 |
| `dtor-non-polymorphic` | 15.0.1 | 1 |
| `special-memfn-side-effect` | 15.0.1 | 1 |
| `implicit-copy-assignment` | 15.0.1 | 1 |
| `base-dtor-not-virtual` | 15.0.1 | 1 |
| `exception-spec` | 18.4.1 | 1 |
| `dynamic-exception-spec` | 18.4.1 | 1 |
| `throwing-dtor` | 18.5.1 | 1 |
| `throw-from-ctor` | 18.5.1 | 1 |
| `throw-from-dtor` | 18.5.1 | 1 |
| `throw-from-swap` | 18.5.1 | 1 |
| `else-without-endif` | 19.1.2 | 1 |
| `else-after-else` | 19.1.2 | 1 |
| `include-guard-missing` | 19.2.1 | 1 |
| `directive-in-macro-arg` | 19.3.5 | 1 |
| `variadic-args-used` | 21.10.1 | 1 |
| `strtok-call` | 21.2.2 | 1 |
| `cstring-in-std-string` | 21.2.2 | 1 |
| `assert-side-effects` | 22.3.1 | 1 |
| `localeconv-call` | 25.5.2 | 1 |
| `mutating-overlapping-range` | 28.3.1 | 1 |
| `predicated-find` | 28.3.1 | 1 |
| `predicated-count` | 28.3.1 | 1 |
| `implementation-defined` | 4.1.3 | 5 |
| `unspecified-behaviour` | 4.1.3 | 5 |
| `declaration-after-statement` | 6.0.1 | 1 |
| `static-member-in-header` | 6.2.4 | 1 |
| `function-defined-in-header` | 6.2.4 | 1 |
| `extern-c-in-implementation` | 6.5.1 | 1 |
| `static-at-namespace-scope` | 6.5.2 | 1 |
| `implicit-bool` | 7.0.1 | 2 |
| `implicit-array-decay` | 7.11.2 | 1 |
| `array-to-pointer-cast` | 7.11.2 | 1 |
| `array-decay-in-arg` | 7.11.2 | 1 |
| `redundant-parentheses` | 8.0.1 | 1 |
| `function-pointer-cast` | 8.2.4 | 1 |
| `pointer-to-integer-cast` | 8.2.7 | 1 |

其中最大的一组是 7.0.6 的 11 条转换规则，原因不是规则写错了，是**解析层面的限制**：
示例用 `int32_t` / `int16_t`，这两个类型来自 `<cstdint>`；AST 专用解析器把 `#include` 解析成空文件，
于是 `int32_t` 是未解析类型，CDT 给不出变量的类型 —— 任何靠「目标类型 vs 源类型」判定的规则
在这个语料上都无法触发。要测这一族，要么给解析器一条真实的 include 路径，要么把类型信息从别的来源喂进来。

## 逐章节

| 章节 | 实例 | 认领规则 | 吻合 | 多报 | 少报 | 沉默 |
|---|---|---|---|---|---|---|
| 0.0.1 | 2 | 7 | 0 | 0 | 7 | 4 |
| 0.0.2 | 2 | 6 | 3 | 0 | 3 | 1 |
| 0.1.1 | 2 | 2 | 0 | 1 | 1 | 1 |
| 0.1.2 | 2 | 2 | 1 | 0 | 1 | 1 |
| 0.2.1 | 2 | 1 | 0 | 0 | 1 | 1 |
| 0.2.2 | 2 | 1 | 1 | 0 | 0 | 0 |
| 0.2.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 0.2.4 | 1 | 1 | 0 | 0 | 1 | 1 |
| 0.3.1 | 2 | 1 | 0 | 0 | 1 | 1 |
| 10.0.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 10.2.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 10.2.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 10.3.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 11.3.1 | 1 | 1 | 0 | 0 | 1 | 1 |
| 11.3.2 | 1 | 1 | 0 | 0 | 1 | 1 |
| 11.6.1 | 1 | 2 | 0 | 0 | 2 | 2 |
| 11.6.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 11.6.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 12.2.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 12.2.2 | 1 | 1 | 0 | 0 | 1 | 1 |
| 12.2.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 12.3.1 | 1 | 2 | 1 | 0 | 1 | 1 |
| 13.1.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 13.3.1 | 1 | 3 | 2 | 0 | 1 | 1 |
| 13.3.4 | 1 | 1 | 1 | 0 | 0 | 0 |
| 14.1.1 | 1 | 3 | 1 | 0 | 2 | 2 |
| 15.0.1 | 1 | 6 | 0 | 0 | 6 | 6 |
| 15.0.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 15.1.1 | 2 | 1 | 1 | 0 | 0 | 0 |
| 15.1.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 16.5.1 | 1 | 2 | 2 | 0 | 0 | 0 |
| 17.8.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 18.3.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 18.3.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 18.4.1 | 1 | 2 | 0 | 0 | 2 | 2 |
| 18.5.1 | 1 | 4 | 0 | 0 | 4 | 4 |
| 18.5.2 | 1 | 2 | 2 | 0 | 0 | 0 |
| 19.0.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 19.0.4 | 1 | 1 | 1 | 0 | 0 | 0 |
| 19.1.2 | 1 | 2 | 0 | 0 | 2 | 2 |
| 19.2.1 | 1 | 1 | 0 | 0 | 1 | 1 |
| 19.3.1 | 1 | 2 | 1 | 0 | 1 | 1 |
| 19.3.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 19.3.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 19.3.4 | 1 | 1 | 1 | 0 | 0 | 0 |
| 19.3.5 | 1 | 1 | 0 | 0 | 1 | 1 |
| 19.6.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 21.10.1 | 1 | 1 | 0 | 0 | 1 | 1 |
| 21.10.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 21.10.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 21.2.1 | 1 | 2 | 2 | 0 | 0 | 0 |
| 21.2.2 | 1 | 2 | 0 | 0 | 2 | 2 |
| 21.2.3 | 1 | 2 | 2 | 0 | 0 | 0 |
| 21.6.1 | 1 | 3 | 1 | 0 | 2 | 2 |
| 21.6.2 | 1 | 7 | 2 | 0 | 5 | 5 |
| 21.6.4 | 1 | 3 | 0 | 2 | 1 | 1 |
| 22.3.1 | 1 | 1 | 0 | 0 | 1 | 1 |
| 22.4.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 25.5.1 | 2 | 1 | 0 | 0 | 1 | 0 |
| 25.5.2 | 1 | 1 | 0 | 0 | 1 | 1 |
| 25.5.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 26.3.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 28.3.1 | 1 | 3 | 0 | 0 | 3 | 3 |
| 28.6.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 30.0.1 | 1 | 2 | 1 | 0 | 1 | 1 |
| 30.0.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 4.1.2 | 3 | 1 | 1 | 0 | 0 | 0 |
| 4.1.3 | 5 | 2 | 0 | 0 | 2 | 2 |
| 4.6.1 | 2 | 1 | 1 | 0 | 0 | 0 |
| 5.0.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 5.10.1 | 3 | 2 | 1 | 0 | 1 | 0 |
| 5.13.2 | 2 | 1 | 1 | 0 | 0 | 0 |
| 5.13.3 | 1 | 1 | 0 | 1 | 0 | 0 |
| 5.13.4 | 1 | 1 | 0 | 1 | 0 | 0 |
| 5.13.5 | 1 | 2 | 0 | 1 | 1 | 1 |
| 5.7.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 5.7.2 | 2 | 1 | 1 | 0 | 0 | 0 |
| 5.7.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 6.0.1 | 1 | 1 | 0 | 0 | 1 | 1 |
| 6.0.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 6.2.4 | 1 | 2 | 0 | 0 | 2 | 2 |
| 6.4.1 | 1 | 2 | 2 | 0 | 0 | 0 |
| 6.4.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 6.5.1 | 1 | 1 | 0 | 0 | 1 | 1 |
| 6.5.2 | 1 | 1 | 0 | 0 | 1 | 1 |
| 6.7.2 | 2 | 1 | 1 | 0 | 0 | 0 |
| 6.8.1 | 2 | 1 | 0 | 0 | 1 | 0 |
| 6.8.2 | 2 | 2 | 0 | 0 | 2 | 0 |
| 6.8.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 7.0.1 | 2 | 1 | 0 | 0 | 1 | 1 |
| 7.0.2 | 1 | 3 | 1 | 0 | 2 | 2 |
| 7.0.3 | 1 | 2 | 2 | 0 | 0 | 0 |
| 7.0.4 | 2 | 4 | 1 | 0 | 3 | 3 |
| 7.0.5 | 2 | 3 | 1 | 0 | 2 | 1 |
| 7.0.6 | 2 | 13 | 1 | 0 | 12 | 11 |
| 7.11.1 | 2 | 2 | 2 | 0 | 0 | 0 |
| 7.11.2 | 1 | 3 | 0 | 0 | 3 | 3 |
| 8.0.1 | 1 | 1 | 0 | 0 | 1 | 1 |
| 8.14.1 | 1 | 1 | 0 | 1 | 0 | 0 |
| 8.18.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 8.19.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 8.2.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 8.2.10 | 2 | 1 | 1 | 0 | 0 | 0 |
| 8.2.11 | 1 | 2 | 1 | 0 | 1 | 1 |
| 8.2.2 | 2 | 2 | 0 | 1 | 1 | 1 |
| 8.2.3 | 2 | 3 | 1 | 0 | 2 | 0 |
| 8.2.4 | 1 | 1 | 0 | 0 | 1 | 1 |
| 8.2.5 | 1 | 2 | 2 | 0 | 0 | 0 |
| 8.2.6 | 1 | 2 | 0 | 1 | 1 | 1 |
| 8.2.7 | 1 | 1 | 0 | 0 | 1 | 1 |
| 8.7.1 | 2 | 1 | 1 | 0 | 0 | 0 |
| 8.7.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 9.3.1 | 2 | 1 | 1 | 0 | 0 | 0 |
| 9.4.1 | 1 | 3 | 1 | 0 | 2 | 2 |
| 9.4.2 | 1 | 10 | 2 | 0 | 8 | 8 |
| 9.6.1 | 1 | 1 | 1 | 0 | 0 | 0 |
| 9.6.2 | 1 | 1 | 1 | 0 | 0 | 0 |
| 9.6.3 | 1 | 1 | 1 | 0 | 0 | 0 |
| 9.6.5 | 1 | 3 | 2 | 0 | 1 | 1 |

## 逐规则

```
rule                                     section  expected   actual onCompliant
unreachable-statement                    0.0.1           2        1          0
unreachable-code-after-exit              0.0.1           2        1          0
dead-code-after-return                   0.0.1           2        1          0
dead-code-after-break                    0.0.1           2        0          0
dead-code-after-continue                 0.0.1           2        0          0
dead-code-after-goto                     0.0.1           2        0          0
else-after-return                        0.0.1           2        0          0
infinite-while                           0.0.2           2        1          0
invariant-controlling-expression         0.0.2           2        2          1
constant-condition                       0.0.2           2        2          1
expression-always-true                   0.0.2           2        2          1
expression-always-false                  0.0.2           2        0          0
infinite-loop                            0.0.2           2        1          0
unnecessary-local-write                  0.1.1           2        3          0
unnecessary-parameter-write              0.1.1           2        0          0
return-value-unused                      0.1.2           2        2          0
unchecked-return-value                   0.1.2           2        0          0
unused-variable                          0.2.1           2        0          0
unused-parameter                         0.2.2           2        2          0
unused-type                              0.2.3           1        1          0
unused-function                          0.2.4           1        0          0
loop-floating-counter                    0.3.1           2        0          0
multiple-declaration                     10.0.1          1        1          0
unscoped-enum                            10.2.1          1        1          0
unscoped-enum                            10.2.2          1        1          0
anonymous-namespace                      10.3.1          1        1          0
array-parameter-size                     11.3.1          1        0          0
pointer-nesting-depth                    11.3.2          1        0          0
array-brace-initializer                  11.6.1          1        0          0
partial-array-init                       11.6.1          1        0          0
uninitialized-variable                   11.6.2          1        1          0
enum-duplicate-value                     11.6.3          1        1          0
bit-field                                12.2.1          1        1          0
bitfield-inappropriate-type              12.2.2          1        0          0
single-bit-signed-field                  12.2.3          1        1          0
union                                    12.3.1          1        1          0
dtor-union-like                          12.3.1          1        0          0
virtual-base-class                       13.1.1          1        1          0
override-without-keyword                 13.3.1          1        1          0
final-method-non-final                   13.3.1          1        1          0
virtual-in-final-class                   13.3.1          1        0          0
pmf-comparison-non-nullptr               13.3.4          1        1          0
public-data-member                       14.1.1          1        1          0
protected-data-member                    14.1.1          1        0          0
protected-access                         14.1.1          1        0          0
copy-ctor-without-copy-op                15.0.1          1        0          0
copy-op-without-copy-ctor                15.0.1          1        0          0
dtor-non-polymorphic                     15.0.1          1        0          0
special-memfn-side-effect                15.0.1          1        0          0
implicit-copy-assignment                 15.0.1          1        0          0
base-dtor-not-virtual                    15.0.1          1        0          0
throwing-move                            15.0.2          1        1          0
virtual-call-in-ctor                     15.1.1          2        2          0
explicit-constructor                     15.1.3          1        1          0
logical-operator-overload                16.5.1          1        1          0
overload-logical                         16.5.1          1        1          0
template-specialization                  17.8.1          1        1          0
catch-all-no-rethrow                     18.3.1          1        1          1
catch-by-value                           18.3.2          1        1          0
exception-spec                           18.4.1          1        0          0
dynamic-exception-spec                   18.4.1          1        0          0
throwing-dtor                            18.5.1          1        0          0
throw-from-ctor                          18.5.1          1        0          0
throw-from-dtor                          18.5.1          1        0          0
throw-from-swap                          18.5.1          1        0          0
exit-call                                18.5.2          1        1          0
abort-call                               18.5.2          1        1          0
include-not-at-top                       19.0.3          1        1          0
undef-directive                          19.0.4          1        1          0
else-without-endif                       19.1.2          1        0          0
else-after-else                          19.1.2          1        0          0
include-guard-missing                    19.2.1          1        0          0
token-pasting-macro                      19.3.1          1        1          0
hash-in-macro                            19.3.1          1        0          0
hash-hash-adjacent                       19.3.2          1        1          0
nested-macro-expansion                   19.3.3          1        1          0
macro-param-not-parenthesised            19.3.4          1        1          0
directive-in-macro-arg                   19.3.5          1        0          0
pragma-directive                         19.6.1          1        1          0
variadic-args-used                       21.10.1         1        0          0
setjmp-used                              21.10.2         1        1          0
signal-header-used                       21.10.3         1        1          0
atof-call                                21.2.1          1        1          0
atoi-family-call                         21.2.1          1        1          0
strtok-call                              21.2.2          1        0          0
cstring-in-std-string                    21.2.2          1        0          0
system-call                              21.2.3          1        1          0
system-command                           21.2.3          1        1          0
new-in-loop                              21.6.1          1        0          0
stdlib-alloc-used                        21.6.1          1        1          0
memory-leak                              21.6.1          1        0          0
new-delete-mismatch                      21.6.2          1        0          0
new-without-delete                       21.6.2          1        0          0
new-no-exc-safety                        21.6.2          1        1          0
raw-new-in-ctor                          21.6.2          1        0          0
free-non-heap                            21.6.2          1        0          0
double-free                              21.6.2          1        0          0
mismatched-management                    21.6.2          1        1          0
new-overload                             21.6.4          1        0          0
delete-overload                          21.6.4          1        3          2
global-new-delete                        21.6.4          1        3          2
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
identifier-leading-underscore            5.10.1          3        3          1
identifier-reserved-word                 5.10.1          3        2          0
unterminated-octal-escape                5.13.2          2        2          0
octal-constant                           5.13.3          1        3          0
integer-literal-suffix                   5.13.4          1        2          0
long-literal-suffix                      5.13.5          1        3          0
floating-suffix-mixing                   5.13.5          1        0          0
nested-comment                           5.7.1           1        1          0
commented-out-code                       5.7.2           2        2          0
line-splice-in-comment                   5.7.3           1        1          0
declaration-after-statement              6.0.1           1        0          0
global-function                          6.0.3           1        1          0
static-member-in-header                  6.2.4           1        0          0
function-defined-in-header               6.2.4           1        0          0
local-var-hiding                         6.4.1           1        1          0
parameter-shadowing                      6.4.1           1        1          0
virtual-function-hiding                  6.4.2           1        1          0
extern-c-in-implementation               6.5.1           1        0          0
static-at-namespace-scope                6.5.2           1        0          0
global-variable                          6.7.2           2        2          0
use-after-free                           6.8.1           2        1          0
return-local-reference                   6.8.2           2        1          0
return-local-pointer                     6.8.2           2        1          0
initializer-local-reference              6.8.3           1        1          0
implicit-bool                            7.0.1           2        0          0
implicit-conversion-to-bool              7.0.2           1        1          0
implicit-conversion-cond                 7.0.2           1        0          0
conversion-to-bool                       7.0.2           1        0          0
plain-char-arithmetic                    7.0.3           1        1          0
char-type-arithmetic                     7.0.3           1        1          0
bitwise-on-signed                        7.0.4           2        2          0
shift-negative-operand                   7.0.4           2        0          0
shift-out-of-range                       7.0.4           2        0          0
inappropriate-operand-type               7.0.4           2        0          0
signed-unsigned-comparison               7.0.5           2        1          0
mixed-essential-types                    7.0.5           2        0          0
signed-unsigned-mismatch                 7.0.5           2        2          0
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
incorrect-conversion                     7.0.6           2        1          0
bare-zero-literal                        7.11.1          2        2          0
integer-null-pointer-constant            7.11.1          2        2          0
implicit-array-decay                     7.11.2          1        0          0
array-to-pointer-cast                    7.11.2          1        0          0
array-decay-in-arg                       7.11.2          1        0          0
redundant-parentheses                    8.0.1           1        0          0
logical-and-side-effect                  8.14.1          1        2          1
assignment-result-used                   8.18.2          1        1          0
comma-operator                           8.19.1          1        1          0
static-cast-polymorphic                  8.2.1           1        1          0
no-recursion                             8.2.10          2        2          0
incorrect-number-of-arguments            8.2.11          1        0          0
variable-as-argument                     8.2.11          1        1          0
c-style-cast                             8.2.2           2        4          3
function-style-cast-on-class             8.2.2           2        0          0
const-cast                               8.2.3           2        1          0
const-cast-removal                       8.2.3           2        1          0
cast-removes-const                       8.2.3           2        2          0
function-pointer-cast                    8.2.4           1        0          0
reinterpret-cast                         8.2.5           1        1          0
reinterpret-cast-pointer                 8.2.5           1        1          0
integer-to-pointer-cast                  8.2.6           1        0          0
reinterpret-cast-to-pointer              8.2.6           1        2          1
pointer-to-integer-cast                  8.2.7           1        0          0
pointer-scaling                          8.7.1           2        2          0
pointer-subtraction-size                 8.7.2           1        1          0
compound-statement-body                  9.3.1           2        2          0
if-without-else                          9.4.1           1        1          0
empty-else-branch                        9.4.1           1        0          0
dangling-else                            9.4.1           1        0          0
duplicate-case-label                     9.4.2           1        0          0
case-outside-switch                      9.4.2           1        0          0
switch-fallthrough                       9.4.2           1        1          0
empty-switch                             9.4.2           1        0          0
default-not-first-or-last                9.4.2           1        0          0
switch-single-clause                     9.4.2           1        0          0
switch-missing-default                   9.4.2           1        0          0
case-in-nested-block                     9.4.2           1        0          0
missing-default-case                     9.4.2           1        0          0
omitted-break                            9.4.2           1        1          0
goto-statement                           9.6.1           1        1          0
goto-into-block                          9.6.2           1        1          0
backward-goto                            9.6.3           1        1          0
missing-return                           9.6.5           1        1          0
exit-path-no-return                      9.6.5           1        1          0
inconsistent-return-type                 9.6.5           1        0          0
--- totals ---
rules measured: 215
exact match:   93
over-firing:   9
under-firing:  113
with FP:       10
no example:    60
```
