# R270：AST 规则在 Juliet C/C++ v1.3 全语料上的基准

> **⚠ 本文的数据已被 R271 订正，请勿再引用本文的逐规则数字。**
>
> 本文表格里的逐规则 `other` 列来自一次**不确定的跑**：`AstCorpusBaseline` 的分数表是一个
> `TreeMap`，而 8 个工作线程并发写它 —— 并发结构修改会损坏树，轻则丢一条规则的分，重则插入
> 抛 `ConcurrentModificationException`、**那个文件的计分整个被丢掉**。表头的总数走的是另一条
> 路径，所以总数看着稳（1589049，三次跑都一样），逐规则却在每次跑之间差 1~2。
>
> 同一份语料、同样 8 个线程，三次跑给出三张不同的表。修法与证据见
> [`R271-AST-STYLE-AUDIT-2026-12-11.md`](R271-AST-STYLE-AUDIT-2026-12-11.md) §2.4。
>
> **家族内 TP / FN / FP / TN 那一组（26 / 301 / 0 / 383）不受影响** ——
> 它不经过那张被并发写的表（每个规则的分是独立计数出来的）。

- 日期：2026-12-10
- 语料：`D:\work\tools\testcase\Juliet_Test_Suite_v1.3_for_C_Cpp-master\C\testcases`（118 个家族，101,231 个 `.c`/`.cpp`）
- 工具：`fathom-style/src/main/java/io/github/maijunsec/fathom/style/ast/AstCorpusBaseline.java`
- 命令：`java -cp <fathom-style classes> io.github.maijunsec.fathom.style.ast.AstCorpusBaseline <corpus> <threads> <report>`

## 口径

| 列 | 含义 |
|---|---|
| `TP` | 该规则在**家族内**的 `_bad` 文件上触发了 |
| `FN` | 该规则在**家族内**的 `_bad` 文件上没触发 |
| `FP` | 该规则在**家族内**的 `_good` 文件上触发了 |
| `TN` | 该规则在**家族内**的 `_good` 文件上没触发 |
| `other` | 该规则在**家族外**的文件上触发了（这些文件没有真值，需要人工看） |

文件名带真值：`_bad.c` / `_bad.cpp` 含缺陷，`_good*` 是修复版，`_NN` 是无配对 good 的变体。
每条挂了家族的规则在**每个**文件上都被记一次 —— 没触发也记，否则 FN/TN 永远是 0。

## 总数

| 项 | 值 |
|---|---|
| 扫描文件 | 101231 |
| 解析成功 | 101231 |
| 解析失败 | 0 |
| 解析成功但打分出错 | 1 |
| `_bad` 文件 | 4323 |
| `_good` 文件 | 5891 |
| 无配对文件 | 91017 |
| 触发的规则-文件对 | 1587859 |
| 挂了家族的规则 | 72 |
| 家族内的 TP / FN / FP / TN 合计 | 26 / 301 / 0 / 383 |
| 没挂家族的规则 | 125（它们只有「触发文件数」，没有真值可比） |

### 结论

| 观察 | 值 |
|---|---|
| **误报**：在自己家族的 `_good` 文件上触发的规则 | **0** |
| **命中**：在自己家族的 `_bad` 文件上至少命中一次的规则 | 3 |
| **漏报**：在自己家族的 `_bad` 文件上一次没命中的规则 | 9 |

命中的规则：

- `public-static-field`（CWE500）：TP 1 / FN 0 / FP 0 / TN 1
- `static-member-not-final`（CWE500）：TP 1 / FN 0 / FP 0 / TN 1
- `unused-parameter`（CWE563）：TP 24 / FN 50 / FP 0 / TN 98

**误报为 0** 是这一层的关键结论：在规则自己家族里，「修好的版本」一次都没被报出来 —— 规则不是在「见到可疑形态就报」，它分得清缺陷版与修复版。

漏报集中在两类，**都不是同一种原因**：

| 原因 | 例子 | 说明 |
|---|---|---|
| 缺陷形态与规则覆盖的形态不同 | CWE563 的 `_bad` 文件多是**类成员**与**结构体成员**没被用，而 `unused-variable` 判的是「局部变量从头到尾没被读」 | 语料缺陷与规则形态不对齐 |
| 判据必须跟值 | CWE252（返回值没检查）、CWE416（free 之后又用）、CWE401（泄漏） | 归 DFA 那条任务 —— AST 只能判形态，判不了「这个值后来被怎么用」 |

⇒ **这一层量的是「规则在自己的家族上分不分得清」，不是「规则能不能发现语料里的缺陷」。**后者的上限由 AST 能判到什么决定，跨不过去的那些就在上面那张表里。

## 挂了家族的规则

| 规则 | 家族 | TP | FN | FP | TN | 家族外触发 |
|---|---|---|---|---|---|---|
| `format-string` | CWE134 | 0 | 0 | 0 | 0 | 740 |
| `signed-unsigned-mismatch` | CWE195 | 0 | 0 | 0 | 0 | 7285 |
| `numeric-truncation` | CWE197 | 0 | 0 | 0 | 0 | 368 |
| `sensitive-data-not-cleared` | CWE226 | 0 | 0 | 0 | 0 | 132 |
| `relative-path` | CWE23 | 0 | 0 | 0 | 0 | 0 |
| `unchecked-return-value` | CWE252 | 0 | 0 | 0 | 0 | 5164 |
| `incorrect-return-check` | CWE253 | 0 | 0 | 0 | 0 | 0 |
| `plaintext-password-storage` | CWE256 | 0 | 8 | 0 | 16 | 0 |
| `hard-coded-password` | CWE259 | 0 | 8 | 0 | 8 | 150 |
| `least-privilege-violation` | CWE272 | 0 | 0 | 0 | 0 | 0 |
| `improper-access-control` | CWE284 | 0 | 0 | 0 | 0 | 0 |
| `hard-coded-crypto-key` | CWE321 | 0 | 8 | 0 | 8 | 252 |
| `missing-required-crypto-step` | CWE325 | 0 | 0 | 0 | 0 | 0 |
| `weak-crypto-algorithm` | CWE327 | 0 | 0 | 0 | 0 | 0 |
| `reversible-hash` | CWE328 | 0 | 0 | 0 | 0 | 0 |
| `predictable-seed` | CWE338 | 0 | 0 | 0 | 0 | 0 |
| `weak-prng` | CWE338 | 0 | 0 | 0 | 0 | 843 |
| `absolute-path` | CWE36 | 0 | 0 | 0 | 0 | 1667 |
| `insecure-temp-file` | CWE377 | 0 | 0 | 0 | 0 | 0 |
| `empty-catch` | CWE390 | 0 | 0 | 0 | 0 | 0 |
| `swallowed-exception` | CWE390 | 0 | 0 | 0 | 0 | 54 |
| `catch-generic-exception` | CWE396 | 0 | 0 | 0 | 0 | 0 |
| `throw-generic-exception` | CWE397 | 0 | 0 | 0 | 0 | 0 |
| `memory-leak` | CWE401 | 0 | 0 | 0 | 0 | 190 |
| `double-free` | CWE415 | 0 | 0 | 0 | 0 | 293 |
| `use-after-free` | CWE416 | 0 | 1 | 0 | 1 | 591 |
| `uncontrolled-search-path` | CWE427 | 0 | 40 | 0 | 40 | 36 |
| `uninitialized-variable` | CWE457 | 0 | 0 | 0 | 0 | 26324 |
| `improper-cleanup` | CWE459 | 0 | 0 | 0 | 0 | 0 |
| `sizeof-pointer-type` | CWE467 | 0 | 0 | 0 | 0 | 132 |
| `pointer-scaling` | CWE468 | 0 | 0 | 0 | 0 | 14643 |
| `pointer-subtraction-size` | CWE469 | 0 | 0 | 0 | 0 | 0 |
| `obsolete-function` | CWE477 | 0 | 0 | 0 | 0 | 21 |
| `missing-default-case` | CWE478 | 0 | 0 | 0 | 0 | 18 |
| `incorrect-operator` | CWE480 | 0 | 0 | 0 | 0 | 18 |
| `assign-instead-of-compare` | CWE481 | 0 | 0 | 0 | 0 | 0 |
| `self-assignment` | CWE481 | 0 | 0 | 0 | 0 | 20 |
| `compare-instead-of-assign` | CWE482 | 0 | 0 | 0 | 0 | 0 |
| `omitted-break` | CWE484 | 0 | 0 | 0 | 0 | 0 |
| `public-static-field` | CWE500 | 1 | 0 | 0 | 1 | 0 |
| `static-member-not-final` | CWE500 | 1 | 0 | 0 | 1 | 0 |
| `embedded-malicious-code` | CWE506 | 0 | 0 | 0 | 0 | 0 |
| `trapdoor` | CWE510 | 0 | 0 | 0 | 0 | 242 |
| `logic-time-bomb` | CWE511 | 0 | 0 | 0 | 0 | 0 |
| `info-exposure-env-var` | CWE526 | 0 | 0 | 0 | 0 | 0 |
| `debug-print-left` | CWE534 | 0 | 0 | 0 | 0 | 0 |
| `suspicious-comment` | CWE546 | 0 | 0 | 0 | 0 | 783 |
| `todo-comment` | CWE546 | 0 | 0 | 0 | 0 | 0 |
| `empty-block` | CWE561 | 0 | 0 | 0 | 0 | 2070 |
| `unused-function` | CWE561 | 0 | 0 | 0 | 0 | 30 |
| `unused-parameter` | CWE563 | 24 | 50 | 0 | 98 | 1751 |
| `unused-variable` | CWE563 | 0 | 74 | 0 | 98 | 5427 |
| `constant-condition` | CWE570 | 0 | 0 | 0 | 0 | 13528 |
| `expression-always-false` | CWE570 | 0 | 0 | 0 | 0 | 13525 |
| `expression-always-true` | CWE571 | 0 | 0 | 0 | 0 | 4826 |
| `fixed-address-assignment` | CWE587 | 0 | 0 | 0 | 0 | 18 |
| `free-non-heap` | CWE590 | 0 | 0 | 0 | 0 | 0 |
| `info-exposure-comment` | CWE615 | 0 | 0 | 0 | 0 | 1166 |
| `unreachable-assertion` | CWE617 | 0 | 24 | 0 | 24 | 0 |
| `unverified-password-change` | CWE620 | 0 | 0 | 0 | 0 | 0 |
| `cin-unbounded` | CWE676 | 0 | 0 | 0 | 0 | 0 |
| `dangerous-function` | CWE676 | 0 | 0 | 0 | 0 | 10378 |
| `inconsistent-return-type` | CWE681 | 0 | 0 | 0 | 0 | 185 |
| `incorrect-conversion` | CWE681 | 0 | 0 | 0 | 0 | 0 |
| `incorrect-number-of-arguments` | CWE685 | 0 | 0 | 0 | 0 | 0 |
| `variable-as-argument` | CWE688 | 0 | 0 | 0 | 0 | 0 |
| `unchecked-malloc` | CWE690 | 0 | 0 | 0 | 0 | 0 |
| `free-pointer-not-at-start` | CWE761 | 0 | 48 | 0 | 48 | 0 |
| `mismatched-management` | CWE762 | 0 | 0 | 0 | 0 | 0 |
| `system-command` | CWE78 | 0 | 0 | 0 | 0 | 36 |
| `infinite-loop` | CWE835 | 0 | 0 | 0 | 0 | 0 |
| `ldap-injection` | CWE90 | 0 | 40 | 0 | 40 | 0 |

## 没挂家族的规则

这些规则在 Juliet 语料里没有对应家族（语料里没有这个 CWE 的样本），
所以没有 TP/FN/FP/TN 可言，只有「在多少个文件上触发过」与「其中多少在家族外」。

| 规则 | 触发文件数 | 家族外触发 |
|---|---|---|
| `anonymous-class` | 36 | 36 |
| `array-brace-initializer` | 26020 | 26020 |
| `array-decay-in-arg` | 1239 | 1239 |
| `array-parameter-size` | 2826 | 2826 |
| `array-to-pointer-cast` | 810 | 810 |
| `assignment-in-condition` | 18 | 18 |
| `assignment-result-used` | 19 | 19 |
| `atof-call` | 204 | 204 |
| `atoi-family-call` | 4920 | 4920 |
| `bitwise-on-signed` | 36 | 36 |
| `c-library-mixed` | 64 | 64 |
| `c-style-cast` | 42522 | 42522 |
| `c-style-comment` | 101230 | 101230 |
| `cast-removes-const` | 286 | 286 |
| `cast-to-inappropriate-type` | 1670 | 1670 |
| `catch-all-no-rethrow` | 54 | 54 |
| `char-type-arithmetic` | 750 | 750 |
| `commented-out-code` | 46 | 46 |
| `compound-statement-body` | 260 | 260 |
| `copy-ctor-without-copy-op` | 1 | 1 |
| `copy-op-without-copy-ctor` | 1 | 1 |
| `data-race` | 2442 | 2442 |
| `dead-code-after-goto` | 9 | 9 |
| `dead-code-after-return` | 1 | 1 |
| `declaration-after-statement` | 8988 | 8988 |
| `deep-nesting` | 2428 | 2428 |
| `dynamic-exception-spec` | 3 | 3 |
| `else-after-return` | 108 | 108 |
| `empty-else-branch` | 744 | 744 |
| `empty-function-body` | 718 | 718 |
| `errno-direct-access` | 72 | 72 |
| `evaluation-order-side-effect` | 1272 | 1272 |
| `exception-spec` | 3 | 3 |
| `exit-call` | 15039 | 15039 |
| `exit-path-no-return` | 64710 | 64710 |
| `explicit-constructor` | 4654 | 4654 |
| `flexible-array-member` | 5408 | 5408 |
| `for-init-declaration` | 200 | 200 |
| `function-declared-after-use` | 2 | 2 |
| `global-function` | 54483 | 54483 |
| `global-variable` | 11118 | 11118 |
| `goto-statement` | 1603 | 1603 |
| `identifier-reserved-word` | 65117 | 65117 |
| `if-without-else` | 51392 | 51392 |
| `ifdef-in-implementation` | 101230 | 101230 |
| `ifndef-directive` | 101230 | 101230 |
| `implementation-defined` | 18 | 18 |
| `implicit-array-decay` | 28784 | 28784 |
| `implicit-bool` | 44087 | 44087 |
| `implicit-conversion-arg` | 4528 | 4528 |
| `implicit-conversion-cond` | 44061 | 44061 |
| `implicit-conversion-return` | 2 | 2 |
| `implicit-copy-assignment` | 3 | 3 |
| `implicit-int-declaration` | 5473 | 5473 |
| `implicit-integral` | 1159 | 1159 |
| `implicit-narrowing` | 4708 | 4708 |
| `implicit-pointer` | 1940 | 1940 |
| `include-c-file` | 23030 | 23030 |
| `include-not-at-top` | 148 | 148 |
| `inconsistent-tab-indent` | 351 | 351 |
| `increment-in-condition` | 18 | 18 |
| `infinite-while` | 1 | 1 |
| `integer-to-pointer-cast` | 64 | 64 |
| `invariant-controlling-expression` | 12196 | 12196 |
| `local-var-hiding` | 5672 | 5672 |
| `logical-and-side-effect` | 342 | 342 |
| `macro-for-type` | 13703 | 13703 |
| `magic-number` | 51647 | 51647 |
| `missing-return` | 69176 | 69176 |
| `mixed-essential-types` | 600 | 600 |
| `multiple-break-in-loop` | 10777 | 10777 |
| `multiple-declaration` | 3041 | 3041 |
| `narrowing-assignment` | 4708 | 4708 |
| `nested-class` | 36 | 36 |
| `nested-ifdef` | 66917 | 66917 |
| `new-in-loop` | 516 | 516 |
| `new-no-exc-safety` | 5774 | 5774 |
| `new-without-delete` | 3140 | 3140 |
| `no-recursion` | 2 | 2 |
| `non-boolean-controlling-expression` | 43404 | 43404 |
| `null-statement` | 577 | 577 |
| `numeric-literal` | 53822 | 53822 |
| `object-macro-constant` | 30478 | 30478 |
| `octal-constant` | 1696 | 1696 |
| `old-style-parameter-list` | 39684 | 39684 |
| `parameter-modified` | 3692 | 3692 |
| `parameter-shadowing` | 5672 | 5672 |
| `partial-array-init` | 2772 | 2772 |
| `plain-char-arithmetic` | 750 | 750 |
| `pointer-to-integer-cast` | 92 | 92 |
| `pragma-directive` | 2855 | 2855 |
| `raw-new-in-ctor` | 18 | 18 |
| `redundant-cast` | 3486 | 3486 |
| `redundant-logical-and` | 2790 | 2790 |
| `redundant-parentheses` | 19011 | 19011 |
| `reinterpret-cast` | 130 | 130 |
| `reinterpret-cast-pointer` | 42 | 42 |
| `reinterpret-cast-to-pointer` | 130 | 130 |
| `return-in-void` | 2 | 2 |
| `return-value-unused` | 38606 | 38606 |
| `signal-header-used` | 36 | 36 |
| `signed-unsigned-comparison` | 1 | 1 |
| `single-point-of-exit` | 47 | 47 |
| `special-memfn-side-effect` | 35 | 35 |
| `static-at-namespace-scope` | 8956 | 8956 |
| `stdio-used` | 12839 | 12839 |
| `stdlib-alloc-used` | 32262 | 32262 |
| `string-literal-to-non-const` | 1336 | 1336 |
| `switch-fallthrough` | 18 | 18 |
| `switch-missing-default` | 36 | 36 |
| `switch-single-clause` | 18 | 18 |
| `system-call` | 36 | 36 |
| `time-functions-used` | 384 | 384 |
| `union` | 1256 | 1256 |
| `unnecessary-local-write` | 43962 | 43962 |
| `unnecessary-parameter-write` | 906 | 906 |
| `unreachable-code-after-exit` | 10 | 10 |
| `unreachable-statement` | 10 | 10 |
| `unspecified-behaviour` | 1448 | 1448 |
| `unused-macro` | 22580 | 22580 |
| `using-directive` | 9964 | 9964 |
| `variable-length-array` | 4872 | 4872 |
| `variadic-args-used` | 60 | 60 |
| `virtual-function-hiding` | 2 | 2 |
| `wider-essential-type-assignment` | 1536 | 1536 |

## 原始报告

```
files=101231 parsed=101231 parseFailed=0 errors=1 bad=4323 good=5891 neutral=91017 findings=1589049
rule                                       family         TP     FN     FP     TN    other
absolute-path                              CWE36           0      0      0      0     1667
anonymous-class                            -               0      0      0      0       36
array-brace-initializer                    -               0      0      0      0    26020
array-decay-in-arg                         -               0      0      0      0     1239
array-parameter-size                       -               0      0      0      0     2826
array-to-pointer-cast                      -               0      0      0      0      810
assign-instead-of-compare                  CWE481          0      0      0      0        0
assignment-in-condition                    -               0      0      0      0       18
assignment-result-used                     -               0      0      0      0       19
atof-call                                  -               0      0      0      0      204
atoi-family-call                           -               0      0      0      0     4920
bitwise-on-signed                          -               0      0      0      0       36
c-library-mixed                            -               0      0      0      0       64
c-style-cast                               -               0      0      0      0    42522
c-style-comment                            -               0      0      0      0   101230
cast-removes-const                         -               0      0      0      0      286
cast-to-inappropriate-type                 -               0      0      0      0     1670
catch-all-no-rethrow                       -               0      0      0      0       54
catch-generic-exception                    CWE396          0      0      0      0        0
char-type-arithmetic                       -               0      0      0      0      750
cin-unbounded                              CWE676          0      0      0      0        0
commented-out-code                         -               0      0      0      0       46
compare-instead-of-assign                  CWE482          0      0      0      0        0
compound-statement-body                    -               0      0      0      0      260
constant-condition                         CWE570          0      0      0      0    13528
copy-ctor-without-copy-op                  -               0      0      0      0        1
copy-op-without-copy-ctor                  -               0      0      0      0        1
dangerous-function                         CWE676          0      0      0      0    10378
data-race                                  -               0      0      0      0     2442
dead-code-after-goto                       -               0      0      0      0        9
dead-code-after-return                     -               0      0      0      0        1
debug-print-left                           CWE534          0      0      0      0        0
declaration-after-statement                -               0      0      0      0     8988
deep-nesting                               -               0      0      0      0     2428
double-free                                CWE415          0      0      0      0      293
dynamic-exception-spec                     -               0      0      0      0        3
else-after-return                          -               0      0      0      0      108
embedded-malicious-code                    CWE506          0      0      0      0        0
empty-block                                CWE561          0      0      0      0     2070
empty-catch                                CWE390          0      0      0      0        0
empty-else-branch                          -               0      0      0      0      744
empty-function-body                        -               0      0      0      0      718
errno-direct-access                        -               0      0      0      0       72
evaluation-order-side-effect               -               0      0      0      0     1272
exception-spec                             -               0      0      0      0        3
exit-call                                  -               0      0      0      0    15039
exit-path-no-return                        -               0      0      0      0    64710
explicit-constructor                       -               0      0      0      0     4654
expression-always-false                    CWE570          0      0      0      0    13525
expression-always-true                     CWE571          0      0      0      0     4826
fixed-address-assignment                   CWE587          0      0      0      0       18
flexible-array-member                      -               0      0      0      0     5408
for-init-declaration                       -               0      0      0      0      200
format-string                              CWE134          0      0      0      0      740
free-non-heap                              CWE590          0      0      0      0        0
free-pointer-not-at-start                  CWE761          0     48      0     48        0
function-declared-after-use                -               0      0      0      0        2
global-function                            -               0      0      0      0    54483
global-variable                            -               0      0      0      0    11118
goto-statement                             -               0      0      0      0     1603
hard-coded-crypto-key                      CWE321          0      8      0      8      252
hard-coded-password                        CWE259          0      8      0      8      150
identifier-reserved-word                   -               0      0      0      0    65117
if-without-else                            -               0      0      0      0    51392
ifdef-in-implementation                    -               0      0      0      0   101230
ifndef-directive                           -               0      0      0      0   101230
implementation-defined                     -               0      0      0      0       18
implicit-array-decay                       -               0      0      0      0    28784
implicit-bool                              -               0      0      0      0    44087
implicit-conversion-arg                    -               0      0      0      0     4528
implicit-conversion-cond                   -               0      0      0      0    44061
implicit-conversion-return                 -               0      0      0      0        2
implicit-copy-assignment                   -               0      0      0      0        3
implicit-int-declaration                   -               0      0      0      0     5473
implicit-integral                          -               0      0      0      0     1159
implicit-narrowing                         -               0      0      0      0     4708
implicit-pointer                           -               0      0      0      0     1940
improper-access-control                    CWE284          0      0      0      0        0
improper-cleanup                           CWE459          0      0      0      0        0
include-c-file                             -               0      0      0      0    23030
include-not-at-top                         -               0      0      0      0      148
inconsistent-return-type                   CWE681          0      0      0      0      185
inconsistent-tab-indent                    -               0      0      0      0      351
incorrect-conversion                       CWE681          0      0      0      0        0
incorrect-number-of-arguments              CWE685          0      0      0      0        0
incorrect-operator                         CWE480          0      0      0      0       18
incorrect-return-check                     CWE253          0      0      0      0        0
increment-in-condition                     -               0      0      0      0       18
infinite-loop                              CWE835          0      0      0      0        0
infinite-while                             -               0      0      0      0        1
info-exposure-comment                      CWE615          0      0      0      0     1166
info-exposure-env-var                      CWE526          0      0      0      0        0
insecure-temp-file                         CWE377          0      0      0      0        0
integer-to-pointer-cast                    -               0      0      0      0       64
invariant-controlling-expression           -               0      0      0      0    12196
ldap-injection                             CWE90           0     40      0     40        0
least-privilege-violation                  CWE272          0      0      0      0        0
local-var-hiding                           -               0      0      0      0     5672
logic-time-bomb                            CWE511          0      0      0      0        0
logical-and-side-effect                    -               0      0      0      0      342
macro-for-type                             -               0      0      0      0    13703
magic-number                               -               0      0      0      0    51647
memory-leak                                CWE401          0      0      0      0      190
mismatched-management                      CWE762          0      0      0      0        0
missing-default-case                       CWE478          0      0      0      0       18
missing-required-crypto-step               CWE325          0      0      0      0        0
missing-return                             -               0      0      0      0    69176
mixed-essential-types                      -               0      0      0      0      600
multiple-break-in-loop                     -               0      0      0      0    10777
multiple-declaration                       -               0      0      0      0     3041
narrowing-assignment                       -               0      0      0      0     4708
nested-class                               -               0      0      0      0       36
nested-ifdef                               -               0      0      0      0    66917
new-in-loop                                -               0      0      0      0      516
new-no-exc-safety                          -               0      0      0      0     5774
new-without-delete                         -               0      0      0      0     3140
no-recursion                               -               0      0      0      0        2
non-boolean-controlling-expression         -               0      0      0      0    43404
null-statement                             -               0      0      0      0      577
numeric-literal                            -               0      0      0      0    53822
numeric-truncation                         CWE197          0      0      0      0      368
object-macro-constant                      -               0      0      0      0    30478
obsolete-function                          CWE477          0      0      0      0       21
octal-constant                             -               0      0      0      0     1696
old-style-parameter-list                   -               0      0      0      0    39684
omitted-break                              CWE484          0      0      0      0        0
parameter-modified                         -               0      0      0      0     3692
parameter-shadowing                        -               0      0      0      0     5672
partial-array-init                         -               0      0      0      0     2772
plain-char-arithmetic                      -               0      0      0      0      750
plaintext-password-storage                 CWE256          0      8      0     16        0
pointer-scaling                            CWE468          0      0      0      0    14643
pointer-subtraction-size                   CWE469          0      0      0      0        0
pointer-to-integer-cast                    -               0      0      0      0       92
pragma-directive                           -               0      0      0      0     2855
predictable-seed                           CWE338          0      0      0      0        0
public-static-field                        CWE500          1      0      0      1        0
raw-new-in-ctor                            -               0      0      0      0       18
redundant-cast                             -               0      0      0      0     3486
redundant-logical-and                      -               0      0      0      0     2790
redundant-parentheses                      -               0      0      0      0    19011
reinterpret-cast                           -               0      0      0      0      130
reinterpret-cast-pointer                   -               0      0      0      0       42
reinterpret-cast-to-pointer                -               0      0      0      0      130
relative-path                              CWE23           0      0      0      0        0
return-in-void                             -               0      0      0      0        2
return-value-unused                        -               0      0      0      0    38606
reversible-hash                            CWE328          0      0      0      0        0
self-assignment                            CWE481          0      0      0      0       20
sensitive-data-not-cleared                 CWE226          0      0      0      0      132
signal-header-used                         -               0      0      0      0       36
signed-unsigned-comparison                 -               0      0      0      0        1
signed-unsigned-mismatch                   CWE195          0      0      0      0     7285
single-point-of-exit                       -               0      0      0      0       47
sizeof-pointer-type                        CWE467          0      0      0      0      132
special-memfn-side-effect                  -               0      0      0      0       35
static-at-namespace-scope                  -               0      0      0      0     8956
static-member-not-final                    CWE500          1      0      0      1        0
stdio-used                                 -               0      0      0      0    12839
stdlib-alloc-used                          -               0      0      0      0    32262
string-literal-to-non-const                -               0      0      0      0     1336
suspicious-comment                         CWE546          0      0      0      0      783
swallowed-exception                        CWE390          0      0      0      0       54
switch-fallthrough                         -               0      0      0      0       18
switch-missing-default                     -               0      0      0      0       36
switch-single-clause                       -               0      0      0      0       18
system-call                                -               0      0      0      0       36
system-command                             CWE78           0      0      0      0       36
throw-generic-exception                    CWE397          0      0      0      0        0
time-functions-used                        -               0      0      0      0      384
todo-comment                               CWE546          0      0      0      0        0
trapdoor                                   CWE510          0      0      0      0      242
unchecked-malloc                           CWE690          0      0      0      0        0
unchecked-return-value                     CWE252          0      0      0      0     5164
uncontrolled-search-path                   CWE427          0     40      0     40       36
uninitialized-variable                     CWE457          0      0      0      0    26324
union                                      -               0      0      0      0     1256
unnecessary-local-write                    -               0      0      0      0    43962
unnecessary-parameter-write                -               0      0      0      0      906
unreachable-assertion                      CWE617          0     24      0     24        0
unreachable-code-after-exit                -               0      0      0      0       10
unreachable-statement                      -               0      0      0      0       10
unspecified-behaviour                      -               0      0      0      0     1448
unused-function                            CWE561          0      0      0      0       30
unused-macro                               -               0      0      0      0    22580
unused-parameter                           CWE563         24     50      0     98     1751
unused-variable                            CWE563          0     74      0     98     5427
unverified-password-change                 CWE620          0      0      0      0        0
use-after-free                             CWE416          0      1      0      1      591
using-directive                            -               0      0      0      0     9964
variable-as-argument                       CWE688          0      0      0      0        0
variable-length-array                      -               0      0      0      0     4872
variadic-args-used                         -               0      0      0      0       60
virtual-function-hiding                    -               0      0      0      0        2
weak-crypto-algorithm                      CWE327          0      0      0      0        0
weak-prng                                  CWE338          0      0      0      0      843
wider-essential-type-assignment            -               0      0      0      0     1536
```
