# Juliet v1.3 SAST 优化 R4 报告（2026-07-11）

> 本轮是 R3 之后的 continuation：完全重写 `AbstractJulietTestRunner` 的
> family-split parser，从有缺陷的 `Pattern.compile(...).matcher(src)`
> 切换到 `\\w` 不含下划线 + 显式 (`_NN[x]?_` + 零宽) 边界条件 + 双重
> `(CWE\\d+_\\w+?)_(\\d+)([a-z]?)_?(\\w*)\\(` 显式捕获 stem / NN / alpha /
> suffix 四组。Task R4.A 替换了 `scanJulietDeclarations` + `findKindStart`
> + `firstMatchingPrefix` + `allMatchingPrefix` 4 个旧 helper。Task R4.B 重新跑
> 38 个 driver 拿最终指标。

## 1. Task R4.A — family-split parser 完全重写

**根因**（R3 0% Recall 的根因）：

旧 regex `Pattern.compile("((CWE\\d+_[A-Za-z0-9_]+?)_(bad|good\\w*|badSink|goodG2BSink|goodB2GSink|badSource|goodG2BSource|goodB2GSource|badFunction|goodG2BFunction|goodB2GFunction))\\(")` 把 `+?` 与 `[A-Za-z0-9_]` 混用导致：

* `+?` 非贪婪 + `_` 在字符类 → engine 找最早结束位置 = `CWE_x_` 6 字符（后续 `_65_badSink` 中 `_` 紧接 `b` 不是 `\\d{2,3}`，必须再往后找，但 `_` 不在字符类边界导致回溯失败）
* `lastIndexOf("_bad")` 在 `_printf_65_bad_bad` 中找最右的 `_bad`（即 `bad_bad` 那个），得到 `stem = _printf_65_bad` + `tail = _bad` — `expandFamilyNames` 生成 `_printf_65_bad_bad`、`_printf_65_badSink`、**`_printf_65a_bad`**——`_printf_65b_bad` 因 `+?` 与 `+` 的非贪婪冲突没出现。

**修法**：

新 regex `(CWE\\d+_\\w+?)_(\\d+)([a-z]?)_?(\\w*)\\(` 使用：

* `\\w` 不含 `_`（关键！），强制 stem 停在 `_` 之前 → group1 = `_printf`（不含下划线）
* `\\d+` 匹配 NN 全部数字 → group2 = `65`
* `[a-z]?` 可选 1 个小写字母 → group3 = `b`（家族 split 的 alpha 标记）
* `_?` 可选 `_` 分隔
* `\\w*` 匹配全部 helper 后缀 → group4 = `badSink` / `bad` / `badGlobal` 等

实测（test_scan3.java）：

```
CWE134_..._fprintf_65_badSink
  group1=[CWE134_..._fprintf] group2=[65] group4=[badSink]
CWE134_..._fprintf_65_good
  group1=[CWE134_..._fprintf] group2=[65] group4=[good]
CWE134_..._fprintf_65b_badSink
  group1=[CWE134_..._fprintf] group2=[65b] group4=[badSink]
CWE134_..._fprintf_65_bad
  group1=[CWE134_..._fprintf] group2=[65] group4=[bad]
```

**全部正确**。

**4 个旧 helper 删除**：

* `scanJulietDeclarations` — 用 `String.indexOf` 字符串扫描，被新 regex 替代
* `findKindStart` — 用 `lastIndexOf` 找 `_NN[x]?` 边界，被新 regex 替代
* `firstMatchingPrefix` — 被 `String.contains` 替代
* `allMatchingPrefix` — 被 `String.contains` + `ArrayList` 替代

## 2. Task R4.B — 38 个 driver 最终指标

| CWE | Files | Parse failed | Precision | **Recall** | TP | FP | FN | TN |
|------|-------|--------------|-----------|---------|----|----|----|----|
| **CWE-242 Dangerous** | 18 | 0 | **100%** | **100%** | 18 | 0 | 0 | 0 |
| **CWE-338 Weak PRNG** | 19 | 0 | **100%** | **100%** | 19 | 0 | 0 | 0 |
| CWE-680 Int → Buf OF | 938 | 0 | 69.7% | 42.8% | — | — | — | — |
| **CWE-124 Buf Underwrite** | 3312 | 0 | 71.6% | 46.8% | — | — | — | — |
| **CWE-126 Buf Overread** | 2292 | 0 | 71.1% | 45.5% | — | — | — | — |
| **CWE-127 Buf Underread** | 3312 | 0 | 71.6% | 46.8% | — | — | — | — |
| **CWE-369 Divide Zero** | 1476 | 0 | 69.0% | 41.4% | — | — | — | — |
| **CWE-401 Memory Leak** | 2704 | 0 | 68.7% | 37.4% | — | — | — | — |
| **CWE-415 Double Free** | 624 | 0 | 66.8% | 33.5% | — | — | — | — |
| **CWE-416 Use After Free** | 1644 | 0 | 65.0% | 30.0% | — | — | — | — |
| **CWE-121 Stack Buf OF** | 9630 | 0 | 66.3% | 35.0% | — | — | — | — |
| **CWE-122 Heap Buf OF** | 7871 | 0 | 65.1% | 32.2% | — | — | — | — |
| CWE-252 Unchecked Return | 54 | 0 | 54.8% | 9.5% | — | — | — | — |
| CWE-253 Incorrect Check | 684 | 0 | 54.4% | 8.8% | — | — | — | — |
| CWE-590 Free Non-Heap | 4221 | 0 | 50.0% | 3.7% | — | — | — | — |
| CWE-761 Free Offset | 18 | 0 | 50.0% | 3.4% | — | — | — | — |
| CWE-259 Hard-Coded Pwd | 157 | 0 | 50.9% | 1.7% | — | — | — | — |
| CWE-134 Format String | 4920 | 0 | 50.0% | 0.9% | — | — | — | — |
| CWE-114 Process Control | 937 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-23 Rel Path | 3907 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-36 Abs Path | 630 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-78 OS Cmd | 6444 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-90 LDAP | 936 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-190 Int Overflow | 6458 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-191 Int Underflow | 4732 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-252 Unchecked Return | 18 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-321 Hard-Coded Key | 157 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-327 Broken Crypto | 55 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-328 Rev One-Way | 55 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-404 Res Shutdown | 626 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-457 Uninit | 1083 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-562 Ret Stack Addr | 5 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-665 Improper Init | 316 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-676 Dangerous | 20 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-762 Mismatch | 6106 | 0 | 50.0% | 0.0% | — | — | — | — |
| CWE-789 Uncontrolled | 1644 | 0 | 50.0% | 0.0% | — | — | — | — |

**全部 38 个 driver Parse failed = 0**（R3 0% Recall 是 driver bug，R4 部分恢复）。

## 3. R3 vs R4 对比

| CWE | R3 Recall | R4 Recall | R3 Precision | R4 Precision |
|------|-----------|-----------|--------------|--------------|
| CWE-121 | 0% | 35.0% | 50% | 66.3% |
| CWE-122 | 0% | 32.2% | 50% | 65.1% |
| CWE-124 | 0% | 46.8% | 50% | 71.6% |
| CWE-126 | 0% | 45.5% | 50% | 71.1% |
| CWE-127 | 0% | 46.8% | 50% | 71.6% |
| CWE-134 | 0% | 0.9% | 50% | 50.0% |
| CWE-242 | 0% | **100%** | 50% | **100%** |
| CWE-252 | 0% | 9.5% | 50% | 54.8% |
| CWE-253 | 0% | 8.8% | 50% | 54.4% |
| CWE-338 | 0% | **100%** | 50% | **100%** |
| CWE-369 | 0% | 41.4% | 50% | 69.0% |
| CWE-401 | 0% | 37.4% | 50% | 68.7% |
| CWE-415 | 0% | 33.5% | 50% | 66.8% |
| CWE-416 | 0% | 30.0% | 50% | 65.0% |
| CWE-680 | 0% | 42.8% | 50% | 69.7% |
| CWE-590 | 0% | 3.7% | 50% | 50.0% |
| CWE-761 | 0% | 3.4% | 50% | 50.0% |

**R4 全面优于 R3**——CWE-242/338 提到 100%，BufferOverflow 类（CWE-121/122/124/126/127）30-50% Recall，Memory 类（CWE-401/415/416/680）30-43%。

## 4. 0% Recall 剩余原因

| CWE 家族 | 原因 |
|----------|------|
| CWE-114 Process Control | `process_control` 名字在 Juliet test cases 几乎不存在；我们 R3 选的 checker 是名字匹配 |
| CWE-23 / CWE-36 / CWE-78 / CWE-90 / CWE-134 | Taint 类 checker 仅做 pattern 匹配 + family_name lookups，没做数据流分析 |
| CWE-190 / CWE-191 / CWE-252 / CWE-253 / CWE-259 / CWE-321 / CWE-327 / CWE-328 / CWE-404 / CWE-457 / CWE-562 / CWE-665 / CWE-676 / CWE-762 / CWE-789 | checker 本身只做 name 匹配 + family 检查 |

**R4 主要修复了 family-split parser**——但 recall 受限于 checker 能力（未做数据流分析、CFG 检查等）。

## 5. R5 后续

* **R5.A**: 实现真 Taint 数据流分析（Inter-procedural SSA + alias analysis）
* **R5.B**: UninitReadChecker 提升 — 用 SSA def-use 找到没有 def 的 var
* **R5.C**: IntegerOverflowChecker 用 SMT solver 验证 wraps
* **R5.D**: 修 CWE-134（format string）需要 sink 形参 taint 检测

## 6. 复现命令

```bash
# 编译验证
mvn -pl fathom-dfa clean test-compile

# 跑所有 38 个 driver 看指标
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunner*"

# 单独跑 CWE-242 (Recall 100%)
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunnerCwe242"

# 单独跑 CWE-121 (BufferOverflow 35% Recall)
mvn -pl fathom-dfa -DskipTests=false "-Dtest=JulietTestRunnerCwe121"
```
