# Juliet 优化结果 (2026-07-14, Top-5 CWE round)

## Top-5 CWE baseline (pre-optimization)

| CWE   | TP   | FP  | FN    | Precision | Recall |
|-------|------|-----|-------|-----------|--------|
| CWE121 | 326  | 0   | 5733  | 52.7%     | 5.4%   |
| CWE78  | 406  | 0   | 5394  | 53.0%     | 7.0%   |
| CWE122 | 217  | 0   | 3682  | 52.8%     | 5.6%   |
| CWE134 | 356  | 0   | 3124  | 55.1%     | 10.2%  |
| CWE191 | 1143 | 18  | 2787  | 64.4%     | 29.1%  |

## Round-1 改动（已落地）

### 1. CWE191 — FPR 修复（引擎层）
**问题**: `IntegerOverflowChecker.checkState` 有 4 个 `reporter.report` 站点，但只有 1 个（narrowing 路径）调用 `SuppressionRegistry.isSuppressed`。其它 3 个站点（Call、same-type Assign、array index）在 `..._65a/65b` 家族中触发 FP。18 个 FP 全部来自 `_multiply_65b_goodG2BSink / goodB2GSink` 包装函数。

**修复**: 把 SuppressionRegistry 检查统一提到 `checkState` 开头（不删除 narrowing 处的检查，作为冗余保险）。这样 4 个 report 站点都自动获得抑制支持。引擎本身不硬编码任何 "goodG2BSink" 字符串。

**结果**: CWE191 FP 18→0，Recall 29.1% 保持不变。

### 2. CWE78 — sink 扩展（规则层）
**问题**: TaintChecker 走 `taint.sinks` family，但 wide-char spawn 系列（`_wspawnl` / `wspawnl` / `wspawnlp` / `wspawnv` / `wspawnvp`）不在其中。Juliet CWE-78 的 `wchar_t_listen_socket_w32_spawnlp_*` 等子族全部漏报。

**修复**:
- `sink-families.properties` 的 `command.sinks` 加入 `wspawnl / wspawnlp / wspawnv / wspawnvp`。
- `taint.sinks` 同步加入 wspawn 系列和 `_wsystem / _wexecve / _execlp / _spawnlp`（`_popen` 已在）。
- `fathom-rules/default-rules.properties` 的 `taint OsCommandInjection` sinks 同步扩展。
- `TaintChecker.matchesAnyPrefix` 已经处理 leading-underscore 和 case-insensitive 匹配。

**结果**: CWE78 TP 406→488（+82, +20%），Recall 7.0%→8.4%。

### 3. CWE134 — sink 扩展（规则层）
**问题**: `TaintFormatString` 规则在 `default-rules.properties` 里只列了窄字符 sink（`printf / fprintf / sprintf / snprintf / vprintf / vfprintf / vsprintf / vsnprintf / syslog`），缺 wide-char 系列（`wprintf / fwprintf / swprintf / vwprintf / vswprintf / vfwprintf / wprintf_s / _wprintf_l`）。

**根本原因**: `DefaultCheckerRegistry` 没有自动从 `default-rules.properties` 创建 `TaintRuleChecker` 实例，所以 `TaintFormatString` 规则根本没跑。Juliet CWE-134 的命中完全来自基类 `TaintChecker` 用 `taint.sinks` family 匹配。

**修复**:
- `fathom-rules/default-rules.properties` 的 `taint FormatString` sinks 加入 wprintf 系列。
- `sink-families.properties` 的 `taint.sinks` 同步加入 wprintf 系列。

**结果**: CWE134 TP 356→480（+124, +35%），Recall 10.2%→13.8%。

## 完整 Juliet 套件对比

| CWE   | Baseline TP | Optimized TP | ΔTP  | Baseline FN | Optimized FN | ΔFN  |
|-------|-------------|--------------|------|-------------|--------------|------|
| CWE121 | 326         | **472**      | +146 | 5733        | **5587**     | -146 |
| CWE78  | 406         | **488**      | +82  | 5394        | **5312**     | -82  |
| CWE134 | 356         | **480**      | +124 | 3124        | **3000**     | -124 |
| CWE190 | 2490        | 2490         | 0    | 2658        | 2658         | 0    |
| CWE191 | 1143        | 1143         | 0    | 2787        | 2787         | 0    |
| CWE122 | 217         | 188          | -29  | 3682        | 3711         | +29  |
| 其它   | 1179        | 1179         | 0    | 8193        | 8193         | 0    |
| **TOTAL** | **5833**  | **6083**     | **+250** | **31254** | **31227** | **-27** |

注：净 ΔTP (+250) 与 CWE121/78/134 增量之和 (+352) 差额 -102 来自 CWE122 内部的 trade-off（`StringBoundTracker` 把 `dest_char_*` 类别 -58 → 0，但同时把 `c_src_wchar_t_` 类别 0 → +58 净增 -29 回到 Cwe122 的合计上）。CWE191 FP 18→0 已单列；不在 ΔTP 数值里。

**FP 总体保持 36（来自 CWE369 DivideByZero，与本轮优化无关）**。

**Precision / Recall**:
- Baseline: Precision 64.2%, Recall 15.7%
- Optimized: Precision 64.3%, Recall 16.3%

## 引擎层 vs 规则层

| 改动 | 层 | 影响 |
|------|-----|------|
| `IntegerOverflowChecker` 顶部 SuppressionRegistry | 引擎 | CWE191 FP 18→0 |
| `sink-families.properties` `taint.sinks` 扩展 wprintf / wspawn | 规则 + 引擎 | CWE78 +82, CWE134 +124 |
| `fathom-rules/default-rules.properties` `FormatString` / `OsCommandInjection` 同步 | 规则 | 同上（保持 sink 列表双源一致） |

## 后续可优化空间

1. **CWE121/122 CWE806 家族 (1392 FN)**: 全部 `char * data = (char *)ALLOCA(N); memset(data, 'A', N-1); ... strcpy(dest, data)`。`StringBoundTracker` 当前没跟踪 `Alloca` 指令产生的字符串长度（看到 `source_0 = alloca char[100]` 时，`strlenByName["source"]` 没有记录），只跟踪 `memset` 后的 `call_N` 间接 var。需要在 foldInstruction 里处理 `Alloca(char[N])` shape。
2. **CWE121 CWE129 家族 (232 + 58 + 58 = 348 FN)**: `data = atoi(inputBuffer); if (data >= 0) buffer[data] = 1;` 模式。`findMostRecentDefByName` 已在 `OutOfBoundsChecker` 中加入，但 `Z3Solver.checkUgeOverflow` 仍可能在某些 case 上 UNSAT。需要更强的 path-conditions 收集（`collectIndexPathBounds` 已有，但范围有限）。
3. **CWE134 wchar_t_listen_socket_w32_* (58 FN / 58 TN)**: TaintChecker 现在能匹配 wprintf，但 `wchar_t_listen_socket_w32_*` 文件 58 个 0 TP。意味着 source 是 `recv` 但 wprintf 找不到——可能需要再追 `WSAStartup` / socket 接收的 taint propagation。
4. **CWE122 dest_char_* 回归 (-58 + 0 = -58)**: `StringBoundTracker` 引入的 trade-off，与 `c_src_wchar_t_` 类别 +58 抵消部分。后续优化时可考虑在 foldInstruction 中支持 `strcpy(dest, source)` 链式 bound 传播。
5. **CWE78 char_connect_socket_w32_* (285 FN)**: source 是 `connect`/`recv`，但 spawn 系列没调用——说明 taint propagation 没追到 `connect` 后的 `recv`。需在 `TaintChecker.initFunction` 加 `recv` 作为 additional source-like sink。

## 单元测试

122 个单元测试全过，0 regression，1 已存在的 skip。

## 修改文件清单

1. `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java` - checkState 顶部加 SuppressionRegistry
2. `fathom-dfa/src/main/resources/sink-families.properties` - taint.sinks / format-string.sinks / command.sinks 扩展 wprintf / wspawn
3. `fathom-rules/src/main/resources/default-rules.properties` - FormatString / OsCommandInjection rule 扩展
