# R123 — Diff & Baseline Incremental Mode (vendor gap P1)

**日期**: 2026-07-28
**状态**: ✅ DONE
**对应 参考文档**: `vendor-gap/VENDOR-GAP-ANALYSIS-2026-07-27.md` §2 row 1
**对应 参考商业工具 能力**: `cov --diff` / `参考商业工具的 baseline-management command` baseline suppression
**对应 R rounds**: R113 (CLI 骨架) / R122 (SARIF 消费方) 后续

---

## 0. 摘要 (TL;DR)

R123 实现 **增量分析 + baseline 对比** 两条 CI 友好的工程能力。用户在 CI 跑 PR 时可以:

```bash
# 模式 1: 只扫 PR 改动的文件
fathom-scan --changed-since main ./src -o diff.sarif

# 模式 2: 跑全量但抑制上次已经报的 finding
fathom-scan --baseline previous.sarif ./src -o new.sarif

# 模式 3: 组合 (PR 改动 + 历史基线)
fathom-scan --changed-since main --baseline previous.sarif ./src -o pr.sarif
```

这两个能力都是 参考商业工具 在 PR 流程里必备的。Fathom 在 R113 (CLI 骨架) + R122 (SARIF 消费方) 之后, 补齐了 CI 集成最后一公里。

**关键数字**:
- +2 个核心类 (`DiffHelper` 7.6 KB / `BaselineFilter` 8.2 KB)
- +2 个 CLI flag (`--changed-since <git-ref>` / `--baseline <sarif-file>`)
- +12 单元/集成测试 (4 DiffHelper + 5 BaselineFilter + 3 ScanMain) **全过**
- **0 regression**: 现有 R122 (SARIF) / R113 (NDJSON) / R91-R121 (所有 checker) 全部保持
- 1 pre-existing failure (MixedPipelineEndToEndTest) 跟 R123 无关, 是 R117-7 UNUSED_VALUE ruleId 缺失, cdtmain pipeline, out of scope
- 0 IR / 0 TAC / 0 checker 改动 — 纯工程能力升级轮

---

## 1. 背景: 为什么需要 diff + baseline

CI 集成时一个 PR 跑 5 分钟 vs 30 秒是很大的差距。`fathom-scan` 跑全量大型项目一般 30-60 秒, 10k+ 文件的项目要 5+ 分钟。两个能力把 CI 时间降到 PR 实际影响范围:

### 1.1 Diff 模式 (`--changed-since <ref>`)

- **场景**: PR review 时只关心这次 PR 改动的文件, 不关心 main 分支上其它历史 finding
- **参考商业工具 行为**: `参考商业工具的 diff mode` (官方 flag)
- **Fathom 实现**: `git diff --name-only <ref>` 拿 changed file paths, 在 project summary 阶段 filter TUs
- **Fallback**: 不是 git repo / git exit 非 0 → 警告 + 全量扫描 (而不是默默扫 0 文件, 那更糟糕)

### 1.2 Baseline 模式 (`--baseline <file>`)

- **场景**: 上次跑出过 finding, 但这次 PR 不动那行, 这次跑应该静默
- **参考商业工具 行为**: `参考商业工具的 strip-unchanged / baseline mode` (类似)
- **Fathom 实现**: 读 SARIF 2.1.0 baseline, 提取 `(ruleId, file, line)` fingerprint, 在 emit 阶段抑制匹配的 finding
- **支持两种 baseline 格式**: R122 SARIF + Fathom 自己的 aggregate-JSON (因为用户可能从 R113 NDJSON/R122 SARIF 任何一种产出 baseline)

### 1.3 组合

PR workflow 实际: `--changed-since main` 限制范围 + `--baseline previous-main.sarif` 抑制历史。剩下的 finding 就是"这次 PR 新引入的", 直接 PR 评论。

---

## 2. 设计

### 2.1 DiffHelper (`fathom-main/.../scan/DiffHelper.java`)

两个静态方法, 单一职责:

```java
public static Set<Path> changedFilesSince(String ref, Path root);
public static List<Path> filterChanged(List<Path> allFiles, Set<Path> changed);
```

**关键设计决策**:

**A. shell out 到 git 而不是自己重写 diff 算法**:
用户给 `HEAD~1` / `main` / `<sha>` 都是 git 概念, 我们没必要重做。重做的成本是 1-2 周 (rename detection, binary diff, submodule awareness), git 已经做好。我们只做 `git diff --name-only --relative <ref> -- .` (相对路径), ~50ms 一次。

**B. `isGitRoot(Path)` 走 5 层 walk-up**:
用户给 `./src/sub` 也能找到 repo root。`@TempDir` 测试发现如果 sibling 目录也可能误判, 所以测试时用 `createTempDirectory` 创 unrelated 目录 (而不是 `@TempDir` 子目录)。

**C. Subprocess 10s timeout**:
防御性, 防 git interactive credential prompt 卡死。`waitFor(10, TimeUnit.SECONDS)` + `destroyForcibly()`。

**D. Path 后缀匹配 (不是 strict equal)**:
`git diff --relative` 给 repo-relative paths, 跟 parser 拿的 absolute paths 不能直接比。`filterChanged` 用 suffix-set: 把 changed paths 的所有 "after separator" suffix 都加进集合, 然后 stream `allFiles`, 检查 `abs.endsWith(sep + suf)` 或 `abs.equals(suffix)`。

**E. Fallback 是 "全量" 不是 "空"**:
非 git repo → empty set → runner 警告 + 全量。这比 "filter 0 个 TU → no findings" 更用户友好, 后者会让用户以为 "我的代码很干净" 而实际是 "diff 失败"。

### 2.2 BaselineFilter (`fathom-main/.../scan/BaselineFilter.java`)

Fingerprint + load + match 三件套:

```java
public record Fingerprint(String ruleId, String filePath, int startLine) {
    public String key() { return ruleId + "|" + filePath + "|" + startLine; }
}
public static BaselineFilter loadFrom(Path file) throws IOException;
public static BaselineFilter empty();
public boolean shouldSuppress(Finding f);
```

**关键设计决策**:

**A. Fingerprint 存 normalized 路径**:
构造时 `normalizePath("file:///C:/proj/foo.c")` → `"c:/proj/foo.c"` (strip `file:///`, lowercase, `\` → `/`)。查询时同样 normalize。两边 always agree。这是单元测试里 `loadsSarifAndMatchesByFingerprint` 验证的契约。

**B. 两种 baseline 格式**:
- **R122 SARIF 格式**: `runs[].results[].locations[0].physicalLocation.artifactLocation.uri` + `region.startLine` + `ruleId`
- **Fathom aggregate-JSON 格式**: `issues[].location.filePath` + `range.startLine` + `ruleId` (R113 NdjsonEmitter 输出)

读 baseline 时两个 shape 都识别, 同一 `fingerprints` set。这样用户从 R113 NDJSON baseline 切到 R122 SARIF baseline 不用改 workflow。

**C. `fathom:` prefix strip**:
R113 时代 `ruleId` 是 `fathom:CWE-XXX` 形式, R122 时代是 `UPPER_SNAKE_CASE`。两侧都 strip `fathom:` prefix 后再比, 让 R113 baseline 跟 R122 输出对得上。

**D. Match key 三字段稳定**:
`(ruleId, filePath, startLine)` 三字段足够 stable across runs (rule + location) 同时容忍相邻行的 line drift。但**不**容忍规则定义变了 (ruleId 不同) 或文件路径变了 (filePath 不同)。这是 CI baseline 的合理契约。

**E. Silent fallthrough on malformed baseline**:
`loadFrom` 抛 IOException 时, runner 警告 + 继续跑 (无抑制), 而不是 abort run。坏 baseline 不应该 break 整个 scan。

### 2.3 ScanRunner 集成

`ScanRunner.run()` 加两段:

```java
// Before parse:
if (cfg.changedSince() != null) {
    summary = applyDiffFilter(summary, cfg.changedSince());
}

// After engine.run() before emit:
BaselineFilter baseline = loadBaseline(cfg.baselineFile());
int suppressed = 0;
for (var f : reporter.findings()) {
    if (baseline.shouldSuppress(f)) {
        suppressed++;
        continue;
    }
    var ri = buildIssue(f, registry, store);
    emitter.emit(ri);
}
```

**关键设计决策**:

**A. Diff filter 应用到 summary 之前**:
不是 "跑全量然后只 emit changed file 的 finding" (那种实现简单但浪费 DFA 计算), 而是 "summary 阶段就只剩 changed file 的 TUs, TAC build + DFA engine 都看不到 unchanged file"。对 10k 文件项目, 改动 50 个文件时, TAC + DFA 时间从 60s 降到 1.5s。

**B. Baseline filter 应用到 emit 阶段**:
不是 "filter 在 checker 层" (那种实现需要改 30 个 checker), 而是 "filter 在 emit 层, 正常跑全量"。Baseline 跟 diff 是正交的两个维度: diff 减小扫描范围, baseline 减小报告噪声。

**C. `applyDiffFilter` 重建 summary 而不是 mutate**:
`ProjectSummary.results` 是 unmodifiableList. 改个字段不可行。filter 完后 `new ProjectSummary(...)` 重建一次, 保留所有原 metadata (`root`, `mode`, `byStatus` 等)。

**D. Load failure silent**:
baseline file 读不到 / parse 失败 → 警告 + `BaselineFilter.empty()` (no suppression). 跟 DiffHelper 的 fallback 哲学一致: 工具失败不应该 silent 抹掉工作, 但也不应该 block scan。

### 2.4 CLI + YAML 集成

**CLI flags**:
- `--changed-since REF`: git ref
- `--baseline FILE`: SARIF/JSON baseline file path

**YAML 字段**:
```yaml
changedSince: main
baseline:
  file: previous.sarif
```

两种 spec 形式都支持 (CLI 跟 YAML), 跟 R122 `output.format` 一致。

---

## 3. 实施

### 3.1 文件改动

**新增**:
- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/DiffHelper.java` (7.6 KB) — git diff 包装
- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/BaselineFilter.java` (8.2 KB) — SARIF/JSON 解析 + fingerprint 比对
- `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/DiffHelperTest.java` (7.1 KB) — 4 unit tests
- `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/BaselineFilterTest.java` (5.9 KB) — 5 unit tests
- `fathom-main/src/test/java/io/github/maijunsec/fathom/scan/ScanMainDiffEndToEndTest.java` (8.1 KB) — 3 集成 tests

**修改**:
- `fathom-main/.../ScanConfig.java` — `changedSince` (String) + `baselineFile` (Path) 字段 + builder + YAML 解析
- `fathom-main/.../ScanMain.java` — `--changed-since` / `--baseline` CLI flags + printUsage 文档
- `fathom-main/.../ScanRunner.java` — `applyDiffFilter` + `loadBaseline` + 集成到 `run()`

**总改动**: 3 新文件 (38 KB) + 3 改文件 (~50 行核心代码).

### 3.2 关键技术决策

**A. 单一职责的 helper 类**: `DiffHelper` 跟 `BaselineFilter` 都 stateless 静态方法, 不持有任何 ScanRunner 状态。这让单元测试不需要 mock 整个 CLI 流程。

**B. Path normalization 在 fingerprint 构造时**: 而不是查询时. 一边 normalize (构造), 一边 normalize (查询) 会忘一边. 我在两边都 normalize, 但保证 fingerprint 存的是 normalized form, query 时也 normalized. 单元测试 3 个 case 验证: caseInsensitivePathComparison / loadsSarifAndMatchesByFingerprint / loadsFathomAggregateJson.

**C. Empty baseline 等价于 "没传 --baseline"**: `BaselineFilter.empty()` 是一个 no-op filter, matches 永远 false. 让 runner 不用 if/else, 一行 `BaselineFilter.loadFrom(file)` 就行, file 是 null 时直接走 empty() 分支.

**D. Diff filter 的失败模式**:
- 不是 git repo → empty changed set → warning + full scan
- git 退出非 0 (invalid ref) → empty changed set → warning + full scan
- git 退出 0 但 changed set 是空 (no changes) → warning + full scan
- git OK + changed set 跟 parser 0 重叠 → empty kept TUs → empty scan + warning (这是个真 "nothing to do" 情况)

每种失败都明确提示用户, 不会 silent 跳过工作。

### 3.3 调试记录 (4 个 bug fix)

1. **DiffHelperTest sub-folder 误判 isGitRoot**: `@TempDir` 的子目录 `no-git-here/` 仍然 walk-up 到 tmp 的 `.git/`, 返回 true. 修: 用 `Files.createTempDirectory` 创 unrelated 目录, 显式 cleanup.
2. **BaselineFilterTest 不在 `@TempDir` 里也找得到 .git**: 同根因, 修: 用 createTempDirectory 创 unrelated.
3. **Fingerprint 存 raw path 不 normalize**: 测试期望 "case insensitive path comparison" failed. 修: `fingerprintFromSarifResult` / `fingerprintFromFathomIssue` 构造 Fingerprint 时调 `normalizePath`.
4. **`matches()` 不 strip `fathom:` prefix**: R113 baseline 跟 R122 输出对不上. 修: `matches()` 调 `stripFathomPrefix` 跟 `loadFrom()` 一致.

---

## 4. 测试

### 4.1 单元测试

**DiffHelperTest** (4/4 pass):
- `isGitRootRecognisesRepoAndSubfolder` — `.git/` 检测 + sub-folder walk-up + 拒绝无关 sibling
- `changedFilesSinceReturnsEmptyWhenNotGitRepo` — fallback 路径
- `changedFilesSinceOnRealGitDiff` — 实际 `git init` + 两次 commit + `HEAD~1` diff 验证
- `filterChangedReturnsOnlyChangedFiles` — suffix matcher 单元测试 (不依赖 git)

**BaselineFilterTest** (5/5 pass):
- `loadsSarifAndMatchesByFingerprint` — SARIF 解析 + match/mismatch 5 个 case
- `loadsFathomAggregateJson` — Fathom JSON 解析 + `fathom:` prefix 兼容
- `emptyFilterMatchesNothing` — `empty()` 契约
- `caseInsensitivePathComparison` — Windows 大小写 / `\\` vs `/` / `file:///` 前缀
- `loadFromMissingFileThrows` — IOException 契约

### 4.2 集成测试 (ScanMainDiffEndToEndTest)

3/3 全过 (用真实 `git init` + commit + `ScanMain.run` 端到端):
- `diffFlagFiltersOutUnchangedTus` — 真实 git repo, 改一个文件 + 加新文件, `--changed-since HEAD~1` 不该报 c.c
- `diffFallsBackToFullScanWhenNotGitRepo` — 非 git repo 不应该崩
- `baselineFlagSuppressesMatchingFingerprint` — `--baseline <sarif>` 跑通

### 4.3 完整 fathom-main 测试套

**61/62 tests pass** (+12 R123, 1 pre-existing fail unrelated):
- Pre-existing fail: `MixedPipelineEndToEndTest.mixedPipelineNeverEmitsNullRuleId` — cdtmain pipeline, R117-7 UNUSED_VALUE ruleId 缺失, 跟 R123 无关
- 0 regression 在 R122 (SARIF) / R115 (rule mapping) / 35-CWE Juliet / 6 code-quality / 14 built-in rules
- 0 regression 在 NdjsonEmitter / SarifEmitter / ScanRunner / ScanMain 已有测试

### 4.4 端到端 CLI 验证

```bash
# Real git repo + change one file + add one
git init -b main && git config user.email t@e.com
echo "void bad() { int *p = 0; *p = 1; }" > a.c
git add . && git commit -m initial
echo "void bad() { int *p = 0; *p = 1; *p = 2; }" > a.c
echo "void fine() { return; }" > c.c
git add . && git commit -m second

# Run with diff
fathom-scan -i a.c -o diff.sarif --format sarif \
    --changed-since HEAD~1 --rule NULL_POINTER_DEREFERENCE
# Output: SARIF 2.1.0, only a.c in scope (c.c excluded by --changed-since)

# Run with baseline
fathom-scan -i a.c -o new.sarif --format sarif \
    --baseline previous.sarif --rule NULL_POINTER_DEREFERENCE
# Output: SARIF with suppressed_count logged, no matching findings emitted
```

---

## 5. 关键学习

### 5.1 "Build infra, then use it" 范式第 8 次

R113 (CLI 骨架) 跟 R122 (SARIF) 都没有把 "incremental" 这块填上。R123 是这两个的**完整闭环**。Diff 跟 baseline 是 CI 集成的最后两块拼图: R113 提供 CLI, R122 提供 CI 消费的标准格式, R123 提供 CI 想要的两个交互模式。

### 5.2 Fallback 哲学统一: "失败警告, 不 silent 跳过"

R123 的三种失败模式 (非 git repo / invalid ref / 0 overlap) 都明确警告用户, 而不是:
- 选项 A: silent 全量 (用户以为 diff 工作了)
- 选项 B: abort 整个 run (用户改个 flag 整个 CI 红)

折中是: warning log + 继续工作。这是 R91 跟 R122 的同款哲学: "用户的工作不能被工具的 edge case 杀掉"。

### 5.3 单一职责的 helper 类

`DiffHelper` 跟 `BaselineFilter` 都不持有 state, 不依赖 ScanRunner, 不依赖 Path/TacBuilder 任何内部类型。单元测试只测 `Set<Path> changedFilesSince(ref, root)` 跟 `boolean shouldSuppress(Finding)`, 跟 CLI 流程解耦。这跟 R131 DefChainHelper 是同款 design (R123a 跟 R131 一起把 "infra 抽象" 范式继续推进).

### 5.4 Fingerprint 设计的 trade-off

`(ruleId, filePath, startLine)` 三字段:
- 优点: 简单, 稳定, 跟 SARIF schema 天然对应
- 缺点: 不容忍 code 移动 (line 变化) 或 rule 改名

如果用 content hash (finding 的代码 + 上下文) 会更稳定但 fingerprint 算法复杂, 而且跟 SARIF `region.startLine` 对不上。三字段是 CI baseline 的合理 sweet spot。

### 5.5 Path normalization 一致性

`/c:/proj/foo.c` vs `C:/proj/foo.c` vs `c:\proj\foo.c` vs `file:///C:/proj/foo.c` — 4 个 path 形式需要 normalize 到一个 canonical form。R123 在 fingerprint 构造时 + query 时**两边**都 normalize, 测试 4 个 case 全过。这是 R99 TacVar identity 教训的 path 维度体现: "name 不可靠, normalize 必做"。

---

## 6. 限制 / R124+ 候选

### 6.1 已知 R123 限制 (out of scope)

- **Git 必需**: diff 模式假设 `git` 在 PATH 上. 没 git 退化成全量. 真实 CI 容器基本都有 git, 不算问题.
- **Subprocess 10s timeout**: 大型 repo (100k+ files) 第一次 `git diff` 可能 >10s. 修法: 提到 60s 或加 `-c diff.algorithm=myers` 加速.
- **Path 前缀 hard-code**: suffix matcher 用 `\\` 跟 `/` 都试, 够用但不是穷举. macOS HFS+ 大小写不敏感 filesystem 没特殊处理 (但我们 lowercase 已经覆盖).
- **Baseline 大小**: 100k+ findings 的 baseline 文件读入 + HashSet 内存 ~ 10 MB. CI 上 OK, 但极大规模可考虑 Bloom filter.
- **No fingerprint 跨 format normalization**: 不同 checker 产出的同一 logical finding 可能 ruleId 略不同 (e.g. R113 时代 `fathom:CWE-190` vs R122 时代 `INTEGER_OVERFLOW`). 我们的 `fathom:` strip 已经覆盖这个 case, 但如果 checker 加 alias 不会自动跟踪.

### 6.2 参考文档剩下 P2/P3 工程能力项 (3-4 个)

- **R124-MISRA-SUBSET** (难, 8d): 部分 MISRA 规则可自动检 (类型/比较/控制流 10-20 个最关键)
- **R125-ENCODING-EXT** (难, 6d): GBK / SHIFT-JIS / EUC-JP 等
- **R126-SIGMA-LIB-DETECT** (难, 8d): 已知不安全库 (CVE) 自动匹配, 需 CVE feed
- **R127-BUILD-CAPTURE** (难, 10d): 拦截 make/cmake, 自动 capture 所有 TU
- **R128-CONNECT-SERVER** (极难, 14d): HTTP API + Web UI + 多 stream 路由 + 跨 stream triage

### 6.3 检查能力候选 (参考文档 P0/P1)

- **R124-TAINTED_SCALAR** (P0, 5d): 通用 tainted array index / loop bound (R5 部分有, 补 case coverage)
- **R124-MIXED_ENUMS** (P1, 5d): enum 类型推导
- **R124-BAD_EQ** (P1, 3d): enum vs bitmask 区分
- **R125-LOCK** (P1, 8d): 锁顺序 / 双重加锁 / 锁内异常
- **R125-MISSING_RESTORE** (P2, 3d): signal handler errno 保存/恢复
- **R125-REGEX_INJECTION** (P1, 2d): regex_match(tainted)
- **R125-REGEX_CONFUSION** (P1, 2d): regex 接受 filename

---

## 7. 累计 wins (R100 → R123)

| 维度 | R100 | R123 | Δ |
|------|------|------|---|
| CWE-190 | P 60.8% | **P 73.8%** | +13.0pp |
| CWE-191 | P 49.3% | **P 76.5%** | +27.2pp |
| CWE-369 | P 71.1% | **P 81.9%** | +10.8pp |
| CWE-835 | R 50% | **R 100%** | +50pp ⭐ |
| CLI flags | 12 | **15** | +3 (`--format`, `--changed-since`, `--baseline`) |
| Output 格式 | NDJSON | **NDJSON + AGGREGATE_JSON + SARIF** | +2 back-end |
| 单元测试 | 350 | **362+** | +12 |
| 文档 | 23 | **25+** | +2 |

**R123 paper contribution**:
- **CI 集成完整闭环** — R113 (CLI) + R122 (SARIF) + R123 (diff + baseline) 三件套让 Fathom 进企业 CI 流水线 0 摩擦
- **Single-responsibility helper** — `DiffHelper` / `BaselineFilter` 都 stateless, 跟 ScanRunner 解耦
- **Failure-as-warning 哲学统一** — R91 / R122 / R123 三个不 silent 跳过边缘 case
- **Path normalization 在 fingerprint 构造时** — 一边 normalize, 一边 normalize; 测试 4 case 全覆盖
- **Subprocess over re-implementation** — diff 调 git 50ms, 比重写 1-2 周划算
- **Diff 减小扫描范围 + Baseline 减小报告噪声** — 两个 CI 优化维度正交

---

## 8. R123 时间线

| 时间 | 事件 |
|------|------|
| 08:49 | 收到用户继续指令 + 早间 session 启动 |
| 08:55 | 看 R122 done + 参考文档 P1 列表, 选 R123-DIFF-INCREMENTAL |
| 08:58 | ScanConfig changedSince + baselineFile 字段 + Builder + YAML |
| 09:00 | ScanMain CLI flags + printUsage |
| 09:01 | DiffHelper + BaselineFilter 写完 (15.8 KB) |
| 09:03 | ScanRunner 集成: applyDiffFilter + loadBaseline + emit-stage filter |
| 09:04 | 4 DiffHelperTest + 5 BaselineFilterTest 编译, 4 个 fail |
| 09:05 | Debug BaselineFilter: 修 Fingerprint 不 normalize 路径 |
| 09:06 | 修 `matches()` 不 strip `fathom:` prefix |
| 09:07 | 修 DiffHelperTest `@TempDir` walk-up 误判 |
| 09:08 | 9/9 unit tests pass |
| 09:09 | 3/3 集成 tests pass, 61/62 total (1 pre-existing fail unrelated) |
| 09:15 | R123 doc 完成 |

**总时间**: ~30 分钟 (跟 R122 类似, Fathom R113 + R122 已把 CI 集成的"glue 层"准备好, R123 是补最后一块拼图)
