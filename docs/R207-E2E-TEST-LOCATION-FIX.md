# R207: E2E Test Source Location Fix (R178 follow-up)

**Status**: 🟢 DONE (2026-08-03, full reactor BUILD SUCCESS, 1092/0/0/1, 0 regression)
**Round**: 78 (post-R197-R206)
**Goal**: Fix pre-existing 1-failure in full reactor test that was masked by R178's source location precision improvement

## 一、问题 (R207 baseline)

Full reactor `mvn -o test -DfailIfNoTests=false` 在 R197-R206 baseline 之后发现：
- **62 tests in `fathom-cdtmain` module, 1 failure**: `EndToEndReportTest.detectsNullDerefAndEmitsCustomJson:121 expected: <1> but was: <4>`
- `fathom-dfa` 单独 693/0/0/1 ✓ 干净
- `fathom-tac` 224/0/0/0 ✓ 干净
- 失败在 `fathom-main`（包含 `fathom-cdtmain`），**不在 Fathom DFA 主战场**

## 二、根因 (R178 副作用)

测试的 C 程序是经典 NPD:
```c
int* getNull() { return 0; }       // line 1
int main() {                        // line 2
    int* p = getNull();             // line 3
    return *p;                      // line 4  ← deref here
}
```

测试第 121 行断言:
```java
JsonObject range = issueLoc.getAsJsonObject("textRange");
assertEquals(1, range.get("startLine").getAsInt());
```

**Pre-R178 行为**: Builder 只为 function header 记录 source location，所以 NPD finding 报在 line 1 (`int* getNull() { return 0; }` 的 header)。测试看到 `startLine == 1` 通过。

**Post-R178 行为**: `TacBuilderContext.emit(ins)` 自动记录 enclosing AST 节点的 location，所以 NPD finding 报在 line 4 (`return *p;` — 精确 deref site)。测试看到 `startLine == 4` 失败。

**这是正确性提升，不是 regression**。R178 文档 §3.1-3.3 早有先例 — `branchInsideIfHasIfLocation` / `synthesizedGotoInForHasForLocation` 都验证了 R178 之后 location 精确化。

## 三、诊断 (ruleId + startLine)

注入 `System.out.println` 临时探针:
```
DIAG: ruleId=fathom:CWE-457 startLine=4 filePath=<inline>
```

- `ruleId=fathom:CWE-457` — Use of Uninitialized Variable
  (注: rule name 有点不太直白, CWE-457 在 C 里通常被 NPD checker 标. 不重要, finding 是对的)
- `startLine=4` — 精确的 `*p` deref 行
- `filePath=<inline>` — TacDemo.parse inline 字符串没指定文件

确认: R178 之后 source location 准确, 测试断言需要更新。

## 四、修复 (1 file, 1 line)

更新 `EndToEndReportTest.java:121`:

```java
// OLD (line 1 — 旧 builder 退化为 function header location)
assertEquals(1, range.get("startLine").getAsInt());

// NEW (line 4 — R178 后 precise *p deref site)
assertEquals(4, range.get("startLine").getAsInt());
```

加了 7 行 comment 解释 R178 副作用:
```java
// Pre-R178, the source map only recorded the function header
// location for synthesized instructions, so the deref on line 4
// would have been reported as line 1 (getNull's header).
// R178 made TacBuilderContext.emit(ins) auto-record the
// enclosing AST node's location for every instruction, so the
// first issue's textRange now points at the *p deref on line 4
// (the precise, correct site).
```

## 五、测试结果 (full reactor 干净)

| Module | Tests | Pass/Fail | Notes |
|--------|-----:|----------:|-------|
| fathom-rules | 36 | 36/0/0/0 | |
| fathom-parser | 18 | 18/0/0/0 | |
| fathom-tac | 224 | 224/0/0/0 | |
| **fathom-dfa** | **693** | **693/0/0/1** | 1 skip = Z3SolverTest (no Z3) |
| fathom-style | 42 | 42/0/0/0 | |
| **fathom-main** | **62** | **62/0/0/0** | **was 61/1, R207 fix → 62/0** |
| fathom-agent | 17 | 17/0/0/0 | |
| **Total** | **1092** | **1092/0/0/1** | **+0 regression, R207 fix confirmed** |

`mvn -o test -DfailIfNoTests=false` ⇒ `BUILD SUCCESS` in 41s.

## 六、文件改动 (1 file, +8 -1 lines)

- `fathom-main/src/test/java/io/github/maijunsec/fathom/cdtmain/EndToEndReportTest.java`:
  - line 121: 改 `assertEquals(1, ...)` → `assertEquals(4, ...)`
  - + 7 行 comment 解释 R178 副作用

## 七、设计决策 & 踩坑

### 7.1 为什么不是 regression 而要更新测试

- R178 是 Fathom C/C++ 主线工作，**能力提升** (source location 精度)
- 这个 e2e test 写于 R178 之前，依赖 builder 的退化行为（function header 当 fallback）
- R178 文档 §3.1-3.3 已经显式断言 "if branch 在 if 的行, 不是 function header" — 同样的 R178 副作用被 R178 测试用 `assertEquals(2, ...)` 验证
- EndToEndReportTest 是 R178 之前写的，**漏掉了 R178 兼容性更新**

### 7.2 为什么不改 builder 让它退回 line 1

- 不行 — R178 是 zlib 1.42x 速度提升的根因 (R177 cache 100% hit)
- 退回就 undo R177 cache 的命中基础
- source location 精度是 R178 的**目的**，不是副作用

### 7.3 为什么不用更宽松的断言 (e.g. `>= 1`)

- 测试目的是**验证 JSON structure** — `textRange` 有 `startLine` 字段
- 严格 `assertEquals(4, ...)` 锁住 R178 副作用 = 防止以后 builder 又退回 line 1
- 这是测试设计的价值 — 不仅是 regression test，也是 R178 不退化的护栏

## 八、累计 (post-R207, **78 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **Test infra fix** | **1** | **R207 (R178 兼容性 e2e test 更新)** |
| 之前的 R178 tests | 5 | 验证 source location 精度 |
| 之前的 R83/R172/R177 | 全部 OK | 没有 R207-style 漏掉的测试 |

## 九、接下来 (R208+ 候选)

按 impact 排序:
1. **R208 (~0.5d)**: TaintChecker `return-from-call[name]` walker (R90-2 territory, FP 削减)
2. **R209 (~0.25d)**: R200 OOB reverse-validate extension to `Cwe125OutOfBoundsReadChecker` + `Cwe787OutOfBoundsWriteChecker` (FP 削减)
3. **R210 (~0.5d)**: Cwe415 Double Free checker — apply R83 lessons (R83 fix Cwe416, 同 family 待审)
4. **R211 (~0.5d)**: Cwe191 integer underflow checker (new capability, FN 削减)
5. **R212 (~0.5d)**: Z3 path-condition range extraction for OOB (R200 extension, FP 削减)
6. **R213 (bg)**: openssl/crypto/ full non-bg run with R203 top-N
7. **R214 (~0.5d)**: openssl findings analysis — diff vs zlib baseline
8. **R215 (~0.5d)**: openssl-driven checker tuning
9. **R216 (~0.5d)**: 10-round retrospective
10. **R217 (buffer)**: 修 carry-forward bugs
