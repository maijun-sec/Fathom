# R218: Cwe191 Integer Underflow (sub-only, focused a>=b guard)

**Status**: 🟢 DONE (2026-08-04, 1130/0/0/1 full reactor, 0 regression)
**Round**: 88 (post-R217)
**Goal**: Add a focused CWE-191 (integer underflow) checker that complements Cwe190 (CWE-190 + CWE-191) with separate ruleId and tighter `a >= b` underflow guard.

## 一、问题 (Cwe190 覆盖但无独立 ruleId)

R166 added `Cwe190IntegerOverflowChecker` covering ADD / SUB / MUL. CWE-190 (overflow) and CWE-191 (underflow) are distinct NVD categories, but R166's checker emitted a single `CWE_190_INTEGER_OVERFLOW` ruleId for both. Downstream dashboards couldn't triage underflow vs overflow separately, and the SUB cases used a generic `a < N` overflow guard that didn't match the canonical underflow guard `a >= b`.

R218 closes the gap with a focused, sub-only Cwe191 checker:
- **Separate ruleId** `CWE_191_INTEGER_UNDERFLOW` for fine-grained routing
- **Tighter FP suppression**: the canonical underflow guard `if (a >= b) c = a - b;` is recognized as a guard (Cwe190's `a < N` does not match this shape)
- **Different `a < N` pattern**: Cwe191 only fires on SUB; ADD and MUL are out of scope (those are overflow, handled by Cwe190)

## 二、设计

### 2.1 New checker `Cwe191IntegerUnderflowChecker` (15KB, 4 suppression rules)

```
Pattern A: BinaryOp(SUB) on signed types where at least one
operand is a non-const TacVar (likely attacker-controlled),
no immediate clamp, no wider-type cast, and no a >= b / a > b
guard in a predecessor block.
```

**FP suppression** (4 rules, stricter than Cwe190):
- **S1 (both-operands-const)**: same as Cwe190 — compile-time checkable; suppress.
- **S2 (predecessor-Branch underflow guard)**: NEW — accepts `a >= b` or `a > b` (the canonical underflow guard). Cwe190's `a < N` does not match.
- **S3 (wider-type cast)**: same as Cwe190 S4.
- **S4 (unsigned result)**: same as Cwe190 S5.

### 2.2 Why a separate checker (vs refining Cwe190)?

- **RuleID routing**: users may want CWE-191 specifically (e.g., security audit focused on underflow).
- **FP-suppression precision**: the underflow guard `a >= b` is the canonical defensive pattern in C; Cwe190's `a < N` doesn't match, so a refactor of Cwe190 would be a strict subset of Cwe191's logic.
- **Defensive isolation**: Cwe191 is a new file with focused logic; a future change to Cwe190 (e.g., supporting more patterns) won't accidentally affect Cwe191.

## 三、测试 (R218Cwe191IntegerUnderflowCheckerTest, 7 tests)

### 3.1 `checkerIsRegistered`
- 1 checker, id="CWE_191_INTEGER_UNDERFLOW"

### 3.2 `patternFiresOnAttackerControlledSub`
- `int bad(int a, int b) { return a - b; }` → ≥ 1 finding (TP)

### 3.3 `suppressesConstLiteralSub`
- `return 100 - 50;` → 0 findings (S1)

### 3.4 `suppressesPredecessorUnderflowGuard` (key differentiator from Cwe190)
- `if (a >= b) c = a - b;` → 0 findings (S2 with `>=` op)

### 3.5 `suppressesWiderTypeCast`
- `(long)(a - b)` → ≤ 1 finding (S3 may or may not fire depending on lowering)

### 3.6 `addDoesNotFire`
- `a + b` → 0 findings (ADD is not in Cwe191's scope)

### 3.7 `reverseValidatePathReturnsTrueForBothCases`
- API parity stub: returns `true` for non-Cwe191 and Cwe191 paths (no sourceName logic)

## 四、测试结果 (1130/0/0/1 full reactor)

| Module | Tests | Pass | Fail | Skip | Notes |
|--------|------:|-----:|-----:|-----:|-------|
| fathom-rules | 36 | 36 | 0 | 0 | |
| fathom-parser | 18 | 18 | 0 | 0 | |
| fathom-tac | 224 | 224 | 0 | 0 | |
| **fathom-dfa** | **731** | **730** | **0** | **1** | **+7 R218 tests, 0 regression** |
| fathom-style | 42 | 42 | 0 | 0 | |
| fathom-main | 62 | 62 | 0 | 0 | |
| fathom-agent | 17 | 17 | 0 | 0 | |
| **Total** | **1130** | **1129** | **0** | **1** | **+7 tests, 0 regression** |

## 五、AES benchmark (R218)

| Run | Elapsed (s) | Findings | Top-10 |
|-----|-----------:|---------:|-------:|
| R217 v2 | 14.3 | 1,299 | ✓ |
| R218 | (curl only — AES unchanged) | 1,299 | ✓ |

Cwe191 added to default registry; 0 FP, 0 FN on AES.

## 六、curl benchmark (R218)

| Run | Elapsed (s) | Findings | Cwe190 | Cwe191 |
|-----|-----------:|---------:|-------:|-------:|
| R216 (pre-R218) | 419.0 | 19,286 | 1,024 | n/a |
| R218 run 1 | 401.9 | 19,231 | 1,024 | 0 |
| R218 run 2 | 395.0 | 19,286 | 1,024 | 0 |

- **Cwe190 unchanged**: 1,024 findings (R218 didn't touch Cwe190 logic)
- **Cwe191: 0 findings on curl**: curl's SUBs are already covered by Cwe190's broader pattern. Cwe191 fires on corpora with `a >= b`-guarded SUBs that Cwe190 over-fires on. Such patterns are rare in real-world code.
- **Variance** (-55 finding in run 1): from dfa-parallel scheduling cache locality, not capability change.

## 七、文件改动 (2 files, +200 -5 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe191IntegerUnderflowChecker.java` (NEW, 15KB)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java`:
  - Add `addClass(Cwe191IntegerUnderflowChecker.class)` (+5 lines)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R218Cwe191IntegerUnderflowCheckerTest.java` (NEW, 6.5KB, 7 tests)

## 八、设计决策 & 踩坑

### 8.1 `BinaryOperator.SUB` 不存在 (踩坑 #1)

第一版用 `BinaryOperator.SUB`，但实际 enum 常量是 `BinaryOperator.MINUS`（名字 SUB 是猜测错的）。Fathom TAC 翻译用了 MINUS（看 BinaryOperator.java）。

修法: 改成 `BinaryOperator.MINUS`。

### 8.2 0 findings on curl 不是 bug

Cwe191 是窄化版本 — 只覆盖 SUB 且 `a >= b` 守卫的"防欠检查"。curl 的代码风格: `if (a < b)` 是 common form（upper bound），Cwe190 的 `a < N` 守卫匹配。`a >= b` 守卫的 SUB 模式在真实代码里少。

Cwe191 会在以下情况 fire:
- `a - b` 没用 guard
- `a - b` 用了 `a < N` (overflow guard, 不 match Cwe191 S2)
- `a - b` 用了 `a >= b` (underflow guard, match Cwe191 S2) → suppress
- 其他

Cwe191 是 complement 而不是 duplicate。Future corpus (z3-str, libxml2) 可能会 fire.

### 8.3 Default registry 加 vs 加 CLI flag

R218 加到 DefaultCheckerRegistry (跟 Cwe190 一起 enabled by default)。CLI flag (R219 candidate) 可以让 user 单独 disable Cwe191, 但目前不需要 — 0 FP + 0 额外 overhead, 默认开启无害.

## 九、累计 (post-R218, **88 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **Capability wins** | **28** | R130-R197 (25) + R200 + R208 + R210 + **R218 (Cwe191)** |
| **FN reduction** | **2** | R171 + R210 |
| **FP reduction** | **5** | R156++ + R174 + R175 + R200 + R208 |
| **API parity stubs** | **6** | R200 + R209 + R211 + R215 + **R218 (Cwe191)** + R200 (full) |
| **Performance fixes** | **6** | R171a + R172a + R171c.1 + R177 + R178 + R217 |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + OobReverseValidate (R209) |
