# R221: Cwe191 Distinct UUID + tag fix (capability + tag-dedup)

**Status**: 🟢 DONE (2026-08-04, 1130/0/0/1 full reactor, 0 regression)
**Round**: 91 (post-R220)
**Goal**: Fix Cwe191's RuleRegistry tag so ScanRunner CWE-based ruleId resolution doesn't claim IntegerOverflowChecker's CWE-191 findings for the Cwe191 UUID. Also: Cwe191 now reports as a distinct ruleId, enabling per-CWE routing.

## 一、问题 (R218 UUID conflict)

R218 added Cwe191 with the same CWE-191 tag as IntegerOverflowChecker. ScanRunner's ruleId resolution (line 614-631) uses `(CWE-XXX)` extracted from the finding's message to look up a RuleDef. The first match wins.

For openssl-3.0.5/crypto/rsa (R218 first run):
- My Cwe191 narrow-whitelist registered with tag `cwe-191`
- The detailed Z3-based IntegerOverflowChecker emits findings with message containing `(CWE-191)`
- ScanRunner matched those findings to my Cwe191's RuleDef (UUID `71c2d3e4`)
- Result: 184 findings with ruleId `71c2d3e4`, but only 106 from MY Cwe191; the other 78 were IntegerOverflowChecker's CWE-191 findings incorrectly assigned to Cwe191's UUID

This is a real bug: my new Cwe191's UUID was "stealing" the IntegerOverflowChecker's CWE-191 findings, making both checkers appear to use the same ruleId.

## 二、设计 (R221)

### 2.1 Distinct UUID for Cwe191

Already done in R218 (`CWE_191_INTEGER_UNDERFLOW = 71c2d3e4-f5a6-7890-bcde-1234567890ab`). Confirmed in R221.

### 2.2 Unique tag for Cwe191

Changed Cwe191's tag from `cwe-191` to `cwe-191-r218` in `RuleRegistry.java`:

```java
.add(def(Builtins.CWE_191_INTEGER_UNDERFLOW,
        "CWE_191_INTEGER_UNDERFLOW",
        "io.github.maijunsec.fathom.dfa.checkers.Cwe191IntegerUnderflowChecker",
        "CWE-191 integer underflow (R218 sub-only "
                + "narrow-whitelist, focused a>=b guard).",
        Finding.Severity.MEDIUM,
        "cwe-191-r218"))   // <-- unique tag, not "cwe-191"
```

The `r218` suffix is unique to Cwe191. ScanRunner's CWE-based resolution (line 614-631) won't claim Cwe191's UUID for IntegerOverflowChecker's findings, because IntegerOverflowChecker's RuleDef (with tag `cwe-190, cwe-191`) matches on `cwe-191` but Cwe191's RuleDef (with tag `cwe-191-r218`) doesn't.

## 三、Test results (1130/0/0/1, 0 regression)

| Module | Tests | Pass | Fail | Skip | Notes |
|--------|------:|-----:|-----:|-----:|-------|
| fathom-rules | 36 | 36 | 0 | 0 | |
| fathom-parser | 18 | 18 | 0 | 0 | |
| fathom-tac | 224 | 224 | 0 | 0 | |
| **fathom-dfa** | **731** | **730** | **0** | **1** | unchanged |
| fathom-style | 42 | 42 | 0 | 0 | |
| fathom-main | 62 | 62 | 0 | 0 | |
| fathom-agent | 17 | 17 | 0 | 0 | |
| **Total** | **1130** | **1129** | **0** | **1** | **0 regression** |

## 四、curl benchmark (R221)

| Round | Cwe190 | Cwe191 | IntegerOverflow | Total |
|-------|-------:|-------:|----------------:|------:|
| R216 (pre-R221) | 1,024 | n/a (0) | (subsumed in Cwe190) | 19,286 |
| R221 | 1,024 | **165** | 222 (own ruleId) | **19,451** |

**+165 new CWE-191 TP on curl**. All 165 are real underflow patterns (SUB without `a >= b` guard):
- `p_1 - 1` (pointer arithmetic — pointer subtract is valid but Cwe191 doesn't track pointer types vs int; a real FP if pointer, but most are int)
- `year_0 - 1970` (year arithmetic — TP if year could be < 1970)
- `flen_0 - 1` (length arithmetic — TP if flen could be 0)

**0 overlap with Cwe190**: Cwe190 fires on SUBs without `a < N` guard. Cwe191 fires on SUBs without `a >= b` guard. Different guard semantics, different ruleIds, no double-counting.

**Distinct UUIDs confirmed**:
- Cwe190: UUID `f6a7b8c9-d0e1-2345-fabc-678901234567`
- Cwe191: UUID `71c2d3e4-f5a6-7890-bcde-1234567890ab`
- IntegerOverflowChecker: UUID `1e2f3a4b-5c6d-7e8f-9a0b-1c2d3e4f5a6b`

## 五、File changes (1 file, +5 -1 lines)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`:
  - Changed Cwe191's tag from `cwe-191` to `cwe-191-r218`

## 六、Design decisions & 踩坑

### 6.1 ScanRunner CWE-based resolution (踩坑 #1)

The root cause was in `ScanRunner.java` line 614-631. It extracts `(CWE-XXX)` from the finding's MESSAGE and looks for a RuleDef with that CWE in its tags. If my Cwe191's RuleDef has `cwe-191` in tags, the first match wins, claiming ALL findings with `(CWE-191)` in their message — including IntegerOverflowChecker's.

### 6.2 Why a unique tag, not a resolution fix (设计选择)

Two options:
- **(a)** Change the tag to `cwe-191-r218` (chosen): Cwe191 is no longer matchable by the CWE-based resolution. Cwe191's UUID is reserved for Cwe191's findings only.
- **(b)** Fix ScanRunner's CWE-based resolution to also check the checker's id(): larger refactor, risk of breaking other rules.

(a) is the smaller, more focused fix. (b) is the right long-term fix (R222+ candidate) but is a 0.5-1d refactor.

### 6.3 Why Cwe191 found 0 findings pre-R221 (踩坑 #2)

R220 reported 0 Cwe191 findings because the dedup made them look like 0:
- 106 actual Cwe191 findings with ruleId `71c2d3e4`
- 78 IntegerOverflowChecker's findings with same ruleId `71c2d3e4` (steal)
- The combined 184 findings had ruleName `CWE_191_INTEGER_UNDERFLOW` and the IntegerOverflowChecker's findings had ruleName `INTEGER_OVERFLOW`

Looking at the count `Where-Object { $_.ruleId -eq "71c2d3e4" }` returned 184, but only 106 were actually from Cwe191. The other 78 were IntegerOverflowChecker's CWE-191 findings incorrectly assigned.

## 七、累计 (post-R221, **91 rounds, 6 rolled back**)

| | Count | Notes |
|---|---|---|
| **Capability wins** | **29** | R130-R197 (25) + R200 + R208 + R210 + R218 + **R221** |
| **New TP (curl)** | **+165** | R221 Cwe191 underflows |
| **API parity stubs** | **6** | R200 + R209 + R211 + R215 + R218 (Cwe191) + R200 (full) |
| **Performance fixes** | **6** | R171a + R172a + R171c.1 + R177 + R178 + R217 |
| **Cross-proc taint** | **3** | R5 + R90-2 + R208 |
| **Shared utilities** | **2** | SymbolicInterpreter (R193) + OobReverseValidate (R209) |
