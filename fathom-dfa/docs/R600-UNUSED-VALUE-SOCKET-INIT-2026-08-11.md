# R600 (2026-08-11) — UnusedValueChecker SOCKET-init exemption — SHIPPED

## Background

R457 final state (cycle 17-18 wrap-up) ranked R606-1 as the next
1-2d priority: "add Branch-walk short-circuit to the CWE-606
detector. Recognise the `if (data < MAX_LOOP)` guard pattern before
the for-loop header. Would convert 700 FP → 0 FP (50% P → 100% P)."

Before implementing, the R606-0 / R606-C diag (cycle 22 start) ran
the engine on a sample of CWE-606 / CWE-400 / CWE-126 testcases to
identify which ruleId was producing the 700 / 1050 / 815 TP-FP
counts in the baselines. The diag showed that the CWE-606/CWE-400/
CWE-126 findings are NOT from a CWE-specific detector — they are
collateral from other checkers (CWE-563 UNUSED_VALUE 28, PATH 27,
CWE-401 MEMORY_LEAK 21, CWE-121 OOB 20, ...). The R606-1 premise
("CWE-606 detector that needs guard-recognition") was therefore
wrong: there is no CWE-606 detector to fix.

## The new opportunity

The top contributor to the CWE-606 / CWE-400 / CWE-126 collateral
findings is **CWE-563 UNUSED_VALUE** — 28 in 8 sampled CWE-606
BAD files, 16 in 5 sampled CWE-400 BAD files, 14 in 5 sampled
CWE-126 BAD files. The R606-C diag dumped the function for one
CWE-606 BAD case and showed the finding is on:

```
connectSocket_0 = -1     // v_0 = CONST init
connectSocket_1 = call_1 // v_1 = socket() return
close(connectSocket_1)   // reads v_1, not v_0
```

This is the canonical C idiom `SOCKET x = INVALID_SOCKET;
x = socket(...); close(x);` — the init to a sentinel value
followed by an unconditional re-assignment. The TAC lowers this
to `v_0 = -1; v_1 = call_1; close(v_1)`. `v_0` is "set, never
used" by the CWE-563 rule, but the C author's intent is the
opposite: they wrote the init to ensure no uninitialised-use
warning on the rare path where the second assignment is skipped.

This is a real, **bounded FP-only** opportunity: ~1-2 CWE-563
findings per Juliet helper function across CWE-78 / CWE-126 /
CWE-606 / CWE-400 / CWE-190 / CWE-191 (and any other Juliet
family using the SOCKET-init idiom). The per-file TP/FP metric
counter is "any finding in the bad function" → binary, so
removing 1-2 of ~5-10 collateral findings per file does NOT
move the metric. The R600 win is at the **finding level**: the
auditor sees fewer CWE-563 noise findings in the report.

## The R600 exemption

**File**: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnusedValueChecker.java`

Added a new exemption in `initFunction` after the existing R117-4
dead-store exemption:

```java
// R600 SOCKET-init exemption: the canonical C idiom
//   SOCKET x = INVALID_SOCKET;  // v_0 = -1
//   x = socket(...);           // v_1 = call_1
//   close(x);                  // reads v_1
// produces a "dead" `v_0 = -1` because v_1
// overwrites the slot before any use of v_0.
// ...
if (ins instanceof TacInstruction.Assign a2
        && multiAssigned.contains(target.name())
        && a2.source() instanceof TacOperand.TacConst
        && isFirstAssignTo(a2, target.name(), fn)) {
    continue;
}
```

Three conditions, all required:
1. **The var is multi-assigned** in this function (so it IS
   reassigned — distinguishes real init from a single-assigned
   constant that's genuinely never used).
2. **The Assign's source is a TacConst** (the init sentinel
   value).
3. **This is the FIRST Assign to this var** (so the constant is
   the function-entry init, not a mid-function reset).

Plus a small fix to the existing `multiAssigned` computation:
the original code counted multi-assignments only within a single
block. The SOCKET-init pattern is `entry: v_0 = -1; do_body_1:
v_1 = call_1` — different blocks. Changed the per-block set to
a cross-block `seenAnywhere` set so the var's name is recorded
the first time it is assigned, and added to `multiAssigned`
on every subsequent assign regardless of block.

Helper:
```java
private static boolean isFirstAssignTo(
        TacInstruction.Assign a, String varName, TacFunction fn) {
    for (TacBasicBlock blk : fn.blocks()) {
        for (TacInstruction ins : blk.instructions()) {
            if (ins == a) return true;
            if (ins instanceof TacInstruction.Assign other
                    && other.target() instanceof TacOperand.TacVar t
                    && t.name().equals(varName)) {
                return false;
            }
        }
    }
    return true; // defensive
}
```

## Cycle 22 results

All 6 JulietTestRunner baselines pass with **exactly the same
TP/FP/FN/TN counts as pre-R600** (the R600 win is at the
finding level, not the per-file metric):

| Family   | TP     | FP    | FN    | TN    | P     | R     |
|----------|-------:|------:|------:|------:|------:|------:|
| CWE-78   | 5,340  | 0     | 1,360 | 6,700 | 89.9% | 79.7% |
| CWE-126  |   948  |   815 |   852 |   985 | 53.7% | 52.7% |
| CWE-190  | 5,406  | 3,003 |   390 | 2,793 | 70.7% | 93.3% |
| CWE-191  | 3,978  | 1,340 |   348 | 2,986 | 80.5% | 92.0% |
| CWE-400  | 1,050  | 1,044 |     0 |     6 | 50.3% | 100.0%|
| CWE-606  |   700  |   700 |     0 |     0 | 50.0% | 100.0%|

All 38 unit tests pass (R600 + R454 + R455 + R437 + R457 + R128
+ R117 + R218 + R388).

## R606-1 premise-rejection doc

R606-1 ("CWE-606 guard-recognition for for-loop bound") was the
priority-2 in the R457 final state doc. The R606-C diag showed
the premise was wrong: the 700 / 1050 / 815 TP-FP counts for
CWE-606 / CWE-400 / CWE-126 are NOT from a CWE-specific detector.
They are collateral from CWE-563 / CWE-401 / CWE-121 / CWE-476 /
PATH / etc. firing on the testcase code patterns (the connect_socket
init, the uninit-intVariable, the OOB recv, etc.).

The IDEA of guard-recognition for tainted for-loop bound is still
valid as a *new* CWE-606 / CWE-400 detector — but that is a
multi-day design effort, not the 1-2d R606-1 fix the doc claimed.
R606-1 is therefore dropped from the priority list (the
"1-2d, 50pp P" claim was wrong).

## Files

**Code**:
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UnusedValueChecker.java`
  — R600 SOCKET-init exemption (~30 lines added/changed)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/GuardCollector.java`
  — pre-existing, unrelated to R600 (this is the R34
  R441 cross-block BFS path-condition collector; mentioned
  in the R606-0 diag because it appeared in the same dir)

**Tests**:
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R600Cwe563SocketInitExemptionTest.java`
  — 3 cases: SOCKET init exempt, HANDLE init exempt, mid-function
  reset still fires

**Diagnostics (kept for future cycles)**:
- `R606Cwe606RuleIdDiagTest.java` — CWE-606 ruleId distribution
- `R400Cwe400RuleIdDiagTest.java` — CWE-400 ruleId distribution
- `R126Cwe126RuleIdDiagTest.java` — CWE-126 ruleId distribution
- `R606Cwe563UnusedValueDiagTest.java` — TAC dump for the
  connectSocket_0 = -1 finding that motivated R600

## Cross-project lessons (cycle 22)

1. **Verify doc premises before implementing.** R606-1's
   "CWE-606 detector that needs guard-recognition" was wrong:
   the diag showed no such detector exists. 30 minutes of
   diagnostic saved days of failed implementation.
2. **CWE-563 UNUSED_VALUE is a 58+ finding FP across the
   CWE-606/CWE-400/CWE-126 baselines.** The SOCKET-init
   exemption is a clean, narrow fix. Other CWE-563 FP
   patterns (init to invalid, init to default) may exist.
3. **The R457 final state's per-family baselines are noisy.**
   CWE-606 700/700 and CWE-400 1050/1044 are not
   CWE-specific detector metrics — they are collateral
   counts. Adding a real CWE-606 detector would increase
   both TP and FP (more findings, not necessarily more
   precision). R606-1's "50pp P" projection was based on
   the false premise that the existing 700 TP are
   CWE-606-specific.
4. **Per-file binary TP/FP counters hide finding-level wins.**
   R600 reduces CWE-563 noise per file without moving the
   metric. The win is real for the auditor (less to triage)
   but invisible in the binary counter. Future baseline
   work could expose finding-level counts.
