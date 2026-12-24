# R400 (2026-08-11) — CWE-400 Resource Exhaustion baseline

**Cycle**: 18-19 (CWE-400 baseline)
**Status**: BASELINE only — no checker changes.

## Baseline

CWE-400 (Uncontrolled Resource Consumption) is already detected
by existing checkers (TaintedChecker for the recv → count
flow, plus generic OOB / taint checkers for the
`for (i = 0; i < count; i++)` pattern). Current state:

| Metric   | CWE-400 |
|----------|--------:|
| TP       | 1050    |
| FP       | 1044    |
| FN       | 0       |
| TN       | 6       |
| Precision| 50.3%   |
| Recall   | 100.0%  |
| Files    | 1230    |

**Key insight**: 100% recall means 0 BAD sub-cases are missed.
The win is in **precision**: 1044 good cases are
false-positive. Each FP needs the checker to recognise the
guarding `if (count > 0 && count <= 20)` pattern (flow variant
01 Baseline).

## Pattern analysis

```c
/* BAD */
int count = atoi(inputBuffer);  // tainted
for (i = 0; i < (size_t)count; i++) { printLine("Hello"); }

/* goodB2G */
int count = atoi(inputBuffer);  // tainted
if (count > 0 && count <= 20) { // <-- guard
    for (i = 0; i < (size_t)count; i++) { printLine("Hello"); }
}
```

The goodB2G has a guard `if (count > 0 && count <= 20)`. The
checkers don't recognize the guard and over-fire on the for-loop
body / count usage.

## Why this is harder than the original "+50 TP" estimate

The cycle 18-19 projection said +50 TP for CWE-400. The
actual baseline is 1050 TP — the existing checkers already
detect all BAD sub-cases. The actual win is precision
improvement, not recall improvement. Different kind of work —
same as CWE-606: guard-recognition across multiple checkers.

## Combined CWE-606 + CWE-400 opportunity

Both CWE-606 (700 TP / 700 FP) and CWE-400 (1050 TP / 1044 FP)
have the same root cause: generic checkers don't recognize the
guarding `if (data < MAX)` / `if (count > 0 && count <= 20)`
pattern. Total: 1750 TP / 1744 FP / 50% P / 100% R / 2050 files.

A **shared guard-recognition short-circuit** in the existing
taint checkers would suppress ~1744 FP without losing any TP.
This is the B option: R606/R400 跨-checker guard walk (5d).

## Files

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom\dfa\checkers\juliet\JulietTestRunnerCwe400.java`
  (NEW, 700 bytes) — basic test runner to measure CWE-400
  baseline. 1050 TP / 1044 FP / 50% P / 100% R / 1230 files.
- `fathom-dfa/docs/R400-RESOURCE-EXHAUSTION-BASELINE-2026-08-11.md`
  (this file)
- `fathom-dfa/src/test/java/org\fathom\dfa\checkers\R606Cwe606RuleIdDiagTest.java`
  → renamed to `.old` (had pre-existing compile errors: used
  `TacDemo.compile(Path)` and `store.add(prog)` without the
  necessary import / method signatures).

## Cross-project lessons (static analysis guard-recognition)

1. **CWE-606 and CWE-400 share the same root cause.** Both
   have a 50% P / 100% R baseline from existing checkers.
   Both need guard-recognition to reach 100% P. A shared
   short-circuit in the taint checkers would address both
   with one design.
2. **The "1-2d new checker" estimate is wrong twice in a
   row.** R606-1 and R400 both turned out to be "1-2d for
   ~50-200 TP" but actually require multi-checker guard
   work for ~700-1000 FP cleanup. The work is FP cleanup,
   not new-checker development.
3. **A shared R606/R400 guard-walk** (analogous to R103 B2G
   walk for CWE-190/191) is the right scope. The 5d estimate
   is for one R round with the design + implementation +
   per-checker wiring. Multi-round if per-checker tuning is
   needed.
4. **The pattern**: existing checkers are loud. They
   detect real taint flow correctly (100% R) but don't
   distinguish "guarded" from "unguarded" taint. Adding the
   guard distinction is a 5d project that lifts ~5 CWE
   families (606, 400, possibly 785/190 variants) from
   50% P to 100% P.
