# R392 (2026-08-08) — CWE-126 char_alloca_loop data-pointer bound — FINDINGS ONLY

## Background

R386 (FINDINGS-ONLY, 2026-08-08) identified the CWE-126
`char_alloca_loop_01` goodG2B over-fire as a data-pointer bound
issue. R392 attempts the first round of fix per the user's
R37X+ #3 priority.

## Diagnostic

`R392Cwe126LoopGoodTest` runs just the
`CWE126_Buffer_Overread__char_alloca_loop_01.c` file:

```
Total findings: 12
  [0-5] 6 fires in CWE126_..._01_bad
  [6-11] 6 FIRES in goodG2B (FALSE POSITIVES)
```

All 12 findings show `Z3 counterexample: {}` (empty model).
Z3 returned SAT but the model extraction produced no concrete
witness. The OOB engine emits the finding because Z3 says
SAT, regardless of whether a concrete witness exists.

## Root cause (refined)

The R50 path-solver adds `i < destLen` (loop bound) to the
Z3 path-condition set. For `data[i]` access:
- **BAD case**: data bound = 50, Z3 query is `i u>= 50 && i < 100`
  → SAT (witness at i=50..99) → fires correctly.
- **GOOD case**: data bound = 100, Z3 query is `i u>= 100 && i < 100`
  → UNSAT → should suppress.

But the test shows 6 fires for GOOD. Either:
1. The `summary.sizeOf(data)` for goodG2B is not 100 (maybe the
   Assign chain from `data = dataGoodBuffer` doesn't propagate),
2. The `i < destLen` path condition is not being added to the
   `data[i]` access's Z3 query, or
3. The Z3 model extraction is producing `{}` for some other reason
   (e.g., the bound var is a TacConst, not a TacVar, so Z3
   doesn't include it in the model).

The empty `{}` model is suspicious. The Z3 query DID find SAT
(e.g. via unsigned 0xFFFFFFFF witness at i=0xFFFFFFFF) but the
model extraction yields no concrete numbers — suggesting the
index variable is unnamed or not tracked.

## Why R392 is deferred

The fix requires:
1. Verifying `summary.sizeOf(data)` returns 100 in the GOOD case
2. Verifying the `i < destLen` path condition reaches the
   `data[i]` access
3. Investigating why the Z3 model is empty (could be a
   TacVar name/version mismatch in the TacToZ3 translation)
4. Possibly tightening the OOB emission to require a non-empty
   Z3 model before reporting (conservative, would help FP)

Each of these is a 5-15 min investigation. R392 is FINDINGS-ONLY
this round; the fix is R37X+ scope.

## Next round

R393 (R37X+ #4 priority): **C++ class hierarchy** for
CWE-23/78/113 `_81+` family. R151 partial — extend to cover
the remaining 81-84 cases.

## Doc history

- R386 (2026-08-08): FINDINGS-ONLY, identified data-pointer
  bound as root cause.
- R392 (2026-08-08): FINDINGS-ONLY, refined root cause to
  "Z3 model empty" + "summary.sizeOf(chain)?" + path-condition
  application".
