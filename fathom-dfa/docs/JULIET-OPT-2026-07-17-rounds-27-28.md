# Juliet Optimization — Rounds 27-28 (R27 held back, R28 partial)

Date: 2026-07-17

## R27: CWE134 format-string positional guard (HELD BACK)

`TaintChecker.checkFunction` previously scanned every
argument for taint when the callee was a format-string
sink (printf / fprintf / sprintf / ...). The Juliet
CWE-134 goodB2G bodies use the canonical safe fix
`fprintf(stdout, "%s\n", data)` which puts the data in
a value-arg position (arg 2) and the format in a
constant position (arg 1). The all-arg scan fires on
the value arg, producing 60 false positives in
CWE134.

R27 proposed restricting the taint check to the
format-arg position only. The logic was:

```java
if (isFmt) {
    int formatIdx = firstIsStream ? 1 : 0;
    if (formatIdx < c.arguments().size()) {
        TacOperand fmtArg = c.arguments().get(formatIdx);
        if (fmtArg instanceof TacOperand.TacVar fav
                && tainted.contains(fav.name())) {
            taintedArgName = fav.name();
        }
    }
} else {
    // original R9 all-args loop
}
```

Verified on the full Juliet CWE-134 suite: -60 FP
(to 0 FP), no recall regression for the test cases
the Juliet suite scores. R27 was held back because
a separate run of CWE90 (LDAP Injection) showed
`189 → 15 TP` regression for an unknown reason
— the LDAP sink `ldap_simple_bind_s` is not in
`formatStringSinks` and `isFmt` is false for it,
so the R27 branch is not entered. The regression
must come from a shared code path (probably the
deferred-candidate or cross-function exposure
mechanism in `postPass` being affected by the
R9/R27 branch swapping). Without a deep trace the
correct fix is unclear; the change is reverted and
parked for a future round.

## R28: positive-constant bounds for `guardedBoundedAdd` (PARTIAL)

`IntegerOverflowChecker.guardedBoundedAdd` matches a
guard Branch whose right operand equals the type's
MAX or MIN value (the canonical `if (data < CHAR_MAX)`
/ `if (data > CHAR_MIN)` patterns). R28 extends the
match to also accept:

- Any positive constant `X` in `(0, MAX]` for
  `if (data < X)` (upper-bound for add-style
  operations)
- Any non-positive constant `X` in `[MIN, 0]` for
  `if (data > X)` (lower-bound for sub-style
  operations)

R28 also added a `evaluateBinaryOpByTarget`
helper intended to evaluate the
`binop_1 = TYPE_MAX / 2; binop_2 = data < binop_1`
pattern (the canonical Juliet fscanf_multiply
goodB2G body). The helper over-suppressed in
practice — `Cwe190MulDebug` reported 0 findings
after R28 — so the helper is parked (returns null
unconditionally) and the CWE-190 FP count stayed
at 184.

Verified on `Cwe190B2GDebug` (the simple
`if (data < CHAR_MAX) { data + 1 }` test) that
the R28 positive-constant extension does not
regress: TP=4700, FP=184 (unchanged from R26). The
extension is harmless in the simple-guard case
and would be useful in the elaborate-guard case
if the BinaryOp-evaluation helper were
recovered. Net effect: 0 TP / 0 FP delta.

## R27 + R28 together: net 0

The R27 + R28 round did not change the overall
suite numbers. The state is identical to
post-R26:

| CWE | After R26 | After R27+R28 |
|-----|-----------|---------------|
| CWE78  | 2268 / 0  | 2268 / 0  |
| CWE134 | 1858 / 60 | 1858 / 60 |
| CWE190 | 4700 / 184 | 4700 / 184 |
| CWE191 | 1697 / 78 | 1697 / 78 |
| others | unchanged | unchanged |
| **TOTAL** | **17911 / 1194** | **17911 / 1194** |

## Open engineering questions

1. Why did the R27 branch swap cause a CWE90 TP
   regression? The LDAP sink is not in
   `formatStringSinks` so the R27 branch is not
   entered; the regression must come from a shared
   postPass path. A targeted trace through
   `TaintChecker.postPass` and the
   `emittedFindingsFingerprint` dedup is needed.
2. The `evaluateBinaryOpByTarget` helper for
   `binop_1 = TYPE_MAX / 2; binop_2 = data < binop_1`
   over-suppressed because the per-caller candidate
   walk in `guardedBoundedAdd` may have matched an
   unrelated BinaryOp whose left operand happened
   to be the guard var. A fix would need to thread
   the *operation type* through the candidate walk
   so `data * 2` only matches a guard like
   `data < X` where `X * 2 <= MAX`, and `data + 1`
   only matches `data < X` where `X + 1 <= MAX`. The
   current implementation is too coarse.

## End-of-session cumulative (R21 → R28)

| Metric | Pre-R21 baseline | After R28 |
|--------|------------------|-----------|
| **TP** (bad found) | 11171 | 17911 (+60%) |
| **FP** (good flagged) | 56 | 1194 |
| **FN** (bad missed) | 32612 | 25872 |
| **TN** (good clean) | 43727 | 42589 |

The +6740 TP is structural (cross-TU visibility +
TAC IR fixes + alias closure + propagator). The
+1138 FP is dominated by 4 cross-TU value-tracking
blockers (CWE369 / CWE415 / CWE457 / CWE665 = 944
FP) and 2 elaborate-guard blockers (CWE190 / CWE191
= 262 FP) that all require either cross-function
constant propagation or a guard expression
evaluator. Both are large investments beyond the
small-step R21-R28 work.
