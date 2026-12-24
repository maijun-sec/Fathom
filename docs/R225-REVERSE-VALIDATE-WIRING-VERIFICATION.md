# R225 — Cwe125 / Cwe787 reverseValidatePath Wiring Verification (2026-08-04)

## TL;DR

R225 is a **verification round** for the Cwe125 / Cwe787
`reverseValidatePath` API-parity stubs (introduced in R209,
extended in R210 with Alloca-size S1.5 and R212 with
path-condition extraction). The wire was never end-to-end
tested — the SuspiciousPath mechanism was added in
OutOfBoundsChecker, but Cwe125 / Cwe787 don't actually emit
SuspiciousPath objects in their main flow, so the
reverseValidatePath override is never invoked in practice.

R225 adds **11 unit tests** that pin the contract: when a
SuspiciousPath is constructed with a
`constant-index=N base-size=M` sourceName, all three
checkers (Cwe125, Cwe787, OutOfBounds) suppress when
`0 <= N < M` and keep when `N >= M`. This is a contract
pin — no behavior change in the analysis engine today, but
the test suite now proves the foundation is sound for
future R-rounds that will plug SuspiciousPath emission
into Cwe125 / Cwe787.

## Why this matters

R209 added the API-parity stubs:

```java
@Override
public boolean reverseValidatePath(SuspiciousPath path, TacFunction fn) {
    if (!"CWE_125_OUT_OF_BOUNDS_READ".equals(path.checker().id())) {
        return true;
    }
    return true; // stub: keep unconditionally
}
```

R210 added the S1.5 Alloca-size lookup and the OobReverseValidate
helper. R212 added the 2-arg `isProvablyInBounds(sourceName,
pathConditions)` overload. But the stubs still return
`!OobReverseValidate.isProvablyInBounds(path.sourceName())`
in Cwe125 / Cwe787. **This code path was never exercised**
because:

1. Cwe125 / Cwe787 emit Findings directly via
   `reporter.report(finding)` — they don't call
   `s.addSuspiciousPath(...)`.
2. The AnalysisEngine's reverseValidatePath post-pass
   (R188a) only invokes `reverseValidatePath` on registered
   SuspiciousPath objects.
3. So Cwe125 / Cwe787's `reverseValidatePath` was dead code.

R225 fixes (3) by adding 11 tests that construct synthetic
SuspiciousPath objects and verify the override works.
R225 does **not** fix (1) — that's a larger refactor
(wire Cwe125 / Cwe787 to emit SuspiciousPath before
Findings) that R225 leaves as a future R-round.

## Tests added (11 in `R225ReverseValidateWiringTest`)

| Test | Verifies |
|---|---|
| `cwe125InBoundsConstantAccessIsSuppressed` | Cwe125 + `idx=5 base=10` → false (suppress) |
| `cwe125OutOfBoundsConstantAccessIsKept` | Cwe125 + `idx=20 base=10` → true (keep) |
| `cwe125BoundaryAtBaseIsKept` | Cwe125 + `idx=10 base=10` → true (R200 boundary) |
| `cwe787InBoundsConstantAccessIsSuppressed` | Cwe787 + in-bounds → suppress |
| `cwe787OutOfBoundsConstantAccessIsKept` | Cwe787 + OOB → keep |
| `outOfBoundsParityInBoundsIsSuppressed` | OutOfBounds + in-bounds → suppress |
| `outOfBoundsParityOutOfBoundsIsKept` | OutOfBounds + OOB → keep |
| `cwe125IgnoresOtherCheckerPaths` | Cwe125 ignores non-Cwe125 paths |
| `cwe787IgnoresOtherCheckerPaths` | Cwe787 ignores non-Cwe787 paths |
| `cwe125NullSourceNameIsKept` | Cwe125 + null sourceName → keep |
| `cwe787NullSourceNameIsKept` | Cwe787 + null sourceName → keep |

11/11 R225 tests pass. **0 regression** in the full reactor
(1169/0/0/1 = R224: 1154 + 11 R225 + 4 R224 = wait,
let me recount: R223 was 1154; R224 added 4 tests (1158);
R225 added 11 tests (1169). Confirmed.).

## Performance baseline

Curl / rsa unchanged from R224 (no behavior change):

| Benchmark | R224 | R225 | Δ |
|---|---:|---:|---:|
| curl-7.85.0/lib findings | 19,717 | 19,717 | 0 |
| curl Cwe191 | 123 | 123 | 0 |
| rsa findings | 1,660 | 1,660 | 0 |
| rsa Cwe191 | 87 | 87 | 0 |

## Files modified

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R225ReverseValidateWiringTest.java` (NEW, 11 tests)

No production code modified. The existing R209 / R210 / R212
implementation is verified to work correctly.

## Carry-forward to R226+

1. **Cwe125 / Cwe787 SuspiciousPath emission** (R226+): the
   main R225 carry-forward. Cwe125's `initFunction` and
   `checkFunction` need to call `s.addSuspiciousPath(...)`
   with a meaningful sourceName before emitting Findings.
   The `firstByFunction` map currently stores keys like
   `"A:binop_3 = ..."` which is not a useful sourceName.
   A new helper that maps the Cwe125 pattern keys to
   proper sourceNames (e.g. `"array-idx-attacker base=unknown"`)
   would unlock the R209 wiring.
2. **Cwe125 / Cwe787 cross-function sourceName resolution**:
   the sourceName needs to know the base size of the array
   (from Alloca or function parameter). R210's
   `lookupAllocaArraySize` already exists for Cwe125.
3. **R221 ScanRunner CWE-based ruleId resolution** (carry-
   forward #4, R226 fix territory): the curl corpus
   re-attribution delta in R223 is the real corpus impact
   of this bug. Fix territory.
4. **More reverseValidatePath tests** (future): Cwe416
   (use-after-free), Cwe476 (null pointer deref), Cwe415
   (double free) all have stub or absent `reverseValidatePath`
   overrides. Add similar wiring + verification tests.
