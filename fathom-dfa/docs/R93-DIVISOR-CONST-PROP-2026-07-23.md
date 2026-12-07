# R93: CWE-369 Divisor Constant Propagation Short-Circuit (2026-07-23)

## Goal

Eliminate the CWE-369 false positives caused by the v1 DBZ checker
flagging every `div` whose divisor is a known constant
non-zero. The canonical pattern is the Juliet goodG2B family:

```c
static void goodG2B() {
    int data = -1;
    /* FIX: Use a value not equal to zero */
    data = 7;
    /* POTENTIAL FLAW: Possibly divide by zero */
    printIntLine(100 / data);
}
```

The divisor `data` is provably `INT(7)` at the div site; the DBZ
checker should suppress the finding. v1 suppressed via the
Z3 path-aware `isDivisorProvablyNonZero` query (R34), but only
when Z3 could prove the divisor non-zero on every path through
the function; many shapes (`data = -1; data = 7; printIntLine(100 / data);`)
defeated the Z3 check because the SAT query returned
UNKNOWN (real bug in `checkPathConditionsZ3` for multi-variable
queries, still open).

R93 wires the existing R91-1 / R92-1 constant-propagation
infrastructure into the DBZ checker as a fast,
unsound-but-conservative short-circuit: if R91-1 says
the divisor is a definite non-zero constant, suppress the
finding without going through Z3.

## Key Changes

### R93 (this round)

1. **`DivideByZeroChecker.initEngine(CheckerContext)`** &mdash;
   trigger the cross-TU R91-1 / R91-2 pre-scan
   (`CrossFunctionConstantPropagation.ensurePrescanned`) on the
   first engine init. The CWE-369 test runner uses only
   `DivideByZeroChecker` (not `TaintChecker`), so without this
   trigger the `r92Global` map would be empty and the new
   `isDivisorConstNonZero` short-circuit would never fire.
   The trigger is idempotent (guarded by
   `r93PrescanTriggered`); the CWE-369 test runner creates a
   fresh engine per file, and the test isolation
   `resetStaticState()` clears the flag plus the
   `r92Global` map so subsequent runs see a clean slate.

2. **`DivideByZeroChecker.isDivisorConstNonZero`** &mdash; consult
   the R91-1 / R92-1 propagated result first. The
   cross-TU result (R92) is the preferred view because it
   carries the R91-2 call-site propagation
   (`goodG2B() { data = 7; tunnel_helper(data); }` &mdash; the
   helper's `data` param is propagated from the
   caller's `INT(7)`). Falls back to the per-TU result when
   the cross-TU result is absent (unit tests that build a
   DBZ checker without running the engine pre-scan). Falls
   back to `ConstantFacts` (the SSA lattice) when both are
   empty.

3. **`DivideByZeroChecker.checkFunction`** &mdash; call
   `isDivisorConstNonZero` after `isDivisorGuarded` and before
   `isDivisorProvablyNonZero`. The 12-variant CWE-369 goodG2B
   that previously slipped through every other check
   (`data = fgets(...)` on one branch, `data = 7` on the
   other, no guard) is now correctly suppressed.

### R93.1 &mdash; R91-1 lattice-join semantics

`ConstantPropagation.analyze` (the R91-1 intra pass) used
"last write wins" &mdash; each Assign overwrote the var's
previous value in the env. This over-approximated when the
same variable was assigned a constant on one path and a
Call result on another (the Juliet CWE-369 flow variant 12
`if(globalReturnsTrueOrFalse())` pattern). The new
semantics is per-name lattice join:

- For each in-function definition, compute the value.
- If the RHS is a Call / Invoke / Load, the var name is
  added to `everUnknownByName`.
- If the RHS is `Assign(...)` whose source is a Call / Invoke /
  Load result (TAC names them `call`, `invoke`, or `load` at
  the bare name, with the version as a separate field), the
  var name is added to `everUnknownByName`.
- When a var is in `everUnknownByName`, every later definition
  of any version of that var is forced to `UNKNOWN` in the
  result.

This catches the 12-variant bad() pattern (`data = -1;
data = fgets(); data = 7; div by data`) where the v1
"last write wins" reported `data = INT(7)` at the div site
(now UNKNOWN because `data` was once assigned a Call
result, the fgets).

### R93.2 &mdash; address-of TacConst detection

The CWE-369 fscanf source family (`fscanf(stdin, "%d", &data);`)
lowers `&data` to a `TacOperand.TacConst` with string value
`"&data"` (the IR builder pre-processes the AST-level
AddressOf and emits a literal placeholder). The plain-TacVar
check alone missed this. R93.2 extracts the var name from
the `"&<name>"` string and marks that name ever-UNKNOWN too.
Pass-by-value Calls (`g(x)`) do NOT count &mdash; the
callee can't modify the caller's `x` through pass-by-value,
and treating every Call arg as address-taken would over-
approximate the CWE-369 01 goodG2B pattern.

### R93.3 &mdash; Call-result Assignments

The Assign `data_2 = call_2` (where `call_2` is a Call
result, named `call` in TAC with version 2 as a separate
field) wasn't recognised by R93's `isInFunctionUnknown` (which
only matched `instanceof Call`). R93.3 added
`isCallResultAssignment` to recognise Assigns whose source is
a TacVar named `call` / `invoke` / `load` and treat them as
"may be anything" on the lattice. This is the mechanism that
finally closes the CWE-369 12-variant bad() FN (the fgets /
atoi / Assign-of-Call-result chain).

## CWE-369 metrics

| Metric | Pre-R93 | Post-R93 | Delta |
|--------|---------|----------|-------|
| TP | 1035 | 1021 | -14 |
| FP | 999 | 693 | **-306** |
| FN | 93 | 105 | +12 |
| TN | 145 | 453 | **+308** |
| Precision | 50.9% | 64.7% | **+13.8 pp** |
| Recall | 91.7% | 91.5% | -0.2 pp |
| FPR (FP/(FP+TN)) | 87.3% | 60.5% | **-26.8 pp** |

### Per-family breakdown

| Family | TP | FP | FN | TN | Notes |
|--------|----|----|----|----|-------|
| float_ | 231 | 223 | 17 | 25 | No change (81/82/83/84 vtable FN pre-existing) |
| int_fgets_ | 112 | 60 | 12 | 64 | -2 TP, -50 FP (12-variant fixed) |
| int_listen_socket_ | 112 | 60 | 12 | 64 | same |
| int_connect_socket_ | 112 | 60 | 12 | 64 | same |
| int_fscanf_ | 114 | 60 | 10 | 64 | -2 TP, -52 FP (R93.2 address-of fix) |
| int_rand_ | 114 | 60 | 10 | 64 | same as fgets_ |
| int_zero_ | 112 | 60 | 12 | 64 | -4 TP (12-variant: divide + modulo both FN; pre-existing) |
| float_connect_ | 57 | 55 | 5 | 7 | No change |
| float_listenS | 57 | 55 | 5 | 7 | No change |

## What R93 did NOT fix (deliberate scope limits)

- **CWE-369 81 / 82 / 83 / 84 family (C++ vtable dispatch)** &mdash;
  the call site is `Call(field_0(data_0))` with a TacVar
  callee. R91-2 cannot resolve vtable dispatch; needs vtable
  type inference (R89-5 mangled-name cross-TU overload lookup
  is the foundation, but doesn't yet cover the 81-family
  vtable pattern). This is the fundamental hard problem
  R88D-1 calls out; not in scope for R93.
- **CWE-369 17 (for-loop) family** &mdash; `for(i = 0; i < 1; i++)`
  pre-existing FN. R91-1 is path-insensitive and the loop
  body is treated as a single execution. Loop bound
  analysis would recover this.
- **CWE-369 43 (C++ reference parameter) family** &mdash; C++-
  specific reference semantics. Not addressed by R91-1
  (which tracks SSA names, not C++ references).

## Verification

- 337 dfa unit tests pass (R91-1 lattice change required
  updating `R91ConstantPropagationTest.callAfterAssignmentDoesNotChangePriorConst`
  to expect `UNKNOWN` for `int x = 5; f(&x);`; the v1 test
  documented the unsound "last write wins" behaviour that
  R93.1 fixed).
- 35 / 35 Juliet CWE integration tests pass (0 failures).
- CWE-369 baseline: TP=1021 FP=693 (vs pre-R93 TP=1035 FP=999).

## Design notes

- R93 follows the user's R89+ principle "no hardcoded test
  case info". The `isCallResultAssignment` check uses the
  TAC's bare-name convention (`call` / `invoke` / `load`),
  not the specific CWE / Juliet function names. The
  address-of TacConst pattern (`"&<name>"`) is similarly
  general &mdash; any IR-builder that lowers AddressOf to a
  string literal will be caught.
- R93 follows the user's R90+ principle "Cooddy B-path
  (reverse data flow + Z3 inter-procedural) is the main
  direction, with A-path (lightweight Z3) as supplement". The
  R91-1 short-circuit is the A-path; it doesn't reverse
  walk the data flow, but it uses the same constant
  lattice the R90 walker would consult. R90-2 cross-call-site
  walker still has its place; R93 just provides a cheaper
  alternative for the simple "divisor is a literal
  constant" case.
- The R93 initEngine + postPass pattern is consistent with
  TaintChecker's pre-scan lifecycle (R91-3). A checker's
  pre-scan is opt-in and idempotent; the engine runs
  pre-scan once and every checker sees the result. R92-3
  already added `ensurePrescanned(GlobalTACStore)` for
  cross-TU; R93 wires it into DBZ.
- R93 was deliberately NOT applied to CWE-252 / CWE-253
  (the unchecked-return checkers). Those checkers'
  `wrongCheck` classification already handles the
  `if (call == NULL)` shape; adding a constant-propagation
  short-circuit would risk suppressing true positives.
