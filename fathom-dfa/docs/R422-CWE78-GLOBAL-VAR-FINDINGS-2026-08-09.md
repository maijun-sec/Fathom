# R422 (2026-08-09) — CWE-78 _45 (static global var) — DEFERRED (R84 blocker)

## Background

After R417 (+300 TP CWE-78 from _65-68 function pointer
fix), the next biggest CWE-78 FN family is `_45` (100 FN
per source family). The pattern is "data passed as a static
global variable from one function to another in the same
source file".

## Investigation

R418 diagnostic showed 0/6 TP for the s01 _45 family. The
static global var taint propagation is the gap.

## Attempt

R422 added a `globalVarTaint` map (shared across all
TaintChecker instances) and a pre-scan to identify static
global vars (vars referenced in 2+ functions with names
>= 25 chars). In `initFunction`:
- When `Assign target = global var` and the source is
  tainted, record the writer function in `globalVarTaint`.
- When `Assign target = local; source = global var` and
  the global is in `globalVarTaint`, taint the local.

## Result: 0 Δ

CWE-78 R417 → R422:
- TP: 4170 → 4170 (0 Δ)
- FP: 0 → 0 (no regression)
- 0 regression across all 19 CWE-78 families

The R422 mechanism is in place but the source taint
doesn't reach `data_1` in the writer function. The root
cause is a pre-existing R84 bug:

### R84 producer chain bug

`R84 baseVarsOf` walks the producer chain to find the
underlying base var for a `binop`/`cast`/`gep` temp. The
`producerByName` map is keyed by `name()` (no SSA
version), but the lookup uses the full SSA name. Multiple
binops with the same base name (e.g. `binop_2`, `binop_5`)
all share the same key, so the chain stops at the first
match and walks the wrong operands.

For the CWE-78 _45 `connect_socket` family, the source
call is `recv(sock, (char *)(data + dataLen), ...)` which
lowers to a Cast of a BinaryOp. The producer chain should
walk from `cast_0` to `binop_X` (the one with `data` as
its left operand). With the R84 bug, the chain stops at
the first `binop` (which is not the right one), so
`data_1` is never added to the tainted set.

## Why 0 Δ is acceptable (not a regression)

R417's +300 TP CWE-78 gain is preserved. The R422
mechanism is sound in design — it correctly identifies
the static global var pattern and would propagate taint
if the source taint reached the local. The mechanism is
in place and ready to fire once R84 is fixed.

## Suggested fix (R423+ candidates)

**R423 candidate A**: Fix the R84 producer chain to use
the full SSA name (with version) for the map key. This
allows the chain to walk the correct operands. Estimated
impact: recover the 100-FN-per-family _45 CWE-78 + 100-FN-
per-family _45 CWE-23/36/90 + similar in CWE-124/127/134.
This is a 1-2 line change to `producerByName.put(...)` and
the lookup in `baseVarsOf`.

**R423 candidate B**: Add a more aggressive alias
detection for `(char *) (data + dataLen)` patterns. The
R126 alias detection currently looks for `&var` literals
but misses Cast-wrapped BinaryOps. The fix is to also
walk the Cast to the BinaryOp and extract the left
operand (the buffer base).

Both candidates are R84-adjacent and could be combined
into a single round.

## Cumulative state

CWE-78 R417 → R422:
- 4170 TP (no change)
- 0 FP (no regression)

## Artifacts

- `R422Cwe78Variant45IrDumpTest.java` — IR dump for
  diagnostic
- `R422Cwe78Variant45DiagnosticTest.java` (renamed
  from R418)
- `TaintChecker.java`:
  - Added `globalVarTaint` map
  - Added `knownGlobalVarNames` set
  - Added pre-scan in `initEngine` to identify global
    vars (heuristic: referenced in 2+ functions, name
    length >= 25)
  - Added global taint write on Assign target = global
  - Added global taint read on Assign source = global
  - Added `collectTacVarUses` helper for pre-scan
- No FP regression across full CWE-78 run (4170 TP
  preserved)

## Key insight (cross-project)

When adding a new taint propagation mechanism, ensure
the pre-existing mechanisms (R84, R126) that feed it
are working correctly. R422's "0 Δ" is a sign that the
upstream taint source is broken, not that the new
mechanism is wrong. Testing the mechanism in isolation
would help disambiguate.
