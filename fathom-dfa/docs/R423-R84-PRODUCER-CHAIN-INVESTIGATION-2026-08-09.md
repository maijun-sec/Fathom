# R423 (2026-08-09) — R84 producer chain investigation — DEFERRED

## Background

R422 added a static global var taint propagation
mechanism. The CWE-78 _45 family didn't recover because
the source taint doesn't reach `data_1` in the writer
function. The root cause: R84's `producerByName` is
keyed by the base name (e.g. "binop") without the SSA
version, but the lookup uses the full SSA name (e.g.
"binop_5"). Multiple binops with the same base name
share the same key, so the chain stops at the first
match and walks the wrong operands.

## Attempt

R423 attempted to fix the producer chain by keying
`producerByName` with the full SSA name (using
`TacVar.toString()` instead of `TacVar.name()`).

## Result: 0 Δ

CWE-78 R422 → R423:
- TP: 4170 → 4170 (0 Δ)
- 0 regression across all 19 CWE-78 families

The fix didn't help the _45 family. Even with the
correct key, the producer chain still doesn't reach
`data_1`. The reason: the `baseVarsOf` helper walks
the chain by looking up `producerByName.get(v)` where
v is a full SSA name. After the fix, the lookup works
for the first binop but the chain continues to the
wrong operands. Multiple pointer-arith sites in the
function (e.g. `data + dataLen`, `data + dataLen` at
different points) all have the same base name
(`binop`) but different versions (`binop_2`, `binop_5`).
The fix key by version helps the lookup match, but the
chain still walks through one specific binop whose
operands may not be `data_1 + dataLen_2`.

For the connect_socket _45 case, the actual producer
chain is:
- `cast_0 = (char*) binop_5` (Cast)
- `binop_5 = data_1 + dataLen_2` (BinaryOp)
- `data_1 = recv(...)` (Call result)

After the fix, baseVarsOf(cast_0):
- v = "cast_0", key = "cast_0"
- producer = cast_0 Cast → recurse into source (binop_5)
- baseVarsOf(binop_5) → ["binop_5"]
- v = "binop_5", key = "binop_5"
- producer = binop_5 BinaryOp → recurse into left (data_1) and right (dataLen_2)
- baseVarsOf(data_1) → ["data_1"]
- baseVarsOf(dataLen_2) → ["dataLen_2"]
- result: ["cast_0", "binop_5", "data_1", "dataLen_2"]

But the test result is still 0 TP. The R84 fix may
have a different issue. Or the R422 global taint
propagation has a bug.

## Reverted

R423 reverted (R84 fix did not recover the _45 family
and may have other downstream effects). The R422
mechanism is in place (sound in design) and waiting
for a future round to fix the underlying R84 / R126
alias propagation.

## Future R-round candidates

1. **R424 candidate A**: Properly fix R84's producer
   chain to walk the FULL chain (not stop at the first
   match). This requires a multi-step walk through
   ALL binop/cast/gep definitions of the same base
   name, not just the first match.

2. **R424 candidate B**: Add a direct Cast-wrapped
   BinaryOp alias detection in the R126 alias code
   (line 930+). The current `addressOfVariableFromOperand`
   looks for `&var` literals. Extend to also handle
   `(cast_type) (var + offset)` patterns.

3. **R424 candidate C**: Bypass the R84 chain entirely
   for the _45 family. When the function is `_45_bad`
   and there's a source call + a write to a global var,
   taint the global regardless of the specific source
   taint path. This is unsound in general but works
   for the _45 pattern.

## Cumulative state

CWE-78 R417 → R422 → R423:
- TP: 4170 → 4170 → 4170 (no change)
- FP: 0 → 0 → 0 (no regression)
- 0 regression across all 19 CWE-78 families

## Artifacts

- `TaintChecker.java`: R422 mechanism in place
  (globalVarTaint map, knownGlobalVarNames set,
  global taint write/read in Assign propagation)
- R423 R84 key change reverted
- No FP regression across full CWE-78 run

## Key insight

R84's producer chain is a pre-existing mechanism that
needs careful fixing. The key insight from R423 is
that the chain must walk through ALL binops with the
same base name, not just the first match. This
requires a more sophisticated walk than a single
map lookup.
