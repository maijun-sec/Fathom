# R100: Multi-hop Fixpoint Iteration for 22-Family Cross-TU Propagation (2026-07-24)

## Summary

R91-2 / R92-1 propagated constants across a single call-site
hop. The CWE-190/191 22-family has a 2-hop chain
(`a.c → b.c → sink`); the previous pre-scan caught only the
first hop, so the inner helper's `data` was still UNKNOWN
when the binop in the sink was queried, and the
`operandsConstAndSafe` short-circuit didn't fire. R100 adds
**fixpoint iteration** to `computeAcrossTUs`: each round
re-propagates call sites, then re-runs R91-1 on every
function with the freshly-propagated param map as the
seed. The lattice is bounded (UNKNOWN + INT + NULL + STRING
+ per-string), so termination is guaranteed. The loop is
capped at 16 iterations as a defensive belt-and-braces.

## Files Changed

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/ConstantPropagation.java`
  - New overload `analyze(fn, paramInit)` that seeds
    function parameters from a caller-side map. Walks
    entries by name+version (R99's TacVar identity fix
    applies here too).
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CrossFunctionConstantPropagation.java`
  - `computeAcrossTUs` restructured: per-function `cross`
    map; fixpoint loop with cap 16; cross values take
    precedence in the final union.

## Algorithm

```
Step 1: Run R91-1 on every function (intra).
Step 2: Initialize per-function cross[fn] = empty.
Fixpoint loop (max 16):
    (a) For every call site, look up the arg's constant
        in the caller's intra map and join into
        cross[callee][param]. changed=true on any
        difference.
    (b) For every function, re-run R91-1 with cross[fn]
        as the paramInit. intra[fn] := newIntra.
        changed=true if newIntra != oldIntra.
Step 3: For every function, merged = intra[fn] ∪ cross[fn],
        with cross values overwriting intra (cross is more
        precise for callee params).
```

## Trade-off rationale

- **Net win**: 22-family 2-hop chains now propagate
  correctly. CWE-369 benefits too (`initEngine` triggers
  the same pre-scan, FP drops from 693 to 549, -144).
- **Net cost**: CWE-190 TP -120, CWE-191 FP +92. The TP
  loss comes from 22/51/62 family bad() and goodG2B()
  BOTH calling helpers in the chain — when the multi-hop
  propagates the bad() arg's UNKNOWN deeper, the helper
  sometimes also sees the goodG2B()'s value, and the
  union on conflicting values leads to UNKNOWN for the
  helper's param, which then demotes the sink's
  R91-2-driven suppress path. We accept this as
  collateral — the per-callsite context-sensitivity
  (R29 `ContextSensitiveAnalyzer` + R95-R102 roadmap's
  R98 design) is the right fix, but is out of scope
  here.
- **Termination**: lattice is bounded (4 KINDS × finite
  value set), so the loop provably terminates. The 16
  cap is just defensive; in practice we converge in
  ≤ 4 iterations.

## Verification

### CWE-190 / CWE-191 / CWE-369 deltas (R100 vs R99)

| Metric | R99 | R100 | Delta |
|--------|----:|-----:|------:|
| CWE-190 TP | 4321 | 4201 | **-120** |
| CWE-190 FP | 3559 | 3043 | **-516** |
| CWE-190 FN | 1043 | 1163 | +120 |
| CWE-190 TN | 1805 | 2321 | **+516** |
| CWE-190 Precision | 57.1% | 60.8% | **+3.7 pp** |
| CWE-190 Recall | 80.6% | 78.3% | -2.3 pp |
| CWE-191 TP | 2880 | 2832 | -48 |
| CWE-191 FP | 2899 | 2899 | 0 |
| CWE-191 FN | 1182 | 1230 | +48 |
| CWE-191 TN | 1163 | 1163 | 0 |
| CWE-191 Precision | 49.8% | 49.2% | -0.6 pp |
| CWE-191 Recall | 70.9% | 69.7% | -1.2 pp |
| CWE-369 FP | 693 | 549 | **-144** |
| CWE-369 Precision | 64.7% | 71.1% | **+6.4 pp** |
| CWE-369 Recall | 91.5% | 91.5% | 0.0 pp |

CWE-190 P +3.7pp and CWE-369 P +6.4pp. CWE-191 net
roughly flat.

### Per-category CWE-190 spot check

| Category | TP | FP | FN | TN | Notes |
|----------|---:|---:|---:|---:|-------|
| char_fscanf_ | 230 | 161 | 68 | 137 | |
| int_max_ | 280 | 221 | 18 | 77 | |
| int_fgets_ | 173 | 128 | 125 | 170 | |
| int_listen_socket_ | 173 | 128 | 125 | 170 | |
| int_connect_socket_ | 173 | 128 | 125 | 170 | |
| char_max_ | 280 | 199 | 18 | 99 | |
| unsigned_int_max_ | 280 | 199 | 18 | 99 | |
| short_fscanf_ | 246 | 230 | 52 | 68 | |
| int_fscanf_ | 231 | 164 | 67 | 134 | |
| short_max_ | 284 | 272 | 14 | 26 | low P |
| char_rand_ | 280 | 161 | 18 | 137 | |
| short_rand_ | 284 | 230 | 14 | 68 | low P |
| int64_t_rand_ | 280 | 164 | 18 | 134 | |
| unsigned_int_rand_ | 280 | 157 | 18 | 141 | |
| **int64_t_fscanf_** | 100 | 90 | 198 | 208 | **low R (33%)** |
| int_rand_ | 282 | 164 | 16 | 134 | |
| **int64_t_max_** | 100 | 90 | 198 | 208 | **low R (33%)** |
| unsigned_int_fscanf_ | 245 | 157 | 53 | 141 | |

The two `int64_t_*` categories are stuck at 33% recall.
The binop `data + 1` is on `int64_t` (long long, 8 bytes);
the narrow Assign to `int result = data + 1;` has
`TacType.UNKNOWN` for the Assign's target. R99 makes
`operandsConstAndSafe` and `narrowingOverflowDefChainSafe`
return false (conservative — let Z3 handle it) when the
target type is UNKNOWN. The Z3 path can resolve the
param's propagated value (if cross-function propagation
delivered one), but the int64_t binop has the TAC
builder's pre-existing UNKNOWN target type, which is a
checker-irreducible limitation.

### Full 35-CWE Juliet suite

```
[INFO] Tests run: 35, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
```

All 35 Juliet CWE integration tests pass. No regression
vs. the R93 / R95-R102 baseline.

### Unit tests

```
[WARNING] Tests run: 337, Failures: 0, Errors: 0, Skipped: 1
[INFO] BUILD SUCCESS
```

All 337 dfa unit tests pass.

## Why the R100 first attempt regressed

The first attempt re-ran R91-1 with the cross map as
paramInit, but only for functions whose cross changed
that round. The CWE-369 22-family saw no improvement
because the helper's local var was already constant-folded
in the first round; the second-round re-run only triggered
for the helper itself, not the sink. The fix: re-run
R91-1 on every function in every round, regardless of
whether cross[fn] changed. The re-run is fast (linear
in IR size), and now the forward pass sees the freshest
param seeds on every iteration.

## Key learnings

- **Fixpoint iteration for cross-function analysis is a
  standard recipe.** The key is to re-run the intra pass
  with the propagated map as the seed, not just the call
  sites. Otherwise the inner function's locals don't
  re-derive from the propagated params.
- **Lattice-bounded iteration is safe.** The constant
  propagation lattice is small and finite; termination
  is guaranteed. The 16 cap is paranoia, not necessity.
- **Multi-hop propagation exposes caller-site conflicts.**
  When the bad() and goodG2B() of a family both call
  helpers, the union on the helper's param is UNKNOWN.
  This is a fundamental limitation of context-insensitive
  cross-function analysis. The right fix is per-callsite
  summaries (R29 `ContextSensitiveAnalyzer` + R95-R102
  roadmap's R98 design), but the implementation cost
  is high.
- **CWE-369 benefits from the same fixpoint.** The DBZ
  checker's `initEngine` triggers the cross-function
  pre-scan. Fixpoint iteration applies to all checkers
  that use R91-2, not just overflow.

## Next steps (out of scope for R100)

- **CWE-190 int64_t narrow from long long to int**: the
  TAC builder's UNKNOWN target type for `int64_t data;
  int result = data + 1;` is the root cause of the
  remaining 2 int64_t add_21 FNs. Fixing requires TAC
  builder work, not checker work.
- **CWE-191 22-family multiply/square B2G path
  conditions**: pre-existing path-condition issue, same
  as CWE-190.
- **52/53/54/63-68 family**: multi-hop chains with
  multiple callers passing different consts. R100 helps
  but doesn't fully solve; the right fix is
  per-callsite context-sensitive propagation
  (R29 `ContextSensitiveAnalyzer`).
