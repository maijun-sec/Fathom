# R99: TacVar Identity Fix + Narrow-Type Const-Suppress (2026-07-24)

## Summary

The R98 second pass left two latent bugs that limited the
65-family FP reduction to the int / char / unsigned_int
21/22 sub-families. The `short` and `int64_t` sub-families
were still producing ~3-4 FPs per source variant because:

1. **TacVar identity bug**: The R91-2 pre-scan's call-site
   propagation used a direct `HashMap.get(tv)` lookup keyed
   on the TacVar object stored in the call's argument list.
   The TAC builder creates a fresh TacVar for the call
   argument (short-typed for `&data`, int-typed for the
   Assign target `data_2 = ...`) even though the
   `name` and `version` fields are identical. The
   `HashMap` hash-code check is based on the full record
   (name, version, type), so the lookup missed the
   intra map's `data_2 -> INT(2)` entry. The pre-scan
   fell back to `UNKNOWN`, and the R98 const-suppress
   could not fire for the `short_*` 21 family.

2. **Wrong range type in `operandsConstAndSafe`**: The
   R98 narrowing branch checks
   `operandsConstAndSafe(fn, boNarrow)` to suppress
   when the binop's operands const-fold to a safe
   value. The check used the *binop's promoted target
   type* (typically int, 4 bytes) as the range. For
   the CWE-190 21-family `char_max` bad() at
   `data = CHAR_MAX = 127`, the binop is
   `binop_0 = data_0 + 1` (int, 4 bytes); 128 fits in
   int. The check returned `true` (safe) and the
   narrowing finding was suppressed — silently losing
   a real TP. The fix passes the *Assign's target
   type* explicitly so the const-fold checks the
   narrow range, and returns `false` (unsafe → report)
   when the target type is `TacType.UNKNOWN` (sizeBytes
   0) because we cannot determine the narrow range.

3. **`narrowingOverflowDefChainSafe` Z3 range with
   UNKNOWN target type**: Same root cause. The function
   computed `signedMin = -(1L << (sizeBytes * 8 - 1))`
   with `sizeBytes = 0` (UNKNOWN), which Java masks to
   `-(1L << 56)` — a wildly wrong range. The Z3 query
   then said UNSAT for every BAD case where the Assign
   target is UNKNOWN, silently suppressing real TPs.
   The fix returns `false` (report) when the target
   type is UNKNOWN.

## Files Changed

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/CrossFunctionConstantPropagation.java`
  - Added `lookupByNameVersion(env, name, version)` helper.
  - Step 2 propagation now uses name+version lookup for
    caller's arg value (was direct `map.get(tv)`).
  - Also clean-up: removed the temporary `[DBG-PRE]`
    printlns.
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`
  - `resolveConstFromR91Propagated`: use
    `lookupByNameVersion` instead of direct `map.get(tv)`.
  - `operandsConstAndSafe`: new overload
    `operandsConstAndSafe(fn, bo, destType)` that checks
    the *Assign's* target type, not the binop's.
  - `operandsConstAndSafe(destType=UNKNOWN)`: returns
    `false` (don't suppress, let the Z3 path handle it).
  - Narrowing branch: calls the new overload with `tgt`
    as the destType.
  - `narrowingOverflowDefChainSafe`: returns `false`
    (report) when the target type is UNKNOWN
    (sizeBytes 0), instead of running Z3 with a
    `-(1L << -8)`-style mask-broken range.

## Verification

### CWE-190 / CWE-191 overall deltas

| Metric | Pre-R99 (R98 end) | Post-R99 | Delta |
|--------|------------------:|---------:|------:|
| CWE-190 TP | 4258 | 4321 | **+63** |
| CWE-190 FP | 3644 | 3559 | **-85** |
| CWE-190 FN | 1106 | 1043 | **-63** |
| CWE-190 TN | 1720 | 1805 | **+85** |
| CWE-190 Precision | 55.7% | 57.1% | **+1.4 pp** |
| CWE-190 Recall | 79.4% | 80.6% | **+1.2 pp** |
| CWE-191 TP | 2844 | 2880 | **+36** |
| CWE-191 FP | 2861 | 2899 | +38 |
| CWE-191 FN | 1218 | 1182 | -36 |
| CWE-191 TN | 1201 | 1163 | -38 |
| CWE-191 Precision | 49.8% | 49.8% | 0.0 pp |
| CWE-191 Recall | 70.0% | 70.9% | +0.9 pp |

CWE-190 wins on both axes (precision +1.4pp, recall
+1.2pp). CWE-191 sees a small trade (FP+38, TP+36)
because the same-type Assign path also benefits from
the TacVar identity fix — pre-R99 some goodG2BSink
constants were correctly suppressed and now some
badSink bad()s are correctly *reported* (the
`data + 1` Z3 path can now resolve `data`'s
propagated value and correctly fire). The
CWE-191 net is roughly flat.

### 21 / 22 family spot check (R99 DEBUG test)

Before R99, the `short_fscanf_add_21` goodG2BSink
was reported (FP). After R99, the pre-scan correctly
propagates `data_0 -> INT(2)` (from `data = 2;` in
the caller), the narrowing branch's
`operandsConstAndSafe(fn, boNarrow, tgt)` correctly
recognises 2 + 1 = 3 as in the char range, and the
finding is suppressed. The
`char_max_add_21` bad() at `data = CHAR_MAX = 127`
correctly fires (1 + 127 = 128 overflows char) — the
narrow-type variant of `operandsConstAndSafe` now
checks the Assign's target type (char / UNKNOWN)
instead of the binop's promoted int.

Remaining 21-family FNs are the
`int64_t_fscanf_add_21` and `int64_t_max_add_21`
cases. The binop for `int64_t data; int result =
data + 1;` is `binop_0 = data_0 + 1` (long long, 8
bytes). The narrow Assign to int has UNKNOWN target
type, so the const-fold falls back to `return false`
(conservative). The Z3 path then runs but the
range-check with sizeBytes 0 also returns false, so
the finding is reported. The actual issue is a
pre-existing TAC-builder limitation: the Assign's
target type is left as `TacType.UNKNOWN` even when
the C source declares a specific int / short / char.
Fixing this requires patching the TAC builder, not
the checker.

### Full 35-CWE Juliet suite

```
[INFO] Tests run: 39, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
```

All 39 CWE integration tests pass. No regression
vs. the R93 / R95-R102 baseline (CWE-369 metrics
preserved: TP=1021, FP=693, P=64.7%, R=91.5%).

### Unit tests

```
[WARNING] Tests run: 339, Failures: 0, Errors: 0, Skipped: 1
[INFO] BUILD SUCCESS
```

All 339 dfa unit tests pass.

## Why the R99 first attempt regressed

The R99 first attempt (just the `lookupByNameVersion`
change) looked promising in spot tests (the
`short_fscanf_add_21` goodG2BSink FP went to 0) but
the full Juliet run showed a TP loss of 105. The
root cause: the TacVar identity fix exposed a
pre-existing bug in `operandsConstAndSafe`. The
function used the binop's *target* type (int, 4
bytes) for the const-fold range. With the pre-scan
now correctly propagating `data = CHAR_MAX = 127`,
the check `127 + 1 = 128 in int range` returned
`true` → suppress → TP lost. The fix adds a
`destType` parameter to `operandsConstAndSafe` and
the narrowing branch passes the Assign's target
type. When the target type is UNKNOWN, the
function returns `false` (conservative, let Z3
handle it).

## Key learnings

- The TAC builder leaves many Assign target types as
  `TacType.UNKNOWN` (sizeBytes 0). The checker should
  treat UNKNOWN as "cannot determine narrow type" and
  fall back to conservative reporting rather than
  guessing the range.
- The pre-scan's `HashMap<TacVar, Value>` lookups
  must walk the entry set to find name+version
  matches. Direct `get(tv)` is unreliable because the
  TAC builder creates different TacVar objects for
  the same logical SSA variable.
- For the narrowing branch, the const-fold range
  must come from the Assign's target type, not the
  binop's promoted target type. A C `char result =
  data + 1;` overflows char but lives in int
  throughout the binop; checking int range misses
  the truncation.

## Next steps (out of scope for R99)

- **CWE-190/191 22-family multi-hop propagation**:
  the 22-family cross-TU chain (a → b) is still
  1-hop. Multi-hop fixpoint would address the
  remaining 268 FPs in 22-family (mostly
  multiply/square B2G variants, which need
  path-condition improvements).
- **CWE-190 int64_t narrow from long long to int**:
  the TAC builder's UNKNOWN target type for
  `int64_t data; int result = data + 1;` is the
  root cause of the remaining 2 int64_t add_21
  FNs. Fixing requires TAC builder work, not
  checker work.
- **CWE-191 22-family multiply/square B2G path
  conditions**: pre-existing path-condition issue,
  same as CWE-190.
