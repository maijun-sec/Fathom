# R412 (2026-08-09) — CWE-126 BufferSizeSummary ssaKey fix (R398 v2 retry) — REVERTED (-106 TP regression, same as R398 v2)

## Background

R37X+ cycle 3 R408 fixed the `resolveRhsBound` Bug #1
(path condition `i_1 < 99` instead of `i_1 < 0`) but
left Bug #2 (BufferSizeSummary multi-alloca collision)
unaddressed. R412 was a retry of the R398 v2 ssaKey fix
with the goal of finding the root cause of the
unexplained -104 TP regression.

## Attempt

Apply ssaKey (`name + "_" + version`) consistently at
every put/get site in BufferSizeSummary, via a new
`ssaKey(name, version)` helper:

- **Put sites** (5): Alloca, alloca Call, Assign src
  lookup + target put, malloc/calloc Call, second-pass
  `addVarSizeFromIns` Alloca, `putIfArray`
- **Get sites** (5): `sizeOfInternal` direct + indirect,
  `sizeOfWithUnit` unit, `castSourceSize` src lookup +
  indirect, `effectiveUnitForVar` direct, debugInfo

The R398 v2 attempt was partial (some put sites and
get sites, not all). R412 applied the helper at every
site to ensure consistency.

## Result

CWE-126 baseline (post-R412):

| Metric | Pre-R398 (R368) | **R412** | Δ |
|--------|----------------:|---------:|--:|
| TP | 865 | **759** | **-106** |
| FP | 736 | **680** | -56 |
| Precision | 54.0% | 52.7% | -1.3pp |
| Recall | 53.0% | 45.2% | -7.8pp |

**Identical to R398 v2** (TP=759 FP=680). The
consistent application of ssaKey produces the same
result as the partial R398 v2 application. The
regression is **NOT** caused by inconsistency between
put/get sites; it's caused by the ssaKey change
itself.

Per-family:

| Family | Pre-R398 TP | **R412 TP** | Δ |
|--------|------------:|------------:|--:|
| `char_alloca_` | 159 | 55 | **-104** |
| `malloc_char_` | 64 | 62 | -2 |
| `malloc_wchar_t_` | 62 | 62 | 0 |
| `char_declare_` | 55 | 55 | 0 |
| `wchar_t_alloca_` | 55 | 55 | 0 |
| `wchar_t_declare_` | 55 | 55 | 0 |
| `new_wchar_t_` | 28 | 28 | 0 |
| `new_char_` | 28 | 28 | 0 |
| `CWE129_*` | 203+60+60 = 323 | 203+60+60 = 323 | 0 |
| `CWE170_*` | 18+18 = 36 | 18+18 = 36 | 0 |
| **Total** | **865** | **759** | **-106** |

The `char_alloca_` family alone accounts for -104 TP.
The other 2 TP loss is from `malloc_char_` (64 → 62,
small). The rest are unchanged.

## Root cause analysis (R412 vs R412 hypothesis)

The R398 doc hypothesised the regression was in the
`pointsToByName` first-pass recording. R412
investigated this:
- Pre-R398: `pointsToByName["data"] = 50` (BAD, first
  alloca's size, never updated — `putIfAbsent` semantics
  for the GOOD case's 100 alloca)
- R412: `pointsToByName["data_1"] = 50` (BAD) +
  `pointsToByName["data_2"] = 100` (GOOD) — both
  recorded correctly

For the BAD case `data_1 = dataBadBuffer_0 = cast_0 =
(char*) call_0`:
- sizeOfInternal walks the chain via castSourceSize
- castSourceSize looks up `sizesByName.get("call_0")` = 50
  (with ssaKey) — should return 50

But the BAD case shows TP=55 instead of 159. The
regression is in the BAD case, not the GOOD case. The
ssaKey change correctly distinguishes the multi-alloca
(for the GOOD case), but the BAD case's chain
`data_1 → dataBadBuffer_0 → cast_0 → call_0` is
broken somewhere.

**Hypothesis for the BAD regression**: the
`addVarSizeFromIns` second-pass adds size to
`sizesByName["data_1"]` via `arrayLength(data_1.type())`.
Pre-R398 the same `putIfAbsent("data", ...)` would be
a no-op for a 1st-iteration data_1 (since `data_0`
already exists from the first iteration). With ssaKey,
the 2nd-iteration `data_1` and 1st-iteration `data_0`
have different keys, so the second-pass might be
inserting a stale size. This is the source of the
regression but requires a per-file investigation
to confirm.

**R412 net result**: -106 TP CWE-126. REVERTED.

## CWE-122 s01 baseline (R412)

For comparison, CWE-122 s01 (which is in the same
OOB-checker scope):

| Family | Pre-R412 | R412 | Δ |
|--------|---------:|-----:|--:|
| `char_type_overrun_` | 36/0 | 36/0 | 0 |
| `cpp_CWE193_char_` | 28/28 | 28/28 | 0 |
| `cpp_CWE129_` | 112/112 | 112/112 | 0 |
| `cpp_CWE129_connect_` | 30/30 | 30/30 | 0 |
| `cpp_CWE129_listen_` | 30/30 | 30/30 | 0 |

**0 net change** for CWE-122 s01. The `cpp_dest_*` 0/0
problem (R405) is not addressed by the ssaKey fix (the
dest-size tracking is a different code path).

## Files (R412 REVERTED)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/BufferSizeSummary.java`
  (reverted to pre-R412 bare-name key, with
  REVERTED comments documenting the regression)
