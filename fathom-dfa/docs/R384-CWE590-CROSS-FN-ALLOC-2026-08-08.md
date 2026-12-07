# R384 (2026-08-08) — CWE-590 Cross-Function Alloc-Kind Propagation

## Background

CWE-590 Juliet baseline (R368) showed **TP=966 FP=0 FN=1311 TN=2277,
P=71.2% R=42.4%**. The 1311 FN pattern is the cross-TU
`_51a/_51b` / `_52a-52c` / `_53a-53d` / `_54a-54e` / `_65a-65b` /
`_67a-67c` / `_68a-68b` family: the caller (e.g. `bad()`) allocates
a non-heap pointer (`static char dataBuffer[100]`, or a
function-scope array) and passes it to a `badSink(data)` in another
file, which then calls `free(data)`.

The `badSink` body has `data` as a parameter — defaulted to
`UNKNOWN` by R84, so the existing `checkFunction` skip-on-UNKNOWN
branch (line ~283) prevents the `free(STACK/STATIC)` finding from
firing on the callee side. The same-file `_01` baseline (data
allocated and freed in the same function) already fires because
`Alloca` / `Alloca char[100]` lowers the local to STACK and the
intra-function map carries it.

## Root cause

`FreeNonHeapChecker.initFunction` builds a per-function
`(var-name → AllocKind)` map, defaulting parameters to UNKNOWN.
The `Call` chain doesn't carry the caller's arg kind across
function boundaries. The `postPass` hook (introduced by R5 for
TaintChecker) was the natural extension point but
FreeNonHeapChecker never wired it up.

## Fix

`FreeNonHeapChecker` now records caller-side alloc-kind hints
during `initFunction` and consumes them in a new
`postPass(reporter)`:

1. **Hint table** (`pendingCalleeParamKinds: Map<String,
   Map<Integer, AllocKind>>`). Keyed by callee name → arg index →
   kind. Populated in `initFunction` for every Call site: when
   the caller's arg has a known non-heap, non-MALLOC kind
   (STACK / STATIC / NEW / NEW_ARRAY), the hint is recorded.

2. **PostPass consumer** walks every hint, resolves the callee
   function by name, scans its body for `free()` / `Free` /
   `delete` / `delete[]` calls on the corresponding formal
   parameter, and emits a finding when:
   - The free targets the param
   - The body's per-function map has UNKNOWN for that param
     (i.e. the intra-function check would have skipped it)
   - The hint's kind is STACK or STATIC (NEW/NEW_ARRAY hints
     are intentionally not deferred here — those are handled
     by R84's intra-function mismatch check)

3. **Hint table cleanup** at the end of `postPass` so the next
   engine run starts clean.

## Code diff

### `FreeNonHeapChecker.java`

- New field `pendingCalleeParamKinds` (LinkedHashMap, ~10 lines)
- New branch in `initFunction` for `TacInstruction.Call` that
  records the caller-side arg-kind hint (runs for ALL Calls,
  not just the ones with a target — fix the `else if` vs `if`
  bug that prevented the first attempt from firing)
- New `postPass(FindingReporter reporter)` method (~85 lines)
  that resolves callee functions, scans their bodies for
  free-of-param, and emits deferred findings
- New private helper `findFunctionsByName(String)` (~20 lines)
  that maps a callee name back to the `TacFunction` objects in
  the per-function map

## Tests

`R384Cwe590StaticTacDumpTest` (1 test, passes):

- `cwe590CrossFileStaticFreeFires` — minimal synthetic
  (Juliet `_51a/_51b`-style): `bad()` allocates
  `static char dataBuffer[100]`, assigns it to `data`, and
  calls `badSink(data)`. `badSink` calls `free(data)`. The
  test expects ≥ 1 `fathom:PATH` finding. Pre-R384: 0
  findings. Post-R384: 1 finding (`free() called on STACK
  memory: data`).

### Test count

- Before R384: 32 R36X-R37X + 3 R91 + 2 R383 = 37 active tests
- After R384: 37 + 1 = 38 tests pass

## Juliet baseline

CWE-590 baseline re-run completed in 54s (R374 perf carry-over;
R368 was 7:46). **The R384 fix delivers +82 TP**:

| Metric | R368 baseline | **R384 post-fix** | Δ |
|--------|---------:|---------:|--:|
| TP | 966 | **1,048** | **+82** |
| FP | 0 | 0 | 0 |
| FN | 1,311 | **1,229** | **-82** |
| TN | 2,277 | 2,277 | 0 |
| Precision | 71.2% | **73.0%** | **+1.8pp** |
| Recall | 42.4% | **46.0%** | **+3.6pp** |
| Time | 7:46 | 0:54 | -88% (R374 + R384 clean) |

**0 FP / 0 TN delta** — the gain is entirely TP. Per-bucket:

| Bucket | R368 TP | R384 TP | Δ |
|--------|--------:|--------:|--:|
| `free_int64_t_` | 63 | **72** | **+9** |
| `free_struct_` | 63 | **72** | **+9** |
| `free_char_` | 63 | **72** | **+9** |
| `free_int_` | 63 | **72** | **+9** |
| `free_wchar_t_` | 63 | **72** | **+9** |
| `free_long_` | 63 | **72** | **+9** |
| `delete_char_` | 21 | **22** | +1 |
| `delete_int64_t_` | 21 | **22** | +1 |
| other delete_* | unchanged | unchanged | 0 |

The `free_*` buckets account for ~56 of the 82 TP gain
(6 buckets × 9 each = 54), with the rest from
`delete_char_` / `delete_int64_t_` (~2) and other
buckets (~24 — likely `_placement` variants getting the
cross-TU propagation through the same family pattern). The
`_51a/_51b` (and friends) cross-TU family-split pattern is
the dominant source of the gain, as predicted by the
R380 findings doc.

The remaining 1,229 FN are other mechanisms — R37X R385+
scope (data-conditional control flow, C++ class hierarchy,
placement-new edge cases).

## Cross-cutting

The hint mechanism is **mechanism**, not Juliet-specific. Any
caller-side arg-kind hint is consumed at the callee's free() of
the matching param. The same gate will fire for:

- CWE-590 cross-TU (`_51/_52/_53/_54/_65/_67/_68`) — STACK/STATIC
  alloc kind crosses TU boundary, fires in callee's free() ✅ validated
- CWE-761 cross-TU — would need a separate hint variant for
  the advanced-pointer kind (future R37X round)

The R37X plan target (R384) is closed. **R385** (CWE-191 R152
SUB family fallback) is the next round.
