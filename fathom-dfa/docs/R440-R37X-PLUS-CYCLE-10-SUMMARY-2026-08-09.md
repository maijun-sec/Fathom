# R440: R37X+ Cycle 10 Summary (R434-R439)

**Date**: 2026-08-09
**Cycle**: 10 (R434-R439 + R440 this summary)
**Status**: 1 PARTIAL WIN (R435), 5 FINDINGS ONLY, 1 cleanup (R439)
**Builds on**: Cycle 9 (R432 +270 TP CWE-78)

## Cycle 10 round-by-round

| Round | Description | Outcome | Net Δ |
|-------|-------------|---------|-------|
| R434 | CWE-78 _84 (C++ class ctor/dtor) — full-load IR dump | FINDINGS | 0 (multi-round) |
| R435 | CWE-190 cross-function func-ptr const propagation | **PARTIAL SUCCESS** | **+4 TP CWE-190** |
| R436 | CWE-126 R398 revisit (loop-aware def chain) | FINDINGS | 0 (R398 still multi-round) |
| R437 | CWE-191 mkBVSubNoUnderflow same-width fix | FINDINGS | 0 (needs operand access) |
| R438 | CWE-122 cpp_dest_* dest-size tracking | FINDINGS | 0 (TacBuilder loses size) |
| R439 | R84 producer chain cleanup (toString consistency) | APPLIED (cleanup) | 0 Δ, 0 regression |
| R440 | This summary doc | — | — |

## Net impact

**Cycle 10 net: 1 partial fix (R435 +4 TP CWE-190), 1 cleanup
(R439 chain consistency), 4 multi-round deferred (R434, R436,
R437, R438).**

## R435 win detail

CWE-190 R413 (all `unsigned_int_max_add_*` variants) went
from 40/12 to **44/8** — function-pointer indirection family
(_44, _65a, _65b, _65ab) recovered.

The fix: `CrossFunctionConstantPropagation.calleeName` was
returning the bare TacVar name (e.g. "funcPtr") for
function-pointer calls, never matching the actual callee
("badSink") in `fnByName`. R435 added a caller-aware overload
that uses the same `TaintChecker.resolveFunctionPointer`
helper that R417 wired into the R5 mechanism, walking the
Assign chain to resolve the function pointer to its actual
target.

The remaining 8 missed (12, 53a/b/ab, 54a/b/ab, 52ab) are
same-function Branch patterns (`globalReturnsTrueOrFalse()`)
or 2-hop helper chains — fundamentally different problems
that need Z3 path improvements or per-call-site
context-sensitivity (multi-round).

## Multi-round candidates (R434, R436, R437, R438)

| Round | What | Why deferred |
|-------|------|--------------|
| R434 | CWE-78 _84 (C++ class ctor/dtor) | Need proper C++ class support in TAC builder (TAC has `data_0 = dataCopy_0` plain Assign, no `this->data` field marker; dtor uses `COMMAND_ARG3_0` constant — macro `COMMAND_ARG3 data` is mis-lowered) |
| R436 | CWE-126 char_alloca_ | R398 v1/v2 + R412 all caused regression; the 3 bugs (ssaKey + i s>= 0 + per-call-site induction) are interdependent |
| R437 | CWE-191 same-width underflow | `mkBVSubNoUnderflow` needs operand access in Z3 query; current `checkSlt` signature only has result |
| R438 | CWE-122 cpp_dest_* | TacBuilder lowers `new char[50]` to `new char()` — size 50/100 is silently dropped; dest-size tracking is impossible at dataflow level |

Each is a real ~50-200 TP opportunity but requires
multi-round engineering:
- R434: TAC builder C++ class support (1-2d)
- R436: ssaKey + i s>= 0 + per-call-site induction (1-2d)
- R437: Operand threading in `checkSlt` (1-2d)
- R438: TacBuilder preservation of `new T[N]` size (1-2d)

## CWE-78 baseline (R439 cleanup)

| Metric | Pre-R439 (R432 baseline) | Post-R439 | Δ |
|--------|-------------------------:|----------:|--:|
| TP | 4,440 | **4,440** | 0 |
| FP | 0 | 0 | 0 |
| Precision | 85.8% | 85.8% | 0 |
| Recall | 71.6% | 71.6% | 0 |
| Time | 446 s | 474 s | +28 s |

R439 is a no-op win: the R84 chain in
`addressOfVariableFromOperand` was silently broken (key
mismatch) after R431's toString put-site change, but the
R89-6 + R126 alias mechanism was already serving the same
cases, so the delta is zero. The cleanup makes the chain
consistent and future-proof for multi-binop functions.

## Cumulative state (R37X+ Cycles 1-10)

| Cycle | Range | Net Δ | Key wins |
|-------|-------|-------|----------|
| 1 | R398-R401 | 0 net | 3 FINDINGS, 1 BASELINE, 1 SUMMARY |
| 2 | R402-R406 | **+703 TP / +949 FP** | R402 findArithAncestor SUCCESS |
| 3 | R407-R411 | **-559 FP / +7.6pp P** | R407 const-fold guard SUCCESS |
| 4 | R412-R416 | 0 net | 1 REVERT, 3 FINDINGS |
| 5 | R417-R421 | **+300 TP CWE-78** | R417 function pointer fix SUCCESS |
| 6 | R422-R424 | 0 net | R422 mechanism (blocked) |
| 7 | R425-R427 | 0 net | R425 REVERTED, R426 findings |
| 8 | R428-R430 | 0 net | R428 REVERTED |
| 9 | R432-R433 | **+270 TP CWE-78** | R432 pre-scan SUCCESS |
| **10** | **R434-R439** | **+4 TP CWE-190** | **R435 func-ptr const-prop PARTIAL** |

### Final cumulative R37X+ wins (cycles 1-10)

- **CWE-78**: **+1050 TP / +18.4pp R / 0 FP** (R383 +360 + R390
  +60 + R395b +60 + R417 +300 + R432 +270)
  - 3,090 → 4,440 TP (+44%)
  - R 53% → **71.6%** (+18.4pp)
  - P 81.2% → **85.8%** (+4.6pp)
- **CWE-190**: R402 +442 / R407 -127 FP / **R435 +4 TP** (net
  +446 TP / -127 FP)
- **CWE-191**: R407 -213 FP / +3.8pp P

## Key design decisions

### R435 (cross-function func-ptr const propagation)

R417 added `TaintChecker.resolveFunctionPointer` and applied
it at 3 sites in the R5 mechanism. R435 retrofitted the
same helper into `CrossFunctionConstantPropagation.calleeName`
which previously returned the bare TacVar name. The fix is
generic — any checker using the cross-function const
propagation benefits.

### R439 (R84 chain cleanup)

R431 changed the put site to toString but missed the lookup
site in `addressOfVariableFromOperand`. R439 fixes the
silent key mismatch. The chain was effectively dead for
multi-binop functions, but the cases it would have served
are already handled by other mechanisms (R89-6 + R126
alias), so the visible impact is zero. The cleanup is
future-proof.

## Identified but deferred (R37X+ long-term candidates)

1. **CWE-78 _84 (C++ class ctor/dtor)**: R434, multi-round
2. **CWE-126 char_alloca_**: R436, multi-round
3. **CWE-191 same-width underflow**: R437, multi-round
4. **CWE-122 cpp_dest_***: R438, multi-round
5. **CWE-78 _45 (R418 6/6 fire confirmed in R432)**: DONE
6. **CWE-78 _65-68 (function pointer)**: R417, DONE
7. **R141 cross-function const propagation**: R435 (partial)
8. **CWE-190 cross-function Branch (12, 53a/b/ab, 54a/b/ab,
   52ab)**: 8 missed remaining, need Z3 path improvements

## Cron task status

- `check-cwe590` (cronId `a0548598-7e39-4690-8530-6135ebb21837`):
  Still **paused** (disabled 2026-08-08). Recommended delete
  or update prompt for R37X+ context.

## Artifacts

### Docs (R434-R440)
- `R434-CWE78-VARIANT-84-MULTI-ROUND-2026-08-09.md`
  (4,787 bytes)
- `R435-CWE190-CROSS-FUNC-FUNCPTR-2026-08-09.md`
  (6,104 bytes)
- `R436-CWE126-R398-REVISIT-2026-08-09.md`
  (4,412 bytes)
- `R437-CWE191-MK-BV-SUB-NO-UNDERFLOW-FINDINGS-2026-08-09.md`
  (5,224 bytes)
- `R438-CWE122-CPP-DEST-SIZE-FINDINGS-2026-08-09.md`
  (4,702 bytes)
- `R439-R84-CHAIN-CLEANUP-2026-08-09.md`
  (4,012 bytes)
- `R440-R37X-PLUS-CYCLE-10-SUMMARY-2026-08-09.md` (this file)

### Code modified
- `CrossFunctionConstantPropagation.java`: new
  `calleeName(call, caller)` overload + 3 call site updates
  (~30 lines, R435)
- `TaintChecker.java`: 1-line edit in
  `addressOfVariableFromOperand` (R439)

### Test files added
- `R434Cwe78Variant84FullLoadTest.java`
- `R434Cwe78Variant84IrDumpTest.java`
- `R438Cwe122CppDestCharIrDumpTest.java`
