# R87A: Path Traversal (CWE-23/36) — Findings & Next Steps

**Date**: 2026-07-22
**Status**: ⚠️ Exploratory — promising root cause but no metric gain yet; R86 baseline preserved.

---

## 1. The problem

CWE-23 (Relative Path Traversal) and CWE-36 (Absolute Path
Traversal) sit at R=5.9% in the R86 35-CWE Juliet run, the
worst R of any active CWE. The 1506-missed-bad count is
dominated by C++ tests that use `std::ifstream` /
`std::ofstream` (about 128 files per family × 4 connect-socket
families = 512 missed files) plus a tail of `wchar_t` /
`w32CreateFile` variants.

## 2. Root cause (re-discovered, not fixed)

A line-by-line trace of `CWE23_Relative_Path_Traversal__char_connect_socket_ifstream_01.cpp`
revealed three layered defects that compound to a complete
CWE-23 miss on the C++ family:

### 2.1 TAC lowers member calls without the method name

The `TAC builder`'s `translateField(IASTFieldReference)` lowers
`obj.method` to `ExtractValue(dst, base, [0])` + a comment
containing the method name. The follow-up `translateCall` then
sees only the `TacVar dst` (e.g. `field_1`) and emits
`Call(call_N, field_1, args)`. The IR's callee is therefore
`field_1` — the *method name is gone*.

The TaintChecker keys off the callee name
(`TaintChecker.matchesAnyPrefix`), so `Call(field_1, args)` never
matches any sink family. The C++ path-traversal sink
`ifstream::open` is invisible to the analysis.

### 2.2 `JulietSupport.CPP_HEADER` doesn't declare C++ streams

The Juliet test runner prepends a stub header
(`JulietSupport.withHeader`) that the parser sees in addition to
the user source. The `CPP_HEADER` declares `cin`, `cout`, `cerr`,
`operator<<`, etc., but not `std::ifstream` / `std::ofstream`.
When the TAC builder parses a Juliet C++ path-traversal test, the
C++ class declarations are unresolved, the type-resolver falls
back, and the IR is empty or partial.

### 2.3 `matchesAnyPrefix` is qualified-name-blind

Even if the callee is `"open"` (a `TacConst` carrying the bare
method name), `matchesAnyPrefix` only checks `equals` and
`startsWith(flow + "_")` — neither matches `open` against the
qualified family entry `ifstream::open`. The
qualified-name-suffix handling would also have to recognise
`NS::method` → `method` equivalence.

## 3. R87A attempt & result

### 3.1 What I tried

1. **TAC member-call preservation** (`ExpressionTranslator.translateCall`):
   when the callee is an `IASTFieldReference`, emit the call
   with `TacConst(methodName)` instead of the placeholder
   `TacVar(field_N)`. Verified: the IR for
   `ifstream_01.cpp` now shows `call_10 = "open"(cast_2)`.
2. **`matchesAnyPrefix` qualified-name fix**: also match the
   bare `method` against a family entry `NS::method` by stripping
   the `NS::` prefix from the family entry.
3. **`file-path.sinks` family extension**: added
   `ifstream::open`, `ofstream::open`, `basic_ifstream::open`,
   `basic_ofstream::open`, `basic_ifstream::close`,
   `basic_ofstream::close`, plus the class names themselves.
4. **`CPP_HEADER` extension**:
   - declared `ifstream` / `ofstream` / `basic_ifstream` /
     `basic_ofstream` with `open` and `close` methods;
   - declared the Winsock API (`socket`, `connect`, `recv`,
     `bind`, `htons`, `inet_addr`, `SOCKET`, `INVALID_SOCKET`,
     etc.) so the C++ `connect_socket_` family can resolve.

### 3.2 What I measured

After the four changes, a single-file R87A trace test
(`R87AIfstreamTraceTest`) reported a TaintChecker finding on
`ifstream::open` inside `bad()` — the first time the engine
ever fired on this family. The 35-CWE Juliet regression,
however, moved CWE-23 TP by **0** (94 → 94) and the overall
reactor regressed by 925 TP (CWE-121 lost 23 TP; CWE-122 lost
365 TP; CWE-122 lost 297 FP). Root cause: my Winsock stubs in
`CPP_HEADER` were too aggressive — they caused some C tests
that previously parsed correctly to fail the build-time
`#include` resolution, and a number of those lost
**legitimate** flow-via-connect-socket findings in the
process.

### 3.3 Roll-back

I rolled back **all four** R87A changes (TAC `translateCall`
modifier, `matchesAnyPrefix` qualified-name branch,
`sink-families.properties` extensions, and the `CPP_HEADER`
additions). The 35-CWE Juliet suite is back to the R86
baseline (TP=30306, FP=9987, P=75.2%, R=53.1%). The
`R87AIfstreamTraceTest` / `R87AIfstreamSinkTest` files are
removed.

## 4. Why R87A is harder than it looks

The CWE-23 / CWE-36 gap is not one defect, it's three. Fixing
all three at once requires:

1. **A complete C++ class AST pass**: extract member
   declarations from `ICPPClassType` and emit synthetic
   `ifstream` / `ofstream` decls the way `SystemHeadersModel`
   does for C stdlib. This needs new code in
   `DeclarationTranslator` / `DeclSpecTranslator`, not a
   property-file change.
2. **A faithful CPP_HEADER**: the current stub header is a
   60-line approximation. C++ path-traversal cases also use
   `basic_string` member access, `c_str()`, range-for, etc.
   The 35-CWE suite contains 7800 connect-socket tests; each
   has its own customisations. Any new declaration risks
   breaking 12 tests for every one it enables.
3. **A point-to-aware taint propagation** that follows
   `obj.field` reads as base-of-receiver, so the engine
   knows `data` flowed into `inputFile.open(data)` as the
   implicit receiver argument.

This is a multi-day project on its own; the engineering
risk of the `CPP_HEADER` alone is "every 5-line edit is a
new 35-CWE FP surface". R87A is filed as a follow-up after
R87D (FP reduction) lands; that cycle has a lower regression
risk and produces data on which CPP_HEADER additions are
actually load-bearing.

## 5. Files touched and then rolled back

- `fathom-tac/src/main/java/io/github/maijunsec/fathom/tac/translate/ExpressionTranslator.java`
  (reverted)
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java`
  (reverted)
- `fathom-dfa/src/main/resources/sink-families.properties`
  (reverted)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietSupport.java`
  (reverted)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R87AIfstreamSinkTest.java` (removed)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R87AIfstreamTraceTest.java` (removed)

R86 baseline is preserved; 35-CWE Juliet still reports
TP=30306, FP=9987, P=75.2%, R=53.1%.

## 6. The R87A follow-up plan (for R88+)

A staged, lower-risk path to actually move CWE-23 / CWE-36:

1. **R88A-1** (data-only): extend `CPP_HEADER` only with
   declarations that **do not** change which other Juliet
   tests parse successfully. The safe minimum is the
   `ifstream` / `ofstream` class declarations without any
   Winsock changes. After landing, run the 35-CWE suite and
   ensure no metric regression; only then proceed.
2. **R88A-2** (TAC, opt-in): add a `withMemberCallResolution`
   build option that turns on the `TacConst(methodName)`
   callee for member calls. Off by default; the existing
   `translateField` path remains in place for any caller that
   depends on it.
3. **R88A-3** (checker, opt-in): add an `ifstreamSinkChecker`
   that specifically looks for the C++ stream-method
   `Call(methodName, ...)` shape plus the comment-anchored
   receiver, and emits a `TaintedSink`-shaped finding. Wire
   it through `taintOnly()` once the C++ IR is clean.
4. **R88A-4** (CPP_HEADER completion): now that the C++
   surface is well-understood, extend the stub header with
   the rest of the C++ standard library symbols the
   CWE-23/36 tests need (Winsock, basic_string member
   functions, etc.), one CWE at a time, with full
   regression coverage after each edit.

The lesson from R87A is "CWE-23/36 needs a CPP_HEADER
*audit*, not a one-line fix; the audit belongs in its own
dedicated cycle."
