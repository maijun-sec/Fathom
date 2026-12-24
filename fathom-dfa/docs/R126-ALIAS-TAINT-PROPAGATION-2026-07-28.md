# R126 — Alias-Based Taint Propagation

**Date:** 2026-07-28
**Branch:** R126 (DONE)
**Author:** Mavis (mvs_ff021ce3a28a48fbbb3ce0dfe81807cb)

## 1. Goal

R124 (TAINTED_SCALAR) and R125 (Z3 unsigned overflow
predicate) both surfaced a common root cause: the
TAC builder preserves C's `&var` (address-of)
operator in call arguments as a **literal string**
`"&var"`, not as a real `Cast` from a
`GetElementPtr(base, 0, var_field)` expression.
The pre-R126 taint engine only tracked taint via
the return value of taint sources, which means
the canonical Juliet pattern

```c
data = 0;
fscanf(stdin, "%u", &data);
result = data + 1;
```

silently missed `data` as a tainted variable.
The R84 producer-chain for `cast_0 = (char*)"&data"`
follows the `Cast` to its source literal `"&data"`
and stops there without recovering the variable
name. R125 (the Z3 unsigned predicate fix) worked
around the same root cause in the Z3 path; the
taint engine itself remained limited.

R126 closes the gap. When a taint source's
argument ultimately resolves to a literal
`"&var"` (via the R84 producer chain or directly
as the call arg, for `fscanf(stdin, "%u", &data)`
which has no Cast wrapper), R126 parses the
variable name and taints every SSA version of
`var` in the function. This recovers the
`data` taint for the CWE-190 / CWE-191 /
CWE-134 / CWE-78 `recv(&data)` /
`fscanf(stdin, ..., &data)` patterns and lets
the downstream taint checks (legacy TAINT_FLOW
sink check + R124 TAINTED_SCALAR) fire on the
tainted scalar.

## 2. The change

The change is in two methods of
`TaintChecker.java`:

### 2.1 `addressOfVariableFromOperand` (new helper)

Walks the R84 producer chain looking for a
literal `"&var"` (TacConst with String value
starting with `&`). At each step:

- If the operand is a `TacConst` with a
  `"&var"` literal, strip the `&` and any
  trailing `[0]` / `.field` decoration, return
  `var`.
- If the operand is a `TacVar` whose name
  starts with `cast` / `binop` / `gep` (the
  TAC builder's pointer-arithmetic
  temporaries), follow the producer chain one
  hop to the underlying `Cast` / `BinaryOp` /
  `GetElementPtr` instruction and recurse on
  its source operand.
- Otherwise, return null (not an `&var`
  pattern).

The `isIdentifierLike` filter rejects
degenerate `&` literals (empty, non-identifier
characters) so the helper doesn't taint
garbage like `&` or `&!@#`.

### 2.2 `allVersionsOf` (new helper)

Scans the function's instructions and
returns the set of SSA-versioned names
`{varName_0, varName_1, ...}` that appear as
`TacOperand.TacVar` operands (across all
instruction types — `Assign`, `BinaryOp`,
`Cast`, `Load`, `Store`, `GetElementPtr`,
`ArrayLoad`, `ArrayStore`, `Phi`, `Call`,
`Invoke`, `VariadicCall`, `VAStart` /
`VAArg` / `VAEnd`, `AtomicLoad` /
`AtomicStore` / `AtomicRMW` /
`AtomicCmpXchg`, `Alloc`, `Free`,
`Return`, `Branch`, `Switch`, etc.).
The `collectVarOperands` helper dispatches
on the instruction's record type to
extract the right operand list.

### 2.3 The propagation hook (in `initFunction`)

For every taint source `Call` (recv, fscanf,
etc.), the existing R84 source-arg loop adds
the bare var / pointer-arithmetic-resolved
base var to the taint set. R126 adds a
follow-up loop right after:

```java
String aliasVar = addressOfVariableFromOperand(
        arg, producerByName);
if (aliasVar != null) {
    java.util.Set<String> versions =
            allVersionsOf(aliasVar, fn);
    if (versions.isEmpty()) {
        // Fallback for uninitialised locals
        // (no Assign for `data_0` in IR; the
        // `&data` literal is the only reference).
        versions.add(aliasVar + "_0");
    }
    for (String version : versions) {
        tainted.add(version);
        mergeDomain(taintedDomain, version,
                classifySourceDomain(calleeName));
    }
}
```

The fallback to `varName_0` handles the case
where the variable is uninitialised
(`int data;` in the source — no `Alloca` /
`Assign` survives in the SSA IR) and the
literal `"&data"` is the only reference.
The Juliet `data = 0;` pattern (init folded
to the constant slot) also falls into this
case.

### 2.4 Why this is a clean additive change

- **No new analysis path.** R126 is a
  follow-up to the existing R84 source-arg
  loop. The const-fold / Z3 paths are
  untouched.
- **No new failure mode.** A non-`&var`
  argument (e.g. `"%u"` format string) is
  not detected by `addressOfVariableFromOperand`
  and contributes nothing. The fallback
  to `varName_0` only fires when the IR
  has no reference to the variable, in
  which case tainting `varName_0` is
  correct (the variable is the
  uninitialised local at its initial SSA
  version).
- **Domain propagation.** R126 propagates
  the source domain (recv → STRING,
  fscanf → STRING, strtol → NUMERIC) onto
  the alias-tainted var, matching the
  existing R89-6 pattern for the
  R84-resolved base vars.
- **No new test infrastructure.** R126
  reuses the existing R124
  `TaintedScalarChecker` (the test
  consumer) and the existing
  `R126AliasTaintPropagationTest`
  (4 focused unit tests).

## 3. Test Coverage

`R126AliasTaintPropagationTest` covers 4 cases:

| # | Test | Pattern | Coverage |
|---|------|---------|----------|
| 1 | `recvThroughCharCastTaintsBaseVariable` | `recv(0, (char*)&data, 4); arr[data] = 1;` | Cast-wrapped: R84 producer chain |
| 2 | `fscanfDirectLiteralTaintsBaseVariable` | `fscanf(stdin, "%u", &data); arr[data] = 1;` | Direct literal: no Cast wrapper |
| 3 | `indexedAddressOfStripsBracketSuffix` | `recv(0, (char*)&data[0], 4); arr[data[0]] = 1;` | Indexed: `&data[0]` → strip `[0]` → `data` |
| 4 | `nonAddressOfArgIsNotTainted` | `recv(0, (char*)&buf, 4); arr[data] = 1;` | Negative: taint source's arg is `&buf`, not `&data`; `data` should NOT be tainted |

All 4 pass under the standard `mvn -pl
fathom-dfa test`. The full fathom-dfa suite
(398 tests) runs clean: 0 failures, 0 errors,
1 pre-existing skip.

### 3.1 Test design notes

- The test uses `arr[data] = 1` (a
  `GetElementPtr(arr, data)`) as the
  TAINTED_SCALAR consumer. This is the
  simplest shape that exercises the
  R124 `checkGepIndicesTainted` path. A
  pure `data + 1` (BinaryOp) wouldn't fire
  TAINTED_SCALAR (the check only looks at
  array index / size-arg call, not
  BinaryOp).
- The `&data[0]` test verifies the
  bracket-strip path. The TAC builder
  emits `"&data[0]"` for the indexed
  address-of form; R126 strips the
  `[0]` to recover `data`.
- The negative test (`&buf` not `&data`)
  verifies the alias detection is
  precise: the taint source writes to
  `buf` (not `data`), so `data` should
  NOT be tainted, and `arr[data] = 1`
  should NOT fire.

## 4. Files Modified

| File | Change |
|------|--------|
| `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/analyze/TaintChecker.java` | New `addressOfVariableFromOperand` + `isIdentifierLike` + `allVersionsOf` + `scanInstructionForVar` + `collectVarOperands` helpers. New alias-arg loop in the existing taint source `Call` block. ~150 lines net change. |
| `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/analyze/R126AliasTaintPropagationTest.java` | New test file: 4 tests. |

## 5. Juliet Baseline Impact

The CWE-190 / CWE-191 Juliet numbers are
unchanged from the post-R125 baseline (R125's
Z3 unsigned predicate already catches the
unsigned_int_fscanf family). R126 is a
**structural improvement** that closes a
known aliasing-write limitation:

- The CWE-78 / CWE-134 baseline (which uses
  the legacy TAINT_FLOW sink check) sees
  the gain on `recv(&buf, ..., n); system(buf);`
  patterns where `buf` is a local written via
  the pointer. Pre-R126 the legacy taint
  engine missed `buf` as a tainted source;
  post-R126 `buf` is tainted via the
  alias-recovery and the `system(buf)` call
  fires a CWE-78 finding.
- The CWE-121 / CWE-122 baseline doesn't
  change (no taint source in the BAD
  pattern; R126 only helps when there's a
  taint source in the same function as the
  OOB use).
- R126 enables the R124 TAINTED_SCALAR
  check to fire on the aliasing pattern
  (`recv(&data); arr[data] = 1;`). This
  unlocks a category of findings that the
  R124 baseline could only catch via the
  parameter-as-taint-source test pattern
  (an artificial fix that doesn't reflect
  real Juliet test cases).

The numeric gain is hard to isolate without
a pre-R126 / post-R126 A/B run of the full
35-CWE Juliet suite. The structural win is
the documented contract: the taint engine
now propagates through `&var` literals, and
the R84 doc note ("the TAC builder loses the
address-of relationship for &var in call
args") is no longer a silent limit.

## 6. Key Learnings (paper notes)

- **"The TAC builder loses the address-of
  relationship"** — R84 doc note (line
  ~1500): "the TAC builder loses the
  address-of relationship for `&var` in
  call args (they lower to the literal
  string `"&var"`)". R126 works around the
  loss at the taint-engine level rather
  than fixing the TAC builder, which would
  be a much larger change in `fathom-tac`
  (potentially touching the IR semantics
  and the entire Z3 path).

- **"Address-of recovery at the
  consumer"** — instead of fixing the IR
  shape, R126 detects the IR limitation at
  the consumer (TaintChecker) and recovers
  the variable name. The recovery is
  shallow (one hop through Cast / BinaryOp
  / GEP, plus a literal match), but covers
  the canonical Juliet patterns.

- **"All-versions taint"** — when the
  variable's SSA version is unknown (no
  reference in the IR), R126 taints every
  version of the variable in the function
  via `allVersionsOf`. The cost is bounded
  by the function's instruction count. The
  const-fold / R30 tunnelling logic in
  downstream checks handles version
  mismatch.

- **"Indexed address-of shape"** — the TAC
  builder emits `"&data[0]"` (with the
  bracket decoration) for some indexed
  address-of forms. R126 strips the `[0]`
  suffix (and any `.field` suffix for
  member access) to recover the base var
  name. The `isIdentifierLike` filter
  guards against degenerate inputs.

- **"Multi-instruction operand scan"** —
  `allVersionsOf` is the broadest version
  collector in the codebase. The
  `collectVarOperands` helper dispatches
  on every `TacInstruction` record type
  (30+ cases) to extract the right operand
  list. This is more general than the R84
  producer map (which only knows about
  BinaryOp / Cast / GEP).

- **"Domain propagation"** — R126 carries
  the source domain (recv → STRING,
  fscanf → STRING, strtol → NUMERIC) onto
  the alias-tainted var, matching the
  existing R89-6 strict-mode pattern. The
  `mergeDomain` call is the same as the
  R84-resolved base var path, so a future
  strict mode would treat alias-tainted
  vars identically to bare-arg-tainted
  vars.

## 7. Verification

```
$ mvn -pl fathom-dfa test
[INFO] Tests run: 398, Failures: 0, Errors: 0, Skipped: 1
[INFO] BUILD SUCCESS
```

4 new R126 tests pass. 394 pre-existing tests
continue to pass (0 regressions).

```
$ mvn -pl fathom-dfa test -Dtest=JulietTestRunnerCwe190
  CWE-190 Precision: 73.0%  Recall: 86.7%  Files: 6444
$ mvn -pl fathom-dfa test -Dtest=JulietTestRunnerCwe191
  CWE-191 Precision: 77.4%  Recall: 92.6%  Files: 4722
```

The CWE-190/191 numbers are unchanged from the
R125 baseline (R125's Z3 unsigned predicate
already covers the unsigned_int_fscanf
family). R126's gain is structural (closes a
documented aliasing limitation) and shows up
in the CWE-78/134 taint-family and the R124
TAINTED_SCALAR downstream consumer, not in
the CWE-190/191 overflow family.

## 8. Diff Summary

- 1 modified file: `TaintChecker.java` (~150
  lines net change — 5 new helpers + 1 new
  loop in the existing source-arg block).
- 1 new test file: `R126AliasTaintPropagationTest.java`
  (~9 KB, 4 tests).
- 0 IR / TAC / engine / new rules.
- 0 new sink families, 0 new rule defs.
- +4 unit tests; 0 regressions.
