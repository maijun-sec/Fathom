# R434 (2026-08-09) — CWE-78 _84 (C++ class ctor/dtor) — FINDINGS ONLY

## Background

R426 (2026-08-09) confirmed CWE-78 _84 family fires 0/8 in
fathom-dfa. R426's diagnostic loaded only the 84a.cpp (caller)
file; the 84_bad.cpp (ctor + dtor implementations) was missing
from the analysis.

R434 re-investigates with **both files loaded** to confirm the
R246 + R432 fixes also don't help when the ctor/dtor bodies are
actually in the program.

## Investigation

### 1. Full-load diagnostic (R434Cwe78Variant84FullLoadTest)

Loads both 84a.cpp AND 84_bad.cpp into the same TAC store so the
ctor (`CWE78_..._84_bad(dataCopy)`) and dtor
(`~CWE78_..._84_bad()`) functions are in the program.

Iterates all 8 source × sink combinations available in s01.

**Result: 0/8 fire.** Same as R426's 84a-only load. The
additional ctor/dtor bodies do not change the outcome.

### 2. IR dump of ctor + dtor (R434Cwe78Variant84IrDumpTest)

Dumps the full IR for `_84a.cpp` + `_84_bad.cpp` together.

#### Caller `bad()` (84a.cpp)

```tac
[1] dataBuffer_0 = alloca char[100], dataBuffer
[2] dataBuffer_0 = COMMAND_ARG2_0
[3] data_1 = dataBuffer_0
[4] nop
[5] alloc_0 = new CWE78_..._84_bad(data_1)
[6] badObject_0 = alloc_0
[7] delete badObject_0
[8] nop
[9] return
```

The ctor call is `new CWE78_..._84_bad(data_1)`. The
`data_1` local is passed as the ctor arg `dataCopy`.

#### Ctor `CWE78_..._84_bad(dataCopy)` (84_bad.cpp)

```tac
[1] data_0 = dataCopy_0   // <-- this->data = dataCopy
...
[5] call_6 = recv_0(connectSocket_1, cast_1, binop_5, 0)  // SOURCE
```

The ctor body has `data_0 = dataCopy_0` at the top (which
**should** be `this->data = dataCopy`, but the TAC builder
lowered it to a plain Assign), followed by the recv() source
that overwrites `data_0` (the pointer, not the pointee).

#### Dtor `~CWE78_..._84_bad()` (84_bad.cpp)

```tac
[1] cast_0 = (int*) 0
[2] call_0 = execlp_0(COMMAND_INT_0, COMMAND_INT_0, COMMAND_ARG1_0, COMMAND_ARG3_0, cast_0)
[3] nop
[4] return
```

The sink is `execlp(... COMMAND_ARG3_0, ...)`. The fourth arg is
`COMMAND_ARG3_0` — a **constant** in the IR. The original C++
source uses `COMMAND_ARG3` which is a macro defined as `data` in
the .h file (`#define COMMAND_ARG3 data`). After preprocessing,
`COMMAND_ARG3` becomes the identifier `data` (i.e. `this->data`
in the dtor's scope). But the TAC builder emitted it as a
constant named `COMMAND_ARG3_0`, not as a `this->data` field
reference.

## Why R246 + R432 don't help

### R246 (implicit-this field chain)

R246 covers `obj.field = ...` patterns where the IR has a
`field_*` temporary or a clear field marker. In the _84 IR:

- Ctor's `data_0 = dataCopy_0` has target name `data`, not
  `field_*`, so R246 doesn't recognise it as `this->data = ...`.
- Dtor's `COMMAND_ARG3_0` is a constant, not a field reference.
  R246 can't even see the `data` field.

### R432 (global-taint pre-scan)

R432 marks globals whose writer has a taint source call. In
_84, the ctor has recv (a source), but the ctor's `data_0` is a
local, not a global. The R432 mechanism operates on global vars
in `knownGlobalVarNames`, not on class fields. R432 also doesn't
help with the dtor because the dtor's sink arg is a constant
(`COMMAND_ARG3_0`), not a `this->data` field reference.

## Why this is multi-round (R434 conclusion)

A correct fix requires **proper C++ class support** in three
places:

1. **TAC builder** must recognise `this->field = ...` and
   `... = this->field` as field accesses, lowering them to a
   distinguishable form (e.g. `field_X = ...` target with a
   `this` marker on the field).

2. **Macro expansion** must preserve field-reference semantics.
   `#define COMMAND_ARG3 data` should expand to `this->data` (or
   equivalent field access) inside a member function, not to a
   bare `data` identifier.

3. **Cross-function taint flow through ctor/dtor** must track:
   - Caller's `data_1` (the local) → ctor's `data_0` (`this->data`)
     via the ctor's first Assign
   - Ctor's recv taints `data_0` (the local, which is the
     `this->data` field by SSA equivalence)
   - Caller's `delete` triggers the dtor
   - Dtor reads `this->data` (which is `data_0`, the same SSA
     value as the ctor's `data_0`) → dtor's sink arg

This is a multi-round fix requiring TAC builder changes, a
C++-aware preprocessor step, and an update to
`TaintAnalysis.traceIntoCallee` for ctor/dtor calls.

## Cumulative state

CWE-78 R432 → R434:
- TP: 4440 → 4440 (0 Δ, 0 fire)
- 0 regression

## Artifacts

- `R434Cwe78Variant84FullLoadTest.java` — 0/8 fire, 3.8s
- `R434Cwe78Variant84IrDumpTest.java` — IR dump showing ctor /
  dtor bodies lowered as plain Assigns + constants
- R246 + R432 confirmed insufficient for the _84 family
- Multi-round fix deferred; not a Cycle 10 candidate
