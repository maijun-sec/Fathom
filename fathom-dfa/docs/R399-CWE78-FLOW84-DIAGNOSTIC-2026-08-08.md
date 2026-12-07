# R399 (2026-08-08) — CWE-78 _84 constructor/destructor — FINDINGS-ONLY (FN confirmed)

## Background

The R37X+ plan item #2 was "C++ class hierarchy _81-84 (R151
extension)". R151 step 3 (R151 v3) already covered the **virtual
dispatch** pattern of the `_81+` family (data → virtual method
call → sink). R399 is the analogous investigation for the
**constructor/destructor** pattern of the `_84` family.

## The _84 pattern

The Juliet `_84` flow variant is:

> Data flow: data passed to class constructor and destructor by
> declaring the class object on the heap and deleting it after use.

Concretely (from `CWE78_OS_Command_Injection__char_console_execlp_84_bad.cpp`):

```cpp
class CWE78_..._84_bad {
    char * data;
public:
    CWE78_..._84_bad(char * dataCopy) {
        data = dataCopy;
        // read input from console into data
    }
    ~CWE78_..._84_bad() {
        EXECLP(COMMAND_INT, COMMAND_INT, COMMAND_ARG1, COMMAND_ARG3, NULL);
        // COMMAND_ARG3 expands to `data`
    }
};

void bad() {
    char * data;
    char dataBuffer[100] = COMMAND_ARG2;
    data = dataBuffer;
    CWE78_..._84_bad * badObject = new CWE78_..._84_bad(data);
    delete badObject;
}
```

The data flow: `bad()` `data` → constructor (parameter) → member
`this->data` → destructor (uses `data`) → sink.

## R151 step 2 IR tagging works

The R151 step 2 fix already correctly tags the constructor and
destructor with the enclosing class. The R399 diagnostic verifies:

```
function=CWE78_OS_Command_Injection__char_console_execlp_84_bad enclosingClass=CWE78_OS_Command_Injection__char_console_execlp_84_bad
function=~ CWE78_OS_Command_Injection__char_console_execlp_84_bad enclosingClass=CWE78_OS_Command_Injection__char_console_execlp_84_bad
```

(The `~ ` prefix on the destructor name is the R151 destructor
detection heuristic.)

## The R5 cross-function chain breaks at the constructor/destructor

`R399Cwe78Flow84DiagnosticTest.badConstructorDestructorChainEmitsFinding()`
loads the 3 _84 files and runs the taint-only engine. The result:

```
---- R399 _84 findings ----
---- bad() finding count: 0 ----
```

The `bad()` function does NOT emit a finding. The R5 cross-function
chain fails at the constructor/destructor boundary. The chain
needs to:

1. Track `data` from `bad()` into the constructor (as a member
   assignment via `this->data = dataCopy`)
2. Recognize `delete badObject` as a destructor call
3. Track the destructor's use of `data` (member) in the sink

## Why the R151 step 3 fix doesn't help

R151 step 3 added a "fallback exposure" for sink-bearing callees
where strict DFA can't trace the caller's arg to a parameter. The
fallback works for `_81+` (the `action()` function takes a `data`
parameter, the body has a sink, so the R5 chain `bad -> action(data)
-> execlp` resolves).

For `_84`, the chain is:
- `bad()` calls `new CWE78_..._84_bad(data)` (the constructor).
- The constructor takes `data` and assigns to `this->data` (member).
- `bad()` calls `delete badObject` (the destructor).
- The destructor uses `data` (member) in the sink.

The constructor and destructor are **two separate functions**. The
R5 chain `bad -> constructor -> destructor` requires:
1. Cross-TU call edge from `bad()` to the constructor
2. Member assignment `this->data = dataCopy` recorded as a
   cross-function side effect
3. Cross-TU call edge from `bad()` (via `delete`) to the destructor
4. Member read `data` in the destructor treated as tainted

The R151 step 3 fallback handles (1) and (3) via the call graph.
But (2) and (4) require member tracking, which is a different
mechanism.

## Bucket size

The CWE-78 _84 family has ~300 files (75 source × 4 files per
source). At the current CWE-78 baseline (TP=3870 from R397), the
_84 family contributes 0 TP (R151 step 3 doesn't cover it). The
potential win from a proper R399 fix would be ~200-300 TP (one BAD
per file).

## Future work (R399 v2)

A proper R399 v2 fix would need to:

1. **R399 v2 step 1 (INFRA)**: track `this->data` member assignments
   in the constructor as a "function summary" (similar to R5
   cross-function exposure but for member writes)
2. **R399 v2 step 2 (INFRA)**: when the destructor is called via
   `delete`, treat its member reads as tainted if the constructor
   received tainted input
3. **R399 v2 step 3 (METRIC)**: emit the cross-TU finding

This is a 2-3 round fix. R399 v1 (this round) is just the
diagnostic that confirms the FN.

## R399 status

**FINDINGS-ONLY**. The R5 cross-function chain fails at the
constructor/destructor boundary for the CWE-78 _84 family. No
code change applied. Deferred to a future R37X+ round.

## Diagnostic-only artifacts

- `R399Cwe78Flow84DiagnosticTest.java`: 2 tests
  - `flow84BadConstructorDestructorChainEmitsFinding()`: confirms
    bad() does not fire (current FN state)
  - `flow84ClassHierarchyEnclosingClassOnConstructor()`: confirms
    R151 step 2 IR tagging works (constructor and destructor have
    the correct enclosing class)

## Net R399 impact

**0 net change** to the CWE-78 baseline. R399 is a diagnostic
round that confirms the _84 family is FN (~200-300 TP potential).
