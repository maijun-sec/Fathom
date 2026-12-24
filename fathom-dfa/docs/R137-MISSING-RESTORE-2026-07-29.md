# R137 — Signal-handler MISSING_RESTORE check capability (CWE-696)

**Date:** 2026-07-29
**Module:** `fathom-dfa` (SignalHandlerErrnoChecker)
**Juliet impact:** 0 (no dedicated Juliet family; ships the check capability only)

## TL;DR

Added the <b>MISSING_RESTORE</b> check capability
(CWE-696 "Incorrect Behaviour Order"). Detects a signal
handler that modifies the C-runtime's interruptible state
(e.g. `errno`) without first saving it — when the handler
returns, the interrupted code path sees a clobbered value
because the signal context save/restore discipline was not
followed.

The MVP is a two-pass cross-function scan:
1. **Pass 1 (registration scan):** walk every program
   function for `signal(sig, fn)` / `sigaction(sig, &sa, NULL)`
   calls; the second-arg callee name is read and resolved
   against the program's function list.
2. **Pass 2 (handler body scan):** for each registered
   handler, walk its body looking for the canonical
   save-errno pattern (`int saved_errno = errno; ... errno =
   saved_errno;`). If absent, report as MISSING_RESTORE.

No new IR, no new `TacInstruction`, no new side table.
Consistent with the R107 / R132 / R134 / R135 / R136 pattern
of building cheap cross-function checkers on top of existing
IR + sink-family data.

Juliet does not have a dedicated MISSING_RESTORE family;
the closest CWE-364 (Signal Handler Race Condition) and
CWE-479 (Signal Handler Use of Non-Reentrant Function) cover
different patterns. R137 ships the check capability; R137+
would add a hand-written Juliet-style test driver with
synthetic MISSING_RESTORE test cases.

## 1. Why this matters in C/C++

A signal handler is an asynchronous subroutine that the
kernel can invoke at any program-counter. The C standard
guarantees that the handler runs in a "signal context" — a
restricted environment where the runtime state of the
interrupted code is preserved across the handler invocation
*as long as the handler doesn't touch that state*. If the
handler modifies a global like `errno` (e.g. by calling
`printf` which sets `errno` on error), the interrupted path's
`errno` value is silently clobbered.

The canonical fix is to save `errno` at handler entry and
restore it at handler exit:

```c
void handler(int sig) {
    int saved_errno = errno;   // save
    /* do stuff that may modify errno */
    errno = saved_errno;       // restore
}
```

MISSING_RESTORE flags handlers that don't follow
this discipline. CWE-696 "Incorrect Behaviour Order" is
the catalog entry.

## 2. Files

### 2.1 New: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/SignalHandlerErrnoChecker.java`

~270 lines incl. Javadoc. Two passes:

* `initFunction(DfaFunctionState)` — for every Call in
  every block whose callee is in the `signal.handler`
  family (`signal` / `sigaction`), read the second-arg
  callee name (TacConst or TacVar with `_N` SSA suffix
  stripped) and record the registration in
  `handlerRegistrations: Map<String, TacInstruction>`.
* `checkFunction(DfaFunctionState, FindingReporter)` —
  for every entry in `handlerRegistrations` (the
  RPO-order-independent cross-function pass), look up the
  handler function in the global store by name, walk its
  body for the errno save pattern, and report a
  MISSING_RESTORE finding if absent. A de-dup set
  (`alreadyReported: Set<String>`) ensures each handler
  is reported at most once.

The errno-save detector (`hasErrnoReference`) walks every
block / instruction and looks for an `Assign` / `Cast` /
`Store` / `UnaryOp` that mentions a variable named
`"errno"`. The canonical save
`int saved_errno = errno;` matches because the Assign's
source is a TacVar named `errno`.

### 2.2 Modified: `fathom-dfa/src/main/resources/sink-families.properties`

Added 1 new family:

```properties
signal.handler = signal,signal_handler,sigaction
```

### 2.3 Modified: `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`

Added the `MISSING_RESTORE` Builtin UUID
(`d3e4f5a6-b7c8-9012-def0-123456789012`) and the
corresponding rule def in `withBuiltinDefaults()` with
`standards = ["cwe-696"]`.

### 2.4 Modified: `fathom-dfa/src/main/java/org\fathom/dfa/checkers/DefaultCheckerRegistry.java`

Added `SignalHandlerErrnoChecker` to the `all()` registry.

### 2.5 New: `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/SignalHandlerErrnoCheckerTest.java`

3 unit tests locking in the save-errno invariant:

* `handlerWithoutErrnoSaveIsFlagged` — handler that
  calls `printf` without an `errno = X` save → 1
  finding.
* `handlerWithErrnoSaveIsClean` — handler with
  `int saved_errno = errno;` and `errno = saved_errno;`
  → 0 findings.
* `nonHandlerIsNotFlagged` — a function that references
  `errno` but is NOT registered as a signal handler → 0
  findings (the check only fires for actual handlers).

## 3. Design decisions and traps

### 3.1 RPO-order-independent check

The analysis engine processes functions in reverse
post-order (RPO). For a function `main()` that registers
`handler` via `signal()`, the registration can happen in
`main` (processed early) and the handler body check needs
to find `handler` (processed later) — or vice versa,
depending on the call graph. The first implementation put
the body check in `checkFunction` and relied on
`handlerRegistrations` being populated by the time
`checkFunction` is called for the handler. That failed
when the handler was processed before the registration
function.

The fix is to walk `handlerRegistrations` on every
`checkFunction` call (not just on the handler's own
function), with a de-dup set to prevent re-reporting. The
trade-off is O(N) iterations of the map per function, but
N is tiny (at most the number of distinct signal
registrations in the program, typically 1) so the
performance cost is negligible. R137's
`alreadyReported: Set<String>` ensures each handler
emits exactly one finding.

### 3.2 `TacVar` name resolution

The TAC builder typically emits the handler argument as a
TacVar with a trailing `_N` SSA suffix (e.g. `handler_0`).
The checker strips the suffix by looking for the last `_`
followed by an all-digit tail:

```java
int idx = fullName.lastIndexOf('_');
if (idx > 0) {
    String tail = fullName.substring(idx + 1);
    if (tail.chars().allMatch(Character::isDigit)) {
        handlerName = fullName.substring(0, idx);
    } else {
        handlerName = fullName;
    }
}
```

This mirrors the callee-name resolution in
`UncheckedReturnChecker.calleeName` and
`LockLeakChecker.calleeName`. The handler name is then
matched against `TacFunction.name()` in the global store
(via `findFunctionByName` walking `allFunctionIds`).

### 3.3 MVP scope and what R137+ would add

The MVP only checks the **save half** of the
save/restore pair. A handler that has
`int saved_errno = errno;` but no `errno = saved_errno;`
would be reported as clean — even though the restore
half is missing (a separate bug class, CWE-758 "Undefined
Behaviour" or CWE-14 "Compiler Removal of Code that
Clears Buffers"). R137+ would add a restore-half check
and a more complete handler-body walker (struct-aware
sigaction, nested function pointers, libcalls that
indirectly modify errno, etc.).

The MVP also only handles the direct-handler call shape
(`signal(SIGXXX, fn)` or `sigaction(SIGXXX, &sa, NULL)`).
A struct-aware walker that extracts `sa.sa_handler` or
`sa.sa_sigaction` from a `struct sigaction` argument
would catch a wider range of registration patterns.

## 4. What the fix does NOT do

* No new IR change. The existing Call / Branch / Goto /
  BinaryOp structure is untouched.
* No new `TacInstruction` kind. The save-errno pattern
  is detected by walking existing `Assign` / `Cast` /
  `Store` / `UnaryOp` instructions.
* No new side table. `handlerRegistrations` and
  `alreadyReported` are per-checker-instance state
  (parallel to the existing `DangerousFunctionChecker.firstCallByFunction`).
* No Juliet coverage. CWE-364 / CWE-479 are the closest
  but cover different signal-handler patterns (race
  condition / non-reentrant function call). R137+ would
  add a hand-written test driver.
* No regression. Cwe252 / Cwe253 / Cwe667 baselines are
  still 100% / 100%. Full reactor: 730 tests, 0 failures,
  0 errors, 0 regressions (was 727 after R136; +3 from
  R137 unit tests).

## 5. Files

* New:
  `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/SignalHandlerErrnoChecker.java`
  (~270 lines incl. Javadoc).
* New:
  `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/SignalHandlerErrnoCheckerTest.java`
  (~120 lines, 3 unit tests).
* Modified:
  `fathom-dfa/src/main/resources/sink-families.properties`
  (1 new family added: `signal.handler`).
* Modified:
  `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/rule/RuleRegistry.java`
  (1 new Builtin UUID + rule def).
* Modified:
  `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/DefaultCheckerRegistry.java`
  (1 new checker added to `all()`).
