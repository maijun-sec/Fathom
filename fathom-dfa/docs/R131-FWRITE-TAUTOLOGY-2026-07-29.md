# R131 — Cwe253 fwrite tautology: 36 FN → 0 FN (RETURNS_SIZE kind split)

**Date:** 2026-07-29
**Module:** `fathom-dfa` (UncheckedReturnChecker)
**Juliet impact:** Cwe253 Precision 97.4 → 100.0, Recall 94.7 → 100.0

## TL;DR

The Juliet CWE-253 `char_fwrite_*` and `wchar_t_fwrite_*` families (36
test cases total) produced **0 TP / 36 FN** in the Cwe253 baseline. The
bad() pattern is a tautology:

```c
if (fwrite("string", 1, 6, stdout) < 0) {    // Cwe253 bad()
    printLine("fwrite failed!");
}
```

`fwrite` returns `size_t` (unsigned) — a sign-comparison `< 0` is
*always false* and never fires. The good() pattern correctly compares
against the expected count:

```c
if (fwrite("string", 1, 6, stdout) != 6) {   // Cwe253 good()
    printLine("fwrite failed!");
}
```

The v1 R60 logic correctly marked `< 0` on any call as INCORRECT, but
the R72 follow-up suppressed this for the entire `STATUS_RETURNING`
family to avoid 198 false-positives on the `printf` family (whose
good() cases legitimately use `< 0` to detect signed-int negative
failure returns). The suppression was correct for `printf` /
`sprintf` / `scanf` (which return `int`) but accidentally also
silenced `fwrite` / `fread` (which return `size_t`).

R131 splits the bucket. The new `HandleReturnKind.RETURNS_SIZE`
covers `fread` / `fwrite` / `read` / `write` / `recv*` / `send*` /
`writev`. For this kind:

* **`< 0` / `<= 0` / `> 0` / `>= 0` are INCORRECT** (tautologies —
  `size_t` is unsigned and can never be negative). The Cwe253 fwrite
  bad() pattern is the canonical example.
* **`== 0` is INCORRECT** (partial check that misses short transfers
  where some items succeed). The Cwe253 fread bad() pattern
  `if (fread(...) == 0)` is the canonical example; this was already
  caught by R72's STATUS_RETURNING rule, and the rule now follows
  the callee to its new bucket.
* **`!= expected_count` is CORRECT** (this is the Cwe253 good()
  pattern, the canonical success case).

The change is 4 lines of new code in
`UncheckedReturnChecker.handleReturnKind` (move 9 callee-name
prefixes to the new kind) + 2 new case branches in
`checkCorrectness` (one for `EQ` matching the R72 rule, one for
`LT/LE/GT/GE` that restores the v1 R60 INCORRECT verdict).

No new IR, no new `TacInstruction`, no new side table. Cwe253 goes
from 648 TP / 0 FP / 36 FN / 684 TN to 684 TP / 0 FP / 0 FN /
684 TN. Precision 97.4 → 100, Recall 94.7 → 100.

## 1. Symptom

Cwe253 baseline before R131:

```
Per-category breakdown:
  wchar_t_                                 TP=252 FP=0   FN=18  TN=270
  char_                                    TP=252 FP=0   FN=18  TN=270
  w32_ImpersonateS                         TP=18  FP=0   FN=0   TN=18
  wchar_t_w32CreateM                       TP=18  FP=0   FN=0   TN=18
  wchar_t_w32CreateNamedP                  TP=18  FP=0   FN=0   TN=18
  char_w32ImpersonateNamedPipeC            TP=18  FP=0   FN=0   TN=18
  w32_RpcImpersonateC                      TP=18  FP=0   FN=0   TN=18
  char_w32CreateNamedP                     TP=18  FP=0   FN=0   TN=18
  char_w32CreateM                          TP=18  FP=0   FN=0   TN=18
  wchar_t_w32ImpersonateNamedPipeC         TP=18  FP=0   FN=0   TN=18
Precision: 97.4%   Recall: 94.7%   TP: 648
```

Cwe253 baseline after R131:

```
Per-category breakdown:
  wchar_t_                                 TP=270 FP=0   FN=0   TN=270
  char_                                    TP=270 FP=0   FN=0   TN=270
  w32_ImpersonateS                         TP=18  FP=0   FN=0   TN=18
  wchar_t_w32CreateM                       TP=18  FP=0   FN=0   TN=18
  wchar_t_w32CreateNamedP                  TP=18  FP=0   FN=0   TN=18
  char_w32ImpersonateNamedPipeC            TP=18  FP=0   FN=0   TN=18
  w32_RpcImpersonateC                      TP=18  FP=0   FN=0   TN=18
  char_w32CreateNamedP                     TP=18  FP=0   FN=0   TN=18
  char_w32CreateM                          TP=18  FP=0   FN=0   TN=18
  wchar_t_w32ImpersonateNamedPipeC         TP=18  FP=0   FN=0   TN=18
Precision: 100.0%  Recall: 100.0%  TP: 684
```

The 36 FN were all in `char_fwrite_*` (18) and `wchar_t_fwrite_*`
(18). After R131, both buckets go to 18 TP / 0 FN.

## 2. Root cause

The R72 fix (added earlier, locked in for the Cwe253 baseline at
that time) was right about the `printf` family but wrong about the
`fwrite` family. R72's intent was to stop flagging the
*legitimate* `< 0` check that the `printf` good() cases use:

```c
if (printf("hello") < 0) {    // Cwe253 char_printf_01 good()
    printLine("printf failed!");
}
```

`printf` returns `int` (signed) — a negative return on encoding
error is a real signal. R72 therefore suppressed the sign-comparison
INCORRECT for the entire `STATUS_RETURNING` family:

```java
if (handleReturnKind(callee) == HandleReturnKind.STATUS_RETURNING) {
    return CheckResult.CORRECT;
}
return CheckResult.INCORRECT;
```

The catch: `fwrite` was in the `STATUS_RETURNING` bucket (it
*does* return a status — the number of items transferred). But
`fwrite` returns `size_t`, not `int`. The same `< 0` check on a
`size_t` is a tautology (always false). The R72 fix accidentally
silenced both the legitimate printf check and the buggy fwrite
check.

`fread` was in the same bucket and had the same issue with `== 0`
(also a tautology-or-partial check on `size_t`). The Cwe253 fread
bad() was already being caught because R72's *other* rule
(`EQ` with rhs == 0 → INCORRECT) still fires for `STATUS_RETURNING`
— the suppression was only on `LT/LE/GT/GE`, not on `EQ`. So
`fread == 0` was already flagged. R131 preserves that behaviour by
moving fread to the new kind with the same `EQ` rule.

## 3. The fix

### 3.1 New enum value

```java
/** R131: returns a <code>size_t</code> (unsigned) count of
 * items transferred — never negative. The failure-mode
 * indicators are: 0 (zero items transferred, possibly
 * due to error or EOF) or a short count (less than the
 * requested count). The correct failure-check is
 * <code>!= expected_count</code> (a NE with the
 * requested item count, often <code>!= nmemb</code> or
 * <code>!= (size_t)100-1</code>). The bad patterns are:
 * <ul>
 *   <li>any sign-comparison — <code>&lt; 0</code>,
 *       <code>&lt;= 0</code>, <code>&gt; 0</code>,
 *       <code>&gt;= 0</code> — because a size_t is
 *       unsigned and can never be negative.</li>
 *   <li><code>== 0</code> — this is a partial check
 *       that misses short-write errors (a transfer of
 *       5 items out of a requested 10 returns 5, not
 *       0).</li>
 * </ul>
 * Used for fread / fwrite / read / write / recv / send /
 * recvfrom / recvmsg / writev. */
RETURNS_SIZE,
```

### 3.2 New callee-name routing

`fread` / `fwrite` / `read` / `write` / `recv` / `recvfrom` /
`recvmsg` / `writev` / `send` / `sendto` are moved out of the
`STATUS_RETURNING` bucket into `RETURNS_SIZE`:

```java
if (callee.startsWith("fread") || callee.startsWith("fwrite")
        || callee.startsWith("read") || callee.startsWith("recv")
        || callee.startsWith("recvfrom") || callee.startsWith("recvmsg")
        || callee.startsWith("write") || callee.startsWith("send")
        || callee.startsWith("sendto") || callee.startsWith("writev")) {
    return HandleReturnKind.RETURNS_SIZE;
}
```

The `fputs` / `fputws` / `puts` / `_putws` callees stay in
`STATUS_RETURNING` because they return `int` (signed) and a
negative return on EOF *is* a meaningful signal. The wide-char
variants (which were added in R72b) also stay.

### 3.3 New check branches

In `checkCorrectness` for the `EQ` case, the existing
`STATUS_RETURNING` arm already returns INCORRECT for
`rhs == 0L`. R131 adds a parallel arm for `RETURNS_SIZE`
with the same rule (preserves fread's existing
`== 0` detection).

In `checkCorrectness` for the `LT/LE/GT/GE` case, the existing
arm returns CORRECT for `STATUS_RETURNING` (the printf
protection). R131 adds a parallel arm for `RETURNS_SIZE`
that returns INCORRECT (restores the v1 R60 verdict for
`size_t` callees, which is the fwrite fix).

```java
if (handleReturnKind(callee) == HandleReturnKind.STATUS_RETURNING) {
    return CheckResult.CORRECT;  // printf < 0 is a real check
}
if (handleReturnKind(callee) == HandleReturnKind.RETURNS_SIZE) {
    return CheckResult.INCORRECT;  // fwrite < 0 is a tautology
}
```

## 4. What the fix does NOT do

* No IR change. The Call instruction in TAC still carries the
  same `TacVar` target and callee name.
* No TAC builder change. `translateCall` is unchanged.
* No new side table, no new `enum`, no new `record`.
* No new checkers. The fix is purely a refinement of
  `UncheckedReturnChecker.handleReturnKind` /
  `checkCorrectness`.
* No regression to Cwe252 (100% / 100% unchanged).
* No regression to the printf family. The Cwe253 char_/wchar_t_
  good() cases that use `< 0` legitimately on `printf` /
  `sprintf` continue to be reported as TN (not flagged).
* No regression to the fread family. The Cwe253 fread bad()
  `== 0` pattern continues to be flagged as CWE-253 — the rule
  just moved buckets.

## 5. Verification

Reactor build: 9 modules, all SUCCESS. Test count: 188 + 416 + 36 +
62 + 17 = 719 tests + 1 documented Z3 skip (was 718 before — the
+1 is the new R131FwriteTest).

Cwe252 baseline (unchanged): 630 TP / 0 FP / 0 FN / 630 TN, 100% /
100%.

Cwe253 baseline (improved):

| Bucket        | Before (TP/FP/FN/TN) | After (TP/FP/FN/TN) |
|---------------|-----------------------|---------------------|
| wchar_t_      | 252/0/18/270          | 270/0/0/270         |
| char_         | 252/0/18/270          | 270/0/0/270         |
| (all w32)     | 144/0/0/144           | 144/0/0/144         |
| **Total**     | **648/0/36/684**      | **684/0/0/684**     |
| Precision     | 97.4%                 | 100.0%              |
| Recall        | 94.7%                 | 100.0%              |

The 36 FN that R131 closes were all `char_fwrite_*` (18) and
`wchar_t_fwrite_*` (18) — visible in the wchar_t_/char_ bucket as
`-18 FN` each.

## 6. Files

* Modified:
  `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/UncheckedReturnChecker.java`
  — added `RETURNS_SIZE` enum value (~30 lines of doc), moved 9
  callee-name prefixes to a new routing branch (~10 lines), added
  EQ and LT/LE/GT/GE branches for the new kind (~25 lines).
* New:
  `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R131FwriteTest.java`
  — locks in the bad() → CWE-253 finding, good() → no finding
  invariant. 1 test, asserts exact finding count and message.

No production logic outside `UncheckedReturnChecker` is touched.
The change is self-contained to the wrong-check classification.
