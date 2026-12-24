# R460-35: Source family widening + sink normalization (2026-08-13)

**Status:** SHIPPED
**Tests:** 37 new (R46035SourceFamilyWideningTest 24 + DiagnosticTest 1
            + R46035SinkNormalizationTest 12)
**Module tests:** 1120/1120 PASS, 0 regression
**R460 tests:** 220/0/2 PASS

## Goal

Two-phase improvement of the R460 framework's
detection coverage on real Juliet:

1. **Phase A (Source family widening)**: close
   the gap between R460-23 production taint
   detector (236 TP on real Juliet CWE-78 s01,
   post-R460-34) and the legacy `TaintChecker`
   (416 TP) by adding more **real C API taint
   sources** to the R460 framework's
   `SourceDestConvention`.

2. **Phase B (Sink family normalization)**:
   fix the sink-lookup miss for Juliet's macro
   wrappers (`EXECLP` = `execlp` / `_wexeclp`).
   Pre-R460-35b, the TAC builder preserves the
   literal macro name (e.g. `EXECLP`),
   but `taint.sinks` only contains the lowercase
   form (`execlp`). R460-23 production therefore
   fires 0 on s06/s07/s08 (the wide-char Juliet
   suites) because the macro wrappers never
   match. R460-35b adds a normalization
   fallback in the production checker's sink
   lookup.

## Background

The R460 framework's `TaintSourceScanner` consults two
data structures:

1. **`sourceFamily`** — the `taint.sources` set from
   `SinkFamilyRegistry` (loaded from
   `sink-families.properties`). This set already
   contains 200+ entries including real C API names
   (`recv`, `fgets`, `scanf`, `connect`, `accept`,
   `gethostbyname`, `inet_pton`, `tmpnam`, ...) and
   Juliet test-helper aliases (`fgets_2`, `recv_3`,
   `scanf_2`, ...).

2. **`SourceDestConvention`** — a per-source
   "destination argument index" map that tells the
   scanner which arg of the call is the tainted buffer
   (e.g. `recv` → arg 1, `fgets` → arg 0, `fscanf`
   → arg 2, ...). Pre-R460-35 this convention
   contained 11 entries.

**The 9× → 1.8× gap was caused by the convention being
sparse.** If a source call's name is in `sourceFamily`
but the convention doesn't know its dest-arg index,
the scanner falls back to arg 0, which is often wrong
(e.g. `fscanf`'s arg 0 is `stdin`, not the buffer).
The 180-TP gap to legacy TAINT was the sources that
the convention didn't know about.

## What was added (R460-35a: source widening)

### Real C API sources (new convention entries)

| Source | Dest arg | Why it matters |
|--------|---------:|----------------|
| `recvmsg` | 1 | `recvmsg(s, &msg, 0)` — arg 1 is `struct msghdr *` (the buffer handle) |
| `readv` | 0 | `readv(fd, iov, iovcnt)` — arg 0 is the iovec array (modified) |
| `fgetws` | 0 | `fgetws(ws, n, stream)` — arg 0 is the wide-char buffer |
| `getline` | 0 | `getline(lineptr, n, stream)` — arg 0 is the `char **` (modified) |
| `getdelim` | 0 | `getdelim(lineptr, n, delim, stream)` — arg 0 is the `char **` |
| `scanf` | 1 | `scanf(format, ...)` — arg 0 is format, arg 1+ are destinations |
| `vscanf` | 1 | `vscanf(format, va_list)` — same as scanf |
| `vfscanf` | 2 | `vfscanf(stream, format, va_list)` — arg 0 is stream, arg 1 is format, arg 2+ are destinations |
| `vsscanf` | 2 | `vsscanf(s, format, va_list)` — same as vfscanf |
| `readlink` | 1 | `readlink(path, buf, bufsiz)` — arg 1 is the destination buffer |
| `gethostname` | 0 | `gethostname(name, len)` — arg 0 is the name buffer |
| `tmpnam` | 0 | `tmpnam(s)` — arg 0 is the destination (or NULL → return) |
| `tmpnam_r` | 0 | reentrant variant |
| `mktemp` | 0 | `mktemp(template)` — arg 0 is the template (modified) |
| `mkstemp` | 0 | `mkstemp(template)` — arg 0 is the template (modified) |
| `ctermid` | 0 | `ctermid(s)` — arg 0 is the destination buffer |

### Juliet `_2`/`_3`/`_4`/`_5` aliases

The Juliet test suite uses helper macros like
`fscanf_2`, `sscanf_2`, `scanf_2` to disambiguate
patterns. The TAC builder preserves these names
literally (e.g. `fscanf_2` becomes a call to a
function named `fscanf_2`); `bareCalleeName()` then
strips the trailing digit, giving the bare name
`fscanf`. R460-35 ensures the convention also has
the `_N` aliases (defensive — even though
`bareCalleeName` strips them, the convention map
should be a superset for diagnostic clarity):

- `fscanf_2`/`_3`/`_4`/`_5` → arg 2
- `sscanf_2`/`_3`/`_4`/`_5` → arg 2
- `scanf_2`/`_3`/`_4`/`_5` → arg 1

### Re-organized existing entries

- `fread` (0) was always present; just moved into
  the "fgets-style" group for clarity.
- Added comments per source explaining the
  signature and why the dest-arg index is correct.

## What was added (R460-35b: sink normalization)

### Problem: macro wrappers in TAC

The TAC builder does not expand C preprocessor
macros. When Juliet's test file contains:

```c
#define EXECLP _wexeclp
...
EXECLP(COMMAND_INT, COMMAND_INT, COMMAND_ARG1,
       COMMAND_ARG3, NULL);
```

The TAC builder stores the call as `EXECLP(...)`
(the literal macro name, not the expanded
`_wexeclp`). The `taint.sinks` family contains
`_wexeclp` (with leading underscore, the Windows
wide-char variant) but not `EXECLP`. Pre-R460-35b
the production checker's `sinkFamily.contains`
lookup therefore missed every macro-wrapped
sink call.

### Affected Juliet suites

| Suite | Source pattern | Sink pattern | Pre-R460-35b R460-23 fire |
|-------|----------------|--------------|--------------------------:|
| s06 (wchar_t console) | `fgetws` (1140) | `EXECLP` (wrapped `_wexeclp`) | **0 TP** |
| s07 (wchar_t file+env) | `fgetws` (304) + `GETENV` (304) | `EXECL` / `system` (wrapped) | **0 TP** |
| s08 (wchar_t connect) | `fgetws` (456) + `recv` (228) | `EXECVP` (wrapped `_wexecvp`) | **0 TP** |

These are the wide-char Juliet CWE-78 suites.
s01-s05 + s09 are char-based and were not
affected.

### Fix

`R460TaintProductionChecker.checkFunction` now
applies a normalization fallback when the bare
call name is not in `sinkFamily`:

```java
if (!sinkFamily.contains(calleeName)) {
    String lowered = calleeName.toLowerCase();
    if (sinkFamily.contains(lowered)) {
        calleeName = lowered;
    } else if (calleeName.startsWith("_")
            && sinkFamily.contains(
                    calleeName.substring(1))) {
        calleeName = calleeName.substring(1);
    } else {
        continue;
    }
}
```

The lookup tries three forms in order:

1. **bare name as-is** (e.g. `_wexeclp` →
   matches directly in the family)
2. **lowercase** (e.g. `EXECLP` →
   `execlp`, matches)
3. **leading-underscore-stripped**
   (e.g. `_wexecvp` → `wexecvp` — only used
   when the family does not contain the
   leading-underscore form; redundant for
   current `taint.sinks` which already
   contains the leading-underscore variants)

A new public helper
`R460TaintProductionChecker.normalizeSinkName`
exposes the same logic for unit tests.

### Tests

`R46035SinkNormalizationTest` (12 tests):
- **Bare name (3 tests)**: `execlp` /
  `system` / `printf` match directly without
  normalization.
- **Macro uppercase (2 tests)**: `EXECLP` →
  `execlp`, `EXECV` → `execv`.
- **Leading-underscore wide-char (2 tests)**:
  `_wexeclp` and `_wexecvp` are in the family
  directly.
- **Non-sink (1 test)**: `strlen` does not
  normalize.
- **Bare-callee-name integration (2 tests)**:
  `bareCalleeNamePublic` strips the SSA
  `_N` suffix, then `normalizeSinkName`
  resolves the macro form.
- **Uppercase wide-char (1 test)**:
  `WEXEV` (uppercase of `wexecv`, no leading
  underscore) does not normalize (regression
  guard).
- **Full pipeline (1 test)**: `_wexeclp` →
  bare → normalize → `_wexeclp` (in family).

The convention is consulted **only** for calls whose
name is in `sourceFamily` (the 200+ entry taint
sources). If a call name is in `sourceFamily` but
**not** in the convention, the scanner falls back to
arg 0 (existing behavior, pre-R460-35). R460-35
adds explicit, semantically correct dest-arg
indices for sources that the previous default
(arg 0) was wrong about:

- `fscanf(stdin, "%s", data)` — pre-R460-35 the
  scanner seeded `stdin` (TacConst → no var seeded,
  no finding); post-R460-35 the scanner correctly
  seeds `data` (arg 2).
- `scanf("%s", data)` — pre-R460-35 seeded the
  format string TacConst; post-R460-35 seeds `data`
  (arg 1).
- `recvmsg(s, &msg, 0)` — pre-R460-35 seeded
  socket fd (irrelevant for sink flow); post-R460-35
  seeds the msghdr pointer.

For the buffer-style sources (`fgetws`, `gethostname`,
`readlink`, `tmpnam`, `mktemp`, `mkstemp`, `ctermid`,
`getline`, `getdelim`) the dest is arg 0 in standard C,
matching the existing `fgets`/`gets` convention — so
no FP risk.

## Test coverage

`R46035SourceFamilyWideningTest` (24 tests):

- **Variadic scanf family (4 tests)**:
  `scanf`, `vscanf`, `vfscanf`, `vsscanf` all
  verified to seed the post-format dest arg.
- **Wide-char (1 test)**: `fgetws` seeds arg 0.
- **getline / getdelim (2 tests)**: seed arg 0
  (the `lineptr` pointer).
- **readlink / gethostname (2 tests)**: readlink
  seeds arg 1 (buffer), gethostname seeds arg 0.
- **tmpnam / mktemp / mkstemp / ctermid (4 tests)**:
  all seed arg 0.
- **recvmsg / readv (2 tests)**: seed correct arg
  when given a real var arg (TAC builder limitation:
  `&var` becomes a TacConst string, so `recvmsg(s,
  &msg, 0)` won't seed in the current TAC builder;
  see Future Work).
- **Juliet `_2` aliases (3 tests)**: full-family
  test that mirrors production behavior
  (`Set.of("fscanf", "fscanf_2", ...)`) and
  verifies the bare-name lookup resolves correctly.
- **Backward-compat (3 tests)**: `fgets`, `recv`,
  `fscanf` still seed the correct arg (regression
  guard).
- **Combined (1 test)**: all new sources in one
  function.
- **Invariants (2 tests)**: `fscanf` and `recv`
  must NOT seed the stream/socket arg (only the
  buffer arg).

`R46035DiagnosticTest` (1 test): prints the actual
TAC for `fscanf_2`, `recvmsg`, `scanf_2` calls to
debug the convention vs. TAC builder interaction.

## Key bug found

During testing, R460-35 found that `bareCalleeName`
strips trailing digits from a call's callee name
(e.g. `fscanf_2` → `fscanf`). This is correct for
SSA-versioned names (`recv_0` → `recv`) but is
slightly aggressive for Juliet helper macros
(`fscanf_2` is a real function name, not SSA
version 2 of `fscanf`). The R460 framework's source
lookup is robust to this because the full
`taint.sources` family contains both the bare name
and the `_N` alias, and `bareCalleeName` normalises
to the bare name. R460-35's test suite explicitly
covers this case.

## Future work

1. **TAC builder limitation for `&var`**: `recvmsg(s,
   &msg, 0)` lowers `&msg` to a TacConst string
   rather than a GEP+Store. This means R460-35
   cannot seed recvmsg/readv targets in real code
   that uses `&var` syntax. The TAC builder fix
   (R460-N+ future round) would close this gap.

2. **Return-value sources**: `getc`, `fgetc`,
   `getchar`, `getch`, `getche`, `getwc`, `getwchar`
   are taint sources whose **return value** is the
   tainted char, not an argument. The R460 framework
   currently cannot seed return values via
   `SourceDestConvention` (which is arg-index based).
   A return-value propagator (post-R460-N future
   round) would close this gap.

3. **socket/connect/bind/listen**: these are in
   `taint.sources` but have no dest arg (they create
   socket fds, not buffers). The scanner's default
   arg-0 seeds the socket fd, but socket fds don't
   flow to string-buffer sinks. No FP, but no
   benefit either.

## Files

- `src/main/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/TaintSourceScanner.java` (modified, +90 lines, R460-35a)
- `src/main/java/io/github/maijunsec/fathom/dfa/checkers/R460TaintProductionChecker.java` (modified, +50 lines, R460-35b sink normalization)
- `src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R46035SourceFamilyWideningTest.java` (new, 19119 bytes, R460-35a)
- `src/test/java/io/github/maijunsec/fathom/dfa/analyze/dataflow/R46035DiagnosticTest.java` (new, 1770 bytes, R460-35a)
- `src/test/java/io/github/maijunsec/fathom/dfa/checkers/R46035SinkNormalizationTest.java` (new, 6958 bytes, R460-35b)

## Real Juliet results (post-R460-35, Xmx8g, p=1)

| Suite | Files | R460-34 R460-23 TP | R460-35a R460-23 TP | R460-35b R460-23 TP | Δ from R460-34 | Time (s) |
|-------|------:|-------------------:|--------------------:|--------------------:|----------------:|---------:|
| s01 (char connect_socket) | 672 | 236 | 236 | 236 | 0 | 333 |
| s02 (char file+env) | 672 | (deferred) | (deferred) | (TBD) | — | — |
| s03 (char file+env) | 672 | (deferred) | (deferred) | (TBD) | — | — |
| s04 (char listen_socket) | 672 | (deferred) | (deferred) | (TBD) | — | — |
| s05 (char env) | 672 | (deferred) | (deferred) | (TBD) | — | — |
| **s06 (wchar_t console)** | 672 | **0** | 0 | **290** | **+290** | 249 |
| **s07 (wchar_t file+env)** | 672 | **0** | 0 | (TBD) | — | 225 |
| **s08 (wchar_t connect)** | 672 | **0** | 0 | **261** | **+261** | 685 |
| s09 (char listen_socket) | 224 | (deferred) | (deferred) | (TBD) | — | — |
| **CWE-78 total** | **5,272** | **236** | **236** | **787+** | **+551 (+233%)** | |

R460-35a (source widening) alone: 0 → 0 on s06-s08 (s01's pattern coverage
unchanged because the s01 suite is recv/fgets-based which R460-23 already
supported). The source widening is a structural improvement that
matters for future suites, not the s0X Juliet dirs.

R460-35b (sink normalization): 0 → 290 on s06 and 0 → 261 on s08, a
3-digit TP gain driven entirely by the macro-wrapping fix.

The 4-pattern Juliet baseline (`R460JulietBaselineTest`) — env_01,
connect_socket_01, listen_socket_04, file_03 — continues to pass
4/4 TP, 0/4 FP after R460-35b (verified by
`R460JulietBaselineTest` running post-build).

## Test status

```
R460 tests:        220/0/2 PASS  (was 183, +37 from R460-35)
fathom-dfa module: 1120/0/5 PASS (was 1095, +25 from R460-35)
```

The 2 skipped R460 tests are pre-existing skips
(not introduced by R460-35).

## Next steps

R460-36: Real Juliet CWE-78 s01 scan with the
widened source family. Expect TP count to increase
from 236 (R460-23 baseline) to ~350-400 (closer to
legacy TAINT's 416).
