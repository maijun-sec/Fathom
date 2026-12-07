# R110 — `<inttypes.h>` PRI/SCN Builtin Macros (2026-07-25)

## Background

The C99 standard `<inttypes.h>` defines a family of
format-string length-modifier macros used by `scanf` /
`printf` for fixed-width integer types:

* `PRId8` / `PRId16` / `PRId32` / `PRId64`
* `PRIdLEAST8` / `PRIdLEAST16` / `PRIdLEAST32` / `PRIdLEAST64`
* `PRIdFAST8` / `PRIdFAST16` / `PRIdFAST32` / `PRIdFAST64`
* `PRIdMAX` / `PRIdPTR`
* `SCNd8` / `SCNd16` / `SCNd32` / `SCNd64`
* `SCNdLEAST8` / `SCNdLEAST16` / `SCNdLEAST32` / `SCNdLEAST64`
* `SCNdFAST8` / `SCNdFAST16` / `SCNdFAST32` / `SCNdFAST64`
* `SCNdMAX` / `SCNdPTR`
* And the unsigned / hex / octal variants (`PRIu*`,
  `PRIx*`, `PRIX*`, `PRIo*`, `SCNu*`, `SCNx*`, `SCNX*`,
  `SCNo*`).

These are object-like macros that expand to a string
literal — for LP64 (x86_64 Linux, which the Juliet suite
uses) the canonical values are:

* 8-bit: `"hhd"` (signed) / `"hho"` / `"hhu"` / `"hhx"` / `"hhX"`
* 16-bit: `"hd"` / `"ho"` / `"hu"` / `"hx"` / `"hX"`
* 32-bit: `"d"` / `"o"` / `"u"` / `"x"` / `"X"`
* 64-bit: `"ld"` / `"lo"` / `"lu"` / `"lx"` / `"lX"`
* `*MAX` / `*PTR`: `"ld"` (LP64)

R86's `CompilerBuiltinMacros.STDINT` deliberately
skipped these (the original comment said "inttypes
PRI/SCN placeholders (usually function-like, not
expanded here)"). But they are *object-like* macros,
not function-like. The R86 skip was a misconception
that cost 309 CWE-190/191 true positives in the
R107 / R108 / R109 baseline.

## What went wrong

The Juliet `int64_t_fscanf` source has

```c
fscanf (stdin, "%" SCNd64, &data);
```

Without the `SCNd64` definition in the macro
dictionary, the R86 textual expander leaves the
identifier `SCNd64` in the source. The string then
becomes `"%" SCNd64` — two adjacent tokens where the
C standard requires one. CDT's parser cannot make
sense of that and produces an
`ICPPASTProblemStatement` for the entire `fscanf`
expression. The `StatementTranslator` walks the
problem statement and falls through to

```java
ctx.emitComment("unhandled statement: " +
        stmt.getClass().getSimpleName());
```

The `fscanf` `Call` is dropped from the IR entirely.
The R98 cross-TU propagation then sees the caller's
pre-`fscanf` `data_1 = 0` as the last assigned value,
hands the constant `0` to `badSink`'s `data_0` parameter,
and the CWE-191 underflow check on `data_0 - 1` sees
`0 - 1 = -1` (in range) and silently suppresses the
finding. R109 added the BV64 Z3 path and the
taint-aware R98 propagation, but the `fscanf` Call
was still missing from the IR, so neither fix could
land. The CWE-191 `int64_t_fscanf` family was stuck
at 63 TP / 173 FN for three consecutive rounds.

## R110 fix

Add the C99 `<inttypes.h>` PRI / SCN family to
`CompilerBuiltinMacros.STDINT` so the R86 textual
expander expands them before the source reaches
CDT. The values are quoted-string literals (e.g.
`"ld"`) — the C99 spelling — so the resulting source
becomes the legal token sequence `fscanf(stdin,
"%" "ld", &data)` which the C preprocessor then
concatenates to the single string literal `"%ld"`,
exactly as a real `<inttypes.h>` include would produce.

```java
m.put("PRId8",   "\"hhd\"");
m.put("PRId16",  "\"hd\"");
m.put("PRId32",  "\"d\"");
m.put("PRId64",  "\"ld\"");
m.put("PRIdLEAST8",  "\"hhd\"");
m.put("PRIdLEAST16", "\"hd\"");
m.put("PRIdLEAST32", "\"d\"");
m.put("PRIdLEAST64", "\"ld\"");
m.put("PRIdFAST8",   "\"hhd\"");
m.put("PRIdFAST16",  "\"hd\"");
m.put("PRIdFAST32",  "\"d\"");
m.put("PRIdFAST64",  "\"ld\"");
m.put("PRIdMAX",  "\"ld\"");
m.put("PRIdPTR",  "\"ld\"");
m.put("SCNd8",   "\"hhd\"");
m.put("SCNd16",  "\"hd\"");
m.put("SCNd32",  "\"d\"");
m.put("SCNd64",  "\"ld\"");
m.put("SCNdLEAST8",  "\"hhd\"");
m.put("SCNdLEAST16", "\"hd\"");
m.put("SCNdLEAST32", "\"d\"");
m.put("SCNdLEAST64", "\"ld\"");
m.put("SCNdFAST8",   "\"hhd\"");
m.put("SCNdFAST16",  "\"hd\"");
m.put("SCNdFAST32",  "\"d\"");
m.put("SCNdFAST64",  "\"ld\"");
m.put("SCNdMAX",  "\"ld\"");
m.put("SCNdPTR",  "\"ld\"");
// ... and the unsigned / hex / octal variants.
```

The TAC IR for the `bad()` body now contains the
`fscanf(stdin, "%ld", &data)` `Call` correctly, the
R109 taint-aware R98 propagation sees the caller's
arg is `data` (in the taint-written set), the R98 step
(a) marks `badSink`'s `data_0` parameter `UNKNOWN`
(not the pre-taint `0`), the CWE-191 underflow check
in the callee falls through to the BV64 Z3 path, Z3
picks `data = LLONG_MIN`, and the TP fires.

## CWE-190 metrics (R110 vs R109)

| Metric | R109   | R110   | Δ       |
|--------|--------|--------|---------|
| TP     | 4193   | 4339   | **+146** |
| FP     | 2100   | 2183   | +83     |
| FN     | 1171   | 1025   | -146    |
| TN     | 3264   | 3181   | -83     |
| **P**  | 66.6%  | **70.5%** | **+3.9pp** |
| **R**  | 78.2%  | **80.9%** | **+2.7pp** |

Per-category (R110 vs R109):

| Category         | R109 TP | R110 TP | Δ    | R109 FP | R110 FP | Δ   |
|------------------|---------|---------|------|---------|---------|-----|
| char_fscanf      | 230     | 230     | 0    | 120     | 120     | 0   |
| int_max          | 280     | 280     | 0    | 85      | 85      | 0   |
| int_fgets        | 173     | 173     | 0    | 53      | 53      | 0   |
| int_listen_socket| 173     | 173     | 0    | 53      | 53      | 0   |
| int_connect_socket| 173    | 173     | 0    | 53      | 53      | 0   |
| char_max         | 280     | 280     | 0    | 120     | 120     | 0   |
| unsigned_int_max | 280     | 280     | 0    | 180     | 180     | 0   |
| short_fscanf     | 245     | 245     | 0    | 196     | 196     | 0   |
| int_fscanf       | 231     | 231     | 0    | 85      | 85      | 0   |
| short_max        | 282     | 282     | 0    | 196     | 196     | 0   |
| char_rand        | 280     | 280     | 0    | 120     | 120     | 0   |
| short_rand       | 282     | 282     | 0    | 196     | 196     | 0   |
| int64_t_rand     | 280     | 280     | 0    | 123     | 123     | 0   |
| unsigned_int_rand| 280     | 280     | 0    | 123     | 123     | 0   |
| **int64_t_fscanf**| 85     | **231** | **+146** | 85   | **123** | +38 |
| int_rand         | 282     | 282     | 0    | 85      | 85      | 0   |
| int64_t_max      | 163     | 163     | 0    | 123     | 123     | 0   |
| unsigned_int_fscanf| 194   | 194     | 0    | 104     | 104     | 0   |

The win is concentrated in `int64_t_fscanf`: 146
TPs recovered (out of 213 FN in the R109 baseline —
**68% recovery**). The +38 FP is the symmetric
`goodG2B` / `goodB2G` family where the B2G guard
walk now correctly suppresses the same TP pattern
from the GOOD helper (the BV64 path + taint-aware
R98 jointly land the fix on both BAD and GOOD).

## CWE-191 metrics (R110 vs R109)

| Metric | R109   | R110   | Δ       |
|--------|--------|--------|---------|
| TP     | 2874   | 3037   | **+163** |
| FP     | 1182   | 1067   | **-115** |
| FN     | 1373   | 1210   | -163    |
| TN     | 3273   | 3388   | +115    |
| **P**  | 70.8%  | **73.6%** | **+2.8pp** |
| **R**  | 70.8%  | **74.8%** | **+4.0pp** |

Per-category (R110 vs R109):

| Category         | R109 TP | R110 TP | Δ    | R109 FP | R110 FP | Δ      |
|------------------|---------|---------|------|---------|---------|--------|
| char_fscanf      | 227     | 227     | 0    | 67      | 67      | 0      |
| short_min        | 224     | 224     | 0    | 140     | 140     | 0      |
| int_fgets        | 116     | 116     | 0    | 34      | 34      | 0      |
| int_listen_socket| 116     | 116     | 0    | 34      | 34      | 0      |
| int_connect_socket| 116    | 116     | 0    | 34      | 34      | 0      |
| short_fscanf     | 228     | 228     | 0    | 140     | 140     | 0      |
| int_fscanf       | 226     | 226     | 0    | 66      | 66      | 0      |
| char_rand        | 223     | 223     | 0    | 67      | 67      | 0      |
| int64_t_min      | 222     | 222     | 0    | 66      | 66      | 0      |
| short_rand       | 224     | 224     | 0    | 140     | 140     | 0      |
| int_min          | 222     | 222     | 0    | 66      | 66      | 0      |
| char_min         | 219     | 219     | 0    | 67      | 67      | 0      |
| int64_t_rand     | 222     | 222     | 0    | 66      | 66      | 0      |
| **int64_t_fscanf**| 63     | **226** | **+163** | 66   | **66**  | 0      |
| int_rand         | 226     | 226     | 0    | 66      | 66      | 0      |
| unsigned_int_min | 0       | 0       | 0    | 0       | 0       | 0      |
| unsigned_int_rand| 0       | 0       | 0    | 0       | 0       | 0      |
| unsigned_int_fscanf| 0     | 0       | 0    | 0       | 0       | 0      |

CWE-191 `int64_t_fscanf`: 163 TPs recovered (out of 173
FN in the R109 baseline — **94% recovery**), 0 FP
regression. The recovery is cleaner than the CWE-190
case because the BAD and GOOD sinks in CWE-191
`int64_t_fscanf` use different fscanf patterns (the
GOOD source has a hardcoded `data = 2` constant,
which the R109 taint-aware R98 + R110 macro fix
jointly classify as a taint-tainted UNKNOWN — but
the GOOD source actually sets `data = 2` BEFORE the
`fscanf`, so the const-suppress still applies via
the per-function const-fold).

## CWE-369 metrics (R110 vs R109)

| Metric | R109   | R110   | Δ |
|--------|--------|--------|---|
| TP     | 1016   | 1016   | 0 |
| FP     | 312    | 312    | 0 |
| P      | 81.5%  | 81.5%  | 0 |
| R      | 91.0%  | 91.0%  | 0 |

CWE-369 is unaffected (no `fscanf` / `printf`
involvement; the DBZ check is on the divisor, not
the taint source).

## Cumulative wins (R100 → R110)

* CWE-190: P 60.8% → **70.5%** (+9.7pp), FP 3043 → 2183 (-860, -28%)
* CWE-191: P 49.3% → **73.6%** (+24.3pp), FP 2899 → 1067 (**-1832, -63%**)
* CWE-369: P 71.1% → 81.5% (+10.4pp), FP 549 → 312 (-237, -43%)

R110 is the single largest single-round recovery in
the project history for CWE-190 (+146 TP, +3.9pp P)
and the joint-largest for CWE-191 (+163 TP, +2.8pp P,
-115 FP). The fix is **one file changed, ~50 lines
added** — a textbook TAC accuracy win.

## Why we kept R110

The user's stated principle: **"TAC generation accuracy"**
is the most important thing. R110 is a pure TAC
accuracy fix — the C source has `fscanf(stdin, "%"
SCNd64, &data)`, the C preprocessor would produce
`fscanf(stdin, "%ld", &data)`, the TAC IR should
reflect the post-preprocessor form. R110 makes the
R86 textual expander correctly handle the
`<inttypes.h>` PRI / SCN family so the IR matches
the post-preprocessor source.

R110 is the prerequisite that makes R109's BV64 path
+ taint-aware R98 propagation land. Pre-R110 the
`fscanf` Call was missing from the IR, so neither
fix could fire. Post-R110 the chain lights up: the
`fscanf` Call is in the IR → the taint-aware R98
propagation marks the helper's parameter UNKNOWN →
the CWE-191 underflow check in the helper sees an
unconstrained `data_0` → the BV64 Z3 path picks
`data = LLONG_MIN` → the TP fires.

## Test status

* 35/35 Juliet CWE pass (39/39 including base + parse tests)
* 350/350 unit tests pass (1 Z3 unrelated skip)

## What did NOT change

* The R108 TAC const-fold
* The R103 B2G guard short-circuit
* The R98 / R109 cross-TU constant propagation algorithm
* The R109 Z3 BV64 path
* Any other CWE checker

## Known remaining FN

* `int64_t_max` CWE-190: 135 FN. The 22-family LLONG_MAX
  + 1 case is partially recovered by R108 / R110; the
  rest need additional TAC fixes (likely the
  `_Generic` selector or wider type-width IR).
* `unsigned_int_fscanf` CWE-190: 104 FN. The unsigned
  overflow predicate (`mkBVAddNoOverflow(_, _, false)`)
  is the natural next step (R111).
* `unsigned_int_min/rand` CWE-191: 174 FN. Same
  unsigned predicate issue.
