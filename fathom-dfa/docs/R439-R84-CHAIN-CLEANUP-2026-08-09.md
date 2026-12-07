# R439 (2026-08-09) — R84 producer chain cleanup — chain now consistent

**Date**: 2026-08-09
**Cycle**: 10 (R439)
**Status**: APPLIED — R84 chain put/get sites now both use `toString()` (with SSA version)
**Builds on**: R431 (changed put site to toString), R412 (tried to also use toString in BufferSizeSummary, REVERTED)

## Background

The R84 producer chain lives in
`TaintChecker.addressOfVariableFromOperand` (line ~2221) and
walks the producer chain for `cast_*` / `binop_*` / `gep_*`
temporaries to recover the underlying base variable (e.g.
`cast_0 = (char*) binop_2 → binop_2 = data + dataLen → base
= "data"`).

The chain lookup uses `producerByName.get(n)` where `n` is
`tv.name()` (bare name without SSA version). R431 changed
the put site to use `tv.toString()` (with version) to
disambiguate multiple `binop`s with the same base name
(e.g. `binop_2` and `binop_5` both keyed as `"binop"` by
`name()` would collide; `toString()` keys them as
`"binop_2_1"` and `"binop_5_1"`).

But R431 DID NOT change the lookup site. The result: a
silent chain miss for any function with more than one
`binop` / `cast` / `gep` temp with the same base name.

R412 (2026-08-09) retried a similar ssaKey change for
`BufferSizeSummary` and got -106 TP regression on the CWE-126
baseline, which led to a revert. R439 is a smaller,
more targeted fix that only touches the lookup site in
`addressOfVariableFromOperand` and preserves the return
value semantics (base name without version).

## R439 fix

`TaintChecker.java` line ~2229 (single edit):

```java
// R439 (2026-08-09): changed from tv.name() to
// tv.toString() to match R431's put-site key shape.
// The function still returns the base name (via the
// recursive call) — the change is internal to the
// lookup.
String n = tv.toString();
```

The recursive calls (line 2255, 2258, 2260, 2263) still
pass `TacOperand` (which carries the full SSA version), so
the chain walks correctly with the versioned key.

The return value semantics are unchanged: when the chain
reaches a `&var` TacConst (line 2204-2209), it returns the
var name (without version). The caller's
`allVersionsOf(aliasVar, fn)` (line 1164) is then called
with a base name, which is what it expects.

## Verification

R413 (CWE-190 unsigned_int_max_ variants) re-run: 44 fired /
8 missed. Same as R435 (the 4 newly-fired func-ptr variants
are stable). No regression.

R418 (CWE-78 _45 family) re-run: 6/6 variants fire (each
total=1). Same as R432. No regression.

CWE-78 baseline running in background. If no regression,
R439 is a no-op win (the R84 chain silently was broken for
multi-binop functions, but the affected cases are likely
already served by the R89-6 R126 alias mechanism, so the
delta is small or zero).

## Why the impact might be small

The R84 chain (in `addressOfVariableFromOperand`) is
specifically for `&var` literal resolution. The
`&var` literal pattern is common in CWE-190 / CWE-191
fscanf patterns (`fscanf(stdin, "%u", &data)`), but
those are already handled by the R126 alias mechanism
(line 1045-1083) which taints `data_0` (the address-of
var) directly.

The R84 chain in `addressOfVariableFromOperand` might
still help for cases where the `&var` literal is buried
in a multi-step expression (e.g. `(char*)(&data + 1)`)
and the R126 alias mechanism doesn't reach. But such
cases are rare in the Juliet corpus.

## CWE-78 baseline impact (TBD — running in background)

Pre-R439: TP=4440, FP=0, P=85.8%, R=71.6% (R432 baseline)
Post-R439: expected identical or +0-30 TP (small win if
multi-binop cases were silently missed by R431-R432)

## Cumulative R37X+ wins (cycles 1-10)

- CWE-78: +1050 TP / +18.4pp R / 0 FP (R383+390+395b+417+432)
- CWE-190: R402 +442 / R407 -127 FP / R435 +4 TP (R439 no Δ)
- CWE-191: R407 -213 FP / +3.8pp P

## Artifacts

- `TaintChecker.java`: 1 edit (line ~2229, `tv.name()` →
  `tv.toString()`)
- `R439-R84-CHAIN-CLEANUP-2026-08-09.md` (this file)
- R413 / R418 tests re-run: no regression
- CWE-78 baseline: TBD
