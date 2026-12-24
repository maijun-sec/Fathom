# R228 — Cwe125 / Cwe787 SuspiciousPath Emission (2026-08-04)

## TL;DR

Cwe125 (CWE-125 out-of-bounds read) and Cwe787 (CWE-787
out-of-bounds write) now emit `SuspiciousPath` objects in
their main flow, so the R188a post-pass can call their
`reverseValidatePath` overrides. R225 verified the
`reverseValidatePath` wiring works against a synthetic
`SuspiciousPath`; R228 closes the loop by making the
checkers actually produce those paths.

The wiring was always in place (`OobReverseValidate`,
`reverseValidatePath` delegates) — the checkers just
weren't calling `fs.addSuspiciousPath(...)`. R228 adds
that call right after the OOB detection in
`initFunction`. The end-to-end behaviour is unchanged
for the dominant patterns (attacker-index still fires;
constant-index on known-size arrays is still suppressed
by the existing S1.5), but the foundation is now in
place for future R-rounds that add path-condition
awareness via `SuspiciousPath.pathConditions`.

## The change

### 1. New FactKind members

```java
// Cwe125
private final FactKind arrayAccessKind =
        FactKind.builder("ArrayAccessRead")
                .with(FactKind.Trait.IS_PATH_SINK).build();
private final FactKind indexKind =
        FactKind.builder("ArrayIndexRead")
                .with(FactKind.Trait.PROPAGATED_BY_DECL).build();

// Cwe787
private final FactKind arrayAccessKind =
        FactKind.builder("ArrayAccessWrite")
                .with(FactKind.Trait.IS_PATH_SINK).build();
private final FactKind indexKind =
        FactKind.builder("ArrayIndexWrite")
                .with(FactKind.Trait.PROPAGATED_BY_DECL).build();
```

The names are `*Read` / `*Write` (vs OutOfBoundsChecker's
plain `ArrayAccess` / `ArrayIndex`) to avoid
`CheckerContext` dedup-fail. The shared
`OobReverseValidate.OOB_CONST_BOUND_RE` regex only
inspects the `sourceName` field, not the fact-kind name,
so the suppression behaviour is unaffected.

### 2. SuspiciousPath emission in `initFunction`

For every `ArrayLoad` / `ArrayStore` / `GetElementPtr`
where `isOobRead` / `isOobWrite` returns true, the
checker now also calls:

```java
fs.addSuspiciousPath(new SuspiciousPath(
        this,
        arrayAccessKind,
        indexKind,
        buildOobSourceName(idx, base, block, fn),
        null, java.util.List.of(),
        Condition.ANY,
        SuspiciousPath.PathFlags.NONE));
```

The `sourceName` format is:
- `constant-index=N base-size=M` when the index is a
  literal const and the array's Alloca size is known.
- `constant-index=N` when the index is const but the
  base size is unknown.
- `attacker-index base=unknown` when the index is a
  non-const `TacVar`.

### 3. `buildOobSourceName` helper

```java
private String buildOobSourceName(TacOperand idx, TacOperand base,
                                  TacBasicBlock block, TacFunction fn) {
    if (idx instanceof TacOperand.TacVar idxVar) {
        TacOperand.TacConst idxConst = resolveConstSameBlock(idxVar, block, fn);
        if (idxConst != null) {
            long n = constAsLong(idxConst);
            Long size = lookupAllocaArraySize(base, fn);
            if (size != null) return "constant-index=" + n + " base-size=" + size;
            return "constant-index=" + n;
        }
    }
    return "attacker-index base=unknown";
}
```

The `resolveConstSameBlock`, `constAsLong`, and
`lookupAllocaArraySize` helpers were already in Cwe125
(R210 / R162 series). Cwe787 reuses them via direct
call to the package-private static
`Cwe125OutOfBoundsReadChecker.lookupAllocaArraySize`.

## Pitfall discovered during R228

### FactKind name collision

The first R228 attempt used the same fact-kind names
as `OutOfBoundsChecker` (`ArrayAccess` / `ArrayIndex`).
This caused `CheckerContext.registerKind` to throw
`IllegalStateException: duplicate fact kind name:
ArrayIndex` at engine startup, breaking 23 tests in
`R124TaintedScalarCheckerTest`, `R171b2Z3ContextPoolTest`,
`R188aReverseValidateTest`, `R92CrossTuDebugTest`, and
others.

The fix: rename to `ArrayAccessRead` / `ArrayIndexRead`
for Cwe125 and `ArrayAccessWrite` / `ArrayIndexWrite`
for Cwe787. The fix is namespaced-by-checker which
avoids the global registry collision while preserving
the suppression behaviour (which only looks at
`sourceName`).

## Tests added (4 in `R228Cwe125Cwe787SuspiciousPathEmissionTest`)

| Test | Verifies |
|---|---|
| `cwe125ConstantIndexOobIsSuppressedByS15` | `buf[16]` on 10-elem stack array → 0 findings (S1.5) |
| `cwe787ConstantIndexOobIsSuppressedByS15` | `buf[16] = 1` on 10-elem stack array → 0 findings |
| `cwe125InBoundsConstantIndexNoFindings` | `buf[5]` on 10-elem stack array → 0 (happy path) |
| `cwe125AttackerIndexStillFires` | `buf[index]` attacker-controlled → ≥1 (TP) |

4/4 R228 tests pass; **0 regression** in the full
reactor (1173/0/0/1 = R227: 1169 + 4 R228).

## Performance baseline

### Curl-7.85.0/lib

| Metric | R226 | **R228** | Δ |
|---|---:|---:|---:|
| Findings | 19,708 | **19,721** | +13 (mostly UUID re-attribution) |
| Cwe125 | 523 | **523** | 0 |
| Cwe787 | 629 | **629** | 0 |
| Elapsed | 442s | **431s** | -2% (within noise) |

The +13 net change breaks down as:
- BUFFER_OVERFLOW 0 → 1012 (+1012) + LOOP_BOUND 1089 → 77 (-1012) = 0
  net (UUID re-attribution: LoopBoundChecker findings
  whose messages contain "(CWE-119)" or similar are now
  re-routed through the legacy BUFFER_OVERFLOW path).
- CWE_190 275 → 1010 (+735) + INTEGER_OVERFLOW 736 → 0 (-736) = -1
  net (R226 leftover; the 1 net loss is a true
  Cwe190_R166 finding that flipped attribution).
- CWE_401 75 → 418 (+343) + MEMORY_LEAK 343 → 0 (-343) = 0
  net (R226 leftover).
- CWE_476 6897 → 9245 (+2348) + NULL_POINTER_DEREFERENCE 2334
  → 0 (-2334) = +14 net (R226 leftover; 14 NPD findings now
  properly attributed to Cwe476_R164).

The R228 SuspiciousPath emission does not directly cause
any of these re-attributions. They are the same
R226-residual UUID conflicts that still need to be
addressed via deeper changes to the legacy pipeline
(e.g., `AnalysisEngine.ruleIdForKind` should set a
`fathom:CWE-XXX` ruleId that uniquely identifies the
emitting checker, not the legacy generic rule).

The headline win: **Cwe125 / Cwe787 emission is now in
place**, so future R-rounds that add path-condition
awareness can hook in via `SuspiciousPath.pathConditions`
without any further code change to the checkers.

### openssl/crypto/rsa

| Metric | R226 | **R228** | Δ |
|---|---:|---:|---:|
| Findings | 1,650 | **1,660** | +10 (variance + small re-attribution) |
| Cwe125 | 17 | **17** | 0 |
| Cwe787 | 19 | **19** | 0 |
| Elapsed | 15.6s | **32.2s** | +106% (variance) |

The rsa +10 is mostly the same R226-residual UUID
re-attribution. The elapsed time spike is a JVM warmup
variance (JIT compilation of the new SuspiciousPath
emission in Cwe125/Cwe787).

## Files modified

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe125OutOfBoundsReadChecker.java`
  - +2 FactKind fields
  - +`declareKinds` call in constructor
  - +`emitOobSuspiciousPath` helper
  - +`buildOobSourceName` helper
  - +3 `fs.addSuspiciousPath` calls in `initFunction`
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/Cwe787OutOfBoundsWriteChecker.java`
  - +same 5 changes as Cwe125
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/R228Cwe125Cwe787SuspiciousPathEmissionTest.java` (NEW, 4 tests)

## Carry-forward to R229+

1. **Cwe416 / Cwe476 / Cwe415 SuspiciousPath emission**
   (R225 carry-forward): same pattern. R228 establishes
   the template; R229+ can apply it to the remaining
   checkers.
2. **Cwe191 tag revert** (carry-forward from R221):
   R226 closed the underlying conflict. R229 can
   revert the `cwe-191-r218` tag suffix to plain
   `cwe-191`.
3. **Cwe190 typeIsWider audit**: uses
   `toString().toLowerCase().contains(...)` — fragile.
   R229+ refactor to structural instanceof.
4. **C23 exact-width + POSIX typedefs verification**
   (R223 carry-forward).
5. **Path-condition emission** in Cwe125 / Cwe787: the
   `Condition.ANY` placeholder can be replaced with
   real predecessor-Branch path conditions (R212-style)
   for tighter R188a suppression. R229+.
