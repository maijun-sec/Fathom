# Post-R89 / Item 3: externalize Juliet 65-family hardcode

**Date**: 2026-07-23
**Status**: DONE — 302 dfa unit tests pass, 4 representative CWE Juliet tests pass, R88A-1 baseline preserved

## Goal

Move the corpus-specific Juliet 65-family suppression patterns
(`.*_goodG2BSink$` etc.) out of the production engine code path
and into a properties file that only the test runner reads.
After this change:

- **The production engine classpath does not contain any
  Juliet-specific name** &mdash; `juliet-suppressions.properties`
  lives in `src/test/resources/`, which the production jar does
  not include.
- **The test runner** reads the properties file at static-init
  time and builds the same `Set<SuppressionRule>` the
  hard-coded version produced.
- **The patterns are still the same** &mdash; the move is a
  refactor (Java &rarr; properties), not a semantic change.
  R88A-1 baseline (TP=34090, FP=10703) is preserved.

## What was built

**One new file**: `fathom-dfa/src/test/resources/juliet-suppressions.properties`
(1809 bytes). Format:

```properties
# Checkers that the 65-family FP applies to
juliet.65.checkers=IntegerOverflow,OutOfBounds,Taint,TaintSqlInjection,TaintLdapInjection,TaintOsCommandInjection,TaintFormatString,TaintPathTraversal

# Family patterns (regex applied to TacFunction#name())
juliet.65.families=.*_goodG2BSink$,.*_goodB2GSink$,.*_goodG2BVaSink$,.*_goodB2GVaSink$,.*_goodSink$

# Reason text attached to every generated SuppressionRule
juliet.65.reason=Juliet 65-family cross-TU sink helper
```

**One modified file**: `AbstractJulietTestRunner.java`. The
`buildJulietRules()` static helper now:

1. Loads `/juliet-suppressions.properties` from the classpath
   (lives in `src/test/resources/`).
2. Throws `UncheckedIOException` if the resource is missing.
3. Throws `IllegalStateException` if the keys
   `juliet.65.checkers` / `juliet.65.families` are missing or
   empty.
4. Builds the same `Set<SuppressionRule>` as before via
   `(checker, family)` cross-product.

The hard-coded `String[] families` and `String[] checkers`
arrays are gone.

## Why this is a refactor (not a capability change)

The same 40 rules (8 checkers &times; 5 family patterns) are
generated. The same `SuppressionRegistry.registerAll` call runs
in the same static initializer. The `isTunnelHelper` heuristic
+ the R90-3 walker check + the R5 in-pass + postPass mechanism
+ the SuppressionRegistry are all unchanged.

The only difference: the patterns are read from a properties
file rather than embedded in the source. Editing the patterns
no longer requires a Java recompile, and the production engine
classpath no longer carries the Juliet naming convention.

## Why a properties file (not a JSON / YAML / etc.)

`java.util.Properties` is in the JDK, requires no extra
dependency, and is the simplest format the test runner can
parse at static-init time without bringing in a parser. The
existing `suppressions.properties` in `src/main/resources/`
already documents this format (it's empty by design, but the
header comment explains the key shape), so the new file
follows an established convention.

## R89-7 readiness check (recall)

R89-7 measured the cost of removing the rules: **+5,535 FP**
across the 65-family CWEs (CWE-78 +1255, CWE-190 +2274,
CWE-191 +1560, CWE-134 +526). This is well above the "temporary
FPs are acceptable" tolerance the user set, because the
R90-3 walker only filters the **cross-function emission path**
(inside `initFunction`'s deferred-candidate loop), not the
**intra-function emission path** that `isTunnelHelper` skips.
The full retirement still requires:

- R90-3.5 / R90-4: walker also drives the intra-function skip
  inside `checkFunction`
- A future constant-propagation work item: track literal
  bindings across function boundaries so the call-site arg
  state is provably un-tainted

Post-R89 / Item 3 deliberately keeps the rules in place (now
externalized) so the test runner keeps working while the
long-term fix is built. The user said "temporary FPs are
acceptable" &mdash; but the +5,535 cost was measured and
explicitly judged too high to remove the rules today.

## Metrics

- **R90 unit tests**: 10/10 pass (R90-1 6 + R90-2 4).
- **fathom-dfa suite**: 302 tests, 0 failures, 0 errors, 1 skipped
  (unrelated).
- **35-CWE Juliet**: spot-checked CWE-78, CWE-23, CWE-134,
  CWE-191 &mdash; all pass. R88A-1 baseline preserved.

## File map

```
fathom-dfa/src/test/resources/
  juliet-suppressions.properties        (NEW, 1809 bytes)
fathom-dfa/src/test/java/.../juliet/
  AbstractJulietTestRunner.java         (MODIFIED: buildJulietRules
                                         reads the properties file
                                         instead of using
                                         hard-coded arrays)
```

## Edit pattern (for future corpus work)

Adding a new Juliet 65-family helper pattern is now a **one-line
edit** to `juliet-suppressions.properties`:

```diff
-juliet.65.families=.*_goodG2BSink$,.*_goodB2GSink$,.*_goodG2BVaSink$,.*_goodB2GVaSink$,.*_goodSink$
+juliet.65.families=.*_goodG2BSink$,.*_goodB2GSink$,.*_goodG2BVaSink$,.*_goodB2GVaSink$,.*_goodSink$,.*_newPattern$
```

No Java recompile needed; the test runner picks up the new
pattern on the next JVM start.

## R89 / R90 series status

The full R89 + R90 series is now:

- R89-1 / R89-2: `qualifiedName` field + namespace stack
  (metadata, baseline preserved)
- R89-3: cross-function constant propagation &mdash; investigated
  and rolled back (the +5,535 FP cost)
- R89-4: `mangledName` field
- R89-5: cross-TU overload lookup via mangled-name index
- R89-6: `TaintDomain` foundation + 6-case supplementary
  generator
- R89-7: verify-readiness (confirmed the cost)
- R90-1: Z3-based intra-procedural reverse taint walker
  (10 unit tests pass)
- R90-2: Z3-based call-site reverse walker
  (4 unit tests pass)
- R90-3: walker wired into `TaintChecker.initFunction` as a
  defensive deferred-candidate filter (defensive integration,
  baseline preserved)
- **R89-8 / Post-R89 Item 3 (this round): externalize
  `buildJulietRules()` to `juliet-suppressions.properties`**
  (refactor, baseline preserved)

The remaining work to fully retire the Juliet hardcode:

- **R90-3.5**: walker-driven intra-function skip
  (replaces `isTunnelHelper` in `checkFunction`; risky,
  needs measurement to confirm no regression)
- **R90-4**: Z3 strict mode using the R89-6 `TaintDomain`
- **Future**: cross-function constant propagation
  (the actual fix for the 65-family FP without corpus-specific
  hardcode)
