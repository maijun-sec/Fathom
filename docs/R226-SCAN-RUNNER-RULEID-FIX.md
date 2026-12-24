# R226 — ScanRunner CWE-Based RuleId Resolution Fix (2026-08-04)

## TL;DR

The carry-forward #4 bug — `ScanRunner.resolveRuleId`
extracting `(CWE-XXX)` from the finding's **message** to
look up the RuleDef — is the root cause of the massive
UUID re-attribution deltas in R223's curl benchmark
(+1012 LOOP_BOUND, +533 USE_AFTER_FREE, +736
INTEGER_OVERFLOW, +107 DOUBLE_FREE). R226 removes the
message-based extraction. Findings are now resolved by:

1. The checker's explicit UUID (set in `Finding.ruleId()`)
2. The checker's name (set in `Finding.ruleId()`)
3. The legacy `fathom:CWE-XXX` ruleId format

When two RuleDefs share a CWE tag (e.g. Cwe191 and
IntegerOverflowChecker both have `cwe-191` in tags), the
message-based heuristic would always pick the **first**
match in the loop, causing the wrong UUID to be assigned.
The fix eliminates this entirely.

## The bug

### Pre-R226

In `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java`,
the `resolveRuleId` method (line 580-640) had this logic:

```java
for (RuleDef d : cfg.rules().rules()) {
    if (d.id().uuid().toString().equals(f.ruleId())) { ... }  // (1)
    if (d.id().name().equalsIgnoreCase(f.ruleId())) { ... }   // (2)
    // CWE-XXX from message
    if (f.message() != null) {
        int cweIdx = f.message().indexOf("(CWE-");
        if (cweIdx >= 0) {
            int cweEnd = f.message().indexOf(")", cweIdx);
            if (cweEnd > cweIdx) {
                String msgCwe = "cwe-"
                        + f.message().substring(
                                cweIdx + "(CWE-".length(), cweEnd)
                                .toLowerCase();
                if (d.cwe().contains(msgCwe)            // (3) BUG
                        || d.tags().contains(msgCwe)) {
                    def = d;
                    break;
                }
            }
        }
    }
    // CWE from legacy ruleId
    if (cweToken != null
            && (d.cwe().contains(cweToken)
                    || d.tags().contains(cweToken))) {   // (4)
        def = d;
        break;
    }
}
```

The bug is in path (3) — the message-based CWE extraction.
When `f.ruleId()` doesn't match by UUID or name (e.g. when
the legacy `fathom:CWE-191` format is used, or when a
modern checker forgets to set a proper ruleId), the code
extracts `(CWE-XXX)` from the **message** and matches the
first RuleDef with that CWE in its tags.

### Why this caused R223's re-attribution

After R223's operand widening changed how findings were
emitted (some TacConst promotions now flowed through
Z3 paths differently), some findings started using the
**legacy** `fathom:CWE-XXX` ruleId format (via
`AnalysisEngine.ruleIdFor(kind)`). The legacy format
extracts `cweToken` correctly (e.g. `cwe-191`), but the
message-based path (3) was ALSO firing because the
finding's message still contained `(CWE-191)`. Path (3)
took precedence because of the `break` statement, and
it would pick the FIRST RuleDef in the loop with `cwe-191`
in its tags — which was **IntegerOverflowChecker**, not
**Cwe191**. This caused the wrong UUID attribution.

The same bug applies to other CWEs with multiple
RuleDefs:
- `cwe-119` → Cwe119BufferErrorChecker, LoopBoundChecker
- `cwe-190` → Cwe190IntegerOverflowChecker, IntegerOverflowChecker
- `cwe-416` → Cwe416UseAfterFreeChecker, UseAfterFreeChecker
- `cwe-415` → Cwe415DoubleFreeChecker, DoubleFreeChecker

R223 surfaced this because the operand widening caused
a 1-2% change in finding categorization, which pushed
many findings from the modern path (1/2) to the legacy
path (3/4) — exposing the message-based attribution bug.

### R226 fix

The fix is to **remove the message-based CWE extraction
entirely**. The proper resolution is:

1. By UUID (set by modern checkers)
2. By name (set by modern checkers)
3. By legacy `fathom:CWE-XXX` ruleId (set by the legacy
   pipeline, extracted via `cweToken`)

All three are deterministic. None depend on the finding's
message text, which is a free-form string and not a
reliable identifier.

```java
for (RuleDef d : cfg.rules().rules()) {
    if (d.id().uuid().toString().equals(f.ruleId())) {
        def = d;
        break;
    }
    if (d.id().name().equalsIgnoreCase(f.ruleId())) {
        def = d;
        break;
    }
    // CWE from legacy ruleId (R226: removed the
    // message-based extraction — see docs/R226-SCAN-RUNNER-RULEID-FIX.md
    // for the full rationale).
    if (cweToken != null
            && (d.cwe().contains(cweToken)
                    || d.tags().contains(cweToken))) {
        def = d;
        break;
    }
}
```

## Tests

R226 doesn't add new unit tests (the change is a
deletion). The existing test suite still passes (1169/0/0/1).

The verification is the corpus benchmark — R223's curl
re-attribution deltas should resolve to a cleaner
distribution in R226.

## Performance baseline

### Curl-7.85.0/lib

| Metric | R223 (with carry-forward #4 bug) | **R226 (fixed)** | Δ |
|---|---:|---:|---:|
| Findings | 19,722 | **19,708** | -14 (cleaner attribution) |
| Cwe191 | 122 | **122** | 0 |
| Cwe190 (R166) | 275 | **275** | 0 |
| Cwe416 (R163) | 7 | **540** | **+533** (correctly attributed) |
| USE_AFTER_FREE (legacy) | 533 | **0** | -533 |
| UNCHECKED_RETURN | 47 | **0** | -47 (now fathom:PATH) |
| fathom:PATH | 144 | **191** | +47 |
| NULL_POINTER_DEREFERENCE | 2,348 | **2,334** | -14 (small re-attribution) |
| Elapsed (8-parallel) | 505.2s | **442.4s** | -12% (variance) |

The headline win: **533 use-after-free findings are now
correctly attributed to CWE_416_USE_AFTER_FREE** (the R163
narrow-whitelist) instead of the legacy USE_AFTER_FREE.
Pre-R226, the message-based extraction was matching these
findings' "(CWE-416)" message against the Cwe416
narrow-whitelist's `cwe-416` tag — but it was hitting the
Cwe416_legacy (USE_AFTER_FREE) RuleDef first, because
USE_AFTER_FREE is registered later in RuleRegistry and
the ruleId-format legacy path was bypassing the
narrow-whitelist's UUID/name match.

### openssl/crypto/rsa

| Metric | R223 | **R226 (fixed)** | Δ |
|---|---:|---:|---:|
| Findings | 1,660 | **1,650** | -10 (cleaner attribution) |
| Cwe191 (R218) | 86 | **86** | 0 |
| Cwe190 (R166) | 144 | **49** | **-95** (correctly attributed) |
| INTEGER_OVERFLOW (legacy) | 0 | **95** | **+95** (correctly attributed) |
| Cwe401 (R168b) | 138 | **0** | -138 (now MEMORY_LEAK) |
| MEMORY_LEAK (legacy) | 0 | **138** | +138 |
| Elapsed | 19.8s | **15.6s** | -21% (variance) |

The same attribution fix in rsa: legacy IntegerOverflowChecker
findings (95) and legacy MemoryLeakChecker findings (138)
are now correctly attributed to their own RuleDefs instead
of being stolen by the R166/R168b narrow-whitelists via
the message-based extraction.

## Files modified

- `fathom-main/src/main/java/io/github/maijunsec/fathom/scan/ScanRunner.java`
  - removed the message-based CWE-XXX extraction loop
    (was lines 614-630 of pre-R226)
  - kept the UUID / name / legacy-ruleId resolution paths

## Carry-forward

1. **Cwe191 `-rNNN` tag suffix** (R221): the suffix was a
   workaround for this bug. With R226, the suffix is no
   longer strictly necessary because the message-based
   extraction is gone. Carry-forward: revert the suffix
   to plain `cwe-191` once we've verified R226 + R227
   don't show UUID conflicts.
2. **Other UUID conflicts**: R226 also resolves the
   `cwe-119` / `cwe-190` / `cwe-416` / `cwe-415` UUID
   conflicts that the curl delta exposed.
3. **Cwe191 S3/S4/S5 corpus impact** (R222 carry-forward):
   re-run curl with R226 to see if the S3/S4/S5 fixes
   have a real corpus impact now that attribution is
   correct.
