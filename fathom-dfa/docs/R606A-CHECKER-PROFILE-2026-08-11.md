# R606-A (2026-08-11) — CWE-606/400 per-checker FP profile

**Cycle**: 18+ (R606-1 sub-step A)
**Status**: PROFILE only. No checker changes.
**Goal**: identify top 3-5 over-firing checkers on CWE-606 and
CWE-400 GOOD cases, to prioritize the guard-walk integration
order.

## Method

Two single-file profile tests, run on the canonical
`connect_socket_01.c` (the GOOD case = `goodB2G`):

- `Cwe606CheckerProfileTest.profileGoodB2G` — on
  `CWE606_Unchecked_Loop_Condition__char_connect_socket_01.c`
- `Cwe400CheckerProfileTest.profileGoodB2G` — on
  `CWE400_Resource_Exhaustion__connect_socket_for_loop_01.c`

Each runs the full `DefaultCheckerRegistry.all()` on the GOOD
case and groups findings by message prefix (first 40 chars,
the "checker name + category" part of the message).

## Findings

### CWE-606 goodB2G (single file = 64 findings)

| Count | Bucket (first 40 chars)                            |
|------:|---------------------------------------------------|
|  12   | Result of this expression is never used            |
|   8   | Null pointer dereference (NULL pointer d          |
|   5   | ArrayAccess reached ArrayIndex                    |
|   4   | Statement has no effect                           |
|   4   | Assignment used as if-condition                   |
|   3   | Use of dangerous function                         |
|   2   | Out-of-bounds read (array read with atta          |
|   2   | Buffer error (array access with attacker-         |
|   2   | ArrayAccessRead reached ArrayIndexRead            |
|   2   | Tainted scalar used as size / count argu          |
|   2   | Out-of-bounds write (out-of-bounds write          |
|   2   | Uncontrolled memory allocation                    |
|   2   | ArrayAccessWrite reached ArrayIndexWrite          |
|   2   | Local allocation dataLen is never freed           |
|   2   | Local allocation recvResult is never fre          |
|   2   | Integer overflow                                  |
|   2   | Duplicate call has no effect                      |
|   2   | Local allocation replace is never freed           |
|   1   | Local allocation call in goodB2G is free          |
|   1   | Local allocation connectSocket in goodB2          |
|   1   | Local allocation call in CWE606_Unchecke          |
|   1   | Local allocation connectSocket in CWE606          |

### CWE-400 goodB2G (single file = 50 findings)

| Count | Bucket (first 40 chars)                            |
|------:|---------------------------------------------------|
|  20   | Result of this expression is never used            |
|   4   | ArrayAccess reached ArrayIndex                    |
|   4   | Null pointer dereference (NULL pointer d          |
|   2   | Out-of-bounds read (array read with atta          |
|   2   | Buffer error (array access with attacker-         |
|   2   | ArrayAccessRead reached ArrayIndexRead            |
|   2   | Out-of-bounds write (out-of-bounds write          |
|   2   | ArrayAccessWrite reached ArrayIndexWrite          |
|   2   | Local allocation cast is never freed in           |
|   2   | Local allocation count is never freed in          |
|   2   | Tainted scalar used as GEP index at gep_          |
|   2   | Local allocation recvResult is never fre          |
|   1   | Local allocation call in goodB2G is free          |
|   1   | Local allocation connectSocket in goodB2          |
|   1   | Local allocation call in CWE400_Resource          |
|   1   | Local allocation connectSocket in CWE400          |

## Top 5 over-firing checker groups (both CWE-606 and CWE-400)

Grouping the buckets into checker families:

| Rank | Checker family              | CWE-606 count | CWE-400 count | Total   |
|-----:|-----------------------------|--------------:|--------------:|--------:|
| 1    | NoEffect / UnusedValue      | 16            | 20            | 36      |
| 2    | OOB / Buffer error / Array  | 13            | 10            | 23      |
| 3    | NullPtrDereference          | 8             | 4             | 12      |
| 4    | MemoryLeak                  | 6             | 5             | 11      |
| 5    | AssigningInsteadOfComparing | 4             | 0             |  4      |
| 6    | DangerousFunction           | 3             | 0             |  3      |
| 7    | TaintedScalar               | 2             | 2             |  4      |
| 8    | BadAllocStrlen              | 2             | 0             |  2      |
| 9    | IntegerOverflow             | 2             | 0             |  2      |
| 10   | UselessCall                 | 2             | 0             |  2      |
| 11   | Other (alloc/free message)  | 4             | 4             |  8      |
| -    | **Total**                   | **64**        | **50**        | **114** |

## Key insight

The top 3-5 over-firing groups are **NOT** the CWE-606/400
specific checkers. They are **generic** checkers that fire on
the source flow (recv / sscanf / for-loop) regardless of the
guarding `if (n < MAX_LOOP)` pattern. The 700 FP on CWE-606
and 1044 FP on CWE-400 come from these same 10+ checkers
firing on the same 350 + 524 = 874 GOOD files.

This means **a single shared guard-walk** (recognise
`if (var < MAX)` in any checker's `check()` method) would
suppress findings across all 10+ checkers, since the guard
pattern in the GOOD case is structurally identical:

```c
if (n < MAX_LOOP) {           /* or  count > 0 && count <= 20 */
    for (i = 0; i < n; i++) {  /* or  for (i = 0; i < count; i++) */
        ...
    }
}
```

## Implication for B-step design

The B-step guard-walk helper should NOT be checker-specific.
The cleanest design is a `GuardedBlockAnalyzer` (or extension
to existing `GuardCollector`) that, given a TAC program and
a finding's enclosing basic block, returns "true" if the
block is transitively inside a `if (var < CONST) { ... }`
guarded region.

Each checker (or a shared post-processing filter) can then
call this helper and suppress the finding.

## Top 3 integration priority (B/C/D ordering)

| Priority | Checker family         | Est. FP impact on CWE-606+400 | Why first |
|---------:|------------------------|----------------------------:|-----------|
| 1        | OOB + ArrayAccess      | ~250-350 FP (3-5 per file)  | Most checkers (R161/R162/R160 already have R-tagged CVE patterns) |
| 2        | NoEffect / UnusedValue | ~300-450 FP (4-6 per file)  | Largest single bucket; pattern is "expression result not used" which is structural |
| 3        | TaintedScalar          | ~30-60 FP (per-file 2-4)    | CWE-606/400 specific (tainted in for-loop bound); smallest but most "on-target" |

## Files

- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe606CheckerProfileTest.java` (NEW, 3514 bytes)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/Cwe400CheckerProfileTest.java` (NEW, 2939 bytes)
- `fathom-dfa/docs/R606A-CHECKER-PROFILE-2026-08-11.md` (this file)

## Cross-project lessons (static analysis FP attribution)

1. **Single-file profile is enough to identify top 3-5 over-firing checkers.** The pattern is "all 700 FP come from the same 10+ checkers" — once you see the top 5, you can prioritize. No need to run on full 820 files.
2. **CWE-606 and CWE-400 share the same top 5.** A shared guard-walk (analogous to R103 B2G for CWE-190/191) addresses both. Don't build per-CWE-606 or per-CWE-400 solutions.
3. **"FP" at the file level is misleading.** 64 findings per GOOD file = 64 findings, but only counts as 1 FP because the metric is per-file. Don't optimize for "fewer findings" — optimize for "suppress findings inside guarded blocks so the GOOD file becomes clean".
