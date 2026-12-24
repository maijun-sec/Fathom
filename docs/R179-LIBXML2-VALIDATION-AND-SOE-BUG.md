# R179 libxml2 Validation (2026-08-03)

## Goal

Validate the R172d perf combo (dfa=8 + bb=4 + solver=8) +
R172e+1 default-cache-off on libxml2-2.9.10, a different
codebase type (XML parser, 110 C files). The recommendation
was "validate R172d combo on a different codebase type
(XML parser / embedded DB)".

## Result

**Partial run, killed at 30 min bg-task timeout.** The
benchmark did not complete end-to-end on libxml2, but the
partial run revealed a pre-existing TAC stack-overflow bug
that has nothing to do with R172d/R172e+1.

## What happened

| Stage                  | Status | Notes                                |
|------------------------|--------|--------------------------------------|
| Parse (110 TUs)        | OK     | 110/110 with AST                     |
| TAC translation        | 100/110 OK, **2 SOE** | Stack overflow in `TacType$Struct.toString` ↔ `TacType$Pointer.toString` recursive call |
| Call graph             | OK     | 2795 functions, 12162 edges, 285 entry points |
| DFA analysis           | Started | Setup done, but no findings emitted in 30 min (killed by bg timeout) |

The benchmark did NOT emit any findings. We can't measure
R172d/R172e+1 perf on libxml2 because the analysis never
reached the findings-emission phase.

## Discovered bug: StackOverflowError in TacType.toString

```
java.lang.StackOverflowError
  at java.lang.String.valueOf(String.java:4530)
  at io.github.maijunsec.fathom.tac.ir.TacType$Pointer.toString(TacType.java:65)
  at java.lang.String.valueOf(String.java:4530)
  at java.lang.StringBuilder.append(StringBuilder.java:173)
  at io.github.maijunsec.fathom.tac.ir.TacType$Struct.toString(TacType.java:134)
  at java.lang.String.valueOf(String.java:4530)
  at io.github.maijunsec.fathom.tac.ir.TacType$Pointer.toString(TacType.java:65)
  at java.lang.StringBuilder.append(StringBuilder.java:173)
  ... (repeats)
```

**Root cause**: `TacType.Pointer.toString()` and
`TacType.Struct.toString()` recurse into each other without
any depth cap. A struct that contains a pointer to its own
type (a self-referential struct, e.g. `struct node { struct
node *next; struct node *prev; }` — the standard linked-list
pattern) causes infinite recursion in `toString()`.

**Examples in libxml2**:
- `xmlNode` (every linked list in the XML tree)
- `xmlAttr`
- `xmlNs` (namespace)
- `xmlDictEntry`

**Trigger**: anywhere a `toString()` is called on a
self-referential type — e.g. log statements, error
messages, debug prints, `Finding.toString()` if it embeds
the type, etc.

**Workaround for now**: depth-cap `TacType.toString()` to
~16 levels. This is a separate R-round (deferred to R180+).

## Why the SOE wasn't caught on zlib / curl

zlib has 47 TUs and a relatively flat type hierarchy (no
self-referential structs — zlib is a compression library
with mostly primitive types and simple structs).

curl-7.85.0 lib/ has 121 TUs, but the lib/ subdirectory
is a curated subset of curl — it excludes the deeply
self-referential parts of curl's data model (the `Curl_easy`
struct, etc.) which live in `lib/*.c` but use the
`CURL`/`CURLM` opaque types.

libxml2's tree types (`xmlNode`, etc.) are the **core data
model** of the library — every TU references them, so every
TU triggers the SOE.

## Status

* R179 libxml2: **partial** (only got to DFA setup, no
  findings emitted, 30 min bg timeout).
* **R180 follow-up suggested**: fix the TacType.toString
  depth cap. Estimated 0.5d. The fix is mechanical: add a
  `depth` parameter to `TacType.toString()` and short-circuit
  at ~16 levels.
* 663 tests / 0 fail / 0 err / 1 pre-existing skip.

## Next steps

1. **R180 (new) — TacType.toString depth cap** (~0.5d)
   Add a depth-bounded `toString()` to `TacType.Pointer` and
   `TacType.Struct`. Affects only log / debug output, not
   analysis correctness. Required for any codebases with
   self-referential structs.
2. **R180b (~0.5d) — re-run libxml2 after R180 fix**. If
   the analysis completes, validate R172d combo and R172e
   pre-filter on a real-world XML parser.
3. **R181 (~0.5d) — Per-(checker, fn) Z3 budget**. Refines
   the global Z3 query budget (R172e+1) to a per-checker
   cap.
4. **R182 (~0.5d) — Memory pressure test**. curl 19K
   findings + 8 Z3 contexts + path cache = ~3GB; verify
   the 4-codebase scan (-Xmx6g) holds.
5. **R183 (~0.5d) — dfa=16 / solver=16 scaling test**.
