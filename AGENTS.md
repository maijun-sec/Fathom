# Fathom - agent notes

Fathom is a C/C++ program-analysis engine. It parses C/C++ with Eclipse CDT
and Clang-style front ends, lowers the AST to a three-address-code IR
(`fathom-tac`), and runs dataflow, taint, pointer and rule checking over that
IR (`fathom-dfa`).

## Reference implementation: Plumb

The user maintains a second, multi-language program-analysis engine, **Plumb**,
in a sibling directory (`../Plumb`, same parent as this repository). It is the
reference implementation for everything in Fathom **except** the TAC IR and the
CWE/rule definitions.

Standing rule:

> Apart from the TAC IR and the rule/CWE definitions, implement Fathom by
> referencing Plumb's implementation and copying the code over.

This applies in particular to:

- dataflow analysis
- taint analysis
- global callgraph construction (CHA / RTA / k-CFA)
- TAC storage
- pointer analysis
- domain-sensitive analysis

What stays Fathom-native, and must NOT be copied:

- `fathom-tac` - the IR and its lowering from the C/C++ AST.
- the CWE / MISRA rule definitions and the checker front ends that encode them.

How to apply it in practice:

1. Before writing a new analysis module in Fathom, look for the counterpart in
   Plumb (`plumb-dfa/src/main/java/org/plumb/dfa/...`) and read it.
2. Copy the implementation, then adapt only at the TAC boundary - the place
   where the code touches Plumb's IR types has to become Fathom's IR types.
   Anything Java-specific (reflection, bytecode libraries, framework
   annotations, javac AST) has no C/C++ meaning and is dropped rather than
   translated.
3. Keep the port visible: the module's header comment says which Plumb file it
   came from, and the round's document records what was ported and what was
   left out.
4. A port is not done when it compiles. It is done when the same measurement
   the original module was responsible for still holds (see "Measurement").

## Measurement

Every behavioural change is measured with the real runner over the Juliet
corpus, not with ad-hoc probes.

- Baseline = the current `HEAD`, new = the working tree. Both sides use the
  **same** runner classes and the **same** non-engine classes; only the code
  under test differs.
- The classpath of the engine under test must be **first**, and the directory
  holding it must be checked for the expected class files before the run.
  A stale directory earlier on the classpath silently measures the wrong code.
- Compare per-family numbers, and refuse to merge two sides whose family sets
  differ - a batch killed by a time limit is not a batch that finished.
- The module compiles with `release 17`. Java 21-only constructs (unconditional
  pattern matching) must not appear.
- A **cell is the flow number**, not the file-name suffix. One flow has several
  spellings in the corpus (`_83a.cpp`, `_83_bad.cpp`, `_83_goodB2G.cpp`), and a
  suffix key never sees the second spelling.
- A file that carries **only a good entry point** is a scoring artefact, not a
  miss: the runner scores it against the family's bad name, so an engine that
  stays silent on it lands in the "bad missed" list.
- The runner's attribution is **bucket-level**, not file-level. One family
  bucket shares a single `FindingReporter`, and `countFile` matches a finding
  against the bucket's bad / good name expansion by the function name the
  finding carries. So one finding on a bad-named function turns **every** file
  of the bucket into a true positive, and one finding on a good-named function
  turns the whole bucket into a false positive. A C++ class bucket of the
  Juliet corpus carries four spellings (`83a`, `83_bad`, `83_goodB2G`,
  `83_goodG2B`), so **one engine detection is worth four TP rows**. When a
  round reports a gain, say both numbers - "N buckets, each 1 finding" is the
  engine-level truth, "N x 4 files" is the runner-level number.
  `fathom-dfa/src/test/java/org/fathom/dfa/checkers/juliet/JulietBucketVerdictProbe.java`
  replays that attribution and classifies every finding by the function it
  landed on; use it before quoting a TP number.
- The name `w32` is **not** platform noise. Measured on the baseline, 678 of the
  820 `w32` files of CWE-134 are reported - that family's sink is the standard
  `vsnprintf`. Report the `w32` count as its own column; do not deduct it.
  `fathom-dfa/scripts/juliet_flow_gaps.py` prints the table on this shape.

## Hard constraints

- **No commercial tool names** (vendor, product, internal format, or
  proprietary switch names) in code, comments, documentation, or commit
  messages. Write "a commercial static analysis tool" instead. Source material
  derived from such a tool's implementation must not be committed.
- **Code comments and commit messages are English.** Chinese prose inside
  markdown documents is fine.
- Reference code as *file path + symbol name*, not as line numbers.

## Build

```powershell
# compile + compile the tests (the module targets release 17)
mvn -o -pl fathom-dfa -am -DskipTests test-compile

# run one test class
java -jar D:\cache\mvn_repo\org\junit\platform\junit-platform-console-standalone\1.11.4\junit-platform-console-standalone-1.11.4.jar `
  --class-path="fathom-dfa\target\test-classes;fathom-dfa\target\classes;fathom-tac\target\classes;<deps>" `
  --select-class=org.fathom.dfa.analyze.R267FormatPositionAndExposureChainTest --details=summary --disable-ansi-colors
```

Round documents live in `docs/` and carry the measurement tables.
