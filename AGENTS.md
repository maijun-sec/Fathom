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
- **The census has to cover the side the round changed.** The 15-family
  census the rounds inherited wires the NULL-pointer families (their
  driver runs the null checker), so a round that changes the TAINT side
  was measuring a corpus that cannot move - and a round that changes the
  null side had no taint family at all. R413 changed the taint side's
  sink decision and its 15-family census was byte-for-byte identical on
  both sides, which said nothing about the round; the family that can
  move (CWE-78, whose driver wires the taint checker) had to be run
  separately, in the driver-level measurement. **Name the side the round
  changed, and run the families of THAT side** - a census of the other
  side is not evidence of no regression, it is evidence of no measurement.
- Compare per-family numbers, and refuse to merge two sides whose family sets
  differ - a batch killed by a time limit is not a batch that finished.
- **Every census file has to carry the completion marker.** A family whose
  output was cut short (a killed JVM, a host under load, a sibling session
  taking the CPU) leaves a file that LOOKS like a result - it has the
  bucket lines of the part that ran - so a byte comparison against it
  compares a truncated run with a complete one and reports "different".
  R413's CWE-606 old side was cut short this way; the re-run was
  byte-for-byte the same as the new side. **Check the marker on both
  sides, and re-run a family that lost it** - never compare a truncated
  file.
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
  `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/JulietBucketVerdictProbe.java`
  replays that attribution and classifies every finding by the function it
  landed on; use it before quoting a TP number. It runs the **taint-only**
  registry, so for the memory-leak families use
  `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/FreeNonHeapBucketProbe.java`
  - and copy the bucket's **short** helper names (`badSink`) into the bad /
  good sets the way `countFile` does, or every finding lands in `OTHER` and
  the probe reports silence for a bucket that in fact fired. The number of
  spellings per bucket is not fixed: R297's CWE-762 container buckets carry
  two (`_72a`, `_72b`), so that round's 360 detections were worth **720** TP
  rows, not 1440.
- The name `w32` is **not** platform noise. Measured on the baseline, 678 of the
  820 `w32` files of CWE-134 are reported - that family's sink is the standard
  `vsnprintf`. Report the `w32` count as its own column; do not deduct it.
  `fathom-dfa/scripts/juliet_flow_gaps.py` prints the table on this shape.
- A change to the **runner** changes the parse, so it can move families that do
  not use the checker you touched. R288 wired a runner change into the parser
  and it fixed nothing on its target cells while costing 100 TP across three
  other families - two of which do not run the taint checker at all. **Measure a
  runner change on its own**; do not bundle it with an engine change, and do
  not ship it on the strength of a targeted probe alone.
- Another session building in the same working tree **takes the class files away
  mid-run**. R289's first corpus A/B lost `fathom-dfa/target/test-classes` to a
  concurrent build and every driver died with `NoClassDefFound`; `mvn clean`
  makes it worse, because it deletes the directory the other session is writing
  into. The fix is not to wait: **snapshot the class directories into a private
  directory**, run one driver per JVM, and put the old side's baseline resource
  files in an overlay directory at the front of the classpath. Then the run
  touches no `target/` directory and the other session can keep building.
- **Changing the measurement harness changes what the numbers mean.** After
  switching to the isolated run, prove the harness is equivalent: the old side
  must reproduce the previous round's surefire numbers **digit for digit** for
  every family that can move. R289's isolated old side matched R288 on all five
  such families before the new side was allowed to produce a number.
- **Total over the drivers, not over the slugs.** Several drivers share one
  family - CWE-122 and CWE-127 each have three over the same family - and a
  total taken over the slugs counts one of them and drops the others (about
  2800 files). The rounds' printed totals were slug-collapsed, so they are
  **not comparable** with a per-driver total; when a round compares against
  an earlier round's numbers, take both sides from the per-driver JSONs, and
  say which caliber the numbers are in.
- A family whose registry wires **no taint checker** cannot move when the
  `taint.sinks` family changes, and no checker outside the taint family reads
  that family. Name the families that can move, run those on both sides, and
  say which ones you left out on purpose - but never merge two sides with
  different family sets into one total.
- **Run the mini-case suite on both sides before the corpus.** It is the
  cheapest signal for an analysis-side change, and the only one that catches a
  relaxation that turns a pinned silence into a finding. R290's first gate
  relaxation ("the sink argument carries taint at all") was green on a targeted
  probe and turned **41** element cases of the suite red; the corpus run would
  have read that as a gain.
- **Know the noise floor of the timing method before quoting a percentage.**
  The alternating min-of-N timing (`tmp/r296/time_driver2.py`) on this host has
  a floor of roughly **+/-6%** on a 0.35-minute driver. That is not a guess:
  R297 measured **+6.4%** on a driver whose registry runs only
  `UninitializedReadChecker`, so none of the classes that round changed were
  ever executed on that path - the 6.4% was the instrument.
  Calibrate the floor by timing a change that is **provably inert** on the
  attribution driver, and when the effect is smaller than the floor, say
  "not measurable" instead of printing the number. R296's "+5~7%" is exactly
  that case: it sits at the floor, and the attempt to split it into a
  front-end part and a checker part produced two numbers that were both
  noise.
- **Another session's uncommitted changes contaminate the baseline, not just the
  class files.** The class-file race is handled by snapshotting, but a *resource*
  file another session edited (`fathom-rules/src/main/resources/...`) lands in the
  snapshot too, and then the old side is no longer HEAD. Put **HEAD's** copy of
  every changed resource into **both** sides, so the round measures the round.
- **The old side is HEAD's engine compiled into a copy of the new side's tree.**
  That gives one property the incremental build does not: every class the two
  sides share is *the same file*, not merely equivalent. Compile
  `git show HEAD:<file>` over the snapshot's class directory, delete the classes
  that HEAD does not have, and let the build script refuse to continue if the
  two trees differ in anything but the code under test.
- **The old-side helper has to copy the classes of a module PER PACKAGE.**
  A module holds several packages (`fathom-tac` holds `io.github.maijunsec.fathom.tac.ir` and
  `io.github.maijunsec.fathom.tac.translate`), and a helper that copies only the classes of the
  FIRST changed file's package leaves the rest of the module on the NEW side.
  The old side then is a **hybrid** - the new builder against HEAD's IR class -
  and every function it lowers comes out **empty**: the suite shows hundreds of
  failures that have nothing to do with the change.
  => The tell: the failures are "the function has no load", "no BinaryOp in f",
  "the function contains: []" - i.e. the **IR is empty**, not the **verdict is
  wrong**. => Check the old side against the PREVIOUS round's numbers before
  believing any of them.
- **Another session in the same working tree RESTORES the tree, and the
  restore takes your edits with it.** The class-file race is solved by
  snapshotting, but a `git checkout` in the other session puts the
  sources back, so a round that measured a change can find the change
  gone from the tree an hour later - and the build that follows measures
  the *old* code without saying so.
  => Keep the round's edits in a **replayable script** (an idempotent
  patch that says "already there" when it is), keep a **copy of every
  new file** next to it, and **run the script again right before the
  commit**. => Measure against the **snapshot**, not against the tree:
  the snapshot is immune, so the numbers stay the numbers even while
  the tree moves under you. => Check the tree's diff before the commit
  (`git status --porcelain`) and after it: a round that commits half of
  its change is a round whose document and whose code disagree.

## Locating a gap

- **A pointer that travels inside a container needs a path, not just a
  variable.** The cross-function view that carries "the caller handed this
  pointer over" cannot see a call in which the caller hands over
  something that *holds* the pointer.  Three shapes - the address of the
  caller's pointer, an array element, a struct member - are one
  mechanism, and the thing that says "which place" is a **path**: a
  dereference, an element, a member.  Fathom already keeps that path on
  the taint side (`ParamPath`); the allocator side has to use the same
  vocabulary, and the two sides of a call have to name the *same* place.
- **A path that matches "some element of this container" is not a path.**
  The caller fills element 2 and the callee reads element 3, and nothing
  travels.  Pin that with a case that reads a *different* element on
  purpose - a view that only knew "this array holds a dirty pointer"
  would report it.
- **The two sides of a call must agree on the place, and the shapes are
  not the same on both sides.**  A load from a *pointer* reads what the
  pointer points at (one dereference below it); a load from an *element
  address* reads the element itself (the element is a place of its own).
  Which one it is comes from the type - `TacType.Array` against
  `TacType.Pointer` - and guessing it manufactures findings.
- **In TAC, `&x` is a value inside a constant, not an operand kind.**
  `TacOperand` is sealed over `TacVar` and `TacConst` only; the address
  rides in a `TacConst` that carries an `AddressOf` payload.  So
  `x instanceof TacOperand.AddressOf` does not even compile - read the
  address with `TacAddresses` and the cell model `AddressCells`, which
  already know how to follow a producer chain down to the address leaf.
- **`TacVar.name()` is the base name; `TacVar.toString()` is the
  versioned one.**  Two name spaces, and mixing them is silent: a map
  keyed by the base name cannot tell `data_1` from `data_2`, and a map
  keyed by the versioned name does not line up with a map that is keyed
  by the base name.  Decide which one each map is keyed by, and keep
  the kinds that have to line up in the same one.
- **Two callers that fill a parameter with different allocators are two
  contexts, not one unknown.**  Merging them into "the kind is unknown"
  loses a real bug; merging them into "the first one wins" invents one
  on the caller that was right.  Keep the kinds apart and judge the
  release against each of them.
- **A green suite on the new side does not prove the new code produced
  the finding.**  Run the *new* cases against the *old* engine: the
  cases that must fail there are the ones that pin the new capability.
  A case that passes on both sides pins nothing about the change - it
  may even be pinning the old behaviour.

- **An indirect call is invisible to every cross-function view that does not
  resolve the pointer first.** A call through a function pointer names a
  *variable*, so a checker that reads the callee's name off the operand sees
  `"funcPtr"` and matches no function. The target is in the IR: the C/C++ front
  end keeps the target's **name as a string constant** (`funcPtr_0 = "badSink"`).
  R44 had already written that resolution for the memory-leak checker, as a
  *private* helper - R294 moved it to `CalleeTargets` and gave it to the
  allocator checker as well. **Before writing a resolution, look for one in
  another checker and share it.**
- **A property the front end lowered away may still be in the IR.** The C++
  reference *binding* is lowered to a copy (the assignment is an ordinary
  `Assign`), but the reference survives in the **parameter's type**
  (`TacType.Reference`, printed `char*&`). So "is this parameter a reference?"
  is decidable, not a guess - and the difference between a reference parameter
  and a by-value pointer parameter is exactly the difference between a real
  finding and a manufactured one. Pin that discriminator with its own case.
- **"Is this variable file-scope?" is a front-end fact, not an analysis-side
  reconstruction.** A use of a file-scope variable and a local of the same name
  are the *same SSA name* (`data_0`) - the IR had no way to tell them apart, so
  R296 added `TacFunction.globalRefs()`. The analysis side cannot rebuild it: a
  scalar local has no `Alloca`, so "what does this function declare itself" is
  invisible from the IR (R279 §7). The marker has to be stamped by the front
  end, and the **shadowing decision must be deferred to the end of the
  function** - the function's own declarations are only complete once its body
  has been lowered.
- **A name is not an object: the scope key carries the linkage.** A file-scope
  variable with external linkage is one object for the whole program
  (`global#name`); one with internal linkage (`static`) is one object per
  translation unit (`static:<file>#name`). Reuse the taint side's keys
  (`GlobalVarScopes`) instead of inventing a second set - two analyses that
  name the same object differently is a silent bug.
- **The kind of a shared object is a set, and the verdict rule is the opposite
  of a parameter's.** Two functions can write two different allocators into one
  global, and the writers have no order relation - unlike parameter call sites,
  which are attributable contexts. So a release is reported only when
  **every** kind the object can hold contradicts it. Reporting on "any mismatch"
  fires on a release that one of the writers made correct.
- **The release usually names a copy, not the object.** `char *data = global;
  delete[] data;` releases a local. The copy has to carry the object's
  identity, or a cross-object view never reaches the release site.
- **Storage duration is not the same as scope.** A block-scope `static` has
  STATIC storage duration - it lives for the whole run - and the IR says so
  (`TacInstruction.Alloca.staticLocal`). Treating it as STACK produces a
  finding with the wrong wording.
- **A round that changes the IR must put the front end back on the old side
  too.** Otherwise the old side measures a hybrid that never existed: HEAD's
  engine compiled against the new front end, or the new engine against HEAD's
  front end, are both something no user ever ran.
- A whole Juliet sub-family silent at once is usually a **sink-family gap**, not
  an analysis gap. The checker's sink family decides what counts as a sink
  (`TaintChecker.checkFunction` skips a call whose name the family does not
  name), so a name that is missing from the family makes the call invisible -
  no taint, no finding, no matter what the analysis does. Check
  `fathom-dfa/src/main/resources/sink-families.properties` **first** when a
  sub-family is silent across every flow. It has happened twice: the
  wide-char spawn family (`fathom-dfa/docs/JULIET-OPT-2026-07-14.md`) and the
  Windows file-creation family (R288, `docs/R288-CLASS-FIELD-DERIVED-SINK-2026-12-14.md`).
- The family that applies is the **runner's** registry, not the rule file. The
  Juliet path-traversal drivers run the base `TaintChecker`
  (`DefaultCheckerRegistry.taintOnly()`), whose sink family is `taint.sinks` -
  not `file-path.sinks`, and not the rule-scoped families in
  `fathom-rules/src/main/resources/default-rules.properties`.
- The two properties files carry **two copies** of the same families. A change
  to a sink list has to land in both, or the engine and the rule set disagree.
- A finding on a **good**-named function turns its whole bucket into a false
  positive, so a sub-family that starts reporting is only a gain if the new
  findings land on the bad-named functions. Check that before quoting a TP.
- A silent sub-family can also be a **gate gap**.
  `TaintChecker.functionHasReachableSinkSource` skips the whole function when
  it cannot connect a source to a sink argument, so the taint can be known and
  the finding still never happens - the reverse walker has no def-use chain, so
  a value that sits in an **array element** is invisible to it. R290's CWE-78
  `w32` family was exactly that shape (the tainted command line is an `argv`
  element). When the gate is the gap, **relax it only as far as the gap's own
  shape**: "the argument carries taint at all" is too wide - it lets the
  whole-array over-approximation through and the pinned "the element holds a
  literal" / "the dirty element is a different one" cases go red. The narrow
  rule (`ParamPath.hasIndexStep`) kept the fix with both sides green.
- **A tainted parameter is not evidence.** The engine auto-taints every
  parameter whose value constant propagation cannot pin down (the R91 rule):
  "the caller may have handed over something dirty". Two Juliet sink helpers
  with the *same body* and different callers - `badSink` and `goodG2BSink` -
  therefore carry the same tainted parameter, and a gate that accepts "the
  argument is dirty" lets the coarse exec-family fallback fire on both, which
  is how R290's first corpus run produced 900 false positives for 570 true
  positives. Ask for the taint the function established **itself**
  (`TaintChecker.hasOwnTaint`: a tainted name that is not a parameter), and
  for an element's taint, ask whether the value the element holds **derives
  from a parameter** (`TaintChecker.derivesFromParameter`: the chain through
  assignment, cast, load, element pointer, member read and aggregate read).
  A value that came out of a parameter is the caller's business, and the
  caller is where the difference between the good and the bad variant lives.
- **A property the front end drops is an IR gap, not a licence to stay quiet.**
  R84 refused to flag a `delete` / `delete[]` mismatch because the TAC builder
  lowered both to one `Free` instruction without the bracket - and the comment
  said so in as many words. That is a real gap, and the fix belongs in the IR
  (`TacInstruction.Free` now carries the form), not in a guess made by the
  checker. The Juliet CWE-762 families `new_delete_array_*` and
  `new_array_delete_*` were silent for exactly this reason.
- **Carry "not known" as its own value, never as a guess.** A front end that
  cannot read a property must say so in the IR (`Boolean`, not `boolean`), and
  the analysis must treat the unknown case as compatible with every form.
  A wrong guess is not a missed finding - it is a false positive on a correct
  program, and under the bucket-level attribution it takes the whole category
  with it.
- **Do not assume the front end's DOM has the accessor you want - `javap` it.**
  CDT 9.3's `ICPPASTDeleteExpression` has no `isArray()`; the bracket only
  survives in the source text (`getRawSignature()`). The same applies to every
  other "the AST surely tells me" assumption.
- **A cross-function rule has to cover the whole chain.** One hop (caller ->
  callee) covers the flow that hands the pointer over, but the Juliet families
  also pass it through two, three and four functions before it is released.
  Resolve the parameter kinds to a **fixed point** instead of one round, or the
  long chains stay silent.
- **A cross-function view has to work in both directions.** The caller-to-callee
  direction (the caller hands a pointer over) is only half of it. A callee that
  allocates a pointer and *returns* it hands the allocator back to the caller,
  and the caller is where the release usually sits - that is the Juliet CWE-762
  flows 42 and 61. The TAC already carries the pieces (`return <var>` and
  `<var> = <call result>`); the analysis has to connect them.
- **A finding on a class member is attributed by its QUALIFIED name.** A C++
  Juliet family that hands its data to a class defines the class's methods as
  `CWE590_..._81_bad::action`, and the bad class's method and the good
  class's method share their **plain** name (`action`) - so the plain name
  says nothing about which side a finding belongs to, and the runner's name
  expansion matched nothing. The qualified name carries the class, and the
  class is exactly what the bucket's names are built from. Before R298 those
  findings were produced by the engine and then counted as misses
  (CWE-762 flows 81-84, CWE-590 flows 81/82). The separator matters: a name
  matches only when it is followed by `::` **and** a member name, so
  `..._81_bad` does not claim the members of `..._81_badness`.
- **A member call names the METHOD, not the class - and the class is what
  tells the two overrides apart.** A C++ member call carries only the
  method's name, so a view that matches a call site by the method's name
  alone hands the caller's pointer to **both** overrides: the bad class's
  method and the good class's method have the same name, and the good
  one is then judged against the bad one's pointer. The receiver says
  which object the call is made on, and the program says which class
  that object is - a temporary bound to a reference is built by a
  **constructor call**, and a constructor is named after its class (a
  `new` carries the class in `TacInstruction.Alloc`'s `typeName`).
  => the call reaches exactly the override of that class. Narrow only
  when the class is certain: a receiver that came from a parameter, or
  an object of several possible classes, reaches every override the
  static type allows.
- **The two sides of a member call must spell the class the SAME way.** A
  method defined inside its class body carries the class in the
  **enclosing-class** field; a method defined out of line carries it in
  the **qualified name**. A key built from one shape does not meet a key
  built from the other, and the pointer then reaches nobody - the
  finding is lost, not moved.
- **Two methods of the same name in ONE translation unit are one
  function.** The IR keys a function by its **leaf name** unless the
  translator recorded the class it is defined in, so the second
  definition overwrites the first and is never analysed. The Juliet
  families are laid out with one class per file for that reason - and
  a self-written case has to be laid out the same way, or it measures
  the collision instead of the dispatch.
- **"The engine did not report" and "the engine reported but nobody counted it"
  are two different gaps.** Before R292 the Juliet CWE-762 flows 52/53/54 had
  888 misses that the engine had been reporting all along - the finding landed
  on a split helper (`badSink_c`) and the runner's name expansion did not
  reach that name. Replay the attribution over the real sources before
  concluding that an analysis gap needs more analysis.
- **Fixing the attribution can expose a pre-existing engine false positive -
  count it, do not hide it.** R292 turned CWE-122's 48 hidden false positives
  into counted ones (the good side's body is byte-identical to the bad side's;
  Juliet tells them apart by whether the data is bounded, which the checker
  cannot prove). Suppressing them would only make the family's precision look
  better than it is. Report the trade as it is: +1272 true positives for +48
  false positives.
- **A runner change is measured on its own, and the old side has to reproduce
  the previous round's numbers.** R292 changed only the runner, so the old side
  held exactly the classes the previous round's new side held - it reproduced
  all 21 drivers digit for digit, which is what makes the comparison mean
  something. And keep both class trees: the next round can reuse the previous
  round's new side as its old side and skip a whole run.
- **"Element position" and "pointer arithmetic" are told apart by one
  discriminator, and the discriminator has to be "is it a pointer".** A step on
  a *pointer* addresses the memory the pointer points at, one dereference
  below it; a step on anything else - an array, an aggregate, a container, a
  reference - addresses a place of its own. Asking "is it an array" instead is
  wrong for every standard-library container, because the front end cannot name
  its type (`UNKNOWN`). Get this wrong and the two sides of a call disagree by
  **one step** - the caller says "element 0", the callee says "the thing
  element 0 points at" - and the flow is silent, not noisy. That one step was
  the whole reason the Juliet `map` flow (CWE-762 flow 74) never fired.
- **The same word in the corpus can be three different shapes.** CWE-762 flows
  72 / 73 / 74 are `vector` / `list` / `map`, and their TAC is not one shape:
  `insert` and `push_back` are member calls, while `m[k] = v` lowers to a
  pointer arithmetic step plus a store. Read the TAC of **every** variant
  before extrapolating one shape over the family - R297's first draft of its
  own document listed "map: not done" and was wrong by 296 files.
- **The instruction list a fix-point computation reads is decided by the
  function that names the value.** `FreeNonHeapChecker.definedName` decides
  which instructions `readOf` is ever called for. `Call` was missing from it,
  so every value a call produced never took part in the path computation and a
  freshly written branch was **dead code that compiled and ran**. Before adding
  a kind of value, check that the naming function knows it.
- **Share a reader instead of writing a second one.** `TaintChecker.memberCallOf`
  was a private helper; the memory-leak checker needed the same reading of a
  member call, so it became `io.github.maijunsec.fathom.dfa.analyze.MemberCalls` and both call
  it. The same applies to the taint side's container vocabulary
  (`ContainerElements`) - the allocation-kind side now speaks it too, instead of
  inventing a second way to name a container's element.
- **The same C statement has two lowerings, and an analysis that knows one
  form does not know the other.** An initializer list (`char *args[] = {a, b,
  c};`) lowers to `TacInstruction.ArrayStore`; a statement (`args[2] = c;`)
  lowers to `GetElementPtr` plus a `Store`. R290 taught the element-taint table
  the `ArrayStore` form; R300 found the exposure summary still knew only the
  GEP form - so the Juliet CWE-78 argv families (which use initializer lists)
  stayed silent while a hand-written case with statements reported. **Read the
  TAC of every variant before believing one form is "the" form.**
- **Where a value sits is not the same question as whether it is dirty.** The
  exposure summary (`TaintChecker.exposureByName`) answers "which place inside
  the parameter does the value that reaches the sink sit in"; the element
  taint table answers "is this element dirty". A value that came from a formal
  parameter is *not* a taint the callee established - the parameter is
  auto-tainted as a blanket "the caller may have passed something dirty", and
  the Juliet `badSink` / `goodG2BSink` twins have identical bodies - so it
  must not enter the taint table. It still belongs in the summary, because the
  summary is a statement about **structure**. R300 fixed the summary and left
  the table alone; mixing the two either loses the cross-function chain or
  fires on the good twin.
- **The two sides of a call have to name the same place, and the summary needs
  the whole chain.** The caller knows the taint is at `*param` (it handed over
  the address of a tainted pointer) or at one element of the object the
  parameter points at (it filled that element). The callee's summary has to
  name that same place - including when the sink argument is an object the
  callee filled ITSELF (the argv array) and the value reaches the sink through
  one of its elements. `TaintChecker.traceElementStoresToParam` is the reader
  for that shape; `ParamPath.reaches` is the matcher, and it is deliberately
  one-directional (`whole` reaches `deref`, never the other way).
- **The callee's statement about itself and the caller's statement about one
  call are two different things.** The first is a summary ("this function
  writes N bytes into its formal parameter 0"); the second is a binding ("at
  this call site, the buffer I pass holds M bytes"). Merge them and the
  callee's facts get overwritten by one caller's facts, and the next caller
  reads the first caller's answer. Keeping them apart is also where
  **domain sensitivity comes from**: the caller judges its own argument
  against the callee's summary, so two callers of one helper with different
  buffer sizes get different verdicts, and the verdict lands on the caller -
  the function that owns the too-small buffer. Plumb draws the same line
  (`FunctionSummary` vs `CallSiteBinding`); R301 copies it.
- **One shape, one reader.** The "which formal parameter does this write
  land on" walk (a formal, a load of a formal, an element of a formal) lived
  in `ParamWriteTaintCauses` for the taint side; the buffer-overflow side
  needs the same walk. Two readers of one shape drift apart, and the drift
  shows up as a flow that is silent on one side and reported on the other.
  R301 lifted it into `ParameterTargets` and both sides read it.
- **An address carries a name and nothing else - so the size has to be
  recorded where the type is.** A call argument that is `&p` is a
  `TacConst` with an `AddressOf` payload: the buffer's *type* is not
  recoverable from it, so the byte size cannot be derived there. It has to
  be recorded next to the number at the place that knows the element size
  (`BufferSizeSummary.bytesByName`). A size that cannot be derived must make
  the caller stay silent, not guess.
- **Silence is not always a gap - write down which kind it is.** Unsigned
  wrap-around is *well defined* in C, and the engine stays silent on it on
  purpose (R394): the Juliet `unsigned_int_min_*` families use exactly that
  shape to ask that it is NOT reported. The capability matrix therefore
  records such a cell as "silent by design", and the case pins the silence,
  so the day somebody "fixes" it the suite says so.
- **A matrix has to pin *where* the finding landed, not only how many.**
  Two callers of one helper, one of them wrong: the count is 1 either way,
  so a count-only case cannot tell "reported on the wrong caller" from
  "reported on the right one". `MiniCase` grew an `expectedFunction` for
  exactly this, and the domain-sensitive cells pin the function.
- **A cell that expects NO finding must not ask for a message or a
  function.** There is no finding to carry either, so the harness reads
  it as "expected a finding on function X but got: <none>" and the suite
  goes red for a reason that has nothing to do with the engine (R371:
  the cell that pins "the free happens AFTER the merge" expects 0
  findings, and its `message`/`function` requirements had to move
  inside the `expect(count > 0)` branch). The same rule applies to the
  **message**: it is composed of the fact kinds ("PointerUse reached
  Freed"), so it has to be the engine's own text, not a paraphrase.
- **A shared suite can be red because of ANOTHER round's cell.** The
  mini-case suite and the gate are shared resources: when the suite is
  red, read the failing **case id** first and ask which round wrote it
  before touching the engine. A failure whose id belongs to a
  different round is that round's business (and, in a two-session
  setup, its session's WIP).
- **A null that lives in a PLACE is invisible to a set keyed by NAME.**
  A name says which *variable* holds the null; the place says *where* the
  value lives. The place vocabulary has three kinds - a variable's own
  slot, a field of an aggregate, a cell of an array - and one rule reads
  them: **a load of a place that holds null makes the loaded value null**
  (Plumb's null channel, `PointsToSolver`). The store side and the load
  side of a place have to name the *same* place, or the flow is silent.
- **A zero CHARACTER is not a null pointer.** `buf[99] = '\0'` writes the
  byte that terminates a string; reading it back yields a character, not
  an address. The discriminator is the type of the **loaded value**
  (`TacType.Pointer`), and a value of unknown type must stay silent - the
  other direction is a finding on a correct program.
- **A set keyed by the bare NAME conflates two SSA variables of one
  function.** `call_0` (an allocation's result) and `call_4` (a call that
  returned 0) are one entry, so a name that is null for one of them says
  nothing about the other. A new capability that *propagates* those names
  turns the existing defect into new false positives - which is exactly
  what happened when the null model carried the seed along. **A derived
  model propagates its own conclusions and reads the seed; it never
  re-derives the caller's.**
- **A bucket that is already saturated cannot move in the runner's
  numbers.** The runner's attribution is bucket-level: one finding on a
  good-named function makes the whole bucket a false positive, so a family
  that several checkers fire on stays a false positive when one checker
  stops firing. Report the engine-level truth ("6 files, one finding
  each") next to the runner-level number, and say why the two differ.
- **When the full corpus is out of bounds, a sample of EVERY family
  answers "did this move anything else?".** The Juliet drivers all run
  `DefaultCheckerRegistry.all()`, so a change to one checker can move any
  family. Sampling every family's files with the one changed checker and
  diffing the two sides is cheap, and it is what caught the two false
  positives the first version of the null model introduced.
- **An object's identity cannot be the allocating INSTRUCTION.** TAC
  instructions are records, so two `malloc(10)` calls in two different
  callers are *equal* - the model then says they are one object and
  domain sensitivity has nothing left to separate. The identity is
  (scope, instruction index); the scope is the global function id, so two
  translation units' same-named functions are two scopes.
- **A points-to set keyed by the variable alone mixes two functions.**
  `name@version` separates two SSA variables of one function but not the
  same local name in two functions, so one caller's allocation lands in
  the other caller's set. The key needs the scope too.
- **A cast and a phi are not new objects.** A cast changes the static
  type and a phi merges two paths; neither creates an object, so the
  model needs a rule for each (a cast inherits the source's set, a phi
  takes the union). Without the cast rule the chain breaks at the cast
  and both aliases have an empty set - the question "are these the same
  object" cannot even be asked.
- **"I do not know" is not an answer.** Treating an unknown pointer as
  "possibly the same object" turns every free in a function into a
  possible repeat of every other free (R303: `free(data)` and
  `delete baseObject` became one object). Unknown means two objects for
  a cross-name comparison; the "same source variable" rule stays as the
  recall side.
- **A checker is stateful: one registry cannot be reused across
  files.** The heap model belongs to one store, so a registry built once
  outside the loop reports the first file's objects for every later
  file. The symptom is "the new side finds LESS", which reads like an
  improvement of the opposite kind.
- **A rule name is not a place for a mapping.** The CWE a rule covers
  lives in the rule definition (`RuleDef.cwe`, and `primaryCwe` for
  the rule that is about exactly one CWE). When the CWE number was
  also in the name, the mapping had two sources that could disagree.
- **A tie-break on a rule NAME makes the attribution depend on the
  rename.** The scan runner broke a tie between two rules covering the
  same CWE by the rule name's dictionary order, so renaming the rules
  moved them against each other and the same finding landed on a
  different rule. Break ties on the UUID - the contract - and put
  "which CWE is this rule about" in the definition.
- **A test whose class name does not match its file name is silently
  not run.** javac does not check the file name of a package-private
  type, and the test runner selects classes by file name - so a rename
  that touched the class but not the file made the test disappear
  without a failure. Check that every `.java`'s top-level type name
  matches its file name.
- **The rule registry's name and the checker's id are two name
  spaces.** The registry's name is UPPER_SNAKE_CASE (`RuleId` rejects
  anything else at run time), the checker's `id()` is PascalCase.
- **A framework package must not depend on a rule package.** The
  dependency direction is the only thing that makes a package layout
  readable. When `analyze` reached back into `checkers` for a sink
  list, a reader had no way to tell which side was on top, and every
  new rule kept adding a cycle. Verify the direction mechanically
  (`analyze` and `analyze.dataflow` must not mention `checkers`).
- **Moving a class means resolving name binding the way javac does.**
  A reference binds to a single-type import first, then to the same
  package, then to a wildcard import - and a single-type import
  SHADOWS a same-package class. Renaming by simple name therefore
  rewrites references that were bound somewhere else.
- **Two classes with the same simple name in two packages is a trap.**
  `checkers.BufferSizeSummary` (a flat map) and
  `analyze.dataflow.BufferSizeSummary` (a record) shared a name, and
  an explicit import of the second shadowed the first inside the
  first's own package. Disambiguate the name, do not rely on the
  import.
- **Build the rename table per module.** Two modules can own classes
  with the same simple name, and a table shared across modules reads
  an ambiguity that does not exist in the module being moved - so the
  import is left behind and the code stops compiling.
- **Renaming a class means renaming its file.** javac does not check
  the file name of a package-private top-level type, and the test
  runner selects classes by file name - a rename that touched the
  class but not the file makes the test disappear without a failure.
- **Change visibility with the exact declaration text, not a
  regex.** A regex over declarations also matches call sites
  (`return of(fn, addr, params, 0);`) and stacks modifiers
  (`public private static`). Replace the declaration text once, and
  assert the replacement count.
- **A test that reads package-private members must move with the
  class.** The alternative is making the member public for a test
  only - prefer moving the test, and promote the member only when
  production code outside the package needs it.
- **A move script that resets the tree wipes uncommitted edits to
  tracked files.** `git reset --hard HEAD` restores tracked files, so
  notes and documents written before the move are silently lost.
  Write them after the move, or keep them outside the tree.
- **A finding's rule id comes from the engine, not from the checker.**
  A checker that reports a finding without a rule id gets one from the
  finding's KIND, and a checker that reports a suspicious path gets one
  from a hard-coded table of the built-in checker ids. So overriding
  `Checker#id()` is not enough for a rule outside that table - it needs
  its own seam (`Checker#findingRuleId()`), or its findings land under
  the kind's backstop id.
- **A rule that stands for a built-in rule must REPLACE it, not run
  beside it.** Two rules over the same detector report every defect
  twice, under two names. A standards profile therefore swaps the
  built-in rule out.
- **The association between a rule and a standard belongs in a config
  file, and the implementation details belong in another one.** The
  section id is the standard's name for the rule; the detector, the
  function-name families, the severity and the text are the rule's own.
  Two files with one shared key keep the two truths apart; one file
  with both makes the reader guess which column means what.
- **A rule's own sink family is used for the direct check, but the
  cross-function terminal sink uses the UNION of every registered
  family.** So a rule with a private sink list is not fully isolated:
  registering that list widens the sink set of every taint rule in the
  process. Measure it (build the rules, then run the default registry
  and compare) instead of assuming either way.
- **A rule that no scan path reaches cannot be measured.** A rule set
  that only its own unit test instantiates has never produced a
  finding, and its correctness is a claim, not a result. Reachability
  is part of the rule.
- **A checker that recognises its own paths by its RULE id cannot see a
  rule that stands for it.** The rule id and the detector id are two
  identities. A rule that stands for a built-in rule - a MISRA section
  reported by the built-in detector - has its own id and is the same
  detector, so a refinement that asks "is this path one of mine?" of
  the rule id answers "no" and skips the whole refinement for that
  rule. Ask the DETECTOR (`Checker#detectorId()`), and let a standing
  rule inherit it.
- **An opt-in refinement needs a harness that turns it on.** The
  reverse-validate post-pass is off by default, so a corpus A/B with
  the default settings cannot see a change in it at all - the two
  sides agree trivially and the agreement proves nothing. Turn the
  post-pass on, and prove the harness is sensitive first: the
  post-pass has to move something on that family, otherwise the
  family cannot witness the change.
- **"The guard is wrong" and "the guard changes the findings" are two
  different claims.** A checker that reports its findings directly
  rather than as suspicious paths never reaches the post-pass, and a
  refinement the forward check already covers is a safety net - fixing
  either guard changes nothing observable. Measure which one is true
  before writing the expectation, and say which in the report.
- **A javadoc `{@link}` is not evidence that the method exists.** A
  stale link in a comment ("suppression is handled by
  `{@link #reverseValidatePath}`") reads as a description of a shared
  mechanism, and a reader can build a whole conclusion on it. Grep
  for the member before repeating the claim.
- **A rule that cannot be instantiated cannot be selected, and a rule
  that cannot be selected cannot be measured.** The scan runner
  instantiates a rule from the class the registry names, with the
  no-argument constructor. A rule that only a factory can build - one
  that needs arguments - is unreachable from the scan, however
  complete its configuration is. Every rule needs a class of its own
  with a public no-argument constructor, and the identity (the
  section it covers, its severity, its text) has to be read from the
  configuration *inside* that constructor.
- **The same rule reached through two doors has to answer the same.**
  The profile builds a rule from the configuration; the runner builds
  it from the class. Those are two construction paths to one rule, so
  both have to read the same identity - otherwise the rule has two
  identities, and which one a measurement saw depends on which door
  the measurement came through.
- **"Off by default" and "cannot be turned on" are different
  statements.** A rule that is off by default is not run by a scan
  that asks for nothing; it is still run by a scan that names it. If
  the registry's `enabled` flag gates the *default set* only, then a
  rule the user named explicitly has to run - otherwise the flag
  quietly means "never".
- **A rule the scan did not run cannot be the rule that found the
  defect.** The legacy CWE-token attribution matches every rule that
  claims the CWE, and several rules claim the same one. Restrict that
  match to the rules the scan actually ran, or a finding ends up
  attributed to a rule that was off, or that a standard replaced.
- **The report advertises the rules that ran, not the rules the
  registry holds.** A rule catalogue in the report is a statement
  about this scan. A rule that is off by default, and that the scan
  did not ask for, must not appear in it - otherwise adding a rule to
  the registry silently changes every report.
- **A registry name and a checker id have to meet.** The registry's
  names are `UPPER_SNAKE_CASE` and the checker's id is whatever the
  checker says. `equalsIgnoreCase` does not bridge `MISRA_CPP_4_1_3`
  and `MisraCpp_4_1_3` - the underscores are in different places. The
  registry name has to be the upper-snake form of the *checker's id*
  (`MISRACPP_4_1_3`), not of the section's dotted spelling.
- **A profile has to be idempotent.** Applying a profile to a base
  that already holds the profile's rules registers them twice, and
  the registry rejects a duplicate id. The runner builds its base from
  the rule registry and then applies the profile over it, so the
  profile has to cope with a base that already carries the rules.
- **A scan of a directory is not a stable instrument.** The scan
  lowers the translation units in parallel into one store, so the
  order in which the functions reach the call graph - and with it the
  order in which the cross-function analyses see them - differs from
  run to run. The same side produces a different *set* of findings on
  a second run. Scan **one file per scan** when the measurement has to
  be a comparison, and prove the instrument by running one side twice
  before believing any difference.
- **A finding belongs to a rule, and the rule's name and the checker's
  id are two different namespaces.** The checker's id is camelCase
  (`NullPointerDereferenceNarrow`), the rule's name is UPPER_SNAKE
  (`NULL_POINTER_DEREFERENCE_NARROW`), so a case-insensitive string
  comparison between them matches only when the two happen to agree -
  7 of the 43 rules in the current registry. What identifies the rule
  exactly is the **class** behind it: the registry holds one rule per
  class, so a class lookup is exact and a normalized string is a
  guess.
- **A finding without a rule id must say who produced it, not what
  kind it is.** The kind is a coarse namespace - many rules report
  `SUSPICIOUS_PATH` - so the engine's kind fallback named a finding
  `fathom:PATH`: "some path was suspicious", not "this rule found it".
  Three out of four reported findings carried no rule id at all.
- **The producer context is thread-local.** The engine dispatches
  several checkers in parallel and they all report into the same
  reporter; a field would race, a thread-local cannot (one task runs
  one checker at a time).
- **A checker that states its own rule id wins.** The producer
  context only fills in a missing id - the checker that set it knew
  better than the context does.
- **A proxy assertion follows the change; its intent does not.** A
  test that used `fathom:PATH` as the evidence that "a finding
  appeared" had to change when the attribution changed. The intent -
  the cross-file free must fire - stays; the proxy that named the
  finding is replaced.
- **When the change *is* the report, the criterion changes too.**
  "The report is byte-identical" is the criterion for a change that
  must not show up. A change that is about the report is measured on
  the defect set (count, message, location) and reports the
  attribution separately.

- **A weakness is not a rule.** Two rules can cover one CWE - the
  detailed null-pointer rule and the narrow whitelist rule both cover
  CWE-476 - so a finding that carries `fathom:CWE-476` cannot be
  filed by looking at the CWE. The **detector** that produced the
  finding decides: the finding carries its producer, and the runner
  maps the producer to the rule that owns it. Before R309 the
  detailed detector's findings were filed under the *narrow* rule,
  and the detailed rule never saw a finding at all.
- **The producer and the rule id are two different names.** A
  checker may state its own rule id (`TaintedScalarChecker` says
  "Taint"), and that name is not the checker's id
  (`TaintedScalar`). One thread-local that carries one string cannot
  serve both: the runner looks the *detector* up by id, and a rule
  name would send it to a different detector.
- **A finding built outside the producer context has no producer.**
  The engine builds the path findings after every checker has run
  (the solver post-pass), so they never passed through the producer
  context. They are the findings that most needed it - the detailed
  path checkers are the ones whose sibling rule was stealing them.
- **A post-pass that rebuilds a finding drops what it does not
  copy.** `AnalysisEngine.enrichLocations` rebuilt a finding with the
  ten-argument constructor, so the producer - and then the rule it
  names - was silently dropped, and the finding fell back to the
  weakness name. When `Finding` grows a field, every constructor
  call and every copy method has to carry it.
- **Two rules over one class must not be two registry entries.** The
  registry rejects a duplicate checker id, so a user who declared a
  rule over a built-in detector got a crash - not a mis-attribution
  but a dead scan. One instance per class; *which* rule owns the
  detector's findings is decided afterwards, by the rule that claims
  it (`RuleDef.checkerIdOverride`).
- **A rule that claims a detector must be running to own a
  finding.** A claim is a statement about the detector; a rule that is
  off, or that a standard replaced, did not find anything.
- **A gate that pins an old gap has to be re-read after the gap is
  closed.** The R308 gate carried an exemption list for the two
  finding-level ids that resolved to nothing; after R309 the list is
  empty, and the gate says so.
- **A rule the scan cannot select is a rule nobody can measure.** The
  350 AST rules ran, but only through their own entry point
  (`fathom-ast-scan`): the main scan's registry knew nothing about
  them, so a finding they produced had no rule to resolve to. "The
  class exists" is not "the capability is reachable".
- **A rule set that reads the syntax tree must parse the source
  itself.** The TAC pipeline's parse expands the macros and strips the
  `#define` lines, and it force-includes the modelled system headers -
  a rule about a macro's side effects has nothing to look at, and the
  system headers' own declarations are reported as if they were the
  scanned file's (measured: 82 lines of C++ -> 1006 findings, line
  numbers up to 1304). The AST track parses the source *as written*,
  which is also what the standalone entry point does.
- **Two tracks can spell the same rule.** Six of the AST content ids
  (`memory-leak`, `use-after-free`, `double-free`, `infinite-loop`,
  `dangerous-function`, `free-non-heap`) spell a rule the data-flow
  track already has, and the registry refuses two rules with one name.
  The track's prefix is what keeps the two name spaces apart - and it
  says which track a finding came from.
- **A rule's standards are not its weaknesses.** The standards a rule
  covers (`misra-cpp-2023:5.13.3`) are not CWEs. Put them in their own
  field: the legacy weakness fallback matches a `fathom:CWE-XXX`
  finding against the rules' `cwe` / `tags`, and a rule that lists
  `cwe-758` there claims findings it did not produce.
- **A derived id is a stable id.** The AST rules' UUIDs come from
  their own content id (`UUID.nameUUIDFromBytes`), so there is no
  table of 350 constants to keep in sync with the catalogue - and two
  rules cannot collide by accident.
- **A module suite that fails on a catalogue that was there a minute
  earlier was measured wrong.** Another session rebuilt
  `fathom-style` while the `fathom-main` suite was running; the AST
  checkers were momentarily not on the classpath, so every AST rule
  looked unknown and 16 tests failed. The fix is the one the corpus
  runs already use: **snapshot the class directories and run the suite
  against the copy** (`tmp/r311/run_module_suite.py`), and check the
  snapshot's class counts before trusting the run. A maven run writes
  into `target/`, which the other session owns.
- **`-DskipTests` does nothing in this repository.** The poms pin
  `<skipTests>false</skipTests>` in the surefire configuration, so the
  user property is overridden and the tests run anyway. To compile
  without running them: `mvn ... '-Dmaven.test.skip.exec=true'
  test-compile` - and the `-D` argument has to be **quoted**, or
  PowerShell splits it into a lifecycle phase.
- **The other half of a family is a separate checker.** The lock
  family had two halves: R136 counts acquires against releases (lock
  leak), and R311 compares the *order* of the acquires (AB-BA
  deadlock). "LOCK is partial" was two capabilities, and measuring one
  of them says nothing about the other.
- **Measure before you change.** The P0 three measured 100% / 100% /
  **0%** - so two of them needed a *rule*, not a fix, and the third
  needed work that is not a one-liner. A list of "capabilities without
  a measurement" is not a list of "bugs".
- **A capability that already exists at HEAD is measured, not A/B'd.**
  The P0 three (`SizeofMismatchChecker`, `UnboundedRecursionChecker`,
  `DangerousFunctionChecker`) exist at HEAD, so their family numbers
  are a *baseline*: the A/B is about **reachability** (the old side
  cannot select the rule at all), not about the numbers moving.
- **A family with no such shape is not a gap.** Juliet's CWE-667 is
  about lock *imbalance*, not lock *order*, so a lock-order checker is
  correctly silent on it. "Silent on this family" is the expected
  result there, and the evidence that it is not noise is the
  self-written case that must fire.
- **A checker that reports without a rule id gets its *detector* id,
  not a weakness.** R308's producer context fills the id in, so the
  engine's kind-based backstop ("fathom:PATH") is nearly dead code -
  and a finding's rule id is the detector's name unless the checker
  states one. "Which weakness is it?" is answered by the rule behind
  the detector, not by the finding.
- **A fact the front end folds away is not in the IR.** `sizeof(x)` is
  evaluated at translation time into a plain constant, so "the operand
  was a pointer" - the whole of CWE-467 - is gone. No analysis can
  recover it: `malloc(sizeof(p))` and `malloc(8)` are the same
  constant. The fix belongs in the IR (a `SizeofPointer` instruction
  the constant propagation knows), not in a guess made by the checker.
- **A second copy of the registry's knowledge is wrong in the way a
  copy is wrong.** The engine kept its own table mapping a checker's
  id to a weakness token ("OutOfBounds" -> "fathom:CWE-121"), while
  the rule registry already said which rule stands for which
  detector. The copy mis-named the checkers it did not know (a token
  that names no rule at all) and pinned the ones it knew to one
  weakness even when several rules covered that weakness. R312 deleted
  it: a finding names the **detector**, and the one place that knows
  the detector-to-rule mapping resolves it.
- **"Which findings does this test count?" is a question about the
  SET, not about the filter.** When the naming changed, the filters
  that counted "fathom:CWE-121" moved to "kind is a path finding and
  the producer is the out-of-bounds detector" - the producer is
  R309's "which detector saw it", so it does not depend on how the
  finding is named. The counted set then stayed provably identical
  (same numbers on both sides) and **not one expectation had to
  move**. Filtering on the new name instead would have re-tuned
  every threshold and proved nothing.
- **A table's dead entries look like live ones.** The engine's
  "DivideByZero" arm was never reached: that checker reports its own
  `SUSPICIOUS_PATH` finding with no rule id, so R308's producer
  context had already named it. Read the trace, not the table, to
  know which entries do anything.
- **A proxy assertion has three hiding places, and grep only finds
  one of them.** When a finding's name changes, the tests that filter
  on that name break - and they hide it as a full literal
  (`"fathom:CWE-121"`), as a **prefix** (`ruleId().contains("CWE-12")`),
  or as a `startsWith`. A literal search for the old name misses the
  other two. R312's module suite caught the seventh one, after the
  search had found six. **The exhaustive evidence is the module
  suite, not the grep** - and the fix for each of them is the same:
  filter on the **producer** (who saw it), which does not depend on
  how the finding is named.
- **A constant that lives in a variable is invisible to every reader that
  only looks at literals - and the reason is often a shared reader that
  kills too much.** R313's buffer checker read the size of a `memcpy`
  from the call's argument, and the argument had to be a literal. The
  reason was not the checker: the constant facts behind it killed every
  plain variable argument of every call ("a call may write to it"),
  because that was true before an argument's address became a typed
  constant (R607). A scalar passed **by value** is a copy - the callee
  cannot change the caller's variable - so the kill was wrong, and it
  took the fact ("this copy is 48 bytes long") with it.
- **A constant has to be read in the domain of its own type.** The
  propagation records the value a variable was *assigned*; an unsigned
  variable holds the modular value. `unsigned int length = 4;` and then
  `length - 6` is 4294967294, not -2, and the difference between "huge"
  and "negative" is the difference between a reported overflow and a
  silent one. The reader lives in one place (`ConstDomain`) because two
  checkers ask the same question - and R314 added the third reader, the
  front end's fold, so the reader moved down into the TAC module where
  all three can see it.
- **A chain needs every link.** The wrap-around into an overflow chain
  has two: the size has to be resolved through the variable, and it has
  to be read as unsigned. Fixing one and not the other leaves the chain
  silent - and a silent chain looks exactly like a checker that cannot
  do it.
- **A capability matrix is a set of cells, and a cell without a quiet
  half is half a cell.** R313's matrix has 30 cells; each has a
  reporting shape and a quiet shape, and the counts are measured, not
  guessed. The gaps are written down as `KNOWN_GAP` and the false
  positives as `KNOWN_FALSE_POSITIVE`, so the suite summary counts them
  instead of the table hiding them.
- **The corpus is measured on its own; the unit suite is the gate.** The
  dfa module suite includes the Juliet corpus runners, and a full run of
  it scans thousands of files per family - on a 16 GB box it gets
  killed mid-family. Exclude the corpus runners from the unit run
  (`--exclude-classname=.*checkers\.juliet\..*`) and measure the corpus
  on a sample.
- **A conservative fallback has to ask what kind of variable it is
  looking at.** "The IR shows no definition of this address, so report
  it as a potential null dereference" is a reasonable fallback for a
  LOCAL the function declares itself - and a wrong one for a
  PARAMETER, because a parameter never has a definition in the
  function that reads it: its value comes from the caller. R314 found
  this by asking why `char c = *p;` was a null dereference. The
  fallback fires on the *shape* of the variable, so the shape is part
  of the question.
- **"The parameter is null" and "the value behind the parameter is
  null" are two facts.** A caller that hands over `&x` says something
  about the value the callee will read out of its parameter, not about
  the parameter itself - the parameter is a valid pointer to the slot.
  A channel that carries one and not the other either misses the
  defect or invents it, and the two differ by one level.
- **An argument is not only a variable.** A call site can pass a
  variable, the ADDRESS of a variable, or the result of a call. A
  reader that recognises only the first shape is blind to the second,
  and the second is the shape the pointer analysis is about. Two
  checkers needed it in the same round (the release side and the null
  side) - one reader, both callers.
- **The release state belongs to the object, not to the function.** A
  file-scope object has one storage for the whole program, so its
  release state has to be program-wide too. A per-function set says
  "released once" in each of two functions, and a global released in
  two units looks released exactly once. The key is the object's
  SCOPE key (`GlobalVarScopes`), so a global with internal linkage
  stays one object per unit.
- **Two releases are a defect only when both of them can happen.** The
  checker compared two release sites and never asked whether both can
  run; the two arms of an `if`/`else` never both run. The question is
  reachability, and `CfgLiveness` is the one reader that knows it.
- **A constant is read in the domain of its type, and the reader
  lives where both sides can see it.** The front end folded
  `0u - 1u` to -1 because the fold ran in a signed domain; the
  checkers read a recorded constant in the domain of its type. Both
  questions are the same question, so the reader (`ConstDomain`) lives
  in the TAC module, and the front end and the checkers share it.
- **The length of a copy is a count.** A `size_t` parameter turns a
  negative argument into a huge one, so `int n = -2; memcpy(d, s, n);`
  asks for nearly the whole address space. Reading the length as a
  signed number is what kept the engine silent on that shape - and the
  comparison has to be an unsigned one, or the huge value never
  compares larger than the buffer.
- **A program-wide fact cannot be filled in "as the analysis walks".**
  The release state of a file-scope object is program-wide, so the
  table that holds it has to be built from the whole program. A table
  filled in the order the analysis visits the functions carries the
  ANALYSIS's order, not the program's - and the finding then lands on
  the first release of a pair instead of the second one.
- **"Which of the two happens first" is a separate question from
  "are they the same object", and the object question comes first.**
  Two releases of one file-scope object are a double free only when
  they give back the SAME object: a release of an object the function
  allocated itself is never the second release of a cross-function
  pair, and a release of NULL is never a double free at all (the C
  standard defines `free(NULL)` as a no-op). The order only decides
  WHERE the finding lands.
- **"This release gives back a fresh object" is relative to the
  previous release.** `g = malloc(); free(g); free(g);` - the second
  release is NOT fresh: the allocation was already given back. A
  freshness flag computed from "the last assignment is an allocation"
  alone makes that pair look like two different objects, and the real
  double free disappears.
- **An order the program does not decide still needs a deterministic
  landing site.** Two releases whose order nothing can settle are
  still one defect, and it must be reported once, at the same place,
  whatever order the analysis walks the program in. Sort by identity
  and take the later one - and say out loud that it is a tie-break,
  not a claim about runtime order.
- **A reverse reachability answer has to be turned around.** "A can
  reach B" asked about the wrong pair gives the answer for the pair
  the caller did not ask about, and the finding lands on the first
  release of the pair instead of the second one. Invert it, and pin
  both directions with their own case.
- **Two release functions need not have a common caller.** The program
  may reach them through two chains that meet further up, and the
  place where they meet is a common *ancestor* - it decides the order
  exactly the way a common caller does. Without it the order is
  undecided, and the finding lands on the deterministic tie-break,
  which is the alphabetical order of the names and not the order of
  the program. Ask the *closest* ancestor: a further one sees the two
  chains through wider doors and says less.
- **A branch that the order cannot see is a branch the checker cannot
  see.** The two releases of one object may sit in the two arms of a
  branch two calls away, and the engine reports a double free the
  program cannot make. The mutual-exclusion question has to be asked
  where the two chains meet, not where each of them starts.
- **A probe whose names line up with the program cannot see a
  tie-break.** Name the functions so that the alphabetical order and
  the order of the program disagree: the fallback and the right answer
  then give different results, and the probe shows which one the
  engine produced.
- **Two readers of one path shape can disagree, and the disagreement
  is silent.** The taint side and the memory-leak side both say "which
  step inside the parameter does this value sit at", and they answer
  differently for "a step on a pointer". A release that travels inside
  a container is invisible until they agree - and merging them is a
  round of its own, because it moves the leak family's numbers.
  R317 merged them: the rules live in `analyze/ParamReads`, and the
  taint side's spelling won, because it is the one where **the two
  sides of a call meet** - the caller has an array and says "element
  0", the callee has a pointer to that array and has to say "element 0"
  too, because the pointer's first element *is* the array's first
  element.  The leak side's spelling put the two one level apart.
- **A release of a value that sits inside an object is named by a
  temporary, and the name says nothing.** `free(box->slot)` lowers to
  `field_0 = extractvalue load_0, 0` followed by `free(field_0)`, so
  the released variable is `field_0` - a name that two releases of one
  member can never share.  The release has to carry the **place** it
  gives back: the object and the path inside it
  (`analyze/ParamReads.placeOf`).  A place is named by a member step or
  an index step; the two sides of a call spell it the same way, and
  that is what makes the two releases meet.
- **A path that starts with a dereference is not a path that is one.**
  `isDeref()` asks "is the path exactly `[*]`"; the path of
  `free(box->slot)` is `[* , m:0]`, and the caller that handed over
  `&box` consumes that leading step - the callee's parameter holds the
  address, so a dereference of it reaches the caller's variable itself.
  Use `startsWithDeref()` for the binding, `isDeref()` for the reading.
- **A copy is another place, and the two questions have different
  answers.** "Whose value is this" follows a copy - the value of a copy
  is the value of its source.  "Which place holds this" does not: a
  copy has a slot of its own.  One reader that answers both questions
  with one rule set either loses the copy or invents the place, and the
  release side is the one that pays.
- **A place has to be protected against being refilled.** Two releases
  of one member are a double free only while the member holds the same
  block; `box.slot = other` between them makes them two blocks.  The
  protection is **path-granular**: a write to *another* member of the
  same aggregate is not a rewrite of the place the path names.


- **A program-wide table that every checker builds is a resource bug, and
  the measurement is identity.**  The scope table of the file-scope
  variables was built by six checkers and the points-to analysis by
  three, so one program was walked six times and three times over - and
  the copies lived at the same time.  Two copies of the same table are
  *equal* but not the *same* object, so "the numbers did not move" says
  nothing about the duplication: read the tables out of the engine and
  out of the checkers and count the **distinct identities**.  A change
  that only moves *where* a table is built moves no finding count -
  that is the point of it, and it still has to be measured.
- **The holder of a shared program-wide table belongs to the run, not to
  the JVM.**  `CheckerContext` is built once per engine run and handed
  to every checker, so a holder on it is per-run by construction and
  cannot outlive the run it belongs to.  A static cache would survive
  the run and answer the *next* store's question with the previous
  store's table.
- **The shape of "I need this table" decides the plumbing.**  Some
  checkers have a `CheckerContext` (in `initEngine`), some have a
  `DfaFunctionState` (which carries `context()`), and some had only a
  `GlobalTACStore` - and a store cannot reach the holder.  Change the
  signature rather than adding a second way in, and **delete the
  overload that builds its own copy**: a table with two construction
  paths has one path too many, and the next caller will take it.
- **A capability matrix has to cross the classes with the dimensions.**
  An edition that asks one shape of one question cannot answer "does
  the taint checker carry the fact across the file boundary" and "does
  the division-by-zero checker carry it through a pointer" in one
  place - and the answers differ, which is exactly what only shows up
  when the two axes are in one table.
- **A pointer that comes out of a LOAD is not a pointer that was
  ASSIGNED.**  The null side knows that a pointer assigned a local
  address is not null, and that a pointer returned by a helper is not
  null - but a pointer read out of a member, an array cell or a
  file-scope variable is conservatively maybe-null, whatever it was
  initialised to.  "Where did the value come from" is a question about
  the producer, and the producer of a loaded value is a load: the place
  model has to learn "this place holds a *known non-null*", not only
  "this place holds null".
- **A tri-valued fact has to say "not known" out loud.**  The place
  model of the null channel had two states - a place holds null, or
  nothing is known - and "nothing is known" was the *absence* of a
  fact, so the conservative fallback ("the IR does not show where this
  pointer came from, so it may be null") fired on every pointer that
  came out of a load.  Plumb's model is a three-valued slot by
  construction (object non-empty and no null => certainly an object;
  object empty and a null => certainly null; object empty and no null
  => UNKNOWN), and Fathom had implemented one of the three cells.
  The second direction is **"this place holds a known non-null"**, and
  its facts come from the value being *the address of an object*: an
  allocation's target, `&name`, a `GetElementPtr`, and their copies.
- **A conservative fallback may only stand down on a positive fact.**
  "Known non-null" lets the fallback stand down; "not known" must not.
  The new direction must therefore never be used to derive the
  *opposite* of "null" - the null side stays a one-way gate.
- **Do not teach a shared reader to follow a load to make a gap
  disappear.**  The obvious fix for "a loaded pointer is maybe-null" is
  to let the constant-fact reader follow `Load` / `ExtractValue`.  It
  loses true positives: "the callee writes null into a member, the
  caller reads it back" is only separable from "the caller wrote null
  into a member" *because* the reader cannot follow the load.  Fix the
  model that states the fact, not the reader that cannot see it.
- **A hand-written case's source has to be a real program, byte for
  byte.**  `"...;\\n"` in a Java string is a literal backslash and an
  `n`, so the whole snippet arrives at the parser as one line of
  garbage; the parser recovers *something*, the engine analyses the
  garbage, and the case reports numbers that belong to no program.
  The symptom is two probes of the same source disagreeing.  The
  diagnosis is short: print the **TAC** of the case and compare it
  with the TAC of the intended source - an identical TAC means the
  front end is fine and the *case* is wrong.
- **The small-case suite pins what the engine does, not what it should
  do.**  A case carries the count the engine has to produce, so a cell
  whose quiet half starts to fire can be made green again by writing
  the new count into the cell - and the suite is green while the
  capability is gone.  A capability matrix needs a **second** assertion
  that pins the *verdict* of every cell, the list of cells itself, and
  the list of open gaps and false positives; otherwise the debt can be
  paid off silently.
- **An assertion that only pins the CLAIM is constant-true with
  respect to the engine.**  The matrix's claims live in the test
  sources, so both sides of an A/B read the same claims - an assertion
  that checks the claim against the claim is green on the old engine
  too, and it measures nothing.  A matrix assertion has to pin the
  claim **and run the engine**: the claim says what the matrix wants,
  the run says what the engine does, and the two together are the
  capability.  Check the discriminating power by running the new
  assertion on the OLD engine - it must go red on exactly the cells
  the round fixed.
- **The quiet half of a cell has to be the same shape as its reporting
  half.**  A twin that differs in more than the one value under test
  measures a different question - R318's division-by-zero row had a
  quiet half that was a copy of the reporting one, and it measured
  nothing.
- **A memo for a recursive reader has to be keyed by the ENTRY
  depth.**  `NullPlaces.isAddress` walks a producer chain under a depth
  guard, so the answer depends on the depth the walk starts at: at
  depth `d` the walk has a smaller budget and runs out of depth where
  the answer at depth 0 still has one.  A memo read at any depth
  therefore answers a *different* question than the walk it replaces,
  and for chains longer than the guard the verdict changes silently.
  Read and write the memo **only at the entry depth**, and write it
  only when the walk was not cut short - then the memoisation changes
  the work, not the verdicts.
- **Putting a new shape into an IR field means checking every consumer
  of that field.**  The global table's `initializer` used to hold a
  literal, and the constant folder read it to replace a condition by
  its value.  When the initializer may hold an *address*, the folder
  has to skip that payload - otherwise `if (g)` becomes `if
  (&storage)`, which is always true, and a correct program loses a
  branch.  A new payload is a new *meaning* for that field, and every
  reader of the field has to know it.
- **A file-scope initializer is a front-end fact; the analysis cannot
  rebuild it.**  `char *g = &storage;` - the address is dropped by a
  front end that recognises literals only, so the IR carries `@g =
  external global char*` and nothing else.  The analysis side has no way
  to recover it: the initializer is not in the instruction stream.  The
  fix belongs in the front end, the round has to bump the IR version,
  and then the old side of the A/B has to be HEAD's *whole* chain - not
  HEAD's engine against the new front end.
- **"Known not to be null" has to be symmetric.**  A global whose
  initializer is an address is not null **only if** nothing in the
  program assigns null to it.  "The initializer says non-null" and
  "nothing overwrites it" are two facts and the verdict needs both -
  otherwise a global that is initialised to an address and set to null
  further down is a silent false negative.
- **A performance round that adds a program-level table should take
  over an existing scan, not add a second one.**  The null checker
  already scanned the program for globals assigned null; the new table
  needs the same fact, so the table *is* that scan - one pass, two
  readers.  A second scan of the same program is not just slower, it is
  two answers to the same question.
- **A rule class that outlives its round must not carry the round's
  name.**  The matrix's regression assertion is updated by every round
  that adds a cell, so a name like `R319MatrixRegressionTest` is wrong
  by the next round.  Name it for what it does (`MatrixRegressionTest`)
  and let the round add to it.
- **The front end has two roads to the same shape, and they have to
  agree.**  The local path lowers `char *p = arr;` to `p = arr` (the
  array decays to its own address) and the global table's path dropped
  it - so the *same statement* was right in a function and wrong at
  file scope.  When a shape is missing from one road, look at the other
  road first: what it produces there is the shape the IR should carry.
- **A set of NAMES cannot answer a question about a LITERAL.**  The
  null checker's caller-side propagation asks "does the caller's null
  set contain this argument's name" - and a literal argument has no
  name, so `sink(0)` handed a null over and nobody saw it.  The two
  facts (the name set, and the call site's own facts) have to be read
  **together**, and neither may replace the other.
- **An indirect call is invisible until the pointer is resolved - and
  the resolution usually exists already.**  A call through a function
  pointer names a variable, so "does the callee return null" has no
  answer; the target is in the IR as a string constant, and
  `analyze/CalleeTargets` already knows how to follow the pointer
  (R294 lifted it out of the memory-leak checker for exactly this
  reason).  **Before writing a resolution, look for one.**
- **To find defects, enumerate the WRITINGS, not the dimensions.**
  The dimensions (cross-file, cross-proc, domain-sensitive,
  points-to) only find the defects you already suspect.  Listing the
  ways C can say the same thing - the address of an object, the decay
  of an array, a string literal, a literal null, a null in a member -
  and asking the engine about each one found three defects in one
  probe, two of them in the same place.
- **A table that was built for one question has to be asked by the
  others.**  The null checker's program-wide function-pointer table
  (`NullPtrDereferenceChecker.funcPtrAssignments`) was built by R5.E.6
  for the call-site check, and it already knew that a pointer points
  at a null-returning function - but the *other* question in the same
  class ("does the callee return null") never asked it and read the
  pointer's own name off the call instead.  **After a table is built,
  look for the readers that do not use it.**
- **Two tables that answer the same question have to become one.**  The
  function-pointer target was known twice: once as a program-wide table
  (name-keyed) and once as a per-function walk
  (`analyze/CalleeTargets`).  The program-wide one is the stronger
  answer, and the per-function one is what the taint side uses - so
  the two sides of one question can disagree.  **A reader per question,
  not per checker.**
- **A file-scope object without an initializer is the null pointer.**
  C zero-initialises it, so `char **g_pp;` is null until another unit
  assigns it - and a rule about "a pointer that *may* be null" then
  fires on both `*g_pp` and `**g_pp`.  Two findings there are **two
  true positives**, not a duplicate: the case's expectation was wrong,
  not the engine.
- **A name-keyed table and a name-keyed lookup must use the same key.**
  `TacVar.name()` is the **base** name and the SSA version is a
  separate field, so a table built with `dst.name()` has to be read
  with `tv.name()`.  Stripping a trailing `_N` from a base name breaks
  every variable whose source name ends in `_` + digits (`buf_1`).


- **A name is not an object - and a base SSA name is not either.**
  `deref_0` and `deref_1` are two different pointers that the compiler
  happened to call the same thing, so a null fact keyed by the base name
  (`tv.name()`) puts one name into the null set *and* the non-null set at
  once, and a sink that asks about the name reports on both values.  The
  three levels of a file-scope slot reported twice for exactly that
  reason.  **A conclusion about a value is keyed by the version
  (`tv.toString()`), and a reader that asks about a value asks about
  that value** - the name-keyed projection stays for the readers that
  really do ask about names.
- **Zero-initialisation is a rule about the DEFINITION, and the
  definition is a program-level fact.**  The IR cannot tell a tentative
  definition (`char *g;`) from a declaration (`extern char *g;`) - both
  carry no initializer - so reading the initializer per translation unit
  lets a declaration overwrite the definition's value with "null", and
  every reading of the variable then looks like a null dereference.
  **Read the initializers of the program, not of the unit: the unit that
  gives the variable a value is the one that defines it, and a variable
  no unit gives a value to is zero-initialised.**
- **A place model has to be able to say what a place IS.**  The null
  channel (`analyze/pointer/NullPlaces`) had four kinds of place -
  variable, field, cell, and now the file-scope slot - and the file-scope
  slot was missing, so a read of it came out as "a value from nowhere"
  and the only thing the checker could do with it was the conservative
  report on a correct program.  **Enumerate the places the language has
  and check the model against the list.**  Such a place is keyed by the
  scope key (`GlobalVarScopes`), not by the name.

- **One C statement has two lowerings, so a rule has to be written for
  each of them.**  An initializer list (`char *args[] = {a, b, c};`)
  lowers to `TacInstruction.ArrayStore`; a statement (`args[2] = c;`)
  lowers to `GetElementPtr` plus a `TacInstruction.Store`.  R290 put the
  rule "a value that comes from a formal parameter is not a taint this
  function established" on the `ArrayStore` branch of the element taint
  table, and the copy loop - which lowers to `Store` - therefore kept
  recording the element taint, so a sink helper that copied its
  parameter element by element reported the defect its caller had
  already reported.  **When a rule lands on one lowering, check the
  other lowering of the same statement, and pin both with a case.**
- **The same defect reported by two mechanisms is a question about
  ownership, not about deduplication.**  The intra-function scan and
  the cross-function mechanism both fired on one flow: the scan because
  the sink's argument carried a dirty *element*, the cross-function
  mechanism because the *caller* owned the taint.  **Before a rule is
  allowed to fire inside a function, ask whether that function
  established the taint it reports** - a parameter is auto-tainted
  (R91) as a blanket "the caller may have passed something dirty", so
  a sink helper whose only taint is its parameter has established
  nothing, and the finding belongs to the caller.
- **"The whole object is dirty" and "one element is dirty" are two
  granularities, and they do not meet across a call.**  The caller's
  fact is about the whole object, the callee's summary names one
  element of it, and `ParamPath.reaches` has no rule that lets the
  whole reach an element - and it must not have one: the whole-object
  fact also arises from the alias rule (one dirty element taints the
  array), where the other elements are clean.  **The fix is on the
  index, not on the granularity: an element whose position the caller
  cannot name is an unresolved index (`i:?`), and that is the one form
  that covers every element of its container.**
- **The gate and the scan ask DIFFERENT questions, and a missing rule
  can hide behind the other's answer.**  The gate asks "can a SOURCE
  call reach the sink's block?" - a question about the control-flow
  graph - and the scan asks "is the sink's argument tainted?" - a
  question about the value.  The merge case had both answers right
  except for one: the gate said yes (the source call sits in the arm
  that reaches the sink) and the scan said no (the merged value
  carried no taint).  So the missing half was the FORWARD rule, and
  writing a second reader for the merge would have been work the
  question did not ask for.  **When a flow is silent, ask which of the
  two questions is wrong before adding a reader.**
- **The same null, two readers, and the two questions disagree.**  C
  spells the null pointer three ways and the TAC records all three
  differently: `p == 0` puts a CONSTANT in the comparison, `p == NULL`
  puts a VARIABLE there (the macro expands to a cast of zero), and
  `p == null` puts an identifier nobody defines.  The engine had two
  readers for the shape - the VALUE side matched the NAME `NULL`, the
  CHECK side accepted only a constant - so `char *p = NULL;` was
  visible and `if (p == NULL)` was not.  **A correct program was
  reported as a null dereference, and the two spellings of the same
  check gave two different answers.**  The rule: when two questions
  ask about the same shape ("is this value null?" and "is this a null
  check?"), they must read the shape with the SAME reader, and the
  reader has to see every spelling the language has.
- **A fact about a value must be keyed by the VALUE.**  Three places
  kept the "this pointer is not null" fact under the BASE name: the
  safe set (`SafeVarAnalysis.computeSafeByBlock`), the copy
  equivalence (`CopyEquivalence`), and the solver's pre-filters
  (`SymbolicInterpreter.hasDirectContradiction` /
  `sinkVarIsNpdUnreachable`).  A re-binding gives a name a new value,
  so the old fact travelled to the new value: `p = malloc(); if (p ==
  NULL) exit(1); p = realloc(p, n); *p = ...;` - the check proved
  `p_0` not null and the dereference of `p_1` was dropped.  **A
  RE-BINDING IS NOT A COPY**, and a fact that outlives its value is
  a fact about the wrong thing.
- **A rule that is only WRITTEN DOWN is not a rule - it has to be
  enforced by the script that runs it.**  The "old side is HEAD's
  engine" rule was already in this file, and R326 broke it anyway: the
  old-side build listed the changed engine files **by hand** and
  missed two of the eight (`CopyEquivalence`, `SymbolicInterpreter`),
  so the old side was a hybrid nobody ever ran - and it **hid two of
  the old side's eleven mismatches** (the old side looked like 9).  A
  hybrid is worse than a wrong number, because the direction of the
  error depends on WHICH files were left out; here the two left-out
  files carried part of the fix, so the round looked like it had fixed
  less than it had.  => the file list comes from `git diff --name-only`,
  and the build **compares the two trees class by class** and refuses
  to go on when the difference is not confined to the code under test.
- **A call that dereferences its argument has NO dereference
  instruction in the IR.**  The pointer is handed over by value, so a
  null pointer that goes into `strcpy(p, ...)` is invisible to a
  checker that only looks at loads, stores and field reads - and the
  Juliet CWE-690 family ("NULL deref from return") is made of exactly
  that shape and produced nothing.  Two things know which argument a
  call dereferences: the BODY of the callee (the engine summarizes it)
  and the CATALOGUE of the library calls (it cannot look inside, so the
  catalogue is all that is left).  => the catalogue lives in the family
  table with the POSITION in the family name (`pointer.deref.arg0`),
  and **one reader** (`DerefArguments`) owns that convention - a second
  reader drifts, and the drift shows up as a flow that is silent on one
  side of a call and reported on the other.
- **A guard has to silence the call the way it silences the
  dereference.**  The null-check elimination looked at the block's safe
  set for the dereference, and the call site did not look at it at all.
  So a catalogue that knows which calls dereference their arguments
  turns every GUARDED call into a finding - and the guarded call is
  the Juliet good variant.  The two places ask the same question
  ("is this pointer known to be null here?"), so they have to ask it
  the same way.
- **A RESOURCE file is part of the code under test.**  The old side is
  built by overlaying HEAD's engine classes on a copy of the new tree,
  but the catalogue this round added lives in a PROPERTIES file - and
  the overlay left the NEW catalogue in the old side, so the old side
  would have known about the calls the new side learned.  => the old
  side gets HEAD's copy of every changed resource, exactly like
  HEAD's copy of every changed class.
- **The two sides of a call each see HALF of the story, and a defect
  that neither side can see alone is a defect nobody reports.**  The
  CALL SITE knows the caller's guard; the CALLEE knows the
  dereference.  When the guard was only on one side, the other side
  reported a program that was already safe - and the Juliet good
  variant came out as a defect.  => the fact has to travel over the
  boundary in BOTH directions: the caller's guard travels WITH the
  call site (so the callee sees it), and the callee's own guard is
  part of the callee's summary (so the call site sees it).
- **A CONSTANT in the source can be a VARIABLE in the IR.**
  `strcpy(NULL, "x")` lowers to `cast_0 = (int*) 0` and then
  `strcpy(cast_0, "x")` - the argument is a VARIABLE, so a call site
  that only asks "is the argument's NAME null?" never sees it.  =>
  "is this argument null?" has to read the VALUE as well, and it has
  to read it with the SAME reader the other side of the call uses:
  two readers disagree, and the disagreement shows up as a defect
  reported twice or not at all.
- **Two sides reading TWO DIFFERENT sets are not looking at the same
  fact.**  The call site reads the flow-sensitive null set of the
  function it is in; the caller-side summary reads a body walk.  They
  can disagree, so the other side's report is not provably a
  duplicate - and dropping it would lose a finding.  => an ownership
  rule ("the defect belongs to the caller") may only be applied where
  both sides use the SAME reader; everywhere else the duplicate stays
  and is written down as a debt instead of being assumed away.
- **A defect belongs to the function that OWNS the fact.**  The
  pointer may be null because of something the CALLER did, so the
  caller is where the report belongs - the same line the taint side
  draws for a buffer that is too small.  => the callee must not
  report a null that arrived through the call, or the same defect is
  reported twice and the finding lands on a helper that owns nothing.
- **The snapshot and the test tree have to be the same age.**  The
  snapshot was taken before the round's matrix cells were wired in, so
  twelve new cases never ran - and the suite reported "zero failures on
  both sides", which reads like a clean bill of health.  **A run that
  says "nothing failed" is evidence only when the test tree is the one
  you mean.**  => rebuild the snapshot from the FINAL tree, or recompile
  the changed test classes into both sides; and read the run's case
  COUNT, not only its failure count (the count is what showed the
  twelve cases were missing).
- **A pre-filter must not be coarser than the solver it stands in
  for.**  The Z3 path built its variables as `name_version`; the
  pre-filter in front of it compared base names, so the cheaper half
  was the one that decided, and it decided wrongly.  **When a fast
  path answers the same question as a precise one, the fast path has
  to be at least as precise - otherwise it does not save time, it
  changes the answer.**
- **The value a branch assigns is read back as a MERGE, and the merge is
  a value of its own.**  The TAC's `TacInstruction.Phi` is a fresh SSA
  name: the sink reads `cmd_2 = phi(cmd_0@entry, cmd_1@if_then_1)`, and
  a fact about `cmd_1` - the value one arm assigned - is not a fact
  about `cmd_2`.  A taint analysis that propagates per SSA name does
  not cross the merge, and the case then looks like a "branch gap" when
  it is a merge gap: the same assignment without the branch reaches the
  sink.  **A join in the control flow is a place where the analysis has
  to say what the merged value holds - the union of the incoming
  values.**
- **A loop that overwrites a buffer cannot be seen at whole-object
  granularity.**  The source taints the whole buffer, the sanitising
  loop overwrites every byte the sink can read, and the engine still
  reports - because the whole-object taint has no element granularity,
  so "this element is clean again" is a fact the model cannot hold.
  **A rule that says "the buffer is dirty" and a rule that says "the
  byte is clean" are two different rules, and the second one needs
  element granularity to exist.**

- **Lifting a reader does not fix the shape - the OTHER readers of it
  still answer.**  R326 gave the null CHECK one reader
  (`SafeVarAnalysis.extractNonNullFromCheck`) and the wide null-pointer
  checker used it - but the NARROW checker kept a private one that
  accepted only a constant, so `if (p == NULL)` was a check for one
  checker and not for the other, and the good side of the Juliet
  families came out as a defect.  => after a reader is lifted, **grep
  for the readers that do not use it**: the shape is fixed only when
  EVERY reader of that shape reads it the same way.
- **A constant that was folded away takes its ORIGIN with it.**  The
  front end folds `sizeof(p)` and `sizeof(*p)` into the same number
  whenever the element is a byte, and the fact that one of them was
  taken on a POINTER - the whole CWE-467 - is gone by the time the
  analysis sees the constant.  The analysis cannot rebuild it (the
  source is not in the IR), so the rule had two bad options: guess
  (compare the size against the pointer's width, which fires on
  ordinary code and stays silent on the real defect) or stay quiet.
  => **when the front end folds an expression into a constant, it has
  to carry the half of the origin the analysis needs.**  R330 put it
  on the constant itself (`TacConst.pointeeSizeBytes`).
- **Two quantities can only be compared when they are the same KIND
  of quantity.**  The size argument of a copy is a BYTE COUNT; the
  width of the pointer it copies from is a TYPE WIDTH.  Comparing them
  is a category error, and it behaved exactly like one: the rule fired
  on `memcpy(buf, src, 4)` and stayed silent on
  `memcpy(buf, src, sizeof(src))`.  => **a rule has to compare
  quantities of the same kind**, and the "expected" side has to be
  derivable from the program, not from a type width that does not
  mean what the rule needs.
- **A checker without a rule does not run, so a rule that never fires
  is not a weak rule - it is a missing registration.**  R259 said a
  checker gets a rule when its capability works, not before; the
  SIZEOF_MISMATCH checker sat on that side of the line for a long
  time, and the rule it was written for had ZERO detections on its
  own family.  => **a rule with zero detections on its own family
  means the capability is broken OR the rule is not registered** -
  check the registration before concluding that the analysis is blind.
- **The position of an argument in a table is part of the rule.**
  `calloc(count, size)` takes the size as its SECOND argument; the
  table said 0, so the rule compared the COUNT with a type width.
  A table of argument positions is a fact about the FUNCTION, and it
  has to be right in the same place the rule is.
- **A rule's EXPECTED side has to come from the program, not from a
  type width that happens to be nearby.**  The old SIZEOF_MISMATCH
  compared the size argument with the width of the pointer, because
  that number was available; the number that means what the rule
  needs - the size of the DATA behind the pointer - was in the source
  and had been folded away.  => **when a rule needs a fact that the
  IR does not carry, the fix is in the IR, and the fact belongs on
  the operand that has it** (R330 put it on the constant), not in a
  reconstruction in the checker.
- **A measurement recorded next to a gate has to carry its SAMPLE
  SIZE.**  The CWE-467 family has 54 files and the protocol's budget
  is 20, so the number written into the R259 gate is a 20-file
  sample - and the old side's number for the SAME 20 files is what
  makes it a measurement and not an anecdote.  => **a gate's number
  needs its denominator**, and when the denominator is a sample, the
  sample has to be named.
- **A LENGTH does not say what it measures.**  The same eight bytes
  are the right length for copying a POINTER and eight bytes too
  many for copying the DATA behind one - and a rule that only looks
  at the length cannot tell them apart.  => **a rule that compares a
  length has to ask what the length is measuring**, and the answer
  is usually the TYPE of the operand, not the value of the length.
  The two shapes that differ here are one step apart in the type
  (`char **` against `char *`), so the type is the discriminator.
- **A rule that gets a fact from a CONSTANT has to check that the
  constant is the right one for the call.**  The size constant knows
  the size of the data behind the pointer whose `sizeof` was taken -
  but for a COPY the thing that matters is the element the copy
  reads, and that is a different pointer.  R330 asked the constant
  and reported `memcpy(dst, &p, sizeof(p))` - a correct program.
  => **when a rule compares against a fact carried by one operand,
  check that the operand is the one the call operates on.**
- **A change to a comparison has to leave the families that were
  already right exactly as they were.**  R331 moved the copy family
  to the copied operand's element size and left the allocation
  family on the constant's fact, so the CWE-467 family did not
  move at all - and the corpus sample came out with zero
  displacement.  => **a change that touches one family of a rule
  should be checked against the other families of the same rule**,
  not only against the family it is meant for.
- **"Is this side the null pointer?" and "is this value null?" are
  two questions, and they need two readers of DIFFERENT widths.**
  `p == NULL` where `p` itself holds NULL: both sides of the comparison
  are null, and only the narrower question - "is this side the
  constant the programmer wrote?" - can say which one is the constant.
  A shared reader that answers only one of the two questions either
  misses the check or guards the wrong variable.
- **A check has to name the variable it guards.**  `NULL == q` guards
  `q`, and a reader that attaches the check to whatever is on the left
  of the comparison guards the wrong variable - the defect on the other
  pointer is then silently lost.
- **`&` does not short-circuit and `&&` does, and the IR keeps the
  difference** (a branch against a bitwise `BinaryOp`).  A reader that
  treats the bitwise form as a check silences a real dereference; a
  reader that treats only the logical form as a check reports a correct
  program.
- **A check says WHERE it applies, not just that it exists.**  A null
  check covers the side where the pointer is NOT null; the dereference
  on the NULL side is the defect.  A reader that treats `==` and `!=`
  alike counts the check on both sides, so it silences the read the
  check does not cover.  The fact is cheap to carry: the guard is
  "the pointer is null on THIS branch", and `p == NULL` puts the null
  on the true branch while `p != NULL` puts it on the false one.
- **A Branch is the TERMINATOR of its block, so a check in the same
  block runs AFTER every instruction of that block.**  A same-block
  check cannot guard a same-block read - the read happens first.  A
  reader that suppresses on "this block holds a check" silences a read
  that nothing protects; the reader that applies is the one that reads
  the PREDECESSOR's branch.
- **A shared reader has to share the FACT, not only the predicate.**
  Two checkers that read the same shape have to take the fact from the
  same place.  Sharing only the predicate - "is this side the NULL
  constant?" - and then each computing the rest on its own is how the
  narrow checker drifted from the wide one: the wide one knew which
  branch the null was on, the narrow one did not, and the narrow one
  was the one that was wrong.
- **A change that measures no difference is reverted.**  Teaching the
  `SIZEOF_MISMATCH` allocation family to ask for the type of the
  allocated object left the verdict IDENTICAL on both sides - so the
  complexity bought nothing and was reverted.  Complexity that cannot
  be shown to change a verdict is a cost with no evidence behind it,
  and it misleads the next reader of the code.
- **The place of a read is not the address it names.**  `data[0]`
  lowers to a step plus a load, so the load's address is the step's
  RESULT while the pointer the program checked is the step's BASE.
  Asking the null question about the address loses the check, and the
  checker reports a read the program guards.  The question belongs to
  the pointer the read goes THROUGH.
- **The two pointer shapes sink differently.**  `data[0]` lowers to a
  `GetElementPtr`, `*(data + 1)` lowers to a `BinaryOp` - and a reader
  that knows only one of them is quiet on the other.  The pointer
  arithmetic form is the one that is easy to miss: it is not a step
  instruction, so it does not look like an address at all.
- **The address of an element of an OBJECT is never null.**  A local
  array's element lives inside the object, so `arr[0]` cannot be a null
  dereference - but the element's address is a computed value like any
  other, and a checker that only knows "not known to be non-null"
  reports it.
- **A second, narrower reader of one shape drifts.**  The narrow null
  checker carried its own `findSingleDef`, which knew three instruction
  kinds where the shared reader knows seven.  It was replaced by the
  shared one (`SafeVarAnalysis.findSingleDef`).
- **Two checkers can ask DIFFERENT questions about one shape and still
  share the reader that resolves it.**  The wide CWE-476 checker asks
  "is this ADDRESS null", the narrow one asks "is this POINTER known to
  be non-null"; `data + 1` is built from a null pointer yet the address
  it names is not null, so the two answers differ and must not be
  merged.  What they DO share is the step that resolves the address to
  its base - that reader belongs to `analyze/pointer/AddressBases`, not
  to either checker.
- **A safe set keyed by the compared name does not cover a read through
  a step.**  `if (data != NULL) { char c = data[0]; }` - the program
  checked `data`, the engine asked about `gep_0`, and the safe set
  holds neither of the two by the same name.  The set has to be
  consulted with the BASE of the address as well, or the checker
  reports a read the program guards.
- **A checker that does not recognise a shape is silent on it, and the
  silence is a gap.**  The wide checker only knows a `GetElementPtr` as
  a use of a pointer, so `*(data + 1)` - a `BinaryOp` - is invisible to
  it.  The narrow checker sees it.  A gap that only one of the two
  checkers has is still a gap, and it is written down as one instead of
  being left to be rediscovered.
- **One shape has more than one lowering, and a reader that knows one
  of them is quiet on the other.**  `data[0]` lowers to a
  `GetElementPtr` and `*(data + 1)` to a `BinaryOp` - the second one
  does not even look like an address.  The two are the same shape
  ("one step below a pointer"), so one reader resolves both, and a
  checker that asks for the base of the address asks ONE question.
- **A chain that breaks before the sink does not report - it is
  ABSENT.**  When the wide checker did not recognise the arithmetic
  form as a use of a pointer, the read never reached the sink and the
  whole dereference disappeared.  A missing finding and a clean program
  look the same from the outside, which is why the capability has to be
  pinned by a case that expects the finding.
- **Pay the debt you wrote down.**  R334 recorded the arithmetic gap as
  a KNOWN_GAP in the matrix; R335 taught the checker the shape and the
  cell turned green, so the debt list shrank.  A gap that stays on the
  list after the capability is there is a lie about what the engine can
  do.
- **The same shape may have two readers when they ask DIFFERENT
  questions.**  The wide checker walks the GEP base to ask "is this
  ADDRESS null"; the narrow one walks it to ask "is this POINTER known
  to be non-null".  `data + 1` is built from a null pointer, yet the
  address it names is not null - so the two readings must not be
  merged into one.

- **A buffer overflow is a comparison between two numbers, and both of
  them have to be facts.**  How much the copy writes, and how much the
  destination can take.  "Not known" is never evidence: a size that is
  not a constant says nothing about the destination, and a destination
  with no known capacity makes the rule stay quiet - it never makes the
  rule report.
- **The capacity of a place comes from two places, and they answer
  different questions.**  The static type - an array, a struct or a
  union knows its own size, and a FIELD's type survives the pointer, so
  the same number answers the stack form and the heap form - and the
  allocation the pointer points at, which needs the definition chain
  followed: `data = (char *)malloc(50)` lowers to a call, a cast and
  an assignment, and all three hops have to be walked.
- **A capacity keyed by the BARE variable name measures the wrong
  buffer.**  `BufferSizeSummary` keys its sizes by the bare name, so
  two allocations of the same name inside one function collide - the
  Juliet CWE-805 struct family is exactly that shape.  A capacity
  measured against the wrong allocation is not a missed finding, it is
  a false positive on a correct program, so the reader keys every step
  by `name#version` and a name with two definitions is reported as
  unknown rather than guessed.
- **A NULL in a PHI is not a buffer.**  The destination
  `phi(NULL, malloc(50))` has two possible values, and the NULL one is
  a null dereference (CWE-476), not an overflow - so it does not take
  part in the capacity question.  The other branches have to have a
  size, and the place is as small as the SMALLEST of them: the copy
  overflows when it does not fit the smallest buffer the place may be.
- **The unit of a size argument belongs to the callee.**  `memcpy` and
  `memmove` count BYTES; `wmemcpy` counts ELEMENTS.  Comparing an
  element count with a byte capacity invents findings that are not
  there, so a rule that compares the two numbers has to know which
  unit the callee uses.
- **Two patterns of one checker can ask two different questions about
  the same call.**  "Is the size attacker controlled?" does not need the
  destination's capacity; "does the size fit the destination?" does.
  A call that matches neither is not a gap - it is a shape the checker
  has no opinion about, and the two opinions have to stay apart.

- **How much the copy writes and how much the destination takes are
  TWO numbers, and a rule needs both.**  `strcpy` writes
  `strlen(src) + 1` bytes, so the question needs the LENGTH of the
  string in the source and the CAPACITY of the destination.  A rule
  that only asks "is the destination a variable and the source not a
  literal?" says nothing about size, so a heap buffer of fifty bytes
  and one of a hundred bytes answer the same - and the good side of a
  family is reported too.  When one of the two numbers is unknown,
  the old shape applies: "not known" is not evidence, but it is also
  not a reason to lose a capability.
- **A length bound is only a LENGTH when the string and its
  terminator fit inside the source buffer.**  `memset(p, 0, n)` over a
  whole buffer leaves the tracker with a bound of n that is far too
  large - the string in there is empty.  A comparison against that
  number reports an overflow that is not there, so the bound has to
  be checked against the source's capacity before it is used.
- **The SIZE of the source buffer is not the LENGTH of the string in
  it.**  Two Juliet CWE-122 variants differ in the length of the
  string and not in the size of the buffer, so a comparison of the
  two buffers' sizes cannot tell their two sides apart - only the
  length can.

- **Three rules asked the same question, and each had its own copy of
  the answer.**  The buffer error rule (CWE-119), the out-of-bounds read
  rule (CWE-125) and the out-of-bounds write rule (CWE-787) all ask
  "is this array index inside the array?", and each of them carried a
  private copy of the machinery that answers it - which is why a correct
  program that bounds its index was reported by all three.  One reader
  (`analyze/dataflow/IndexBounds`) now answers it for all three.
- **Merging readers is not deleting code: the copies did not agree.**
  The read side applied a guard to the true branch only, the write side
  applied it to both branches, and only one of them understood a
  composed condition.  Unifying them means unifying their VERDICTS
  first; deleting a copy before that changes what the rules say.
- **A path condition is computed in ONE round.**  The facts on an edge
  depend on the block facts of the round, and a phi's facts depend on
  the edge facts of its predecessor - so a round that reads the edge
  table of the PREVIOUS round converges one round early, and the bound
  that arrives late is a bound that never arrives.  Every fact of a
  round has to come from that round's own block facts.
- **The short-circuit `&&` reaches the IR as a phi, and the phi says
  which side was taken.**  `a >= 0 && a < 10` lowers to a branch, a
  comparison, and a phi whose incoming carries the PREDECESSOR's label.
  On the true edge the phi's value is true, so the incoming that was
  taken is one of the candidates that can be true - when exactly one
  candidate can be true, the reader knows which edge the function came
  in on, and with it the facts of that edge.
- **A constant is a value, not a name - and the name has to be
  resolved across blocks.**  `i = 7;` in an earlier block is still the
  index's value at the access; a reader that only looks inside the
  access's own block cannot see it and reports a correct program.  The
  SSA version makes the resolution unambiguous - and a version with two
  definitions carries no fact at all.
- **Count the families per side before choosing the round's target.**
  A census over the whole registry, counted per side, showed that the
  good side of the CWE-126 and CWE-127 families was reported by SIX
  rules - and that three of them were the same shape asked three times.
  One reader for that shape removed 68 findings at once; the other
  three were different shapes and stayed.

- **Two readers of one shape must not use two key spaces.**  The
  "producer map" (which instruction produced this variable) had two
  readers: the taint side keyed it by `TacVar.toString()`
  (`name_version`, the canonical SSA identity) and the free side keyed
  it by `TacVar.name()` (the base name).  Same shape, two key spaces -
  one side sees the producer and the other does not, and the side that
  does not see it stays QUIET instead of reporting.  That is how the
  whole CWE-761 family (the free of a pointer that is not at the start
  of the buffer) stayed silent.  When a shape has a shared reader
  (`analyze/pointer/AddressOfResolver#producerMap`), use it - do not
  keep a private copy of it.
- **A TAC temporary name is reused, so the base name is not an
  identity.**  Inside one function every expression of the same kind
  shares one temporary name: the pointer increment of a
  `for (; *p; p++)` loop is `incdec_0`, the loop counter's increment
  is `incdec_1`, and the ten `binop_N` are ten versions of `binop`.
  A table keyed by the base name therefore holds only the LAST of them
  and the earlier one is invisible forever.  "Has this pointer been
  advanced?" is a question about a VARIABLE, and the variable's
  identity is `name_version`.
- **A census attributes per BUCKET, never per "function name ->
  file" map.**  Every Juliet variant declares its own `bad` and its own
  `badSink`, so a map from the function name to the file that declared
  it keeps only the LAST file, every finding is credited to it, and
  the other files look silent while the engine did report.  The
  runner's shape is: one reporter per bucket, and a finding is matched
  against the bucket's bad / good NAME SET.
- **The kind marker is a token, not a suffix.**  The C variants name
  the entry point `CWE401_..._01_bad`, the C++ variants put a plain
  `bad` into a namespace, and the helpers carry the marker in the
  MIDDLE (`..._54e_badSink`).  A rule that only recognises the marker
  at the end reads a reported bucket as a silent one.
- **Spread a sample over the shapes AND the flows.**  A family has
  hundreds of shapes (one per allocation / release pair) and each
  shape has dozens of flows (the data-flow variants).  Taking one
  shape's flows measures one shape, not the family - and the arithmetic
  that picks the shapes has to be checked, because a sample that
  degenerates to "the first shape" is not a sample.
- **A state belongs to a POSITION, not to a value.**  The TAC
  instructions are records, so two instructions that print the same are
  EQUAL - and a map keyed by the instruction merged two positions of
  the function into ONE state.  The checker that asks "which
  instruction am I at?" was told the first one every time, so the
  second `delete p` was never a second release and the C++ double free
  was invisible.  The C shape escaped by accident: two `free(p)` calls
  differ in their target temporary (`call_3` against `call_4`), so they
  were two values.  Key the per-instruction state by IDENTITY
  (`DfaFunctionState.states`), and ask, for every place that compares
  two instructions or reads `s.instruction()`, whether the two
  positions can be the same value.
- **A shape that works in C and not in C++ is a lowering gap, not a
  language gap.**  Compare the two TACs before blaming the rule: the
  C++ `delete` is a `Free` instruction and the C `free` is a `Call`,
  and the two differ in exactly the property the analysis needs.
- **A C++ `new` is an INSTRUCTION, not a call.**  The builder lowers
  `p = new T` to an `Alloc` plus an assignment, so every reader that
  asks "did this value come from an allocation?" or "which object does
  this pointer hold?" has to know the `Alloc` - the points-to engine
  and the release readers did not, and a `new`-ed pointer was unknown
  to the whole release side.
- **Two readers of one shape must answer it the SAME way.**  R340
  found `ParamReads.targetOf` (nine instruction kinds) and
  `MemoryOps.targetOf` (three) answering "which variable does this
  instruction define?" - and the `Alloc` was in the first and not in
  the second, so the free side could not find the definition of an
  allocated variable at all.  When a shape grows a new form, GREP for
  every reader of it and make them delegate to one.
- **A fact that lives in the CALLER's body has to travel, and the
  judgement stays where the knowledge is.**  Two facts cross a call
  boundary in the free side, and they are bound in OPPOSITE
  directions: the allocation kind travels INTO the callee (the callee
  judges the release - "I give back a block that was made by
  malloc"), while the "the pointer was advanced" fact is judged BY
  THE CALLER (the caller owns the buffer - "I hand over a pointer
  that is no longer at the start").  Putting both into the callee's
  parameter table merges two callers' knowledge into one, and a shared
  helper that is called one right way and one wrong way reports on
  itself.  For every fact that crosses a call, ask who KNOWS it and
  who JUDGES it, and keep the two apart.
- **A shared reader that answers "which" should also answer "how", or
  the caller cannot bind.**  The release side reads "which parameters
  does the callee release"; a binding also needs to know HOW the
  callee released them - a `free` and a `delete` are different
  releases, and only one of them is the CWE-761 shape.  When a reader
  is asked a second question, give it a second answer in the SAME
  place, so the two cannot drift apart.
- **A family can carry KINDS, and a kind is what the release
  depends on.**  "file" was one family, so a POSIX descriptor and a C
  stream were the same thing - and they are released by DIFFERENT
  functions (`close` against `fclose`).  A resource that is opened one
  way and closed another way is a defect (the Juliet CWE-404
  `open_fclose` / `fopen_w32_close` / `freopen_w32_close` families are
  exactly that shape), and the whole shape was silent because both
  sides of the comparison carried one name.  Before asking "is the
  closer in the same family as the acquirer", ask "is it the SAME
  KIND" - and give the kinds their own names, so the comparison has
  something to compare.
- **A PREFIX match reads a member of one family as a member of
  another.**  `creat` is a prefix of `CreateFile`, and `open` is a
  prefix of `OpenSCManagerA` - both of those are Windows handles, and
  a prefix match turned them into file descriptors, which made the
  GOOD side of the CWE-404 `w32CreateFile_*` families report a
  mismatch.  When a family lists exact names, match them EXACTLY (the
  normalised name IS one of the names); a prefix matcher is for
  families that really are prefixes (`CreateFile` / `CreateFileA` /
  `CreateFileW`).
- **A fact about a CLASS is not a fact about a FUNCTION.**  "Does this
  class declare a copy constructor?" is answered by the class, and a
  class spans the functions of its translation unit: the value
  constructor and the copy constructor are two functions of one class.
  A rule that asks a class-level question has to look at the CLASS, and
  not at the body of the function it happens to be in.
- **The store's function index is keyed by the LEAF name, so two
  functions of one class can share one id - and only the first one is
  reachable.**  `GlobalFunctionId` is built from
  `new GlobalFunctionId("file:" + sourceFile, fn.name())`, and the
  leaf name of a constructor IS the class name: the value constructor
  `Holder(const char *)` and the copy constructor `Holder(Holder &)`
  are both `Holder`.  `store.function(id)` then returns the first
  match, and the second constructor is invisible to every rule that
  reads the program through the store.  When a rule needs a function
  the index cannot address, read the program from the CATALOG
  (`store.catalog().distinctEntries()` -> `entry.program().functions()`)
  - a translation unit's program holds EVERY function the translator
  produced.

- **The Alloca is not the list of a function's objects.**  The front end
  emits an Alloca for the FIRST local of a class type and lets the
  constructor call define the rest, so a table built from the AllocAs
  misses every object but the first - and the object a rule is about is
  often the second one (`Holder a("one"); Holder b("two"); b = a;`).
  What says "this function declares it" is the DEFINITION: a variable
  some instruction of the function defines.  Read it through the shared
  reader `ParamReads.declaredNames(TacFunction)`, which uses the BASE
  name (`b_0` and `b_1` are the one object `b`) and leaves the formal
  parameters out - the function did not create them, and two references
  may well be two names for ONE object, so an assignment between two
  parameters is not an assignment between two objects.
- **The compiler's assignment operator and the user's look the same in
  the TAC.**  Both are a plain `Assign` of two objects of the same
  class; what differs is only whether the class declares one, and the
  leaf name of that member is `operator=`.  A member function defined
  OUT OF LINE carries its class in the QUALIFIED name and not in
  `enclosingClass()` - the front end's out-of-line fallback only
  recognises constructors and destructors - so a class table built from
  `enclosingClass()` alone does not see a user's out-of-line
  `operator=` and reports a class that has one.
- **The kind question and the offset question are two questions.**  A
  release of a value the callee read out of a parameter was judged for
  its ALLOCATOR and never for its POSITION inside the buffer, so a
  callee that advanced the pointer and released it stayed silent
  (the Juliet CWE-761 flows 63, 64, 66, 67, 72, 73 and 74).  "The kind
  did not fire" is not a reason not to ask the offset question - the
  two are independent, and the release is wrong when either of them is.
- **Pointer arithmetic keeps the ORIGIN; the offset is a fact of its
  own.**  `p + 1` leaves a temporary behind, and a reader of "where did
  this value come from" that stops before the arithmetic gives that
  temporary no origin - and then the value that took it has none either,
  so the READ and the RELEASE never meet.  The path inside the parameter
  does not change when the pointer moves: the pointer is still the one
  the caller handed over, only further into the same buffer.
- **An advance by a KNOWN zero is not an advance.**  The pointer is still
  at the start of the buffer, so its release is legal, and calling it a
  release at an offset is a false positive.  An UNKNOWN step IS an
  advance - the pointer may have moved, and the rule has to stay on the
  safe side.  The two constants are read by two readers of one shape:
  `isNonZeroConstant` and `isZeroConstant`.

- **A rule's question belongs to the RULE, not to the path that
  asked it first.**  The release of a pointer can reach the same rule
  by several carriers - out of a PARAMETER, out of a FILE-SCOPE
  VARIABLE, out of a RETURNED pointer - and each carrier has its own
  place in the checker.  R345 asked the offset question on the
  parameter path, and the file-scope path still asked only the kind
  question, so the same defect was reported for one journey of the
  pointer and silent for another.  => **when a rule starts asking a
  second question, grep for every path that reaches that rule** and
  make each one ask it; a rule that asks one question on one path and
  another on the next is two rules wearing one name.
- **The bucket of a measurement has to be the RUNNER's bucket.**  The
  Juliet runner groups the files of a family by the STEM - the category
  and the flow number - and the variant spelling (`a`, `_bad`,
  `_goodB2G`) is optional, so every spelling of one flow is ONE bucket
  and ONE store.  A census that derives the bucket from the file name
  with its own rules SPLITS the C++ class flows: the caller lands in
  one bucket and the sink in another, the cross-file fact never
  materialises, and the flow looks silent for a reason that has
  nothing to do with the engine.  => **before reading "the family is
  silent", check the grouping**: a silence that a bucket split can
  explain is a measurement artefact, not a capability.
- **A shape with two lowerings has to be read in both.**  The TAC
  lowers a member call two ways: the R88A-1 one keeps the METHOD NAME
  as the callee and records the object as the receiver, and the older
  one keeps the member READ and calls through it - so the name and the
  object are one step further back, in the ExtractValue the call goes
  through.  The free side read only the first, so a call site was
  recorded under the name of the TEMPORARY it calls through, reached
  no function, and the kind of the argument never arrived.  The shared
  reader `MemberCalls` knows both lowerings - **use it instead of
  reading one of them again.**
- **A shape with two lowerings: WHICH one the program gets is a
  measurement fact, and the test harness and the product can differ.**
  The Juliet runner turns the R88A-1 member-call lowering on for every
  test (`AbstractJulietTestRunner`), while the product's own entry
  point does not (`TacDemo` builds a `MacroAugmentedParser` whose
  `preserveMemberCallName` defaults to `false`).  => **a gap that only
  the other lowering has is invisible to every corpus number.**  When a
  round claims "the engine cannot do X", say which lowering the
  measurement exercised, and measure the product's lowering too when
  the two differ.
- **A call through a placeholder variable names no function.**  In
  the older member-call lowering the callee operand is a TEMPORARY
  (the front end's own name for the member read), so the call site
  has to be named by the READ that produced it - not by the
  operand's own name.  Four places name a call site (the call
  graph, the candidate list, the exposure lookup, the emission) and
  they have to use ONE reader (`CalleeTargets.callSiteName`), or the
  summary is found when the candidate is recorded and lost when the
  finding is emitted.
- **A summary read by NAME has to be pinned to the receiver.**  Every
  override of a method shares the method's name, so the summary of
  whichever override was analysed last wins - and the call is then
  judged against a definition the program does not run.
- **The quiet twin of a taint cell may have to differ in the SOURCE,
  not in the override.**  The fallback exposure registers EVERY
  parameter of a function that contains a sink call, so an override
  that passes a literal to the sink exposes its parameter too - and a
  tainted caller that reaches it is reported.  A quiet half that
  "calls the other class" is therefore NOT quiet; the twin has to
  hand over a literal, which is also the corpus's own shape.
- **A matrix cell that repeats another cell pins nothing.**  The
  same-file cell and the cross-file cell have to be DIFFERENT
  programs; a cell that only copies another one inflates the cell
  count and pins no shape.
- **A summary read by NAME is a lottery.**  Every override of a method
  shares the method's name, so a name-keyed lookup returns the summary
  of whichever override was analysed LAST - and which one that is
  depends on the order the program happened to be walked.  A verdict that
  depends on the walk order is a defect, not a heuristic: the same
  program can report on the quiet caller and stay silent on the bad one.
  => pin the summary to the RECEIVER's class.
- **The value a helper already computed must be the value it uses.**  The
  receiver of a member call is on the CALL in one lowering and on the
  member READ in the other, so the caller computes it and has to HAND
  it over; a helper that re-reads it from the call gets nothing there
  and the lookup falls back to something coarser.
- **A corpus whose two overrides have the SAME body cannot see a
  dispatch bug.**  The Juliet CWE-78 flow-81 family gives the bad and
  the good class the same override body, so which one the call reaches
  makes no difference there - that family can prove "no regression",
  never the fix.  => a shape that DISCRIMINATES has to be written by
  hand: the two overrides have to differ.
- **A receiver whose class is not certain reaches EVERY override it
  can.**  The class set can hold more than one element - a variable
  assigned two different classes in two branches - and a lookup that
  takes the FIRST class with an override loses the other one.  The call
  is then judged against a definition the program may not run, and when
  the one that was taken is the harmless one the finding is lost.
  => the summary is the UNION over the overrides the receiver can
  reach, and the answer must not depend on which class the analysis
  happens to see first.
- **A name-keyed lookup is a lottery - and the order it depends on can
  be a HASH.**  When the receiver's class is not known (it arrived as
  a parameter), the call can reach ANY override of the method, so the
  summary has to cover all of them.  Reading the name-keyed entry
  instead makes the verdict depend on which override was analysed last
  - and that order depends on the unit names, so the SAME program
  reported the finding under one arrangement of file names and lost it
  under another.
- **「推进过」不是「在偏移处」—— 释放的规则问的是位置，不是历史。**
  CWE-761 问的是「这个指针在缓冲区的**开头**吗」，而引擎记的却是
  「**推进过**」。一个推进过又退回来的指针**回到**了开头，释放它是
  合法的 —— 引擎照样报。
  => 规则要问**净偏移**（从分配点算起的净值），不是「有没有发生过推进」；
  推进的**历史**证明不了释放的**位置**。
- **偏移要按版本算，循环里的写入没有偏移可言。**  偏移是 SSA **版本**
  的属性（`data_0` 与 `data_1` 是两个地方）。一个版本被写了**两次**
  （循环的 phi 把入口块写的同一个版本又写了一遍）⇒ 它**没有单一的
  偏移**；一个版本写在**循环里** ⇒ 它可能被写了任意多次 ⇒ 偏移
  **不是一个数**。这两种情况都答「不知道」，而「不知道」**永远不等于
  0** —— 把「不知道」当成「在开头」，就是把真阳性放跑。
- **一条引用链要一次走到底：被调方的写回在调用方那里还要再走一跳。**
  R294 让被调方写进**引用形参**的那个值到达调用方；可调用方再把**自己的
  引用形参**传下去时，写回必须**再传一跳** —— 中间层「自己什么都没写」
  不等于「什么都不会传下去」，链就断在了那里。
  => 写回要在**不动点**里算，让它沿链**传到底**；一跳是不够的。
- **引用形参与「按地址传过去的局部」不是一回事。** 中间层传自己的引用形参
  ⇒ 写回跟着走；传一个**局部** ⇒ 写回**停**在那里（局部不是调用方的变量）。
  => 判据是「实参**是不是**调用方的引用形参」，不是「实参是不是按地址传的」。
- **被调方拿着调用方的引用形参时，它动的是调用方的指针。** 「推进过」这个
  事实是**每个函数自己**的集合 ⇒ 被调方的推进调用方看不到 ⇒ 调用方的释放
  被判成「在开头」，缺陷就漏了。
  => 释放的规则问的是**位置**，而位置要能**穿过调用边界**。
- **位移有两种基准：分配点，和形参的初值。** 同一个读取器（`PointerOffsets`）
  两种问法：问「离分配点多远」是**绝对偏移**；问「被调方把调用方的指针动了
  多少」是**相对形参初值的位移**。后者的链**走不到分配点是正常的**（形参就是
  终点）—— 把「走不到分配点」一律当成「不知道」，会把每一个引用形参都变成
  「不知道」，而「不知道」永远不等于 0。
- **推进出去又退回来，净值是零 ⇒ 释放合法** —— 跨调用也一样：被调方把指针
  推出又拉回来，调用方的释放仍在开头。⇒ 跨边界要数**净值**，不是「动过没有」。
- **位移也要沿着引用链传下去，不能只走一跳。** 中间层把自己的引用形参传下去时，
  它**自己**的位移是 0（它什么都没动），可真正动指针的是被调方 —— 位移要像
  **分配种类**那样在一个**不动点**里算。
- **「没动」和「不知道」不是一回事，传位移时不能混。** 被调方**没有**动那个形参
  ⇒ 调用方的指针还在原地 ⇒ 调用方自己的偏移**不知道**，也不该因此报出来。
  => 只有**非零**的位移才往上传；「不知道」单独传，且**永远不等于 0**。
- **不动点的每一轮都要从本地量重算，不能把边累加进自己读的那张表。** 边被重复
  施加 ⇒ 位移一轮轮变大（本例 1 变成 16）⇒ 判定常常**碰巧**不变，可「净值归零」
  那种判定会被污染（正负相消的位移不再相消）。⇒ 每轮 `next = f(local, previous)`，
  再整体替换；「不知道」在表里是**缺席**和 **null** 两种状态，不能混。
- **「形参被改了」和「形参指着的地方被改了」是两种位移。** 被调方收到
  `char **` 时改的是**地方**（`*data = *data + 1`），它自己的形参**没变** ⇒
  形参位移读出来是 0，**对的，但不够**。⇒ 位移要多问一句「写进去的值离这个地方
  原来的值有多远」，走到读这个地方的 load 就是起点（0）。
- **写进去的值不来自那个地方 ⇒ 是「替换」，不是「移动」。** 调用方手里于是是
  **另一根指针**，那不是 CWE-761 ⇒ 位移记 **0**（不报）；步长**不是常数**是
  **「不知道」**（可能动了）⇒ 照报。两者方向相反，**不能混**。
- **穿过别名的写，和直接写，是同一种效果 —— store 也是赋值。** `char * &r = data; r = buf;`
  降成 `r_0 = &data` + `*(r_0) = buf_0`；赋值规则只认 `Assign`，**没有 store 规则** ⇒
  污点停在**别名**上，而 sink 读的是**被指向的那个对象** ⇒ 什么也没报。
  => 污点不动点里要有一条 **store 规则**：store 的值已污点 ⇒ 解析出**被指向的对象**
  ⇒ 把该对象在该函数里的**所有版本**标脏。
- **「值是谁的」和「地方是谁的」是两问。** store 的**值**问左边（它污不污、是不是
  来自形参）；store 的**地址**问右边（它指向谁）。⇒ 右问要用**共享读取器**
  `AddressOfResolver.producerMap`（**含 Assign**：把一个地址赋给变量，就是「指向谁」的
  答案）+ `designatedVariableFollowingAssigns`（跟着 Assign 链走）。
- **来自形参的值不是被调方建立的污点** ⇒ 写穿别名时，若那个值来自形参，**不得**据此
  把对象标脏（否则好侧孪生也会报）—— 与 R324 的纪律同源。
- **文件作用域对象是另一个名字空间** ⇒ store 规则**跳过** `fn.globalRefs()` 命中的对象，
  交给全局污点表自己的规则；两套规则各管各的。

- **同一件源码的事，可以是两个 TAC 形状 ⇒ 两条规则。** 「穿过引用写成员」降成
  `load_0 = *(r_0)` + `r_1 = insertvalue load_0, v, 0`，**没有写回**（写只活在新值
  `r_1` 里，被指向的对象在 IR 里没变）；「穿过指针写成员」降成同样的 load + 一个
  **`*(sp_0) = field_assign_0` 的写回**，而写回去的是**聚合值** ⇒ 它带的是**字段**
  的污点。⇒ 前者要规则自己**顺着别名**走到对象，后者要把**字段**搬过去。
- **写进的是对象的「存储」，不是从存储派生出来的值。** `s_1 = insertvalue s_0, ...`
  是从存储派生出的一个**值**，不是存储的新版本；计算它的规则是**整体替换**字段表的，
  在那里写会跟它打架。⇒ 写穿别名时，污点落在 **Alloca 产出的那一版**上。
- **写一个成员，不能把整个对象拖进来。** 整个对象变脏 ⇒ 同一对象的**另一个**成员也
  变脏 ⇒ sink 读那个成员时**误报**。⇒ 穿别名的写要落到**字段**上；读侧先看字段表，
  字段表一旦存在就是**逐字段**判。

- **闸门只看本函数体 ⇒ 源在被调方里时，整个函数被跳过。** 闸门问的是「源能不能到达
  sink 的实参」；它的前向兜底找的是**本函数体内**的源。污点经**返回值**从被调方来、
  而源在被调方体内时（本轮：被调方自己读源、把脏的成员装进结构体再返回），闸门看到
  「本函数没有源」⇒ **整个函数被跳过** ⇒ 发现根本没发生。⇒ 闸门问的是「源能不能到达」，
  不是「源在不**在**这个函数里」。
- **前向链要能穿过「成员读」。** 链只跟 `Assign`，而 `field_0 = extractvalue box_1, 0`
  是**成员读** ⇒ 链断在成员读上，看不到成员所属的聚合体、看不到聚合体来自哪个调用。
  ⇒ 成员读也是一跳：继续到**聚合体**。
- **放宽闸门不会制造发现，只会解开一个分析已经算出来、却被闸门挡住的发现。** 闸门只决定
  「这个函数值不值得扫」；报不报仍由 sink 实参的污点决定。⇒ 这类放宽是**安全方向**的
  放宽，与放宽污点规则不是一回事。

- **「分配种类」住在第三个函数里 ⇒ 释放点根本轮不到被判定。** 自由侧的规则要的是被释放
  指针的种类（`MALLOC`）；种类不对，「释放的不是缓冲区开头」这件事就无从谈起。构造/析构
  这种形状里，`malloc` 在**调用方**、释放在**析构方**，而析构方自己的函数体里一个
  `malloc` 都没有 ⇒ 种类为「不知道」⇒ 释放点在判定**之前**就被跳过 ⇒ 整族沉默。
  ⇒ 构造与析构是同一个类的两个方法，成员是同一个成员 ⇒ 用**同一个类字段键**说话：构造
  形参的种类记到**字段**上，再让它到达**释放点所在的函数**。
- **类字段的种类是**集合**，判据与文件作用域变量同纪律。** 两个构造函数可能给同一个字段
  不同的分配器 ⇒ 集合里不只一种就不判定。⇒ 「任一不符就报」会在**某个写者**做对的那次
  释放上误报。**同一个**构造函数的**每一次**写也各贡献一个种类：先存调用方的指针、再用
  自己的分配覆盖它 ⇒ 字段的种类是两次写的种类的集合。
- **跨函数那条路的种类要写进 resolved，不是 local。** `local` 是函数**自己**的种类；写进
  去，跨函数那条路会因为「本体已处理」而跳过释放点 ⇒ 现象是**安静**（不是误报），而且
  很难查：看起来像「分析没算出来」。
- **`new T(args)` 是构造函数的调用点。** 构造函数以**类名**命名，所以类型名就是被调者名；
  构造参数按**位置**记成调用点，构造形参的种类才拿得到。堆上那条链缺的就是这一环。
- **「释放」也是成员被读的地方。** 类字段键打在「携带该字段的变量」上；而析构函数用
  `delete[] data` 释放成员时，那个成员**就是一个被读的变量**。⇒ 扫描操作数的清单里必须
  有**释放指令**；没有它，析构函数「持有字段却不知道它是字段」，字段的种类到不了释放点。
- **构造函数对字段的每一次写都是同一个字段。** TAC 给每次写一个新的 SSA 版本
  （`data_0`、`data_1`）；只有第一次写带键 ⇒ **覆盖**它的那次写是匿名的 ⇒「字段现在装的
  是什么」看不见。⇒ 构造函数里字段的**每个版本**都要带键。
- **显式的成员写不是一次赋值：字段名在聚合体的类型里，不在变量名里。**
  `this->field = value` 被降成 **insertvalue**（聚合体=接收者，值=要写的东西，索引=哪个
  字段）⇒ 按**名字**找字段的读取器永远找不到它 ⇒ 构造函数没有类字段键 ⇒ 析构函数「持有
  字段却不知道它是字段」⇒ 分配种类到不了释放点。⇒ 字段名要由**聚合体类型的字段名表**
  按**索引**还原；且三个事实要同时成立（聚合体来自 `"this"`、类型属于这个类、索引在范围内）。
- **「构造函数把什么写进了字段」有两个形状 ⇒ 一个形状一个读取器。**
  `analyze/ClassFieldWrites` 是唯一的读取器：Assign（普通写法）与 InsertValue（显式写法）
  都在里面读；检查器不再自己扫一遍 Assign。
- **引擎报出来了，但归属层不认 ⇒ 仍是漏报。** CWE-590 的类名带家族前缀
  （`CWE590_..._81_bad`），R298 的 qualified-name 归属能命中；CWE-762 的类名是 **`BadClass`**
  （不带任何前缀），析构函数的 qualified name 是 `namespace::~BadClass` ⇒ 坏侧好侧都
  匹配不上 ⇒ 桶在 runner 口径下仍是 FN。⇒ **类名不带家族前缀时，类成员上的发现没人认**；
  修法在 runner（把本桶文件里定义的类的析构函数名并进名字集合，坏/好分开）。
- **归属的名字集合是**桶级**的，不是文件级的。** reporter 在桶内共享 ⇒ 坏侧的发现
  每个文件都看得见；类名若按文件放，**好侧的文件会因为坏侧的发现而记成自己的漏报**。
  ⇒ 类名要按**文件属于哪一侧**分好，但**并进**桶级的名字集合。
- **两侧都定义的同名类不判定。** 它说明不了自己属于哪一侧；判了就是一次双重计数
  （与「集合里不只一种就不判定」同纪律）。
- **新加的测试只能用 HEAD 已有的 API。** 旧侧是 HEAD 的代码编进新测试树；若新测试调用
  本轮新加的 API，旧侧**编译失败**，两侧都跑不起来 ⇒ 旧侧红不出来 ⇒ 没有鉴别力。
  ⇒ 端到端地跑真实入口（`runFamily`），不直接调新重载。
- **runner 改动要测别的家族。** 归属层是所有家族共用的 ⇒ 自由侧三家族 + 挂污点检查器的
  六个家族都要抽样，确认除靶子外**零位移**。
- **前端（IR）改了 ⇒ 污点侧也要验位移，而且旧侧必须连前端一起换回 HEAD。** 前端的
  打标机制是**两边共用**的：自由侧改类字段键，污点侧读的就是同一份 TAC。⇒ 抽样至少
  覆盖挂污点检查器的家族。旧侧若用「新前端 + HEAD 引擎」，量的是**没人跑过的混合体**。
- **IR_VERSION 是缓存键：侧表的内容变了就升版本。** 类字段键表变了、旧缓存里的键表
  还是旧的 ⇒ 分析读到过期的键。与 R288 / R296 的先例一致。
- **A/B 的桶数必须与普查的逐流桶数对齐。** 不一致就是传参或过滤出错（PowerShell 会把
  逗号列表里的 `01` 拆成数组吞掉）⇒ 结论作废重跑，别拿一个少了一半的桶数去比。

- **桶的 canonical 名带前缀，helper 的名字是裸的 ⇒ 归属层要能派生。** Juliet 的流 41
  文件把 sink helper 写成裸名（`badSink`），而桶的 canonical 坏侧是
  `CWE761_..._41_bad`；名字展开给出的是带前缀的形态加上裸的 `bad`
  ⇒ **`badSink` 没人给** ⇒ 引擎报了、桶却记成漏报。⇒ 裸尾 kind 本身是入口点时，
  要把它展开成它的 helper 形态（`bad` / `badSink` / `badSource` / …，含 R292 的分片形态）。
- **归属要「派生」，不要「从源文件里捞」。** R453 把源文件里声明的裸名灌进名字集合
  ⇒ CWE-78/190/191 的**好侧入口点**（裸名 `goodG2B`）第一次被算成误报 ⇒ 精度掉 2–4pp。
  派生是从 canonical 的 **kind** 推出来的（kind 决定归属哪一侧）⇒ 不受源文件写法影响。
- **canonical 的 `_good` 说不清它是 G2B 还是 B2G。** 语料里好侧写的是
  `goodG2BSink` / `goodB2GSink`，而派生只能给出 `goodSink` ⇒ 好侧裸 helper 上的误报
  **仍然不被计数**。这是已知的不对称，别把它当成「缺口已经填上」。
- **「引擎报了」与「有人算了」是两个缺口。** 自由侧的自写探针按前缀路由裸名，
  真实 runner 按 canonical 名匹配 ⇒ 两个口径可能给出相反的结论；结论必须注明用的是
  哪个口径（与 R345/R346 的教训同族）。
- **改归属层之前先扫「侧别矛盾」。** 11 个家族、33573 个带裸名的文件里，裸名与文件
  侧别矛盾的有 **0 处** ⇒ 派生出来的形态不会串侧。这个扫描是改动的前提，不是事后验证。

- **行外定义的类成员带着类名，但桶的 canonical 名够不到它。** Juliet 的流 82 把成员写在
  类外（`void CWE761_..._82_bad::action(char * data)`），而 runner 的「带 CWE 前缀的名字」
  模式要求 `(` **紧跟** kind ⇒ 扫不到 ⇒ canonical 坏侧退回短名 `bad` ⇒ 发现的
  qualified name 没人接 ⇒ 引擎报了、桶仍记成漏报。⇒ 归属层要读**限定成员定义**这个形状；
  R298 的 `qualifiedMatches`（`AbstractJulietTestRunner.qualifiedMatches`）本来就在，
  缺的是**桶这一侧的名字**，不是机制。
- **限定成员定义的 kind 必须是带侧别的**（`bad` / `good*`）。构造函数的行外定义
  （`Class::Class(...)`）kind 是**空的**，说不清自己属于哪一侧；而
  `bucketHasPrefixedName` 一旦被它点亮，**短名兜底就关掉** ⇒ 桶可能一个 canonical 名
  都不剩。⇒ 空 kind 一律不计入；加过滤前后的影响要在全语料上量一遍（R365：过滤前
  16 个家族 / 59 个文件会失去唯一前缀名，且全是 runner 本就跳过的 `main*.cpp`）。
- **一个形状一个读取器。** 普通声明与限定成员定义两个形状都走
  `AbstractJulietTestRunner.prefixedNames`，`runOne` 与 `runFamily` 都用它；
  不在两个地方各扫一遍。
- **修好归属会暴露引擎既有的误报 —— 要数出来，不要藏。** R365：TP **+488**、
  FP **+338**。误报全在**好侧成员**上：成员调用 `baseObject->action(data)` 的接收者是
  **基类指针** ⇒ 引擎的接收者不确定 ⇒ 好侧成员的形参来源混进了坏侧的 `new[]`
  ⇒ 在 `free(data)` 上报「分配/释放不匹配」。⇒ 这不是归属层的锅（引擎一直报着，
  只是没人算）；下一个靶子＝**按接收者类分派虚调用**。
- **归属层改动会同时动 TP 和 FP，判读要按桶。** reporter 在桶内共享 ⇒ 一个发现让桶内
  **每个文件**各记一次 TP/FP；一个坏侧发现让整个桶变真阳性，一个好侧发现让整个桶变误报。
- **前端把限定成员定义当成命名空间限定**（`enclosingClass()` 为 `null`）。
  归属层**不依赖**它（限定名里已带类名）⇒ 本轮不改 IR；但别的分析要它时仍是个缺口。

- **一个值的身份是「版本化名」，不是基名。** 前端给同一个函数里的每个临时变量
  **同一个基名**（`alloc_0` 与 `alloc_1` 都是 `alloc`）⇒ 按基名建的表会把两个分配
  并成一条，条目里混进**不是类**的类型（`new int[100]` 的 `int[100]`）
  ⇒ 「接收者的类」永远不唯一 ⇒ 成员调用分派不到具体覆盖体 ⇒ 好侧成员拿到坏侧的
  分配种类。⇒ 分配类的表用**版本化名**（`TacVar.toString()`，`name_version`）做键；
  **与它对上的查找必须一起改**（`ReceiverAllocation.allocatedClasses` 内部、
  `FreeNonHeapChecker.memberCalleeClass`），否则表里有、查不到 ⇒ 退化成「不唯一」。
- **「集合里不唯一就不判定」这条纪律，遇到一个不是类的东西也要当回事。** 唯一性
  判定被一个 `int[100]` 拉崩 ⇒ 分派退化 ⇒ 好侧成员继承坏侧的分配种类。
  ⇒ 判「接收者的类是否唯一」时，要么让表里根本不会有非类条目，要么先把非类剔掉。
- **同一个缺陷有两个机制时，先把机制分开数。** R365 暴露的 +338 误报里，
  **296 条**来自自由侧自己的接收者判定（基名污染），**42 条**来自**调用图按叶子名
  选覆盖**（好侧成员拿到坏侧的值，坏侧反而漏报）⇒ 两个机制、两个修法、两个轮次。
  ⇒ 把误报按**家族**和**流**分开数，才知道该修哪一层。
- **一个成员的函数体两侧逐字节相同时，判决必须由调用方决定。** Juliet 的流 82
  里 `bad::action` 与 `goodG2B::action` 的**函数体完全相同**，区别只在调用方
  交给它什么 ⇒ 引擎在**好侧**成员上报、在**坏侧**成员上不报，就是分派抽签
  ⇒ 探针要先看**发现落在哪个函数**上，再看函数体。抽签发生在哪一层，见下一条。
- **按名字找被调方是抽签：调用点写的不是覆盖体。** 一个成员调用写的是
  **方法名**，而同一个方法名被**所有覆盖体**共用 ⇒ 按名字查只能查到**程序里
  第一个**同名定义 ⇒ **所有调用点都落在它身上**。R367 实测：`bad()`、
  `goodG2B()`、`goodB2G()` 三处 `baseObject->action(data)` 在调用图里全部指向
  `_82_bad.cpp::action`。说"哪个定义会跑"的是**接收者的类**
  （`MemberDispatch.definitionsOf`）⇒ 凡是**把调用点连到定义**的层（调用图、
  常量传播、污点暴露摘要）都要问同一个问题，不要各写一套按名字的查法。
- **常量传播会把所有调用方的值算到同一个定义的参数上。** 被调方按名字解析时，
  中签的那个定义拿到**所有**调用方的实参，而合并是**乐观**的（常量压过
  UNKNOWN）⇒ **安全调用方的常量会把程序从不运行的那个覆盖体静音**，而程序
  真正运行的那个覆盖体被当成"调用方交来了没人能界定的值" ⇒ 缺陷报在
  **好侧**，坏侧反而漏报。⇒ **先把被调方解析出来，再传播**；不要传播完再按
  名字归并（`CrossFunctionConstantPropagation.calleesOf`）。
- **修好分派会同时改变"报在哪"和"报不报"。** 同一个形状的两侧：坏侧多报、
  好侧少报，两边都要数；只看条数会以为"没变"，因为**发现只是换了一个落点**
  （总数可能一样）。⇒ A/B 要**逐桶**比 `TP/FP/FN/TN`，并把"落点换了"写成
  表格里的两个数字。

- **短路 `&&` 落在 IR 里是一个 phi，而 phi 上的常量就是极性。**
  `a >= 0 && a < 10` 降成：一个 branch、分支上的比较、以及一个 phi。phi 的两个
  incoming 里有一个是**常量**（`&&` 是 0，`||` 是 1），它落在**短路跳过的那条边**上
  ⇒ 这个常量说出了"哪条边能走到一个把 merge 当真的分支"：
  - `&&` + 分支要 TRUE ⇒ 跳过边（0）不可能是被走的那条 ⇒ **右操作数的比较成立**；
  - `&&` + 分支要 FALSE ⇒ 跳过边（0）可能就是被走的那条 ⇒ 右操作数的比较
    **不受约束** ⇒ 什么都不说；
  - `||` 是上面两条的镜像。
  ⇒ 拆 merge 时**必须**看这个常量，否则要么丢掉一个真护栏，要么把一个比较按**错的
  极性**当成护栏——后者是**漏报**，比误报更糟。
- **`x != 0` 只有在 `x` 自己是比较结果时才是布尔值。** 前端把"操作数的真值"包成
  `x != 0`；在任意整数上，这个包装说的是"x 不为零"，不是"x 在范围内" ⇒ 把它剥开会
  把**范围检查**变成**非零检查**。⇒ 只有当 `x` 由一个比较定义时（0/1 值）才剥。
- **同一个形状被两个读取器回答，就是两个判定。** `GuardCollector` 早就有拆短路
  merge 的能力（R269），污点/除零/空指针侧都用它；越界侧却有**自己的一份更窄的**
  读取器，只能看懂"条件就是比较"⇒ 同一段程序，一侧看得见护栏、另一侧看不见 ⇒
  Juliet OOB 家族的好侧被报成缺陷。⇒ 这类形状只留**一个**读取器
  （`analyze/BranchComparisons`），并且它要**带极性**回答问题。
- **没有生产调用方的路径不可能是根因。** `DataFlowEngine.analyzeInter`（跨函数事实
  传播）读起来像"跨函数界该来的地方"，但**生产代码里没有任何地方调用它**——只有
  测试调。⇒ 一条指向死路径的根因会白费一轮：改之前先确认那个方法**真的被调用**。
  （R368 实测：R367 留下的"越界侧 10 条误报来自 analyzeInter"这条根因是死路径，
  真机制在**越界侧自己的护栏读取器**上。）
- **局部变量的存储期是前端事实，不是分析侧重建。** 前端把**聚合类型**的块作用域声明
  降成一条 `Alloca`，而**标量**声明**什么都不降** ⇒ 标量局部的存储期在 IR 里**根本
  不存在** ⇒ 分析侧问"`&x` 指向哪里"时无从回答（一个栈对象和一个堆对象长得一样）。
  ⇒ 事实属于**声明**，所以记在声明那里：前端发布函数每个块作用域变量的存储期
  （`TacFunction.localStorage()`），分析侧去问。与 R296 的 `globalRefs()` 同一纪律。
  （R369 实测：CWE-590 家族 2680 桶里 **886 桶**整族沉默；本轮修好后 **420 桶**
  从沉默变成报坏侧，TP 2852 → 3384，误报 ±0。）
- **"指针里装的是什么"与"变量住在哪儿"是两个问题。** 一个指针变量**住在栈上**，
  它装的块**住在堆上**；`&p`  designates 的是**指针变量的槽**，不是它装的块。
  ⇒ 存储期这条事实只能落在**指针**的名字下，**绝不能**落在变量自己的名下——
  **值的一份拷贝不是那个变量**（R317 的老规矩：拷贝是另一个地方）。
- **一整族沉默先按形状分组，再数机制。** CWE-590 的 886 个静默桶按 Juliet 变体分组
  后是**三种机制**：`declare`（280）、`static`（280）、`placement_new`（280），
  外加数组 / `alloca` 形式的零散变体（46）。
  前两种**是同一个机制**（局部变量的存储期），第三种是**另一个机制**（placement
  new 的**放置实参**被丢掉，降成普通 `new`）。⇒ 把它们算成"一个缺口"会把第二个机制
  藏起来；**先把机制分开数，再一轮修一个**。
- **"一个机制"不等于"整组桶都归它"。** R369 实测：`declare` / `static` 两组各有
  **40** 个桶，修好存储期之后**各只有 30** 个报出来，剩下 10 个是**跨函数**的流变体
  ⇒ 同一个变体组里**还有第二个机制**（释放与使用跨函数边界）。
  ⇒ 按组数完桶之后，还要**按变体号逐个看**哪几个没动——没动的那几个是**另一笔账**。

- **一个 placement new 并不分配内存。** `new (buf) T` 在调用方给的**缓冲**里原地构造
  对象 ⇒ 对象的内存**就是缓冲的内存** ⇒ 对象的分配种类**继承缓冲的种类**（栈数组 ⇒
  STACK，块作用域 `static` 数组 ⇒ STATIC，C 分配器给的块 ⇒ MALLOC）。
  ⇒ 前端必须把**放置实参**放进 IR（`TacInstruction.Alloc` 的 `placement`），否则这次
  分配长得和普通 `new` **一模一样**，释放它时只能沉默。
  （R371 实测：CWE-590 的 `placement_new` **280 个桶**整族沉默；修好后 **273 个桶**报出，
  **+434 TP / 0 FP**，静默从 280 降到 **7**——那 7 个是**控制流**变体（流 12）。）
  ⇒ 推论：**「谁分配了它」与「它住在哪儿」是两个问题**——placement new 没有分配任何
  东西，它的内存是**别人**的。
- **空值不是「默认」，空值是一个事实。** IR 里 `placement == null` 的意思是「前端读了
  new-expression，确实**没有**放置实参」，**不是**「不知道」——读不到放置实参的前端就
  **不把它放进 IR**，分析侧把这次分配当成普通分配，那是最保守的读法（**只会少报，
  不会误报**）。
  ⇒ 加一个新的 IR 字段时先想清楚它的空值是什么意思：**「没有」与「不知道」必须能分开**，
  否则一个「不知道」会被当成「没有」，而那会把一条**真的缺陷**藏起来。
- **一个名字只能装一个事实，所以「最后写入者赢」会藏掉另一条臂。** 分配种类挂在**基名**
  上，而分支的两条臂定义的是同一个基名的**两个 SSA 版本** ⇒ 合并点的值可能带**两种**种类，
  而最后写入的那一种把另一种**抹掉**了。
  ⇒ 事实要挂在**版本**上（`TacVar` 是身份，名字不是），**合并点继承到达它的那些种类的并集**。
  （R372 实测：CWE-590 的**控制流**变体（流 12）**67 个桶**整族沉默，修好后报出，
  **0 FP**。）
  ⇒ 与另一条线上的 CWE-416「merge 继承自由度」是**同一件事的两个面**：自由度和种类都在
  合并点汇合，两个都要继承。
- **同一个集合，两种判定规则——方向取决于集合是怎么来的。** 全局变量的**写者之间没有顺序
  关系** ⇒ 只有**每一种**种类都与释放矛盾才报（R296 的老规矩）；而**合并点**的两个分支
  **互斥但都可能发生** ⇒ 合并点的值**就是**其中之一 ⇒ **任何一种**种类与释放矛盾就报
  （may 分析，Juliet 的标签自己就写着 "POTENTIAL FLAW: possibly ..."）。
  ⇒ 把这两种规则混用，要么在全局上误报，要么在合并点上漏报。
- **拷贝会把事实带走，合并的种类集合也跟着走。** `char *q = p;` 之后 `q` 带的是 `p` 的
  **集合**，不是集合里的某一个 ⇒ 释放 `q` 也要按集合判。
- **死分支不能进集合。** 只跟**控制流真能走**的入边（`CfgLiveness.liveIncoming`）：常量条件
  永远不走的那条臂不带值，也不带种类。
- **一格用例在旧侧也过，就钉不住新能力。** R372 的第四格（合并 `new char` 与 `new char[8]`）
  第一版在旧侧**也报**——因为旧侧按名字读「最后写入」，而最后写入恰好是数组那一支 ⇒ 旧侧
  是**碰巧**对的。**把两条臂对调**（数组在前、标量在后）旧侧就红了，而新侧照样报。
  ⇒ 写完一格要问：**旧侧为什么红？** 答不上来就换形状。

- **「这个指针指向哪个对象」与「这个实参带的是什么」是两个问题。** 实参带的是**地址**时，
  被调方有**两种**读法：被指向的变量装的是**指针** ⇒ 被调方从实参里**读出一个指针**
  （R295 的形状：调用方交的是「自己的指针变量的地址」）；被指向的变量装的是别的东西 ⇒
  实参带的是一个**指针的值**，调用方的**种类**就属于被调方的形参。
  ⇒ 判据是**被指向变量的类型**，不是 cell 模型回答的「这个指针指向哪个对象」。
  （R373 实测：CWE-590 流 41 的**标量局部**形状整族沉默（98 个桶），而**栈数组**形状报得
  出来——数组的退化是**拷贝**，拷贝不指向任何对象 ⇒ 走的是另一条读法。）
  ⇒ **两种形状只差一个事实时，把两种形状都写出来跑一遍**：差在哪，判据就在哪。
- **工作树是 CRLF，仓库里是 LF。** 仓库的 `.gitattributes` 写着 `* text=auto` ⇒ Windows 上
  checkout 出来的工作树是 CRLF，而 blob 是 LF ⇒ **补丁脚本要用通用换行读入**
  （`io.open(..., encoding='utf-8')`，**不要** `newline=''`），否则锚点一个都匹配不上，
  症状是「脚本报锚点不见了」而文件里明明有那一段。
  ⇒ 同理：**`git checkout --` 之后文件变回 CRLF**，之前按 LF 写好的补丁脚本要能同时吃两种。
- **自写用例先照语料抄一遍。** 探针第一版写的是 `char local = 'A';`（带初始化），语料写的是
  「先声明、再赋值」⇒ 两者降出来的 TAC 不同 ⇒ 结论也可能不同。
  ⇒ 用例的**形状**以语料为准，**变量名与写法**可以自由。

- **测量脚本是从上一轮复制来的 ⇒ 路径要逐个核对。** R373 的 `run_suites.py` 里
  `RUNS` 仍写死着 `tmp\r372\cp_old` / `tmp\r372\cp_new` ⇒ 所谓「旧侧」跑的其实是**上一轮
  的快照**：旧侧红在**上一轮**的格子上（`c590-r372-merge-*`），而本轮的格子根本没进测试数
  （两侧都是 2599，而不是 2606）。
  判据有两条，都要在**采信旧侧数字之前**看：**旧侧套件的红格必须是本轮的新格**，
  **两侧的测试总数必须一致且含本轮的格子**。红在别的轮次的格子上 ⇒ 快照没换。
- **修的是判据，不是某一个流号 ⇒ 会顺带修好别的流号。** R373 修的是「实参带地址时怎么读」
  的判据（被指向变量的类型），本以为只修跨函数（流 41/44/51-54/65，98 桶），结果**虚方法**
  （流 81/82，28 桶）的实参同样是「标量局部的地址」⇒ 同一套判据把它一起修好了，
  CWE-590 的 2680 个桶**一个都不再沉默**。⇒ 修完要**按流号清点**，
  否则会把「顺带修好的那一族」当成没修。
- **桶探针的 qualified 路径不回退到短名 ⇒ 同一批 finding，探针说 OTHER、runner 说 TP。**
  `FreeNonHeapBucketProbe` 在 finding 带着 qualified 名（`NS::badSink`）时只查 qualified 名，
  而 runner 的 `countFile` 还查短名（`badSink`）⇒ CWE-590 的 98 个跨函数桶在探针里落进
  `OTHER`（探针认为「不是坏侧」），在 runner 里落进 TP。
  ⇒ 桶级数字**两边都要读**：探针给「引擎真报了几条、落在哪个函数上」，runner 给「文件 × 规则」
  的配对数；只读一边就会得出相反的结论。
- **一个成员调用给的是方法名，不是类 ⇒ 调用图会到达所有同名重写。** R374 的 CWE-415
  虚方法形状里，三个类各有一个 `action`，坏侧那个**释放**形参、好侧那个**不释放**。
  调用图按**名字**建边 ⇒ 那个调用点同时到达三个重写 ⇒ 引擎读出「这个调用释放了实参」
  ⇒ 于是**好侧的调用方**（它自己释放一次、重写不释放 ⇒ 只释放一次）被判成 double free。
  ⇒ 读一个成员调用时，问的应该是「**接收者的类拥有哪一个重写**」
  （`MemberDispatch.definitionsOf`：接收者分配成的类 × qualified name 索引），
  而不是「有几个重写叫这个名字」。
  ⇒ **接收者的类不确定时不能收窄**：它可能持有几个类的对象 ⇒ 调用到达每个类的重写
  ⇒ 仍然按「可能释放」处理（少报优于误报）。
- **全程序函数有两个读取器，它们给的不是同一个集合。** store 的**函数 id 索引**
  （`store.allFunctionIds()`）带源文件 ⇒ 每个 TU 的每个函数都在；
  **catalog 的 TU 集合**（`store.catalog().distinctEntries()`）按内容哈希建条目 ⇒
  两个 TU 里同名同体的函数会**并成一条**，于是一个 TU 从程序里**消失**。
  R374 因此新增 `analyze/ProgramFunctions`：`all(store)` 走 id 索引（整程序），
  `byTranslationUnit(store)` 走 catalog（一个 TU 的全部函数，类的方法表要它）。
  ⇒ 问「这个类有哪些方法」和问「这个程序有哪些重写」是**两个问题**，要两个读取器。
- **自写用例的形状照语料抄，连好侧抄。** R374 第一版把**三个**重写都写成「释放形参」
  ⇒ 好侧那个调用方确实释放了两次 ⇒ 引擎报 2 条是**对的** ⇒ 用例把对的当成了错的。
  语料里好侧的两个孪生是分开的：一个在**重写**里释放（调用方不释放），一个在**调用方**里
  释放（重写不释放）⇒ 两边都只释放一次。
  ⇒ 抄语料时要抄**两侧**，而且要看清楚「释放发生在哪一边」。
- **「被调方释放了哪个形参」必须是闭包，不是一层。** 被调方**只把形参传下去**、
  由链上更深处释放 ⇒ 它**一样**释放了调用方的实参；但它**自己函数体里没有释放** ⇒
  一层摘要看不见 ⇒ 链断。R375 的 CWE-415 链形状（流 52）就是这样沉默的。
  ⇒ 摘要要**递归到定点**（带 memo 与环保护），链上更深的释放要**映射回本层的形参**。
- **映射回上一层按**形参序号**，不按名字。** 位置在链上不变 ⇒ 序号是稳的；
  名字不是（链上每一层的同名形参是不同的 SSA 变量）。
  ⇒ 而且映射要在**本层函数内**算：更深处释放的那个变量要先还原成本层的**地方**
  （`ParamReads.placeOf`），再和本层的形参表比 —— 跨函数按名字配对是在碰运气。
- **自写用例里跨 TU 的链，函数必须在下一个 TU 可见。** `static` 的函数在下一个 TU 里
  是**另一个函数** ⇒ 链断 ⇒ 看起来像「跨 TU 不支持」，其实是自己写的用例把链切断了。
  ⇒ 跨文件链要用**外部可见**的函数（两边都声明）。
- **释放摘要有**两个方向**，问的问题不一样。** 实参方向（调用方 → 被调方）：
  「你释放了你的哪个形参？」；**返回值方向**（被调方 → 调用方）：
  「**你释放了你返回的那个值吗？**」。R376 之前只有第一个方向 ⇒ 一个
  **释放了它返回的指针**的被调方 handing back 一个**已经释放过的指针**，
  调用方再释放一次 ⇒ 第二次释放，而调用图永远不会说这件事（释放发生在被调方**里面**）。
  ⇒ 这就是 AGENTS.md 那条老教训的另一半：「**一个跨函数视图要能两个方向走**」。
- **返回值方向的释放要绑定到「接收结果的那个变量」上。** TAC 里调用的结果是
  一个临时（`call_0`），再由一条**赋值**交给调用方的变量（`data_2 = call_0`）
  ⇒ 绑定点是**那条赋值**；返回值**直接**被释放时（`free(f(x))`）没有变量接收
  ⇒ 绑定点是**那次调用本身**。
- **返回值方向的那次释放**不能**走「检查这里的释放」那条路**：被调方的那次释放
  发生在**调用返回之前** ⇒ 它是**先**发生的那一次，调用方**后面**那次才是第二次释放
  ⇒ 把它当成本次要检查的释放，会去找**更早**的一次释放 ⇒ 报在错误的位置。
- **返回值方向的判据是 SSA 身份（名字 + 版本）**：被调方**先释放、再重新分配、
  然后返回新的那个** ⇒ 返回值**没有**被释放 ⇒ 不是匹配（否则会造出一个误报）。
- **C++ 引用形参**就是**调用方的变量**：被调方写进去的东西落在调用方的变量里
  ⇒ 被调方写进去一个**它已经释放过的对象** ⇒ 调用方那个变量里躺着一个已释放指针
  ⇒ 调用方再释放它 ⇒ 第二次释放。
  ★前端把**引用绑定降成拷贝** ⇒ 那个写回**在 IR 里没了** ⇒ 引用只活在**形参的类型**里
  （`char*&`）⇒ **类型**是这条机制唯一能用的判据。
- **区分点是形参的**类型**，不是「有没有重新赋值」。** 按值形参被重新赋值 ⇒ 那是
  **被调方自己的副本** ⇒ 调用方的变量**没被动过** ⇒ **不能报**；
  引用形参（`char*&`）被重新赋值 ⇒ 那是**调用方的变量** ⇒ 能报。
  ⇒ 「按值 vs 引用」的真阳性与假阳性的分界就是这一条。
- **「释放形参」和「释放形参的新版本」是两件事。** 被调方的 `data = ...` 是 `data_1`
  （形参是 `data_0`）⇒ 按**名字 + 版本**比对形参表就**匹配不上** ⇒ 释放摘要为空 ⇒ 链断。
  ⇒ 摘要读形参时要知道**这一层有没有把形参重新赋值过**（版本变了就是）。
- **一个间接调用给的是「一个变量」，不是一个被调方。** 调用图于是给它一个**幽灵 id**
  （`("indirect", varName)`）⇒ **每一个没有先解析指针的跨函数视图都看不见它**
  ⇒ 释放摘要读不到被调方 ⇒ 整族沉默（R378 的 CWE-415 流 44/65）。
  ⇒ **先解析指针**：目标**就在 IR 里** —— 函数指针的槽里放的是**被调函数的名字字符串常量**。
  ⇒ 共享读取器 **`CalleeTargets.resolveCalleeNames`** 已经会解它（R294 给泄漏检查器提上去的）
  ⇒ **直接复用，不要新造第二套**。
- **名字 → 函数的查找要带来源文件**（store 的 id 带 ⇒ 两个 TU 的同名函数分得开），
  而且 **名字不唯一就不解析** ⇒ 那一格保持沉默（少报优于误报）。
  ⇒ 递归时用的是**解析出来的那个 id**（不是幽灵 id）⇒ 链才走得通。
- **「这个值住在哪」和「这个值是谁的」是两个问题，两个读取器。**
  `ParamReads.originOf`（来源）与 `ParamReads.placeOf`（地方）**规则不同**：
  拷贝在「地方」那套里**有自己的槽**（R317 故意这么定的），
  在「来源」那套里**带着来源的值**。
  ⇒ **问错那一个，答案不是「错」，是「空」** ⇒ 整族沉默（R379 的 CWE-415 流 63/64）。
  ⇒ 动手前先问：**我要的那个答案是哪一问？**
  （释放摘要问的是「这次释放到达了**哪个形参**」⇒ **来源**。）
- **症状落在中间那一跳，不在两端。** 「直接释放能报，隔一次拷贝就整族沉默」
  ⇒ 缺口在**中间**那个拷贝上（`placeOf` 遇到 `Assign` 就停），
  而不在跨文件、不在指针类型 ⇒ **先定位是哪一个中间形状断的**。
- **改了共享读取器 ⇒ 列出它的**全部**使用者，并把它们驱动的家族一起测。**
  `MemoryOps.freedParamSitesOf` 有三个使用者：double free、free-non-heap
  （CWE-761）、文件作用域释放表 ⇒ A/B 必须带上 CWE-761，
  否则测的是「只改了一处」的世界。
- **「地方 → 值」这一步只有写的人知道。** `placeOf` 问「这个值住在哪」，
    `valueAtPlace` 问「这个地方装的是什么」——**互为逆**。
    ⇒ 两侧**对上了地方**，还不等于**对上了缺陷**：
    两次释放要碰上，得**按变量身份**碰上（R380 的 CWE-415 流 66/67/74）。
    ⇒ 跨函数的绑定要用**调用方自己那次写**（`array[2] = data`），
    **不要猜**那个地方装的是什么。
- **新读法要「叠加」，不要「替换」。** 一个地方可以有两种读法
    （**地方本身**、**装着它的值**），两次释放可能靠**任意一种**对上。
    ⇒ 把绑定**换成**那个变量，会让「两次释放说的就是同一个地方」的旧格变红
    （R380 第一版：R316 的元素格、R317 的成员格同时变红）。
    ⇒ 修法：地方**留着**，变量**补上**。
- **只读「一步」的地方**：元素的元素、元素的成员**是另一个地方**，
    走不到就**不报**（少报优于误报）。
- **Java 17：`instanceof` 的「非无条件模式」要 Java 21。**
    `InsertValue.target()` 已经是 `TacVar`（record ⇒ final），
    再写一遍 `instanceof TacVar` 会被判成**有条件模式** ⇒ 直接当 `TacVar` 用。
- **★「自写用例全绿」不等于「规则在真实形状上生效」。**
    R381 第一版用「类的字段表」当成员的身份：自写用例（类与代码同文件）全绿，
    **语料却零位移**——因为语料的类声明在**解析器没读到的头文件**里，
    类的类型是 `struct X{}`（字段为空）、成员的类型是 `int`。
    ⇒ 写规则**之前**先用探针看**真实语料的 TAC**，
    那些「看起来应该对」的空括号就是答案。
    ⇒ 这一条与「先证明测量口径对」同源：**先看真实输入，再动手**。
- **★「类的声明没被解析器读到」有三条后果**：类的字段表是**空的**；
    成员变量的类型是 `int`（前端不知道成员的类型）；
    任何依赖「类的字段类型」的判据在语料上是**哑的**。
    ⇒ runner 的 `includePaths()` 钩子**存在但没接线**（解析时没把
    include 路径交给 CDT）⇒ 语料里「类声明在头文件」的形状全是这样。
- **★「这是同一个类字段」前端已经回答过了。**
    `TacFunction.classFieldKey(var)` 就是那张表：构造里第一次像字段的赋值
    给成员一个键（`Class.field`），析构里同名的变量被打上**同一个键**
    （R450 建的，R361 扩到 `Free` 指令）。
    ⇒ **不要用「类的字段表」自己重建一遍成员的身份**——那要类的声明在，
    而它常常不在。
    ⇒ 两个变量键相同 ⇒ 同一个成员 ⇒ 跨方法对账就有了依据。
- **两次释放可能不在同一条链上。** 「调用方 vs 被调方」这套框架有一个前提：
    两次释放在**同一条调用链**上。构造 / 析构这一族**不满足**它——
    两次释放在**两个方法**里（构造一次、析构一次）⇒ 框架用不上，
    要换成**方法 vs 方法**的对照（R381 的 CWE-415 流 83/84）。
- **成员的类型不可靠时，判据要取自「值从哪来」。**
    析构里成员变量的**类型前端给不出**（是 `int`）⇒
    「这是不是一块堆内存」只能问**构造那次释放的值是不是来自分配**
    （`MemoryOps.isAllocationSource`），不能问成员的类型。
- **★一次释放可以不走参数，走一个文件作用域对象。**
    「调用方释放一次、被调方释放一次」这条链的前提是两次释放在**同一个函数**里；
    文件作用域对象这一族中间隔着一个**地方**（全局变量），
    两次释放在两个函数里 ⇒ 框架用不上。
    ⇒ 缺的不是**更长的来源链**，而是**两个事实**，**各归一边**：
    调用方说「我把一个**已释放**的值放进了这个文件作用域对象」，
    被调方说「我释放这个文件作用域对象的**内容**」。
    ⇒ 两句话对上 ⇒ 同一块被还了两次（R382 的 CWE-415 流 45/68）。
- **★值的来源链在全局这里断了。** 全局变量**没有来源**⇒
    指向分析看不到那块内存⇒两个释放碰不上⇒沉默。
    ⇒ **不要指望把来源链穿过全局**；要的是**两边各说一句**。
- **★「存进去」必须在「调用」之前。** 调用在前的话，被调方读到的是**旧的内容**，
    两次释放还给的是两块 ⇒ 「那次存进去早于这次调用」是一条要守住的判据。
- **★两个读取器都住在 `MemoryOps`（IR 内存操作的唯一读取器）**：
    「被调方释放了哪些全局的内容」与「调用方把哪些已释放的值放进了哪些全局」——
    是同一个形状（内存操作）的两面，不要各写一份。
- **★★给一个已有的分支序列加新分支时，新分支里不许用 `continue`。**
    `continue` 跳的是**后面所有分支** ⇒ 效果是**静默**的：
    R382 第一版在新分支里写了 `if (calleeGlobals.isEmpty()) continue;`
    ⇒ 后面的「多跳链」分支（流 52/53/54）再也跑不到
    ⇒ **60 个桶从真阳性变成沉默**，而新分支自己照样报它的 40 个桶。
    ⇒ 只有**逐流表**看得见这件事（家族总数看不出，因为一进一出抵消了）。
    ⇒ 新分支写成**独立的方法**（`addGlobalContentReleases`），
    `return` 只退出那个方法 ⇒ 不会跳过别的分支。
- **★「在释放之后重新分配」这条判据必须问路径，不能只问指令流。**
    「变量在第一次释放之后被重新分配 ⇒ 两次释放的是两块」这条判据，
    如果只按**指令流**走，就会把**另一个臂**上的分配算成「这次释放之后的分配」
    ⇒ 两次释放被当成两块不同的内存 ⇒ **坏侧沉默**。
    ⇒ 重新定义只有在「释放之后、并且**在路径上能从释放到达**」时才算数；
    两个臂互斥 ⇒ 到达不了 ⇒ 不算。
    ⇒ 而**指令流里的先后**仍要保留（释放之前的重新定义不算），
    且 **CFG 答不出来时要算**（答案不明不能藏缺陷）。
- **★★指令是 record ⇒ 以指令为键的表会让两条等值指令共用一个键。**
    `TacInstruction.Free` 是 record ⇒ 两条 `delete p` **值相等**；
    任何 `Map<TacInstruction, ?>`（`LinkedHashMap`/`HashMap`）都会让它们
    共用一个键 ⇒ 后者覆盖前者 ⇒ **两条不同的指令被当成同一条**。
    ⇒ **以指令为键的表必须是 identity map**（`DoubleFreeChecker.indexInstructions`
    早就是，`CfgLiveness.blockOfInstruction` 不是）。
    ⇒ 症状：两条释放分别在两个臂里，却看起来在**同一个块**里
    ⇒ 互斥判据失效 ⇒ **好侧误报**。
    ⇒ **C 变体（`free()` 是 `Call`，目标不同）与 C++ 变体（`delete` 是 `Free`）
    的表现不同** ⇒ 一个形状只在一半变体上出现时，先问「这两个指令相等吗」。
- **★两张表对同一条指令给出不同的块，是症状不是巧合。**
    「指令序号」那张表是 identity、「指令在哪个块」那张表是按值
    ⇒ 同一个「哪一次释放更早」的判断，一边认得、一边不认得
    ⇒ **沉默或误报都从这种不一致里长出来**。
    ⇒ 看到一个族「两个方向都错」（坏侧沉默 + 好侧误报）时，
    **先查这两张表，再查规则**。
- **★「释放之后重新定义了这个名字」这个形状只留一份读取器。**
    「重新分配」与「置 NULL」两条判据问的是同一个形状
    ⇒ 都问 `MemoryOps.redefinitionsAfter`（IR 内存操作的唯一读取器），
    不要各写一份走一遍。
- **★一个族的两个方向要分开数。** CWE-415 流 12 当时是
    「20 个桶一个都不报（漏报），其中 14 个桶还在好侧报（误报）」
    ⇒ 家族总数看起来「只是没报」，实际**两个方向都错**
    ⇒ 逐流表里要把「静默桶数」与「误报桶数」分开列。

- **★一次释放可以不走参数，走一个容器。**
    「调用方释放一次、被调方释放一次」这条链里，被调方释放的
    可以不是**形参本身**，而是**形参所指对象的一个元素**
    （`v[2]`、`v.back()`）⇒ 中间隔着一个**地方**（容器的元素）。
    ⇒ 缺的不是**更长的来源链**，而是**调用方那一句**：
    「我把一个**已释放**的值放进了这个容器的**这个元素**」。
    ⇒ 被调方那一句早就会说（「我释放形参 0 的第 2 个元素」）；
    缺的是调用方那一句（R384 的 CWE-415 流 72 / 73）。
- **★★「存进一个地方」有第四种写法：容器的 append。**
    `ParamReads.valueAtPlace`（R380 的绑定读取器）认 `InsertValue` /
    `ArrayStore` / `Store` 三种写 ⇒ 容器的 `push_back` / `emplace_back` /
    `insert`（**成员调用**）不在其中 ⇒ 整族沉默。
    ⇒ 看到一个族沉默时，**先问「调用方那句话缺哪一种写」**，
    再问「规则怎么判」——R384 的**检查器本体一行没动**。
    ⇒ 写进容器的那个值，编号由**容器的长度**决定 ⇒ 长度是**地方**的一部分。
- **★元素编号没有已知值时沉默，不猜。**
    容器只有在「**还什么都没装**」时长度才数得出来：
    作为形参进来的容器、被赋过值的容器（`v = other;`）、
    文件作用域的容器 ⇒ 编号**未知** ⇒ 那个元素是**哪一个**答不出来
    ⇒ 沉默（少报优于误报）。
    ⇒ `insert` 还要求位置是**容器自己的 `end()`**：
    插到中间会让后面所有元素移位。
- **★★同一个地方，两边必须用同一套词汇。**
    污点侧早就按「空容器 + 末尾 + 顺序编号」数元素（R281）；
    释放侧若另起一套 ⇒ 两边说的不是同一个元素
    ⇒ 链断在**调用方** ⇒ **静默，不是噪声**。
    ⇒ 容器词汇表只有一份读取器：`ContainerElements`（R384 的
    `appendsOf`）；读一个元素的 `back()` 与写一个元素的 append
    都在这张表里。
- **★「读末位」与「写末位」要同一个键。**
    被调方用 `back()` 取末位 ⇒ 调用方**最后一次** append 填的正是
    那个元素 ⇒ 末位 append 额外带一个 `last` 键，
    两边才能对上（R384 的 CWE-415 流 73）。

- **★一次分配可以不走返回值，走一个函数边界。**
    分配点在**被调方**，块却属于**调用方**
    （`data = source(data);` ⇒ `source` 里 malloc，返回给调用方）
    ⇒ 调用方拿着这个块却什么都不做 ⇒ **泄漏属于调用方**，
    跨文件也一样（R385 的 CWE-401 流 61）。
    ⇒ 机制上的要求：**「这个块是谁的」与「分配点在哪里」是两件事**
    ⇒ 报告落在**调用方**（那个持有块的人）。
- **★★「逃逸」只能发生在值进入之后。**
    问「调用方把这个块交给别人了吗」时，扫描要**从块进入调用方的那条
    指令之后开始**。
    ⇒ 一个值不可能从**它还不存在的时候**逃出去。
    ⇒ 不看顺序的后果：调用方的**传参**那次调用被当成了「交出去」
    ⇒ 判成逃逸 ⇒ **不报泄漏**（静默，不是噪声）。
- **★★两个版本共用一个基名 ⇒ 「传进去的」和「接回来的」并成了一块。**
    `data_1`（传进去的）与 `data_2`（接回来的）基名都是 `data`
    ⇒ 别名表里它们是**同一个变量**
    ⇒ 那次调用的**实参**落在别名集里 ⇒ 误判成逃逸。
    ⇒ 别名按**基名**建是**粗**的（`TacVar.name()` 是基名，
    `toString()` 才是带版本的）⇒ 本轮用**顺序**挡住这一类误判，
    但「两个版本是不是同一个值」这个问题本身还在账上。
- **★★同一个问题只能有一个读取器。**
    「这次调用是**需要释放**的分配吗」是一个问题，检查器问的是**两句**：
    `isAllocCall(c, alloc)` **且** 不在 `no-free-needed` 家族里
    （栈分配在栈帧返回时就回收了 ⇒ 不是泄漏）。
    ⇒ 返回摘要**只问了前一半** ⇒ 被调方交回来的**栈**块被当成堆块
    ⇒ 好侧被报成泄漏。
    ⇒ 修法＝**一个读取器**（`MemoryLeakChecker.isAllocNeedingFree`），
    三个调用点都问它。
- **★修好一个缺陷会露出一个旧缺陷。**
    修好「逃逸」的顺序判据之后，好侧那个**栈分配**的误报才露出来
    （原来它被误判成逃逸，盖住了）⇒ **数出来，不要藏**。

- **★泄漏是一条路径，不是一个名字。**
    「这个变量被释放过吗」只问**名字**；「这条路径上释放了吗」才问**路径**。
    一个分支上分配、另一个分支上释放 ⇒ 释放过 ⇒ 旧判定**不报**
    ⇒ 漏掉的那条路径上，块真的丢了（R386 的 CWE-401 流 12）。
    ⇒ 修法＝在「匹配家族的释放」这条既有分支上加**路径判定**：
    从分配点所在的块出发，**避开所有释放点**走 CFG，
    走得通到出口 ⇒ 那条路径上块是活的、而且没人释放 ⇒ 报。
    ⇒ 判定挂在**既有分支**上：「完全没有释放」与「释放家族不对」两条不动。
- **★★「在某个值上的测试下才释放」不是泄漏。**
    `if (fd >= 0) { close(fd); }` —— 测试的另一边是**根本没拿到**资源的那一侧
    ⇒ 那一侧什么也没丢。
    ⇒ 判据＝**分支的条件提到了被释放的值**，而且**只有一侧能到达释放点**
    ⇒ 另一侧就是「没拿到」的一侧（`analyze/GuardedRelease.unacquiredBlocks`）。
    ⇒ 比较的读取器是 `analyze/BranchComparisons.behind`
    ⇒ **别自己写第二份比较读取器**。
- **★★「条件是一个调用」不等于「条件未知」。**
    条件是**被测文件里的一个函数**、函数体是 `return 0;`
    ⇒ 那条臂**永不执行**；而 CFG 只认**字面量**条件
    ⇒ 路径判定走进那条死臂 ⇒ 报出一个**不会发生的泄漏**。
    ⇒ 修法＝**被调方交回的常量**（`analyze/ConstantReturnValues`：
    **可达**的 return 都交回同一个常量；不可达的 return 不算证据
    ——翻译器在 `return` 语句后面封的那个块不可达）。
    ⇒ 副作用：这一族的好侧本来被报成了泄漏（42 个桶）。
- **★路径判定是块粒度的。**
    同一个块内的**先后次序**看不见 ⇒ 同一块里「先释放后重新分配」的形状
    这一轮仍判不出来。
- **★CFG 读不出来时不要新增报告。**
    `CfgLiveness.cfgClosed()` 为 false ⇒ 沿用旧判定
    （保守：宁可漏，也不要在读不出 CFG 的函数上乱报）。
- **★新规则要过两道便宜的关。**
    第一道：**模块套件**（同一个检查器的另一个家族）——
    本轮第一侧（只有路径判定）把 CWE-404 资源族的**安静半边**弄红了：
    **3 个安静格**（每格 2 条 finding），语料上 **+8 个误报桶**。
    第二道：**语料 A/B 的逐流表**——
    路径判定在 CWE-401 的流 08 / 11 / 17 上新增了 **42** 个误报桶，
    而**逐流**表一眼就看得出是哪三族动了。
    ⇒ 只看总表会被「总体只多了几个桶」骗过去。
- **★★一个缺陷有多个机制时，把机制分开数。**
    只比旧侧与新侧 ⇒ 几样东西混在一起 ⇒ 看不出**每一个**各做了什么，
    也说不清「修好一个是不是弄坏了另一个」。
    ⇒ 做法：**多跑几侧**，每侧少一样机制，其余逐字节相同
    （本轮：第一侧少「没拿到」侧与死臂；中间侧只少死臂），
    脚本核对各侧的 class 摘要**互不相同**（相同就拒绝继续）。
    ⇒ 本轮的读数：机制 1（路径判定）＝ CWE-401 ΔTP +34 / ΔFP +42、
    CWE-404 ΔFP +8；机制 2（「没拿到」侧）＝ CWE-404 ΔFP +8 → 0、
    CWE-401 零位移；机制 3（死臂）＝ CWE-401 ΔFP −14、ΔTP 0。
    ⇒ **中间态的数字也要实测**，不能凭印象写进文档：
    「安静半边红了 4 条」这句话是凭印象写的，实测是 3 格 / 6 条 finding /
    8 个桶。

- **★★stub 头是语料 support 文件的替身 ⇒ 它必须带上语料声明过的事实。**
    `checkers/juliet/JulietSupport.C_HEADER` 替的是 `testcasesupport/io.c`。
    R269 已经为语料的 **const 全局量** 补上了它们的值
    （`GLOBAL_CONST_TRUE`、`globalTrue`……），
    **函数版本的那一份一直漏着** ⇒ 引擎在一个**已知**的常量上做判断。
    ⇒ 改 stub 之前先读 `testcasesupport/io.c`：它定义了什么、注释里承诺了什么。
- **★★「补上定义」之前先问：会不会杀掉一个真阳性？**
    补上 `globalReturnsFalse()` 的定义 ⇒ 它的**真臂**变成不可达
    ⇒ 如果**坏侧**的缺陷在那条臂下面，折叠就会杀掉一个真阳性。
    ⇒ 判据＝**语料自己的约定**：坏侧用 `globalReturnsTrue()`（恒真，缺陷可达），
    好侧的惰性分支用 `globalReturnsFalse()`（恒假，语料自己写「never run」）。
    ⇒ 扫一遍坏侧函数：**0 个**调用 `globalReturnsFalse()`
    （110 个家族、1603 个文件）。
- **★★扫语料要先剥掉注释。**
    语料的注释里**提到**那些函数名
    （「change the second globalReturnsTrue() to globalReturnsFalse()」）
    ⇒ 不剥注释会得出「1567 个坏侧函数调用它」的错误结论
    ⇒ 真相是 **0**。
- **★★「用哪个注册表跑」决定了那个数字是不是那个家族的真相。**
    用 `leak` 注册表跑 110 个家族 ⇒ 那些家族的真阳性是**幻影**
    （它们本来不跑泄漏检查器）
    ⇒ 「−106 真阳性」里有 105 条是泄漏检查器在**别人家族**上的**误报**
    （它基于一条**不可能**的路径报出来的）。
    ⇒ **正确的仪器是 `all`**（所有检查器的**并集**）：
    1603 个桶里只动了 **1** 个 ⇒ **并集不变 ⇒ 子集不变**
    ⇒ 任何家族用它自己的注册表（`all` 的子集）都几乎不动
    ⇒ **一次 `all` 扫描回答了「有没有家族动了」**。
- **★一个编译期常量会被 javac 内联进引用它的类。**
    `JulietSupport.C_HEADER` 是 `static final String` 的字面量拼接
    ⇒ **直接读字段的测试比较的是它自己** ⇒ 在任何一侧都绿
    ⇒ 契约测试必须走**运行时的方法**（`headerFor`），
    否则它钉不住任何东西。
- **★套件排除整个包 ⇒ 放在那个包里的测试永远不会跑。**
    模块套件排除 `checkers.juliet`（那里是扫语料的跑批类）
    ⇒ 契约测试放在那里就**一次都不会跑**
    ⇒ 放在父包 `checkers` 里。

- **★★名字不是值：泄漏检查器的单位是「名字」，而名字被释放不等于块没泄漏。**
    语料 CWE-773 流 11 的坏侧：
    `data = fopen(A); if (恒真) { data = fopen(B); fclose(data); }`
    ⇒ 名字 `data` 被释放 ⇒ 名字层判「已释放」⇒ 引擎安静
    ⇒ 但**第一次**分配的句柄被覆盖丢掉了
    ⇒ 值层规则：**分配的值在被释放之前被覆盖 ⇒ 那一次分配泄漏**。
- **★★TAC 给每个调用结果起同一个基名「call」⇒ 名字层把一个函数里的多个分配并成一条。**
    ⇒ 值层读取器必须从**分配点**出发，而不是从注册的名字出发
    ⇒ 报告里的名字取**载体链的末端**（用户写的那个变量），不是临时量。
- **★★合并（phi）不是载体。**
    phi 恰好在「那次赋值**没有**发生」的边上保住值
    ⇒ 那条边正是值**没有**丢失的边
    ⇒ 把 phi 算作载体 ⇒ 规则永远不成立（不误报，但也不报了）。
- **★★覆盖必须可达：分支的两个臂互斥 ⇒ 一个臂里的分配不会被另一个臂里的赋值丢掉。**
    ⇒ 用 CFG 的可达性判；**CFG 不完整时不报**
    ⇒ 不拿一个引擎不认识的 CFG 去支撑一个发现。
- **★★报告属于「分配」，而一个分配注册在好几个名字下 ⇒ 按分配去重。**
    ⇒ 只有名字层判「已释放」时值层才允许再报
    ⇒ 从不释放的名字由既有规则负责 ⇒ 不会把同一个块报两次。
- **★★前端丢掉的属性是 IR 缺口，不是在分析侧猜一个。**
    内层同名声明是**另一个变量**，IR 只给同一个基名
    ⇒ 值层读取器把「声明」读成「赋值」⇒ 32 + 8 个误报桶
    ⇒ 修法在 IR：`TacFunction.recordShadowing`（声明引入的变量）
    ＋ 前端在 `declareVariable` 记录它
    ⇒ **IR 变了 ⇒ 旧侧必须用旧前端**（两侧都是真实存在过的构建）。


- **★「会跑的循环」是一段必经的路，而 CFG 说不出哪条边程序走不到。**
    canonical `for` 的循环头有一条**直退边**（条件为假的那条臂）通到循环出口，
    而这条边**只有在循环体跑过之后**才走得到
    ⇒ 路径判定顺着它走 ⇒ 「有一条到出口而没有释放的路径」⇒ **误报**
    （Juliet CWE-401 流 17 的 14 个 C++ 桶）。
    ⇒ 事实来自 `LoopInfo` 的诱导三元组（init/bound/op/step，R132 就在 IR 里）：
    **首次求值成立 ⇒ 循环体是必经的一段 ⇒ 出口只能穿过循环体到达。**
- **★「这段能不能穿过」与「走法」必须用同一个被禁集合判。**
    循环体穿不过去 ⇒ 走法也过不去 ⇒ 去掉那条边**不会**藏掉真阳性；
    两个判定用不同的集合 ⇒ 一个说「过不去」、另一个说「过得去」⇒ 真阳性被吞掉。
- **★路径判定要的是「至少跑一次」，不是「跑几次」。**
    计数器**背离**边界时循环**永不结束**（`for (i = 0; i < 10; i--)`）
    ⇒ 次数**不是一个数** ⇒ 但循环体照样跑 ⇒ 出口永不可达
    ⇒ 同一个「循环体必经」的判据照样成立。
- **★比较的域（signed/unsigned）没建模 ⇒ 负字面量就不知道。**
    `for (unsigned i = -1; ...)` 的比较域决定结果
    ⇒ 只在 init 与 bound **都非负**时用这个事实（两种读法一致）
    ⇒ 其余情况**不知道**（保守），而不是猜。
- **★语料的同一个引擎缺陷可能有 C / C++ 两种拼法，而 runner 只看得见一种。**
    C 版好侧叫 `goodB2G`，但桶的规范名带 CWE 前缀
    ⇒ `goodB2G` **谁也不算** ⇒ 误报**在桶里看不见**；
    C++ 版在命名空间里叫 `goodB2G`，桶没有前缀名 ⇒ 短名成了规范名 ⇒ **FP = 1**。
    ⇒ **语料数字是引擎缺陷的下界** ⇒ 修引擎时两种拼法都要看，别只看桶数。
- **★跨家族探针里的「真阳性掉了」常常不是那个家族掉了。**
    把**泄漏**注册表套到一个**驱动用别的注册表**的家族上
    ⇒ 泄漏检查器的那条发现离开那个桶 ⇒ 桶的 TP 掉 ⇒ **FN 涨**
    ⇒ 但那个家族的**真实**数字一个字节都没动（它压根没跑泄漏检查器）。
    ⇒ **每个家族只有它自己的注册表说了算**；跨家族要看**并集**（`all`），
    而并集里丢掉的东西常常是**别的检查器**接手了。
    （本轮实测：CWE-762 的 `new_delete_array_*_17` 在泄漏注册表下 TP 掉，
    在 `all` 下由 `FreeNonHeap`（`delete[] called on non-array new allocation`）接手 ⇒ TP 保住。）


- **★★「分配」有两种形态，引擎只认得其中一种 ⇒ 凡是走 `new` 的指针都被当成「可能为 null」。**
    `Alloca`（栈分配）是「对象的地址」，`Alloc`（C++ `new` 表达式）也是「对象的地址」，
    而空值通道的非空方向只把 `Alloca` 当成非空的事实来源
    ⇒ 窄版 CWE-476 检查器把 `data = new char; *data;` 报成空指针解引用
    （Juliet CWE-401 流 17 的 C++ `new*` 家族：坏侧与好侧各一条）。
    ⇒ **一个事实有两个形态时，两个形态都要认**——差一个形态就差一整族。
- **★★窄版检查器的私有测试就是「一个形状的第二个读取器」⇒ 修法是抽出来，不是加分支。**
    窄版 CWE-476 的 S3（「同一块里立即初始化成非空」）只认 null 字面量和 `&x`
    ⇒ 它和空值通道对「这个值是不是对象的地址」给出**不同**答案。
    ⇒ 把这个形状抽成 `analyze/pointer/AddressValues`，两边都问它
    ⇒ 形状的判据只有一份，改一处两边一起改（`NullPlaces` 与窄版检查器）。
- **★「地址不是空」这条事实必须按**值**回答，不能按**名字**回答。**
    名字键的集合说不清「同一个名字的第一个值非空、第二个值是 null」
    ⇒ 窄版检查器用的是**版本精确**的生产者链（`Assign`/`Cast`/`GEP` 逐步跟到底）
    ⇒ `p = new char; p = NULL; *p;` 里的第二个 `p` 照样被报出来。
- **★`new (std::nothrow) T` 可以返回 null ⇒ 只有**普通** `new` 才给非空事实。**
    IR 用 `TacInstruction.Alloc.placement` 区分 placement new 与普通 new
    ⇒ 有 placement 就不给非空事实（IR 分不清 placement 与 nothrow ⇒ 宁可沉默）
    ⇒ clang 前端读不出 placement ⇒ 那边的 `nothrow` 会被当成普通 new（已知的不精确，写在文档里）。
- **★「分配」不等于「非空」：`malloc` 可以返回 null。**
    ⇒ 只有 C++ `new` 才是「一定非空」的事实来源；
    `malloc` 的结果仍然按「可能为 null」处理。
- **★把一条事实从私有搬进共享的读取器时，要保住读法本身的行为。**
    `NullPlaces` 的地址判定带着 R320 的记忆化语义（按入口深度分键、链被深度守卫截断时不入记忆）
    ⇒ 搬进 `AddressValues` 时**原样搬**（同一个类、同样的守卫、同样的键）
    ⇒ 只加新的形态（`Alloc`），不改旧的判定。


- **★★桶的 TP/FP 是**布尔值** ⇒ 一条误报被修掉时，桶的数字可能一个都不动 ⇒ 要数**发现**。**
    `AbstractJulietTestRunner.countFile`：
    `int tp = badHit ? 1 : 0;` `int fp = goodHit ? 1 : 0;`
    ⇒ 一个桶里只要还有**另一条**落在好侧函数上的发现，桶的 FP 就还是 1；
    坏侧同理：另一条发现仍给出 TP=1 ⇒ **删掉一条真阳性也不会让桶的 TP 掉**。
    ⇒ 本轮实测：CWE-401 流 17 的 C++ `new*` 家族在 `all` 注册表下
      **59 条发现消失（其中 37 条落在好侧函数上）**，
      而**桶的数字一位没动**（因为 `fathom:CWE-563` 在好侧也有发现）。
    ⇒ 家族数字适合看「有没有动」，**发现级**才看得出「动了多少」；
      两者的口径**不能混着写进同一张表**。


- **★★「载体」≠「地方」：一个值经过的临时量不是「可以丢失的地方」，只有拷贝链的末端才是。**
    `LostAllocations` 把「持有这个值的任何变量」都算作载体（用户写的变量、cast 产生的临时量、拷贝的目标），
    而「每个载体都被覆盖」这个问题对**经过 cast 的值**永远没有答案
    —— TAC 给每个 cast 临时量起同一个基名 `cast`，没有更晚的同名定义 ⇒ 它永远没被覆盖
    ⇒ R388 的值层泄漏规则在「链上有 cast」时整体失效：
    `data = (char*)malloc(10); data = getPointer(); free(data);` 明明漏了，引擎不报。
    ⇒ **载体回答「值在哪里」，地方回答「值在哪里被丢掉」**；丢值只能发生在地方上。
- **★★实现与声明矛盾 ⇒ 是 bug，不是新功能。**
    R388 的文档写的是 "every **place** that holds the value is overwritten"，
    而实现问的是「每个载体」⇒ 修法不是加能力，是把实现改成它声明的样子
    ⇒ 读自己上一轮的文档，声明和代码对不上就按声明修。
- **★TAC 的临时量基名会复用（`cast`/`call`/`new`）⇒「同一个基名的更晚定义」这种判据只对用户写的变量成立。**
    对临时量它恒为假（没有更晚的同名定义）⇒ 拿它当「被覆盖」的判据，等于给临时量判死刑。
- **★「找得到覆盖」的那一步要带 CFG 可达性，「已经覆盖」的判据可以不带。**
    互斥分支里的两个赋值互相「覆盖」，但只有可达的那一次才真的丢了值
    ⇒ `overwriteOf` 带 `happensAfter`（可达才找得到），`isOverwritten` 不带
    ⇒ 两者的差就是分支互斥的保护；动其中一个时要想清楚另一个。
- **★扫语料里的形状要切两把刀：「分配之后」和「同一个函数」。**
    Juliet 的指针先 `data = NULL` 再分配；命名空间里每个变体都有自己的 `bad()`/`goodG2B()` 且用同名变量
    ⇒ 不切这两把刀，CWE-401 会报出 182 个「有形状的文件」，切了只剩 7 个
    ⇒ 第一个刀决定「谁丢了值」，第二个刀决定「是不是同一个变量」。
- **★把规则修好之前先量它的误报面。**
    本轮的值层规则一旦能说话，就会在「分配的值被覆盖」这个形状上说话
    ⇒ 先扫语料里这个形状有多少，再决定值不值得修（这里是 7/1658 个文件，代价小）。


- **★★跨函数摘要只从「函数自己的体」来 ⇒ 链就断了；摘要必须是调用图上的不动点。**
    `NullPtrDereferenceChecker` 的 `calleeNullUnsafeParams` 回答「这个函数解引用了它的哪个形参」，
    而它只扫函数自己的体（Load/Store/GEP/ExtractValue）⇒ 一个**只把形参转发下去**的函数不在摘要里
    ⇒ 携带 null 的那个调用点不是缺陷 ⇒ 2/3/4 跳、跨 2/3/4 个**文件**的链整族沉默
    （CWE-476 的流 52/53/54，7 种类型 × 3 个流 = 21 个桶）。
    ⇒ **修法是把摘要追成不动点**：把形参 i 交给「在位置 k 上会解引用它」的被调函数的函数，
    自己**在位置 i 上**也是 null-unsafe。集合只增 ⇒ 迭代必然收敛。
- **★★不动点不是「一旦不安全就永远不安全」——守卫要沿着链传下去。**
    叶子上的 `if (data != NULL)` 让叶子安全 ⇒ 中间函数安全 ⇒ 链顶的调用点不报。
    这正是 Juliet `goodB2G` 变体（null 进来、叶子检查）不能报的原因；
    只加「不安全」不传「安全」，好侧会整片变红。
- **★★摘要表要在 monitor 下建：标志位不够。**
    `initFunction` 由 bb-parallel worker 分发 ⇒ 第二个 worker 看到「已建」标志位就直接返回，
    读到的是**半张表** ⇒ 静默丢发现。建表 + 填表要一起在 monitor 里。
- **★「一个形状一个读取器」：被调函数的名字用 `CalleeTargets.resolveCalleeNames` 读。**
    调用点读的名字和不动点读的名字必须是同一个，否则链在一侧断掉。
- **★链顶和链中问的是同一个问题：「被调函数解引用这个形参吗」** —— 同一张表，同一个读法。
- **★「整族沉默」要按**机制**分开数，不能按流号数。**
    CWE-476 的 63 个静默桶 = 9 个流 × 7 个形状，但里面是**三种机制**：
    链（52/53/54）、按地址传（64/66/67）、容器（72/73/74）⇒ 本轮只修链那一种，另外两种留账。
- **★链式缺陷的发现落在**链顶的调用点**（携带 null 的那一侧），不是解引用发生的地方。**
    和域敏感的缓冲区溢出一个道理：调用方才是拥有这个缺陷的那一方。

- **★★★规则和读取器是成套的：规则说「形参背后」，读取器就得真的看得见「背后」。**
    「调用方交出的是自己变量的**地址** ⇒ 被调方形参**背后**的值就是那个变量」这条规则
    （`NullPtrDereferenceChecker` 的 R314 分支）是对的，但它问的那句
    「被调函数从形参里读出了哪些名字」用的是一句**临时判据**：只看「load 的地址**就是**形参」。
    而 `void *` 形参**必须先 cast** 才能读 ⇒ 凡是收 `void *` 的被调函数一律看不见
    ⇒ Juliet CWE-476 的「按地址传」整族（流 64/66/67）沉默。
    ⇒ 修法不是加规则，是**把读取器换成共享的那一个**（`ParamReads.addressOriginOf`），
    它跟着拷贝走（cast / 赋值），被调方抄几遍都还能看见形参背后。
- **★★换读取器要留一个「对照格」：旧规则覆盖的那一形状还在不在。**
    「直接读形参、不抄副本」这个形状本来就能报（旧的临时判据看得见）⇒ 把它做成对照格，
    两侧都必须仍是 1 ⇒ 才能说明新读取器是**扩展**而不是**替换**。
- **★★「期望值」要**实测**，不要先写：连用例生成器自己都会写错。**
    本轮「两层拷贝」那格生成出来的源码是 `char **qq1 = pp0;` —— 生成器把副本序号拼到了变量名上，
    `pp0` 是个**未定义变量** ⇒ 链是断的 ⇒ 那一格测的是「一个坏掉的用例」，
    两侧都报 0，看起来像「引擎还差一层拷贝」。真相是引擎没问题、格子写错了。
    ⇒ 纪律：先让探针打印**实际**条数，再把数字写进格子；一格在两侧都「安静」时，
    先怀疑格子，再怀疑引擎。
- **★★共享读取器的 `depth` 是「剩余预算」，不是「已用深度」。**
    `ParamReads.originOf(op, params, fn, producers, depth)` 每递归一层就用掉一层预算
    ⇒ 起始传 `MAX_DEPTH` 会让递归一步用尽、结果**恒为 null**。起始要传 `0`。
- **★★「读出来的值」和「读的地方」不是一回事：一个元素的读，读的是元素自己。**
    `addressOriginOf` 的分界：地址**就是**形参 ⇒ 形参**背后**的值（deref 一步）；
    地址是形参的**元素**地址 ⇒ 那个元素是它自己的地方（index 一步）。
    本轮只接受 deref —— 否则「对象为空 ⇒ 它的元素也空」会造出误报。
- **★同一种「按地址传」有三种机制，量的时候要分开数。**
    流 64 = 形参 cast 进局部再解引用；流 66 = 数组元素；流 67 = 结构体成员。
    本轮只修 64 ⇒ 66/67 实测两侧都是 0 条（另一种机制），别把它们算进本轮的缺口。

- **★★★一条关于「值」的事实不能走按名字的通道：TAC 复用基名。**
    `NullPtrDereferenceChecker` 的空值集合是按**基名**索引的，而 TAC 给每次 load 起同一个基名
    `load`、给每次元素指针起同一个基名 `gep` ⇒ 往集合里加一个「为空的值」，
    **所有共用这个基名的值**都变成了空的。
    后果实测得到：数组元素那个形状下，元素**地址**（`gep_0`）被另一个 `gep`（`gep_1`）染成了空的
    ⇒ 「读数组元素」被报成空指针解引用（**误报**），而真正的缺陷在另一条指令上。
    ⇒ **关于值的事实要按值记**（带版本号），走 `NullPlaces` 的 versioned 通道；
    sink 问的是模型关于**那个值**的回答（`places.derivedNull(tv)`），不是关于名字的回答。
- **★★★两侧各知道一半：调用方知道「我把 null 放进了哪个地方」，被调方知道「我从哪个地方读出来」。**
    「把对象递过去」的形状里，缺陷需要两半合起来才看得见：
    调用方往对象里的一个**地方**写了 null，被调方从形参里的**同一个地方**读出它并解引用。
    只看任何一边都看不到缺陷 ⇒ 这一族的函数整族沉默。
- **★★一个「地方」是一条路径，不是一个名字。**
    调用方填元素 2、被调方读元素 3 ⇒ **什么都不传**。
    两侧要用同一套路径词汇（`ParamPath`：元素步 `i:2`、成员步 `m:0`、解引用步 `*`），
    而且要**逐路径相等**才算对上。
- **★★「这个地方放着什么」这个读取器已经存在（R380 的 `ParamReads.valueAtPlace`）——不要另写一份。**
    释放侧早就问过同一个问题（被调方释放的是调用方放在那个地方的值），
    空值侧要问的是同一件事 ⇒ 用同一个读取器，两侧对同一个地方的理解才一致。
- **★★形参摘要改成「地方 → 名字」的路径表，两条规则读同一张表。**
    「形参**背后**的值」（地址形状，R393）和「形参**里面**的地方」（对象形状，R394）
    是同一张表的两个键：`deref` 一步 与 `i:2`/`m:0` 一步 ⇒ 一张表、两个读法，不是一个形状一份摘要。
- **★把事实挪到别的通道之前，先看它会污染谁。**
    R394 把 R393 那条规则的事实也从名字通道挪到了值通道；
    矩阵 A/B 显示 R393 的格子**一个没动**（740 个半格里只动了本轮的两格）——
    这条证据是这次改动能成立的前提，不是顺手看一眼。

- **★★★摘要要覆盖「读」的所有形状，少一种，被调方那半就是空的。**
    被调方摘要（`NullPtrDereferenceChecker.loadedPlacesByParam`）问的是
    「这个值是从形参的**哪个地方**读出来的」⇒ 读法有几种就要覆盖几种：
    load（数组元素 / 指针背后）、成员读（`extractvalue`）、**成员调用**（容器的 `back()` / `at(2)`）。
    R395 实测：`std::list` 的元素在堆上，`back()` 降成**通过成员的调用**，
    摘要只收 load 与成员读 ⇒ 摘要对它是**空的** ⇒ 调用方那半没有东西可传 ⇒ 流 73 整族沉默。
- **★★两侧的载体可以不同，对上的是同一个元素。**
    调用方 append、被调方下标读（流 72）；调用方下标写、被调方 append 读（反过来也会有）。
    ⇒ 判断两边对不对上，要比**元素**，不要比「读法一样吗」。
- **★★容器的元素用序号命名，`back()` 读的是「最后一次 append 填的那个」。**
    `ContainerElements.readerKey`：`back()` ⇒ `i:last`，`front()` ⇒ `i:0`，
    `at(2)` / `operator[](2)` ⇒ `i:2`；调用方那边第 k 次 append 填元素 k
    ⇒ 调用方填 null 的位置与被调方读的位置必须**逐个相等**。
- **★★流变体的载体不能按容器类型猜，要按 TAC 读。**
    实测（`tmp/r395` 的引擎 TAC）：`std::map` 的 `m[k] = v` 降成 **gep + store**，
    不是 append ⇒ 流 74 走的是「数组元素」那条载体，只有流 72 是「容器 append」。
    R394 的文档把 74 写成 append，本轮订正。
- **★共享读取器已经会读这一形状时，不要另写一份。**
    `ParamReads.readOf` 早就有 `Call` 那一支（容器读取器），
    检查器没调用它而已 ⇒ 修法是**接上去**，不是重写。

- **★★★一个家族的沉默桶，先按「值从哪来」分组，再谈机制。**
    R396 实测：CWE-690 剩下的 192 个静默桶 = 96 个 `fopen` + 96 个 `_wfopen`，
    而 `malloc`/`calloc`/`realloc` 的 768 个桶**全都报**。
    ⇒ 同一家族、同一个来源家族，差别不在**来源**，在 **sink**。
    先分组能把「192 个缺口」变成「一个机制 + 96 个桶」。
- **★★★「用掉了它的实参」是目录里的属性，而目录要分清「用」与「解引用」。**
    引擎的 `pointer.deref.argN` 目录回答的是「这个调用用不用它的第 N 个实参」：
    `strcpy(p, ...)` 写进 `p`，`fclose(p)` 把 `p` 交给内核 ——
    两者都用 `p`，`p` 为空时前者是空指针写、后者是未定义行为。
    但**句柄关闭器是校验、不是解引用**：`CloseHandle(NULL)` 失败而不崩溃
    ⇒ `CloseHandle` **不能**进目录（进了就是误报）。
- **★★两份 properties 各有一份副本，改目录要两边都改。**
    `fathom-dfa/src/main/resources/sink-families.properties` 与
    `fathom-rules/src/main/resources/default-rules.properties`
    —— 只改一份，引擎与规则集就会对同一个调用有不同看法。
- **★改目录前先说清楚哪些家族会动。**
    「哪些家族用 `fclose`」+「哪些家族的 driver 注册表里有空指针检查器」
    两个条件取交集 ⇒ 本轮 12 个家族会动、404/761 不会动
    （它们的注册表里没有这个检查器）。
- **★同一个缺陷有两种机制时，先把机制分开数。**
    R396：同函数的调用（目录在调用点就够）与跨函数的调用
    （被调方摘要也得读目录）⇒ 本轮只做前者，两者的数字分开报。
- **★★★「可能返回 NULL 的调用」与「会分配的调用」是两个问题。**
    引擎把 `alloc` 家族当成「可能返回 NULL」来读
    （`NullSourceDetector.isNullSource` 对分配调用的返回值返回 **真**），
    于是「`fopen` 失败时交回 NULL」这件事一直不可见 ——
    文件流那半个 CWE-690 家族因此整族沉默。
    ⇒ R397 把两者拆成 `alloc` ∪ `null.ret`，
    共享读取器 `NullSourceDetector.mayReturnNull(String)`。
- **★★★两处问同一个问题时，两处必须读同一个读取器。**
    `isNullSource`（def-use 那一侧）与 `isCalleeReturningNull`
    （每个函数的空值集那一侧）问的都是「这个调用可能返回 NULL 吗」；
    以前一个读 `alloc`、一个读 `isAllocationCallee`，
    只改一个不改另一个 ⇒ 调用点与被调方对同一个事实给出不同答案。
- **★★注释和代码说的相反时，先查代码在测什么。**
    `NullSourceDetector` 的 javadoc 写「分配调用的返回值 → 否」，
    代码写的是 `return isAllocationCallee(c);`（→ 是）。
    **代码是对的**：失败的 `malloc` 交回 NULL，
    CWE-690 家族的定义就是「从返回值来的空指针解引用」。
    ⇒ 注释不是证据，原始输出才是（R397 改正了那份 javadoc）。
- **★★用哨兵报失败的调用不是空值来源。**
    `open` / `socket` 返回 -1，`CreateFile` 返回 INVALID_HANDLE_VALUE；
    把它们放进「可能返回 NULL」的家族是一个**新的（错的）断言**。
    哨兵不是 NULL。
- **★★★两处机制耦合时，先把耦合写出来，再一起上。**
    R397：调用点有一条去重规则 ——「实参本身就是那个空值时由**调用点**报，
    被调方不重复报」。一旦「可能返回 NULL」的家族变大，
    这条规则会把被调方那份报告**拿走** ⇒ 只改一半，
    R396 刚救回来的 68 个桶会**全部退回**。
    ⇒ 两个机制一起上、一起测。
- **★★被调方摘要不读目录 ⇒ 链子在包装函数那里断。**
    体是 `fclose(p)` 的被调方**一个读指令都没有**（它只是把指针交出去），
    摘要于是说「这个函数不解引用任何东西」；
    而调用点已经会问目录（R327），但那只对**库调用**成立 ——
    库调用没有函数体，摘要对它无从谈起。
    ⇒ 摘要也要读同一份目录（`scanCalleeUsedParams`）。
- **★资源分配 ≠ 堆分配。**
    `fopen` 分配的是**资源**（用 `fclose` 释放），不是堆（用 `free` 释放）；
    把它加进 `alloc` 家族会让泄漏检查器要求 `free()` 一个 `FILE*`。
    ⇒ 新的「可能返回 NULL」家族是**独立**的一份。
- **★★★被调方摘要按**叶子名**做键 ⇒ 同名的两个方法共用一条摘要。**
    R397 实测：CWE-690 的类家族（流 81/82）的坏类方法与好类方法**同名**
    （都是 `action`），摘要表按叶子名建 ⇒ 坏类那条摘要漏到好侧，
    好侧的调用点也报了 ⇒ **16 个桶从「漏报」变成「误报」**。
    ⇒ 摘要的键要是**函数身份**，不是叶子名；成员调用要按**接收者**选覆盖。
    **★R398 订正**：这条的**现象**对，**读法**要改两处。
    (a) 「16 个桶」是**净增**（FP>0 的桶 24→40），实际引入的是 **40 个**桶 ——
    「净增」与「实际引入」是两个数，引用时要写清楚是哪个。
    (b) R397 文档里贴的 TAC 是**旧 lowering**（`field_0 = extractvalue ...`），
    而 **runner 用的是 R88A-1 lowering**（`call_2 = "action"(data_2) [this=...]`）——
    成员调用的 callee 是**字符串常量**，不是虚表字段。
    真正的机制是：**调用点按名字查摘要 ⇒ 命中的坏侧那条 ⇒ 好侧也报**。
    ⇒ 修法不是「把摘要换个键」就完事：**调用点**要按**接收者的类**选出覆盖体，
    读**那个定义**的摘要；类的归属不确定（选不出唯一覆盖体）时**不收窄**。
- **★★★★自写探针与真实 runner 的**解析设置**必须一致，否则探针的发现不能解释普查的数字。**
    R398 实测：runner 的 family 路径在解析每个文件前调用
    `TacBuilder.setPreserveMemberCallNameForTU(null)`（R88A-1），
    自写探针**没有**设 ⇒ 成员调用的 IR 不同（runner 是
    `call_2 = "action"(data_2) [this=obj]`，探针是 `call_2 = field_0(data_2)`）
    ⇒ 探针看到的形状**不是**普查测的形状。
    ⇒ 探针要复刻 runner 的**每一个**解析开关，不只是它的注册表；
    对齐之后探针与普查逐条吻合（这是对齐成功的证据）。
- **★★★两个机制耦合：判据成立才暴露粒度缺陷。**
    R397/R398：CWE-690 类家族的误报，**判据**（实参可能是空）一直是错的，
    是 R397 把「可能返回 NULL」的家族变大才让它成立；**粒度**（摘要按名字建键）
    则是早就存在的缺陷。
    ⇒ 一个缺陷被另一个修复**暴露**出来时，要分开数：判据与粒度是两条线，
    修一条不会自动修好另一条。
- **★★★同一方法的两个覆盖体必须住在**各自的 TU** 里，否则分派分不开。**
    R398 实测：IR 按**叶子名**给函数建键（`file:`+文件+叶子名），
    同一个 TU 里两个 `action` 是**一个**函数 ⇒ 限定名索引里只剩一个
    ⇒ 收窄到「唯一覆盖体」永远不成立。
    ⇒ 自写用例（以及矩阵格）要把两个覆盖体分到两个文件里；
    这也是 Juliet 类家族本来就是三个文件的原因。
- **★★★★两个**方法**之间的缺陷要用成员的**身份**连起来，不是用名字。**
    R399 实测：构造与析构是**同一个类的两个方法**，不是「调用方 vs 被调方」——
    构造不解引用成员，析构不知道成员的值从哪来（值是另一个方法写进去的），
    两边各自都看不出缺陷。
    把两端连起来的是 **class-field key**（`Class.field`）：前端早就给了，
    构造与析构**共用同一个键**，缺的只是分析侧把两端接起来。
    ⇒ 「方法 vs 方法」的规则读**成员的身份**，不读成员名，也不读「同一个类」。
- **★★★同一个 C++ 语句有两种降法，读取器要同时认。**
    R399 实测：栈上构造 `C obj(arg)` 是 **`Call`**（callee 是类名的字符串常量），
    堆上构造 `new C(arg)` 是 **`Alloc`**（类名在 `typeName`，构造实参在 `ctorArgs`）——
    堆上**没有**单独的构造调用。
    只认一种 ⇒ 另一半的家族**整族沉默**（流 83 报、流 84 不报，或反过来）。
- **★★★守卫要问「那个块自己的 safe 集」，而且守卫的对象必须是**同一个成员**。**
    R399 实测：好侧的析构是 `if (data != NULL) { strcpy(data, ...); }`
    ⇒ 守卫在**析构函数自己那个块**的 safe 集里，比较的是**同一个成员**。
    拿别的成员（或别的版本）的守卫来护住这次解引用不成立。
- **★★成员里放的是**最后一次**写入的值。**
    R399 实测：构造里写了两次（先存调用方给的指针，再存自己的分配），
    成员离开构造时是**后**一个。
    用「集合」语义会把已经不成立的值也算进去 ⇒ 误报。
- **★★「方法 vs 方法」的规则放在 `postPass` 里。**
    R399：两个端点不是调用方/被调方 ⇒ 调用点框架套不上；
    `postPass` 跑在所有函数都分析完之后，**程序级**的索引（类 → 构造/析构）
    那时才完整。与 R381 的双释放规则同一形状。
- **★★★★猜测不许越过事实：调用方交出去的值是事实，闸门规则只是猜测。**
    R400 实测：「global gating」规则的判据只有「调用方往某个名字带 `Global`
    的变量写过东西」⇒ 它把**每个**实参都标成「可能是空」。
    但调用方交出去的是**字符串字面量的地址** —— 一个不是空的值 ⇒
    被调方报了一条**误报**（程序里根本没有空指针解引用）。
    ⇒ 规则只能**收窄**，不能越过调用方建立的事实：
    实参的值由调用方说，调用方说它不是空，规则就不能说它是空。
- **★★★「这个值不是空指针」由**一个**读取器回答，字符串字面量也是地址。**
    R400：`AddressValues`（`analyze/pointer`）是这个问题的读取器，空值侧的
    地方模型（`NullPlaces`）与检查器都问它 ⇒ 两个形状一个读取器。
    它原来不认识**字符串字面量**：`p = "text"` 交出去的是**静态对象的地址**，
    它永远不是空指针。
    ★读在赋值的**源**上：TAC 也用字符串常量拼函数名，但函数名只出现在调用的
    callee 位置，从来不是赋值的源；而它被赋给函数指针时是**函数的地址**。
- **★★★诊断先于改动：把整条规则短路掉，看看它除了误报还带着什么。**
    R400：诊断侧把「global gating」整条短路，重跑 11 个桶 ⇒
    坏侧那条**调用点**上的发现还在（缺陷由调用方承担），
    但坏侧那条**被调方**上的发现也一起没了 ⇒ 那条发现是调用点报告的**重复**。
    ⇒ 所以修法是**收窄**而不是删除；那条重复写进账，不藏。
- **★★一个家族的误报桶可能不是一个机制：先数机制，再动手。**
    R400：CWE-476 剩下的 **11** 个误报桶是**两个**机制 ——
    **7** 个是「跨文件的闸门猜测」（流 22），**4** 个是「守卫没被看见」
    （流 33 的引用、流 44/65 的函数指针）。
    ⇒ 一个机制一轮；另一个机制写进留账，别混在一起数。
- **★★★★一张按名字建键的表，会把两个函数的局部并成一条。**
    R401 实测：「这个函数指针可能指向谁」那张表原来按**变量基名**建键，
    而函数指针通常是**持有它的那个函数的局部** ⇒ 同名局部
    （Juliet 的 `funcPtr`）共用一条表项，表项里是**两个函数的目标之和**
    ⇒ 好侧的调用被拿**坏侧的 sink** 去判 ⇒ 好侧报了它没有的空指针解引用。
    ⇒ 表是**持有者的属性**：键＝「函数身份 + 变量名」。
- **★★★★兜底要窄，而且要用**作用域键**，不是名字。**
    R401：文件作用域的函数指针是**全程序一个对象**（赋值与调用可以分处两个
    函数），所以需要一张全程序视图；但**无条件的全程序回落**等于
    「这个名字在程序里别处也有」——那是 R400 刚清掉的**猜测**。
    ⇒ 回落只在「这个名字确实是本文件作用域里的对象」时发生，
    而且按 `GlobalVarScopes` 的**作用域键**（`global#name` / `static:<file>#name`）
    建键，赋值侧与调用侧才指着同一个对象。
- **★★★改一张表的键，会碰到靠它吃饭的旧单元。**
    R401 第一版只把表改成「函数内表」⇒ 立刻丢了 `c476-r322-indirect-global`
    这条**真阳性**（文件作用域的指针，赋值在另一个文件）。
    ⇒ 矩阵里已有的跨文件单元就是**回归护栏**：改键之前先看哪些单元依赖旧键。
- **★★★守卫被认了，不代表那条 load 就是被守卫的那条。**
    R401 侦察（流 33）：守卫 `if (data != 0)` 在**影子变量**上是**被认的**
    （同名影子 + 守卫 ⇒ 0 条发现），但**经 C++ 引用复制**的那一支仍报 1 条
    ⇒ 被报的是**另一条 load**（穿过引用读那个值为 NULL 的变量）。
    ⇒ 「有守卫还报」时先问「报的是哪一条 use」，别直接断言守卫失效。
- **★★★★把模型的结论折进「按名字建键」的集合，是有损的。**
    R402 实测：`nulls.addAll(places.derivedNullNames())` 把地方模型的结论
    （**关于值**的）投影成**名字**再折进按名建的集合，而 **TAC 给每次 load
    起基名 `load`** ⇒ **一次空值 load 污染了函数里所有 load**。
    ⇒ 同一个缺陷的两条报告，被这条污染拆成了「一条真、一条假」。
- **★★★★两个 sink 问同一个事实，却问了不同的通道 ⇒ 答案会不同。**
    R402：R323 早就把**解引用 sink** 改成问「检查器自己的事实（按名）+
    地方模型对这个**值**的答案（带版本）」，**字段读 sink** 却还在问
    按名的那条 ⇒ 一个函数里被污染的名字让字段读多报了一条。
    ⇒ 改一个 sink 的问法时，**把同一个文件里问同一件事的其它 sink 一起找出来**；
    代码注释里已经写好的规矩（常常是**上一个轮次**写的）就是最好的线索。
- **★★★诊断先于改动：让 sink 把它看到的东西和它问的问题打印出来。**
    R402：诊断侧在每个 `addSuspiciousPath` 之前打印「哪个 sink 落在哪个
    操作数上、它看到的集合是什么、两个候选答案各是什么」⇒ 一次就分清了
    「守卫没被认」和「报的是另一条 use」。
- **★★★★「值级事实」不能放进「名字级通道」，基名是复用的。**
    R403 实测：TAC 给**每一次**解引用起基名 `deref`、每次 load 起 `load`、
    每次 GEP 起 `gep` ⇒ 一次空值读让**函数里所有**同基名的值都成了空的。
    ⇒ 一张按名建的表**只能**装**按名**的事实（这个变量被赋了 NULL、
    这个变量是从空变量复制来的）；模型推出的「这个**值**是空的」要留在
    **带版本**的那条通道上。
- **★★★★改一条通道的语义之前，先把**读它的每一处**找出来。**
    R403：`NullPtrDereferenceChecker` 里有**三个** sink 在问那张按名集合
    （调用点实参 ×2、解引用 sink 的 GEP 基座），
    而 R323 / R394 / R402 已经把**另外三个** sink 换成了带版本通道。
    ⇒ 「这张表是干什么的」要在**一个地方**回答：把它的定义、它的写、
    它的读放在一起看。R403 最后把**两个**按名投影方法
    （`NullPlaces.nullVarNames` / `derivedNullNames`）删掉了 ——
    **留着它们就是把同一个错再复制一次的机会**。
- **★★★模型内部的模糊，和调用方的污染，是两件事。**
    R403：模型**自己**的规则仍按名字推理（它声明过这个精度），
    但它的结论只留在模型内部 ⇒ 不外泄。
    真正污染别的值的是**调用方**把结论折进自己的按名集合。
    ⇒ 修的时候要说清是哪一种，别把两者一起改。
- **★★★★去重的判据，必须和「要合并的是哪一个东西」一致。**
    R404 实测：全局 store 按**函数体**的哈希去重（同一个内联函数在多个
    TU 里各出现一次，只分析一次）⇒ 但**两个类里的同名方法**体完全相同
    ⇒ 也被合并 ⇒ 而合并的代价是**两个函数都没了**。
    ⇒ 「同一个函数」≠「同一个函数体」：**身份**（名字 + 所属类）要进哈希。
- **★★★★「id 指向的东西」和「id 自己」必须自洽。**
    R404：`store.function(id)` 是拿 **entry 的文件**重算 id 再比对的
    ⇒ 后注册的同内容函数把 entry 换掉 ⇒ id 的命名空间和 entry 对不上
    ⇒ **函数对整台引擎隐形**。
    ⇒ 任何「键 → 值」的表，如果**查找时会用值里的信息重算键**，
    那就**不能让后来的值顶掉前一个的值**，除非键跟着一起换。
- **★★★函数丢了，缺陷跟着丢了，而且**看不出来**。**
    R404：引擎层面**没有**「这个程序少了一个函数」这种信号 ——
    少了一个函数，只是**少了一条发现**。
    ⇒ 怀疑「某个东西没被发现」时，先问「**它是不是根本没进过分析**」：
    把 store / 索引里的条目数打出来，和源文件里的函数数对一下。
- **★★★★「建表的键」和「查找用的键」必须是同一个拼法。**
    R405：类限定索引按 `fn.qualifiedName()` 建键，而查找问的是
    `cls + "::" + name` ⇒ **类内定义的方法**（限定名只有叶子名）
    在索引里根本没有那个键 ⇒ **类限定查找永远不命中**，
    调用点只能落回**按名字**的摘要。
    ⇒ 同一个「类限定身份」只有**一个**读取器：
    `TacFunction.classQualifiedName()`（`fathom-tac`），
    `TacProgram.addFunction` 与 `MemberDispatch.indexByQualifiedName` 都用它。
- **★★★★同一个事实有两种形状时，查表前先问「这个事实有几种形状」。**
    R405：C++ 方法定义有**类内**（类在 `enclosingClass()`）与
    **类外**（类在 `qualifiedName()`）两种，两种都要能查到。
    ⇒ 只按其中一种建索引，另一种就静默查不到。
- **★★★「查不到」和「不存在」必须分开。**
    R405：查找返回空，被读成了「没有这个定义」⇒ 调用点改用别的答案，
    而那个答案属于**另一个类** ⇒ **好类的调用被判成缺陷**。
    ⇒ 一个查找返回空，要能区分「没有」与「这个形状的键不在索引里」。
- **★★★★名字不是身份。**
    R405：两个类里的同名方法共用一张**按名字**建的摘要表，
    表里留的是**后注册**的那条 ⇒ 持有**会检查**那个类的接收者，
    却被拿**不会检查**那条的摘要判成缺陷。
    ⇒ 跨函数的表要么按**定义**建键，要么能按接收者的类选到那一条。
- **★★★语料没踩到某个坑，不等于那个坑不存在。**
    R405：Juliet 的类家族把方法定义在**类外** ⇒ 旧索引的键**恰好**
    是 `Class::method` ⇒ 这一路本来就是通的；
    坏的是**类内定义**那一路，语料里只有 10 个文件有，且全是构造函数。
    ⇒ 语料只作「没有回退」的额外证据；**缺口由自写用例承担**。
- **★★★★「类自己定义的」和「类继承来的」是两个东西，查表要分清。**
    R406：成员调用到达的是「接收者的类**拥有**的定义」，而接收者
    **继承**来的方法住在**父类**里 ⇒ 查接收者自己那个类**查不到**
    ⇒ 调用点落回**按名字**的摘要 ⇒ **另一个类**的缺陷被算到这一个头上。
    ⇒ 查找要**沿类继承向上走**，停在**第一个**定义了该方法的类上
    （那才是虚分派跑的那一份）。
- **★★★「查不到」的最坏后果不是漏报，是**别人的缺陷被算到你头上**。**
    R406：查找返回空时的兜底是「按名字的摘要」，而那张表里留的是
    **另一个类**的定义 ⇒ 一条**误报**。
    ⇒ 一个查找返回空时，要能说出它的兜底答案**是谁的**。
- **★★★向上走要停在第一个命中上 —— 护栏格要钉「边界」，不只是钉「能走到」。**
    R406：接收者的类**自己**定义了方法时，查找必须停在它那里；
    再往上走会走到基类那份（**会检查**的），停错地方就**漏报**了。
- **★★★调用点要给的上下文（这里是继承表）必须**可选**。**
    R406：`MemberDispatch.definitionsOf` 的继承表参数是**可空**的 ——
    没有继承表时，继承来的方法**照旧找不到**，调用点保留它原来的答案
    （**不猜**）。
- **★★★★一个文件的叶子名不足以命名一个定义。**
    R407 实测：store 的 id 只由「文件 + 叶子名」构成 ⇒ 同一 TU 里两个类的
    同名方法**撞成一条 id** ⇒ 后注册者把前一个顶掉 ⇒ 那个定义里的缺陷
    **从未被报告**（探针 `FINDINGS: 0`）。
    ⇒ id 必须带上定义**所属的类**；而「所属的类」有**两种形状**（类内定义在
    `enclosingClass()`、类外定义在 `qualifiedName()`）⇒ 读
    `TacFunction.classQualifiedName()`（一个读取器，两种形状同一个拼法）。
- **★★★区分符加在哪里，是设计决定，不是实现细节。**
    R407：符号必须留**叶子名**（调用点按叶子名匹配、调用图按名字建索引、
    检查器按名字建摘要表）⇒ 类只能进**命名空间** ⇒ 命名空间的形状变了 ⇒
    **每个解析命名空间的读取器都要跟着改**：`StorageScopes.fileOf` 原样截断
    `file:` 之后的全部 ⇒ 类被当成文件名的一部分 ⇒ 文件作用域的键错位。
- **★★★区分符只在需要的地方加。**
    R407：命名空间带上类**只在文件里有同名定义时**⇒ 其余定义的 id
    **逐字节不变** ⇒ 既有测试里写死的形状、语料里的形状都不动 ⇒ 回归面最小。
    代价：id 不再是「定义」的纯函数，而是「定义 + 同文件里同名者」的函数 ——
    这个取舍要在轮次文档里写明。
- **★★★★重算 id 的一侧，必须拿得到重算所需的事实。**
    R407：磁盘版 store 的 `function(id)` 用 `entry.sourceFile()` 重算 id，
    而**从磁盘读回来的 entry 记的是它自己那个 `.tacb` 文件名** ⇒ 重算出的 id
    与查的 id 对不上 ⇒ 连**自由函数**都查不到 ⇒ 改为从**索引行**取文件
    （行里存的就是注册时用的 id）。
- **★★★键的形状变了，值里的旧事实就过期了。**
    R407：磁盘版 store 的 `catalog()` 用 entry 的文件重算 id ⇒ 目录里的 id
    指向一个**不存在的文件** ⇒ 目录的 id 与索引的 id 对不上 ⇒ 改为**从索引行**
    建目录（行本来就是「id → TU」的映射）。
- **★★★既有测试写死了内部形状时，先分「形状过时」还是「行为回归」。**
    R407：`R261ChaDispatchTest` 写死了 `file:base.cpp::method` ⇒ id 的形状一
    变，这些断言就红 ⇒ 而**类内定义**与**类外定义**两种形状都要覆盖 ⇒ 只用
    `enclosingClass()` 会漏掉**类外**那一路（Juliet 语料正是这一路）。
- **★★★新加的测试只能用 HEAD 已有的 API ⇒ 断言要钉「行为」而不是「形状」。**
    R407 的钉子写成「注册两个同名方法 ⇒ store 里有两条 id，且两条都能取回」，
    取回后用**限定名集合**断言（两个限定名都在）⇒ 与 id 的具体拼法无关 ⇒
    旧侧必然红（只有一条 id）、新侧绿。
- **★★★「同一个事实」的读取器只能有一个，两侧都要问它。**
    R407：id 的规则收进 `FunctionIds`（一个读取器），内存版与磁盘版都问它
    ⇒ 两边的 id 形状必然一致 ⇒ 不会出现「内存里分得开、磁盘上分不开」。
- **★★★一个事实如果在被调方**不可知**，它就不属于被调方。**
    R408：函数指针**形参**的目标只有**调用方**知道（被调方手里只有一个指针）
    ⇒「我交出去的指针会被解引用」这句话**不能**是被调方对自身的陈述 ⇒
    它是**调用方对这一次调用**的陈述 ⇒ 事实归**调用点**，结论归**调用方**。
    ★ 硬塞进被调方的摘要 ⇒ 链在**第一跳**就断，而且断得**静默**：
    解析器给出「被调操作符自己的名字」（`"fp"`），没有函数叫这个名字 ⇒
    摘要查不到 ⇒ 整条链无声消失。
- **★★★「是不是函数指针」要看**类型**，不能只看「有没有调用过」。**
    R408：中间层只**转交**指针、不调用它 ⇒「本函数调用过这个形参」不成立
    ⇒ 靠「调用过」认不出它是函数指针 ⇒ **链式传递整条断掉**。
    形参的 `TacType`（`Pointer(Function(...))`）才是判据 ⇒
    `FunctionPointerForwarding.isFunctionPointer`。
- **★★★调用点绑定 ⇒ 域敏感是**分出来**的，不是额外做出来的。**
    R408：同一个 helper 被两个调用方绑到**不同的目标** ⇒ 两个不同的结论，
    不需要额外的上下文机制。★ 绑定一旦放到被调方，域敏感就没了
    （被调方的摘要与调用方无关 ⇒ 两边只能取同一个答案）。
- **★★探针要先分清「已覆盖」与「缺口」，再动手。**
    R408：同轮三个探针里，两个**早就覆盖**（`FINDINGS: 1`：局部函数指针、
    空接收者成员调用），只有「函数指针作为形参」是 `0` ⇒
    不修那两个，否则会把**已知正确的行为**改坏。
- **★★链要覆盖整条路，而「中间层」不算断链的理由。**
    R408：目标在被调方不可知 ⇒ 沿链**向下**走（目标在顶端，形参往下传），
    每一步的映射都要能**回溯**到调用方的实参位置 ⇒
    `funcPtrNullUnsafeParams` 带**深度上限**与**环检测**。
- **★★★事实横跨调用的两边时，两边都不能独断——在调用点把两半合起来判。**
    R409：「被调方解引用了**回调结果**」＋「调用方绑的目标**会返回空**」＝一个缺陷。
    前者只有被调方能说（它看得见自己解引用了什么），后者只有调用方能说（目标只有它知道）
    ⇒ 谁单独说都判不了。
    ★ 这类缺口**不是**「某个摘要缺了一项」⇒ **补摘要项补不上**，
    必须回到**边界上**把两半合起来 ⇒ `FunctionPointerForwarding.dereferencesResultOf`
    （被调方那半）＋ `NullPtrDereferenceChecker.funcPtrNullResultTargets`（调用点合判）。
- **★★★守卫是「无害」的一部分，不是「防御」的一部分。**
    R409：被调方 `if (p != 0)` 再解引用 ⇒ 空结果**无害** ⇒ **不报**。
    只看「有没有解引用」会把**正确程序**报成缺陷 ⇒ **误报比漏报更糟**。
    ★ 守卫可以落在**拷贝链的任何一个变量**上 ⇒ 判定要看**值**（`isDereferenced`
    跟拷贝链、`guarded` 看整条链），不是看**某一个名字**。
- **★★跨轮次的形状要留**控制格**：旧形状两侧都绿，改坏时变红。**
    R409 加了一格「指针是**调用方自己的局部**」（R401 已覆盖）⇒ 报告半边**两侧都是 1**。
    它**不区分新旧**（所以 A/B 里是 SAME），但**改坏旧形状时会变红** ⇒
    它的价值在**下一轮**。
- **★★一个形状的读取器扩展后，要检查旧判据是否仍然成立。**
    R409：`FunctionPointerForwarding.hopsOf` 的过滤从「带着形参」放宽到
    「带着形参**或**通过形参」，多出来的 hop 在 R408 的两条规则下**都不产生新的判定**
    ⇒ 旧行为不变；★ 但这是**要验的**，不是**可以推的** ⇒ 靠矩阵 A/B 与语料普查证明。
- **★★★「结果到达了会读它的地方」这件事，本身也可以跨函数。**
    R410：被调方**不读**回调结果，它把结果**交给另一个函数**去读 ⇒
    「结果会到达一次解引用」这句话**不是**被调方对自身的陈述（它自己没有那次解引用）
    ⇒ 结论仍归**调用方**（它选了目标），但「到达」这件事要**沿链走**。
    ★ 与 R409 同一个坑的**第二层**：R409 是「事实横跨调用的两边」，
    R410 是「**半句事实本身**也横跨了一个函数」。
- **★★★链上的每一跳都要带**地方**，否则一跳就断。**
    R410：结果外传给 `g` 时，「地方」是 **`g` 的第 i 个形参** ⇒ 那个形参就是
    「结果到达的地方」。丢了 i 就说不清下游是谁在读 ⇒ 链停在第一跳。
    ★ 与 R317「释放点带地方」是同一条纪律的两次应用：
    **跨函数的判定必须带位置，不能只带名字。**
- **★★守卫在链上也要认：被调方在**外传之前**检查了结果 ⇒ 外传的值非空。**
    R410：下游的解引用是安全的 ⇒ **不报**。★ 守卫可以落在**拷贝链的任何一个变量**上
    ⇒ 判定看**值**，不是看**某一个名字**（与 R409 同一把尺子）。
- **★★★摘要是**自身**的，链是**读器**的 —— 两个形状不要混。**
    R410：`calleeNullUnsafeParams` 只读函数**自身**的指令 ⇒「形参传给另一个函数、
    那个函数再解引用它」这条链**不在**那个摘要里。
    ★ 但这条形状**已被覆盖**：引擎是**上下文敏感**的，被调方的函数体在调用方的上下文里
    分析 ⇒ 空值顺着参数流到下游的解引用（实测：形参外传的形状两侧都 `FINDINGS: 1`）。
    ⇒ 欠账是：**分析到不了的地方**（被调方没有函数体、间接调用）仍然漏，
    摘要自己说不出来 ⇒ 别把「摘要没说」当成「没有」。
- **★★★跨函数的判定要缓存：答案只取决于**函数体**与**程序**。**
    R410：这条链在**每个**绑定函数指针的调用点都被问一次，每次要读一遍函数体
    ⇒ 每调用点 × 函数体大小。函数体与程序在一次分析里都不变 ⇒
    按（定义，形参序号）缓存，**走一遍**而不是每调用点走一遍
    （`NullPtrDereferenceChecker.funcPtrResultReaches`）。
    ★ R409 的 `dereferencesResultOf` 也是每调用点重走一遍 ⇒ 同一个坑。
    ★ 缓存**不改判定**：加缓存前后矩阵读数与套件读数**逐条相同** ⇒ 这一点是**验过的**。
- **★★★事实可以**三半分在两边**，但每一半都要是**能说**的。**
    R411：被调方说「我的返回值**就是**通过形参 k 那次调用的结果」、调用方说「我绑的
    目标会返回空」、调用方说「我读了它」⇒ 三半都**能说**，只是**分属两边**
    ⇒ 在**调用点**合起来 ⇒ 报在**调用方**。
    ★ 与 R409/R410 对照：那两轮的半句落在**被调方读不到的地方**（结果外传给谁、结果
    会不会被读），R411 的半句落在**被调方能说、调用方不知道**的地方
    ⇒ 两种缺口都要在**边界上**解决，但**读法不同**。
- **★★★按名字缓存的答案，不能装**依赖调用点绑定**的事实。**
    R411：`nullReturnCache` 的键是**被调方的名字**（「这个被调方会不会返回空」），
    而「我绑的目标会不会返回空」**依赖这一次调用的绑定** ⇒ 同一个被调方在另一个调用点
    绑到别的目标 ⇒ 答案**反过来** ⇒ **不能**进那个缓存。
    ★ **缓存的键必须与事实的依赖一致** ⇒ 键错了就是**静默的错误答案**。
- **★★纯负例不占矩阵格。**
    R411：「被调方返回的是别的东西」那一格两个半边都是 0 ⇒ 它**没有报告半边**
    ⇒ 不该占一格（矩阵的安静半边必须是报告半边的**同形状孪生**）⇒ 由**单测与探针**钉住。
    ★ 写矩阵格时先问：「这一格的报告半边是几？」答不上来 ⇒ 它**不是**矩阵格。
- **★★矩阵 A/B 会当场抓出「格声明错了」。**
    R411 第一版的「other」格声明报告半边＝1，实际两侧都是 0 ⇒ 它**不在** CHANGED 列表里
    ⇒ 一眼看出这一格是纯负例 ⇒ 换成正例（「结果经一个拷贝再 return」），CHANGED 变成 3。
- **★★★缺口可能在**前端**，不在分析侧 —— 先证明引擎读到的事实是不是**存在**。**
    R412：分析侧**已经**支持跨函数查找全局函数指针（`NullPtrDereferenceChecker.
    scanFuncPtrAssignments` 按**作用域键**存 ⇒ 跨函数、跨 TU 都能读到），
    缺的只是**前端把那条声明登记为全局** ⇒ **分析侧零改动**。
    ★ 动手写分析逻辑之前，先用探针打印 `TacProgram.globals()` 与
    `GlobalVarScopes.keyOfInFile(name, file)`：**键为 null** ⇒ 事实压根没进 IR
    ⇒ 修**前端**，不要在分析侧猜。
- **★★★声明器的名字可能在**嵌套声明器**上 —— 读名字用**链式读取器**，别新写一个。**
    R412：`int *(*fp)(void)` 的声明器，外层节点的 `getName()` 是**空的**，名字在**嵌套**
    声明器上 ⇒ 老读取器看见「?」⇒ 声明被**丢弃**。
    `DeclaratorTranslator.declaratorName(dtor)`（R276 立的）走**整条链**才拿得到。
    ★ 已经有链式读取器就别再写第二个（一个形状一个读取器）。
- **★★形状判据要与**类型读取器**用同一条。**
    R412：`declaresFunctionPointer` 的判据（外层是函数声明器 ＋ 链里有指针操作符）
    与 `DeclaratorTranslator.wrapType` 读成**函数指针类型**的那条**完全一样**
    ⇒ 「我恢复的形状」与「我推导的类型」永远一致，不会出现「按 A 恢复、按 B 定型」。
- **★★文件作用域的东西，**声明**是它唯一的存在证明；块作用域不是。**
    R412：块作用域的函数指针，**用它的赋值**已经把名字引进来了 ⇒ 补声明没有收益，
    反而会给所有这类局部**重新编号 SSA 版本**（老侧 SSA ⇒ 新侧 SSA 不一致）
    ⇒ 只在**文件作用域**恢复。
    ★ 问一句：「这个对象**除了声明**还有什么能证明它存在？」答不出 ⇒ 别动它。
- **★★前端的修复会让 **IR 版本**变 —— 升版，并写明变了什么。**
    R412：`IR_VERSION` r370 → r412（新形状进了**全局表** ⇒ 降法变了 ⇒ 缓存键要变）。
    ★ 升版作废的是**落盘的 TAC artifact**；走**源文件**解析的跑批**不受影响**
    （那一层的缓存按**源文件**）⇒ R415 升版 r413→r415 后，普查的**速度与上一轮
    一样** ⇒ 别把跑批变慢算到升版头上（那是机器负载）。
    ★ 判定**不变** ⇒ 升版不是「可以跳过测量」的理由。
- **★★两侧都红 ⇒ 是**测试**抄错了，不是引擎回退。**
    R412：跨文件的**单测**漏了目标函数的**定义** ⇒ 旧侧红、**新侧也红** ⇒ 而同一形状的
    **矩阵格**（**有**那个定义）是绿的 ⇒ 结论：**单测**自己写错了。
    ★ 判据是**新侧 0 红**；旧侧红是**期望**，两侧都红是**抄错** ⇒ 矩阵格与单测是
    **两份抄写**，其中一份写错了只有跑新侧才看得出来。
- **★★★一个形状一个读取器 —— 私有的绑定表要提升成**共享读取器**。**
    R413：函数指针的目标绑定表（变量 → 被指向的函数名）原本是
    `NullPtrDereferenceChecker` 的**私有**实现 ⇒ 污点侧**看不到**它 ⇒ 经函数指针的
    调用**不被认成 sink**。
    修法＝把它提升为 `analyze/pointer/FunctionPointerTargets`（`ProgramTables` 的惰性
    accessor）⇒ **空指针侧委托**、**污点侧问它** ⇒ 两侧用同一套词汇。
    ★ 一侧能看见、另一侧看不见的**形状** ⇒ 先问「这个读取器是不是私有的」。
- **★★★前端把事实**丢了**，要**补一条 IR 事实**，别在分析侧猜。**
    R413：`extern int system(...)` 被前端记成一个**全局变量**（`type=int`）⇒
    「**这个名字是个函数**」这条事实 IR 里**没有** ⇒ 分析侧重建不出来。
    修法＝`TacProgram.declaredFunctions()`（**函数声明没有存储，它不是对象** ⇒
    放进全局表是**借位** ⇒ 另设一张表）。
    ★ 借位会污染那张表的语义（它是「有存储的对象」表）⇒ 要问「这个事实有存储吗？」
- **★★★「这个名字是不是函数」要有**可判定的依据**，不能靠「长得像」。**
    R413：绑定值是**变量**时，判据＝「程序**定义**的函数 ∪ 程序**声明**过的函数」
    ⇒ 库函数（`system`）经 `declaredFunctions()` 被认出；非函数变量**不会**被误认。
    ★ 「可能是什么」不能当判据 ⇒ 宁可沉默，也不要把一个变量认成函数。
- **★★★同一处判定只能有**一个主人**。**
    R413：sink 名的解析（直连名 vs 经函数指针的目标名）有两个消费者 ——
    **直连 sink 路径**与 **R5 暴露摘要守卫** ⇒ 两边各写一份就会**同一调用被报两次**。
    修法＝一个入口 `TaintChecker.sinkNameOf(...)`，两边都问它。
    ★ 改一个判定前先数「谁在读它」⇒ 超过一个消费者就抽成**单一入口**。
- **★★★新加的测试只能用 **HEAD 已有的 API** —— 钉**新 API** 的测试只能编进新侧。**
    R413：`R413DeclaredFunctionTest` 钉的是 `TacProgram.declaredFunctions()`（**新 API**）
    ⇒ 旧侧**连编译都过不了** ⇒ 它**不能**进旧侧的测试树 ⇒ 鉴别力（区分新旧）由
    **分析侧**测试承担（只用 HEAD 的 API ⇒ 旧侧红、新侧绿）。
    ★ 「两侧都红」和「旧侧编不过」是两回事 ⇒ 后者不是失败，是**设计**。
- **★★★声明本身就是事实 —— 前端把它记成了变量，事实就丢了。**
    R413：`extern int system(...)` 这类**函数声明**在前端走的是「变量」路径
    ⇒ 它进 `globals()`，类型是 `int`，`linkage=EXTERNAL` ⇒ 于是「函数」这个词
    在 IR 里**不存在**。
    ★ 修好一个缺陷会露出一个旧缺陷 ⇒ 数出来，不要藏（这一条是 R413 的第二层根因）。
- **★★★同一个形状可能有**两个机制** —— 先分清「**谁丢了它**」，再动手。**
    R414：`&func` 这个写法有两副面孔。**typedef 写法**
    （`cmd_fn fn = &system;`）的**声明在 IR 里** —— TAC 是 `fn_0 = &system`，
    丢它的是**分析侧**（共享读取器不认地址常量）；**直接声明器写法**
    （`int (*fp)(const char *) = &system;`）的**声明被前端丢掉**，丢它的是**前端**。
    ★ R413 的留账把它们写成**一笔** ⇒ 下一轮差点修错地方。
    ⇒ 写留账时问一句：「**丢它的是哪一层？**」
- **★★★在 TAC 里，一个对象的地址是「常量里的一个**值**」** —— 读它要问
    `TacAddresses`，不要 `instanceof`。**
    R414：共享读取器只认「字符串常量」与「是函数的变量」，于是**地址常量**
    掉进了缝里（`TacOperand` 只有 `TacVar` 和 `TacConst` 两种 ⇒ 地址只能
    是常量里的一个载荷）。★ 已经有 `TacAddresses` 这个**唯一**的地址读取器
    就**问它**，别新写 `instanceof AddressOf`。
- **★★★判据不能放宽成「凡地址都算」。**
    R414：`&data` 是**取变量的地址**，不是函数引用 ⇒ 新形状仍要过
    「这个名字**是不是函数**」那一关（**与另外两种形状同一条**）
    ⇒ 变量地址**不会**被误认成函数，安静孪生两侧都不报。
- **★★★分析侧的改动**不用升 IR 版本** —— 两侧读同一份 IR，缓存照旧。**
    R414：只改了读取器 ⇒ 普查的新侧**缓存是热的** ⇒ 比升版那几轮快得多。
    ★ 但仍要**逐家族核对字节**，不能因为「缓存是热的」就假定没有位移。
- **★★★「同一个形状」可能**分属不同机制** —— 写留账时问「**丢它的是哪一层**」。**
    R415：R414 的留账把「`&system` 那个形状」写成**一笔**，其实**声明还在**的是
    typedef 写法（丢在**分析侧**），**声明没了**的是直接声明器写法（丢在**前端**）
    ⇒ 差一个机制，差一个地方修。★ 同一句源码**换个写法**就换一个机制
    ⇒ 形状要按**写法**分。
- **★★★判据不该因为「多了一种写法」而放宽成「什么都能认」。**
    R415：判据仍是「初值是一个**名字**」⇒ 只是**先剥掉取地址的 `&`**。
    ★ 放宽判据（什么初值都收）会把**别的东西**也认成绑定。
- **★★★前端丢的东西要在**前端**修 —— 而且要先问「分析侧是不是已经会读了」。**
    R415：剥掉 `&` 之后产出的是**字符串常量** ⇒ 共享读取器（R413 立的）**已经认得**
    ⇒ **分析侧零改动**。
    ★ 「分析侧零改动」是**结论**，不是前提 ⇒ 先看共享读取器认哪几种形状。
- **★★★前端改动 ⇒ **IR 版本要升** ⇒ 作废的是**落盘的 TAC artifact**。**
    R415：`IR_VERSION` r413 → r415 ⇒ 声明的存废变了 ⇒ 缓存键要变。
    ★ 走**源文件**解析的**跑批不受影响**（那一层的缓存按**源文件**）⇒ 本轮普查的
    速度与上一轮**一样**（CWE-400 新侧 3m32s → 3m45s）⇒ 「升版 ⇒ 跑批慢一倍」
    是**错的**。
    ★ 两侧的**口径**仍要核（`check_caliber.py`）：旧侧必须逐字节复现上一轮的新侧。
- **★★★矩阵格与单元测试**各钉各自的东西** —— 纯负例归单测。**
    R415：文件作用域的同一种声明**仍是沉默**（前端不发 Assign，初值 deferred）
    ⇒ 报告半边是 0 ⇒ 它**不是矩阵格**（矩阵格要钉「新能力生效」）
    ⇒ 由**单测**钉住这个沉默，并在测试里写明「**故意留着**」。
- **★★★要判断一个事实**在不在** IR 里，写一个**打印那张表**的探针，别靠推理。**
    R416：文件作用域的函数指针有**两种写法**，靠推理分不出它们丢在哪一层；
    探针 `GlobalsDump` 打印 IR 的**全局表**才看得出：一个 `init=&system`、
    一个 `init=null` ⇒ 一个缺**分析侧**、一个缺**前端** ⇒ **两笔**。
    ★ 读**指令**的引擎**看不见全局表**里的事实 ⇒「IR 里有」≠「引擎看见了」。
- **★★★同一个形状**要按**写法**分** —— 同一句源码换个写法就换一个机制。**
    R416：文件作用域的函数指针，typedef 形式与直接声明器形式**分属两层**
    ⇒ 本轮只修分析侧那一半（IR 版本不动），另一半留到下一轮（前端 ⇒ 升版本）。
    ★ 两半**分开数**：一轮只动一层，口径才清楚。
- **★★★读**全局的初值**时，判据要按**那个位置**能有的形状**收紧。**
    R416：全局的初值可以是**字面量**、**地址**（R320）、**字符串字面量的文本**（R321）
    ⇒ 读取器分不清「字面量的文本」和「函数的名字」⇒ 只认**地址**形状。
    ★ 若照抄局部那一支的**字符串常量**形状 ⇒ `char *g = "system";` 会成为绑定
    ⇒ **假绑定**。
    ★ 同一个读取器（`addressTargetNameOf`）也是 R414 为**地址常量**立的那个
    ⇒ **一个形状一个读取器**。
- **★★★判据**不放宽**：那个名字**必须是一个函数**
    ⇒ `&notAFunction` 不是绑定；`&data`（变量的地址）也不是。
- **★★★前端记初值时，形状要与**同一种声明的另一种写法**一致。**
    R417：直接声明器形式记**地址常量**（与 typedef 形式同一个形状）
    ⇒ 一个读取器读两种写法。
    ★ 记**字符串常量**（局部那一支用的形状）⇒ 与 R321 的**字符串字面量**混在一起
    ⇒ 假绑定。
- **★★★「拷贝」和「取地址」不是一回事。**
    R417：`int (*fp)(...) = other;` 交出的是**别的指针持有的值**，
    不是那个变量的地址 ⇒ **不记初值**。
    ★ 记成 `&other` 会在 IR 里放一个**假事实** ⇒ 分析侧「问这个名字是不是函数」
    只能挡住**假发现**，挡不住**假事实**。
- **★★★「文件作用域名字表」里混着**函数的声明** —— 问「是不是变量」时要排掉。**
    R417：第一版判据是「是不是本 TU 的文件作用域变量」⇒ 结果**函数声明**
    （`extern int system(...)`）也被当成了变量 ⇒ 指针**仍然没有绑定**。
    ★ 函数声明**没有存储**，前端却把它记进全局表**像变量一样**（R413）
    ⇒ 那张表里也有它 ⇒ 判据必须是「是变量**且不是**已声明的函数」
    （R413 的 `declaredFunctions` 正是为此立的）；函数的**定义**根本不在那张表里。
- **★★★第一版修法**自己招来的 bug，探针抓得到** —— 改前端后**先跑探针**看 IR 的表。**
    R417：改完前端，第一次探针显示「一个形状有了初值、另一个没有」
    ⇒ 判据把**函数声明**当成了变量 ⇒ **看 IR 的全局表**才看得出来
    （只跑发现数看不出是哪一个形状没成）。
- **★★★「拷贝」是第四种形状：指针可以持有另一个指针的值。**
    R418：读取器知道三种绑定的形状（字符串常量、函数的地址、名字是函数的变量），
    缺第四种 ⇒ 记成**边**（拷贝的来源），查找时**跟着边走**
    ⇒ 拷贝能到达的函数就是来源能到达的。
    ★ 记成「绑定」是**错的**：绑定的值是**某个函数**，拷贝的值是**另一个指针的值**。
    ★ 环（`p = q; q = p;`）由**已访问的名字**挡住。
- **★★★拷贝的链要跟到头（解到不动点），不能只跟一跳。**
    R418：第一版的**文件作用域**那一支只跟一跳
    ⇒ `g_a = g_b; g_b = &system;` 到不了 sink ⇒ 是**探针**抓出来的
    ⇒ 那一支改成递归。
    ★ 「局部链是递归的、文件作用域链不是」这种**两支不一致**，
    只有把链的形状**摆进探针**才看得见。
- **★★★一条边的键要说清是哪个对象。**
    R418：**局部**拷贝按**持有它的函数**入表（局部属于那个函数）；
    **文件作用域**拷贝按**作用域键**入表（全局是**一个程序级对象**，
    赋值它的那句可能在**别的函数**里）。
    ★ 键错了 ⇒ 拷贝的来源解析到**别的对象**上 ⇒ 静默或误报。
- **★★★同一个 C 构造，前端可能有两种下法 —— 分析侧要按名字读，不要按形状读。**
    R418：拷贝在 typedef 形式下是**变量**（`b_0 = a_0`），
    在**直接声明器**形式下（来源是**文件作用域**时）是**字符串常量**（`b_0 = "g"`）
    ⇒ 前端写不下变量 ⇒ 把**名字**写成了常量。
    ★ 读取器**分不出**「这个字符串是函数的名字」和「这个字符串是变量的名字」
    ⇒ 那是**前端**的欠账 ⇒ **不要在分析侧猜**。
- **★★★两个读取器对同一个形状说法不同，就是漂移 —— 要写下来。**
    R418：旧的 Assign 链遍历（`CalleeTargets.resolveCalleeNames`，内存侧用的那条）
    **会**跟链，但只认**字符串常量**；共享读取器认三种形状 **+ 拷贝**
    ⇒ 两者的知识集合不同 ⇒ 漂移 ⇒ 留账（让内存侧也用共享读取器）。
- **★★★矩阵格要挑「**前端看得见变量**」的那条路。**
    R418：直接声明器形式的拷贝，来源是**文件作用域**时前端写下的是**名字**
    ⇒ 那条路在 R419（前端）修好之前**不能**当矩阵格
    ⇒ 本轮的格写在 typedef 形式 / 函数内赋值上 ⇒ 报告半边真的 0→1。
- **★★★前端写不下变量时，兜底会把「名字」写成字符串常量 —— 那个常量背了两句话。**
    R419：同一个字符串常量既是「**函数**的名字」（⇒ 绑定），又是「**变量**的名字」（⇒ 拷贝）
    ⇒ 读取器**分不出** ⇒ 拷贝那条路到不了 sink。
    ★ 修法在**前端**（把文件作用域变量解析成变量），**不要**在分析侧猜。
- **★★★判据要问「这个名字**是什么**」，而不是「我**有没有见过**它」。**
    R419：前端的兜底问的是 `hasVisibleDefinition`（**当前函数里读过的**变量）
    ⇒ 文件作用域的变量看不见 ⇒ 兜底写成名字。
    ★ 前端其实**知道**文件作用域的变量（`TacBuilderContext.isFileScopeVariable`）
    ⇒ 判据本来就该加上这一条。
- **★★★前端的下法变了 ⇒ IR 版本要升；两侧要各带各的前端。**
    R419：拷贝的下法从「名字」变成「变量」⇒ `TacProgram.IR_VERSION` 升版
    ⇒ 旧侧必须是**旧前端**编译出来的引擎，否则旧侧量的是一个**没人跑过的混合体**。
- **★★★一个缺陷有两个机制时，探针要把它们分开，而且一次只修一个。**
    R419：R418 留下的两笔账都在「文件作用域的拷贝」上，但**机制不同**：
    ①拷贝的**下法**（名字 vs 变量）⇒ 前端的兜底；
    ②文件作用域拷贝的**初值**根本没进 IR ⇒ 另一个前端缺口。
    ⇒ 本轮只修 ①，②留到下一轮 ⇒ 两轮的测量互不干扰。
- **★★★探针要在改代码之前先在旧引擎上跑一次。**
   R419：改之前跑 ⇒ 拿到「缺口长什么样」的证据（`b_0 = "g_addr"`）；
   改完再跑 ⇒ 形状变成 `b_0 = g_addr_0`，发现多了一条。
   ★ 只跑新侧 ⇒ 看不出「原来是什么形状」，文档里那条 `b_0 = "..."` 就只能靠猜。
- **★★★文件作用域的「初值」没有指令可放 ⇒ 它只能待在全局自己的记录里。**
   R420：文件作用域的拷贝的初值**根本没进 IR** ⇒ 读取器**看不到那条边**
   ⇒ 拷贝之后的调用到不了 sink。
   ★ 修法：前端把**变量**写进全局的初值槽；读取器读这个形状
   （它和局部拷贝是**同一条边**）。
- **★★★同一个 C 构造，前端的类型映射可能不认得它 —— 判据要问形状，不要问类型。**
   R420：`typedef int (*cmd_fn)(const char *);` 的类型在 IR 里是 **`int*`**
   ⇒ 用**类型**做判据会把要修的形状**整个丢掉**
   ⇒ 第一版**一行都没生效** ⇒ 是探针的 globals dump 看出来的。
   ★ 「零效果的改动要回退」：带着类型判据的那一版直接去掉。
- **★★★拷贝的「边」有两种载体：指令里的赋值，和全局记录里的初值。**
   局部拷贝的边在 `Assign` 指令里；文件作用域拷贝的边在**全局的初值**里
   （因为文件作用域**发不出指令**）⇒ 读取器**两处都要读**，
   而两条边写进**同一张表**（`fileCopies`）⇒ 查找只有一条路。
- **★★★DOM 的访问器要 javap，不要猜。**
   R420：`IASTName` 在这个 CDT 版本里**没有** `getSimpleName()`
   （只有 `toString` 和 `getLastName`）⇒ 编译失败。
   ★ 而且 C++ 命名空间成员的**源名**是**限定名**（`ns::g`）
   —— 那正是全局表和作用域表用的名字。
- **★★★同一个形状被两张表问 ⇒ 一张表读它，两张表问它。**
   R421：「初值是**另一个文件作用域变量**」（拷贝）这个形状，
   空指针侧的**槽事实表**和**空值事实表**都要问
   ⇒ 各自读一遍就是**形状读两遍**⇒ 两遍会漂移。
   ★ 修法：新建一张**程序级的拷贝表**（`GlobalCopies`）做**唯一的读取器**，
   两张表都问它。
- **★★★拷贝继承的是「初值」，不是「现在的值」。**
   R421：文件作用域的初值在**程序开始前**求值
   ⇒ 拷贝持有的是源变量**那一刻**的值
   ⇒ 源变量后来被清空，**拷贝仍然不是空**。
   ★ 所以拷贝继承的是源变量的**初值**；「被赋过空」这件事**不继承**
   （那是源变量后来的状态，不是拷贝的初值）。
- **★★★拷贝的链一次解到底，下游就不需要不动点。**
   R421：拷贝的拷贝的拷贝 ⇒ 指向**最底下**那个变量。
   ★ 链在**读取器**里解一次（长度有上限，超长当作没有答案），
   下游两张表一次就拿到答案 ⇒ 两处各解一遍 = 两个不动点 = 两处漂移。
- **★★★读一个文件作用域的指针，IR 里有两条路。**
   R421：`char *p = g_null;` 降成 **`Assign`**（`p_0 = g_null_0`），
   `char *p = *g_pp;` 降成 **`Load`**（`deref_0 = *(q_0)`）。
   ⇒ 空指针侧的模型只从 `Load` / `ExtractValue` / `ArrayLoad`
   推出「这个值是空的」⇒ **Assign 那一条沉默** ⇒ 那是**另一个机制**。
   ★ 探针要把两条路**分开写**，否则会以为「读全局」只有一种形状。
   ★ R422：那条 `Assign` 由**全局桥**管住了（见下）——模型仍然只管
   `Load` 那三条路，**不要**在模型里再写一条 `Assign` 规则。
- **★★★静态初值必须是常量表达式 ⇒ 文件作用域的拷贝不是标准 C。**
   R421：`static char *g_copy = g_src;` 编译器会报错
   ⇒ 语料里**没有**这个形状 ⇒ 普查两侧**逐桶相同**是**预期**，
   不是「没测到」⇒ 这类轮次的效果由**自写用例**承担。
   ★ 写文档时要把这句话写出来，否则「零位移」会被读成「没效果」。
- **★★★「可能为空」和「处处为空」是两个事实，混用就造误报。**
  R422：槽事实表的合并值回答的是「**可能**为空」
  （初值非空、别处被写成空 ⇒ 合并值是空），
  而 R422 要问的是「**处处**为空」（初值就是空，且没有任何一次写入写进非空的值）。
  ★ 两者都叫「空」⇒ 一次误用就在**正确的程序**上造出**误报**。
  ★ 所以表里给**两个答案**：`valueOf`（可能为空）与 `nullThroughoutGlobals()`（处处为空），
  而且**枚举的说明要跟着改**（`Value.NULL` = 「可能持有空指针」），
  否则两个答案**重名**，读的人会拿错。
- **★★★一个形状已经有一个读取器 ⇒ 扩展它，不要另起一个。**
  R422：检查器里早就有「全局桥」（全局在**别处被写成空** ⇒ 局部拷贝为空）。
  R422 要问的也是「局部拷贝一个文件作用域指针」这个形状
  ⇒ **扩展那一个读取器的判据**，不要在模型里另写一条 `Assign` 规则。
  ★ 另起一条的后果：同一个形状两个判定 ⇒ 报告可能重复也可能互相抵消。
- **★★★全局的初值在 IR 里有两种形状，矩阵里占两格。**
  R422：`static char *g = 0;`（IR 里有初值）与 `static char *g;`
  （IR 里**没有**初值，静态存储期 ⇒ 零初始化 ⇒ 也是空指针）
  ⇒ 两条路，**不要**只测一条就以为覆盖了。
- **★★★探针先在旧引擎上跑，再改代码。**
  R422：先在旧引擎上拿到「哪几条报、哪几条不报」的基线，
  再动代码；每个形状都要有**同形状孪生**（只差槽里**持有什么值**）。
  ★ 没有基线时，「修好了」和「本来就报」分不开。
- **★★非空方向在没有可观测效果时不要实现。**
  R422：全局**从不**为空 ⇒ 它的拷贝不是空指针，
  但保守兜底要求指针**没有定义**，而拷贝**有**定义
  ⇒ 这条事实**观测不到** ⇒ 本轮**不实现**，免得加一条**零效果**的规则。

- **★★★跨过程检查的两半必须能比，而且比的方向要保守。**
  R423：被调方说「我往你的形参里写了**多少字节**」，
  调用方说「我传的缓冲区有**多大**」⇒ 两半都数**字节**才能比。
  ★ 摘要给的数是**最坏情况**（含结尾的 NUL），**不是**精确长度
  ⇒ 调用方的规矩是「**最坏情况装不下**就报」⇒ 与**同函数**的检查一致。
  ★ 摘要给的数**不能大于**它能证明的上界 ⇒ 宁可**少报**，不可**多报**。
  ★ 宽字符的拷贝：摘要数的是**元素个数**，调用方的容量是**字节**
  ⇒ 这个比较**偏保守**（少报，不会多报）⇒ 这一族**只到元素粒度** ⇒ 留账。
- **★★★拷贝的长度有两种：参数的和源的。**
  R423：`memcpy(buf, src, 20)` 的长度是**参数**（调用方一眼看得到）；
  `strcpy(buf, src)` 的长度是**源串的长度**（被调方知道、调用方不知道）。
  ★ 摘要只认参数的那一族 ⇒ 调用方**没有尺子可量** ⇒ 那一族**整个沉默**。
  ★ 修法：摘要**问**既有的字符串上界读取器（`StringBoundTracker`），
  **不要自己另算一套**「字符串多长」。
- **★★★追加不是被调方的事。**
  R423：`strcat` 写多少取决于**目标缓冲区里已经有多少**
  ⇒ 那是**调用方**的事（调用方知道自己的缓冲区放了什么）
  ⇒ 摘要**不算**它 ⇒ 摘要那句话**保持为真**。
  ★ 后果要**写进留账**：那一族**仍然沉默**。
- **★★★框架要问的读取器必须住在框架这一侧。**
  R423：`analyze` 里的摘要要问 `checkers.memory` 里的字符串跟踪器
  ⇒ **框架依赖规则**，违反 R305 的布局纪律
  ⇒ 把跟踪器**搬进 `analyze`**（**纯搬家**，行为一个字没改）。
  ★ 搬家的后果：两个 class 文件**不同路径** ⇒ 旧侧保留**旧位置**的 class、
  新侧**删掉**旧的、编译新的 ⇒ 两边的 class 目录**不一样**。
- **★★★一次搬家要单独记账，别把它算进行为改动。**
  R423：搬家（读取器换包）**不改行为** ⇒ 它在两侧**都该一样**；
  真正改行为的是摘要的**第二个答案**。
  ★ 旧侧因此**不能**只差「行为改动」—— 旧侧要**保留 HEAD 的旧位置的 class**，
  新测试**只能用 HEAD 已有的 API**（否则旧侧**编译不过**，
  而旧侧编译不过 ⇒ 两边跑的就不是同一套测试）。
- **★★★本轮动的是哪一侧，普查就跑哪一侧的家族。**
  R423：改的是**越界侧** ⇒ 桶级普查跑**挂 OOB 检查器**的 5 个家族
  （用 **stride 抽样**，它们一共 16414 个桶）；
  另一侧的 15 个家族**原理上不会动** ⇒ **故意留作口径校验**
  （旧侧必须逐字节复现上一轮的数字），而不是当「证据」报上去。

- **★★★所有调用结果共用同一个基名** ⇒
  按基名建键的表会把**别的调用**的界答给你。
  R424：TAC 给每个调用结果起基名 `call` ⇒ 长度表
  `strlenByName` 里 `strlen` 的结果会查到**别处那次 `memset`** 的界
  ⇒ 旧引擎那条「拷贝的大小是长度」的报告是**撞出来的**，
  撞错时就是**误报**（3 个字节进 50 字节也报）。
  ⇒ **由长度调用定义的值，长度问那次调用**；
  答不出来就是「不知道」，**不许**退回那张表
  （那张表答的是**另一个值**）。
- **★★★一个形状的两个**视图**不是两个判定，
  但两个读取器回答同一句话就是两个判定。**
  R424：「长度调用」这个形状原本有两个读取器
  （R375 的路径条件摘要 + R424 的走链），各读各的规则
  ⇒ **形状**（一次调用测的是哪个字符串）收进
  `analyze/LengthCalls`，**视图**各留各的
  （调用方上下文的绑定 vs 本函数自己的事实）
  ⇒ 两个**数**不同不是矛盾，是**两个问题**。
- **★★★一条分支从来看不见自己的输出 ⇒
  它的规则可能根本没跑过。**
  R424：`OutOfBoundsChecker.upperBoundForSymbolicSize` 的「变量」分支
  **无条件 return** ⇒ 下面那条**乘法分支**是**死代码**
  ⇒ 语料里主流的 `memcpy(dest, data, strlen(data) * sizeof(char))` 整族沉默。
  ★ 这是 R317 的 `definedName` 那一课的**另一个形状**：
  **链少认一种指令** 和 **上面那条分支把它挡死了**，
  都会让一族永远沉默。
- **★★★控制格自己也会是坏的：它的期望必须
  **真的**产生那条发现。**
  R424：控制格写成「20 字节进 50 字节」却**期望一条发现**
  ⇒ 20 < 50 ⇒ **两边都不报** ⇒ 是**模块套件**抓住的
  （不是矩阵 A/B：矩阵 A/B 只比两边的**实际**条数，
  两边都 0 就一样）。
  ⇒ 控制格要在**旧侧**也绿，才算数。

- **★★★两张表（窄/宽）只有一张被填** ⇒ 那一族永远沉默。
  R424：长度表分窄的和宽的两张，而 `wmemset` 写的个数
  只记进了**窄的**那张 ⇒ **宽的那张根本是空的**
  ⇒ 宽的拷贝大小（`wcsncat(dest, data, wcslen(data))`）不可知。
  ★ 旧引擎能报那一族，是因为**宽的那个长度**被**窄的那张表**
  的碰撞答了（字符串的长度在两个宽度下是**同一个数**，
  而引擎两侧都会问它）。
  ⇒ **表有几张，就要数清楚每一张是谁在填**；
  ⇒ 表里的事实是**计数**（元素数）时，窄宽两边可以共用。

- **★★★一个「好侧和坏侧都被报」的桶，多半是**最坏情况**的报，不是判断出来的。**
  R424：普查里 CWE121 的 `CWE806_wchar_t_alloca_ncat_62` 桶，
  旧侧在 `bad` 和 `goodG2B` 上**各报一条** ⇒ 那条报告**分不出好坏**
  ⇒ 它量的是**那次 `alloca` 的字节数**（400），而目的地是
  **50 个元素** ⇒ **单位不同**（字节 vs 元素）⇒ 那是**撞出来的**。
  本轮把「由调用定义的值，长度问那次调用」钉死
  （**不许**退回按基名建键的表）之后 ⇒ 那两个桶**一起沉默**
  ⇒ **−3 真阳性 / −3 误报**。
  ⇒ **数出来，不藏**；
  ⇒ 下一步的机制：**`alloca` 的字节数要变成缓冲区的元素数**
  （而**元素大小只有 cast 之后才知道**）⇒ **宽侧**才能像**窄侧**那样被量。
  ★ 判据：**一个桶里好侧和坏侧都被报** ⇒ 先问「这条报告分得出它们吗？」

- **★★★fold 的条件只放行一种类型 ⇒ 同一个程序形状
  在窄侧被量、在宽侧沉默。**
  R424：**宽数组**的**容量**从来没进过长度表 —— 那个 fold 的条件
  只放行**窄的**数组类型 ⇒ 宽侧的拷贝大小永远**不可知**
  ⇒ 普查里**宽的那一族**整族沉默，而**窄的**同形状族有发现。
  ⇒ 判据：**同一段程序，宽窄两侧必须给出同一个答案**；
  ⇒ 修法：条件放宽成「窄的**或**宽的」⇒ 两侧行为一致。
  ★ 这条是**普查**拿出来的：族里的**两个子族**用**同一段代码**，
  只是一个是 `char`、一个是 `wchar_t` ⇒ **只量一边**就是**半个盲区**。

- **★★★两个数要比，单位必须一样。**
  R424：拷贝的**大小**是**字节数**，而目标的**界**是**元素数** ⇒ 宽字符的好侧（196 字节对 50 个元素）被当成溢出。
  ★ 比的时候先问**单位**：大小那一侧按**字节**算，界那一侧也用**字节**的容量
  （`boundBytes`，而不是 `bound`）⇒ 两个数才是一个数。
  ★ 活起来的**那条死分支**是本轮把它复活的时候才露出来的 ⇒ **死分支里的单位也要对**。

- **★★★名字不是身份：一个名字下有**几个东西**？**
  R424：**调用结果**共用基名 `call` ⇒ 按基名建键的表会把**别的调用**的界答给你。
  R425：**同一个根因的两面**：
  ① **循环守卫**也按基名 ⇒ **所有调用结果**共用一个身份
  ⇒ 走链把**第二次调用**当成了回头路 ⇒ **提前断掉**
  ⇒ 差一步就到**分配点** ⇒ 「分配点的大小」拿不到 ⇒ 拷贝的大小**不可知**。
  ② **长度表**按基名 ⇒ **两个同名**的局部变量（遮蔽、或两个作用域里的同名变量）
  共用一条界 ⇒ 而**一个集合的界是最紧的那条**
  ⇒ 长的那个被短的量 ⇒ 真的溢出**没报**。
  ⇒ 修法：**变量在一个函数里的身份是「基名 + 版本」**（`name_version`）
  ⇒ 循环守卫记它；长度表加一张**带版本的**孪生表**先问它**，
  **按基名的那张留作兜底**（今天报的今天还报）。
  ★ 判据：**凡是用名字当身份的地方，都要问「这个名字下有几个东西？」**
  答案不止一个 ⇒ 那就不是身份。
  ★ 走链的**循环守卫**尤其容易犯这个错：它记的是**走过的变量**，
  而**走过的变量**恰恰是**不同的调用结果**（基名都是 `call`）。

- **★★★分配交出的是字节，量出来的是元素 —— 换算的时机在 cast。**
  R426：`alloca(100 * sizeof(wchar_t))` 交出**四百字节**，
  而 `wcslen` 数的是**元素** ⇒ 宽缓冲区的长度该是**一百**，不是四百。
  ⇒ **分配没有类型**，**元素大小只有 cast 知道**
  ⇒ 换算发生在 **cast** 那一步（`cast_0 = (wchar*) call_0` 的**目标类型**）。
  ★ 判据：一个数是**字节**还是**元素**，看**谁在读它**：
  拷贝的**大小**是**字节**，而**长度**（宽的）是**元素** ⇒ 两边都要先落到**同一个单位**。
  ★ 这个缺口**只**在宽的那侧 —— 窄缓冲区上**字节数就是字符数**
  ⇒ **同一段程序，宽窄两侧必须给出同一个答案**。
  ★ 换算出来的**元素数**记进**宽表**（和宽 `wmemset` 的计数**同一张**），
  因为它们**问的是同一个问题**：这个缓冲区能装下多少个宽字符。

- **★★★精确的界优先于容量。**
  查表**先问精确的那个键**，**容量是兜底**。
  否则「填充在本函数」的程序会被**容量**盖掉它**精确**的长度
  ⇒ 把**装得下**的程序报出来。
  ★ 判据：一个事实有两种来源（**精确**的与**兜底**的）时，
  **精确的赢**；而且**兜底的那一份**要能指认**它兜的是谁**
  （R425：**带版本**的键，不是基名）。

- **★★★共享读取器住在**分析层**，不是规则层。**
  「一个类型的元素有多大」这个读取器被**规则层**和**分析层**同时要用
  ⇒ 它住在 `analyze`（R305 的布局纪律：**分析层不得依赖规则层**）
  ⇒ **逻辑只有一份**，规则层那边**转发**。
  ★ 判据：一个读取器被**两个层**要用时，它属于**下面**那一层。

- **★★★printf 的 size 实参是「它要写多少」，不是「缓冲区有多大」。**
  R427：`snprintf(dest, n, ...)` 往 `dest` 里**最多**写 `n`
  ⇒ `n` 是**程序自己说的**「我要写这么多」
  ⇒ `n` 比目的地的**容量**还大 ⇒ 这一调用**写出了头**。
  经典形状：`snprintf(dest, strlen(src), "%s", src)`
  —— 大小是**源的长度**，而源比目的地长。
  ★ 判据：一个调用带 size 时，先问**这个 size 是什么**：
  拷贝的 size 是「**写多少**」，`snprintf` 的 size 也是「**写多少**」
  （**不是**「缓冲区有多大」）⇒ 两者的判据**同形**。
  ★ 这一族在语料里**整个**沉默（检查器只看过拷贝族）
  ⇒ 「一个检查器只看过一族」**不等于**「那一族是全部」。

- **★★★一个调用的 size 实参在**哪个位置**、**什么单位**，只在一处回答。**
  R427：拷贝族的 size 在**第三个**实参，printf 族在**第二个**
  ⇒ 两处各答一次就是**两个答案**
  ⇒ 读取器 `analyze/SizeArguments` 一处回答
  「**哪个实参带 size**」+「**size 用什么单位数**」。
  ★ 判据：同一个形状（**一次带 size 的写**）的知识**只写一遍**；
  需要它的人（检查器、`ParameterWriteSizes`）都问**它**。
  ★ `ParameterWriteSizes` 只把**拷贝族**算进去 ——
  printf 写的是「**最多** n」，与「写了 n 字节」**不是同一句话**
  ⇒ 那是**另一个机制**，本轮**留账**。

- **★★★窄 printf 数字节、宽 printf 数元素 ⇒ 容量要按**同一个单位**读。**
  R427：`snprintf` 的 n 是**字节数**，`swprintf` 的 n 是**宽字符数**
  （目的地的**元素数**）⇒ 窄族对**字节容量**比，宽族对**元素数**比。
  ★ 判据：比之前先问**两边是什么单位**；
  把宽的 size 当字节比 ⇒ 会把**装得下**的程序报出来（**误报**，不是漏报）。
  ★ 源名的两个数也要**同一个单位**
  （`size=N bound=M`：窄族是字节对字节，宽族是元素对元素）
  ⇒ 否则反向校验会**丢**掉一条真的发现。

- **★★★长度是**缓冲区的属性**，而缓冲区可以活在**另一个函数**里。**
  R428：读长度的读取器（`analyze/StringBoundTracker`）读的是**一个函数**的函数体
  ⇒ 文件作用域指针后面建立的长度**传不过来**
  ⇒ 拷贝的大小**拿不到任何上界** ⇒ flow 45/68 那 **124** 个桶**整族沉默**。
  ⇒ 修法：**程序级表**（`analyze/pointer/GlobalStringLengths`），
  键＝**作用域键**（`GlobalVarScopes` 的那套）⇒ 外部链接的变量在**整个程序**里
  是**一个对象**，`static` 的是**每个翻译单元**一个
  ⇒ 跨文件的两侧**接得上**（flow 68）。
  ★ 判据：一个事实**只在一个函数里成立**时，它要么是**局部的**，
  要么要一张**程序级**的表 —— 「读取器只读一个函数」是**默认**，
  **不是**「事实只在那个函数里」。
  ★ 这张表**按需**建（**第一个问题**才建）⇒ 不到达文件作用域变量的程序不付钱。

- **★★★界越小越安全 —— 多个写者取**最紧**的那个。**
  R428：一个文件作用域变量可以有**几个写者**，而写者之间**没有顺序关系**
  ⇒ 表取各写者答案里**最紧**的那个。
  ★ 判据：先问**这个界被怎么用** —— 它只被当作**上界**读
  （拷贝大小比它大就报）⇒ **界越小，检查越安静**
  ⇒ 取最紧的**造不出**误报（比的是**更短**的那份内容，
  而那份内容**程序真的可能有**）。
  ★ 写者**说不知道**的**不计入**（它那份内容可能更长）
  ⇒ 界仍然是上界 ⇒ 这张表**只会少报，不会多报**。
  ★ 「哪个写者最后跑」是**调用顺序**的问题，这张表**不回答**
  ⇒ 长写者本该造成的缺陷被**漏掉**（单元用例把这条规则**钉住**）。

- **★★★全局的**身份**由前端盖章，别用名字猜。**
  R428：「这个变量是不是文件作用域的」**不用重建** ——
  `fn.globalRefOf(var)` 是**前端盖的章**（R296），它还排除了
  **遮蔽**全局的局部变量。
  ★ 判据：「这个变量是什么」这类**身份**问题，先找**前端盖的章**
  （IR 里有就问 IR），别在分析层**按名字猜**。
  ★ 写者存进去的值**也**可能是全局 ⇒ 表要**解到不动点**
  （轮数有上限 ⇒ 两个全局互相指向也不会转不停）。

- **★★★一条语句被前端**降级丢掉**时，那一行的信息就**没了** ——
  而且**触发条件**可能很怪。**
  R428：CDT 在**翻译单元里定义过宏**时，把**含宽字符字面量**的语句
  降级成 `CPPASTProblemStatement` ⇒ `wmemset(data, L'A', 99);`
  **整条不在 IR 里** ⇒ 那一行的事实（内容有多长）**没人知道**
  ⇒ 写者只剩**容量**这一条界 ⇒ **好侧被误报**。
  ★ 判据：普查里出现「**同一族**两个变体，一个报一个**不报**」
  ⇒ 先把两个变体的 **TAC** **摊开比对**（`tmp/` 里的 TAC dump 探针），
  再怀疑判定逻辑。
  ★ 定位触发条件要**逐个换**（换宏的名字、换宏的值、换字面量的宽度），
  不要凭直觉猜 —— 本轮就是**换掉宏的内容**才发现与宏**无关**。
  ★ 「引擎没报」与「引擎知道的事实**太松**」是**两件事**：
  前者是缺口，后者是**更紧的事实**没被读（终止符下标就是一条更紧的事实）。

- **★★★前端重建过的源：一个 token 就是一个 token ——
  前缀（`L` / `u` / `U`）属于它后面那个字面量。**
  R429：宏展开器把**宽字符串**前缀 `L"..."` 当成**一个** token（R127 修的），
  **宽字符**前缀 `L'x'` 却**没有** ⇒ 分词器读走标识符 `L`，
  字符字面量 `'\0'` 成了**另一个** token ⇒ **重建时中间插了空格**
  （`wmemset(data, L 'A', 99);`）⇒ 那是**语法错** ⇒ CDT 降级 ⇒
  **整条语句从 IR 里消失** ⇒ 填字符串的那句没了 ⇒ 引擎只剩**容量**。
  ★ 判据：前端**重建**过的源，**任何**「前缀 + 字面量」的组合都要是
  **一个** token —— 字符串、字符、以及 `u8`（`u8` 只用于字符串）。
  ★ 前缀**只**跟着**紧挨着**它的那个引号；`int L = 5;` 里的 `L`
  是**标识符** ⇒ 别把它也吞掉。
- **★★★「引擎不知道」有**三种**，先分清是哪一种。**
  R429：①那条信息**不在 IR 里**（前端缺口：语句被丢了）
  ⇒ 修法在**前端**；②信息**在 IR 里但值不知道**
  （前端把 `L'\0'` 变成了**一个未定义的变量** ⇒ 值是「不知道」）
  ⇒ 分析侧**读不出**长度 ⇒ 只能在前端修；
  ③信息**在 IR 里、值也知道**、只是**没人去读**
  ⇒ 修法在**分析侧**。
  ★ 判据：先**摊开 TAC** 看那条指令**在不在**、它的**值**是什么
  ⇒ 再决定动哪一层。
  ★ R428 的 §3.7 列了两条候选修法，R429 的探针**证实其中一条不成立**
  （终止符的值是未定义的变量）⇒ **先证伪，再动手**。

- **★★★一个**上界**只能**加，**不能**减。**
  R430：拷贝的大小常写成「**长度 + 常量**」（`strlen(src) + 1`
  —— 多出来的那一个字节是**终止符**）。长度是**上界** ⇒
  **加上**一个非负常量**仍然是**上界 ⇒ 可以折。
  ★ 而**减法**不行：长度是 `size_t`，`0 - 1` 是一个**巨大的数**
  ⇒ 折出来的**不是上界** ⇒ 一个**不是上界**的界比**没有界**更坏
  （它会把真的缺陷**藏起来**）⇒ **只折加法**。
  ★ 判据：折出来的数**还是**一个上界吗？不是 ⇒ 不折。
- **★★★探针的**路径**也是**测量的一部分。**
  R430：探针脚本里的快照路径是**上一轮**的（复制脚本时没改全）
  ⇒ 所谓「**新侧**」跑的是**上一轮**的引擎 ⇒ 探针说「没报」，
  而矩阵说「报了」—— 两边**互相矛盾**，而且**矛盾的那一边是错的**。
  ★ 判据：探针跑之前**先打印它用的快照路径**；
  两侧的**类摘要**必须与建快照时**核对过**的那一份**一致**
  （`build_sides.py` 打印的 digest 就是那张对账单）。
  ★ **矩阵**与**探针**对同一形状给出**不同**结论时，
  先查**两边跑的是不是同一个引擎**，再查**形状**。
- **★★★「拷贝」有两个**尺寸**的形状：显式的与隐式的。**
  显式：`memcpy(dest, src, strlen(src) + 1)`（R430 修的这条）；
  隐式：`strcpy(dest, src)` —— **没有**尺寸实参，拷贝写的是
  **长度 + 终止符**（`ParameterWriteSizes` 早就知道这件事，
  检查器的那条路径却**只**用长度）⇒ 两个**形状**、两个**读取器**
  ⇒ **分开数**、**分开修**。
  ★ 判据：语料里 `cpy` 家族与 `memcpy` 家族**同时**沉默
  ⇒ 多半是**两个**缺口，不是一个。
- **★★★回退一个**搬移**之前，先看**目标**里有什么。**
  R430：全仓改包名（`org.fathom` → `io.github.maijunsec.fathom`）要搬
  `src/*/resources` 下的**包路径**（见下一条）。第一次搬错了层级
  （落到 `src/io/...` 而不是 `src/main/resources/io/...`），
  回退时「把误建的空目录删掉」这一步**把已经搬好的资源一起删了** ——
  资源是 **git 跟踪**的文件，删了就只能从 HEAD 捞回来。
  ⇒ 搬错了要**回退**时，先**列**目标目录的内容，
  再决定删什么；`shutil.rmtree` 之前先 `os.listdir`。
  ⇒ 删目录的脚本要写成「**只删空的**」，非空就报告并放过。
- **★★★改包名要搬的**不止**源码目录**：**资源**也是**包路径**的一部分。**
  R430：代码里 `getResource("/io/github/maijunsec/fathom/clang/sample.c")`
  指向新包名，而资源文件还在 `src/test/resources/org/fathom/clang/`
  ⇒ **运行期**失败、**编译期**无感（最阴的一种）。
  ⇒ 判据：改包名时，把 `src/*/resources` 下**跟着包名走的目录**
  一并搬走，并**核对代码里的资源路径字面量**。
- **★★★字面量替换**看不见**拼接**。**
  R430：改名是「把 `org/fathom` 这个字面量换掉」，
  而 `os.path.join(..., 'org', 'fathom', ...)` **不是**字面量
  ⇒ 换不掉 ⇒ 脚本指向**不存在的目录**。
  ★ 而且**跨行**的拼接最容易被漏掉：
  `os.path.join(ROOT, ..., 'java', 'org',\n             'fathom', ...)`
  —— 同行的替换模式匹配不到它。
  ⇒ 扫描要用**正则**（`'org'\s*,\s*'fathom'`，`\s` 会吃掉换行），
  修复也要用**同一个正则**；扫不到的那一处，**单独**查一遍。
- **★★★跨函数的量要**旅行**：事实的**写者**与**读者**不在同一个函数里
  ⇒ 读侧**读不到**。**
  R431：缓冲区的**容量**建立在**写者**里（`char buf[10]`），
  拷贝在**另一个函数**里（`strcpy(data, src)`）
  ⇒ 语料里「把**目的地**交给另一个函数／另一个源文件」的那一族
  （flow 45/52/66/68）**整族沉默**。
  ⇒ 修法＝一张**程序级表**（`checkers/memory/GlobalBufferCapacities`），
  键用**作用域键**（`GlobalVarScopes`，**污点侧同一套**）
  ⇒ 两个分析不会把同一个对象叫成两个名字。
  ★ 判据：一个事实的**写者**与**读者**不同函数 ⇒ 问「这张表能不能旅行」。
- **★★★程序级表要取**最紧**的。**
  容量是**上界**（「这个指针指向的缓冲区**最多**这么大」）
  ⇒ 多个**写者**给出的答案**取最小** ⇒ 保守（可能多报，不会漏报）。
  ★ 而**不知道**（某个写者说不出容量）**不许**让表变哑
  ⇒ 那种写者**不写**表 ⇒ 表里没有这一条，而不是写一个猜测值。
- **★★★新表是**兜底**，不许**覆盖**函数自己知道的。**
  R431：表**只**在 `sizeOfInternal` **全落空**（UNKNOWN）时被问
  ⇒ 只能把「不知道」变成「知道」⇒ **不会**改变任何既有红绿。
  ★ 判据：新能力接进老判定时，要能一句话说出「它在**什么条件下**被问」。
- **★★表里的量与读侧的量要**同单位**。**
  表存**字节**，读侧要**元素数**（`sizeOf` 报的是元素）
  ⇒ 用**元素大小**换算（宽字符按 `wchar_t` 算）
  ⇒ 换不出来（元素大小未知）⇒ **保持未知**，不猜。
- **★★★改名会改坏**跑批 harness**：一整族都「失败」先查 harness。**
  R431：普查的探针源码在 `tmp/` 里（**不在仓库里**），包名改名后**不会**跟着改
  ⇒ 探针**编译不过** ⇒ 每一族的两侧都**失败**（而不是「没动」）
  ⇒ 读起来像「引擎全炸了」。
  ★ 判据：普查输出里**整族**失败 ⇒ 先看 **harness 的编译输出**，别当成引擎回归。
  ★ 修完 harness 要**复跑一个族**，与上一轮的**新侧**逐字节相同
  ⇒ 证明 harness 本身**没动数字**。
- **★★★复制过来的脚本，要核对它读的**是不是本轮的输入**。**
  R434：`tmp/r434/check_eol.py` 是从上一轮复制来的，里面的**文件清单是写死的**
  ⇒ 它检查的是**上一轮**的文件 ⇒ 「全部 LF」这句话**什么也没说**。
  ★ 同一条纪律有两个版本：**路径**写死的（读上一轮的目录）与
  **清单**写死的（读上一轮的文件）⇒ 都要核对。
  ★ 判据：脚本跑完，先看它**打印的文件名**是不是本轮的那些。
- **★★★一个字符串的长度有**两个**事实：值与类型。**
  R433：字面量的**值**是它的**源码文本** —— 宽字面量是整个拼写
  （`"L\"AAAAAAAAAA\""`，13 个字符），窄字面量是带**未解码转义**的正文
  （`"A\nB"`，4 个字符，而字符串只有 3 个）
  ⇒ 从**值**推出的长度是**文本长度**。
  ⇒ **类型**才是真相：字面量的类型就是它的**字符数组**
  （`const wchar[11]` / `const char[4]`），数组长度＝**解码后**的长度 + 终止符。
  ★ 判据：任何从字面量推出长度的**读侧** ⇒ 先问「这个长度是从**值**来的
  还是从**类型**来的」；从**值**来的 ⇒ 多半是**文本**的长度。
  ★ IR 里同一个字面量有**两份互相矛盾**的事实（值说 13，类型说 10）
  ⇒ 前端该把**值**换成**内容**（那是**另一轮**的活）。
- **★★★长度要进**它自己宽度**的表。**
  宽的字符串的长度是**宽字符**的个数 ⇒ 记进**宽表**。
  记进窄表 ⇒ 宽表永远缺它 ⇒ 宽表里只剩**数组的元素数**
  ⇒ 「**宽**的长度界是**数组的元素数**」这条症状。
  ★ 窄路径不会暴露它 ⇒ **只有宽**的路径才会说话。
- **★★★单位要跟着量走：两个量比较之前，先问它们是不是**同一个单位**。**
  R433：两处错配，都在**宽**上（元素 vs 字节）：
  * **声明**那条路（跨函数）：被调方说「我往这个形参写多少」，
    宽拷贝写的是**元素**，而调用方的**容量**是**字节**；
  * **拷贝**那条路（同函数）：源的长度是**元素**，
    而**分配**给的界是**字节**（`ALLOCA` 说「我给你 N **字节**」）。
  ⇒ 10 个宽字符对上 40 字节 ⇒ 永远不报 ⇒ **整族**沉默。
  ★ 窄路径**不会**撞上它（一个 `char` 就是**一个字节**）
  ⇒ 只有**宽**路径暴露它。
  ★ 判据：任何「长度 vs 容量」「声明 vs 容量」的比较 ⇒ 先核对**单位**；
  一个只在一半路径上出现的缺陷 ⇒ **另一半**的路径上也有一个。
- **★★★普查能把一条机制从一条路逼到另一条路。**
  R433：语料上「**宽**的 `cpy 05`（同函数）两侧都沉默」
  ⇒ 那**不是**「声明那条路」的问题 ⇒ 写一个自写用例钉住它（`a1`）
  ⇒ 才发现**拷贝**那条路上有**同一个**错配。
  ★ 只修**一条**路 ⇒ 另一条路的整族仍然沉默 ⇒ 普查是发现它的唯一途径。
- **★★★同一个事实的**两种读法**（常量 vs 符号）要**各自**有读取器。**
  R434：拷贝的尺寸在语料里**不是数字**，而是**字符串的长度**
  （`(strlen(src) + 1) * sizeof(char)`、`strlen(src) + 1`）。
  ⇒ **跟踪器早就会折这个形状**（R430）⇒ 缺口**不在**跟踪器
  ⇒ 在**声明侧**：它只问**常量事实**，而长度**不是**常量
  ⇒ 被调方说「我往这个形参写多少」时**答不上来** ⇒ 调用方**无从比较**
  ⇒ 整族（flow 52 的 memcpy / memmove / ncpy 变体）沉默。
  ★ 判据：一个**沉默**的族 ⇒ 先问「它缺的那个事实，**哪个读取器**已经会答」
  —— 读取器会答、只是**没人问** ⇒ 那是**接线**的缺口，不是**分析**的缺口。
- **★★★声明侧与判定侧必须读**同一个**读取器。**
  R434：尺寸的折叠原本长在**检查器**里（判定侧问「这次写多少」），
  声明侧问「被调方往它的形参写多少」—— **同一个事实的两种问法**。
  ⇒ 折叠提到 `analyze/CopySizes`（**分析层**），两侧都问它
  ⇒ 两个读取器读一个形状＝**两个判定**。
  ★ 判据：新增一个读取器 ⇒ 问「**还有谁在读这个形状**」
  ⇒ 有第二个读取器就**合并**，别新增。
- **★★★长度是**元素**，拷贝尺寸是**字节**：换算只做**一次**。**
  R434：`sizeof(T)` 这个**显式乘子**已经完成了一次「元素→字节」的换算
  ⇒ 再乘一次元素大小就**错了**（宽拷贝会差 4 倍）。
  ⇒ 表达式**带**乘子 ⇒ 用乘子；**不带**乘子
  （`strncpy(dst, src, strlen(src) + 1)`）⇒ 用**源的元素大小**换算。
  ★ 判据：任何「长度→字节」的换算 ⇒ 先问「**这次换算做过没有**」。
- **★★★同一个 sink 家族有**四个**拷贝变体**（cpy / memcpy / memmove / ncpy）。**
  R434：语料的 flow 52 有这四个变体 ⇒ 修好**一个**（cpy）
  ⇒ 另**三个**仍然沉默（尺寸是**长度**，不是数字）
  ⇒ 「这个家族修好了」这句话是**假的**。
  ★ 判据：说「某族修好了」⇒ 普查里**逐个变体**都要动。
- **★★★声明也是**程序级**的事实：转发形参的函数也在写那个形参。**
  R432：被调方关于**自己形参**的声明只读**自己**的函数体
  ⇒ 一个把形参**转发**给 helper 的函数，关于那个形参**一句话都没有**
  ⇒ 指针穿过一个 helper 就没有尺寸可比 ⇒ 整条链沉默
  （语料里 flow 52：把**目的地**交给另一个函数、再交给第三个函数）。
  ⇒ 修法＝**传递**一层：F 把形参 i 交给 G，G 往**其**形参 i 写 W 字节
  ⇒ **F 也往自己的形参 i 写 W 字节**
  （写只是发生在栈的更下面，事实不变）。
  ★ 判据：被调方的声明**停在哪一层**？链条的**每一层**都要有话可说。
- **★★★声明的链要解到**不动点**，合并用 max。**
  声明可以有两跳、三跳、四跳 ⇒ 只做一轮 ⇒ 链的后半段仍然沉默。
  ★ 写的大小是**上界** ⇒ 合并取 **max** ⇒ 值只增不减 ⇒ 轮次会停
  ⇒ `MAX_ROUNDS` 只是保险，**不是**收敛的机制。
- **★★传递的是**声明**，不是**判定** —— 判定仍然**按调用点**。**
  R432：传的是「被调方往**它的**形参写多少」这个**事实**；
  「谁拿**谁的**实参去比」这件事**一个字没动**
  ⇒ 两个调用点、两个缓冲区 ⇒ 两个判定（域敏感）。
  ⇒ 反面写法：把**容量**按调用点取最小/合并 ⇒ 域敏感消失。
  ⇒ 矩阵里要有一格**故意不动**（旧侧 1、新侧 1）来钉这条性质。
## Hard constraints

- **No commercial tool names** (vendor, product, internal format, or
  proprietary switch names) in code, comments, documentation, or commit
  messages. Write "a commercial static analysis tool" instead. Source material
  derived from such a tool's implementation must not be committed.
- **Code comments and commit messages are English.** Chinese prose inside
  markdown documents is fine.
- Reference code as *file path + symbol name*, not as line numbers.

## Push

`git push` can fail with "Failed to connect to github.com port 443" while
`api.github.com` still answers: the resolver hands out addresses from two
foreign ranges for `github.com`, and the ones it returns rotate. Find an
address that answers the port (the neighbours of the one `api.github.com`
resolves to are the same front end) and pin it for the round:
`git -c http.curloptResolve=github.com:443:<addr> push origin main`.
Verify the push the same way, with the pin in `git ls-remote origin
refs/heads/main` - a push that printed no error is not a verification.

## Build

```powershell
# compile + compile the tests (the module targets release 17)
mvn -o -pl fathom-dfa -am -DskipTests test-compile

# run one test class
java -jar D:\cache\mvn_repo\org\junit\platform\junit-platform-console-standalone\1.11.4\junit-platform-console-standalone-1.11.4.jar `
  --class-path="fathom-dfa\target\test-classes;fathom-dfa\target\classes;fathom-tac\target\classes;<deps>" `
  --select-class=io.github.maijunsec.fathom.dfa.analyze.R267FormatPositionAndExposureChainTest --details=summary --disable-ansi-colors
```

Round documents live in `docs/` and carry the measurement tables.
