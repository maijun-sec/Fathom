/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.*;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.cg.ClassHierarchyIndex;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.MemberDispatch;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.CalleeTargets;
import io.github.maijunsec.fathom.dfa.analyze.CommonKinds;
import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.analyze.pointer.FileScopeReleases;
import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;
import io.github.maijunsec.fathom.dfa.analyze.pointer.HeapModel;
import io.github.maijunsec.fathom.dfa.analyze.pointer.MemoryOps;
import io.github.maijunsec.fathom.dfa.analyze.pointer.StorageScopes;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * CWE-415: Double Free.
 *
 * <h3>Strategy (v1)</h3>
 *
 * <ol>
 *   <li>{@link #initFunction}: record the first
 *       {@link TacInstruction.Free} of each variable name into
 *       {@link #firstFreeByFunction}.</li>
 *   <li>{@link #initState}: when a second {@code Free} on the same
 *       variable name is encountered, report a {@code DOUBLE_FREE}
 *       finding.</li>
 *   <li>Reallocation between the two frees clears the "freed" flag
 *       (the C standard says {@code p = malloc(...); free(p); free(p);}
 *       is well-defined only when the second free sees the new
 *       allocation).</li>
 * </ol>
 *
 * <h3>Strategy (v2 R5.B)</h3>
 *
 * <ul>
 *   <li>any callee in the global store that frees one of its
 *       parameters contributes a synthetic first-free for the current
 *       function's view of that parameter. This covers the Juliet
 *       51a/51b cross-TU case — {@code bad()} calls
 *       {@code badSink(p)} (which frees p) and then {@code free(p)}
 *       directly — both across TUs and within the same TU.</li>
 * </ul>
 *
 * <h3>Strategy (v3 R273): one ordered list of free sites</h3>
 *
 * <p>The R5.B summary is keyed by the <em>callee's</em> parameter
 * name and looked up with the <em>caller's</em> variable name, so the
 * two only meet when they happen to share a name; and neither summary
 * knows which free came first.  A double free whose <em>both</em>
 * halves happen inside a callee — {@code release(p); release(p);}
 * where {@code release} frees its parameter — was therefore
 * invisible, and a double free across a call could be reported twice:
 * once by the order-blind summary and once by an order-aware
 * one.</p>
 *
 * <p>R273 replaces both summaries with one list of <em>free sites</em>
 * per variable name, in the order the frees happen:</p>
 *
 * <ul>
 *   <li>a direct free — a {@code Free} instruction or a free-like
 *       call — is a free of its argument;</li>
 *   <li>a call whose callee frees one of its own parameters is a
 *       free of the caller's variable at that argument position.</li>
 * </ul>
 *
 * <p>The call sites are bound the way {@code UseAfterFreeChecker} has
 * bound them since R269: by the argument position, to the caller's own
 * variable.  The callee's parameter name and the caller's variable
 * name are unrelated, and matching them by name was the accident that
 * made the old summary work at all.</p>
 *
 * <h3>False-positive control</h3>
 *
 * <ul>
 *   <li>Reallocation between the two frees suppresses the finding.</li>
 *   <li>Empty / blank variable names (such as {@code free(0)})
 *       are ignored.</li>
 * </ul>
 *
 * <h3>R343 - the implicit copy constructor</h3>
 *
 * <p>When a class declares no copy constructor, the compiler supplies
 * one, and it copies the members one by one.  A member that is a
 * POINTER is copied by value, so the copy and the original own the
 * same block - and the destructor releases it twice.  The Juliet
 * CWE-415 {@code no_copy_const} family is exactly that shape: the bad
 * class has one constructor (the value one) and the good class has a
 * second one that takes the class by reference and copies the
 * CONTENTS.</p>
 *
 * <p>Everything the rule needs is already in the TAC:</p>
 *
 * <ul>
 *   <li>the copy construction is a {@link TacInstruction.Call} whose
 *       callee is the string constant with the class name and whose
 *       single argument is an object of that class;</li>
 *   <li>the class's methods carry the class in
 *       {@link TacFunction#enclosingClass()}, and the destructor is
 *       the one named {@code ~<class>};</li>
 *   <li>the class's type - the one the local object has - carries the
 *       NAMES of its members;</li>
 *   <li>a user-declared copy constructor is a method whose name is
 *       the class name and whose first parameter is the class
 *       itself.</li>
 * </ul>
 *
 * <h3>R344 - the implicit assignment operator</h3>
 *
 * <p>The copy constructor has a twin: when a class declares no
 * assignment operator, the compiler supplies one, and it copies the
 * members one by one.  A member that is a POINTER is copied by value,
 * so after {@code b = a;} the two objects own the same block - and
 * the destructor releases it twice.  The Juliet CWE-415
 * {@code no_assignment_op} family is that shape: the bad class has a
 * copy constructor but no {@code operator=}, and the good class has
 * one that copies the CONTENTS.</p>
 *
 * <p>The assignment itself is a {@link TacInstruction.Assign} of two
 * objects of the same class.  The TAC does not say whether the
 * assignment operator is the compiler's or the user's - the two
 * differ only in whether the class declares one - so the class's own
 * methods are the discriminator, and they are the class's own methods
 * and not the file's.</p>
 */
public final class DoubleFreeChecker extends DfaChecker {

    private final FactKind freedKind = CommonKinds.FREED;
    private final FactKind freeSinkKind = CommonKinds.FREE_SINK;

    /**
     * R343: the functions of the whole program.
     *
     * <p>A class spans the functions of its translation unit, and the
     * question "does this class declare a copy constructor" cannot be
     * answered from one function's body - so the program is kept, and
     * the question is asked over all of it.</p>
     */
    private final List<TacFunction> programFunctions = new ArrayList<>();

    /** R343: the store the program functions came from. */
    private io.github.maijunsec.fathom.dfa.store.GlobalTACStore programStore;

    /**
     * R374: the program's functions by their qualified name, and the
     * classes of the program.
     *
     * <p>A member call names the METHOD, not the class, so the call
     * graph reaches every override that shares the method's name.  The
     * index is what tells the overrides apart: a definition's
     * qualified name carries the class it is defined in.</p>
     */
    private final Map<String, TacFunction> qualifiedIndex =
            new LinkedHashMap<>();

    /** R374: the names the program gives to its classes. */
    private final Set<String> programClassNames =
            new java.util.LinkedHashSet<>();

    /**
     * R406: the class hierarchy of the program.
     *
     * <p>A class that does not define the method INHERITS it, and the
     * definition it inherits is the one the call runs.  The hierarchy
     * says which definition that is.</p>
     */
    private io.github.maijunsec.fathom.dfa.cg.ClassHierarchyIndex classHierarchy =
            io.github.maijunsec.fathom.dfa.cg.ClassHierarchyIndex.ofEdges(java.util.Map.of());

    /** R374: the overrides the member calls reach, by function. */
    private final Map<TacFunction, Map<TacInstruction, TacFunction>>
            memberOverridesMemo = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R273: {@code TacFunction -> { var-name -> the free sites of that
     *  variable, in the order they happen }}.
     *
     * <p>A free site is a direct free of the variable or a call whose
     *  callee frees the caller's variable at that argument position.
     *  The list is ordered, so "was this variable already freed
     *  <em>before</em> this point" is a question the list can
     *  answer.</p>
     *
     * <p>R303: the list is flat and each site names the <em>variable</em>
     *  it releases, not the name of the variable.  The comparison of
     *  two sites is a question about the <em>object</em> the two
     *  variables hold, because two names for one object have to meet
     *  somewhere - and a name is not an object.  Keying the list by
     *  the name meant that {@code free(q)} and {@code free(p)} never
     *  met, however clearly {@code q} was a copy of {@code p}.</p>
     */
    private final Map<TacFunction, List<FreeSite>> freeSitesByFunction =
            new LinkedHashMap<>();

    /**
     * R303: one free site: where the free happens, and the variable
     * whose object it releases.
     *
     * <p>R317: the site carries a <em>place</em> as well - the object
     * the release gives back and the path inside it.  A release of a
     * value that sits inside an object - {@code free(s.field)},
     * {@code free(s[0])} - is named by a temporary the front end read
     * the member into, and the name of that temporary says nothing
     * about the place: two releases of one member can only be
     * recognized as the two releases of one block by the place.</p>
     */
    private record FreeSite(TacInstruction at, TacOperand.TacVar freed,
                            ParamReads.Place place) { }

    /**
     * R317: a release the call site carries.
     *
     * <p>The callee releases a value inside one of its parameters, and
     * the call site says which place of the caller's that is: the
     * caller handed the object over, and the callee released a value
     * inside it.</p>
     *
     * @param freed the caller's variable the release gives back, or
     *              null when the release gives back a value inside it
     * @param place the place the release gives back
     */
    private record BoundRelease(TacOperand.TacVar freed,
                                ParamReads.Place place) { }

    /**
     * R377: the reference parameters a callee writes a released object
     * into, memoised.
     */
    private final Map<TacFunction, Set<Integer>> referenceWritesMemo =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R382: the file-scope objects each callee releases the content of,
     * memoised.
     *
     * <p>The callee's statement about itself, asked once per callee.</p>
     */
    private final Map<TacFunction, List<MemoryOps.GlobalRelease>>
    calleeReleasedGlobals = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R382: the file-scope objects each function put a released value
     * into, memoised.
     *
     * <p>The caller's statement about itself, asked once per function.</p>
     */
    private final Map<TacFunction, List<MemoryOps.ReleasedGlobalStore>>
    callerGlobalStores = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R376: whether a callee releases the value it returns, memoised.
     */
    private final Map<TacFunction, Boolean> releasesReturnedMemo =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R375: the releases a function's call sites carry, memoised.
     *
     * <p>The walk of the chain asks for the same function's releases
     * again and again - once per caller - so the answer is kept.</p>
     */
    private final Map<TacFunction, Map<TacInstruction, List<BoundRelease>>>
            boundReleasesMemo = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R273: {@code TacFunction -> { call instruction -> the caller's
     *  variables that the callee frees at that call }}.
     *
     * <p>The key is the caller's own variable — the one the callee
     *  frees because the caller passed it as the argument of the freed
     *  parameter — and the value carries the call instruction, which is
     *  where the free happens from the caller's point of view.</p>
     *
     * <p>R317: the value is a release and not a variable, because a
     *  callee that frees a value <em>inside</em> its parameter releases
     *  a place of the caller's, and a place is not a variable.</p>
     */
    private final Map<TacFunction, Map<TacInstruction, List<BoundRelease>>>
            calleeFreedArgsByFunction = new LinkedHashMap<>();

    /**
     * R377: {@code TacFunction -> { instruction -> the releases the
     *  call carries in its REFERENCE PARAMETERS }}.
     *
     * <p>A callee that writes a released object into a reference
     * parameter leaves the caller's variable holding a released
     * pointer, so the caller's own release of that variable is the
     * second release of one block.</p>
     */
    private final Map<TacFunction, Map<TacInstruction, List<BoundRelease>>>
            calleeFreedReferenceByFunction = new LinkedHashMap<>();

    /**
     * R376: {@code TacFunction -> { instruction -> the releases the
     *  call's RESULT carries }}.
     *
     * <p>A callee that frees a pointer and returns it hands the caller
     * a pointer that is already released, so the caller's own release
     * of it is the second release of one block.  The release is carried
     * by the instruction that binds the result to the caller's
     * variable - the assignment, when the result is assigned, and the
     * call itself when the result is used directly.</p>
     */
    private final Map<TacFunction, Map<TacInstruction, List<BoundRelease>>>
            calleeFreedResultByFunction = new LinkedHashMap<>();

    /**
     * R273: {@code TacFunction -> { TacInstruction -> its index in the
     *  function's instruction stream }}.  The index is what tells a
     *  free that happened <em>before</em> the current one from a free
     *  that happens after it.
     */
    private final Map<TacFunction, Map<TacInstruction, Integer>>
            insnIdxByFunction = new LinkedHashMap<>();

    // ─── R180b+: per-callee "which params are freed" cache ─────
    // buildInterProcFirstFreesMap was previously O(F × B×I) per
    // initFunction call (it walked every reachable callee's body
    // looking for Free / free-call instructions). For openssl/
    // crypto/ 9411 functions, this would be a major contributor
    // to the DFA start cost.
    //
    // R180b+ fix: pre-compute the per-callee "freed params" map
    // once per callee body (across all initFunction calls) via
    // calleeFreesParamByFunction, then have
    // buildInterProcFirstFreesMap just look up each reachable
    // callee in O(1) instead of re-walking the body.
    private final java.util.concurrent.ConcurrentHashMap<TacFunction, Map<Integer, ParamPath>>
            calleeFreesParamByFunction = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R314/R315: the releases of the file-scope objects of the
     * program.
     *
     * <p>A file-scope object has one storage for the whole program, so
     * its release state has to be program-wide too.  The per-function
     * list cannot see that: two functions of two translation units
     * each hold a copy of the state, and each copy says "released
     * once" &mdash; so a global released in both units looked released
     * exactly once.</p>
     *
     * <p>The key is the object's <em>scope</em> key, the same key the
     * taint side uses ({@link GlobalVarScopes}), so a global with
     * external linkage is one object across the program and one with
     * internal linkage is one object per translation unit.</p>
     *
     * <p>R315: the table is not filled in the order the analysis
     * visits the functions - that order is not the program's order -
     * so it also answers <em>which of two releases happens first</em>.
     * The finding lands on the second one.</p>
     */
    private FileScopeReleases globalReleaseTable;

    /** The store the table above was built from. */
    private io.github.maijunsec.fathom.dfa.store.GlobalTACStore globalReleaseTableStore;

    /** R6.M4: lazy heap model, used to verify that a candidate
     *  double-free and the recorded first-free target the same
     *  heap allocation. Freeing different alloc sites is NOT a
     *  double-free (precision improvement). Built on the first
     *  {@link #checkFree} call. */
    private HeapModel heapModel;
    private boolean heapModelBuilt = false;

    public DoubleFreeChecker() {
        declareKinds(freedKind, freeSinkKind);
    }

    @Override public String id() { return "DoubleFree"; }
    @Override public String description() { return "CWE-415: double free of memory"; }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<FactKind> readKinds() {
        return Set.of(freedKind, freeSinkKind);
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        // R273: the ordered list of free sites, and the two maps the
        // check consults: the call sites whose callee frees one of the
        // caller's variables, and the instruction index that orders the
        // frees of one function against each other.
        //
        // The TAC builder lowers C `free(p)` as a Call whose callee
        // name is the literal "free_0" (or "free"); C++ `delete p`
        // becomes TacInstruction.Free. Both are free sites, and
        // {@link #varNameOfFree} recognises them.
        // R343: the program, once per run - the class question spans
        // the functions of a translation unit.  R374: the member
        // dispatch reads the program too, so it has to be there
        // BEFORE the call sites are read.
        collectProgram(fs);
        producersByFunction.put(fn, ParamReads.producerMap(fn));
        calleeFreedArgsByFunction.put(fn, buildCalleeFreedArgsMap(fn, fs));
        calleeFreedResultByFunction.put(fn, buildCalleeFreedResultMap(fn, fs));
        calleeFreedReferenceByFunction.put(fn,
                buildCalleeFreedReferenceMap(fn, fs));
        insnIdxByFunction.put(fn, indexInstructions(fn));
        freeSitesByFunction.put(fn, buildFreeSites(fn));
    }

    /**
     * R378: the program's functions by their leaf name, with their ids.
     *
     * <p>An indirect call names the function it reaches by its NAME -
     * the pointer holds the name as a string constant - so the lookup
     * is by name.  The store's own ids carry the source file, so two
     * units whose functions share a name stay apart; the index keeps
     * the first one, and a name that is not unique is simply not
     * resolved (the flow stays silent rather than wrong).</p>
     */
    private final Map<String, GlobalFunctionId> programIdsByName =
            new LinkedHashMap<>();

    private final Map<String, TacFunction> programByName =
            new LinkedHashMap<>();

    /**
     * R343: the program's functions, gathered once per store.
     */
    private void collectProgram(DfaFunctionState fs) {
        io.github.maijunsec.fathom.dfa.store.GlobalTACStore store = fs.store();
        if (store == null || store == programStore) return;
        programStore = store;
        programFunctions.clear();
        // The functions come from the CATALOG, not from the store's
        // function index: that index is keyed by the LEAF name, so
        // two constructors of one class share one id and only the
        // first is reachable.  The copy constructor is the second
        // one - and it is exactly the function this rule has to see.
        for (TacFunction f : ProgramFunctions.byTranslationUnit(store)) {
            programFunctions.add(f);
        }
        // R374: the member dispatch needs the program's functions by
        // their qualified name - the qualified name is what carries
        // the class a method is defined in.  The store's own ids are
        // the reader here: the catalog's entries are keyed by a
        // content hash, so two units that share a function name and
        // a body collapse into one entry and a unit disappears.
        qualifiedIndex.clear();
        programClassNames.clear();
        qualifiedIndex.putAll(
                MemberDispatch.indexByQualifiedName(
                        ProgramFunctions.all(store)));
        // R378: the functions by their leaf name, for the calls that
        // reach them through a function pointer.
        programIdsByName.clear();
        programByName.clear();
        for (GlobalFunctionId id : store.allFunctionIds()) {
            TacFunction f = store.function(id).orElse(null);
            if (f == null) continue;
            if (programByName.containsKey(f.name())) continue;
            programIdsByName.put(f.name(), id);
            programByName.put(f.name(), f);
        }
        programClassNames.addAll(
                MemberDispatch.ownerNames(qualifiedIndex));
        // R406: the hierarchy says which definition a class that
        // INHERITS the method reaches.
        classHierarchy = ClassHierarchyIndex.of(store);
    }

    /**
     * R317: the instruction that defined each variable of a function.
     *
     * <p>The reader of a place walks the producer chain, and the chain
     * of a function is asked for once per function - not once per
     * release.</p>
     */
    private final Map<TacFunction, Map<String, TacInstruction>> producersByFunction =
            new LinkedHashMap<>();

    /**
     * R273: the instruction index of a function.  The index is assigned
     * in the order the engine walks the function (block order, then
     * instruction order inside the block), which is the order the
     * frees happen in.
     */
    private static Map<TacInstruction, Integer> indexInstructions(TacFunction fn) {
        // R273: an identity map, not a LinkedHashMap.  The instruction
        // records compare by value, so two equal instructions - the
        // nops, two identical calls - share a key and the later one
        // overwrites the earlier one's index.
        Map<TacInstruction, Integer> out =
                new java.util.IdentityHashMap<>();
        int i = 0;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                out.put(ins, i++);
            }
        }
        return out;
    }

    /**
     * R374: the override a member call reaches, when the receiver's
     * class picks exactly one.
     *
     * <p>A member call names the METHOD, not the class, so the call graph
     * reaches every override that shares the method's name.  Only one of
     * them runs - the one the receiver's class owns - and the others are
     * the good side of the same test case.  When the receiver's class
     * picks exactly one override, that override is the one the call
     * reaches; when it picks several (the receiver may hold an object of
     * several classes) or none (the class is unknown), the call keeps
     * reaching every override, because the analysis cannot tell which
     * one runs.</p>
     *
     * @param fn the function that makes the calls
     * @return the call instruction to the override it reaches
     */
    private Map<TacInstruction, TacFunction> memberOverrides(TacFunction fn) {
        Map<TacInstruction, TacFunction> memo = memberOverridesMemo.get(fn);
        if (memo != null) return memo;
        Map<TacInstruction, TacFunction> out = new java.util.IdentityHashMap<>();
        if (qualifiedIndex.isEmpty()) {
            memberOverridesMemo.put(fn, out);
            return out;
        }
        Map<String, TacInstruction> producers = producersByFunction.get(fn);
        if (producers == null) producers = ParamReads.producerMap(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call c)) continue;
                if (MemberCalls.of(c, producers) == null) continue;
                List<TacFunction> defs = MemberDispatch.definitionsOf(
                        fn, c, qualifiedIndex, programClassNames::contains,
                        classHierarchy);
                if (defs.size() == 1) out.put(c, defs.get(0));
            }
        }
        memberOverridesMemo.put(fn, out);
        return out;
    }

    /**
     * R273: the caller's variables that a callee frees.
     *
     * <p>For every call site of {@code fn}, the callee's body is asked
     * which of its own parameters it frees.  When the parameter at
     * position {@code i} is freed and the caller passes a variable as
     * argument {@code i}, that caller-side variable is freed by this
     * call, and the call instruction is the position of the free.</p>
     *
     * <p>Binding at the call site is what makes this precise: the
     * callee's parameter name and the caller's variable name are
     * unrelated, and the R5.B summary's key — the callee's parameter
     * name — only met its lookup key — the caller's variable name —
     * by accident.</p>
     *
     * <p>R317: the callee says <em>where inside</em> its parameter it
     * releases, and the call site maps that onto the caller's own
     * object.  A callee that releases {@code box->slot} releases the
     * member of the object the caller handed over, and the caller's
     * own release of that member is the second release of the same
     * block.</p>
     */
    private Map<TacInstruction, List<BoundRelease>> buildCalleeFreedArgsMap(
            TacFunction fn, DfaFunctionState fs) {
        return boundReleasesOf(fn, fs.functionId(), fs,
                new java.util.LinkedHashSet<>());
    }

    /**
     * R375: the releases a function's own call sites carry, computed
     * through the WHOLE chain.
     *
     * <p>A callee that releases one of its parameters is a release of
     * the caller's argument.  A callee that only PASSES the parameter on
     * to a function that releases it is just as much a release - and
     * the summary of one hop cannot see it, because the callee's own
     * body holds no release.  The Juliet CWE-415 flow 52 family is made
     * of that shape: the release crosses two, three and four call
     * edges, and the chain is the whole family.</p>
     *
     * <p>The walk follows the call graph, and it is memoised: the
     * releases of one function are computed once.  A cycle stops the
     * walk instead of running forever.</p>
     *
     * @param fn       the function whose call sites are read
     * @param fnId     the function's id in the program
     * @param fs       the state the store and the call graph come from
     * @param visiting the functions the walk is inside of
     * @return the call instruction to the releases it carries
     */
    private Map<TacInstruction, List<BoundRelease>> boundReleasesOf(
            TacFunction fn, GlobalFunctionId fnId, DfaFunctionState fs,
            Set<TacFunction> visiting) {
        Map<TacInstruction, List<BoundRelease>> memo =
                boundReleasesMemo.get(fn);
        if (memo != null) return memo;
        Map<TacInstruction, List<BoundRelease>> out = new LinkedHashMap<>();
        GlobalCallGraph cg = fs.callGraph();
        if (cg == null || fnId == null) return out;
        if (!visiting.add(fn)) return out;   // a cycle: stop here
        try {
            Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
            Map<TacInstruction, TacFunction> overrides = memberOverrides(fn);
            for (CallSite cs : cg.callSitesFrom(fnId)) {
                TacInstruction callIns = cs.callInstruction();
                if (callIns == null) continue;   // synthetic call site
                TacFunction direct = fs.store().function(cs.callee()).orElse(null);
                // R378: an indirect call names a VARIABLE, so the call
                // graph gives it a phantom id and there is no callee to
                // read.  The target is in the IR: the pointer holds the
                // function's name, and the shared reader resolves it.
                List<TacFunction> callees = new java.util.ArrayList<>();
                List<GlobalFunctionId> calleeIds = new java.util.ArrayList<>();
                if (direct != null) {
                    if (direct == fn) continue;
                    callees.add(direct);
                    calleeIds.add(cs.callee());
                } else {
                    // The resolution reads the call's callee operand, so
                    // it needs the call itself.
                    if (!(callIns instanceof TacInstruction.Call call)) {
                        continue;
                    }
                    for (String name
                            : CalleeTargets.resolveCalleeNames(call, fn)) {
                        TacFunction target = programByName.get(name);
                        GlobalFunctionId targetId = programIdsByName.get(name);
                        if (target == null || targetId == null) continue;
                        if (target == fn) continue;
                        callees.add(target);
                        calleeIds.add(targetId);
                    }
                    if (callees.isEmpty()) continue;
                }
                List<TacOperand> args = MemoryOps.argumentsOf(callIns);
                for (int ci = 0; ci < callees.size(); ci++) {
                TacFunction callee = callees.get(ci);
                GlobalFunctionId calleeId = calleeIds.get(ci);
                // R374: a member call names the METHOD, so the call graph
                // reaches every override that shares the name - and only
                // one of them runs: the one the receiver's class owns.
                // The others are the good side of the same test case, and
                // their releases are not this call's releases.
                TacFunction override = overrides.get(callIns);
                if (override != null) callee = override;
                // (a) the callee releases a parameter of its own
                Map<Integer, ParamPath> freedParams =
                        calleeFreesParamByFunction.computeIfAbsent(callee,
                                k -> MemoryOps.freedParamsOf(k));
                for (int i = 0; i < args.size(); i++) {
                    ParamPath path = freedParams.get(i);
                    if (path == null) continue;
                    BoundRelease bound = bindRelease(fn, callIns, args.get(i),
                            path, producers);
                    if (bound == null) continue;
                    out.computeIfAbsent(callIns, kk -> new java.util.ArrayList<>())
                            .add(bound);
                }
                // (c) the callee releases the CONTENT of a file-scope
                //     object, and the caller put a RELEASED value into
                //     that object: the callee's release gives the block
                //     back a second time.
                //
                //     The Juliet CWE-415 flow 45 family is that shape:
                //     the caller frees the block, stores the freed
                //     pointer into a file-scope variable and calls a
                //     helper that reads the variable back and frees it
                //     again.  Flow 68 is the same shape with the
                //     variable shared by two translation units.
                //
                //     The helper is a method of its own because a
                //     `continue` here would skip the branches below -
                //     and skipping them is silent: the multi-hop chains
                //     (the flow 52 family) just stop being seen.
                addGlobalContentReleases(out, fn, callee, callIns, producers);

                // (b) the callee hands a parameter on to a function that
                //     releases it: the release is further down the chain,
                //     and it is this call's release too.
                Map<TacInstruction, List<BoundRelease>> deeper =
                        boundReleasesOf(callee, calleeId, fs, visiting);
                if (deeper.isEmpty()) continue;
                List<TacOperand.TacVar> calleeParams = callee.parameters();
                for (List<BoundRelease> rel : deeper.values()) {
                    for (BoundRelease d : rel) {
                        Integer k = MemoryOps.paramIndex(calleeParams,
                                d.place().root());
                        if (k == null || k >= args.size()) continue;
                        BoundRelease bound = bindRelease(fn, callIns, args.get(k),
                                d.place().path(), producers);
                        if (bound == null) continue;
                        out.computeIfAbsent(callIns, kk -> new java.util.ArrayList<>())
                                .add(bound);
                    }
                }
                }
            }
        } finally {
            visiting.remove(fn);
        }
        boundReleasesMemo.put(fn, out);
        return out;
    }

    /**
     * R382: the releases a call site carries because the callee releases
     * the CONTENT of a file-scope object.
     *
     * <p>The two statements have to meet, and each side owns one of
     * them:</p>
     *
     * <ul>
     *   <li>the <b>callee</b> says "I release the content of that
     *       file-scope object" - the value it releases was read out of
     *       the object;</li>
     *   <li>the <b>caller</b> says "I put a released value into that
     *       file-scope object" - it released the value and then stored
     *       it.</li>
     * </ul>
     *
     * <p>When the two meet, the block the caller released is given back
     * a second time.  The bound release names the caller's own released
     * variable, so the caller's earlier release of it is the FIRST
     * release of that block and this call is the SECOND - and the
     * finding lands on the caller, which owns the block.</p>
     *
     * <p>The store has to happen <em>before</em> the call: a sink that
     * is called before the store reads the old content, and the two
     * releases then give back two different blocks.</p>
     *
     * @param out       the releases of the call sites, to add to
     * @param fn        the calling function
     * @param callee    the called function
     * @param callIns   the call instruction
     * @param producers the producer map of the calling function
     */
    private void addGlobalContentReleases(
            Map<TacInstruction, List<BoundRelease>> out, TacFunction fn,
            TacFunction callee, TacInstruction callIns,
            Map<String, TacInstruction> producers) {
        List<MemoryOps.GlobalRelease> calleeGlobals =
                calleeReleasedGlobals.computeIfAbsent(callee,
                        k -> MemoryOps.releasedGlobalsOf(k));
        if (calleeGlobals.isEmpty()) return;
        List<MemoryOps.ReleasedGlobalStore> stores =
                callerGlobalStores.computeIfAbsent(fn,
                        k -> MemoryOps.releasedGlobalStores(k));
        if (stores.isEmpty()) return;
        Map<TacInstruction, Integer> callIdx = indexInstructions(fn);
        for (MemoryOps.ReleasedGlobalStore store : stores) {
            boolean same = false;
            for (MemoryOps.GlobalRelease g : calleeGlobals) {
                if (g.globalName().equals(store.globalName())) {
                    same = true;
                    break;
                }
            }
            if (!same) continue;
            if (!isEarlier(store.store(), callIns, callIdx)) continue;
            BoundRelease bound = new BoundRelease(store.stored(),
                    ParamReads.placeOf(store.stored(), fn, producers, 0));
            out.computeIfAbsent(callIns, kk -> new java.util.ArrayList<>())
                    .add(bound);
        }
    }

    /**
     * R376: the releases the call sites of a function carry in their
     * RESULT.
     *
     * <p>The callee frees a pointer and returns it, so the value the
     * caller receives is a released pointer.  The release is bound to
     * the caller's own variable that receives the result, because that
     * is the variable the caller's later release names.</p>
     *
     * @param fn the function whose call sites are read
     * @param fs the state the store and the call graph come from
     * @return the instruction to the releases the results carry
     */
    private Map<TacInstruction, List<BoundRelease>> buildCalleeFreedResultMap(
            TacFunction fn, DfaFunctionState fs) {
        Map<TacInstruction, List<BoundRelease>> out = new LinkedHashMap<>();
        GlobalCallGraph cg = fs.callGraph();
        if (cg == null || fs.functionId() == null) return out;
        Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
        // The assignments that bind a value to a variable of this
        // function: the result of a call is bound by one of them.
        Map<String, List<TacInstruction>> bindings = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand source = MemoryOps.sourceOf(ins);
                if (!(source instanceof TacOperand.TacVar sv)) continue;
                bindings.computeIfAbsent(sv.toString(),
                        k -> new java.util.ArrayList<>()).add(ins);
            }
        }
        for (CallSite cs : cg.callSitesFrom(fs.functionId())) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;
            TacFunction callee = fs.store().function(cs.callee()).orElse(null);
            if (callee == null) continue;
            if (!releasesReturnedValue(callee)) continue;
            TacOperand target = ParamReads.targetOf(callIns);
            if (!(target instanceof TacOperand.TacVar tv)) continue;
            List<TacInstruction> binds = bindings.get(tv.toString());
            if (binds == null || binds.isEmpty()) {
                // The result is used directly - `free(f(x))` - so the
                // call itself is the release of the value it produced.
                out.computeIfAbsent(callIns, k -> new java.util.ArrayList<>())
                        .add(new BoundRelease(tv,
                                ParamReads.placeOf(tv, fn, producers, 0)));
                continue;
            }
            for (TacInstruction bind : binds) {
                TacOperand bound = ParamReads.targetOf(bind);
                if (!(bound instanceof TacOperand.TacVar bv)) continue;
                out.computeIfAbsent(bind, k -> new java.util.ArrayList<>())
                        .add(new BoundRelease(bv,
                                ParamReads.placeOf(bv, fn, producers, 0)));
            }
        }
        return out;
    }

    /**
     * R377: the releases the call sites of a function carry in their
     * REFERENCE PARAMETERS.
     *
     * <p>The callee writes a released object into a reference
     * parameter, so the caller's own variable - the one it passed -
     * holds a released pointer.  The release is bound to that
     * variable, and it sits at the call: the write happened inside
     * the callee, before the call returned.</p>
     *
     * @param fn the function whose call sites are read
     * @param fs the state the store and the call graph come from
     * @return the instruction to the releases the references carry
     */
    private Map<TacInstruction, List<BoundRelease>> buildCalleeFreedReferenceMap(
            TacFunction fn, DfaFunctionState fs) {
        Map<TacInstruction, List<BoundRelease>> out = new LinkedHashMap<>();
        GlobalCallGraph cg = fs.callGraph();
        if (cg == null || fs.functionId() == null) return out;
        Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
        for (CallSite cs : cg.callSitesFrom(fs.functionId())) {
            TacInstruction callIns = cs.callInstruction();
            if (callIns == null) continue;
            TacFunction callee = fs.store().function(cs.callee()).orElse(null);
            if (callee == null) continue;
            Set<Integer> written = releasedReferenceWrites(callee);
            if (written.isEmpty()) continue;
            List<TacOperand> args = MemoryOps.argumentsOf(callIns);
            for (int i : written) {
                if (i >= args.size()) continue;
                if (!(args.get(i) instanceof TacOperand.TacVar tv)) continue;
                out.computeIfAbsent(callIns, k -> new java.util.ArrayList<>())
                        .add(new BoundRelease(tv,
                                ParamReads.placeOf(tv, fn, producers, 0)));
            }
        }
        return out;
    }

    /**
     * R377: the reference parameters a callee writes a released object
     * into.  The answer is a property of the callee, so it is kept.
     */
    private Set<Integer> releasedReferenceWrites(TacFunction callee) {
        Set<Integer> known = referenceWritesMemo.get(callee);
        if (known != null) return known;
        Set<Integer> answer = MemoryOps.releasedReferenceWrites(callee);
        referenceWritesMemo.put(callee, answer);
        return answer;
    }

    /**
     * R376: does the callee release the value it returns?  The answer
     * is a property of the callee, so it is kept.
     */
    private boolean releasesReturnedValue(TacFunction callee) {
        Boolean known = releasesReturnedMemo.get(callee);
        if (known != null) return known;
        boolean answer = MemoryOps.releasesReturnedValue(callee);
        releasesReturnedMemo.put(callee, answer);
        return answer;
    }

    /**
     * R317: the release a call site carries.
     *
     * <p>The callee releases a value at a path inside its parameter.
     * The path is relative to the parameter, and the parameter holds
     * what the caller passed - so the path is relative to the
     * caller's own object, and the two sides of the call name the
     * same place.</p>
     *
     * <p>Two shapes of argument:</p>
     * <ul>
     *   <li><b>a variable</b> - the parameter holds the value of that
     *       variable, so the path is the path inside it;</li>
     *   <li><b>the address of a variable</b> - the parameter holds
     *       that address, so a dereference inside the callee reaches
     *       the caller's variable itself and the leading dereference
     *       of the path is consumed.</li>
     * </ul>
     *
     * <p>A release that reaches the caller's variable <em>itself</em>
     * names the variable; a release that reaches a value inside it
     * names the place, and the variable is not given back.</p>
     */
    private static BoundRelease bindRelease(TacFunction fn,
            TacInstruction callIns, TacOperand arg, ParamPath path,
            Map<String, TacInstruction> producers) {
        TacOperand.TacVar variable;
        ParamPath bound;
        // R314: the callee releases what the parameter points at, so
        // the caller has to have handed over the ADDRESS of one of its
        // own variables - `&block` for a helper that frees
        // `*holder`.  Before R607 the address was a string constant;
        // it is a typed constant now, and this is the one reader of it.
        TacOperand.AddressOf addr = TacAddresses.addressOf(arg);
        if (addr != null) {
            if (!addr.designatesNamedObject()) return null;
            // The parameter holds the address itself, so a release of
            // what the parameter points at gives back the caller's
            // variable, and the leading dereference of the path is
            // consumed here.
            if (!path.startsWithDeref()) return null;
            variable = variableDefinedBefore(fn, addr.baseName(), callIns);
            if (variable == null) return null;
            bound = ParamPath.of(
                    path.steps().subList(1, path.steps().size()));
        } else {
            if (!(arg instanceof TacOperand.TacVar tv)) return null;
            ParamReads.Place base = ParamReads.placeOf(tv, fn, producers, 0);
            if (base == null) return null;
            variable = base.root();
            List<String> steps = new java.util.ArrayList<>(base.path().steps());
            steps.addAll(path.steps());
            bound = ParamPath.of(steps);
        }
        ParamReads.Place place = new ParamReads.Place(variable, bound);
        TacOperand.TacVar freed = bound.isWhole() ? variable : null;
        // R380: the callee releases a value that sits INSIDE the
        // argument - an element of it, or a member of it.  The caller
        // put a value in that place, and that value is what the callee
        // releases: so the release names the caller's own variable, and
        // the caller's own release of that variable is the second
        // release of one block.  The PLACE stays as well - a release of
        // the place is a release of it too, and the two sides of a call
        // may meet on the place (R316's element, R317's member).
        TacOperand held = ParamReads.valueAtPlace(fn, variable, bound,
                producers, callIns);
        if (held instanceof TacOperand.TacVar hv) {
            freed = hv;
        }
        return new BoundRelease(freed, place);
    }

    /**
     * R273: the ordered free sites of every variable of the function.
     *
     * <p>Two kinds of site: the direct frees (passed in as
     * {@code directFrees}) and the calls whose callee frees the
     * caller's variable.  The list is built in the order the
     * instructions appear, so a free that happens before the current
     * one can be told from a free that happens after it.</p>
     *
     * <p>R303: the list is flat and each site carries the variable it
     * releases.  The name of the variable is not enough - the two
     * names of one object have to meet, and they meet on the
     * object.</p>
     *
     * <p>R317: each site carries the place it releases as well, so a
     * release of a value that sits inside an object - a member, an
     * element - can be recognized as the release of one place.</p>
     */
    private List<FreeSite> buildFreeSites(TacFunction fn) {
        List<FreeSite> out = new java.util.ArrayList<>();
        Map<TacInstruction, List<BoundRelease>> calleeFreed =
                calleeFreedArgsByFunction.getOrDefault(fn, Map.of());
        Map<TacInstruction, List<BoundRelease>> calleeFreedResult =
                calleeFreedResultByFunction.getOrDefault(fn, Map.of());
        Map<TacInstruction, List<BoundRelease>> calleeFreedReference =
                calleeFreedReferenceByFunction.getOrDefault(fn, Map.of());
        Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar direct = MemoryOps.freeOperandOf(ins);
                if (direct != null) {
                    out.add(new FreeSite(ins, direct,
                            ParamReads.placeOf(direct, fn, producers, 0)));
                }
                for (BoundRelease bound :
                        calleeFreed.getOrDefault(ins, List.of())) {
                    out.add(new FreeSite(ins, bound.freed(), bound.place()));
                }
                // R376: the callee freed the pointer it returned, so the
                // value the caller received is already released.
                for (BoundRelease bound :
                        calleeFreedResult.getOrDefault(ins, List.of())) {
                    out.add(new FreeSite(ins, bound.freed(), bound.place()));
                }
                // R377: the callee wrote a released object into a
                // reference parameter, so the caller's own variable
                // holds a released pointer.
                for (BoundRelease bound :
                        calleeFreedReference.getOrDefault(ins, List.of())) {
                    out.add(new FreeSite(ins, bound.freed(), bound.place()));
                }
            }
        }
        return out;
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar tv) {
            s.annotate(freeSinkKind);
            checkFree(s, tv, placeOf(s, tv), ins);
            return;
        }
        if (ins instanceof TacInstruction.Call c) {
            if (MemoryOps.isFreeCall(c)
                    && !c.arguments().isEmpty()
                    && c.arguments().get(0) instanceof TacOperand.TacVar tv) {
                s.annotate(freeSinkKind);
                checkFree(s, tv, placeOf(s, tv), ins);
                return;
            }
            // R273: the callee frees one of its parameters and the
            // caller passed this variable as that argument.  The call
            // is a free of the variable, so a second free of it is a
            // double free.
            //
            // R317: the callee may release a value that sits inside
            // the parameter, and then the release is a place of the
            // caller's rather than a variable of it.
            Map<TacInstruction, List<BoundRelease>> calleeFreed =
                    calleeFreedArgsByFunction.get(s.functionState().function());
            if (calleeFreed == null) return;
            for (BoundRelease bound :
                    calleeFreed.getOrDefault(ins, List.of())) {
                checkFree(s, bound.freed(), bound.place(), ins);
            }
        }
    }

    /**
     * R317: the place a release of the given variable gives back.
     */
    private static ParamReads.Place placeOf(DfaState s, TacOperand.TacVar tv) {
        TacFunction fn = s.functionState().function();
        if (fn == null || tv == null) return null;
        return ParamReads.placeOf(tv, fn, ParamReads.producerMap(fn), 0);
    }

    private void checkFree(DfaState s, TacOperand.TacVar tv,
            ParamReads.Place place, TacInstruction ins) {
        TacFunction fn = s.functionState().function();
        GlobalFunctionId fid = s.functionState().functionId();

        // R6.M4: build heap model lazily on first need.
        ensureHeapModel(s);

        // R314: a file-scope object released in two different
        // functions is released twice.  The per-function list below
        // cannot see that - every function has its own list, and each
        // copy says "released once" - so the program-wide state is
        // consulted here.
        if (tv != null) {
            checkGlobalRelease(s, fn, fid, tv, ins);
        }

        // R273: the ordered free sites of this function.  A second
        // free of the same object, with no re-allocation in between,
        // is a double free.  The order matters: a free that happens
        // after the current one is not a double free, and the old
        // order-blind summary could not tell the two apart.
        //
        // R303: the sites are compared by the <em>object</em> they
        // release, not by the name of the variable.  Two names for
        // one object - a copy, or a pointer handed to a helper that
        // frees it - are the same heap block, and releasing both is
        // the double free the name keyed comparison could not see.
        List<FreeSite> sites = freeSitesByFunction.get(fn);
        if (sites == null) return;
        Map<TacInstruction, Integer> idx = insnIdxByFunction.get(fn);
        CfgLiveness cfg = cfgOf(fn);
        for (FreeSite site : sites) {
            if (site.at() == ins) continue;
            if (!isEarlier(site.at(), ins, idx)) continue;
            // R317: a release of a value that sits inside an object is
            // named by a temporary, and the two releases of one member
            // meet on the place and not on the name.
            boolean samePlace = samePlace(site.place(), place);
            if (!samePlace) {
                if (site.freed() == null || tv == null) continue;
                if (!sameObject(fid, site.freed(), tv)) continue;
            }
            // R317: the place may have been written between the two
            // releases - the member filled with another block - and
            // then the two releases give back two different blocks.
            if (samePlace && isPlaceRewritten(fn, site.at(), ins, place,
                    producersByFunction.getOrDefault(fn, Map.of()))) {
                continue;
            }
            if (tv != null && isReallocatedAfter(fn, cfg, site.at(), tv)) continue;
            // R315: the variable was set to NULL between the two
            // releases, so the second one gives back NULL - and the C
            // standard defines releasing NULL as a no-op.
            if (tv != null && isNulledAfter(fn, cfg, site.at(), tv)) continue;
            // R314: two releases in blocks that can never both run -
            // the two arms of an if/else - are not a double free.
            // Only one of the arms ever executes.
            if (cfg != null && cfg.mutuallyExclusive(
                    cfg.blockOf(site.at()), cfg.blockOf(ins))) {
                continue;
            }
            reportDoubleFree(s, tv != null ? tv
                    : (place != null ? place.root() : null));
            return;
        }

    }

    /**
     * R317: do two releases name the same place?
     *
     * <p>The place is the object and the path inside it.  Two
     * releases name the same place when the object is the same
     * variable and the paths cover each other.</p>
     *
     * <p>The rule is deliberately narrow: it applies to the paths that
     * name a value <em>inside</em> an object - a member, an element.
     * A release of the variable itself, or of what the variable points
     * at, is named by the variable, and it is judged by the object
     * behind the variable - which is what the heap model is for.</p>
     */
    private static boolean samePlace(ParamReads.Place a, ParamReads.Place b) {
        if (a == null || b == null) return false;
        if (!namesValueInside(a.path())) return false;
        if (!namesValueInside(b.path())) return false;
        if (!a.root().name().equals(b.root().name())) return false;
        return a.path().reaches(b.path()) || b.path().reaches(a.path());
    }

    /**
     * R317: does the path name a value that sits inside an object - a
     * member of an aggregate, an element of an array?
     */
    private static boolean namesValueInside(ParamPath path) {
        if (path == null) return false;
        for (String step : path.steps()) {
            if (step.startsWith("m:") || step.startsWith("i:")) return true;
        }
        return false;
    }

    /**
     * R317: was the place written between the two releases?
     *
     * <p>The place is a member of an object or an element of an array,
     * and the block it holds can be replaced: {@code s.field = other}
     * fills the member with another block, and the two releases then
     * give back two different blocks.</p>
     *
     * <p>Only a write that touches <em>the place the path names</em>
     * counts.  A write to another member of the same aggregate leaves
     * the place alone, and so does a new version of the aggregate
     * that changed another member.</p>
     */
    private static boolean isPlaceRewritten(TacFunction fn,
            TacInstruction from, TacInstruction to, ParamReads.Place place,
            Map<String, TacInstruction> producers) {
        if (fn == null || place == null) return false;
        String member = memberStepOf(place.path());
        String index = indexStepOf(place.path());
        String root = place.root().name();
        boolean seen = false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == from) { seen = true; continue; }
                if (ins == to) return false;
                if (!seen) continue;
                // A new version of the object itself.
                TacOperand target = ParamReads.targetOf(ins);
                if (target instanceof TacOperand.TacVar tv
                        && tv.name().equals(root)) {
                    if (ins instanceof TacInstruction.InsertValue iv) {
                        String ordinal = ordinalOf(iv.indices());
                        if (member != null && member.equals(ordinal)) return true;
                        // Another member was written: the place the
                        // path names did not change.
                        continue;
                    }
                    if (member == null) return true;
                    continue;
                }
                // A write into the element of an array.
                if (index != null
                        && writesElement(ins, root, index, producers)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The member step of a path, or null when it names none. */
    private static String memberStepOf(ParamPath path) {
        if (path == null) return null;
        for (String step : path.steps()) {
            if (step.startsWith("m:")) return step;
        }
        return null;
    }

    /** The index step of a path, or null when it names none. */
    private static String indexStepOf(ParamPath path) {
        if (path == null) return null;
        for (String step : path.steps()) {
            if (step.startsWith("i:")) return step;
        }
        return null;
    }

    /** The ordinal a member step names. */
    private static String ordinalOf(List<Integer> indices) {
        if (indices == null || indices.isEmpty()) return null;
        return "m:" + indices.get(0);
    }

    /**
     * R317: does this instruction write into the element of the array
     * the path names?
     *
     * <p>Two forms write into an element: the indexed store of an
     * array, and a store through the address of the element.</p>
     */
    private static boolean writesElement(TacInstruction ins, String root,
            String index, Map<String, TacInstruction> producers) {
        if (ins instanceof TacInstruction.ArrayStore as) {
            if (!(as.base() instanceof TacOperand.TacVar bv)) return false;
            if (!bv.name().equals(root)) return false;
            return ParamPath.indexStep(as.index().toString()).equals(index);
        }
        if (ins instanceof TacInstruction.Store st) {
            if (!(st.address() instanceof TacOperand.TacVar av)) return false;
            TacInstruction producer = producers.get(av.toString());
            if (!(producer instanceof TacInstruction.GetElementPtr gep)) {
                return false;
            }
            if (!(gep.base() instanceof TacOperand.TacVar bv)) return false;
            if (!bv.name().equals(root)) return false;
            for (String step : ParamReads.elementPath(gep, producers).steps()) {
                if (step.equals(index)) return true;
            }
            return false;
        }
        return false;
    }

    /**
     * R314: the CFG reader of a function, built once per function.
     */
    private final Map<TacFunction, CfgLiveness> cfgByFunction =
            new java.util.concurrent.ConcurrentHashMap<>();

    private CfgLiveness cfgOf(TacFunction fn) {
        if (fn == null) return null;
        return cfgByFunction.computeIfAbsent(fn, CfgLiveness::of);
    }

    /**
     * R314/R315: a file-scope object released in two different
     * functions.
     *
     * <p>The object is named by its scope key - the same key the taint
     * side uses - so a global with external linkage is one object
     * across the program and one with internal linkage is one object
     * per translation unit.</p>
     *
     * <p>A release inside the same function is not this checker's
     * business: the per-function list already sees it, and it knows
     * the order of the releases, which this one cannot.</p>
     *
     * <p>R315: the program-level table is asked which of the two
     * releases happens first, and the finding is reported on the
     * <em>second</em> one.  The order is not the order the analysis
     * happens to visit the functions in - that order is not the
     * program's order, and a finding that landed on the first release
     * of a pair pointed at the wrong line.</p>
     */
    private void checkGlobalRelease(DfaState s, TacFunction fn, GlobalFunctionId fid,
            TacOperand.TacVar tv, TacInstruction ins) {
        String scope = globalScopeOf(s, fn, fid, tv);
        if (scope == null) return;
        FileScopeReleases table = globalReleaseTable(s);
        if (table == null) return;
        List<FileScopeReleases.Release> releases = table.releasesOf(scope);
        if (releases.size() < 2) return;
        Map<TacInstruction, Integer> idx = insnIdxByFunction.get(fn);
        Integer index = idx == null ? null : idx.get(ins);
        if (index == null) return;
        FileScopeReleases.Release current = null;
        for (FileScopeReleases.Release r : releases) {
            if (r.function().equals(fid) && r.index() == index) {
                current = r;
                break;
            }
        }
        if (current == null) return;
        for (FileScopeReleases.Release partner : releases) {
            if (partner == current) continue;
            if (partner.function().equals(fid)) continue;   // same function
            if (!isSecondReleaseOf(current, partner, table)) continue;
            reportDoubleFree(s, tv);
            return;
        }
    }

    /**
     * R315: is the release the analysis stands on the second release
     * of the pair?
     *
     * <p>Three questions, and the object identity comes first: two
     * releases of one file-scope object are a double free only when
     * they give back the same object.</p>
     *
     * <ul>
     *   <li>A release of NULL gives back NULL, and the C standard
     *       defines releasing NULL as a no-op - so it is never the
     *       second release of a pair.</li>
     *   <li>A release of an object the function allocated itself is
     *       never the second release of a cross-function pair: the
     *       partner released the object the variable held on entry,
     *       and the allocation made a new one.</li>
     *   <li>When the partner is the one that allocated, the current
     *       release gives back that new object only when the partner
     *       came first.</li>
     *   <li>When neither allocated, both give back the object the
     *       variable held on entry, so the defect exists in either
     *       order and only the landing site depends on it.</li>
     * </ul>
     */
    private static boolean isSecondReleaseOf(FileScopeReleases.Release current,
            FileScopeReleases.Release partner, FileScopeReleases table) {
        FileScopeReleases.Order order = table.orderOf(current, partner);
        if (order == FileScopeReleases.Order.EXCLUSIVE) return false;
        if (current.nulled() || partner.nulled()) return false;
        if (current.fresh()) return false;
        if (partner.fresh()) {
            // The partner allocated a new object.  The current
            // release gives back that object only when the partner
            // came first; an unknown order is reported, because the
            // defect is then possible.
            return order == FileScopeReleases.Order.LATER
                    || order == FileScopeReleases.Order.UNKNOWN;
        }
        if (order == FileScopeReleases.Order.LATER) return true;
        if (order == FileScopeReleases.Order.EARLIER) return false;
        // Unknown order: the defect exists in either order, so one of
        // the two releases has to carry it - and the same one every
        // time, whatever order the analysis visits the functions in.
        return isLaterById(current, partner);
    }

    /**
     * R315: the deterministic tie-break for two releases whose order
     * the program does not decide.
     *
     * <p>The comparison is on the function's identity and then on the
     * instruction's index, so the answer does not depend on the order
     * the analysis walks the program in.</p>
     */
    private static boolean isLaterById(FileScopeReleases.Release a,
            FileScopeReleases.Release b) {
        int c = a.function().symbol().compareTo(b.function().symbol());
        if (c != 0) return c > 0;
        c = a.function().namespace().compareTo(b.function().namespace());
        if (c != 0) return c > 0;
        return a.index() > b.index();
    }

    /**
     * R315: the program-level table of the releases of the file-scope
     * objects, built once per store.
     */
    private FileScopeReleases globalReleaseTable(DfaState s) {
        io.github.maijunsec.fathom.dfa.store.GlobalTACStore store = s.functionState().store();
        if (store == null) return null;
        if (globalReleaseTable != null && globalReleaseTableStore == store) {
            return globalReleaseTable;
        }
        // R318: the scope table is the run's shared one, so the
        // release table does not build a second copy of it.
        globalReleaseTable = FileScopeReleases.of(store, s.functionState().callGraph(),
                s.functionState().context().programTables().scopes());
        globalReleaseTableStore = store;
        return globalReleaseTable;
    }

    /**
     * R314: the scope key of the file-scope object the variable
     * denotes, or null when the variable is not a file-scope one.
     */
    private String globalScopeOf(DfaState s, TacFunction fn, GlobalFunctionId fid,
            TacOperand.TacVar tv) {
        if (fn == null || tv == null || fid == null) return null;
        String globalName = fn.globalRefOf(tv);
        if (globalName == null) return null;
        GlobalVarScopes scopes = globalScopes(s);
        if (scopes == null) return null;
        String file = StorageScopes.fileOf(fid);
        if (file == null) return null;
        return scopes.keyOfInFile(globalName, file);
    }

    /** R314: the scope table of the store, built once. */
    private GlobalVarScopes globalScopes;
    private io.github.maijunsec.fathom.dfa.store.GlobalTACStore globalScopesStore;

    private GlobalVarScopes globalScopes(DfaState s) {
        io.github.maijunsec.fathom.dfa.store.GlobalTACStore store = s.functionState().store();
        if (store == null) return null;
        if (globalScopes != null && globalScopesStore == store) return globalScopes;
        // R318: the scope table is the run's shared one.
        globalScopes = s.functionState().context().programTables().scopes();
        globalScopesStore = store;
        return globalScopes;
    }

    /**
     * R303: do the two variables hold the same heap object?
     *
     * <p>The question is about the object, not the name.  An object is
     * identified by the allocation site it came from, so two callers'
     * allocations are two objects and two names of one allocation are
     * one object.</p>
     *
     * <p>Two answers, and the second one is the older, weaker
     * one:</p>
     * <ul>
     *   <li>the model <em>shows</em> one object: the two pointers may
     *       hold the same heap block.  This is the answer the round
     *       adds - two names that the model can tie to one block are
     *       one block, whether the names are the same or not;</li>
     *   <li>the two are the same <em>source variable</em>: the name is
     *       what they have in common, and the reallocation guard is
     *       what tells two generations of it apart.</li>
     * </ul>
     *
     * <p>What is deliberately <em>not</em> an answer: "not known".
     * Two different names whose objects the model could not place are
     * two different objects as far as this checker is concerned.
     * Treating an unknown answer as "they may be the same" would say
     * that every release may be a release of every other release in
     * the function - and the Juliet {@code CWE415_..._82} family is
     * the shape that shows it: the buffer is released, and the object
     * the {@code new} expression produced is released, and those are
     * two different blocks.</p>
     */
    private boolean sameObject(GlobalFunctionId fid,
                               TacOperand.TacVar a, TacOperand.TacVar b) {
        if (a == null || b == null) return true;
        // The model shows one object.
        Set<AbstractLoc> objA = heapModel.heapObjectsFor(fid, a);
        Set<AbstractLoc> objB = heapModel.heapObjectsFor(fid, b);
        for (AbstractLoc x : objA) {
            if (objB.contains(x)) return true;
        }
        // The model does not show it, but the two are the same source
        // variable - the name is all they have in common.
        return a.name().equals(b.name());
    }

    /**
     * R273: whether {@code first} comes before {@code second} in the
     * function.  Without an index the answer is "no" — an unknown
     * order is not evidence of a double free.
     */
    private static boolean isEarlier(TacInstruction first, TacInstruction second,
            Map<TacInstruction, Integer> idx) {
        if (idx == null) return false;
        Integer a = idx.get(first);
        Integer b = idx.get(second);
        if (a == null || b == null) return false;
        return a < b;
    }

    /**
     * R303: the two helpers that used to sit here - {@code
     * interprocSharesAllocSite} and {@code sameAllocSite} - are
     * gone.  Both were dead code (nothing called them), and both
     * answered "do these two pointers share an allocation site" with
     * a question the model could not yet ask: the points-to set was
     * keyed by the variable's name alone, so it mixed the two
     * callers' variables of the same name and could not tell one
     * caller's allocation from another's.
     *
     * <p>The question they asked is now {@link #sameObject}, and it is
     * asked with a scope and an object identity that exist.</p>
     */

    private void ensureHeapModel(DfaState s) {
        if (heapModelBuilt) return;
        heapModelBuilt = true;
        // R318: the heap model is the program's, and the engine has
        // already built it - the checker used to build a second copy
        // of the same points-to analysis.
        heapModel = s.functionState().context().programTables().heap();
    }

    private void reportDoubleFree(DfaState s, TacOperand.TacVar tv) {
        if (tv == null) return;
        s.addSuspiciousPath(new SuspiciousPath(
                this,
                freeSinkKind,
                freedKind,
                tv.name() + "_" + tv.version(),
                tv,
                java.util.List.of(),
                Condition.ANY,
                SuspiciousPath.PathFlags.NONE));
    }

    /**
     * R314: the caller's own variable of that name, as it stands
     * before the call.
     *
     * <p>The address of a variable names the variable and nothing else
     * - not its version, not its type - so the variable has to be
     * looked up in the caller's body.  The latest definition before
     * the call is the one the call sees.</p>
     *
     * <p>R317: the reader of "which instruction defines this
     * variable" is the shared one, so an aggregate that the front end
     * built with an alloca and an insertvalue is found as well.</p>
     */
    private static TacOperand.TacVar variableDefinedBefore(TacFunction fn,
            String name, TacInstruction before) {
        if (fn == null || name == null) return null;
        TacOperand.TacVar best = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == before) return best;
                TacOperand target = ParamReads.targetOf(ins);
                if (target instanceof TacOperand.TacVar tv
                        && tv.name().equals(name)) {
                    best = tv;
                }
            }
        }
        return best;
    }

    /**
     * R273: whether the variable is written again - from an
     * allocation - after the first free.  Two generations of one
     * name are two objects, so the second free is not a double free.
     *
     * <p>R315: the readers live in {@link MemoryOps}, so the release
     * side of the memory checkers has one reader of the shape and not
     * one per checker.</p>
     */
    private static boolean isReallocatedAfter(TacFunction fn, CfgLiveness cfg,
                                              TacInstruction firstFree,
                                              TacOperand.TacVar v) {
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        // R383: the redefinitions that happen after the release are read
        // by the ONE reader of that shape, and that reader asks the CFG
        // whether they can happen after the release at all.  An
        // allocation in the other arm of a branch does not.
        for (MemoryOps.Redefinition r :
                MemoryOps.redefinitionsAfter(fn, cfg, firstFree, v)) {
            // re-defined. Walk one level back: if the redefinition's
            // source is an alloc Call (possibly via a Cast), treat the
            // var as reallocated. R7 fix: Juliet's
            // `data = (char *)realloc(data, ...)` lowers
            // to `call_0 = realloc(...); cast_0 =
            // (char*)call_0; data = cast_0`, so the
            // redefinition is reached via Assign with a
            // Cast source (not a direct Call). We treat
            // both forms the same.
            if (MemoryOps.isAllocationSource(fn, r.source(), alloc)) {
                return true;
            }
            if (r.at() instanceof TacInstruction.Call call
                    && MemoryOps.isAllocCall(call, alloc)) {
                return true;
            }
        }
        return false;
    }

    /**
     * R315: whether the variable was set to NULL after the first free.
     *
     * <p>A release of NULL is not a release of the object: the C
     * standard defines {@code free(NULL)} as a no-op, so
     * {@code free(g); g = 0; free(g);} is not a double free.  The
     * cross-TU side carries the same flag, and it is computed the
     * same way - the last assignment to the variable before the
     * release decides what the release gives back.</p>
     */
    private static boolean isNulledAfter(TacFunction fn, CfgLiveness cfg,
                                          TacInstruction firstFree,
                                          TacOperand.TacVar v) {
        // R383: the same reader as the re-allocation question - the
        // redefinitions that happen after the release.  A NULL in the
        // other arm of a branch does not happen after a release in this
        // one, so it cannot turn the second release into a release of
        // NULL.
        for (MemoryOps.Redefinition r :
                MemoryOps.redefinitionsAfter(fn, cfg, firstFree, v)) {
            if (SafeVarAnalysis.isNullLiteral(fn, r.source())) {
                return true;
            }
        }
        return false;
    }

    // ─────────────────────────────────────────────────────────────────
    // R343: the implicit copy constructor of a class.
    // ─────────────────────────────────────────────────────────────────

    /**
     * R343: a class without a copy constructor shares its members.
     *
     * <p>The copy construction is visible in the TAC as a call to the
     * class name whose single argument is an object of that class.
     * When the class declares no copy constructor of its own, the
     * compiler's one copies the members one by one - and a member
     * that is a pointer is copied by value.  The copy and the
     * original own the same block, and the destructor releases it
     * twice.</p>
     *
     * <p>The finding sits on the copy construction: that is where the
     * sharing happens, and it is where the reader of the code sees
     * it.</p>
     */
    @Override
    public void postPass(FindingReporter reporter) {
        reportImplicitCopyDoubleFrees(reporter);
        reportImplicitAssignmentDoubleFrees(reporter);
        reportConstructorDestructorDoubleFrees(reporter);
    }

    /**
     * R381: a member the constructor releases and the destructor releases too.
     *
     * <p>A class whose constructor releases one of its members and whose
     * destructor releases the same member releases that block twice: the
     * object is built once and destroyed once.  The Juliet CWE-415 flow 83
     * family is exactly that shape - the constructor allocates the member
     * and frees it, and the destructor frees it again.  Flow 84 is the
     * same shape with the object on the heap.</p>
     *
     * <p>The two releases are not on ONE call chain - the constructor and
     * the destructor are two methods of the class - so the "caller against
     * callee" frame of the earlier rounds does not apply.  The question
     * here is "method against method": does the constructor release a
     * member and the destructor release <em>the same</em> member?</p>
     *
     * <p>The identity of the member is the front end's own answer to that
     * question - the class-field key
     * ({@link TacFunction#classFieldKey(TacOperand.TacVar)}).  The
     * constructor's first field-like write gives the member its key
     * ({@code Class.field}), and the destructor tags the variables that
     * carry the same name with the same key.  Two variables with one key
     * are one member.</p>
     *
     * <p>The key is what makes the rule work on the corpus.  The class's
     * own field list would say the same thing, but only when the parser
     * saw the class declaration: a class declared in a header the parser
     * never read has no field list at all, and the member's type comes out
     * as {@code int} there - so the first version of this rule was silent
     * on exactly the family it was written for.</p>
     *
     * <p>The finding sits where the reader of the code sees it: on the
     * construction of the object (the stack shape, where the front end
     * keeps the constructor call) or on its destruction (the heap shape,
     * where the front end keeps the destructor call).</p>
     */
    private void reportConstructorDestructorDoubleFrees(FindingReporter reporter) {
        if (programFunctions.isEmpty()) return;
        Map<String, List<TacFunction>> byClass = methodsByClass();
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        for (TacFunction fn : programFunctions) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call c)) continue;
                    String callee = calleeNameOf(c);
                    if (callee == null) continue;
                    // The destructor call names the class with a tilde.
                    String className = callee.startsWith("~")
                            ? callee.substring(1) : callee;
                    if (className.isEmpty()) continue;
                    List<TacFunction> methods = byClass.get(className);
                    if (methods == null) continue;
                    Map<String, MemberRelease> ctor =
                            memberReleases(methods, className);
                    if (ctor.isEmpty()) continue;
                    Map<String, MemberRelease> dtor =
                            memberReleases(methods, "~" + className);
                    if (dtor.isEmpty()) continue;
                    for (Map.Entry<String, MemberRelease> e : ctor.entrySet()) {
                        if (!dtor.containsKey(e.getKey())) continue;
                        MemberRelease released = e.getValue();
                        if (!releasedBlockIsHeap(released, alloc)) continue;
                        if (memberRewritten(methods, className, released)) {
                            continue;
                        }
                        reporter.report(new Finding(
                                Finding.Kind.DOUBLE_FREE,
                                defaultSeverity(),
                                "double free: the constructor of class " + className
                                        + " releases the member '" + released.name
                                        + "' and its destructor releases it again",
                                fn, c, null, null));
                    }
                }
            }
        }
    }

    /**
     * R381: one release of a class member.
     *
     * @param method   the method the release happens in
     * @param released the variable the release releases
     * @param at       the instruction the release happens at
     * @param name     the member's name
     */
    private record MemberRelease(TacFunction method,
                                 TacOperand.TacVar released,
                                 TacInstruction at,
                                 String name) { }

    /**
     * R381: the members a method releases, by their class-field key.
     *
     * <p>A release of a variable that carries no class-field key is not a
     * release of a member: the key is what says the variable is one.</p>
     */
    private static Map<String, MemberRelease> memberReleases(
            List<TacFunction> methods, String methodName) {
        Map<String, MemberRelease> out = new LinkedHashMap<>();
        for (TacFunction m : methods) {
            if (!m.name().equals(methodName)) continue;
            for (TacBasicBlock block : m.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    TacOperand v = MemoryOps.freeOperandOf(ins);
                    if (!(v instanceof TacOperand.TacVar tv)) continue;
                    String key = m.classFieldKey(tv);
                    if (key == null || key.isEmpty()) continue;
                    if (out.containsKey(key)) continue;
                    out.put(key, new MemberRelease(m, tv, ins, tv.name()));
                }
            }
        }
        return out;
    }

    /**
     * R381: is the block the constructor released a heap block?
     *
     * <p>The member's own type is no help: a class the parser did not
     * read gives its member the type {@code int}.  What says "this is a
     * block" is the allocation the member was given - the constructor
     * allocates it and then releases it, and the destructor releases the
     * same block.</p>
     */
    private static boolean releasedBlockIsHeap(MemberRelease released,
            Set<String> alloc) {
        TacInstruction def = MemoryOps.definingInstruction(released.method(),
                released.released());
        if (def == null) return false;
        TacOperand source = MemoryOps.sourceOf(def);
        return MemoryOps.isAllocationSource(released.method(), source, alloc);
    }

    /**
     * R381: is the member written again after the constructor released it,
     * or written by another method of the class?
     *
     * <p>Both cases mean the member holds another block when the
     * destructor runs, and the two releases are then of two different
     * blocks - not a double free.</p>
     */
    private static boolean memberRewritten(List<TacFunction> methods,
            String className, MemberRelease released) {
        String name = released.name();
        boolean after = false;
        for (TacFunction m : methods) {
            boolean isConstructor = m.name().equals(className);
            for (TacBasicBlock block : m.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (isConstructor && ins == released.at()) {
                        after = true;
                        continue;
                    }
                    TacOperand target = ParamReads.targetOf(ins);
                    if (!(target instanceof TacOperand.TacVar tv)) continue;
                    if (!tv.name().equals(name)) continue;
                    // A write BEFORE the release is the value the release
                    // gives back; a write AFTER it means the member holds
                    // another block.  Another method writing the member
                    // says the same thing.
                    if (isConstructor && !after) continue;
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * R343: the copy constructions whose class shares its members.
     */
    private void reportImplicitCopyDoubleFrees(FindingReporter reporter) {
        if (programFunctions.isEmpty()) return;
        Map<String, List<TacFunction>> byClass = methodsByClass();
        for (TacFunction fn : programFunctions) {
            Map<String, TacType.Struct> objects = localObjects(fn);
            if (objects.isEmpty()) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call c)) continue;
                    String ctor = calleeNameOf(c);
                    if (ctor == null) continue;
                    if (c.arguments().size() != 1) continue;
                    if (!(c.arguments().get(0) instanceof TacOperand.TacVar src)) {
                        continue;
                    }
                    TacType.Struct source = objects.get(src.name());
                    if (source == null) continue;
                    if (!source.name().equals(ctor)) continue;
                    // A copy construction: the call names the class
                    // and the argument is an object of that class.
                    List<TacFunction> methods = byClass.get(ctor);
                    if (methods == null) continue;
                    // A class that declares a copy constructor of its
                    // own does not share its members.
                    if (declaresCopyConstructor(methods, ctor)) continue;
                    String member = releasedMember(methods, source);
                    if (member == null) continue;
                    reporter.report(new Finding(
                            Finding.Kind.DOUBLE_FREE,
                            defaultSeverity(),
                            "double free: class " + ctor
                                    + " declares no copy constructor, so the copy"
                                    + " shares the member '" + member
                                    + "' and the destructor releases it twice",
                            fn, c, null, null));
                }
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────
    // R344: the implicit assignment operator of a class.
    // ─────────────────────────────────────────────────────────────────

    /**
     * R344: an assignment that shares a pointer member.
     *
     * <p>When a class declares no assignment operator, the compiler
     * supplies one, and it copies the members one by one - so a member
     * that is a POINTER is copied by value and the two objects own the
     * same block.  The destructor releases the member, so the block is
     * released twice.  The Juliet CWE-415 {@code no_assignment_op}
     * family is exactly that shape: the bad class has a copy
     * constructor but no {@code operator=}, and the good class has one
     * that copies the CONTENTS.</p>
     *
     * <p>The assignment is visible in the TAC as a
     * {@link TacInstruction.Assign} whose target and source are two
     * objects of the same class.  The TAC does not say whether the
     * assignment operator is the compiler's or the user's - the two
     * differ only in whether the class declares one - so the class's
     * own methods are the discriminator, and they are the class's own
     * methods and not the file's.</p>
     *
     * <p>The finding sits on the assignment: that is where the sharing
     * happens, and it is where the reader of the code sees it.</p>
     */
    private void reportImplicitAssignmentDoubleFrees(FindingReporter reporter) {
        if (programFunctions.isEmpty()) return;
        Map<String, List<TacFunction>> byClass = methodsByClass();
        for (TacFunction fn : programFunctions) {
            Map<String, TacType.Struct> objects = localObjects(fn);
            if (objects.isEmpty()) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Assign a)) continue;
                    if (!(a.target() instanceof TacOperand.TacVar target)) continue;
                    if (!(a.source() instanceof TacOperand.TacVar source)) continue;
                    TacType.Struct targetType = objects.get(target.name());
                    TacType.Struct sourceType = objects.get(source.name());
                    if (targetType == null || sourceType == null) continue;
                    if (!targetType.name().equals(sourceType.name())) continue;
                    // A self-assignment copies onto itself, and the
                    // compiler's operator leaves it alone.
                    if (target.name().equals(source.name())) continue;
                    String className = targetType.name();
                    List<TacFunction> methods = byClass.get(className);
                    if (methods == null) continue;
                    // A class that declares an assignment operator of
                    // its own does not share its members.
                    if (declaresAssignmentOperator(methods)) continue;
                    String member = releasedMember(methods, targetType);
                    if (member == null) continue;
                    reporter.report(new Finding(
                            Finding.Kind.DOUBLE_FREE,
                            defaultSeverity(),
                            "double free: class " + className
                                    + " declares no assignment operator, so the"
                                    + " assignment shares the member '" + member
                                    + "' and the destructor releases it twice",
                            fn, a, null, null));
                }
            }
        }
    }

    /**
     * R343/R344: the methods of each class.
     *
     * <p>A method defined inside its class body carries the class in
     * {@link TacFunction#enclosingClass()}; a method defined OUT OF
     * LINE carries it in the qualified name instead, and the front end
     * leaves the enclosing class null for it - an assignment operator
     * is neither a constructor nor a destructor, so the front end's
     * out-of-line fallback does not recognise it.  Without this the
     * rule would not see the user's {@code operator=} and would report
     * a class that has one.</p>
     */
    private Map<String, List<TacFunction>> methodsByClass() {
        Map<String, List<TacFunction>> out = new LinkedHashMap<>();
        for (TacFunction fn : programFunctions) {
            String cls = fn.enclosingClass();
            if ((cls == null || cls.isEmpty()) && isOperatorName(fn.name())) {
                cls = classOfQualifiedName(fn);
            }
            if (cls == null || cls.isEmpty()) continue;
            out.computeIfAbsent(cls, k -> new java.util.ArrayList<>()).add(fn);
        }
        return out;
    }

    /**
     * R344: is this the name of an operator function?
     */
    private static boolean isOperatorName(String name) {
        return name != null && name.startsWith("operator");
    }

    /**
     * R344: the class an out-of-line member function belongs to.
     *
     * <p>The qualified name of an out-of-line definition is
     * {@code ns::Class::method}, so the class is the last segment
     * before the method.</p>
     */
    private static String classOfQualifiedName(TacFunction fn) {
        String q = fn.qualifiedName();
        if (q == null) return null;
        int last = q.lastIndexOf("::");
        if (last <= 0) return null;
        String prefix = q.substring(0, last);
        int second = prefix.lastIndexOf("::");
        String cls = second < 0 ? prefix : prefix.substring(second + 2);
        return cls.isEmpty() ? null : cls;
    }

    /**
     * R344: does the class declare an assignment operator?
     *
     * <p>An assignment operator is the member named {@code operator=}.
     * A class that declares one owns what its assignment does - the
     * compiler's implicit one runs only when the class declares
     * none.</p>
     *
     * <p>The list is the class's own method list, so the name is
     * enough: a method defined inside the class body and a method
     * defined out of line are both in it, and the front end spells
     * them the same way.</p>
     */
    private static boolean declaresAssignmentOperator(List<TacFunction> methods) {
        for (TacFunction m : methods) {
            if (m.name().equals("operator=")) return true;
        }
        return false;
    }

    /**
     * R343/R344: the class objects a function declares, by variable name.
     *
     * <p>R344: the Alloca is <em>not</em> the list of the function's
     * objects.  The front end emits an Alloca for the FIRST local of a
     * class type and lets the constructor call define the rest - so a
     * table built from the AllocAs misses every object but the first,
     * and the object a rule is about is often the second one.  What
     * says "this function declares it" is the DEFINITION, and the
     * shared reader {@link ParamReads#declaredNames(TacFunction)}
     * answers that.</p>
     */
    private static Map<String, TacType.Struct> localObjects(TacFunction fn) {
        Map<String, TacType.Struct> out = new LinkedHashMap<>();
        Set<String> declared = ParamReads.declaredNames(fn);
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = ParamReads.targetOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                if (!declared.contains(tv.name())) continue;
                if (out.containsKey(tv.name())) continue;
                if (!(tv.type() instanceof TacType.Struct s)) continue;
                out.put(tv.name(), s);
            }
        }
        return out;
    }

    /**
     * R343: the name of the callee, when the call carries it as a
     * string constant.
     */
    private static String calleeNameOf(TacInstruction.Call c) {
        if (c.function() instanceof TacOperand.TacConst k
                && k.value() instanceof String s) {
            return s;
        }
        return null;
    }

    /**
     * R343: does the class declare a copy constructor?
     *
     * <p>A copy constructor is a constructor - a method whose name is
     * the class name - whose first parameter is the class itself, by
     * value or by reference.  The value constructor takes something
     * else (a {@code char *} in the Juliet shape).</p>
     */
    private static boolean declaresCopyConstructor(List<TacFunction> methods,
                                                   String className) {
        for (TacFunction m : methods) {
            if (!m.name().equals(className)) continue;
            List<TacOperand.TacVar> params = m.parameters();
            if (params.isEmpty()) continue;
            if (namesTheClass(params.get(0).type(), className)) return true;
        }
        return false;
    }

    /**
     * R343: does the type name the class - directly, or through a
     * reference?
     */
    private static boolean namesTheClass(TacType type, String className) {
        if (type == null) return false;
        if (type instanceof TacType.Struct s) return className.equals(s.name());
        if (type instanceof TacType.Reference r) {
            return namesTheClass(r.referent(), className);
        }
        return false;
    }

    /**
     * R343: the member the class's destructor releases.
     *
     * <p>The destructor releases the member by name - the TAC names the
     * member's variable after the member - so the member of the
     * class's type that the release names is the one it gives back.
     * A member that is not a pointer is not a block and is not
     * released, so it does not count.</p>
     */
    private static String releasedMember(List<TacFunction> methods,
                                         TacType.Struct type) {
        List<String> names = type.fieldNames();
        for (TacFunction m : methods) {
            if (!m.name().equals("~" + type.name())) continue;
            for (TacBasicBlock block : m.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Free f)) continue;
                    if (!(f.operand() instanceof TacOperand.TacVar tv)) continue;
                    if (!names.contains(tv.name())) continue;
                    if (!isPointer(tv.type())) continue;
                    return tv.name();
                }
            }
        }
        return null;
    }

    /**
     * R343: is the type a pointer (or a reference to one)?
     */
    private static boolean isPointer(TacType type) {
        if (type == null) return false;
        if (type instanceof TacType.Pointer) return true;
        if (type instanceof TacType.Reference r) {
            return isPointer(r.referent());
        }
        return false;
    }

}
