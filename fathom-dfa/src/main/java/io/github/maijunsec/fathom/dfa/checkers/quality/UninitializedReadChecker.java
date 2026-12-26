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
package io.github.maijunsec.fathom.dfa.checkers.quality;

import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.ReferenceWrites;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.IndexBounds;
import io.github.maijunsec.fathom.dfa.analyze.pointer.GlobalVarScopes;
import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.checkers.util.ParamUtil;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * CWE-457: use of uninitialized variable.
 *
 * <p>v2 (R8): recognise {@code Call(malloc)}, {@code Alloca}, and
 * {@code Assign}/{@code Cast} chains as initialisation sources.
 * The v1 path only treated {@code Store} as an initialisation,
 * which caused Juliet CWE-457 to report 0 TP, because Juliet
 * uses {@code malloc()} and stack arrays, not bare stores.</p>
 *
 * <p>v2 recognises four additional initialisation patterns:</p>
 * <ol>
 *   <li>{@code Call(dst = malloc(args))} — the alloc family
 *       initialises {@code dst}.</li>
 *   <li>{@code Call(dst = fread/fgets/recv/read/scanf)} — an
 *       output-buffer source.</li>
 *   <li>{@code Alloca(dst)} — the stack array is in scope
 *       from its allocation onward.</li>
 *   <li>{@code Assign/Cast(dst, src)} — initialisation
 *       propagates from {@code src}. Depth-limited.</li>
 * </ol>
 *
 * <p>Implementation note: we use traditional {@code instanceof}
 * + casts instead of pattern bindings of the form
 * {@code instanceof Foo f} for some nested cases, because
 * JDK 25's {@code javac --release 17} only supports
 * unconditional pattern bindings when the static type is
 * wider than the target type. {@code Alloca.target()} already
 * returns {@code TacOperand.TacVar} (no narrowing required),
 * so a direct cast is both clear and compatible.</p>
 *
 * <h2>R614: per-function index</h2>
 * <p>Until R614 this checker answered every "is this variable
 * initialised?" question by re-scanning the <em>whole</em> function
 * body, and the answer itself recursed through the definition
 * chain. On synthetic corpora (Juliet) the functions are small
 * enough for that to be harmless, but on real code it was fatal:
 * the end-to-end scan of zlib burned 330 s of CPU without emitting a
 * single finding (the SARIF file stayed empty) because a single
 * {@code initState} question cost O(instructions) body scans times
 * the depth cap of 10.</p>
 *
 * <p>R614 builds one {@link FnIndex} per function &mdash; a definition
 * map, an aggregate-consumer set, and the initialisation-evidence
 * graph &mdash; and answers every question from it in O(1). The
 * evidence graph is resolved by a shortest-path search whose weight
 * is the depth cost of each edge (one unit for a {@code Cast} /
 * {@code Assign} source, two for a merge incoming value &mdash; the
 * same accounting the old recursion did); a variable counts as
 * initialised when its distance to the nearest base case is within
 * {@link #MAX_INIT_CHAIN_DEPTH}. This is exactly what the recursive
 * formulation computed, so the R614 rewrite changes no verdicts
 * &mdash; only the cost of reaching them.</p>
 *
 * <h2>R447: the storage duration decides</h2>
 * <p>Pattern 2 (the call-argument pattern) used to ask "is the
 * argument <em>pointer-like</em>?".  That was a proxy for the
 * question it really meant to ask &mdash; "is this a local this
 * function owns, and did the function ever give it a value?" &mdash;
 * and the proxy was wrong in both directions.</p>
 *
 * <p>Wrong the first way: a <em>scalar</em> local that is never
 * written ({@code int x; use(x);}) is not pointer-like, so it was
 * never reported.  That is Juliet's CWE-457 {@code int} /
 * {@code long} / {@code int64_t} / {@code double} family - a local
 * of a scalar type that is read before it is written - and the whole
 * family was silent.</p>
 *
 * <p>Wrong the second way: a file-scope pointer ({@code char *g;
 * use(g);}) <em>is</em> pointer-like, so it was reported - although a
 * file-scope object has static storage duration and is therefore
 * zero-initialised, and reading it is defined behaviour.  A block
 * scope {@code static} pointer had the same problem.</p>
 *
 * <p>The real discriminator is the storage duration the front end
 * records for the declaration (R369's {@code localStorage()}): only
 * an <em>automatic</em> local can be uninitialised.  A file-scope
 * object and a block-scope {@code static} are zero-initialised, and
 * a parameter is initialised by the caller (the R174 C-ABI rule).</p>
 *
 * <p>The storage duration has a SECOND source, because a TAC that was
 * built by hand has no declaration table: the {@code Alloca} carries
 * the duration as a flag, and a slot that is not static is automatic.
 * The canonical CWE-457 shape - the promotion pass leaves a slot and
 * the UNINIT sentinel behind - is exactly such a TAC, and it has to
 * keep firing.</p>
 *
 * <h2>R448: the value the callee reads is the caller's</h2>
 * <p>R447 made the call-argument pattern fire on a SCALAR local, and
 * that exposed a second gap: the value a callee reads through a
 * parameter is the CALLER's object.</p>
 *
 * <pre>
 *   /&#47; caller                         /&#47; callee
 *   int data;                            int copy = *dataPtr;
 *   sink(&amp;data);                       use(copy);
 * </pre>
 *
 * <p>{@code copy} holds the caller's {@code data}.  Whether that
 * object holds a value is the caller's business - the callee cannot
 * see it - so the callee must not judge it.  Judging it anyway is
 * what produced the false positives: the Juliet CWE-773 family hands
 * an initialised descriptor to its sink, and the sink reported the
 * copy as an uninitialised local.</p>
 *
 * <p>The rule is therefore a MUST over the call sites: the copy counts
 * as initialised only when EVERY known call site hands over an object
 * the caller initialised.  One call site that hands over an
 * uninitialised object leaves the copy uninitialised - and that is
 * where the finding belongs, because the uninitialised object is the
 * caller's.</p>
 *
 * <p>The binding is by POSITION (the argument at index i is the
 * callee's formal parameter i) and it needs the argument to be the
 * ADDRESS of the caller's object.  An argument that is a plain pointer
 * hands over the POINTEE, whose identity the caller does not own as a
 * local, and says nothing.</p>
 *
 * <p>The same round widened the evidence table: a call's RESULT is a
 * value the callee produced, so the variable that holds it is
 * initialised.  Only the allocating calls and the output-buffer
 * sources counted before, and a call like {@code open()} - which
 * returns a file descriptor - produced a value the analysis could not
 * tell from a variable that was never written.</p>
 *
 * <h2>R454: a field is written on an ELEMENT, not on an object</h2>
 * <p>R453 made the OBJECT-level criterion an interval: a write into
 * element 3 does not define element 7.  The FIELD-level criterion
 * (R88D-3 / R449) was still a boolean - "was this field written on this
 * root" - and the Juliet "partial initialisation" families for structs
 * and classes were silent because of it:</p>
 *
 * <pre>
 *   for (i = 0; i &lt; 5; i++) data[i].intOne = i;   // writes the elements 0..4
 *   for (i = 0; i &lt; 10; i++) use(data[i].intOne);  // reads the elements 0..9
 * </pre>
 *
 * <p>The write named the field, so the read of the same field was taken
 * to be initialised - on every element.</p>
 *
 * <p>The facts are on both sides already: the aggregate of an
 * {@code insertvalue} (the write) and of an {@code extractvalue} (the
 * read) is the LOADED element, and the address of that load is the GEP
 * that names the element.  So the element range of the write and the
 * element range of the read come from the same reader
 * ({@link IndexBounds}), and the comparison is the same one R453 makes
 * for a whole object.</p>
 *
 * <p>Where a fact is missing the answer stays PERMISSIVE: a write whose
 * element is not identifiable may have covered every element, a read
 * whose element is not identifiable is not compared at all, and a
 * field that was written on any element counts as written when the
 * read's element cannot be named.</p>
 *
 * <h2>R455: the stack allocator is an allocation</h2>
 * <p>R453's interval criterion only reaches the objects the checker
 * knows to be objects with their OWN storage: a stack array slot and a
 * heap block.  The stack allocator was in neither - its result was
 * neither one of them - so the block behind an {@code alloca} was
 * judged by the older BOOLEAN criterion ("was the block written into at
 * all"), and a block whose first half was written and whose whole length
 * was read was taken to be initialised:</p>
 *
 * <pre>
 *   data = (int *)ALLOCA(10 * sizeof(int));
 *   for (i = 0; i &lt; 5; i++) data[i] = i;    // writes the elements 0..4
 *   for (i = 0; i &lt; 10; i++) use(data[i]);  // reads the elements 0..9
 * </pre>
 *
 * <p>Two facts make the stack allocator an allocation, and they are the
 * two the heap one already had: its RESULT is a defined pointer (so a
 * read of an element of the block is not a read of an uninitialised
 * ADDRESS), and the block behind it is UNINITIALISED storage (so the
 * read is a read of an uninitialised VALUE until something writes into
 * the element).  R455 adds the family {@code stack.uninit-alloc} and
 * teaches the two questions about it.</p>
 *
 * <h2>R456: the C++ {@code new} is an allocation too - but only some of them</h2>
 * <p>The C++ {@code new} lowers to an {@code Alloc} instruction, which
 * is neither a stack slot nor a call, so the block behind it was in
 * neither of the two branches and never reached the interval criterion:
 * a {@code new int[10]} whose first half was written and whose whole
 * length was read was taken to be initialised, and the Juliet CWE-457
 * {@code *_array_new_partial_init} family was silent for exactly that
 * reason.</p>
 *
 * <p>★ Not every {@code new} is the same, and the difference is one the
 * front end had in hand and dropped.  C++ has two spellings:
 * {@code new int[10]} DEFAULT-initialises the elements (a scalar
 * element's value is indeterminate), {@code new int[10]()}
 * VALUE-initialises them (a scalar element is zero).  CDT's DOM tells
 * the two apart - the first has no new-initializer, the second has an
 * empty one - and R456 puts that fact into the IR
 * ({@code TacInstruction.Alloc.valueInitialised()}, three-valued,
 * because "not known" must not be read as "not initialised").</p>
 *
 * <p>So the branch asks three questions, and the answer has to be yes
 * to all three: is it an ARRAY allocation; did the allocation give its
 * elements no value; is the element type a SCALAR (for a class element
 * the default constructor decides what the members hold, which is not
 * knowable here - and "not knowable" is not a finding).</p>
 */
public class UninitializedReadChecker extends DfaChecker {

    private final FactKind uninitKind =
            FactKind.builder("Uninit")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    public UninitializedReadChecker() {
        declareKinds(uninitKind);
    }

    @Override public String id() { return "UninitRead"; }
    @Override public String description() {
        return "CWE-457: use of uninitialized variable";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override public Set<FactKind> readKinds() { return Set.of(uninitKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        // R614: build the per-function index once, here, so that the
        // per-instruction questions answered in initState are O(1).
        //
        // The pre-R614 code deferred this to "lazily inside
        // hasNoPriorInit" on the grounds that "functions are small
        // enough that a linear scan is cheaper than a cache". That
        // assumption only held for the synthetic corpora; on zlib a
        // single question cost O(instructions) body scans times the
        // depth cap of 10, and the whole scan produced nothing in
        // 330 s.
        indexOf(fs);
    }

    // ──────────────── R614: per-function index ────────────────

    /** R614: scratch key under which the per-function index is cached. */
    private static final String INDEX_KEY = "UninitRead.index";

    /**
     * R614: how many depth units a definition chain may spend before the
     * variable counts as uninitialised.
     *
     * <p>This is the pre-R614 recursion depth cap, kept verbatim so
     * that the R614 rewrite produces the same verdicts: the old code
     * answered "initialised" exactly when a chain led from the
     * variable to a base case within this budget.</p>
     *
     * <p>The budget is spent unevenly, and the R614 rewrite has to
     * reproduce that: a {@code Cast} / {@code Assign} edge costs one
     * unit (the old code recursed with {@code depth + 1}), but a
     * {@code Phi} / {@code LoopPhi} edge costs <em>two</em> (the old
     * code called {@code anyIncomingInitialised(depth + 1)}, which in
     * turn recursed with {@code depth + 1}). A uniform hop count
     * would therefore disagree with the old code on a chain of six
     * or more merges.</p>
     */
    private static final int MAX_INIT_CHAIN_DEPTH = 10;

    /**
     * R614: depth cost of a {@code Cast} / {@code Assign} edge.
     */
    private static final int EDGE_COST_DIRECT = 1;

    /**
     * R614: depth cost of a {@code Phi} / {@code LoopPhi} edge.
     */
    private static final int EDGE_COST_MERGE = 2;

    /**
     * R451: the calls whose result IS a fresh block of UNINITIALISED
     * memory.
     *
     * <p>Read from the sink-family table ({@code heap.uninit-alloc}) -
     * the family holds exactly the allocators whose result the program
     * has to fill in: {@code malloc} hands back whatever the allocator
     * finds.  The other allocators are not in it because their result is
     * already defined ({@code calloc} zeroes the block, {@code strdup}
     * copies a string, {@code realloc} keeps the old content), and the
     * C++ {@code new} does not come through as a call at all - it lowers
     * to an {@code Alloc} instruction.</p>
     */
    private static final Set<String> HEAP_ALLOC_FAMILY =
            SinkFamilyRegistry.defaults().family("heap.uninit-alloc");

    /**
     * R455: the STACK allocators whose result IS a fresh block of
     * UNINITIALISED memory.
     *
     * <p>Read from the sink-family table ({@code stack.uninit-alloc}).
     * The question this family answers is the same one the heap family
     * answers - "was this block written into before it was read?" - and
     * the answer is the same too: an {@code alloca} block holds whatever
     * the stack frame happened to hold, so the program has to fill it in
     * before it reads it.  The storage is on the stack instead of the
     * heap, but that does not change what the READ sees.</p>
     *
     * <p>The list unions the POSIX {@code alloca} / the glibc
     * {@code __builtin_alloca} with the Windows {@code ALLOCA} macro
     * (which {@code std_testcase.h} defines to {@code _alloca} on Win32
     * and to {@code alloca} elsewhere) - the same union the
     * {@code no-free-needed} family carries.  The macro spelling is a
     * NAME the front end keeps, so a family that only listed the
     * function spelling would not see the macro at all.</p>
     */
    private static final Set<String> STACK_ALLOC_FAMILY =
            SinkFamilyRegistry.defaults().family("stack.uninit-alloc");

    /**
     * R614: the facts about one function that the uninitialised-read
     * analysis needs, computed once and then read many times.
     */
    private static final class FnIndex {

        /** Variable name &rarr; the instruction that defines it. */
        final Map<String, TacInstruction> defByName = new HashMap<>();

        /**
         * R449: the VERSIONED name &rarr; the instruction that defines it.
         *
         * <p>{@link #defByName} is keyed by the BASE name, so the SSA
         * versions of one variable share one entry - which is what the
         * R614 name-only matching wanted for the initialisation chain.
         * The FIELD-WRITE side needs the opposite: the chain
         * {@code data_2 = insertvalue data_1, ...} carries three versions
         * of one name, and a base-name map cannot tell them apart - so the
         * field check could not see the write at all, and the whole
         * CWE-457 struct / class family stayed silent.</p>
         *
         * <p>The two maps answer two different questions and both are
         * kept: the base-name map for the initialisation chain (R614's
         * rule), the versioned one for the field chain (R449's).</p>
         */
        final Map<String, TacInstruction> defByVersion = new HashMap<>();

        /**
         * Names consumed as an aggregate: the {@code aggregate} of an
         * {@code ExtractValue} or the {@code base} of a
         * {@code MemberLoad}. Used as the "is this a struct / array
         * read?" heuristic.
         */
        final Set<String> aggregateConsumers = new HashSet<>();

        /**
         * R454: root variable &rarr; the field ordinal &rarr; the ELEMENT
         * RANGES the writes of that field covered.
         *
         * <p>R449's table said only WHICH FIELDS were written on a root:
         * a write of field {@code f} into element 3 was recorded as "field
         * {@code f} was written", and every later read of {@code f} - on
         * any element - was taken to be initialised.  That is the
         * boolean mistake R453 removed for whole objects, and the field
         * mechanism still made it: a write on element 3 does not define
         * element 7.</p>
         *
         * <p>R454 keeps the ELEMENT.  The aggregate of an insert is the
         * LOADED element, and the address of that load is the GEP that
         * names the element - so both sides of the comparison name the
         * same place, and the same interval comparison R453 uses for an
         * object decides the field.</p>
         */
        final Map<TacOperand.TacVar, Map<Integer, List<IndexRange>>> fieldWriteRanges =
                new HashMap<>();

        /**
         * R454: the aggregate a FIELD was read out of &rarr; the element
         * range the read can reach.
         *
         * <p>The key is the VERSIONED name of the aggregate - the loaded
         * struct value.  A {@code null} range means "the element of this
         * read is not identifiable", and then the comparison is not made
         * at all: that is the conservative direction.</p>
         */
        final Map<String, IndexRange> fieldReadRanges = new HashMap<>();

        /**
         * Variable name &rarr; the names it derives its value from
         * (the source of a {@code Cast} / {@code Assign}, or the
         * incoming values of a {@code Phi} / {@code LoopPhi}), each
         * with the depth cost of that edge.
         */
        final Map<String, Map<String, Integer>> sources = new HashMap<>();

        /**
         * The variables proven initialised: those whose definition
         * chain reaches a base case within the
         * {@link #MAX_INIT_CHAIN_DEPTH} depth budget.
         *
         * <p>R448: this is the STORAGE question - "is the storage this
         * pointer designates initialised?" - and it is the question the
         * load / member-load / extract-value patterns ask.</p>
         */
        final Set<String> initialized = new HashSet<>();

        /**
         * R448: the variables that hold a DEFINED VALUE - "is the value
         * this variable holds defined?" - and it is the question the
         * call-argument pattern asks.
         *
         * <p>The two questions have different base cases.  A call's result
         * is a value the callee produced, so it answers the value
         * question; it says nothing about the storage behind it, because
         * an allocation returns uninitialised storage.  A value read
         * through a parameter is the caller's object, so the caller's
         * state answers it.</p>
         */
        final Set<String> valueInitialized = new HashSet<>();

        /**
         * R447: the locals this function hands to a callee that writes
         * THROUGH the reference parameter the argument is bound to.
         *
         * <p>The write lands in the caller's object, so the value the
         * caller reads afterwards is the callee's business, not the
         * caller's: a local that a callee may have written is not a
         * local the caller can call uninitialised.</p>
         */
        final Set<String> writtenThrough = new HashSet<>();

        /**
         * R448: the locals whose value was read THROUGH a parameter, and
         * the position of that parameter.
         *
         * <p>{@code int data = *dataPtr;} copies the CALLER's object into
         * a local of the callee.  Whether that object holds a value is the
         * caller's business - the callee cannot see it - so the fact has
         * to be carried across the call instead of being guessed at the
         * callee's side.</p>
         */
        final Map<String, Integer> readThroughParam = new HashMap<>();

        /**
         * R449: the variables that were assigned AS A WHOLE.
         *
         * <p>An aggregate slot ({@code struct S s;}) exists the moment the
         * function starts, and the slot is not the aggregate's CONTENTS.
         * The contents are defined when a field is written, or when the
         * whole object is assigned ({@code struct S s = other;}).  This
         * set says which of the two happened for a given slot.</p>
         */
        final Set<String> wholeAssigned = new HashSet<>();

        /**
         * R449: the fields a CALLEE writes through a reference parameter
         * of the caller's object.
         *
         * <p>The caller hands its object over; the callee may fill parts
         * of it.  Which parts is the callee's statement about itself
         * ({@link ReferenceWrites}), and the key is the caller's
         * aggregate root.</p>
         */
        final Map<TacOperand.TacVar, Set<Integer>> refFieldsWritten =
                new HashMap<>();

        /**
         * R449: the caller's objects whose content a callee may change in
         * a way this program cannot see.
         *
         * <p>Two reasons: the callee lives in another translation unit
         * (so the program does not contain it), or the callee writes the
         * object as a whole (so nothing is known about the fields).</p>
         */
        final Set<TacOperand.TacVar> refContentUnknown = new HashSet<>();

        /**
         * R449: the caller's objects that a callee was given and did NOT
         * write through.
         *
         * <p>The judgement is a MUST one: the content counts as defined
         * only when EVERY call site that got the object wrote it, so a
         * call site that did not write it keeps the object undefined.</p>
         */
        final Set<TacOperand.TacVar> refNotWritten = new HashSet<>();

        /**
         * R453 (R451's table, generalised): the OBJECT a value was read out
         * of - and WHICH ELEMENT of it.
         *
         * <p>A value that comes out of {@code *(gep(arr, i))} lives in
         * the object's storage - not in the load's own storage.  R453
         * adds the second half: the read is of the element at index
         * {@code i}, so "was this element written" needs the index and
         * the place the access happened.</p>
         *
         * <p>The key is the VERSIONED name of the loaded variable.</p>
         */
        final Map<String, ObjectRead> objectReads = new HashMap<>();

        /**
         * R453: the objects that were WRITTEN to, and WHICH ELEMENTS
         * each write covered.
         *
         * <p>An object's storage holds nothing until something stores
         * into it - but a write into element 3 does not define element
         * 7.  So the table carries the index interval every write
         * covered.</p>
         */
        final Map<TacOperand.TacVar, List<IndexRange>> objectWriteRanges =
                new HashMap<>();

        /**
         * R451 (R450's table, generalised): the objects whose contents
         * are NOT KNOWABLE in this function.
         *
         * <p>{@code strcpy(a, "x")} and {@code fill(a)} write into the
         * object without a {@code Store} in this function.  The storage
         * may well be defined - but this function cannot say so, so the
         * answer is UNKNOWN, and UNKNOWN is not a finding.</p>
         */
        final Set<TacOperand.TacVar> unknownObjectRoots = new HashSet<>();

        /**
         * R451: the objects that reach a MERGE (a phi), by the phi's
         * versioned name.
         *
         * <p>A write whose address chain goes through a merge is a write
         * we cannot attribute: the merge may have carried the object.
         * So the objects behind a merge are "possibly written" - which
         * is UNKNOWN, not a finding.</p>
         */
        final Map<String, Set<TacOperand.TacVar>> phiObjects = new HashMap<>();

        /**
         * R451: the calls and the VARIABLE each of them produced.
         *
         * <p>The definition table above is built from the instructions
         * that define a variable, and a call is not one of them - so a
         * call's result is not in it.  For the heap case that result IS
         * the object ({@code malloc} hands back the block), so the call
         * results get a table of their own.</p>
         */
        final Map<String, TacInstruction> callResults = new HashMap<>();
    }

    /**
     * R453: one read of an element of an object.
     *
     * <p>The object the value was read out of, the index it was read
     * at, the block the read happened in (the index's bounds are a
     * property of the place, not of the variable), and the interval of
     * indices the read can have - {@code null} when the path condition
     * says nothing about the index.</p>
     */
    private record ObjectRead(TacOperand.TacVar root, TacOperand index,
                              TacBasicBlock block, IndexRange range) { }

    /**
     * R453: the interval of element indices a write covered.
     *
     * <p>The bounds are INCLUSIVE.  A null lower bound means "no limit in
     * that direction" (unbounded below), a null upper bound means
     * unbounded above.  An interval that is unbounded above is the one
     * that covers every element - which is the conservative direction:
     * the analysis then never claims that an element was left out.</p>
     */
    private record IndexRange(Long lo, Long hi) {

        /** The interval that covers every index. */
        static final IndexRange EVERY = new IndexRange(null, null);

        /** Whether this interval reaches the top (its upper bound is open). */
        boolean reachesTop() {
            return hi == null;
        }
    }

    /**
     * R453: the element an access addresses - its index and its base.
     *
     * <p>The base is what the element count is asked about: a stack
     * array's length is in the IR, a heap block's is not.</p>
     */
    private record ElementAccess(TacOperand index, TacOperand base) { }

    /**
     * R614: the per-function index, built on first use and cached on
     * the function state.
     */
    private static FnIndex indexOf(DfaFunctionState fs) {
        return fs.scratch(INDEX_KEY, FnIndex.class, () -> buildIndex(fs));
    }

    /**
     * R614: build the per-function index.
     *
     * <p>Three passes:</p>
     * <ol>
     *   <li>the definition map (first definition per name, matching the
     *       scan order the old {@code findDefinition} used), the
     *       aggregate-consumer set, and the initialisation evidence
     *       (base cases + definition-chain edges);</li>
     *   <li>the field-write map, which needs the definition map to
     *       resolve a variable's root;</li>
     *   <li>the breadth-first search that turns the evidence graph
     *       into the set of initialised variables.</li>
     * </ol>
     */
    private static FnIndex buildIndex(DfaFunctionState fs) {
        return buildIndex(fs.function(), fs);
    }

    /**
     * R447: the index of a function that has no call graph to consult
     * (the equivalence test's hook builds one on its own).
     */
    private static FnIndex buildIndex(TacFunction fn) {
        return buildIndex(fn, null);
    }

    /**
     * R447: the call sites of the function being indexed, by
     * instruction.
     *
     * <p>The call graph is the ONE resolver of "which function does
     * this call reach", and the checker has to agree with it: a
     * call-graph-wide name lookup would answer a different question
     * than the one the rest of the engine asks.</p>
     */
    private static Map<TacInstruction, List<CallSite>> callSitesOf(
            DfaFunctionState fs) {
        Map<TacInstruction, List<CallSite>> out = new HashMap<>();
        if (fs == null || fs.callGraph() == null) return out;
        for (CallSite site : fs.callGraph().callSitesFrom(fs.functionId())) {
            TacInstruction ins = site.callInstruction();
            if (ins == null) continue;
            out.computeIfAbsent(ins, k -> new ArrayList<>()).add(site);
        }
        return out;
    }

    /**
     * R447: does the callee of {@code c} write through the reference
     * parameter that {@code c}'s argument at {@code argIndex} is bound
     * to?
     *
     * <p>The binding is by POSITION: the argument at index i is the
     * callee's formal parameter i.  The callee's statement about itself
     * ({@link ReferenceWrites}) says whether that parameter is written
     * through.</p>
     *
     * <p>A callee the program does not contain - a library function, an
     * unresolved indirect call - is taken to take its arguments BY
     * VALUE: the C ABI passes them by value, and a C++ reference
     * parameter needs a function of the program, which the program
     * would then contain.  So an unknown callee cannot write through
     * the caller's variable, and the caller's variable stays
     * uninitialised.</p>
     */
    private static boolean calleeWritesThrough(DfaFunctionState fs,
                                                Map<TacInstruction, List<CallSite>> sites,
                                                TacInstruction.Call c,
                                                int argIndex) {
        if (fs == null || sites == null) return false;
        List<CallSite> at = sites.get(c);
        if (at == null) return false;
        for (CallSite site : at) {
            for (GlobalFunctionId id : site.candidates()) {
                TacFunction callee = fs.store().function(id).orElse(null);
                if (callee == null) continue;
                if (ReferenceWrites.writesThrough(callee, argIndex)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * R614: build the per-function index.
     *
     * @param fn the function
     * @param fs the function's state, or null when there is no call
     *           graph to consult
     */
    private static FnIndex buildIndex(TacFunction fn,
                                      DfaFunctionState fs) {
        FnIndex idx = new FnIndex();
        Map<TacInstruction, List<CallSite>> sites = callSitesOf(fs);
        Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
        // R455: the STACK allocator's result is a DEFINED pointer - the
        // address it hands back is as defined as the one `malloc` hands
        // back.  So the stack allocator belongs to the VALUE base cases
        // exactly like the heap one, and the read of an element of the
        // block is not a read of an uninitialised ADDRESS.
        //
        // The union is LOCAL to this checker on purpose: the shared
        // `alloc` family is read by the leak and free checkers as well,
        // and adding the macro spelling to it would move those families
        // - which this round does not measure.
        Set<String> valueAllocs = new HashSet<>(alloc);
        valueAllocs.addAll(STACK_ALLOC_FAMILY);
        // R453: the index bounds of the accesses - the reader that answers
        // "which indices can this access have".  It lives in the program's
        // table, so it is computed once per function and shared with the
        // other checkers that need it.
        IndexBounds bounds = fs == null ? null
                : fs.context().programTables().indexBounds(fn);

        Set<String> baseCases = new HashSet<>();
        Set<String> callTargets = new HashSet<>();
        Set<String> allocaNames = new HashSet<>();
        Set<String> uninitSentinels = new HashSet<>();
        List<TacInstruction.InsertValue> inserts = new ArrayList<>();
        // R454: the block of every insert - the PLACE of the write, and
        // the place is what the path condition bounds.
        Map<TacInstruction, TacBasicBlock> insertBlocks = new HashMap<>();

        // R237: the receiver of a member function is initialised by the
        // caller, exactly like a parameter.  It is not one of the
        // declared parameters - the arguments are bound to those by
        // position - so the rule that skips the parameters has to be
        // extended to it, or every read of a member of `this` would be
        // reported as a read of an uninitialised object.
        TacOperand.TacVar receiver = fn.receiverParameter();
        if (receiver != null) {
            baseCases.add(receiver.name());
        }

        // R238: the objects that `new` allocated.  A member call on one
        // of them is the constructor, and the constructor is what fills
        // the object in - so a member of it is not an uninitialised
        // read.  Without this, every read of a member of a freshly
        // allocated object was reported as a read of an uninitialised
        // object, because the object lives in memory now and the read
        // goes through it.
        Set<String> allocated = new HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Alloc al) {
                    allocated.add(((TacOperand.TacVar) al.target()).name());
                }
            }
        }

        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                // Definition map: the first instruction that targets a
                // name wins, exactly like the old linear findDefinition.
                TacOperand target = insTarget(ins);
                if (target instanceof TacOperand.TacVar tv) {
                    idx.defByName.putIfAbsent(tv.name(), ins);
                    // R449: the same definition, keyed by the VERSIONED
                    // name, so that the field chain can walk the SSA
                    // versions apart.
                    idx.defByVersion.putIfAbsent(tv.toString(), ins);
                }
                // R451: a call's RESULT - the definition table does not
                // carry it (a call is not one of the instructions that
                // define a variable), and for the heap case that result
                // IS the object.
                if (ins instanceof TacInstruction.Call call
                        && call.target() instanceof TacOperand.TacVar cv) {
                    idx.callResults.putIfAbsent(cv.toString(), call);
                }
                // Aggregate consumers.
                if (ins instanceof TacInstruction.ExtractValue ev
                        && ev.aggregate() instanceof TacOperand.TacVar av) {
                    idx.aggregateConsumers.add(av.name());
                }
                if (ins instanceof TacInstruction.MemberLoad ml
                        && ml.base() instanceof TacOperand.TacVar bv) {
                    idx.aggregateConsumers.add(bv.name());
                }
                // An explicit write initialises the variable.
                if (ins instanceof TacInstruction.Store st
                        && st.address() instanceof TacOperand.TacVar sv) {
                    baseCases.add(sv.name());
                }
                // A stack slot exists; it only counts as an
                // initialisation when the variable is never assigned
                // the UNINIT sentinel afterwards.
                if (ins instanceof TacInstruction.Alloca a) {
                    allocaNames.add(a.target().name());
                }
                // R448: a call's RESULT is a value the callee produced,
                // so the variable that holds it holds a DEFINED VALUE.
                //
                // That is the VALUE question, and it is a different
                // question from the one the other patterns ask.  An
                // allocation returns a defined pointer and UNINITIALISED
                // storage, so the call's result says nothing about the
                // storage behind it - and the Juliet CWE-457
                // `*_array_alloca_no_init` family is exactly that: a
                // buffer that was allocated and never written.  The value
                // set and the storage set therefore have different base
                // cases, and the call's target is a base case of the VALUE
                // set only.
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar dst) {
                    callTargets.add(dst.name());
                    // malloc / calloc / ... and the output-buffer sources
                    // are also evidence that the STORAGE behind the
                    // pointer is initialised - the pre-R448 rule, kept
                    // exactly as it was.
                    String callee = calleeNameOf(c.function());
                    if (matchesAnyPrefix(callee, valueAllocs)
                            || isOutputBufferSource(callee)) {
                        baseCases.add(dst.name());
                    }
                }
                // R238: a member call works on the object the receiver
                // names.  When that object is one `new` allocated, the
                // call is the constructor - and the constructor is what
                // initialises the object.
                if (ins instanceof TacInstruction.Call c
                        && c.receiver() instanceof TacOperand.TacVar rv
                        && allocated.contains(rv.name())) {
                    baseCases.add(rv.name());
                }
                // R447: the callee may write THROUGH a reference
                // parameter, and that write lands in the caller's
                // object.  The argument at position i is the callee's
                // formal parameter i.
                if (ins instanceof TacInstruction.Call c) {
                    List<TacOperand> args = c.arguments();
                    for (int i = 0; i < args.size(); i++) {
                        if (!(args.get(i) instanceof TacOperand.TacVar av)) {
                            continue;
                        }
                        if (calleeWritesThrough(fs, sites, c, i)) {
                            idx.writtenThrough.add(av.name());
                        }
                    }
                }
                // Cast / Assign: a constant initialiser, or a value
                // derived from another variable.
                if (ins instanceof TacInstruction.Cast ca
                        && ca.target() instanceof TacOperand.TacVar cd) {
                    if (ca.source() instanceof TacOperand.TacConst tc) {
                        if (tc.value() != TacOperand.TacConst.UNINIT) {
                            baseCases.add(cd.name());
                        }
                    } else if (ca.source() instanceof TacOperand.TacVar cs) {
                        addSource(idx, cd.name(), cs.name(), EDGE_COST_DIRECT);
                    }
                }
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar ad) {
                    // R449: an assignment to the WHOLE object gives the
                    // aggregate's contents a value.  The slot alone does
                    // not - the slot exists, its contents do not.
                    idx.wholeAssigned.add(ad.name());
                    if (asg.source() instanceof TacOperand.TacConst tc) {
                        if (tc.value() == TacOperand.TacConst.UNINIT) {
                            uninitSentinels.add(ad.name());
                        } else {
                            baseCases.add(ad.name());
                        }
                    } else if (asg.source() instanceof TacOperand.TacVar as) {
                        addSource(idx, ad.name(), as.name(), EDGE_COST_DIRECT);
                    }
                }
                // A merge inherits from its incoming values.
                if (ins instanceof TacInstruction.Phi ph
                        && ph.target() instanceof TacOperand.TacVar pd) {
                    addIncoming(idx, pd.name(), ph.incoming());
                }
                if (ins instanceof TacInstruction.LoopPhi lp
                        && lp.target() instanceof TacOperand.TacVar ld) {
                    addIncoming(idx, ld.name(), lp.incoming());
                }
                if (ins instanceof TacInstruction.InsertValue iv) {
                    inserts.add(iv);
                    insertBlocks.put(iv, block);
                }
            }
        }

        // An Alloca without an UNINIT sentinel counts as an
        // initialisation; the old code returned "initialised" for it.
        for (String name : allocaNames) {
            if (!uninitSentinels.contains(name)) {
                baseCases.add(name);
            }
        }

        // Pass 2: the field-write map. Needs the definition map to
        // resolve a variable's root.
        //
        // R454: the map carries the ELEMENT RANGE every write covered,
        // not just the field ordinal.  The aggregate of an insert is the
        // LOADED element; the address of that load is the GEP that
        // names the element, so the element - and the interval it can
        // have - is on both sides of the comparison.
        for (TacInstruction.InsertValue iv : inserts) {
            if (iv.indices() == null || iv.indices().isEmpty()) continue;
            if (!(iv.aggregate() instanceof TacOperand.TacVar ivAgg)) continue;
            TacOperand.TacVar root = findVarRoot(idx, ivAgg);
            if (root == null) continue;
            // A write whose element is not identifiable may have covered
            // EVERY element - the conservative direction.
            IndexRange range = IndexRange.EVERY;
            TacOperand address = loadAddressOf(idx, ivAgg);
            if (address != null) {
                range = writeRange(idx, address, insertBlocks.get(iv), bounds);
            }
            idx.fieldWriteRanges
               .computeIfAbsent(root, k -> new HashMap<>())
               .computeIfAbsent(iv.indices().get(0), k -> new ArrayList<>())
               .add(range);
        }

        // Pass 2b (R454): the READ side of the field comparison - which
        // elements a field read can reach.
        //
        // The aggregate of an extract is the loaded element too, and its
        // address is the same GEP the write side reads, so the two sides
        // name the same place.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.ExtractValue ev)) continue;
                if (!(ev.aggregate() instanceof TacOperand.TacVar av)) continue;
                TacOperand address = loadAddressOf(idx, av);
                if (address == null) continue;
                IndexRange range = readRangeOf(idx, address, block, bounds);
                if (range != null) {
                    idx.fieldReadRanges.put(av.toString(), range);
                }
            }
        }

        // Pass 3: resolve the evidence graph.
        //
        // Reverse edges: source name -> the names derived from it,
        // each with the depth cost of that edge.
        Map<String, Map<String, Integer>> edgeCost = new HashMap<>();
        for (Map.Entry<String, Map<String, Integer>> e : idx.sources.entrySet()) {
            for (Map.Entry<String, Integer> s : e.getValue().entrySet()) {
                edgeCost.computeIfAbsent(s.getKey(), k -> new HashMap<>())
                        .put(e.getKey(), s.getValue());
            }
        }
        idx.initialized.addAll(resolveReachable(baseCases, edgeCost));

        // Pass 4 (R448): the CALLER's object.
        //
        // A local that was read through a parameter is a COPY of the
        // caller's object, so the caller's state decides whether it holds
        // a value.  The two passes have to run in this order: the first
        // one needs the definition map, the second one needs the evidence
        // graph and produces one more base case.
        collectReadThroughParams(fn, idx);
        Set<String> valueBaseCases = new HashSet<>(baseCases);
        valueBaseCases.addAll(callTargets);
        applyCallerState(fs, idx, valueBaseCases);

        // Pass 4b (R449): what a CALLEE does to the caller's object when
        // the caller hands it over through a reference parameter.  The
        // caller's own writes are already in the index; this pass adds the
        // ones the callee makes.
        collectReferenceWrites(fs, idx, sites);

        // Pass 4c (R450/R451): the OBJECTS - which of them were read out
        // of, which of them were written into, and which of them are not
        // knowable here.  R453 adds the ELEMENT: which index a read is
        // of, and which indices a write covered.
        collectStorages(fn, idx, bounds);

        // Pass 5 (R448): the VALUE question.  Its base cases are the
        // storage ones plus every call's result plus the locals the
        // caller initialised - and the answer is a different set, because
        // the questions are different.
        idx.valueInitialized.addAll(resolveReachable(valueBaseCases, edgeCost));
        return idx;
    }

    /**
     * R448: the names whose definition chain reaches one of the base
     * cases within the depth budget.
     *
     * <p>Shortest path from every variable to its nearest base case,
     * where the path weight is the depth cost of the edges. The
     * weights are 1 (a Cast / Assign source) and 2 (a merge
     * incoming value), so a bucketed Dijkstra over the depth budget
     * is exact and cheap.</p>
     */
    private static Set<String> resolveReachable(Set<String> baseCases,
                                                Map<String, Map<String, Integer>> edgeCost) {
        Map<String, Integer> distance = new HashMap<>();
        List<List<String>> buckets = new ArrayList<>();
        for (int i = 0; i <= MAX_INIT_CHAIN_DEPTH; i++) {
            buckets.add(new ArrayList<>());
        }
        for (String b : baseCases) {
            if (distance.putIfAbsent(b, 0) == null) {
                buckets.get(0).add(b);
            }
        }
        for (int d = 0; d <= MAX_INIT_CHAIN_DEPTH; d++) {
            for (String s : buckets.get(d)) {
                Integer known = distance.get(s);
                if (known == null || known != d) continue; // stale entry
                Map<String, Integer> back = edgeCost.get(s);
                if (back == null) continue;
                for (Map.Entry<String, Integer> e : back.entrySet()) {
                    int nd = d + e.getValue();
                    if (nd > MAX_INIT_CHAIN_DEPTH) continue;
                    Integer old = distance.get(e.getKey());
                    if (old == null || nd < old) {
                        distance.put(e.getKey(), nd);
                        buckets.get(nd).add(e.getKey());
                    }
                }
            }
        }
        return distance.keySet();
    }

    /**
     * R448: record the locals whose value was read THROUGH a parameter,
     * and the position of that parameter.
     *
     * <p>Two shapes, and they are the same fact:</p>
     * <ul>
     *   <li>{@code Load(d, param)} - the load reads the parameter's
     *       pointee, so {@code d} is a copy of what the caller pointed
     *       at;</li>
     *   <li>{@code Assign(d, x)} where {@code x} is such a load - the
     *       copy inherits the origin.</li>
     * </ul>
     *
     * <p>The second shape is a CHAIN, so the inheritance is a fixpoint:
     * {@code d = x; x = y; y = *param;} makes {@code d} a copy too.</p>
     */
    private static void collectReadThroughParams(TacFunction fn, FnIndex idx) {
        Map<String, Integer> paramPos = new HashMap<>();
        List<TacOperand.TacVar> params = fn.parameters();
        for (int i = 0; i < params.size(); i++) {
            paramPos.putIfAbsent(params.get(i).name(), i);
        }
        if (paramPos.isEmpty()) return;

        // the loads that read a parameter
        for (Map.Entry<String, TacInstruction> e : idx.defByName.entrySet()) {
            if (!(e.getValue() instanceof TacInstruction.Load ld)) continue;
            if (!(ld.address() instanceof TacOperand.TacVar addr)) continue;
            Integer pos = paramPos.get(addr.name());
            if (pos != null) idx.readThroughParam.putIfAbsent(e.getKey(), pos);
        }
        // the copies inherit the origin
        boolean changed = true;
        int guard = 0;
        while (changed && guard++ <= idx.sources.size() + 1) {
            changed = false;
            for (Map.Entry<String, Map<String, Integer>> e : idx.sources.entrySet()) {
                if (idx.readThroughParam.containsKey(e.getKey())) continue;
                for (String src : e.getValue().keySet()) {
                    Integer pos = idx.readThroughParam.get(src);
                    if (pos == null) continue;
                    idx.readThroughParam.put(e.getKey(), pos);
                    changed = true;
                    break;
                }
            }
        }
    }

    /**
     * R448: let the CALLER decide the value of a local that was read
     * through a parameter.
     *
     * <p>The binding is by POSITION: the argument at index i is the
     * callee's formal parameter i.  The argument has to be the ADDRESS of
     * the caller's object ({@code &data}); an argument that is a plain
     * pointer hands over the POINTEE, whose identity the caller does not
     * own as a local, and says nothing about it.</p>
     *
     * <p>The verdict is a MUST: the local counts as initialised only when
     * EVERY known call site hands over an object the caller initialised.
     * One call site that hands over an uninitialised object is enough to
     * leave the local uninitialised, and that is the direction the
     * finding belongs to - the caller is where the uninitialised object
     * lives.</p>
     *
     * <p>A callee with no known call site keeps the verdict it had: the
     * caller says nothing, so nothing changes.</p>
     */
    private static void applyCallerState(DfaFunctionState fs, FnIndex idx,
                                         Set<String> valueBaseCases) {
        if (fs == null || fs.callGraph() == null) return;
        if (idx.readThroughParam.isEmpty()) return;
        List<CallSite> sites = fs.callGraph().callSitesTo(fs.functionId());
        if (sites == null || sites.isEmpty()) return;

        GlobalVarScopes scopes = fs.context().programTables().scopes();
        Map<GlobalFunctionId, FnIndex> callerIndexes = new HashMap<>();
        // parameter position -> every known call site hands over an
        // initialised object
        Map<Integer, Boolean> every = new LinkedHashMap<>();
        for (CallSite site : sites) {
            if (!(site.callInstruction() instanceof TacInstruction.Call c)) continue;
            List<TacOperand> args = c.arguments();
            TacFunction callerFn = fs.store().function(site.caller()).orElse(null);
            if (callerFn == null) continue;
            FnIndex ci = callerIndexes.computeIfAbsent(site.caller(),
                    k -> buildIndex(callerFn, null));
            for (Map.Entry<String, Integer> e : idx.readThroughParam.entrySet()) {
                int pos = e.getValue();
                if (pos >= args.size()) continue;
                String obj = TacAddresses.rootVariable(args.get(pos));
                if (obj == null) continue;
                boolean init = callerObjectInitialised(callerFn, ci, obj,
                                                       scopes);
                Boolean prev = every.get(pos);
                every.put(pos, prev == null ? init : (prev && init));
            }
        }
        for (Map.Entry<String, Integer> e : idx.readThroughParam.entrySet()) {
            Boolean all = every.get(e.getValue());
            if (all != null && all) valueBaseCases.add(e.getKey());
        }
    }

    /**
     * R449: what a CALLEE does to the caller's object when the caller
     * hands it over through a reference parameter.
     *
     * <p>The caller cannot say what the callee does to its own object -
     * the callee's statement about itself decides it.  Three answers are
     * possible, and the caller needs all three:</p>
     *
     * <ul>
     *   <li>the callee writes FIELDS of the object =&gt; those fields
     *       have a value afterwards ({@code refFieldsWritten});</li>
     *   <li>the callee writes NOTHING through the parameter =&gt; the
     *       object keeps the content it had ({@code refNotWritten});</li>
     *   <li>the callee writes the object as a WHOLE, or the callee is
     *       not in this program =&gt; the content is UNKNOWN
     *       ({@code refContentUnknown}).</li>
     * </ul>
     *
     * <p>The "callee is not in this program" case is the Juliet flow 62
     * shape: the callee lives in ANOTHER translation unit, so the
     * program does not contain it and cannot say whether it took the
     * object by reference.  An unknown content is not a finding - the
     * engine does not manufacture a false positive out of what it cannot
     * see - so the caller's read of that object stays silent.</p>
     */
    private static void collectReferenceWrites(
            DfaFunctionState fs, FnIndex idx,
            Map<TacInstruction, List<CallSite>> sites) {
        if (fs == null || sites == null || sites.isEmpty()) return;
        for (Map.Entry<TacInstruction, List<CallSite>> e : sites.entrySet()) {
            TacInstruction call = e.getKey();
            if (!(call instanceof TacInstruction.Call c)) continue;
            List<TacOperand> args = c.arguments();
            for (int i = 0; i < args.size(); i++) {
                TacOperand arg = args.get(i);
                if (!(arg instanceof TacOperand.TacVar av)) continue;
                TacOperand.TacVar root = findVarRoot(idx, av);
                if (root == null) continue;
                // Only an AGGREGATE has the "slot vs contents" question;
                // a scalar's value is the value.
                boolean aggregate = isAggregateSlot(idx, fs.function(), root);
                for (CallSite site : e.getValue()) {
                    for (GlobalFunctionId id : site.candidates()) {
                        TacFunction callee = fs.store().function(id).orElse(null);
                        if (callee == null) {
                            // The callee is not in this program: it lives in
                            // another translation unit.  It may take the
                            // object by reference (a C++ reference
                            // parameter), and this program cannot say what
                            // it does with it.
                            if (aggregate) idx.refContentUnknown.add(root);
                            continue;
                        }
                        List<TacOperand.TacVar> params = callee.parameters();
                        if (i >= params.size()) continue;
                        TacOperand.TacVar p = params.get(i);
                        if (p == null) continue;
                        if (!(p.type()
                                instanceof io.github.maijunsec.fathom.tac.ir.TacType.Reference)) {
                            continue;   // by value: the callee gets a copy
                        }
                        if (ReferenceWrites.writesWholeThrough(callee, i)) {
                            idx.refContentUnknown.add(root);
                            continue;
                        }
                        Set<Integer> fields =
                                ReferenceWrites.fieldsWrittenThrough(callee, i);
                        if (fields.isEmpty()) {
                            idx.refNotWritten.add(root);
                        } else {
                            idx.refFieldsWritten
                                    .computeIfAbsent(root, k -> new HashSet<>())
                                    .addAll(fields);
                        }
                    }
                }
            }
        }
    }

    /**
     * R450: the array slots of the function - the ones a value was read
     * out of, and the ones that were written into.
     *
     * <p>An array local lowers to a stack slot:</p>
     *
     * <pre>
     *   int a[10];          -&gt;  a_0 = alloca int[10], a
     *   printIntLine(a[i]); -&gt;  gep_0 = gep a_1, i_1
     *                           load_0 = *(gep_0)
     * </pre>
     *
     * <p>The value that comes out of the load lives in the OBJECT's
     * storage - the object exists from the first instruction, and the
     * storage behind it holds nothing until something stores into it.
     * So the question about {@code load_0} is not "is the load
     * initialised" (it never is - a load has no value of its own) but
     * "was the OBJECT written into".</p>
     *
     * <p>R450 knew the stack array; R451 adds the heap allocation - the
     * same question about a different kind of storage.</p>
     */
    private static void collectStorages(TacFunction fn, FnIndex idx,
                                         IndexBounds bounds) {
        // The objects of this function, by BASE name - the escape pass
        // needs them to recognise an address-of constant (`&a`, `&a[0]`).
        Map<String, TacOperand.TacVar> byBaseName = new HashMap<>();
        // R451: the objects that reach a MERGE.  A write through the
        // merged variable cannot be attributed, so the objects behind a
        // merge are "possibly written".  This pass comes FIRST: the
        // write pass asks the table, so the table has to be there.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Phi phi)) continue;
                Set<TacOperand.TacVar> objects = new HashSet<>();
                for (TacInstruction.Phi.Incoming inc : phi.incoming()) {
                    if (!(inc.source() instanceof TacOperand.TacVar iv)) continue;
                    TacOperand.TacVar root = findVarRoot(idx, iv);
                    if (root != null && isStorageObject(fn, idx, root)) {
                        objects.add(root);
                    }
                }
                if (!objects.isEmpty()) {
                    idx.phiObjects.put(phi.target().toString(), objects);
                }
            }
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Load ld
                        && ld.target() instanceof TacOperand.TacVar lv) {
                    TacOperand.TacVar root = findVarRoot(idx, lv);
                    if (root != null && isStorageObject(fn, idx, root)) {
                        // R453: the read is of ONE element - keep the index
                        // and the place, so the write side can be compared
                        // in the same terms.
                        ElementAccess el = elementOf(idx, ld.address());
                        idx.objectReads.put(lv.toString(), new ObjectRead(
                                root, el == null ? null : el.index(),
                                block,
                                readRangeOf(idx, ld.address(), block, bounds)));
                        byBaseName.put(root.name(), root);
                    }
                    continue;
                }
                TacOperand address = null;
                TacOperand storedValue = null;
                if (ins instanceof TacInstruction.Store st) {
                    address = st.address();
                } else if (ins instanceof TacInstruction.ArrayStore as) {
                    address = as.base();
                    storedValue = as.value();
                } else if (ins instanceof TacInstruction.MemberStore ms) {
                    address = ms.base();
                    storedValue = ms.value();
                }
                if (address instanceof TacOperand.TacVar av) {
                    TacOperand.TacVar root = findVarRoot(idx, av);
                    if (root != null) {
                        if (isStorageObject(fn, idx, root)) {
                            // R453: the write covers an INTERVAL of the
                            // object's elements, not the whole object.
                            recordWrite(idx, root,
                                    writeRange(idx, address, block, bounds));
                            byBaseName.put(root.name(), root);
                        } else {
                            // R451: the write's chain went through a
                            // MERGE.  The merge may have carried the
                            // object, so the object may have been the
                            // one written => UNKNOWN, not a finding.
                            Set<TacOperand.TacVar> behind =
                                    idx.phiObjects.get(root.toString());
                            if (behind != null) {
                                idx.unknownObjectRoots.addAll(behind);
                            }
                        }
                    }
                }
                // R451: the object's ADDRESS went into a CONTAINER - a
                // struct member or an array element now holds it, and
                // somebody may write through that copy:
                //
                //   s.p = buf;  s.p[0] = 1;  use(buf[0]);
                //
                // The write above is not a write we can see, so the
                // object's contents are not knowable here.  The
                // container holds it in two shapes: a `MemberStore` /
                // `ArrayStore` (the front end's direct form) and an
                // `InsertValue` (the form the aggregate builder uses:
                // `h_1 = insertvalue h_0, buf, 0`).
                if (storedValue instanceof TacOperand.TacVar sv) {
                    TacOperand.TacVar root = findVarRoot(idx, sv);
                    if (root != null && isStorageObject(fn, idx, root)) {
                        idx.unknownObjectRoots.add(root);
                    }
                }
                if (ins instanceof TacInstruction.InsertValue iv
                        && iv.value() instanceof TacOperand.TacVar ivv) {
                    TacOperand.TacVar root = findVarRoot(idx, ivv);
                    if (root != null && isStorageObject(fn, idx, root)) {
                        idx.unknownObjectRoots.add(root);
                    }
                }
                // R450: the WHOLE array written at once.  `char a[10] =
                // "hello";` lowers to `a_0 = "hello"` - an Assign whose
                // target is the slot itself, not a store into an element.
                if (ins instanceof TacInstruction.Assign as
                        && as.target() instanceof TacOperand.TacVar tv
                        && isStorageObject(fn, idx, tv)) {
                    // R453: the whole object ⇒ every element is covered.
                    recordWrite(idx, tv, IndexRange.EVERY);
                    byBaseName.put(tv.name(), tv);
                }
            }
        }
        // R450: the object may be written THROUGH a call - the callee gets
        // the address and fills the storage in, and the write is not a
        // `Store` in this function:
        //
        //   char a[64];  strcpy(a, "x");  use(a[0]);
        //   int  a[10];  fill(a);        use(a[0]);
        //
        // The first pass cannot see that write, so the storage looks empty
        // and the read would be reported - a false positive on a correct
        // program.  The object's address ESCAPED to the callee, so what the
        // storage holds is not knowable here: that is UNKNOWN, and UNKNOWN
        // is not a finding.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                for (TacOperand arg : call.arguments()) {
                    TacOperand.TacVar root = writtenThroughRoot(idx, arg, byBaseName);
                    if (root != null) {
                        idx.unknownObjectRoots.add(root);
                    }
                }
            }
        }
    }

    /**
     * R453: the interval of element indices a write covered.
     *
     * <p>The bounds come from the path condition at the place of the
     * access ({@link IndexBounds}): in a canonical loop the condition
     * of the loop header is the fact that bounds the index, so
     *
     * <pre>
     *   for (i = 0; i &lt; 5; i++) a[i] = i;   // covers the indices 0..4
     *   for (i = 0; i &lt; 10; i++) use(a[i]);  // reads the indices 0..9
     * </pre>
     *
     * <p>is exactly the difference the Juliet "partial initialisation"
     * family is made of.</p>
     *
     * <p>Everything the analysis cannot pin down gets the interval that
     * covers EVERY index - a write through a pointer, a write to a
     * field, a write whose index the path condition says nothing
     * about.  That is the conservative direction: the analysis then
     * never claims that an element was left out.</p>
     */
    private static IndexRange writeRange(FnIndex idx, TacOperand address,
                                         TacBasicBlock block,
                                         IndexBounds bounds) {
        ElementAccess el = elementOf(idx, address);
        if (el == null || bounds == null) return IndexRange.EVERY;
        IndexBounds.Bounds b = bounds.boundsAt(block, el.index());
        if (b == null || b.isEmpty()) return IndexRange.EVERY;
        return rangeOf(bounds, el, b);
    }

    /**
     * R453: the interval of element indices a READ can have, or
     * {@code null} when the path condition says nothing about it.
     *
     * <p>A {@code null} answer means "the index of this read is not
     * known" - and then the analysis does not compare the read with the
     * writes at all: the object was written into, and whether THIS
     * element was among the written ones is beyond what the facts
     * support.  That is the conservative direction.</p>
     */
    private static IndexRange readRangeOf(FnIndex idx, TacOperand address,
                                          TacBasicBlock block,
                                          IndexBounds bounds) {
        ElementAccess el = elementOf(idx, address);
        if (el == null || bounds == null) return null;
        IndexBounds.Bounds b = bounds.boundsAt(block, el.index());
        if (b == null || b.isEmpty()) return null;
        return rangeOf(bounds, el, b);
    }

    /**
     * R453: the element an access addresses - its index and its base.
     *
     * <p>Only a ONE-dimensional element access names an index this
     * analysis can speak about: {@code a[i]} lowers to a GEP with a
     * single index.  A multi-dimensional access
     * ({@code a[i][j]}) names a place, not an interval - the analysis
     * does not model it, and a multi-dimensional access is therefore
     * treated as "no index known".</p>
     */
    private static ElementAccess elementOf(FnIndex idx, TacOperand address) {
        if (!(address instanceof TacOperand.TacVar av)) return null;
        TacInstruction def = idx.defByVersion.get(av.toString());
        if (!(def instanceof TacInstruction.GetElementPtr gep)) return null;
        List<TacOperand> indices = gep.indices();
        if (indices.size() != 1) return null;
        return new ElementAccess(indices.get(0), gep.base());
    }

    /**
     * R453: the interval of the element indices, clamped to the elements
     * that EXIST.
     *
     * <p>The lower end is clamped to 0: an index below 0 addresses no
     * element of the object - it is an out-of-bounds access, not an
     * uninitialised element - so it must not be counted as "an element
     * nobody wrote".</p>
     *
     * <p>The upper end is clamped to the last element when the object's
     * length is known - a stack array's length is in the IR (the
     * {@code Alloca}'s type).  When the length is not known (a heap
     * block), the upper end stays open: that is a leave-behind.</p>
     */
    private static IndexRange rangeOf(IndexBounds bounds, ElementAccess el,
                                      IndexBounds.Bounds b) {
        Long hi = b.upper();
        if (hi == null) {
            // The index may be any value: the access may have addressed
            // any element.  That is the conservative direction - nothing
            // can be said about the element it missed.
            return IndexRange.EVERY;
        }
        Long lo = b.lower();
        if (lo == null || lo < 0L) lo = 0L;
        Long count = bounds.elementCount(el.base());
        if (count != null && count > 0L) {
            long last = count - 1L;
            if (hi > last) hi = last;
        }
        if (lo > hi) return IndexRange.EVERY;
        return new IndexRange(lo, hi);
    }

    /**
     * R453: record that a write covered an interval of an object's
     * elements.
     */
    private static void recordWrite(FnIndex idx, TacOperand.TacVar root,
                                    IndexRange range) {
        idx.objectWriteRanges.computeIfAbsent(root,
                k -> new ArrayList<>()).add(range);
    }

    /**
     * R453: whether the writes covered the WHOLE interval the read can
     * have.
     *
     * <p>Both intervals are inclusive and clamped to the elements that
     * exist.  A read interval that is NOT covered means: there is an
     * element the read can reach that nobody wrote - and that element
     * still holds whatever was there before.</p>
     */
    private static boolean coveredBy(List<IndexRange> writes,
                                      IndexRange read) {
        long rlo = read.lo() == null ? 0L : read.lo();
        long rhi = read.hi();
        if (rhi < rlo) return true;
        List<long[]> spans = new ArrayList<>();
        for (IndexRange w : writes) {
            long wlo = w.lo() == null ? 0L : w.lo();
            long whi = w.hi();
            spans.add(new long[] { wlo, whi });
        }
        spans.sort((a, b) -> Long.compare(a[0], b[0]));
        long cursor = rlo;
        for (long[] s : spans) {
            if (s[1] < cursor) continue;        // ends before the cursor
            if (s[0] > cursor) return false;     // a gap
            if (s[1] > cursor) cursor = s[1];
            if (cursor >= rhi) return true;      // the whole range is covered
        }
        return cursor >= rhi;
    }

    /**
     * R451: the object a call argument can WRITE THROUGH, or
     * {@code null}.
     *
     * <p>Two shapes carry a write-through:</p>
     * <ul>
     *   <li>a POINTER argument whose def chain leads back to the object -
     *       {@code data = a; fill(data);};</li>
     *   <li>an ADDRESS-OF constant naming the object - {@code fill(&a);}
     *       and {@code fill(&a[0]);}.</li>
     * </ul>
     *
     * <p>A plain VALUE argument does not: {@code use(a[0])} hands over the
     * element, and the element's value is the caller's business.</p>
     */
    private static TacOperand.TacVar writtenThroughRoot(
            FnIndex idx, TacOperand arg,
            Map<String, TacOperand.TacVar> byBaseName) {
        if (arg instanceof TacOperand.TacVar av) {
            io.github.maijunsec.fathom.tac.ir.TacType t = av.type();
            boolean carriesAnAddress =
                    t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Pointer
                            || t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Array;
            if (!carriesAnAddress) return null;
            return findVarRoot(idx, av);
        }
        String base = io.github.maijunsec.fathom.tac.ir.TacAddresses
                .rootVariable(arg);
        if (base == null) return null;
        return byBaseName.get(base);
    }

    /**
     * R451: does {@code v} name an object with its OWN storage?
     *
     * <p>Two kinds, and the question about them is the same - "was this
     * storage written into?":</p>
     * <ul>
     *   <li>R450: a stack ARRAY SLOT - the slot exists from the first
     *       instruction, but its contents do not;</li>
     *   <li>R451: a HEAP ALLOCATION - the call's result IS a fresh
     *       object, and nothing has written into it yet.</li>
     * </ul>
     *
     * <p>The heap family is read from the sink-family table
     * ({@code heap.uninit-alloc} - the allocators whose result is
     * uninitialised memory), and R455 adds the STACK one
     * ({@code stack.uninit-alloc}): the question about the block behind
     * an {@code alloca} is the same question, and the answer is the same
     * too - the program has to fill the block in before it reads it.
     * Before R455 the stack allocator was judged by a BOOLEAN criterion
     * ("was the block written into at all"), so a block whose first half
     * was written and whose whole length was read was taken to be
     * initialised - the Juliet CWE-457 {@code *_array_alloca_partial_init}
     * family was silent for exactly that reason.  The C++ {@code new} is
     * not a call at all - it lowers to an {@code Alloc} instruction - so
     * it is not in scope here either.</p>
     *
     * <p>R456: the C++ {@code new} IS in scope now.  It is neither a
     * stack slot nor a call, so it was in neither branch - and the
     * block behind it never reached the interval criterion.  What the
     * branch needs is not "is this an allocation" but "are the
     * ELEMENTS of this allocation uninitialised storage", which is
     * three facts: it is an array allocation, the front end read the
     * initialiser fact and the allocation did not give the elements a
     * value, and the element type is a scalar.  See
     * {@link #isUninitialisedNewStorage}.</p>
     */
    private static boolean isStorageObject(TacFunction fn, FnIndex idx,
                                           TacOperand.TacVar v) {
        if (isArraySlot(fn, idx, v)) return true;
        TacInstruction def = idx.defByVersion.get(v.toString());
        if (def == null) def = idx.callResults.get(v.toString());
        // R456: the C++ `new` lowers to an Alloc instruction - neither
        // a stack slot nor a call - so it was in neither branch below,
        // and the block behind it never reached the interval criterion:
        // a block whose first half was written and whose whole length
        // was read was taken to be initialised.
        if (def instanceof TacInstruction.Alloc alloc) {
            return isUninitialisedNewStorage(alloc, v);
        }
        if (!(def instanceof TacInstruction.Call call)) return false;
        String name = calleeNameOf(call.function());
        if (name == null) return false;
        return HEAP_ALLOC_FAMILY.contains(name)
                || STACK_ALLOC_FAMILY.contains(name);
    }

    /**
     * R456: is the block behind a C++ {@code new} a block of
     * UNINITIALISED elements?
     *
     * <p>Three facts, and all three have to say yes:</p>
     * <ol>
     *   <li>the allocation is an ARRAY one - a single {@code new T} is
     *       one object, not a block of elements;</li>
     *   <li>the front end read the initialiser fact and the allocation
     *       did NOT give its elements a value - so a scalar element
     *       holds an indeterminate value (that is what C++'s default
     *       initialisation means for a scalar);</li>
     *   <li>the element type is a SCALAR - for a class element the
     *       default constructor decides what the members hold, and that
     *       is not knowable here, so the answer is "not known", and
     *       "not known" is not a finding.</li>
     * </ol>
     *
     * <p>★ The ADDRESS question is a separate one: the pointer a {@code new}
     * hands back is defined whether the elements are zero or garbage.  But
     * the address path may only be closed when somebody ELSE answers the
     * content question - and for an array that is always the case (the
     * object mechanism for a scalar element, the field check for a class
     * element, "the elements are zero" for a value-initialised one),
     * while for a single object it is not.  See
     * {@link #isNewAllocationRoot}.</p>
     */
    private static boolean isUninitialisedNewStorage(TacInstruction.Alloc alloc,
                                                     TacOperand.TacVar v) {
        Boolean initialised = alloc.valueInitialised();
        // "Not known" is NOT "not initialised": a front end that could
        // not read the fact (the clang side) leaves it unknown, and the
        // conservative reading of "unknown" is "say nothing".
        if (initialised == null || initialised) return false;
        if (!isArrayAllocation(alloc)) return false;
        return isScalarElementType(elementTypeOf(v));
    }

    /**
     * R456: is this allocation an ARRAY one?  The front end puts the
     * dimension in the type name ({@code int[10]}, {@code int[]}).
     */
    private static boolean isArrayAllocation(TacInstruction.Alloc alloc) {
        String tn = alloc.typeName();
        return tn != null && tn.indexOf('[') >= 0;
    }

    /**
     * R456: the type of the ELEMENTS of the block.
     *
     * <p>The target's type carries it when the front end could map it:
     * {@code Pointer(Array(int, 10))} for an array whose size is a
     * constant, {@code Pointer(int)} for one whose size is not (the
     * dimension is then in the type name only).</p>
     */
    private static TacType elementTypeOf(TacOperand.TacVar v) {
        TacType t = v.type();
        if (t instanceof TacType.Pointer p) {
            TacType pointee = p.pointee();
            if (pointee instanceof TacType.Array arr) return arr.element();
            return pointee;
        }
        return null;
    }

    /**
     * R456: is {@code t} a scalar?  {@code TacType.UNKNOWN} is a
     * Primitive whose size is zero, and a type the front end could not
     * map is not a scalar - it is not known.
     */
    private static boolean isScalarElementType(TacType t) {
        if (t == null) return false;
        if (t instanceof TacType.Primitive p) return p.sizeBytes() > 0;
        if (t instanceof TacType.Enum e) return e.sizeBytes() > 0;
        return false;
    }

    /**
     * R456: is the block behind {@code v} one a {@code new} allocated?
     *
     * <p>The ADDRESS such an allocation hands back is DEFINED - the
     * object exists (or the program threw) - so a read of an element of
     * the block is a read of its CONTENT, not of its address.  The old
     * rule blamed the address, which is why the C++ families
     * {@code *_array_new_*} were reported as "load from uninitialized
     * local: gep_0" - a mis-attribution, because {@code gep_0} is
     * {@code data + i} and {@code data} is a pointer the program holds.
     * </p>
     *
     * <p>The root is found by the SAME walk the object mechanism uses,
     * so the two agree on which variable names the block.</p>
     */
    private static boolean isNewAllocationRoot(FnIndex index,
                                                TacOperand.TacVar v) {
        TacOperand.TacVar root = findVarRoot(index, v);
        if (root == null) return false;
        TacInstruction def = index.defByVersion.get(root.toString());
        if (!(def instanceof TacInstruction.Alloc alloc)) return false;
        // ★ Only an ARRAY allocation.  For a single object the read of
        //   a member is judged by the LOAD pattern itself - there is no
        //   field pattern for `p->v` when it lowers to a plain load -
        //   so closing the address path there would lose the report
        //   (R238's gate test pins exactly that: an allocated object
        //   that no constructor ran on is still uninitialised).
        //   For an ARRAY, somebody else answers the content question:
        //   the object mechanism (a scalar element) or the field check
        //   (a class element) - and for a value-initialised array the
        //   answer is "the elements are zero".
        return isArrayAllocation(alloc);
    }

    /**
     * R450: is {@code v} the SLOT of an array local?
     *
     * <p>Three facts, and all three have to hold: the definition is an
     * {@code Alloca} (a stack slot), the type is an array, and the
     * storage duration is not STATIC (a static array is zero-initialised
     * before the program starts).</p>
     */
    private static boolean isArraySlot(TacFunction fn, FnIndex idx,
                                      TacOperand.TacVar v) {
        if (fn != null
                && fn.localStorage().get(v.name())
                        == TacFunction.StorageDuration.STATIC) {
            return false;
        }
        TacInstruction def = idx.defByVersion.get(v.toString());
        if (!(def instanceof TacInstruction.Alloca a)) return false;
        if (a.staticLocal()) return false;
        return a.target().type()
                instanceof io.github.maijunsec.fathom.tac.ir.TacType.Array;
    }

    /**
     * R448: did the CALLER give the object a value?
     *
     * <p>Four ways to know, and they all say "yes":</p>
     * <ul>
     *   <li>the caller's own evidence table says the object was
     *       written;</li>
     *   <li>the object is one of the caller's PARAMETERS - the caller
     *       received a value (the R174 C-ABI rule);</li>
     *   <li>the object has STATIC storage duration - it is
     *       zero-initialised before the program starts;</li>
     *   <li>the object is a file-scope variable - it is zero-initialised
     *       too.</li>
     * </ul>
     *
     * <p>The last one needs a reader of its own.  The front end's
     * {@code globalRefs()} table records the file-scope variables the
     * function <em>uses</em>, and taking an object's ADDRESS is not a
     * use - so a caller that only hands {@code &g_data} to the callee
     * leaves no trace there, and the object looked like one the caller
     * never wrote.  The program's scope table
     * ({@link GlobalVarScopes}) is the reader that answers it, and it
     * is the same vocabulary the taint side uses for a file-scope
     * object.</p>
     *
     * <p>The order matters: a name the caller DECLARES is the caller's
     * own object, and a local that shadows a file-scope variable of the
     * same name is a different object - so the declaration table is
     * asked before the scope table, and a declared AUTOMATIC local ends
     * the question (the caller's evidence table already said no).</p>
     */
    private static boolean callerObjectInitialised(TacFunction fn,
                                                   FnIndex index,
                                                   String name,
                                                   GlobalVarScopes scopes) {
        if (fn == null || name == null || name.isEmpty()) return false;
        if (index.valueInitialized.contains(name)) return true;
        for (TacOperand.TacVar p : fn.parameters()) {
            if (p.name().equals(name)) return true;
        }
        TacFunction.StorageDuration storage = fn.localStorage().get(name);
        if (storage == TacFunction.StorageDuration.STATIC) {
            return true;
        }
        if (storage == TacFunction.StorageDuration.AUTOMATIC) {
            // the caller declares the name: it is the caller's own
            // object, and the caller's evidence table already said the
            // caller never gave it a value.
            return false;
        }
        // R448: the caller does not declare the name - it may be a
        // file-scope object of the caller's file, which has static
        // storage duration and is zero-initialised before the program
        // starts.
        if (scopes != null && scopes.keyOfInFunction(fn.name(), name) != null) {
            return true;
        }
        return fn.globalRefs().containsValue(name);
    }

    /**
     * R614: record that {@code derived} takes its value from
     * {@code source}, at the given depth cost.
     */
    private static void addSource(FnIndex idx, String derived, String source,
                                  int cost) {
        idx.sources.computeIfAbsent(derived, k -> new HashMap<>())
                  .merge(source, cost, Math::min);
    }

    /**
     * R614: record the incoming values of a merge.
     *
     * <p>A merge edge costs two depth units, not one: the pre-R614
     * recursion reached the incoming value through two nested
     * {@code depth + 1} steps.</p>
     */
    private static void addIncoming(FnIndex idx, String target,
                                    List<TacInstruction.Phi.Incoming> incoming) {
        if (incoming == null) return;
        for (TacInstruction.Phi.Incoming inc : incoming) {
            if (inc.source() instanceof TacOperand.TacVar src) {
                addSource(idx, target, src.name(), EDGE_COST_MERGE);
            }
        }
    }

    @Override
    public void checkState(DfaState s, FindingReporter reporter) {
        if (!s.hasAnnotation(uninitKind)) return;
        TacInstruction ins = s.instruction();
        String descr;
        if (ins instanceof TacInstruction.Load ld) {
            descr = "load from uninitialized local: " + ld.address();
        } else if (ins instanceof TacInstruction.Call c) {
            descr = "call passes uninitialized local to " + calleeNameOf(c.function());
        } else if (ins instanceof TacInstruction.MemberLoad ml) {
            descr = "member load from uninitialized local: " + ml.base();
        } else if (ins instanceof TacInstruction.ExtractValue ev) {
            descr = "field access on uninitialized local: " + ev.aggregate();
        } else {
            descr = "use of uninitialized value";
        }
        reporter.report(new Finding(
                Finding.Kind.UNINITIALISED_READ,
                defaultSeverity(),
                descr,
                s.functionState().function(), ins, null, null,
                findingRuleId()));
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        // R614: one per-function index, built once and cached on the
        // function state. Every question below is answered from it, so
        // the cost of initState no longer grows with the size of the
        // function body.
        FnIndex index = indexOf(s.functionState());
        // Pattern 1: load from an uninitialized address.
        if (ins instanceof TacInstruction.Load ld
                && ld.address() instanceof TacOperand.TacVar tv) {
            // R174 (2026-08-01): function parameters are
            // always initialised in the C ABI sense — the
            // caller passes a value (or, for the no-arg
            // case, the callee declares `int x;` style
            // which is *its* responsibility, not this
            // Load's). Recognising this lets us drop
            // 100+ FPs on zlib's struct-pointer params
            // (e.g. `zi_0` in inflate.c, `s_0` in deflate.c)
            // without losing the CWE-457 bad pattern
            // (Load of a *local* that's never stored).
            if (isParameter(s.functionState().function(), tv)) {
                return; // function param: always defined at the Load site
            }
            // R88D-3 (2026-07-23): field-sensitive skip
            // for struct-field reads. The CWE-457
            // struct_array_* family
            //   data[i].intOne = i;
            //   printIntLine(data[i].intOne);
            // lowers to Load(GEP) on both sides. The Load
            // of a GEP that targets a struct / array field
            // is fine for field-level tracking; the
            // field-sensitive ExtractValue check (Pattern
            // 4) is the right place to flag field uninit.
            // Without this, every struct field access
            // produces a spurious "load from uninitialised
            // gep" finding and the field-sensitive fix in
            // Pattern 4 never runs.
            //
            // Primitive types (int, double, char, ...) read
            // the whole value via the Load; for those, the
            // Load is the actual read site and we still
            // need to fire when the underlying Alloca has
            // never been stored to. The split:
            //   * Load of a struct / array (ExtractValue
            //     follows) → don't fire here, let Pattern
            //     4 do the field-level check.
            //   * Load of a primitive (no ExtractValue)
            //     → fire if the underlying Alloca has no
            //     prior Store.
            if (isLoadOfStructOrArray(index, ld)) {
                return; // let Pattern 4 do the field check
            }
            // R174 (2026-08-01): GEP-on-init-base skip.
            // `int x = arr[i]` where `arr` is a function
            // param lowers to Load(gep_0, ...); the
            // gep_0 result inherits `arr`'s init status
            // (the address, not the pointee, is what's
            // being read). Without this, every `arr[i]`
            // read in zlib triggers an uninit FP.
            if (isGepOnInit(index, s.functionState().function(), tv, 0)) {
                return; // GEP result of an init base: defined
            }
            // R456: the address a `new` hands back is DEFINED - the
            // object exists (or the program threw) - so a read of an
            // element of the block is a read of its CONTENT, not of its
            // address.  Without this the C++ families reported the
            // ADDRESS as uninitialised ("load from uninitialized local:
            // gep_0"), while the address was perfectly defined and the
            // content was not.
            //
            // ★ The content is then judged by the object mechanism (for
            // the allocations whose elements are uninitialised storage)
            // or by the field check (for a class element), so closing
            // this path does not lose the report - it moves it to the
            // finding that names the right thing.
            if (isNewAllocationRoot(index, tv)) {
                return; // the address is defined; the content is the question
            }
            if (hasNoPriorInit(index, tv)) {
                s.annotate(uninitKind);
            }
            return;
        }
        // Pattern 2 (R8): call a function whose first argument
        // is an uninitialized pointer. Juliet's
        // `printLine(data)` (where `data` is a local never
        // written) is the canonical CWE-457 bad pattern; it
        // lowers to `Call(printLine, data)`, where the first
        // pointer-typed argument is `data`.
        //
        // R174 (2026-08-01): skip function parameters.
        // `fprintf(file, ...)` and `free(p)` and `strcpy(dst,
        // src)` are the dominant zlib false-positive
        // patterns: zlib calls a library function passing
        // a struct-pointer param (file, state, window) that
        // is initialised at the call site. The previous
        // code flagged the param as uninit because the
        // param has no Alloca / no Store / no
        // Call(malloc) in the callee (the param is
        // initialised by the *caller*, which is outside
        // the callee's lexical view). Recognising params
        // as initialised by ABI cuts ~150 zlib FPs while
        // preserving the CWE-457 canonical bad pattern
        // (a *local* `data` that's never written is
        // still uninit because it's not in the param
        // list).
        //
        // R447: the question is no longer "is the argument
        // pointer-like?" but "is it a local with automatic
        // storage that this function never initialises?" -
        // see {@link #isUninitialisedLocal} and the class
        // comment.
        if (ins instanceof TacInstruction.Call c) {
            TacOperand first = c.arguments().isEmpty() ? null : c.arguments().get(0);
            if (first instanceof TacOperand.TacVar fv
                    && isUninitialisedLocal(s.functionState().function(),
                            index, fv)) {
                s.annotate(uninitKind);
            }
        }
        // Pattern 3 (R6): member-load from an uninitialized
        // struct/aggregate. Juliet's
        //   twoIntsStruct data;
        //   printIntLine(data.intOne);
        // lowers to `MemberLoad(target, data, "intOne")`,
        // whose base is the never-written local `data`.
        // Without this pattern the CWE-457 single-struct
        // family (struct_01..18 / 31..65b) silently scores
        // 0 TP.
        if (ins instanceof TacInstruction.MemberLoad ml) {
            TacOperand base = ml.base();
            if (base instanceof TacOperand.TacVar bv) {
                if (hasNoPriorInit(index, bv)) {
                    s.annotate(uninitKind);
                }
            }
        }
        // Pattern 4 (R6): extract-value from an uninitialized
        // aggregate. The IR builder lowers `data.intOne` to
        // `ExtractValue(target, data, idx)` on some code paths
        // instead of `MemberLoad` — both forms are covered.
        //
        // R88D-3 (2026-07-23): field-sensitive check before
        // reporting. The CWE-457 struct_array_partial_init
        // goodG2B body
        //   twoIntsStruct data[10];
        //   for (i=0; i<10; i++) {
        //       data[i].intOne = i;
        //       data[i].intTwo = i;
        //   }
        //   for (i=0; i<10; i++) {
        //       printIntLine(data[i].intOne);  // FP without
        //                                       // field check
        //   }
        // lowers to a `Load → ExtractValue(0) → Call` chain
        // and the v1 R6 check reports every `intOne` read
        // as uninit (because the aggregate is the result of
        // an untracked Load). The v1 R6 didn't track struct
        // field writes, so even though the for-loop writes
        // to field 0 via `Load → InsertValue(0) → Nop`, the
        // checker never saw the field as initialised. The
        // R88D-3 fix scans the function for any
        // {@code InsertValue} whose first index matches the
        // field being read AND whose aggregate's def chain
        // leads back to the same root variable as the
        // ExtractValue's aggregate. If a match is found,
        // the field is initialised at every reachable path
        // (we don't attempt to model loop bounds; the
        // CWE-457 struct_array_partial_init bad pattern
        // that writes only a prefix is a known FN cost of
        // this field-sensitive relaxation).
        //
        // R174 (2026-08-01): function parameters are
        // always initialised (C ABI); zlib's struct-pointer
        // params (`zi_0`, `s_0`, `log_0`, `in_0`) are the
        // canonical case. The R88D-3 field-sensitive walk
        // still has to consider the aggregate's root init
        // status; the previous code reported the field as
        // uninit because the Load of a parameter from the
        // stack frame's "no Alloca, no Store" case falls
        // into the uninit branch of {@code hasNoPriorInit}.
        if (ins instanceof TacInstruction.ExtractValue ev) {
            TacOperand agg = ev.aggregate();
            if (agg instanceof TacOperand.TacVar av) {
                if (isParameter(s.functionState().function(), av)) {
                    return; // function param: aggregate is always defined
                }
                // R607: `p->x` now lowers to `Load(p)` followed by
                // `ExtractValue(load_result, [i])`, so the aggregate
                // is the loaded struct value rather than the pointer
                // parameter. The R174 rule ("a function parameter is
                // always initialised — C ABI") still applies: look
                // through the Load and suppress when its address is a
                // parameter.
                if (isLoadOfParameter(index, s.functionState().function(), av)) {
                    return; // struct-pointer param: pointee is defined by contract
                }
                // R449: an aggregate SLOT is not the aggregate's CONTENTS.
                //
                // `struct S s;` lowers to `s_0 = alloca struct S{...}`
                // and the slot exists from the start - but its fields are
                // undefined until something writes them.  The old rule
                // took the Alloca as evidence that the variable was
                // initialised, so the field read was never questioned and
                // the whole CWE-457 struct / class family was silent.
                //
                // The contents are defined when a FIELD was written (the
                // R88D-3 field check) or when the whole object was
                // assigned (`struct S s = other;` - the R449
                // `wholeAssigned` fact).  Either one ends the question.
                TacOperand.TacVar aggRoot = findVarRoot(index, av);
                if (aggRoot != null && isAggregateSlot(index,
                        s.functionState().function(), aggRoot)) {
                    // The contents are defined when a FIELD was written (the
                    // R88D-3 field check) or when the whole object was
                    // assigned (`struct S s = other;` - the R449
                    // `wholeAssigned` fact).  Either one ends the question.
                    if (index.wholeAssigned.contains(aggRoot.name())
                            || isStructFieldInitializedInFunction(
                                    index, av, ev.indices())) {
                        return;
                    }
                    // R449: the callee may have written the content.  The
                    // caller cannot say so on its own - the callee's
                    // statement about itself decides it.
                    //
                    // The order matters: the caller's OWN write is a fact
                    // about this function, while the callee's write is a
                    // fact about another one, and the caller's own write
                    // already ends the question.
                    if (index.refContentUnknown.contains(aggRoot)) {
                        return;   // the content is not knowable here
                    }
                    Set<Integer> written = index.refFieldsWritten.get(aggRoot);
                    if (written != null && !written.isEmpty()
                            && !index.refNotWritten.contains(aggRoot)) {
                        for (Integer i : ev.indices()) {
                            if (written.contains(i)) return;
                        }
                    }
                    s.annotate(uninitKind);
                    return;
                }
                if (hasNoPriorInit(index, av)) {
                    if (isStructFieldInitializedInFunction(
                            index, av,
                            ev.indices())) {
                        // field was written in this function.
                    } else {
                        s.annotate(uninitKind);
                    }
                }
            }
        }
    }

    /**
     * R607: is {@code v} the result of a {@code Load} whose address is a
     * function parameter? That is the shape {@code p->field} now lowers
     * to, and the R174 "parameters are always initialised" rule applies
     * to the pointee as well.
     */
    private static boolean isLoadOfParameter(FnIndex index, TacFunction fn,
                                            TacOperand.TacVar v) {
        TacInstruction def = index.defByName.get(v.name());
        if (!(def instanceof TacInstruction.Load ld)) return false;
        if (!(ld.address() instanceof TacOperand.TacVar addr)) return false;
        return isParameter(fn, addr);
    }

    /**
     * R449: is {@code v} an aggregate SLOT - a local whose storage was
     * reserved for a struct, a class or a union?
     *
     * <p>The slot exists from the first instruction of the function, and
     * the slot is not the aggregate's CONTENTS.  This is the
     * discriminator between the two questions:</p>
     *
     * <ul>
     *   <li>the SLOT: reserved, addressable, and (for an automatic
     *       storage duration) holding undefined bytes;</li>
     *   <li>the CONTENTS: defined only when something wrote them.</li>
     * </ul>
     *
     * <p>A slot with STATIC storage duration is zero-initialised before
     * the program starts, so its contents are defined and the question
     * does not arise.</p>
     */
    private static boolean isAggregateSlot(FnIndex index, TacFunction fn,
                                           TacOperand.TacVar v) {
        // R369: a slot with STATIC storage duration is zero-initialised
        // before the program starts, so its contents are defined and the
        // question does not arise.  The front end's declaration table is
        // the fact that says so - the Alloca of a static local does NOT
        // carry the flag (it lowers exactly like an automatic one).
        if (fn != null
                && fn.localStorage().get(v.name())
                        == TacFunction.StorageDuration.STATIC) {
            return false;
        }
        TacInstruction def = index.defByVersion.get(v.toString());
        if (!(def instanceof TacInstruction.Alloca a)) return false;
        if (a.staticLocal()) return false;
        io.github.maijunsec.fathom.tac.ir.TacType t = a.target().type();
        return t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Struct
                || t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Union;
    }

    /**
     * R454: the ADDRESS a variable was loaded from, or null.
     *
     * <p>The aggregate of a field write ({@code insertvalue}) and of a
     * field read ({@code extractvalue}) is the LOADED value, and the
     * address of that load is the GEP that names the element the field
     * lives in.  A value that was not loaded has no address, and then
     * the element is not identifiable.</p>
     */
    private static TacOperand loadAddressOf(FnIndex idx, TacOperand.TacVar v) {
        if (v == null) return null;
        TacInstruction def = idx.defByVersion.get(v.toString());
        if (!(def instanceof TacInstruction.Load ld)) return null;
        return ld.address();
    }

    /**
     * R88D-3: was any field in {@code indices} written to a
     * struct loaded from the same root as {@code aggregate}?
     * Walks the def chain of {@code aggregate} to find the
     * underlying alloca/var, then scans the function for an
     * {@code InsertValue} instruction whose first index
     * matches any index in {@code indices} and whose
     * aggregate's def chain also leads to the same root.
     *
     * <p>R454: the field has to be written <em>on the elements the read
     * can reach</em>.  R88D-3 only asked whether the field was written
     * SOMEWHERE on the root, so a write into element 3 of a ten-element
     * array was taken to define element 9 as well - the boolean mistake
     * R453 removed for whole objects.  The element range of the write
     * and the element range of the read come from the same reader
     * ({@link IndexBounds}), and the comparison is the same one R453
     * makes for an object.</p>
     *
     * <p>The answer stays PERMISSIVE wherever a fact is missing: a write
     * whose element is not identifiable may have covered every element,
     * a read whose element is not identifiable is not compared at all,
     * and a field that was written on any element counts as written when
     * the read's element cannot be named.</p>
     */
    private static boolean isStructFieldInitializedInFunction(
            FnIndex index, TacOperand.TacVar aggregate,
            List<Integer> indices) {
        if (indices == null || indices.isEmpty()) return false;
        TacOperand.TacVar aggRoot = findVarRoot(index, aggregate);
        if (aggRoot == null) return false;
        Map<Integer, List<IndexRange>> written =
                index.fieldWriteRanges.get(aggRoot);
        if (written == null) return false;
        // R454: the elements the READ can reach.
        IndexRange read = index.fieldReadRanges.get(aggregate.toString());
        for (Integer i : indices) {
            List<IndexRange> spans = written.get(i);
            if (spans == null || spans.isEmpty()) continue;
            // The element of the read is not identifiable: the comparison
            // is not made, and the permissive answer stands.
            if (read == null || read.reachesTop()) return true;
            // A write whose element is not known may have covered EVERY
            // element, so it cannot be said which element it missed.
            for (IndexRange w : spans) {
                if (w.reachesTop()) return true;
            }
            // R454: the writes have to COVER the elements the read can
            // reach - a write of this field on other elements does not
            // define this one.
            if (coveredBy(spans, read)) return true;
        }
        return false;
    }

    /**
     * Walk back through Load / GetElementPtr / Assign /
     * Cast / MemberLoad / InsertValue to find the original
     * local that produced this value. Returns the
     * {@link TacOperand} whose def is an
     * {@link TacInstruction.Alloca} (or the terminal var
     * if the chain didn't resolve). Used by
     * {@link #isStructFieldInitializedInFunction} to match
     * the read and write sides of a struct field access.
     *
     * <p>For {@code InsertValue} the "value" operand is
     * the new field content (often a literal index var
     * in the Cwe-457 loop pattern), and the "aggregate"
     * is the struct being modified. The aggregate is
     * the side that carries the load-from-memory chain,
     * so we follow the aggregate.</p>
     *
     * <p>R449: the walk is keyed by the VERSIONED name.  The base name
     * is the same for every SSA version of a variable, so a base-name
     * walk stops at the first version it meets - and the chain
     * {@code data_2 = insertvalue data_1 = insertvalue data_0} is three
     * versions of one name.  That is why the field check could not see
     * the write, and why the CWE-457 struct / class family was silent.
     * The versioned map ({@link FnIndex#defByVersion}) tells the
     * versions apart; the base-name map stays for the initialisation
     * chain (R614's rule).</p>
     */
    private static TacOperand.TacVar findVarRoot(
            FnIndex index, TacOperand.TacVar start) {
        if (start == null) return null;
        java.util.Set<String> visited = new java.util.HashSet<>();
        TacOperand.TacVar v = start;
        while (v != null && !visited.contains(v.toString())) {
            visited.add(v.toString());
            TacInstruction def = index.defByVersion.get(v.toString());
            if (def == null) return v;
            if (def instanceof TacInstruction.Load ld
                    && ld.address() instanceof TacOperand.TacVar addr) {
                v = addr;
            } else if (def instanceof TacInstruction.GetElementPtr gep
                    && gep.base() instanceof TacOperand.TacVar base) {
                v = base;
            } else if (def instanceof TacInstruction.Assign a
                    && a.source() instanceof TacOperand.TacVar src) {
                v = src;
            } else if (def instanceof TacInstruction.Cast c
                    && c.source() instanceof TacOperand.TacVar src) {
                v = src;
            } else if (def instanceof TacInstruction.MemberLoad ml
                    && ml.base() instanceof TacOperand.TacVar base) {
                v = base;
            } else if (def instanceof TacInstruction.InsertValue iv
                    && iv.aggregate() instanceof TacOperand.TacVar agg) {
                // Follow the struct being modified, not the
                // value being inserted (the value is often
                // the loop index var and unrelated to the
                // root identity of the struct).
                v = agg;
            } else {
                return v;
            }
        }
        return v;
    }

    /**
     * R614: the single instruction whose {@code target()} equals
     * {@code v} is no longer looked up by scanning the body &mdash; it
     * is {@code FnIndex.defByName}, built once per function. The old
     * lookup matched by name only (without the SSA version), because
     * the def chain of the Juliet CWE-457 patterns stays within a
     * single SSA version of the local; the index keeps that
     * name-only matching.
     */

    private static TacOperand insTarget(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Load l) return l.target();
        if (ins instanceof TacInstruction.Alloca a) return a.target();
        if (ins instanceof TacInstruction.GetElementPtr g) return g.target();
        if (ins instanceof TacInstruction.ExtractValue e) return e.target();
        if (ins instanceof TacInstruction.InsertValue i) return i.target();
        if (ins instanceof TacInstruction.MemberLoad m) return m.target();
        if (ins instanceof TacInstruction.ArrayLoad al) return al.target();
        // R607: the merge Phi (R607 F2) and the loop-header LoopPhi
        // both DEFINE their target. Without them here,
        // {@code findDefinition} could not find the definition of a
        // merged variable, so the def chain stopped at the merge and
        // the variable looked like it had no definition at all.
        if (ins instanceof TacInstruction.Phi p) return p.target();
        if (ins instanceof TacInstruction.LoopPhi lp) return lp.target();
        // R456: the C++ `new` DEFINES its target - the pointer the
        // program holds after the allocation.  Without this the
        // definition chain stops AT the allocation, and neither the
        // storage question ("are the elements of this block
        // uninitialised?") nor the address question ("is the address
        // defined?") can see it: the chain's end was a variable with no
        // definition at all.
        if (ins instanceof TacInstruction.Alloc a) return a.target();
        return null;
    }

    /**
     * R88D-3 (2026-07-23): is {@code ld} a Load of a struct
     * or array? Heuristic: the Load's address type is
     * {@link io.github.maijunsec.fathom.tac.ir.TacType.Array} (e.g. for
     * {@code data[i]} where {@code data} is an array) or
     * the next user is an {@link TacInstruction.ExtractValue}
     * (e.g. for {@code data[i].intOne}). For primitive
     * reads (int / double / char scalars, no
     * ExtractValue consumer), returns false &mdash; the
     * Load is the read site and Pattern 1 still fires
     * when the underlying storage is uninitialised.
     */
    private static boolean isLoadOfStructOrArray(
            FnIndex index, TacInstruction.Load ld) {
        // Address-type heuristic: an Array / Pointer / Struct
        // address is a struct/array read.
        if (ld.address() instanceof TacOperand.TacVar addr) {
            io.github.maijunsec.fathom.tac.ir.TacType t = addr.type();
            if (t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Array
                    || t instanceof io.github.maijunsec.fathom.tac.ir.TacType.Struct) {
                return true;
            }
        }
        // Use-site heuristic: the Load's result is later
        // consumed by an ExtractValue. R614: the consumer set is
        // precomputed per function, so this is a lookup instead of a
        // second scan of the whole body.
        TacOperand.TacVar target = ld.target() instanceof TacOperand.TacVar tv ? tv : null;
        if (target == null) return false;
        return index.aggregateConsumers.contains(target.name());
    }

    /**
     * R447: is {@code v} a local with automatic storage that this
     * function declares and never initialises?
     *
     * <p>Four facts decide it, and all four are in the IR:</p>
     * <ol>
     *   <li>a <em>parameter</em> is initialised by the caller (the
     *       R174 C-ABI rule) - so a parameter is never an
     *       uninitialised read;</li>
     *   <li>the <em>storage duration</em> the front end recorded for
     *       the declaration (R369's {@code localStorage()}) says
     *       whether the object is zero-initialised before the
     *       function starts.  Only an automatic local is; a
     *       file-scope object and a block-scope {@code static} are,
     *       and reading either is defined behaviour;</li>
     *   <li>the R296 {@code globalRefs()} table says whether the name
     *       denotes a <em>file-scope</em> object: a variable the
     *       function declares itself is never in it, so a hit there
     *       means the read is not of a local at all.  It is kept
     *       because it is the fact that says "the read is of a
     *       LOCAL", and the two vocabularies have to agree on which
     *       object a name denotes;</li>
     *   <li>the function's own <em>initialisation evidence</em>
     *       (R614's {@code FnIndex}) says whether the function ever
     *       gave the variable a value.</li>
     * </ol>
     */
    private static boolean isUninitialisedLocal(TacFunction fn,
                                                FnIndex index,
                                                TacOperand.TacVar v) {
        if (isParameter(fn, v)) return false;
        // R450: a value read OUT OF an array slot lives in that slot's
        // storage, so the question is whether the ARRAY was written into
        // - not whether the load itself carries a value (a load never
        // does) and not whether the slot's name is in the value table.
        // R453: the question is about the ELEMENT, not the object:
        // a write into element 3 does not define element 7.
        ObjectRead read = index.objectReads.get(v.toString());
        if (read != null) {
            TacOperand.TacVar root = read.root();
            // The address escaped to a callee, into a container, or
            // through a merge: what the storage holds is not knowable in
            // this function, so the answer is UNKNOWN - and UNKNOWN is
            // not a finding.
            if (index.unknownObjectRoots.contains(root)) return false;
            List<IndexRange> writes = index.objectWriteRanges.get(root);
            // Nothing was ever written into this object: every element
            // of it is still undefined.
            if (writes == null || writes.isEmpty()) return true;
            // R453: the read is of ONE element.  The question is whether
            // the writes covered it.
            IndexRange rr = read.range();
            // The read's index is not known, or it may be out of bounds:
            // the element it reads is not identifiable, so nothing can
            // be said about it.
            if (rr == null || rr.reachesTop()) return false;
            // A write whose index is not known may have covered EVERY
            // element, so it cannot be said which element it missed.
            for (IndexRange w : writes) {
                if (w.reachesTop()) return false;
            }
            // The read can reach an element that no write covered.
            return !coveredBy(writes, rr);
        }
        if (!hasAutomaticStorage(fn, index, v)) return false;
        if (fn.globalRefOf(v) != null) return false;
        // R447: a callee that writes THROUGH a reference parameter
        // writes the caller's object, so the value the caller reads
        // afterwards is not the caller's to judge.
        if (index.writtenThrough.contains(v.name())) return false;
        // R448: the call-argument pattern asks whether the local holds a
        // DEFINED VALUE, so it reads the value set - not the storage set.
        // A call's result is a value, and a value read through a
        // parameter is the caller's object; neither of them says anything
        // about the storage behind a pointer.
        return !index.valueInitialized.contains(v.name());
    }

    /**
     * R447: does {@code v} live in AUTOMATIC storage?
     *
     * <p>Two sources say so, and the first one that knows wins:</p>
     * <ol>
     *   <li>the front end's statement about the DECLARATION (R369's
     *       {@code localStorage()}): a block-scope {@code static} is
     *       not automatic, and a plain local is;</li>
     *   <li>the STACK SLOT: an {@code Alloca} carries the storage
     *       duration as a flag, and a slot that is not static is
     *       automatic.  This second source matters because a TAC that
     *       was built BY HAND - a test that pins a shape without a
     *       front end - has no declaration table at all, and the
     *       canonical CWE-457 shape
     *       ({@code char *data; printLine(data);} lowered by the
     *       promotion pass into a slot plus the UNINIT sentinel) is
     *       exactly such a TAC.</li>
     * </ol>
     *
     * <p>A name the declaration table does not know and that has no slot
     * is not automatic: "I do not know" has to stay "I do not know".</p>
     */
    private static boolean hasAutomaticStorage(TacFunction fn, FnIndex index,
                                               TacOperand.TacVar v) {
        TacFunction.StorageDuration storage = fn.localStorage().get(v.name());
        if (storage != null) {
            return storage == TacFunction.StorageDuration.AUTOMATIC;
        }
        TacInstruction def = index.defByName.get(v.name());
        return def instanceof TacInstruction.Alloca al && !al.staticLocal();
    }

    /**
     * R174 (2026-08-01): is {@code v} one of the function's
     * formal parameters? Function parameters are always
     * initialised by the C ABI — the caller passes a value
     * (or, for a struct/pointer param, a pointer to
     * caller-initialised storage). Recognising this lets
     * the uninit check skip ~250 zlib FPs (struct-pointer
     * params like {@code zi_0}, {@code s_0}, {@code log_0})
     * while still flagging local {@code int x;} style
     * uninit.
     *
     * <p>Name-only match: the SSA-versioned name
     * ({@code foo_0}) and the bare name ({@code foo}) are
     * checked. The CWE-457 canonical bad pattern writes
     * to a *local* of the same name as a param, but the
     * local is a different SSA version; matching by
     * name means we'd over-skip. The fix: match the
     * bare name plus the SSA version ({@code _0}
     * suffix). If the param is {@code foo_0} and the
     * local is {@code foo_1}, we don't skip.</p>
     */
    private static boolean isParameter(TacFunction fn, TacOperand.TacVar v) {
        // R176 follow-up: delegated to {@link ParamUtil#isParameterByFullName}
        // (shared with IntegerOverflow / Cwe476 / ReturnStackAddr).
        // Note: this checker requires a FULL-NAME match (no SSA
        // version stripping) because a param foo_0 must NOT
        // match a local foo_1 of the same logical name. See
        // ParamUtil javadoc for the rationale.
        return ParamUtil.isParameterByFullName(fn, v);
    }

    /**
     * R174 (2026-08-01): is {@code v} a GEP result whose base
     * is initialised? GEP ({@code &local.field} or
     * {@code &arr[i]}) inherits its base's init status:
     * if the base is a stack slot (function param or
     * Alloca-without-Store) the GEP result is well-defined
     * — the value is the address, not the pointee.
     * {@link #hasNoPriorInit} is called on the Load's
     * address operand, which for {@code int x = arr[i]}
     * is the GEP result {@code gep_0}; without this skip
     * we flag every {@code arr[i]} read as a use of
     * uninitialised memory even though {@code arr} is a
     * fully-initialised function param.
     *
     * <p>Implementation: walk back through any chain of
     * {@code GetElementPtr} instructions to the
     * underlying base, then defer to
     * {@link #hasNoPriorInit}. If the base is init, the
     * GEP result is init (the address, not the pointee,
     * is what's being read by a Load on a GEP result).
     * The "address-of" semantics here is the same
     * reasoning that makes the {@code &} operator in C
     * well-defined on any lvalue.</p>
     */
    private static boolean isGepOnInit(FnIndex index, TacFunction fn,
                                       TacOperand.TacVar v, int depth) {
        if (depth > 5) return false;  // chain cap — same as chase
        TacInstruction def = index.defByName.get(v.name());
        if (def == null) {
            // No def in this function: the var is a
            // function parameter (C ABI initialised). GEP
            // on a param is the &param+offset idiom — the
            // result is well-defined regardless of the
            // pointee's contents. This is the
            // `int x = arr[i]` zlib pattern, where
            // `arr` is a function param and `arr[i]`
            // lowers to `Load(gep(arr, i))`.
            return isParameter(fn, v);
        }
        if (def instanceof TacInstruction.GetElementPtr gep
                && gep.base() instanceof TacOperand.TacVar base) {
            // Recurse to the ultimate base of the GEP chain.
            if (isGepOnInit(index, fn, base, depth + 1)) return true;
            // Then check the base's own init status.
            return !hasNoPriorInit(index, base);
        }
        // GEP base resolved to a non-GEP def: that def's
        // init status determines the GEP result's.
        return !hasNoPriorInit(index, v);
    }

    /**
     * R614: is {@code v} free of any initialisation evidence?
     *
     * <p>The pre-R614 implementation answered this by scanning the
     * whole function body and then recursing through the definition
     * chain, with a hard depth cap of {@link #MAX_INIT_CHAIN_DEPTH}.
     * Unrolling that recursion shows it computed exactly one thing:
     * "does a definition chain lead from {@code v} to a base case
     * within the depth budget?" &mdash; a base case being an explicit
     * store, an allocating call, an output-buffer call, a constant
     * initialiser, or a stack slot that is never assigned the UNINIT
     * sentinel.</p>
     *
     * <p>R614 answers the same question from the precomputed
     * {@link FnIndex}: the breadth-first search in
     * {@link #buildIndex} measured the hop distance from every
     * variable to its nearest base case, and a variable is
     * initialised exactly when that distance is within the cap. The
     * verdicts are therefore identical; only the cost differs
     * (O(1) instead of O(instructions &times; depth) per question,
     * and the recursion &mdash; which on a cyclic CFG re-entered the
     * same variables over and over until the depth cap stopped it
     * &mdash; is gone entirely).</p>
     */
    private static boolean hasNoPriorInit(FnIndex index, TacOperand.TacVar v) {
        return !index.initialized.contains(v.name());
    }

    /**
     * R614: package-private hook for the equivalence test.
     *
     * <p>Returns the names of the variables the per-function index
     * proves initialised &mdash; the exact question the pre-R614
     * recursive formulation answered. The R614 test compares this
     * against a verbatim transcription of the old algorithm to prove
     * the rewrite changed no verdicts.</p>
     */
    static Set<String> initialisedNamesForTest(TacFunction fn) {
        return Set.copyOf(buildIndex(fn).initialized);
    }

    private static String calleeNameOf(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return s;
        }
        if (calleeOp instanceof TacOperand.TacVar tv) {
            String name = tv.name();
            int idx = name.lastIndexOf('_');
            if (idx > 0) {
                String tail = name.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return name.substring(0, idx);
                }
            }
            return name;
        }
        return null;
    }

    private static boolean matchesAnyPrefix(String name, Set<String> family) {
        if (name == null || family == null) return false;
        for (String prefix : family) {
            if (name.equals(prefix) || name.startsWith(prefix + "_")) return true;
        }
        return false;
    }

    /**
     * Output-buffer sources: APIs that write to the first
     * pointer argument.
     */
    private static boolean isOutputBufferSource(String calleeName) {
        if (calleeName == null) return false;
        return calleeName.equals("fread")
                || calleeName.equals("fgets")
                || calleeName.equals("recv")
                || calleeName.equals("read")
                || calleeName.equals("scanf")
                || calleeName.equals("sscanf")
                || calleeName.equals("fscanf")
                || calleeName.equals("recvfrom")
                || calleeName.equals("recvmsg")
                || calleeName.equals("readv")
                || calleeName.startsWith("recv_")
                || calleeName.startsWith("read_")
                || calleeName.startsWith("WSARecv");
    }
}

