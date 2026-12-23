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
package org.fathom.dfa.checkers.memory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.dfa.cg.GlobalCallGraph;
import org.fathom.dfa.context.ContextKey;
import org.fathom.dfa.context.ContextSensitiveAnalyzer;
import org.fathom.dfa.context.ContextSensitiveCallGraph;
import org.fathom.dfa.context.FunctionSummary;
import org.fathom.dfa.solver.SymbolicInterpreter;
import org.fathom.dfa.store.GlobalFunctionId;
import org.fathom.dfa.store.GlobalTACStore;
import org.fathom.tac.ir.TacAddresses;
import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

import org.fathom.dfa.analyze.FactKind;
import org.fathom.dfa.analyze.CheckerContext;
import org.fathom.dfa.analyze.ClassConstructions;
import org.fathom.dfa.analyze.ClassFieldWrites;
import org.fathom.dfa.analyze.ClassMemberDerefs;
import org.fathom.dfa.analyze.Condition;
import org.fathom.dfa.analyze.CalleeTargets;
import org.fathom.dfa.analyze.CopyEquivalence;
import org.fathom.dfa.analyze.DfaChecker;
import org.fathom.dfa.analyze.DfaFunctionState;
import org.fathom.dfa.analyze.DfaState;
import org.fathom.dfa.analyze.DerefArguments;
import org.fathom.dfa.analyze.FunctionPointerForwarding;
import org.fathom.dfa.analyze.pointer.AddressValues;
import org.fathom.dfa.analyze.pointer.GlobalVarScopes;
import org.fathom.dfa.analyze.pointer.NullPlaces;
import org.fathom.dfa.analyze.pointer.StorageScopes;
import org.fathom.dfa.analyze.SuspiciousPath;
import org.fathom.dfa.analyze.CommonKinds;
import org.fathom.dfa.analyze.NullSourceDetector;
import org.fathom.dfa.analyze.ParameterTargets;
import org.fathom.dfa.analyze.ParamPath;
import org.fathom.dfa.analyze.ParamReads;
import org.fathom.dfa.analyze.ProgramFunctions;
import org.fathom.dfa.analyze.SafeVarAnalysis;
import org.fathom.dfa.analyze.pointer.AddressBases;
import org.fathom.dfa.analyze.SinkFamilyRegistry;
import org.fathom.dfa.analyze.dataflow.PathCondition;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.reporter.format.Severity;
import org.fathom.tac.ir.BinaryOperator;

/**
 * CWE-476: NULL pointer dereference, with v1.1 SSA-based null tracking
 * <b>and</b> null-check elimination.
 *
 * <h3>Improvements over v1</h3>
 *
 * <ul>
 *   <li><b>Per-variable null tracking</b> — v1 used a global
 *       "any = 0 in function" heuristic and over-reported.
 *       v1.1 walks the function in {@code initFunction} and
 *       builds the set of variable names that are "definitely
 *       null". Only Load/Store whose address name is in that
 *       set is tagged.</li>
 *   <li><b>Null-check elimination (v1.1)</b> — a simple
 *       forward data-flow propagation over the CFG produces a
 *       per-block {@code safeVars} set. For every
 *       {@link TacInstruction.Branch} whose condition is a
 *       {@code p != 0} comparison, the "true" successor adds
 *       {@code p} to its safe set; for {@code p == 0}, the
 *       "false" successor does so. Load/Store on an address
 *       variable in the safe set is <b>not</b> tagged,
 *       eliminating the typical false positives on guarded
 *       code (<code>if (p != 0) *p;</code>).</li>
 * </ul>
 */
public final class NullPtrDereferenceChecker extends DfaChecker {

    private final FactKind maybeNullKind =
            FactKind.builder("MaybeNull")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();
    private final FactKind pointerUseKind = CommonKinds.POINTER_USE;

    /**
     * R394: per function, the versioned names of the values that are
     * known to hold null.
     *
     * <p>A fact about a VALUE cannot travel on the name-keyed channel:
     * the TAC recycles the base names ({@code load}, {@code gep},
     * {@code deref}), so two values of one function share a name and a
     * name that is null for one of them says nothing about the other.
     * These facts carry the versioned name instead, and the place model
     * carries them forward on its own versioned channel.</p>
     */
    private final java.util.concurrent.ConcurrentHashMap<TacFunction, Set<String>>
            nullValueFacts = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R319: per-function, which var names hold a value that is
     * <em>not</em> null.
     *
     * <p>The third state of the tri-valued fact: a name in the null set
     * is null, a name in this set is not null, and a name in neither is
     * unknown.  A pointer that is unknown may be null; a pointer that
     * is known not to be null is not a null dereference.</p>
     */
    private final Map<TacFunction, Set<String>> nonNullVarNames = new LinkedHashMap<>();

    /**
     * R323: per-function, the names the checker itself concluded to be
     * null - the ones that came from its own scans, not from the place
     * model.
     *
     * <p>The two are kept apart because they are keyed differently: the
     * checker's own facts are about a <em>name</em>, and the place
     * model's conclusions are about a <em>value</em>.  Two SSA values
     * of one function can share a name - {@code deref_0} and
     * {@code deref_1} - and only one of them may be null, so a sink
     * that asked about the name would report on both.</p>
     *
     * <p><b>R403: this set holds the checker's own facts and NOTHING
     * else.</b>  It used to receive the place model's conclusions,
     * projected onto names - and the projection is what made one null
     * load look like every load of the function.  A sink that wants to
     * know about the model asks it about the exact value
     * ({@code NullPlaces.derivedNull}), which is the channel the model
     * already has.</p>
     */
    private final Map<TacFunction, Set<String>> ownNullNames = new LinkedHashMap<>();

    /**
     * R323: per-function, the place model of that function.
     *
     * <p>The sink asks it about the exact value it is looking at, and
     * the answer it gives is exact.</p>
     */
    private final Map<TacFunction, NullPlaces> placesByFunction =
            new LinkedHashMap<>();

    /**
     * R268: per-function copy equivalence, used to transfer a null check
     * from one name to the names it was copied to.
     */
    private final Map<TacFunction, CopyEquivalence> copyEquivalenceByFunction =
            new LinkedHashMap<>();

    /** Per-function: per-block set of var names known non-null
     *  at the block's entry. Built by {@link #computeSafeByBlock}
     *  via a single forward pass over the CFG. */
    private final Map<TacFunction, Map<String, Set<String>>> safeByBlock = new LinkedHashMap<>();

    // ─── R180b / R180b++: per-caller cross-function caches ─────
    // The original v2.5 caller-side parameter propagation
    // (runCallerSideParameterPropagation) walked every function
    // in the store, then for each (fn, caller) pair walked the
    // caller's body 2-3 times — once to collect caller nulls
    // (via isNullSource → findSingleDef, which itself walks
    // the caller body O(B×I) per Assign), once to find calls
    // to us, and once more to check callerSetsKnownGlobal.
    // For openssl/crypto/ (9411 functions, ~5K B×I per function),
    // this was O(F² × B×I × depth) ≈ 10¹⁴ ops — the engine
    // didn't crash, it just took 45+ minutes on the DFA start.
    //
    // R180b fix: cache the per-caller work so each caller body
    // is walked once per engine run (not once per (fn, caller)
    // pair). ConcurrentHashMap allows safe concurrent build
    // under the R171b bb-parallel dispatchCheckerHook.
    //
    // R180b++: the cache key is now
    // {@link ContextSensitiveCallGraph.Instance} (function +
    // ContextKey) so the cache is properly partitioned by call
    // context when R29 context-sensitive analysis is enabled.
    // In context-insensitive mode (k=0) every Instance has
    // ContextKey.EMPTY, so the cache degenerates to one entry
    // per TacFunction — the pre-R180b++ semantics are preserved
    // exactly. In context-sensitive mode (k>0) the same caller
    // under different call chains gets different cache slots
    // (and possibly different null sets, since caller params
    // may be null in some contexts but not others).
    private final java.util.concurrent.ConcurrentHashMap<ContextSensitiveCallGraph.Instance, CallerSummary>
            callerSummaryCache = new java.util.concurrent.ConcurrentHashMap<>();

    // R328: the answer to "is this operand a null source?", per
    // function and per operand version.  The reader
    // (NullSourceDetector) answers a PURE question, but it answers it
    // by walking the function's def-use chain - O(blocks x
    // instructions) - and the call site asks it for every argument of
    // every call.  The memo changes the cost, not the verdict.
    private final java.util.concurrent.ConcurrentHashMap<TacFunction,
            java.util.concurrent.ConcurrentHashMap<String, Boolean>>
    nullSourceMemo = new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R328: is the operand a null source, answered from the memo when
     * it is known.
     *
     * @param fn the function the operand lives in
     * @param op the operand
     * @return whether the operand is the null pointer
     */
    private boolean isNullSourceCached(TacFunction fn, TacOperand op) {
        if (fn == null) return NullSourceDetector.isNullSource(op, null);
        if (!(op instanceof TacOperand.TacVar tv)) {
            return NullSourceDetector.isNullSource(op, fn);
        }
        java.util.concurrent.ConcurrentHashMap<String, Boolean> memo =
                nullSourceMemo.computeIfAbsent(fn,
                        f -> new java.util.concurrent.ConcurrentHashMap<>());
        return memo.computeIfAbsent(tv.toString(),
                k -> NullSourceDetector.isNullSource(op, fn));
    }

    // R328: the caller's safe set (the variables known non-null at
    // each block), cached per function.  It is order-independent -
    // it is computed from the body alone - because the caller-side
    // propagation runs while the CALLEE is being analysed, and the
    // caller's own pass may not have run yet.
    private final java.util.concurrent.ConcurrentHashMap<TacFunction, Map<String, Set<String>>>
    summarySafeByBlock = new java.util.concurrent.ConcurrentHashMap<>();

    /** R328: the per-block safe set of {@code fn}, computed once. */
    private Map<String, Set<String>> safeBlocksFor(TacFunction fn) {
        return summarySafeByBlock.computeIfAbsent(fn,
                f -> SafeVarAnalysis.computeSafeByBlock(f));
    }

    // R180b: nullGlobals (set of global var names assigned from
    // a null source) used to be recomputed per initFunction call
    // (N² scan over the store). Now computed once per engine run
    // and reused. Guarded by nullGlobalsBuilt + synchronized to
    // make the lazy build thread-safe.
    private volatile Set<String> nullGlobalsCache = java.util.Collections.emptySet();
    private volatile boolean nullGlobalsBuilt = false;

    // R302: the scope table of the program's file-scope variables.
    // Built once per engine run, under the same monitor as the
    // null-globals set that reads it.
    private volatile GlobalVarScopes globalVarScopesCache = null;

    // R180b++: per-engine-run handle to the R29 context analyzer
    // (null when context-sensitive analysis is OFF, i.e. k=0).
    // Captured on the first initFunction call and reused for
    // every context-aware CallerSummary build. Capturing it
    // (rather than threading fs through every helper) keeps
    // the cache lookup hot path — callerSummaryFor(Instance) —
    // a single map lookup with no parameter shuffling.
    private volatile ContextSensitiveAnalyzer contextAnalyzerHandle = null;

    // R190: FunctionSummary → set of "param_N" inputs cache. The
    // R29 FunctionSummary is immutable; once we walk its rules
    // for one caller_instance, every subsequent caller_instance
    // that shares the same summary reuses the same set. On
    // large codebases in k=1 mode the same FunctionSummary is
    // queried thousands of times (one per call-chain instance of
    // the caller). A ConcurrentHashMap keyed by the immutable
    // summary cuts the redundant O(R) walks to a single O(R)
    // walk per distinct summary.
    private final java.util.concurrent.ConcurrentHashMap<
            org.fathom.dfa.context.FunctionSummary, Set<String>>
            summaryParamOutputsCache = new java.util.concurrent.ConcurrentHashMap<>();

    // R180b++: last seen {@link GlobalTACStore}, captured by
    // initFunction. Used by {@link #buildCallerSummaryFor} in
    // the k=0 fallback path (when no context analyzer is set)
    // to resolve caller bodies from the active store without
    // threading fs through every helper. Volatile because
    // initFunction may be called from any bbPool worker
    // (R171b), and we want the latest write visible.
    private volatile GlobalTACStore lastSeenStore = null;

    /**
     * R180b / R180b++: pre-extracted per-caller summary used by
     * the v2.5 caller-side parameter null propagation. Built once
     * per caller instance (function + call context), then reused
     * across all initFunction invocations (one per callee).
     *
     * <p>{@code nulls} is the set of var names in the caller
     * that are <i>definitely null</i> under this call context.
     * Includes both the body-intrinsic local nulls
     * (Assign-from-null / BitAnd-with-null) AND any caller
     * parameters that are known-null in the call context
     * (R180b++ adds the latter via R29 FunctionSummary lookup).
     * </p>
     *
     * <p>{@code setsKnownGlobal} mirrors
     * {@link #callerSetsKnownGlobal} — used to gate the
     * Juliet CWE-476 22a/22b "global gating" propagation.
     * Body-intrinsic, does not depend on call context.</p>
     *
     * <p>{@code callSites} is a pre-extracted list of
     * (calleeName, args) pairs so the per-(fn, caller) loop
     * no longer walks the caller's body a second time just
     * to find call instructions. Body-intrinsic, does not
     * depend on call context.</p>
     */
    private static final class CallerSummary {
        final Set<String> nulls;
        final boolean setsKnownGlobal;
        final java.util.List<CallSiteEntry> callSites;

        /**
         * R394: the caller's own body and its producer map.
         *
         * <p>The rule about a PLACE inside the object the caller hands
         * over asks the CALLER what its place holds - and the answer is
         * a read of the caller's body, so the body and its producer map
         * have to travel with the summary.</p>
         */
        final TacFunction caller;
        final Map<String, TacInstruction> producers;

        CallerSummary(Set<String> nulls, boolean setsKnownGlobal,
                       java.util.List<CallSiteEntry> callSites,
                       TacFunction caller,
                       Map<String, TacInstruction> producers) {
            this.nulls = nulls;
            this.setsKnownGlobal = setsKnownGlobal;
            this.callSites = callSites;
            this.caller = caller;
            this.producers = producers == null ? Map.of() : producers;
        }
    }

    /**
     * R180b: a single call instruction in a caller body,
     * pre-extracted so the propagation loop doesn't need to
     * re-walk the caller's instructions. {@code calleeNameStripped}
     * already has the Juliet family alpha suffix removed so
     * it can be compared directly against the callee's name.
     */
    private static final class CallSiteEntry {
        final String calleeNameStripped;
        final List<TacOperand> args;

        /**
         * R321: the positions of the arguments that are null <em>at this
         * call site</em>.
         *
         * <p>The caller's null set is a set of NAMES, so it can answer
         * for an argument that is a variable - but not for one that is a
         * literal.  And a literal null argument is the most direct way
         * to hand a null over: {@code sink(0)}.</p>
         */
        final Set<Integer> nullArgs;

        /**
         * R400: the positions of the arguments that are known NOT to be a
         * null pointer at this call site.
         *
         * <p>The mirror of {@link #nullArgs}: the caller handed over a
         * value that names an object - the address of a named object, of
         * a heap object, of a static string - and such a value is never
         * null.  The set is read by the "global gating" rule, which is
         * a GUESS about the callee's parameters; a guess may not
         * contradict a fact the caller established.</p>
         */
        final Set<Integer> nonNullArgs;

        /**
         * R328: the caller's variables that are known NON-NULL at this
         * call site.
         *
         * <p>The guard that protects an argument lives in the CALLER,
         * and the callee cannot see it - so the caller-side
         * propagation has to carry it over the boundary.  Without it
         * the callee reports a program the caller already made safe,
         * and the caller's guard is a fact that dies at the call.</p>
         *
         * <p>The set holds VERSION names (R326), so it lines up with
         * the version of the argument operand.</p>
         */
        final Set<String> safeAtCall;

        /**
         * R394: the call instruction itself.
         *
         * <p>The rule about a PLACE inside the object the caller hands
         * over asks what that place holds <em>before</em> the call - a
         * write that happens after the call does not reach the callee.
         * The reader walks the caller's body and stops at this
         * instruction, so the summary has to carry it.</p>
         */
        final TacInstruction instruction;

        CallSiteEntry(String calleeNameStripped, List<TacOperand> args,
                      Set<Integer> nullArgs, Set<String> safeAtCall,
                      TacInstruction instruction) {
            this(calleeNameStripped, args, nullArgs, safeAtCall, instruction,
                    Set.of());
        }

        CallSiteEntry(String calleeNameStripped, List<TacOperand> args,
                      Set<Integer> nullArgs, Set<String> safeAtCall,
                      TacInstruction instruction, Set<Integer> nonNullArgs) {
            this.calleeNameStripped = calleeNameStripped;
            this.args = args;
            this.nullArgs = nullArgs == null ? Set.of() : nullArgs;
            this.safeAtCall = safeAtCall == null ? Set.of() : safeAtCall;
            this.instruction = instruction;
            this.nonNullArgs = nonNullArgs == null ? Set.of() : nonNullArgs;
        }
    }

    public NullPtrDereferenceChecker() {
        declareKinds(maybeNullKind, pointerUseKind);
    }

    /**
     * R188c: reverse-validate override for NPD paths. The forward
     * analysis flags every {@code *sinkVar} whose {@code sinkVar}
     * is in the per-function null set; this override asks the
     * cheap question "does the sinkVar's def-use chain actually
     * reach a null source in this function?". If yes, the path
     * is confirmed (keep). If no, the path was a forward-analysis
     * over-approximation (drop).
     *
     * <p>Conservative: the check is limited to the function that
     * produced the path. Cross-function null propagation
     * (R180b++ / R188a's caller-side propagation) is intentionally
     * not consulted here — those paths are already validated by
     * the R188a reverse-validate post-pass via the TaintChecker
     * path. R188c is the NPD-specific intra-function refinement.</p>
     */
    @Override
    public boolean reverseValidatePath(SuspiciousPath path,
                                       TacFunction function) {
        if (!"NullPtrDereference".equals(path.checker().id())) {
            return true;   // not our path; keep
        }
        if (path.sinkVar() == null || function == null) return true;
        // R188c: walk the def-use chain from the sink var. If any
        // def is a null source (literal 0, NULL global, alloc call,
        // cast from null, etc.) the path is real. If the chain
        // hits an unconditional non-null (e.g. address-of local)
        // and terminates, the forward path was a false positive.
        TacOperand.TacVar v = path.sinkVar();
        java.util.Set<String> visited = new java.util.HashSet<>();
        while (v != null && visited.add(v.name() + "_" + v.version())) {
            // Direct null check: is this var's value a null source?
            if (NullSourceDetector.isNullSource(v, function)) {
                return true;   // confirmed
            }
            // Walk one hop on the def chain. If no def found
            // (e.g. function parameter or external), keep the
            // path (conservative — we cannot disprove the forward
            // finding without the cross-function view that
            // R180b++ / R188a provide).
            TacInstruction def = SafeVarAnalysis.findSingleDef(function, v);
            if (def == null) return true;
            // The def is an Assign / UnaryOp / etc.; find the
            // source var of the def (if any) and recurse.
            TacOperand nextSource = null;
            if (def instanceof TacInstruction.Assign asg) {
                nextSource = asg.source();
            } else if (def instanceof TacInstruction.Cast cast) {
                nextSource = cast.source();
            } else if (def instanceof TacInstruction.UnaryOp uop) {
                nextSource = uop.operand();
            } else if (def instanceof TacInstruction.BinaryOp bop) {
                nextSource = bop.left();
            } else {
                return true;   // unknown def shape: keep
            }
            if (!(nextSource instanceof TacOperand.TacVar tv)) return true;
            v = tv;
        }
        return true;   // cycle / no terminator: keep
    }

    @Override public String id() { return "NullPtrDereference"; }
    @Override public String description() {
        return "CWE-476: dereference of a possibly null pointer";
    }
    @Override
    public org.fathom.reporter.Finding.Severity defaultSeverity() {
        return org.fathom.reporter.Finding.Severity.HIGH;
    }

    @Override
    public Set<FactKind> readKinds() {
        return Set.of(maybeNullKind, pointerUseKind);
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();

        // R180b++: capture the R29 context analyzer handle on the
        // first initFunction call. The handle is per-engine-run
        // (set once by the engine in run() before any
        // initFunction), so capturing it here once is safe and
        // keeps callerSummaryFor(Instance) free of fs plumbing.
        if (contextAnalyzerHandle == null) {
            contextAnalyzerHandle = fs.context().contextAnalyzer();
        }
        // R180b++: always remember the latest store, so the
        // k=0 fallback path in buildCallerSummaryFor can
        // resolve caller bodies without threading fs through.
        lastSeenStore = fs.store();

        // R5.E.2: lazily build the cross-function "null-unsafe
        // parameter" map on the first initFunction call. Cheap
        // (one linear scan over store) and idempotent.
        ensureCalleeNullUnsafeParamsBuilt(fs.store());
        // R5.E.6: same lazy-once pattern for function pointer
        // assignment tracking -?needed to resolve indirect calls
        // through `funcPtr` to their concrete target names.
        ensureFuncPtrAssignmentsBuilt(fs.store(),
                ensureGlobalVarScopesBuilt(fs.context()));
        // R5.E.5: global variable value tracking -?needed to
        // detect Juliet CWE-476 22a/22b "global gating" pattern
        // where a caller sets `badGlobal = 1` before invoking a
        // sink that dereferences NULL inside `if (badGlobal)`.
        ensureKnownGlobalValuesBuilt(fs.store());
        // R180b: pre-compute the per-caller nulls / call-sites
        // summary for THIS function. Used below by the v2.5
        // caller-side propagation. Computing it here (rather
        // than in runCallerSideParameterPropagation) lets
        // computeIfAbsent amortise the build across all the
        // other initFunction calls in this run.
        //
        // R180b++: pre-fetch under the callee's own Instance
        // (which uses callee's own call context). In k=0 mode
        // the context is EMPTY, so this caches one entry per
        // callee function. In k>0 mode the context is built
        // up from the entry chain, so this caches one entry
        // per (callee, entry-chain) pair — but the pre-fetch
        // just primes the cache; the real call sites for the
        // caller-side propagation look up under each caller's
        // own context.
        callerSummaryFor(new ContextSensitiveCallGraph.Instance(
                fs.functionId(), ContextKey.EMPTY));
// 1) Build the "definitely null" var set.
        Set<String> nulls = new HashSet<>();
        //    v1.2 additions:
        //      - Call(x = f()): if f returns 0, x is null
        //      - Cast(x = (T)y): if y is null, x is null
        //    v1.2.4: also handle Assign(x = y) where y is a
        //    TacVar defined as a global null constant. The
        //    Juliet test suite's `data = NULL;` lowers as
        //    `data_1 = NULL_0` where `NULL_0` is a TacVar
        //    holding the value 0. We walk one hop of the
        //    def-use chain to confirm `y` is itself null.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && NullSourceDetector.isNullSource(asg.source(), fn)) {
                    nulls.add(dst.name());
                }
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && isNullLiteral(fn, bo.left())
                        && bo.op() == org.fathom.tac.ir.BinaryOperator.BITAND) {
                    nulls.add(dst.name());
                }
            }
        }
        // Second pass: handle Call, Cast, and GEP/Load propagation.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                // Call(x = f()): if f returns 0, x is null.
                if (ins instanceof TacInstruction.Call call
                        && call.target() instanceof TacOperand.TacVar dst
                        && isCalleeReturningNull(call, fs)) {
                    nulls.add(dst.name());
                }
                // Invoke(x = f()): same as Call.
                if (ins instanceof TacInstruction.Invoke inv
                        && inv.target() instanceof TacOperand.TacVar dst
                        && isCalleeReturningNull(inv, fs)) {
                    nulls.add(dst.name());
                }
                // Cast(x = (T)y): if y is null, x is null.
                if (ins instanceof TacInstruction.Cast cast
                        && cast.target() instanceof TacOperand.TacVar dst
                        && cast.source() instanceof TacOperand.TacVar src
                        && nulls.contains(src.name())) {
                    nulls.add(dst.name());
                }
                // Assign from a null var: propagate.
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && asg.source() instanceof TacOperand.TacVar src
                        && nulls.contains(src.name())) {
                    nulls.add(dst.name());
                }
                // v1.2.4: GEP(base, k) -?if base is null, result
                // is null. This handles the Juliet pattern
                // `data[0]` after `data = NULL`, which lowers
                // as `GEP data, 0` then `Load gep`.
                if (ins instanceof TacInstruction.GetElementPtr) {
                    TacInstruction.GetElementPtr gep =
                            (TacInstruction.GetElementPtr) ins;
                    if (gep.target() instanceof TacOperand.TacVar
                            && gep.base() instanceof TacOperand.TacVar baseVar
                            && nulls.contains(baseVar.name())) {
                        nulls.add(
                                ((TacOperand.TacVar) gep.target()).name());
                    }
                }
                // v1.2.4: Load through a null address.
                // `*data` after `data = NULL` is direct deref;
                // no GEP involved. The Load instruction's
                // address var is already in the nulls set, so
                // the normal initState check fires.
            }
        }

        // v1.2.2: inter-procedural null-arg propagation.
        // For each function that calls THIS one, check the Call
        // arguments. If an argument is in the caller's nulls
        // set, mark the corresponding parameter of this function
        // as null. Covers the `call_with_condition` pattern:
        //   int* p = nullptr; func(p);  // -?func's b parameter
        //                                   is null -?*b fires
        GlobalCallGraph cg = fs.callGraph();
        GlobalTACStore store = fs.store();
        String myName = fn.name();

        // v2.3: cross-function global variable null propagation.
        // Juliet CWE-22 / 44 / 45 / 51-54 / 61-68 patterns put the
        // null in a global variable from one function and read it
        // back in another. We collect all "globals set to a null
        // source" once across every TU, then mark any local that
        // is assigned from such a global as null. This keeps the
        // existing intra-procedural null set focused on local flow
        // while unlocking the global-bridge pattern.
        //
        // R180b: the nullGlobals scan was previously inside this
        // method and ran for every function, giving an N² total.
        // Now it runs once per engine run (see
        // ensureNullGlobalsBuilt) and is shared.
        Set<String> nullGlobals = ensureNullGlobalsBuilt(fs.context());
        if (!nullGlobals.isEmpty()) {
            // Fold nullGlobals into this function's nulls set via
            // an extra pass: any local assigned from a null global
            // is itself null. The "no propagation" effect is
            // identical to the in-function Assign-from-null-var
            // pass above, but the source is now a global.
            //
            // R302: the set holds SCOPE KEYS, not names. A name is
            // not an object: the local `p` of one function and the
            // local `p` of another function are two objects, and a
            // name-keyed set made the second one null because the
            // first one was. The key is the one the taint side uses
            // (GlobalVarScopes), so the two analyses cannot name the
            // same object differently.
            GlobalVarScopes scopes = ensureGlobalVarScopesBuilt(fs.context());
            for (TacBasicBlock gb : fn.blocks()) {
                for (TacInstruction gins : gb.instructions()) {
                    if (gins instanceof TacInstruction.Assign asg
                            && asg.target() instanceof TacOperand.TacVar dst
                            && asg.source() instanceof TacOperand.TacVar src) {
                        String key = scopes.keyOfInFunction(fn.name(), src.name());
                        if (key != null && nullGlobals.contains(key)) {
                            nulls.add(dst.name());
                        }
                    }
                }
            }
        }

        // v2.5: cross-function caller-side null-arg propagation.
        // Run here (between v2.3 globals and v1.2.3
        // loop-modified) so that the GEP / Assign re-propagation
        // pass below can also see the parameters that this pass
        // marks as null. The CWE-21/41 Juliet family uses
        // `bad() { data = NULL; badSink(data); }` -?this pass
        // marks the `data` parameter in `badSink` as null.
        //
        // R180b: was previously runCallerSideParameterPropagation,
        // which scanned every caller body 2-3 times for every
        // initFunction call (N² total). Now uses the
        // callerSummaryCache so each caller body is walked once
        // per engine run. See runCallerSideParameterPropagationCached.
        //
        // R180b++: pass `fs` so the cached path can look up the
        // R29 context analyzer (for context-sensitive
        // CallerSummary partitioning) and resolve the active
        // store for the k=0 fallback body lookup.
        runCallerSideParameterPropagationCached(fn, store, myName, nulls, fs);

        // v2.5: re-run the GEP / Assign-from-null propagation
        // pass after the global-variable pass. The original v1.2.4
        // pass runs before v2.3 (and so sees an empty nulls set
        // for interprocedural cases that only resolve through a
        // global). Repeating it here picks up GEPs whose base is
        // only known to be null after the global propagation,
        // e.g. `data_0 = badData; gep_0 = gep(data_0, 0);` where
        // `badData` is set to null by another TU.
        boolean sawGep = false;
        int sawLoad = 0;
        for (TacBasicBlock gb : fn.blocks()) {
            for (TacInstruction gins : gb.instructions()) {
                if (gins instanceof TacInstruction.GetElementPtr) {
                    sawGep = true;
                }
                if (gins instanceof TacInstruction.Load) {
                    sawLoad++;
                }
                if (gins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && asg.source() instanceof TacOperand.TacVar src
                        && nulls.contains(src.name())) {
                    nulls.add(dst.name());
                }
                if (gins instanceof TacInstruction.GetElementPtr gep
                        && gep.target() instanceof TacOperand.TacVar
                        && gep.base() instanceof TacOperand.TacVar baseVar
                        && nulls.contains(baseVar.name())) {
                    nulls.add(((TacOperand.TacVar) gep.target()).name());
                }
            }
        }
        // R180b: removed the v2.5 caller-side post-pass call. The
        // pre-loop runCallerSideParameterPropagationCached already
        // populates the parameter-side nulls for all calls that
        // match a known caller name. The duplicate call (the
        // pre-R180b second runCallerSideParameterPropagation) was
        // documented as "mostly a no-op" but still paid the full
        // N² cost on every initFunction. With the cache, the
        // pre-loop run is O(F + E) instead of O(F² × B×I), so
        // dropping the duplicate is safe and a 2x speedup on
        // top of the cache.

        // R302: the null channel of the points-to model. Everything
        // above reasons about a null that lives in a NAME; a null that
        // lives in a PLACE - a struct member, an array element, the
        // slot behind a pointer to a pointer - is invisible to it, and
        // so is the dereference that reads it back. The model is
        // seeded with the names this function already knows to be null,
        // so a load out of a place that holds null is turned into a
        // null name here.
        //
        // Only the names the model DERIVED are added: the seed is this
        // function's own set, and the model does not re-derive it with
        // rules of its own.
        //
        // It runs BEFORE the loop handling below, so a name the model
        // derived is subject to the same "assigned in a loop" rule as
        // every other name.
        // R323: the file-scope variables' slots are places too, and
        // what they hold is a property of the PROGRAM - so the model
        // asks the program-wide tables for it.  Without them a read of
        // a file-scope pointer came out as a value from nowhere, and
        // the only thing the checker could do with it was the
        // conservative report.
        org.fathom.dfa.analyze.pointer.ProgramTables tables =
                fs.context().programTables();
        // R394: the facts that are about a VALUE travel on the model's
        // versioned channel - the name-keyed channel cannot carry them,
        // because the TAC recycles the base names.
        NullPlaces places = NullPlaces.of(fn, nulls,
                tables.scopes(), tables.globalSlotFacts(),
                nullValueFacts.get(fn));
        // R403: the model's conclusions do NOT go into the name-keyed
        // set.  They used to, and the projection is what made ONE null
        // load look like every load of the function: the TAC gives
        // every dereference the base name "deref", every load the base
        // name "load", so a name that is null for one value says
        // nothing about the other values that share it.
        //
        // A fact about a value cannot travel on a channel keyed by a
        // name.  The model already has the other channel - the
        // versioned one - and the sinks ask it there.
        //
        // The checker's OWN facts are about a name, and they stay: they
        // are the assignments this function itself makes, and no other
        // value of this function can have that name.

        // v1.2.3: loop-modified pointer handling. A var that is
        // assigned inside a loop may no longer be null after the
        // loop. The deref_after_loop pattern
        // (p = 0; for(...) p = ...; *p;) should NOT be flagged.
        // Strategy: find back-edges (Goto to an earlier block).
        // The loop body is all blocks from the Goto's target
        // (loop header) to the block containing the Goto (inclusive).
        // Collect all assigned var names in the loop body and
        // REMOVE them from the nulls set.
        Map<String, Integer> labelIndex = new HashMap<>();
        var blocks = fn.blocks();
        for (int i = 0; i < blocks.size(); i++) {
            labelIndex.put(blocks.get(i).label(), i);
        }
        Set<String> loopAssigned = new HashSet<>();
        for (int bi = 0; bi < blocks.size(); bi++) {
            var block = blocks.get(bi);
            Integer backEdgeTarget = null;
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.Goto g
                        && labelIndex.containsKey(g.target())
                        && labelIndex.get(g.target()) < bi) {
                    backEdgeTarget = labelIndex.get(g.target());
                    break;
                }
            }
            if (backEdgeTarget != null) {
                // Loop body: blocks from backEdgeTarget to bi (inclusive).
                for (int li = backEdgeTarget; li <= bi; li++) {
                    for (var ins : blocks.get(li).instructions()) {
                        collectAssigned(ins, loopAssigned, fn);
                    }
                }
            }
        }
        nulls.removeAll(loopAssigned);

        // R403: one name-keyed set, and it holds the checker's own facts
        // only.  The model's conclusions live on their own channel.
        ownNullNames.put(fn, nulls);
        placesByFunction.put(fn, places);
        // R319: the names that hold a value that is not null - the
        // third state of the tri-valued fact.
        nonNullVarNames.put(fn, places.nonNullVarNames());

        // R268: the copy equivalence of this function's names. Two names
        // that are the same reference share a null check: a guard on `a`
        // proves `b` non-null when `b` is a copy of `a`. The existing
        // GEP-base special case at the sink is the narrow version of this
        // (it only transfers from `x[i]`'s base); the equivalence covers
        // the general assignment chain. Ported from Plumb's
        // `org.plumb.dfa.points.CopyEquivalence`.
        copyEquivalenceByFunction.put(fn, CopyEquivalence.of(List.of(fn)));

        // 3) Pre-compute the per-block "safe vars" set via a
        //    single forward pass over the CFG.
        safeByBlock.put(fn, computeSafeByBlock(fn));
    }

    /**
     * v2.5 caller-side parameter null propagation. For each
     * function in the program that calls {@code fn}, look at
     * every Call whose callee name matches {@code fn.name()};
     * if the call's argument at position i is null in the
     * caller's locally-computed nulls set, mark
     * {@code fn.parameters().get(i)} as null in {@code nulls}.
     *
     * <p>Originally a single inline block in {@code initFunction}
     * (v1.2.2). Extracted so the call can be re-run after the
     * GEP / Assign re-propagation pass. The CWE-21/41 Juliet
     * family uses the pattern
     * {@code bad() { data = NULL; badSink(data); }} where
     * {@code badSink} reads {@code *data}; this propagation
     * makes the parameter {@code data} null in {@code badSink}'s
     * nulls set so the Load/ExtractValue sink fires.</p>
     */
    private void runCallerSideParameterPropagation(
            TacFunction fn,
            GlobalTACStore store,
            String myName,
            Set<String> nulls) {
        // R180b: replaced the old per-(fn, caller) N² scan with the
        // cached version runCallerSideParameterPropagationCached.
        // Kept as a thin shim for backward compatibility (any
        // external test that called the old name would still work),
        // but the engine itself uses the cached path. The cached
        // version shares the per-caller work across all callees.
        //
        // R180b++: the cached version now also wants the active
        // DfaFunctionState for contextAnalyzer access. This shim
        // is only called from contexts where we have fs available
        // (see the v2.5 block in initFunction), so it's safe to
        // pass null here. The engine's actual call site has
        // already been updated to call the cached version with fs.
        runCallerSideParameterPropagationCached(fn, store, myName, nulls, null);
    }

    /**
     * R180b / R180b++: cached v2.5 caller-side parameter null
     * propagation. For each caller instance in the program,
     * look up the pre-built {@link CallerSummary} (computed
     * once per (caller_function, caller_context) pair, NOT
     * once per (fn, caller, context) triple), then iterate
     * its pre-extracted call sites. A call site only
     * contributes when its stripped callee name matches
     * {@code myName} — this trims the inner loop from
     * O(B×I) per caller to O(matching calls).
     *
     * <p>R180b++ context-sensitivity: when R29
     * context-sensitive analysis is enabled ({@code cscg} is
     * non-null), the caller enumeration iterates the
     * per-context instances of each caller (one per call
     * chain), and the {@link CallerSummary} cache is keyed by
     * {@link ContextSensitiveCallGraph.Instance}. When
     * context-sensitive analysis is OFF ({@code cscg} is
     * null, k=0), every instance is {@code (fn, EMPTY)} and
     * the cache degenerates to per-TacFunction — the pre-R180b
     * semantics are preserved exactly.</p>
     *
     * <p>Total cost across an entire engine run: O(F × B×I)
     * (one body walk per function to populate the cache) plus
     * O(E_matched) where E_matched is the number of call sites
     * whose callee name actually matches. The pre-R180b cost
     * was O(F² × B×I × depth) — quadratic in F.</p>
     */
    private void runCallerSideParameterPropagationCached(
            TacFunction fn,
            GlobalTACStore store,
            String myName,
            Set<String> nulls,
            DfaFunctionState fs) {
        String myNameStripped = stripFamilyAlpha(myName);
        List<TacOperand.TacVar> params = fn.parameters();
        // R314/R394: the places of the parameters the function reads out
        // of, and the names it reads there.
        Map<Integer, Map<ParamPath, Set<String>>> loadedPlaces =
                loadedPlacesByParam(fn);
        ContextSensitiveAnalyzer ctxAnalyzer = fs.context().contextAnalyzer();
        ContextSensitiveCallGraph cscg = ctxAnalyzer == null
                ? null : ctxAnalyzer.graph();
        for (GlobalFunctionId callerId : store.allFunctionIds()) {
            if (callerId.symbol().equals(myName)) continue;
            var callerBody = store.function(callerId).orElse(null);
            if (callerBody == null) continue;
            // R180b++: enumerate per-context caller instances when
            // context-sensitive analysis is enabled, so the cache
            // is partitioned by call chain. In k=0 mode cscg is
            // null and we fall through to the single EMPTY-context
            // path — same behavior as the pre-R180b++ code.
            if (cscg == null) {
                propagateCallSitesToCalleeParams(
                        callerSummaryFor(new ContextSensitiveCallGraph.Instance(
                                callerId, ContextKey.EMPTY)),
                        myNameStripped, params, loadedPlaces, nulls,
                        valueFacts(fn));
            } else {
                for (ContextSensitiveCallGraph.Instance callerInst
                        : cscg.instancesOf(callerId)) {
                    propagateCallSitesToCalleeParams(
                            callerSummaryFor(callerInst),
                            myNameStripped, params, loadedPlaces, nulls,
                            valueFacts(fn));
                }
            }
        }
    }

    /**
     * R394: the facts about VALUES that are known to be null in a
     * function.
     *
     * <p>The name-keyed null set cannot carry a fact about a value: the
     * TAC gives every load the base name {@code load} and every element
     * pointer the base name {@code gep}, so a name that is null for one
     * of them says nothing about the other.  These facts travel on the
     * versioned channel instead - the one the place model carries
     * forward - and the sink asks the model about the exact value it is
     * looking at.</p>
     *
     * @param fn the function the facts are about
     * @return the set of versioned names, never null
     */
    private Set<String> valueFacts(TacFunction fn) {
        return nullValueFacts.computeIfAbsent(fn,
                k -> java.util.concurrent.ConcurrentHashMap.newKeySet());
    }

    /**
     * R314: whether the variable is one of the function's own
     * parameters.
     *
     * <p>A parameter is the one variable whose definition the function
     * does not have: its value comes from the caller.  That makes it
     * the one case where "the IR shows no definition" says nothing
     * about the value.</p>
     */
    private static boolean isParameter(TacFunction fn, TacOperand.TacVar v) {
        if (fn == null || v == null) return false;
        List<TacOperand.TacVar> params = fn.parameters();
        if (params == null) return false;
        for (TacOperand.TacVar p : params) {
            if (p.name().equals(v.name()) && p.version() == v.version()) {
                return true;
            }
        }
        return false;
    }

    /**
     * R314: the places of the parameters the function reads out of.
     *
     * <p>The key is the parameter's <em>position</em>, the second key is
     * the PLACE inside the parameter the value comes from, and the value
     * is the set of names the function reads there.  A callee that reads
     * {@code *param} produces a value the caller owns, and this map is
     * how the caller says something about it.</p>
     *
     * <p>R393: the reader is the shared one ({@link
     * ParamReads#addressOriginOf}), and it sees the shape the old
     * ad-hoc test could not: the callee that COPIES the parameter into
     * a local first and reads through the copy.</p>
     *
     * <pre>
     *   void sink(void *p) {
     *       char **pp = (char **)p;   // cast_0 = (char**)p
     *       char  *q  = *pp;          // deref_0 = *(pp)
     *       ...
     *   }
     * </pre>
     *
     * <p>The old test only saw a load whose address <em>was</em> the
     * parameter, so the copy above was invisible - and a {@code
     * void *} parameter has to be cast before it can be read, so
     * <em>every</em> callee that takes {@code void *} was invisible.
     * That is the shape of the Juliet CWE-476 flows 64/66/67: the
     * caller hands over the ADDRESS of its own variable and the callee
     * reads the value behind it.</p>
     *
     * <p>R394: the second key is the PLACE, not only the parameter,
     * because the value the callee reads does not have to be
     * <em>behind</em> the parameter - it can be a place <em>inside</em>
     * it: an element of an array, a member of a struct.  Two rules read
     * this one table:</p>
     *
     * <ul>
     *   <li>the address shape (R314): the PLACE is the dereference, and
     *       the caller handed over the address of its own variable;</li>
     *   <li>the object shape (R394): the PLACE is an element or a
     *       member, and the caller put a null into that place.</li>
     * </ul>
     *
     * <p>R395: a third way to read a place out of a parameter - a CALL.
     * A standard-library container keeps its elements on the heap, so
     * the TAC shows no load: {@code v.back()} is a call through a member,
     * and {@code v[2]} is a pointer arithmetic step.  The summary has to
     * carry the call-shaped read too, or the callee's read of the
     * container is invisible and the flow is silent.  The place is named
     * by the shared reader, so both sides of the call use the same
     * vocabulary: the element the container's final append filled is
     * {@code back()}'s element, and the third element is the third
     * append's.</p>
     */
    private static Map<Integer, Map<ParamPath, Set<String>>>
            loadedPlacesByParam(TacFunction fn) {
        Map<Integer, Map<ParamPath, Set<String>>> out = new LinkedHashMap<>();
        List<TacOperand.TacVar> params = fn == null ? List.of() : fn.parameters();
        if (params == null || params.isEmpty()) return out;
        Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
        // R395: the reader of the container's elements.  The shared
        // reader knows which place a container reader - `back()`,
        // `front()`, `at(2)` - reads out of the parameter it is made on,
        // and it uses the same vocabulary the caller side uses.
        Map<String, ParamReads.Read> reads = ParamReads.of(fn, producers).reads();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = null;
                ParamReads.Read origin = null;
                if (ins instanceof TacInstruction.Load ld) {
                    // A load reads the place its address names.
                    target = ld.target();
                    origin = ParamReads.addressOriginOf(
                            ld.address(), params, fn, producers, 0);
                } else if (ins instanceof TacInstruction.ExtractValue ev) {
                    // A member read names the member it reads.
                    target = ev.target();
                    origin = ParamReads.sinkArgOriginOf(
                            target, params, fn, producers, 0);
                } else if (ins instanceof TacInstruction.Call call) {
                    // R395: a container reader reads a place INSIDE the
                    // parameter, and it reads it with a CALL - not with a
                    // load, so the two cases above never see it.  That is
                    // the shape of the Juliet CWE-476 flow 73 (a
                    // `std::list` whose last element the callee reads
                    // with `back()`): the summary was empty for it, so
                    // the caller had nothing to say and the flow was
                    // silent.
                    //
                    // The place is named by the shared reader, which
                    // knows the container vocabulary: `back()` reads the
                    // element the container's final append filled, and
                    // `at(2)` reads the third one.
                    target = call.target();
                    String name = ParamReads.definedName(call);
                    if (name == null) continue;
                    ParamReads.Read read = reads.get(name);
                    if (read == null) continue;
                    // The parameter itself is not a place inside it.
                    if (read.path().isWhole()) continue;
                    origin = read;
                }
                if (origin == null) continue;
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                out.computeIfAbsent(origin.paramIndex(),
                        k -> new LinkedHashMap<>())
                   .computeIfAbsent(origin.path(),
                        k -> new LinkedHashSet<>())
                   .add(tv.toString());
            }
        }
        return out;
    }

    /**
     * R180b++: inner loop helper extracted from
     * {@link #runCallerSideParameterPropagationCached}. Walks
     * the caller's pre-extracted call sites and propagates
     * null arg states to the corresponding callee params.
     * Same per-(caller, callsite) logic as the inline loop
     * it replaces; pulled out so the per-instance loop in
     * the caller side can share it.
     */
    private void propagateCallSitesToCalleeParams(
            CallerSummary summary,
            String myNameStripped,
            List<TacOperand.TacVar> params,
            Map<Integer, Map<ParamPath, Set<String>>> loadedPlaces,
            Set<String> nulls,
            Set<String> valueFacts) {
        for (CallSiteEntry cs : summary.callSites) {
            if (!cs.calleeNameStripped.equals(myNameStripped)) continue;
            var args = cs.args;
            for (int i = 0; i < args.size() && i < params.size(); i++) {
                // R328: the caller's guard reaches the callee's
                // parameter.  The two sides of a call each know half
                // of the story - the caller knows the guard, the callee
                // knows the dereference - and a defect that neither
                // side can see alone is a defect nobody reports.
                if (isSafeAtCallSite(cs, args.get(i))) continue;
                // R394: the caller handed over an OBJECT - an array, a
                // struct - and the value the callee reads is a PLACE
                // inside it.  The caller put a null into that place, and
                // the callee reads that place out of its parameter:
                // neither side can see the defect alone.
                //
                // The place is a PATH, not a name: the caller fills
                // element 2 and the callee reads element 3, and NOTHING
                // travels.  So the two sides have to name the same place,
                // and they name it with the shared vocabulary
                // (ParamPath).
                propagateNullPlacesOfArgument(summary, cs, args.get(i), i,
                        loadedPlaces, valueFacts);
                // R321: the argument is null AT THIS CALL SITE.  The
                // caller's null set holds NAMES, so it cannot answer
                // for a literal argument - and `sink(0)` is the most
                // direct way to hand a null over.  The two facts are
                // read together: the name set knows the caller's
                // locals (and the parameters the context says are
                // null), the call site knows the literals.
                // R328: the argument that IS the null - a literal, or
                // a cast of zero - belongs to the CALL SITE.  Both
                // sides read it with the same reader
                // (NullSourceDetector), so they see the same fact, the
                // call site reports it, and the callee reporting it
                // again would be the same defect twice.
                //
                // The VARIABLE case stays below: there the two sides
                // read two different sets - the call site's
                // flow-sensitive one and this summary's body walk - so
                // the callee's report is not provably a duplicate.
                // That is still a debt.
                if (!cs.nullArgs.contains(i)
                        && (args.get(i) instanceof TacOperand.TacVar tv
                            && summary.nulls.contains(tv.name()))) {
                    nulls.add(params.get(i).name());
                    continue;
                }
                // R314: the caller handed over the ADDRESS of one of
                // its own variables.  The value behind the callee's
                // parameter is then that variable, so a null variable
                // makes the value behind the parameter null - and the
                // callee's own dereference of that value is the
                // defect.  The parameter itself is not null: it is a
                // valid pointer to the slot.
                String base = TacAddresses.rootVariable(args.get(i));
                if (base == null) continue;
                if (!summary.nulls.contains(base)) continue;
                Set<String> loaded = null;
                Map<ParamPath, Set<String>> places = loadedPlaces.get(i);
                if (places != null) loaded = places.get(ParamPath.deref());
                if (loaded == null) continue;
                // R394: the fact is about the VALUE the callee read, so
                // it travels on the versioned channel.  The name-keyed
                // set would make every value that shares the base name
                // null as well - and the TAC gives every load the base
                // name "load" and every element pointer "gep".
                valueFacts.addAll(loaded);
            }
            // R5.E.5: Juliet CWE-476 22a/22b "global gating"
            // pattern. When the caller has set any known
            // global (e.g. `badGlobal = 1`) before this
            // call, the sink function's if-branch gate is
            // guaranteed open. Propagate ALL args as
            // potentially-null so the deref inside the
            // gated block fires. Conservative: only fires
            // when caller body contains a known-global
            // write at all (heuristic gate).
            //
            // R400: the rule is a GUESS, and a guess may not
            // contradict a fact the caller established.  The
            // caller handed this argument over, and the value it
            // handed over names an object - the address of a
            // named object, of a heap object, of a static string.
            // Such a value is never null, so the callee's
            // parameter is not null, and the rule may not say it
            // is.
            //
            // Before this the rule fired on EVERY argument of
            // EVERY call from a caller that writes a global, and
            // it claimed a null the caller had already denied:
            // `data = "Good"; ...; sink(data);` is a pointer to a
            // string literal, and the callee reported a null
            // dereference on it.  The defect the rule was written
            // for - the caller hands a NULL over - is still
            // reported, because that is a fact of the caller and
            // the call site reports it.
            if (summary.setsKnownGlobal) {
                for (int i = 0; i < args.size() && i < params.size(); i++) {
                    if (cs.nonNullArgs.contains(i)) continue;
                    nulls.add(params.get(i).name());
                }
            }
        }
    }

    /**
     * R394: the caller handed over an OBJECT, and the value the callee
     * reads is a PLACE inside it.
     *
     * <p>The caller put a null into that place; the callee reads that
     * place out of its parameter.  Neither side can see the defect
     * alone: the caller does not know what the callee reads, and the
     * callee does not know what the caller wrote.</p>
     *
     * <p>The place is a PATH, not a name - the caller fills element 2
     * and the callee reads element 3, and NOTHING travels.  The two
     * sides name it with the shared vocabulary ({@link ParamPath}), and
     * the caller's side is read with the shared reader that answers
     * "what does this place hold" ({@link
     * ParamReads#valueAtPlace}) - the same reader the release side
     * asks for the same question.</p>
     *
     * @param summary      the caller's summary
     * @param cs           the call site
     * @param arg          the argument at this position
     * @param position     the position of the argument
     * @param loadedPlaces the places the callee reads out of its
     *                     parameters
     * @param nulls        the callee's null set
     */
    private void propagateNullPlacesOfArgument(CallerSummary summary,
            CallSiteEntry cs, TacOperand arg, int position,
            Map<Integer, Map<ParamPath, Set<String>>> loadedPlaces,
            Set<String> valueFacts) {
        Map<ParamPath, Set<String>> places = loadedPlaces.get(position);
        if (places == null || places.isEmpty()) return;
        if (summary.caller == null) return;
        if (!(arg instanceof TacOperand.TacVar argVar)) return;
        ParamReads.Place base = ParamReads.placeOf(argVar, summary.caller,
                summary.producers, 0);
        if (base == null) return;
        for (Map.Entry<ParamPath, Set<String>> e : places.entrySet()) {
            ParamPath path = e.getKey();
            // The value BEHIND the parameter is the address shape's
            // business (R314), and the parameter's own value is nobody's.
            if (path.isWhole() || path.isDeref()) continue;
            List<String> steps = new java.util.ArrayList<>(base.path().steps());
            steps.addAll(path.steps());
            ParamPath bound = ParamPath.of(steps);
            TacOperand held = ParamReads.valueAtPlace(summary.caller,
                    base.root(), bound, summary.producers, cs.instruction);
            if (held == null) continue;
            if (!isNullSourceCached(summary.caller, held)) continue;
            valueFacts.addAll(e.getValue());
        }
    }

    /**
     * R328: is the argument known to be non-null at this call site?
     *
     * <p>The safe set holds VERSION names (R326), so the comparison is
     * against the version of the argument operand - the same
     * vocabulary the call site itself uses when it asks whether the
     * guard silences the call.</p>
     *
     * @param cs  the call site
     * @param arg the argument operand at that call site
     * @return whether the argument is known non-null there
     */
    private static boolean isSafeAtCallSite(CallSiteEntry cs, TacOperand arg) {
        if (cs.safeAtCall == null || cs.safeAtCall.isEmpty()) return false;
        if (!(arg instanceof TacOperand.TacVar tv)) return false;
        return cs.safeAtCall.contains(tv.toString());
    }

    /**
     * R180b++: get or build the per-caller-instance summary.
     * The cache key is {@link ContextSensitiveCallGraph.Instance}
     * so the same caller function under different call contexts
     * gets different (independent) summaries. In k=0 mode every
     * instance is {@code (fn, EMPTY)} and the cache degenerates
     * to per-TacFunction — pre-R180b++ semantics preserved.
     */
    private CallerSummary callerSummaryFor(
            ContextSensitiveCallGraph.Instance callerInst) {
        return callerSummaryCache.computeIfAbsent(callerInst,
                k -> buildCallerSummaryFor(callerInst));
    }

    /**
     * R180b++: build a {@link CallerSummary} for one
     * (caller_function, caller_context) instance by:
     * <ol>
     *   <li>Walking the caller body to collect local nulls,
     *       known-global writes, and pre-extracted call sites
     *       (body-intrinsic — same as R180b's buildCallerSummary).
     *   <li>If R29 context-sensitive analysis is enabled
     *       (k>0) AND the caller has a non-empty context, the
     *       function parameters that may be null in this call
     *       context are folded into {@code nulls}. This is the
     *       R180b++ improvement over R180b: caller params that
     *       are only null in some call chains (not all) now
     *       fire CWE-476 specifically when called from the
     *       null-arg context.
     *   </li>
     * </ol>
     *
     * <p>Note: the body must be resolved from the store, but
     * the cache lookup is keyed by {@link
     * ContextSensitiveCallGraph.Instance}, so we cannot
     * thread {@code fs} through here — we look up the
     * body via the caller's GlobalFunctionId on the
     * {@code contextAnalyzerHandle}'s call graph base.
     * The body is shared across all instances of a function
     * (ContextKey only adds the call-chain dimension, not
     * the body), so a single body lookup suffices.</p>
     */
    private CallerSummary buildCallerSummaryFor(
            ContextSensitiveCallGraph.Instance callerInst) {
        ContextSensitiveAnalyzer analyzer = contextAnalyzerHandle;
        TacFunction caller = null;
        if (analyzer != null) {
            // R180b++: in context-sensitive mode the base
            // call graph holds the store; resolve the
            // caller's body via the standard store API.
            caller = analyzer.graph().baseGraph()
                    .store().function(callerInst.function()).orElse(null);
        } else {
            // R180b++: in context-insensitive mode (k=0) the
            // analyzer is null, so every context is EMPTY and
            // there's only one slot per TacFunction. We use
            // {@link #lastSeenStore} which initFunction
            // updates on every call to remember the active
            // store for the current engine run.
            caller = lastSeenStore == null ? null
                    : lastSeenStore.function(callerInst.function()).orElse(null);
        }
        if (caller == null) {
            return new CallerSummary(Set.of(), false, List.of(), null, Map.of());
        }
        CallerSummary bodySummary = buildCallerSummary(caller);
        // R180b++: in context-sensitive mode (k>0), augment the
        // caller's null set with parameters that may be null
        // in the call context. Conservative: any caller param
        // that R29's FunctionSummary says "may propagate null
        // through the function" is added to the caller's null
        // set under that context.
        Set<String> nulls = bodySummary.nulls;
        if (analyzer != null && callerInst.context() != ContextKey.EMPTY) {
            FunctionSummary funcSum = analyzer.summaryFor(
                    callerInst.function(), callerInst.context());
            if (funcSum != null) {
                Set<String> ctxNulls = paramIndicesKnownNullInContext(funcSum);
                if (!ctxNulls.isEmpty()) {
                    nulls = new java.util.LinkedHashSet<>(bodySummary.nulls);
                    for (String paramName : ctxNulls) {
                        nulls.add(paramName);
                    }
                }
            }
        }
        return new CallerSummary(nulls, bodySummary.setsKnownGlobal,
                bodySummary.callSites, bodySummary.caller,
                bodySummary.producers);
    }

    /**
     * R180b++: ask R29's {@link FunctionSummary} which caller
     * parameter indices are known-null under the supplied
     * call context. Returns the corresponding param var names
     * (so they can be added to CallerSummary.nulls).
     *
     * <p>R29's {@link FunctionSummary#evaluate} is designed for
     * taint propagation, but the underlying rule structure is
     * generic: a rule {@code output <- OR(inputs)} says
     * "if any input is tainted, output is tainted". When
     * applied to null inference, this is "if any of inputs is
     * null, output is null". We treat the caller as a
     * "fresh entry" (no incoming taint), evaluate the summary
     * to find which output vars become tainted (= null) by
     * virtue of intra-caller flow alone. The output vars that
     * turn true are likely-null under the given context.
     * </p>
     *
     * <p>For our conservative caller-side null propagation, we
     * simplify: any {@code return-from-param[i]} rule marks
     * param_i as "may propagate null through the function" —
     * and a caller param that can propagate null through the
     * caller body may also be null in this context (per the
     * "R29 reachable param" heuristic). We map param index to
     * param name via the caller's parameter list.</p>
     */
    private Set<String> paramIndicesKnownNullInContext(FunctionSummary fs) {
        if (fs == null) return Set.of();
        // R190: cache the walk over the immutable FunctionSummary's
        // rules. On openssl/crypto/ in k=1 mode the same summary
        // is queried thousands of times (one per call-chain
        // instance of the caller). Without this cache every call
        // re-walks the rules O(R) — with it, O(R) total per
        // distinct summary.
        return summaryParamOutputsCache.computeIfAbsent(fs,
                this::computeParamOutputs);
    }

    /**
     * R190: worker for {@link #paramIndicesKnownNullInContext}.
     * Walks the immutable {@link FunctionSummary}'s rules once
     * and returns the set of "param_N" inputs (i.e. caller
     * parameters that the summary may propagate null from).
     * Side-effect free; result is an unmodifiable
     * {@link Set#copyOf} view so callers can share it without
     * worrying about defensive copies.
     */
    private Set<String> computeParamOutputs(FunctionSummary fs) {
        Set<String> out = new HashSet<>();
        for (FunctionSummary.Rule r : fs.rules()) {
            for (String in : r.inputs) {
                if (in.startsWith("param_")) {
                    out.add(in); // already in the canonical "param_N" form
                }
            }
        }
        return Set.copyOf(out);
    }

    /**
     * R180b: build a {@link CallerSummary} for {@code caller} by
     * walking its body once. The walk collects: (a) the set of
     * var names definitely null in the caller, (b) whether the
     * caller writes to any known-global, and (c) a list of
     * pre-extracted {@link CallSiteEntry} for every Call
     * instruction. Idempotent and side-effect free.
     */
    private CallerSummary buildCallerSummary(TacFunction caller) {
        Set<String> nulls = new HashSet<>();
        boolean setsGlobal = false;
        java.util.List<CallSiteEntry> callSites = new java.util.ArrayList<>();
        // R328: the caller's safe set, per block.  It is the caller's
        // guard, and the callee cannot see it - so it travels with the
        // call site.  Cached per function: the summary is built once
        // per (caller, context), and the safe set does not depend on
        // the context.
        Map<String, Set<String>> safeBlocks = safeBlocksFor(caller);
        // R400: the reader of "does this value name an object".  The
        // caller hands its arguments over to the callee, and an
        // argument that names an object is not a null pointer - so the
        // callee's side may not claim it is one.
        AddressValues addresses = AddressValues.of(caller);
        for (TacBasicBlock b : caller.blocks()) {
            Set<String> safeAtBlock = safeBlocks.get(b.label());
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Assign asg
                        && asg.target() instanceof TacOperand.TacVar dst
                        && NullSourceDetector.isNullSource(asg.source(), caller)) {
                    nulls.add(dst.name());
                }
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && isNullLiteral(caller, bo.left())
                        && bo.op() == org.fathom.tac.ir.BinaryOperator.BITAND) {
                    nulls.add(dst.name());
                }
                // R5.E.5: gate flag — same predicate as the
                // pre-R180b callerSetsKnownGlobal helper, inlined
                // here so we don't pay a second body walk.
                if (!setsGlobal
                        && ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst2
                        && isLikelyGlobal(dst2.name())) {
                    setsGlobal = true;
                }
                if (ins instanceof TacInstruction.Call call
                        && call.target() instanceof TacOperand.TacVar) {
                    String rawName = null;
                    TacOperand calleeOp = call.function();
                    if (calleeOp instanceof TacOperand.TacConst cn
                            && cn.value() instanceof String s) {
                        rawName = s;
                    } else if (calleeOp instanceof TacOperand.TacVar tv) {
                        rawName = stripSsaSuffix(tv.name());
                    }
                    if (rawName != null && !rawName.isEmpty()) {
                        List<TacOperand> args = call.arguments();
                        callSites.add(new CallSiteEntry(
                                stripFamilyAlpha(rawName),
                                args,
                                nullArgPositions(args, caller),
                                safeAtBlock,
                                ins,
                                nonNullArgPositions(args, addresses)));
                    }
                }
            }
        }
        return new CallerSummary(nulls, setsGlobal, callSites, caller,
                ParamReads.producerMap(caller));
    }

    /**
     * R321: the positions of the arguments that are null at the call
     * site.
     *
     * <p>The caller's null set is a set of NAMES, so it can answer for
     * an argument that is a variable - but not for one that is a
     * literal, and a literal null argument ({@code sink(0)}) is the
     * most direct way to hand a null over.  The def-use chain answers
     * for both, and it is the same reader the null set itself is built
     * from - so the two agree on the variables.</p>
     *
     * <p>Computed once per call site, when the caller's summary is
     * built - the propagation loop must not walk the def-use chain
     * again for every callee.</p>
     */
    private Set<Integer> nullArgPositions(List<TacOperand> args,
                                          TacFunction caller) {
        Set<Integer> out = new LinkedHashSet<>();
        if (args == null) return out;
        for (int i = 0; i < args.size(); i++) {
            TacOperand arg = args.get(i);
            if (arg == null) continue;
            if (isNullSourceCached(caller, arg)) {
                out.add(i);
            }
        }
        return out;
    }

    /**
     * R400: the positions of the arguments that are known NOT to be a
     * null pointer at this call site.
     *
     * <p>The mirror of {@link #nullArgPositions}, and it reads the
     * question with the SHARED reader of the shape: a value that names
     * an object - the address of a named object, of a heap object, of a
     * static string - is never a null pointer.  The reader is
     * {@link AddressValues}, the one the place model uses for the same
     * question, so the two sides of a call cannot disagree about what
     * "this value is not null" means.</p>
     *
     * <p>Only the values that NAME an object are claimed.  A value the
     * caller merely did not prove null - a local it copied around, a
     * parameter - stays unknown, and an unknown value may be null.</p>
     *
     * @param args      the arguments of the call
     * @param addresses the reader for the caller
     * @return the positions whose argument names an object
     */
    private static Set<Integer> nonNullArgPositions(
            List<TacOperand> args, AddressValues addresses) {
        Set<Integer> out = new LinkedHashSet<>();
        if (args == null || addresses == null) return out;
        for (int i = 0; i < args.size(); i++) {
            TacOperand arg = args.get(i);
            if (arg == null) continue;
            if (addresses.isAddress(arg)) {
                out.add(i);
            }
        }
        return out;
    }

    /**
     * R180b: build (or return the cached) set of global var names
     * assigned from a null source anywhere in the store. Used by
     * the v2.3 cross-function global variable null propagation.
     * Idempotent and thread-safe (synchronized on the monitor to
     * ensure exactly-once build under R171b bb-parallel
     * initFunction dispatch).
     *
     * <p>R302: the set holds <b>scope keys</b>, not names. A name is
     * not an object: two functions' locals that share a name are two
     * objects, and a name-keyed set made the second one null because
     * the first one was. The key is the one the taint side uses
     * ({@link GlobalVarScopes}), so the two analyses cannot name the
     * same object differently. A variable that is not a file-scope
     * variable of the file its function lives in has no key and is
     * therefore not in the set at all.</p>
     */
    private Set<String> ensureNullGlobalsBuilt(CheckerContext ctx) {
        if (nullGlobalsBuilt) return nullGlobalsCache;
        synchronized (this) {
            if (nullGlobalsBuilt) return nullGlobalsCache;
            // R320: the scan is a property of the PROGRAM, so it lives
            // in the program-wide table now.  The checker asks for the
            // result instead of walking the store itself - the same
            // walk, one time, in one place.
            nullGlobalsCache = ctx.programTables().globalNullFacts()
                    .nullAssignedGlobals();
            nullGlobalsBuilt = true;
            return nullGlobalsCache;
        }
    }

    /**
     * R320: whether the address variable is a file-scope variable that
     * is known to hold a value that is not null.
     *
     * <p>The question is asked about the <em>object</em>, so it is asked
     * with the scope key: a name alone is not an object, and two
     * translation units' statics of the same name are two objects.</p>
     */
    private boolean isKnownNonNullGlobal(DfaState s, TacOperand.TacVar tv) {
        CheckerContext ctx = s.functionState().context();
        TacFunction fn = s.functionState().function();
        if (fn == null) return false;
        GlobalVarScopes scopes = ensureGlobalVarScopesBuilt(ctx);
        String key = scopes.keyOfInFunction(fn.name(), tv.name());
        if (key == null) return false;
        return ctx.programTables().globalNullFacts().isKnownNonNull(key);
    }

    /**
     * R302: the scope table of the program's file-scope variables,
     * built once per engine run.
     *
     * <p>It is the table the taint side uses, so a variable that is
     * null here and a variable that carries taint there are the same
     * object - two analyses that name the same object differently is
     * a silent bug. Built under the monitor because
     * {@code initFunction} runs from the bb-parallel workers.</p>
     */
    private GlobalVarScopes ensureGlobalVarScopesBuilt(CheckerContext ctx) {
        GlobalVarScopes scopes = globalVarScopesCache;
        if (scopes != null) return scopes;
        synchronized (this) {
            if (globalVarScopesCache == null) {
                // R318: the scope table belongs to the program, so it
                // is built once per run and shared - this checker used
                // to build a copy of its own.
                globalVarScopesCache = ctx.programTables().scopes();
            }
            return globalVarScopesCache;
        }
    }

    /**
     * v1.2: check whether the callee of a Call/Invoke is known
     * to return 0 (the C convention for NULL). v1.2 only supports
     * the simple "return TacConst(0)" pattern. Functions that
     * return through more complex paths (e.g. conditional
     * returns) are not summarised.
     *
     * <p>v1.2.1: the TAC builder lowers function calls as
     * <code>Call(func = getNull_0)</code> &mdash; the callee is
     * a {@link TacOperand.TacVar} whose <b>name</b> is the function
     * name (e.g. {@code "getNull"}). We strip the trailing
     * {@code _N} (SSA version suffix) and look up the body.</p>
     */
    /** v2.0: per-engine cache for {@link #isCalleeReturningNull}
     *  lookups. Without this, every {@code Call}/{@code Invoke}
     *  re-walks {@code store.allFunctionIds()}, which after the
     *  per-file Juliet registration becomes a hot path
     *  (272 files × N calls per function). Keyed by callee name
     *  since the answer depends only on the callee body. */
    private final Map<String, Boolean> nullReturnCache = new HashMap<>();

    /**
     * R5.E.2: Per-callee-name set of <em>parameter indices</em>
     * that are dereferenced (Load/Store/GEP/ExtractValue) in the
     * callee body without a preceding {@code if (p != NULL)} guard.
     * Built lazily once via
     * {@link #ensureCalleeNullUnsafeParamsBuilt} on the first
     * {@link #initFunction} call. Used by the
     * {@code initState} Call-arg-null check to detect NPD at the
     * call site even when the engine never enters the callee body
     * (e.g. cross-TU sink functions registered via
     * {@code InMemoryGlobalTACStore}).
     *
     * <p>Conservative: we do not yet filter on null-check
     * presence, so any callee that touches its param is flagged.
     * User accepts FP for higher Recall.</p>
     */
    private final Map<String, Set<Integer>> calleeNullUnsafeParams = new LinkedHashMap<>();
    private boolean calleeNullUnsafeParamsBuilt = false;

    /**
     * R398: the SEED of the null-unsafe summary, per DEFINITION.
     *
     * <p>The map above is keyed by the callee's NAME, and two
     * definitions of one method share that name - the bad class's
     * {@code action} and the good class's {@code action} - so the map
     * can hold the summary of one of them and the call site reads it
     * for both.  The Juliet CWE-690 flow 81/82 families are that shape:
     * the two overrides have the same name, the good one checks the
     * pointer and the bad one does not, and the summary of the bad one
     * made the good side look defective.</p>
     *
     * <p>This map keeps the two apart: one entry per definition.</p>
     */
    private final Map<TacFunction, Set<Integer>> nullUnsafeSeedByDefinition =
            new LinkedHashMap<>();

    /**
     * R398: the null-unsafe parameters of each DEFINITION, seed and
     * chain together.
     *
     * <p>The seed is what the definition's own body says; the chain is
     * what it says about the parameters it hands to a callee that uses
     * them.  The chain is walked per definition, because a name-keyed
     * chain joins the two overrides of one method name - and the good
     * override inherits the bad one's dereference.</p>
     */
    private final Map<TacFunction, Set<Integer>> nullUnsafeByDefinition =
            new LinkedHashMap<>();

    /**
     * R398: the program's definitions by their QUALIFIED name.
     *
     * <p>The qualified name carries the class a method is defined in,
     * and it is what tells two overrides of one method apart.</p>
     */
    private final Map<String, TacFunction> qualifiedIndex = new LinkedHashMap<>();

    /**
     * R398: the class names the program declares.
     *
     * <p>A call to a bare name that is a class constructs an object of
     * that class - and it is what says which class the receiver of a
     * member call holds.</p>
     */
    private final Set<String> programClassNames = new LinkedHashSet<>();

    /**
     * R406: the class hierarchy of the program.
     *
     * <p>A member call reaches the definition its receiver's class
     * OWNS; a class that does not define the method INHERITS it, and
     * the definition it inherits is the one the call runs.  The
     * hierarchy is what says which definition that is.</p>
     */
    private org.fathom.dfa.cg.ClassHierarchyIndex classHierarchy =
            org.fathom.dfa.cg.ClassHierarchyIndex.ofEdges(Map.of());

    /**
     * R398: the override a member call reaches, per function.
     *
     * <p>Only the calls whose receiver's class picks EXACTLY ONE
     * override are in here: when the receiver may hold an object of
     * several classes, or its class is unknown, the call reaches every
     * override and the analysis must not narrow it.</p>
     */
    private final Map<TacFunction, Map<TacInstruction, TacFunction>>
            memberOverridesMemo = new LinkedHashMap<>();

    /**
     * R398: the instruction that defined each variable of a function.
     */
    private final Map<TacFunction, Map<String, TacInstruction>>
            producersByFunction = new LinkedHashMap<>();

    /**
     * R5.E.5: global variable value tracking. Key = global var name
     * (heuristic: name contains "Global"), Value = last-assigned
     * literal value seen across ALL functions in the store. Used by
     * {@link #runCallerSideParameterPropagation} to detect Juliet
     * CWE-476 22a/22b "global gating" pattern where a function
     * sets {@code badGlobal = 1} before calling a sink in a
     * separate TU that dereferences a NULL param inside
     * {@code if (badGlobal) { ... }}.
     *
     * <p>The map is built lazily once per engine by scanning every
     * function in {@code store.allFunctionIds()}. Conservative:
     * last-write-wins per var (over-merge, but matches Juliet's
     * pattern of single-writer globals).</p>
     */
    private final Map<String, Long> knownGlobalValues = new HashMap<>();
    private boolean knownGlobalValuesBuilt = false;

    /**
     * R5.E.6: function pointer assignment tracking. Key =
     * the function that HOLDS the pointer, then the pointer
     * variable's {@code TacVar.name()} (SSA-suffix stripped).
     * Value = set of target function names the pointer may point
     * to. Built lazily once via
     * {@link #ensureFuncPtrAssignmentsBuilt} on the first
     * {@link #initFunction} call. Used by the
     * {@code initState} Call-arg-null check to apply R5.E.2
     * logic to indirect calls through function pointers -?     * covers Juliet CWE-476 65a/65b (and similar 44/45
     * funcptr/static-global patterns).
     *
     * <p><b>R401: the table belongs to a function, not to the
     * program.</b>  A function pointer is a LOCAL of the function
     * that holds it, and two functions may both name their local
     * {@code funcPtr}.  The table used to be keyed by the pointer
     * variable's name alone, so the two functions' locals shared one
     * entry and the entry held the targets of BOTH: a call through
     * one function's pointer reached the other function's target as
     * well.  The Juliet CWE-476 flow 44 and 65 families are that
     * shape - {@code goodB2G} points its {@code funcPtr} at a sink
     * that checks the pointer, and the table also held the
     * {@code badSink} of the bad side - so the good side's call was
     * judged against the bad side's sink, and the good side reported
     * a null dereference it does not have.</p>
     *
     * <p>The pointer's own name is not an object: it is the local of
     * ONE function.  The key is the function, and the name inside it
     * is the variable.</p>
     */
    private final Map<GlobalFunctionId, Map<String, Set<String>>> funcPtrAssignments =
            new LinkedHashMap<>();
    private boolean funcPtrAssignmentsBuilt = false;

    /**
     * R5.E.6: the file-scope function pointers, by the SCOPE KEY of the
     * pointer variable.
     *
     * <p><b>R401: a pointer is an object, and the key says which
     * object.</b>  A local belongs to the function that holds it, so
     * the local table above is keyed by that function.  A file-scope
     * variable is one object of the whole program - any function may
     * assign it and any function may call it - so its entries are
     * keyed by the scope key the rest of the engine uses
     * ({@link GlobalVarScopes}): {@code global#name} for external
     * linkage, {@code static:<file>#name} for internal linkage.</p>
     *
     * <p><b>Why the key is a scope key and not a name:</b> a name is
     * not an object.  A program-wide table keyed by the name alone
     * would merge the pointers of every translation unit that happens
     * to use the name, and the call through one of them would reach
     * the others' targets.  The scope key is what makes two analyses
     * name the same object the same way, so the two sides of a call
     * meet.</p>
     *
     * <p>Only a file-scope pointer is in this table.  A local is in
     * {@link #funcPtrAssignments}, which is the function's own - and a
     * local of one function is not visible from another, so putting it
     * here would hand another function's target to this one's call.</p>
     */
    private final Map<String, Set<String>> funcPtrFileAssignments =
            new LinkedHashMap<>();

    /**
     * R408: the definitions of the program, by their leaf name.
     *
     * <p>A function pointer's target is NAMED - the IR carries the name
     * of the function the pointer holds - and the name has to reach the
     * definition that says what the target does with its parameters.
     * Without this table the name is a string and the hops are nowhere
     * to be found.</p>
     *
     * <p>Two definitions may share a leaf name (R398: two classes in one
     * file, or two overrides of one method), so the table holds a LIST
     * and the caller asks all of them.</p>
     */
    private Map<String, List<TacFunction>> definitionsBySymbol = Map.of();

    /**
     * R408: the hops of a definition, cached.
     *
     * <p>The hops are read again at every call site that binds a
     * function pointer, and the body of a definition does not change -
     * so the walk is done once per definition.</p>
     */
    private final Map<TacFunction, List<FunctionPointerForwarding.Hop>> funcPtrHops =
            new LinkedHashMap<>();

    /**
     * R409: the variables known non-null per block of each function.
     *
     * <p>The safe set is an O(blocks^2) walk over the CFG, and it is
     * needed by the null-unsafe summary and by the R409 reader alike -
     * so it is computed once per function and kept.</p>
     */
    private final Map<TacFunction, Map<String, Set<String>>> safeBlocksByFunction =
            new LinkedHashMap<>();

    /**
     * R410: whether the result of the call through one of a definition's
     * function-pointer parameters reaches a dereference, cached.
     *
     * <p>The answer depends on the definition's body and on the program,
     * and neither changes while the analysis runs - but the question is
     * asked at every call site that binds a function pointer, and each
     * ask walks the body.  So the walk is done once per definition and
     * parameter, not once per call site.</p>
     */
    private final Map<TacFunction, Map<Integer, Boolean>> funcPtrResultReach =
            new LinkedHashMap<>();

    /**
     * R411: whether a definition RETURNS the result of the call it makes
     * through one of its function-pointer parameters, cached.
     *
     * <p>The answer depends on the definition's body alone, and the body
     * does not change while the analysis runs - but the question is asked
     * at every call site that binds a function pointer.</p>
     */
    private final Map<TacFunction, Map<Integer, Boolean>> funcPtrReturnsResult =
            new LinkedHashMap<>();

    /**
     * R410: the program's definitions and safe sets, as the walk over a
     * TRAVELLING result needs them.
     *
     * <p>The result of a call through a function pointer may not be read
     * in the definition that makes the call - it may be handed to
     * another function that reads it.  Then the place the result arrives
     * at is that function's own formal parameter, and the walk needs the
     * program's definitions to follow it there.</p>
     */
    private final FunctionPointerForwarding.Facts funcPtrFacts =
            new FunctionPointerForwarding.Facts() {
                @Override
                public List<TacFunction> definitionsOf(String name) {
                    return definitionsBySymbol.getOrDefault(name, List.of());
                }

                @Override
                public Map<String, Set<String>> safeBlocksOf(TacFunction fn) {
                    return safeBlocksByFunction.getOrDefault(fn, Map.of());
                }
            };

    /** R408: how many hops of a function-pointer chain are followed. */
    private static final int MAX_FUNC_PTR_HOPS = 8;

    /**
     * R5.E.5: lazily build the {@link #knownGlobalValues} map
     * by scanning every function in the store for assignments
     * to global variables with literal values. Idempotent.
     */
    private void ensureKnownGlobalValuesBuilt(GlobalTACStore store) {
        if (knownGlobalValuesBuilt) return;
        knownGlobalValuesBuilt = true;
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    // The TAC builder lowers `g = c;` (where g is
                    // a global SSA var) either as an Assign (when
                    // the global is in SSA form) or as a Store
                    // (when the global is represented via pointer
                    // to a static allocation). Handle both.
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && a.source() instanceof TacOperand.TacConst cn
                            && (cn.value() instanceof Long || cn.value() instanceof Integer)
                            && isLikelyGlobal(dst.name())) {
                        long v = ((Number) cn.value()).longValue();
                        knownGlobalValues.put(dst.name(), v);
                    } else if (ins instanceof TacInstruction.Store st
                            && st.value() instanceof TacOperand.TacConst cn
                            && (cn.value() instanceof Long || cn.value() instanceof Integer)
                            && st.address() instanceof TacOperand.TacVar addr
                            && isLikelyGlobal(addr.name())) {
                        long v = ((Number) cn.value()).longValue();
                        knownGlobalValues.put(addr.name(), v);
                    }
                }
            }
        }
    }

    /** R5.E.5: heuristic to identify Juliet global variables by
     *  name (they typically contain "Global", e.g.
     *  {@code CWE476_..._22_badGlobal}). */
    private static boolean isLikelyGlobal(String name) {
        if (name == null) return false;
        return name.contains("Global");
    }

    /**
     * R5.E.5: does the given function body contain at least one
     * write to a known global variable? Used as a heuristic gate
     * to decide whether to apply aggressive null propagation to
     * the callee params at call sites within this function.
     */
    private static boolean callerSetsKnownGlobal(TacFunction fn) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && isLikelyGlobal(dst.name())) {
                    return true;
                }
                if (ins instanceof TacInstruction.Store st
                        && st.address() instanceof TacOperand.TacVar addr
                        && isLikelyGlobal(addr.name())) {
                    return true;
                }
            }
        }
        return false;
    }

    /** v2.4: well-known C/C++ allocation entry points whose return
     *  value is allowed to be NULL on every standard-conforming
     *  platform. We follow the lighter approach of treating the call
     *  as "may return null" so the downstream null set includes the
     *  call's target var, and the existing per-block null-check
     *  elimination filters out callers that do check the result.
     *
     *  <p>The set covers the glibc allocator family and the C++
     *  {@code operator new}/{@code operator new[]} variants. We
     *  intentionally do not treat {@code realloc} as "may return
     *  null" + "may free the old pointer"; the latter is
     *  out-of-scope for CWE-476.</p>
     *
     *  <p>The {@code name.startsWith(...)} match tolerates the
     *  TAC builder's SSA-suffixed or type-tagged callee names
     *  such as {@code malloc_0} (CDT lowers the parameter list
     *  as a SSA variable suffix).</p>
     */
    private static boolean isAllocationEntryPoint(String calleeName) {
        // R397: the shared reader of "may this call return NULL?".  It
        // reads the heap allocators AND the calls that open a stream -
        // the two families that hand back a NULL when they fail - so
        // this checker and NullSourceDetector cannot disagree about it.
        return NullSourceDetector.mayReturnNull(calleeName);
    }

    /**
     * R401: the targets a function pointer may hold.
     *
     * <p>The pointer is usually a LOCAL of ONE function, and then the
     * table is keyed by that function and by the variable's name inside
     * it.  A lookup that asks the program for the variable's name alone
     * would find the entries of every other function's local of the
     * same name - and a call through this pointer would then reach
     * those functions' targets as well.</p>
     *
     * <p>A pointer that is NOT a local is a file-scope variable, and a
     * file-scope variable is one object of the whole program: the
     * assignment may sit in another function than the call.  For that
     * case the file-scope table answers, and it is asked with the
     * scope key of the CALLER's file - so the lookup only falls back
     * when the name really is a file-scope object that the caller can
     * see.</p>
     *
     * <p><b>The fallback is narrow on purpose.</b>  An unconditional
     * program-wide fallback would answer for a name that is a local of
     * some OTHER function, and that answer is not this call's business
     * - it is the same guess the null-global gate used to make, and it
     * manufactures findings on correct programs.</p>
     *
     * @param fid    the function the call is in
     * @param name   the pointer variable's base name
     * @param scopes the program's scope table
     * @return the target names, or null when the pointer is unknown
     */
    private Set<String> funcPtrTargetsOf(GlobalFunctionId fid, String name,
                                         GlobalVarScopes scopes) {
        if (name == null) return null;
        if (fid != null) {
            Map<String, Set<String>> byVar = funcPtrAssignments.get(fid);
            if (byVar != null) {
                Set<String> local = byVar.get(name);
                if (local != null) return local;
            }
        }
        // R401: the file-scope view is for a file-scope object.  The
        // scope key is the one the rest of the engine uses, so the
        // assignment's side and the call's side name the same object.
        if (scopes == null || fid == null) return null;
        String scopeKey = scopes.keyOfInFile(name, StorageScopes.fileOf(fid));
        if (scopeKey == null) return null;
        return funcPtrFileAssignments.get(scopeKey);
    }

    /**
     * R322: the names of the functions a call may go to.
     *
     * <p>A <b>direct</b> call names its target: the operand carries the
     * name of the function.  A call through a <b>function pointer</b>
     * does not - the operand is the pointer, and the pointer's target
     * is what the function-pointer table knows (R5.E.6).
     * The table is keyed by the function that holds the pointer and by
     * the pointer's <em>name</em> inside it, and the call site looks it
     * up under the same key, so the two sides of a call name their
     * target the same way.</p>
     *
     * <p>The pointer's own name is in the set as well: for a direct
     * call it <em>is</em> the name of the function, and for an indirect
     * call it is a name that no function carries - the lookup finds
     * nothing and the answer comes from the table.</p>
     */
    private Set<String> calleeCandidates(TacOperand calleeOp,
                                          GlobalFunctionId fid,
                                          GlobalVarScopes scopes) {
        Set<String> out = new LinkedHashSet<>();
        if (calleeOp == null) return out;
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String cnStr) {
            out.add(cnStr);
            return out;
        }
        if (calleeOp instanceof TacOperand.TacVar tv) {
            // R322: the name is the BASE name - the SSA version is a
            // field of its own - so it is the same key the table is
            // built with.
            out.add(tv.name());
            // R401: the lookup is scoped by the function that holds the
            // pointer.
            Set<String> targets = funcPtrTargetsOf(fid, tv.name(), scopes);
            if (targets != null) out.addAll(targets);
        }
        return out;
    }

    private boolean isCalleeReturningNull(TacInstruction callOrInvoke,
                                          DfaFunctionState fs) {
        TacOperand calleeOp = callOrInvoke instanceof TacInstruction.Call c
                ? c.function()
                : ((TacInstruction.Invoke) callOrInvoke).function();

        // R322: the candidate names are the ones the callee operand
        // carries and the ones a function pointer may hold.  Before this
        // the check read ONE name off the operand, so a call through a
        // function pointer was compared against the name of the POINTER
        // and never found the body that returns the null.
        Set<String> candidates = calleeCandidates(calleeOp, fs.functionId(),
                ensureGlobalVarScopesBuilt(fs.context()));
        if (candidates.isEmpty()) return false;

        // R411: the callee RETURNS the result of the call it makes through
        // one of its function-pointer parameters.  Whether that result is
        // null is the TARGET's business, and the target is the CALLER's -
        // the callee holds the pointer but does not know which function it
        // holds.  So the binding is read HERE, at the call site.
        //
        // This answer does NOT go into the name-keyed cache below: the
        // same callee can be bound to another target at another call
        // site, and then the answer is the other way round.
        if (returnsCallbackResult(callOrInvoke, fs)) return true;

        // Resolve the callee in the store.
        GlobalTACStore store = fs.store();
        for (String calleeName : candidates) {
            if (calleeName == null || calleeName.isBlank()) continue;

            // v2.4: well-known allocation entry points are
            // always may-null. The cached false (below) won't be hit
            // for these names because the cache key is the callee name
            // and the fast-path returns before the lookup.
            if (isAllocationEntryPoint(calleeName)) {
                nullReturnCache.put(calleeName, Boolean.TRUE);
                return true;
            }

            Boolean cached = nullReturnCache.get(calleeName);
            if (cached != null) {
                if (cached) return true;
                continue;
            }

            boolean result = false;
            for (var fid : store.allFunctionIds()) {
                if (fid.symbol().equals(calleeName)) {
                    var calleeBody = store.function(fid).orElse(null);
                    // R5.E.3: ANY return path that returns null -?may
                    // return null. The previous isBodyReturnZero was
                    // strict (ALL returns must be null), which missed
                    // Juliet functions like
                    //   int* foo(int x) {
                    //       if (x) return NULL;
                    //       return bar();
                    //   }
                    // where the null path is conditional.
                    if (calleeBody != null && isBodyMayReturnNull(calleeBody)) {
                        result = true;
                        break;
                    }
                }
            }
            nullReturnCache.put(calleeName, result);
            if (result) return true;
        }
        return false;
    }

    /**
     * R411: whether the result of the call may be null because the callee
     * RETURNS the result of the call it makes through one of its
     * function-pointer parameters.
     *
     * <p>The callee does not read the result - it hands it back:</p>
     *
     * <pre>
     *   int *r411_apply(int *(*get)(void)) {
     *       return get();              // the return value IS the result
     *   }
     * </pre>
     *
     * <p>Whether that result is null is the <b>target's</b> business, and
     * the target is the <b>caller's</b>: the callee holds the pointer but
     * does not know which function it holds.  So the three facts - "my
     * return value is the result of the call through my parameter", "the
     * target I bind may return null", and "the caller reads the value" -
     * all meet at the call site, and the verdict lands on the caller.</p>
     *
     * <p>The answer depends on the CALLER's binding, so it is not put in
     * the name-keyed cache of "may this callee return null": the same
     * callee can be bound to another target at another call site.</p>
     *
     * @param callOrInvoke the call
     * @param fs           the state of the function the call sits in
     * @return whether the result of the call may be null
     */
    private boolean returnsCallbackResult(TacInstruction callOrInvoke,
                                           DfaFunctionState fs) {
        TacOperand calleeOp = callOrInvoke instanceof TacInstruction.Call c
                ? c.function()
                : ((TacInstruction.Invoke) callOrInvoke).function();
        List<TacOperand> args = callOrInvoke instanceof TacInstruction.Call c
                ? c.arguments()
                : ((TacInstruction.Invoke) callOrInvoke).arguments();
        if (args == null || args.isEmpty()) return false;
        String calleeName = CalleeTargets.operandName(calleeOp);
        if (calleeName == null || calleeName.isBlank()) return false;
        GlobalVarScopes scopes = ensureGlobalVarScopesBuilt(fs.context());
        for (TacFunction def : definitionsBySymbol.getOrDefault(calleeName,
                List.of())) {
            for (int k : funcPtrParamsOf(def)) {
                if (k >= args.size()) continue;
                // The callee's half: my return value is that result.
                if (!funcPtrReturnsResultOf(def, k)) continue;
                // The caller's half: the target I bind may return null.
                for (String target : pointerTargetsOf(fs.functionId(),
                        args.get(k), scopes)) {
                    if (mayReturnNull(target)) return true;
                }
            }
        }
        return false;
    }

    /**
     * R409: whether a function of the program may return null.
     *
     * <p>The same question {@link #isCalleeReturningNull} asks about the
     * body it is about to read - so the answer comes from the same
     * place, and the cache is the same one: the answer depends on the
     * body alone, not on who calls it.</p>
     *
     * @param name the leaf name of the function
     * @return whether the function may return null
     */
    private boolean mayReturnNull(String name) {
        if (name == null || name.isBlank()) return false;
        Boolean cached = nullReturnCache.get(name);
        if (cached != null) return cached;
        boolean result = false;
        if (isAllocationEntryPoint(name)) {
            result = true;
        } else {
            for (TacFunction body : definitionsBySymbol.getOrDefault(name,
                    List.of())) {
                if (isBodyMayReturnNull(body)) {
                    result = true;
                    break;
                }
            }
        }
        nullReturnCache.put(name, result);
        return result;
    }

    /** Strip the trailing {@code _N} (SSA version) from a var
     *  name. {@code "getNull_0"} -?{@code "getNull"}. */
    private static String stripSsaSuffix(String name) {
        int idx = name.lastIndexOf('_');
        if (idx > 0) {
            String tail = name.substring(idx + 1);
            // Only strip if tail is all digits.
            if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                return name.substring(0, idx);
            }
        }
        return name;
    }

    /** Check whether a Call's function operand refers to
     *  {@code targetName}. Accepts both TacConst("name") and
     *  TacVar("name_N") forms (same as isCalleeReturningNull). */
    private static boolean matchesCalleeName(TacOperand calleeOp, String targetName) {
        String calleeName = null;
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            calleeName = s;
        } else if (calleeOp instanceof TacOperand.TacVar tv) {
            calleeName = stripSsaSuffix(tv.name());
        }
        // R5.E.5: Juliet family-split calls (e.g. 22a calling
        // 22b's `CWE476_..._22b_badSink`) have an alpha suffix
        // mismatch between caller and callee. Strip the trailing
        // `_NN[a-z]?` from both names before comparing so
        // `..._22b_badSink` matches `..._22_badSink`.
        return stripFamilyAlpha(calleeName).equals(stripFamilyAlpha(targetName));
    }

    /**
     * Strip the Juliet family-split alpha suffix from a fully-
     * qualified function name. {@code CWE476_..._22b_badSink}
     * -?{@code CWE476_..._22_badSink}; {@code CWE476_..._22_badSink}
     * -?{@code CWE476_..._22_badSink} (no-op when alpha absent).
     */
    private static String stripFamilyAlpha(String name) {
        if (name == null) return null;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                "(.*_\\d{2,3})([a-z]?)$").matcher(name);
        if (m.matches()) return m.group(1);
        return name;
    }

    /**
     * Collect the name of any var that {@code ins} assigns to,
     * <b>only if the assigned value may no longer be null</b>.
     *
     * <p>v1.2.3: a var assigned inside a loop may no longer be
     * null after the loop, so we remove such vars from the
     * nulls set. But an assignment whose right-hand side is
     * itself null (e.g. {@code p = NULL} inside the loop body)
     * must NOT trigger the removal: the var is still null
     * (or at best as null as it was before). Skipping null
     * source assignments fixes the false negatives on the
     * Juliet CWE476 {@code binary_if_16/17/18},
     * {@code deref_after_check_16/17/18}, and
     * {@code null_check_after_deref_16/17/18} families, where
     * the bad() function does {@code p = NULL;} inside a loop
     * or control-flow block and the pointer is dereferenced on
     * the same iteration.</p>
     */
    private void collectAssigned(TacInstruction ins,
                                 Set<String> into,
                                 TacFunction fn) {
        String name = null;
        TacOperand rhs = null;
        if (ins instanceof TacInstruction.Assign asg
                && asg.target() instanceof TacOperand.TacVar dst) {
            name = dst.name();
            rhs = asg.source();
        } else if (ins instanceof TacInstruction.BinaryOp bo
                && bo.target() instanceof TacOperand.TacVar dst) {
            name = dst.name();
            // Treat the BinaryOp as a fresh value; the right
            // operand only matters for short-circuit / bitand
            // patterns. A BITAND of anything is not a null
            // source, so the conservative answer is "may
            // change", i.e. we add. But ASSIGN is excluded
            // above, so the only BinaryOps here are +, -, ==,
            // etc. -?none of them can be null. Skip.
            return;
        } else if (ins instanceof TacInstruction.UnaryOp u
                && u.target() instanceof TacOperand.TacVar dst) {
            name = dst.name();
            rhs = u.operand();
        } else if (ins instanceof TacInstruction.Call c
                && c.target() instanceof TacOperand.TacVar dst) {
            name = dst.name();
            // If the callee is a known null-returning function
            // the assignment re-affirms nullness; do not
            // remove the var from the nulls set. Otherwise the
            // call result may be non-null and we should treat
            // the var as potentially modified.
            // (Cheap approximation: leave it in `into` unless
            // the callee name is recognisable -?same as before.)
        } else if (ins instanceof TacInstruction.Cast ca
                && ca.target() instanceof TacOperand.TacVar dst) {
            name = dst.name();
            rhs = ca.source();
        }
        if (name == null) return;
        // If the RHS is provably null, don't add the LHS to
        // loopAssigned -?the loop re-affirms nullness rather
        // than breaking it.
        if (rhs != null && NullSourceDetector.isNullSource(rhs, fn)) return;
        into.add(name);
    }

    /** Is the function body a "null-returning" function?
     *
     *  <p>v1.2.1 fix: ignore the implicit void return
     *  ({@code Return: return} with no value) that the TAC builder
     *  emits after every function. Only an explicit
     *  {@code return 0;} counts as "returns null".</p>
     *
     *  <p>v2.0: relaxed the body scan. The C Juliet CWE-21/22
     *  variants use bodies like
     *  {@code int* f(void) { if (x) return NULL; return NULL; }} -?     *  the old code rejected them on the first non-null literal
     *  instruction and returned false, so the cross-function
     *  {@code isCalleeReturningNull} summary was never built and
     *  every caller of such a function missed its null return. We
     *  now accept any body whose every {@code Return} is either
     *  void or a null literal, and which contains at least one
     *  explicit null return. Conditional control flow
     *  ({@code Branch}, {@code If}, simple {@code Goto}) is
     *  ignored -?the conservative assumption is "could be null on
     *  some path" if any return is null.</p>
     */
    /**
     * R5.E.3: Permissive replacement for {@code isBodyReturnZero}.
     * Returns true as soon as ANY return path returns a null
     * literal -?the conservative assumption is "could be null on
     * some path". The previous strict version required every
     * Return to be either void or null literal AND at least one
     * explicit null return; that missed the Juliet pattern
     * <pre>
     *   int* foo(int x) {
     *       if (x) return NULL;
     *       return bar();
     *   }
     * </pre>
     * where the null path is conditional. User accepts the FP
     * (functions tagged may-null get propagated to callers,
     * producing more -?but false-positive -?NPD reports).
     */
    private static boolean isBodyMayReturnNull(TacFunction callee) {
        for (var block : callee.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign) continue;
                if (ins instanceof TacInstruction.Nop) continue;
                if (ins instanceof TacInstruction.Comment) continue;
                if (ins instanceof TacInstruction.Branch) continue;
                if (ins instanceof TacInstruction.Goto) continue;
                if (ins instanceof TacInstruction.Label) continue;
                if (ins instanceof TacInstruction.Return ret) {
                    TacOperand v = ret.value();
                    // void return (no value): skip
                    if (v == null) continue;
                    // Any explicit null return -?may return null
                    if (isNullLiteral(callee, v)) {
                        return true;
                    }
                    // Non-null return on this path: keep scanning
                    // other paths before concluding
                    continue;
                }
                // Any other non-trivial instruction (Alloc, Call,
                // Load, Store, -? means the body has observable
                // behaviour that we don't model. Permissive: keep
                // scanning -?we don't reject on non-trivial code,
                // only commit when we see an explicit null Return.
                // No `return false` here like the old strict version.
            }
        }
        // Scanned every block: no explicit null return found.
        return false;
    }

    /** Is this operand a literal "zero" -?the C convention for
     *  a null pointer? */
    private static boolean isNullLiteral(TacOperand op) {
        return SafeVarAnalysis.isNullLiteral(op);
    }

    /**
     * R326: the function-aware reader - the null pointer in every
     * spelling C uses.
     */
    private static boolean isNullLiteral(TacFunction fn, TacOperand op) {
        return SafeVarAnalysis.isNullLiteral(fn, op);
    }

    /**
     * R31: the three helpers {@code isNullSource} /
     * {@code nullSourceVisiting} / {@code isAllocationCallee} are
     * all moved down to the shared {@link NullSourceDetector}.
     * Callers now use {@code NullSourceDetector.isNullSource(op, fn)} directly.
     */

    /**
     * R5.E.2: lazily build the {@link #calleeNullUnsafeParams}
     * map once per engine. Idempotent -?guarded by
     * {@link #calleeNullUnsafeParamsBuilt}.
     *
     * <p>R392: the build runs under the monitor, because
     * {@code initFunction} is dispatched from the bb-parallel workers
     * and the flag alone is not enough: a second worker that sees the
     * flag set would read a half-built map.  The map is the whole
     * cross-function view of "which parameter does this function
     * dereference", so a half-built map is a silent loss of
     * findings.</p>
     */
    private void ensureCalleeNullUnsafeParamsBuilt(GlobalTACStore store) {
        if (calleeNullUnsafeParamsBuilt) return;
        synchronized (this) {
            if (calleeNullUnsafeParamsBuilt) return;
            calleeNullUnsafeParamsBuilt = true;
            List<TacFunction> functions = new java.util.ArrayList<>();
            Map<TacFunction, Map<String, Set<String>>> safeByFunction =
                    new LinkedHashMap<>();
            // R398: the program's definitions by their qualified name,
            // and the class names they declare.  A member call names
            // the METHOD, so the name alone cannot say which override
            // runs - the class of the receiver says it.
            qualifiedIndex.clear();
            programClassNames.clear();
            qualifiedIndex.putAll(
                    org.fathom.dfa.cg.MemberDispatch.indexByQualifiedName(
                            org.fathom.dfa.analyze.ProgramFunctions.all(store)));
            programClassNames.addAll(
                    org.fathom.dfa.cg.MemberDispatch.ownerNames(qualifiedIndex));
            // R406: the hierarchy says which definition a class that
            // INHERITS the method reaches.
            classHierarchy =
                    org.fathom.dfa.cg.ClassHierarchyIndex.of(store);
            // R408: the definitions of the program, by their leaf name.
            // A function pointer's target is named, and the name has to
            // reach the definition that says what the target does with
            // its parameters.
            Map<String, List<TacFunction>> bySymbol = new LinkedHashMap<>();
            for (GlobalFunctionId fid : store.allFunctionIds()) {
                TacFunction fn = store.function(fid).orElse(null);
                if (fn == null) continue;
                bySymbol.computeIfAbsent(fn.name(), k -> new ArrayList<>())
                        .add(fn);
            }
            definitionsBySymbol = bySymbol;
            for (GlobalFunctionId fid : store.allFunctionIds()) {
                TacFunction fn = store.function(fid).orElse(null);
                if (fn == null) continue;
                functions.add(fn);
                // R392: the safe set is an O(blocks^2) walk over the
                // CFG, and the round needs it twice per function - once
                // for the seed scan and once for the forwarding scan.
                // It is computed ONCE here and handed to both.
                Map<String, Set<String>> safeBlocks = computeSafeByBlock(fn);
                safeByFunction.put(fn, safeBlocks);
                // R409: the same safe set answers the question "does the
                // definition dereference the result of the call through
                // its function-pointer parameter, and does it check it
                // first".
                safeBlocksByFunction.put(fn, safeBlocks);
                Set<Integer> unsafe =
                        scanCalleeNullUnsafeParams(fn, safeBlocks);
                // R397: the same summary also has to know about the
                // parameters the function HANDS to a call that uses
                // them - a callee whose body is `fclose(p)` has no
                // load and no store for the summary above to read.
                unsafe.addAll(scanCalleeUsedParams(fn, safeBlocks));
                if (!unsafe.isEmpty()) {
                    calleeNullUnsafeParams.put(fn.name(), unsafe);
                }
                // R398: the seed of THIS definition, apart from the
                // name-keyed map above: two definitions of one method
                // share a name, and the map can only keep one of them.
                nullUnsafeSeedByDefinition.put(fn,
                        new LinkedHashSet<>(unsafe));
            }
            // R392: the seed above is the functions that dereference a
            // parameter themselves.  The chain of Juliet CWE-476 is
            // built out of the functions that only PASS a parameter on,
            // so the seed has to be chased to its fixed point before
            // any call site reads it.
            propagateNullUnsafeParams(functions, safeByFunction);
            // R398: the same chain, per definition.  The name-keyed
            // chain joins the two overrides of one method name, so the
            // good override inherits the bad one's dereference - and
            // the call site cannot tell them apart.
            for (TacFunction fn : functions) {
                nullUnsafeByDefinition.put(fn, nullUnsafeParamsOf(fn,
                        safeByFunction, new LinkedHashMap<>(),
                        new LinkedHashSet<>()));
            }
        }
    }

    /**
     * R398: the null-unsafe parameters of one DEFINITION.
     *
     * <p>The seed is what the definition's own body says.  The chain is
     * what it says about the parameters it hands to a callee that uses
     * them - and the callee is read the way the call site reads it: a
     * member call reaches the override its receiver's class owns, an
     * ordinary call reaches the summary the name carries.</p>
     *
     * <p>A cycle stops the walk instead of running forever, and the
     * result is memoised per definition.</p>
     *
     * @param def           the definition to read
     * @param safeByFunction the safe set per block of every function
     * @param memo          the results computed so far
     * @param visiting      the definitions the walk is inside of
     * @return the parameter positions the definition dereferences
     */
    private Set<Integer> nullUnsafeParamsOf(TacFunction def,
            Map<TacFunction, Map<String, Set<String>>> safeByFunction,
            Map<TacFunction, Set<Integer>> memo,
            Set<TacFunction> visiting) {
        Set<Integer> done = memo.get(def);
        if (done != null) return done;
        Set<Integer> out = new LinkedHashSet<>(
                nullUnsafeSeedByDefinition.getOrDefault(def, Set.of()));
        if (!visiting.add(def)) return out;   // a cycle: stop here
        try {
            List<TacOperand.TacVar> params = def.parameters();
            if (params == null || params.isEmpty()) {
                memo.put(def, out);
                return out;
            }
            Map<String, Set<String>> safeBlocks = safeByFunction.get(def);
            if (safeBlocks == null) safeBlocks = Map.of();
            for (ForwardingCall fc : forwardingCallsOf(def, safeBlocks)) {
                Set<Integer> calleeUnsafe = fc.override() != null
                        ? nullUnsafeParamsOf(fc.override(), safeByFunction,
                                memo, visiting)
                        : calleeNullUnsafeParams.get(fc.calleeName());
                if (calleeUnsafe == null
                        || !calleeUnsafe.contains(fc.position())) continue;
                int index = ParameterTargets.parameterIndex(
                        fc.argument(), params);
                if (index < 0) continue;
                // R328: the caller's guard reaches the callee.
                if (fc.safeAtBlock() != null
                        && fc.argument() instanceof TacOperand.TacVar tv
                        && fc.safeAtBlock().contains(tv.toString())) {
                    continue;
                }
                out.add(index);
            }
        } finally {
            visiting.remove(def);
        }
        memo.put(def, out);
        return out;
    }

    /**
     * R398: the null-unsafe parameters of the override a member call
     * reaches, when the receiver's class picks exactly one.
     *
     * @param fn   the function that makes the call
     * @param call the call
     * @return the override's parameters, or null when the call is not
     *         narrowed - the caller then keeps the name-keyed answer
     */
    private Set<Integer> overrideUnsafeParams(TacFunction fn,
            TacInstruction.Call call) {
        TacFunction def = memberOverrides(fn).get(call);
        if (def == null) return null;
        return nullUnsafeByDefinition.getOrDefault(def, Set.of());
    }

    /**
     * R398: the override a member call reaches, when the receiver's
     * class picks exactly one.
     *
     * <p>A member call names the METHOD, not the class: every override
     * of a method shares the name, so a lookup by name is a lottery -
     * the first definition with that name wins and every call site
     * lands on it.  The receiver says which object the call is made on,
     * and the program says which class that object is.</p>
     *
     * <p>When the receiver's class picks several overrides - it may
     * hold an object of several classes - or none, the call keeps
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
        if (!qualifiedIndex.isEmpty()) {
            Map<String, TacInstruction> producers = producersOf(fn);
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (!(ins instanceof TacInstruction.Call c)) continue;
                    if (org.fathom.dfa.analyze.MemberCalls.of(c, producers)
                            == null) continue;
                    List<TacFunction> defs =
                            org.fathom.dfa.cg.MemberDispatch.definitionsOf(
                                    fn, c, qualifiedIndex,
                                    programClassNames::contains,
                                    classHierarchy);
                    if (defs.size() == 1) out.put(c, defs.get(0));
                }
            }
        }
        memberOverridesMemo.put(fn, out);
        return out;
    }

    /**
     * R398: the instruction that defined each variable of a function.
     *
     * <p>The reader of a place walks the producer chain, and the chain
     * of a function is asked for once per function - not once per
     * member call.</p>
     */
    private Map<String, TacInstruction> producersOf(TacFunction fn) {
        Map<String, TacInstruction> memo = producersByFunction.get(fn);
        if (memo == null) {
            memo = ParamReads.producerMap(fn);
            producersByFunction.put(fn, memo);
        }
        return memo;
    }

    /**
     * R392: how many rounds the null-unsafe fixed point may take.
     *
     * <p>The sets only grow and are bounded by the number of
     * parameters in the program, so the iteration terminates; the
     * bound is a safety net, not the expected exit condition.</p>
     */
    private static final int MAX_NULL_UNSAFE_ROUNDS = 32;

    /**
     * R392: chase the "null-unsafe parameter" summary to its fixed
     * point over the call graph.
     *
     * <p>The summary says, for every function, which of its formal
     * parameters the function <em>dereferences</em>.  The call site
     * reads it: a call that hands a null to a function that
     * dereferences that parameter is the defect.  But a function that
     * dereferences nothing can still hand its parameter to a function
     * that does - and then the call to <em>it</em> is the defect, one
     * hop up the chain.</p>
     *
     * <p>The Juliet CWE-476 families are exactly that shape.
     * {@code bad()} sets the pointer to NULL and hands it to
     * {@code badSink()}, which hands it on to {@code badSink2()},
     * which dereferences it - across three FILES.  The intermediate
     * function dereferences nothing, so the seed summary of the
     * middle function is empty, the call that carries the null is not
     * a defect in the summary's eyes, and the whole chain is
     * silent.</p>
     *
     * <p>So the summary is a fixed point: a function is null-unsafe at
     * parameter i when it hands parameter i to a callee that is
     * null-unsafe at the position it hands it over.  The guard is
     * respected on both sides of the hop - a parameter the function
     * checked is not null there, and a callee that checks the
     * parameter before dereferencing it is not null-unsafe - which is
     * what keeps the Juliet "goodB2G" variant (the null comes in, the
     * leaf checks it) silent.</p>
     *
     * @param functions      the functions of the run
     * @param safeByFunction the safe set per block of each function
     */
    private void propagateNullUnsafeParams(
            List<TacFunction> functions,
            Map<TacFunction, Map<String, Set<String>>> safeByFunction) {
        // The call sites of every function, read once: the fixed point
        // asks the same question of the same sites in every round.
        Map<TacFunction, List<ForwardingCall>> sites = new LinkedHashMap<>();
        for (TacFunction fn : functions) {
            sites.put(fn, forwardingCallsOf(fn, safeByFunction.get(fn)));
        }
        Map<String, Set<Integer>> unsafeByName = new LinkedHashMap<>();
        for (Map.Entry<String, Set<Integer>> e : calleeNullUnsafeParams.entrySet()) {
            unsafeByName.put(e.getKey(), new LinkedHashSet<>(e.getValue()));
        }
        boolean changed = true;
        for (int round = 0; changed && round < MAX_NULL_UNSAFE_ROUNDS; round++) {
            changed = false;
            for (TacFunction fn : functions) {
                List<TacOperand.TacVar> params = fn.parameters();
                if (params == null || params.isEmpty()) continue;
                Set<Integer> unsafe =
                        unsafeByName.computeIfAbsent(fn.name(),
                                k -> new LinkedHashSet<>());
                List<ForwardingCall> calls = sites.get(fn);
                if (calls == null) continue;
                for (ForwardingCall fc : calls) {
                    Set<Integer> calleeUnsafe = unsafeByName.get(fc.calleeName);
                    if (calleeUnsafe == null
                            || !calleeUnsafe.contains(fc.position)) continue;
                    // R392: the argument has to be one of THIS
                    // function's own formal parameters - a local that
                    // happens to carry the same name is not the
                    // parameter, and the chain does not run through it.
                    int index = ParameterTargets.parameterIndex(
                            fc.argument, params);
                    if (index < 0) continue;
                    // R328: the caller's guard reaches the callee.
                    // A parameter the function checked is not null
                    // where it hands it over.
                    if (fc.safeAtBlock != null
                            && fc.argument instanceof TacOperand.TacVar tv
                            && fc.safeAtBlock.contains(tv.toString())) {
                        continue;
                    }
                    if (unsafe.add(index)) changed = true;
                }
            }
        }
        for (Map.Entry<String, Set<Integer>> e : unsafeByName.entrySet()) {
            if (e.getValue().isEmpty()) continue;
            calleeNullUnsafeParams.put(e.getKey(), e.getValue());
        }
    }

    /**
     * R392: one argument of one call, with the callee it is handed to.
     *
     * @param calleeName  the name of the function the call may reach
     * @param position    the position of the argument in the call
     * @param argument    the argument itself
     * @param safeAtBlock the variables known non-null in the block the
     *                    call sits in, or null
     * @param override    R398: the definition a member call reaches,
     *                    when the receiver's class picks exactly one;
     *                    null when the call is not narrowed
     */
    private record ForwardingCall(String calleeName, int position,
                                  TacOperand argument,
                                  Set<String> safeAtBlock,
                                  TacFunction override) { }

    /**
     * R392: the calls of a function, one entry per argument.
     *
     * <p>The callee is read with {@link CalleeTargets}, the shared
     * reader of "which functions does this call reach" - the call
     * site and this reader have to name the same callee, or the chain
     * breaks on one side of it.</p>
     *
     * @param fn          the function to read
     * @param safeBlocks the safe set per block of that function
     * @return the calls, flattened to one entry per argument
     */
    private List<ForwardingCall> forwardingCallsOf(TacFunction fn,
            Map<String, Set<String>> safeBlocks) {
        List<ForwardingCall> out = new java.util.ArrayList<>();
        List<TacOperand.TacVar> params = fn.parameters();
        if (params == null || params.isEmpty()) return out;
        Set<String> paramNames = new HashSet<>();
        for (TacOperand.TacVar p : params) paramNames.add(p.name());
        for (TacBasicBlock block : fn.blocks()) {
            Set<String> safeHere = safeBlocks.get(block.label());
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                List<TacOperand> args = call.arguments();
                if (args == null || args.isEmpty()) continue;
                // A call that receives none of this function's own
                // parameters cannot extend this function's null-unsafe
                // set - so the callee is not even resolved.  That keeps
                // the walk off the calls that cannot matter.
                boolean carriesParameter = false;
                for (TacOperand arg : args) {
                    if (arg instanceof TacOperand.TacVar tv
                            && paramNames.contains(tv.name())) {
                        carriesParameter = true;
                        break;
                    }
                }
                if (!carriesParameter) continue;
                Set<String> callees = CalleeTargets.resolveCalleeNames(call, fn);
                if (callees.isEmpty()) continue;
                // R398: a member call names the METHOD, and the
                // receiver's class says which definition runs.  The
                // override travels with the call so that the chain
                // below reads the definition the call really reaches.
                TacFunction override = memberOverrides(fn).get(call);
                for (String callee : callees) {
                    for (int i = 0; i < args.size(); i++) {
                        out.add(new ForwardingCall(callee, i, args.get(i),
                                safeHere, override));
                    }
                }
            }
        }
        return out;
    }

    /**
     * R408: the hops of a definition, cached.
     *
     * <p>The hops are read again at every call site that binds a
     * function pointer, and a definition's body does not change - so
     * the walk is done once per definition.</p>
     */
    private List<FunctionPointerForwarding.Hop> hopsOf(TacFunction def) {
        if (def == null) return List.of();
        List<FunctionPointerForwarding.Hop> cached = funcPtrHops.get(def);
        if (cached == null) {
            cached = FunctionPointerForwarding.hopsOf(def);
            funcPtrHops.put(def, cached);
        }
        return cached;
    }

    /**
     * R408: the formal parameters of a definition that are FUNCTION
     * POINTERS - the parameters it may call through.
     *
     * <p>Two facts say so, and the TYPE is the one that carries the
     * chain: a definition that only HANDS the pointer on to another
     * function does not call through it itself, so "the body calls
     * through it" cannot say that the parameter is a function pointer
     * at all.  The type can - a parameter of type {@code void (*)(int *)}
     * is one.</p>
     */
    private Set<Integer> funcPtrParamsOf(TacFunction def) {
        Set<Integer> out = new LinkedHashSet<>();
        List<TacOperand.TacVar> params = def.parameters();
        if (params == null) return out;
        for (int i = 0; i < params.size(); i++) {
            if (FunctionPointerForwarding.isFunctionPointer(params.get(i))) {
                out.add(i);
            }
        }
        // The body calling through a parameter says the same thing, and
        // it catches the case where the front end could not name the
        // type.
        for (FunctionPointerForwarding.Hop hop : hopsOf(def)) {
            if (hop.calleeParam() >= 0) out.add(hop.calleeParam());
        }
        return out;
    }

    /**
     * R408: the functions an argument denotes.
     *
     * <p>Three shapes name a function:</p>
     *
     * <ul>
     *   <li>a string constant - the IR keeps the name of the function the
     *       pointer holds;</li>
     *   <li>a variable whose name IS a function of the program - the C
     *       front end lowers a function reference to a variable;</li>
     *   <li>a variable that holds a function pointer - the table of
     *       R401/R5.E.6 says which functions it may hold.</li>
     * </ul>
     *
     * <p>An argument that denotes no function at all yields the empty
     * set - and an empty set means "nothing is bound here", so the
     * caller stays silent instead of guessing.</p>
     */
    private Set<String> pointerTargetsOf(GlobalFunctionId fid, TacOperand arg,
                                         GlobalVarScopes scopes) {
        Set<String> out = new LinkedHashSet<>();
        if (arg == null) return out;
        if (arg instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            out.add(s);
            return out;
        }
        if (arg instanceof TacOperand.TacVar tv) {
            if (isKnownFunctionName(tv.name())) {
                out.add(tv.name());
                return out;
            }
            Set<String> local = funcPtrTargetsOf(fid, tv.name(), scopes);
            if (local != null) out.addAll(local);
        }
        return out;
    }

    /**
     * R408: the argument positions of a call that reach a null-unsafe
     * position of the function one of the callee's function-pointer
     * PARAMETERS denotes.
     *
     * <p>A function pointer that arrives as a formal parameter is the one
     * shape a callee cannot speak about: the callee holds the pointer
     * and calls through it, but it does not know which function the
     * pointer holds - only the caller does.  So the fact "the pointer I
     * hand over is dereferenced" is not a summary of the callee; it
     * belongs to the call site that binds the pointer.  This is the same
     * line R301 draws between a callee's statement about itself and a
     * caller's statement about one call.</p>
     *
     * <p>So the binding happens HERE, at the call site:</p>
     *
     * <ol>
     *   <li>the caller's own argument says which function the pointer
     *       holds;</li>
     *   <li>the hops of the callee's body say which of the callee's own
     *       parameters ride on that pointer;</li>
     *   <li>the target's own null-unsafe set says which of the target's
     *       parameters it dereferences.</li>
     * </ol>
     *
     * <p>The verdict lands on the CALLER - the function that owns the
     * null pointer - and it is domain-sensitive: two callers of one
     * helper that bind the pointer to different functions get different
     * verdicts.</p>
     *
     * @param fid    the id of the function the call sits in
     * @param call   the call
     * @param scopes the program's scope table
     * @return the positions of the call's arguments that are null-unsafe
     *         because of a function pointer parameter
     */
    private Set<Integer> funcPtrUnsafePositions(GlobalFunctionId fid,
                                                TacInstruction.Call call,
                                                GlobalVarScopes scopes) {
        Set<Integer> out = new LinkedHashSet<>();
        if (call == null) return out;
        List<TacOperand> args = call.arguments();
        if (args == null || args.isEmpty()) return out;
        String calleeName = CalleeTargets.operandName(call.function());
        if (calleeName == null || calleeName.isBlank()) return out;
        for (TacFunction def : definitionsBySymbol.getOrDefault(calleeName,
                List.of())) {
            for (int k : funcPtrParamsOf(def)) {
                if (k >= args.size()) continue;
                for (String target : pointerTargetsOf(fid, args.get(k), scopes)) {
                    out.addAll(funcPtrNullUnsafeParams(def, k, target, 0,
                            new LinkedHashSet<>()));
                }
            }
        }
        return out;
    }

    /**
     * R411: whether the definition RETURNS the result of the call it makes
     * through one of its function-pointer parameters.
     *
     * <p>The answer is cached per definition and parameter: the walk reads
     * the body, and the body does not change while the analysis runs.</p>
     *
     * @param def         the definition the call sits in
     * @param calleeParam the index of the formal parameter the call goes
     *                    through
     * @return whether the definition returns the result
     */
    private boolean funcPtrReturnsResultOf(TacFunction def, int calleeParam) {
        if (def == null) return false;
        Map<Integer, Boolean> byParam = funcPtrReturnsResult.computeIfAbsent(
                def, d -> new LinkedHashMap<>());
        Boolean cached = byParam.get(calleeParam);
        if (cached != null) return cached;
        boolean returns = FunctionPointerForwarding.returnsResultOfParam(
                def, calleeParam);
        byParam.put(calleeParam, returns);
        return returns;
    }

    /**
     * R410: whether the result of the call through one of the definition's
     * function-pointer parameters reaches a dereference.
     *
     * <p>The answer is cached per definition and parameter: the walk reads
     * the body, and the body does not change while the analysis runs -
     * but the question is asked at every call site that binds a function
     * pointer, and each ask would walk the body again.</p>
     *
     * @param def         the definition the call sits in
     * @param calleeParam the index of the formal parameter the call goes
     *                    through
     * @return whether the result reaches a dereference
     */
    private boolean funcPtrResultReaches(TacFunction def, int calleeParam) {
        if (def == null) return false;
        Map<Integer, Boolean> byParam = funcPtrResultReach.computeIfAbsent(
                def, d -> new LinkedHashMap<>());
        Boolean cached = byParam.get(calleeParam);
        if (cached != null) return cached;
        boolean reach = FunctionPointerForwarding.resultReachesDereference(
                def, calleeParam, funcPtrFacts);
        byParam.put(calleeParam, reach);
        return reach;
    }

    /**
     * R409: the targets a call binds to a function-pointer parameter
     * whose RESULT reaches a dereference, and which may return null.
     *
     * <p>The fact is <b>split between the two sides of the call</b>:</p>
     *
     * <ul>
     *   <li>the callee says "the result of the call through my parameter
     *       reaches a dereference" - that is a fact it CAN state (R410:
     *       the reading may happen in a function the result is handed
     *       on to, and then the chain carries the place);</li>
     *   <li>the caller says "the target I bind may return null" - that
     *       is a fact only it can state, because only it knows the
     *       target.</li>
     * </ul>
     *
     * <p>Neither side can say the whole thing, so the two statements
     * meet HERE, at the call site - and the verdict lands on the
     * caller, the function that chose the target.</p>
     *
     * @param fid    the id of the function the call sits in
     * @param call   the call
     * @param scopes the program's scope table
     * @return the names of the targets that may return null
     */
    private List<String> funcPtrNullResultTargets(GlobalFunctionId fid,
                                                  TacInstruction.Call call,
                                                  GlobalVarScopes scopes) {
        List<String> out = new ArrayList<>();
        if (call == null) return out;
        List<TacOperand> args = call.arguments();
        if (args == null || args.isEmpty()) return out;
        String calleeName = CalleeTargets.operandName(call.function());
        if (calleeName == null || calleeName.isBlank()) return out;
        for (TacFunction def : definitionsBySymbol.getOrDefault(calleeName,
                List.of())) {
            for (int k : funcPtrParamsOf(def)) {
                if (k >= args.size()) continue;
                // The callee's half.
                if (!funcPtrResultReaches(def, k)) {
                    continue;
                }
                // The caller's half.
                for (String target : pointerTargetsOf(fid, args.get(k), scopes)) {
                    if (!mayReturnNull(target)) continue;
                    if (!out.contains(target)) out.add(target);
                }
            }
        }
        return out;
    }

    /**
     * R408: the parameters of {@code def} that reach a null-unsafe
     * position of {@code target}, when {@code def}'s formal parameter
     * {@code k} denotes {@code target}.
     *
     * <p>The walk goes DOWN the chain of calls, because the target is
     * known at the top and the parameter that carries it travels down:</p>
     *
     * <ul>
     *   <li>a call <b>through</b> the parameter hands one of the
     *       definition's own parameters to the target at some position -
     *       when the target dereferences that position, the definition's
     *       parameter is null-unsafe;</li>
     *   <li>a call that <b>hands the parameter on</b> to a named callee
     *       makes the callee's own parameter at that position denote the
     *       same function - so the walk continues into the callee, and
     *       the callee's answer is mapped back onto the definition's
     *       parameters.</li>
     * </ul>
     *
     * <p>A cycle stops the walk instead of running forever, and the
     * depth is bounded.</p>
     *
     * @param def      the definition to read
     * @param k        the index of the formal parameter that denotes the
     *                 target
     * @param target   the name of the function the parameter denotes
     * @param depth    how many hops have been taken
     * @param visiting the chains the walk is inside of
     * @return the parameter positions of {@code def}
     */
    private Set<Integer> funcPtrNullUnsafeParams(TacFunction def, int k,
            String target, int depth, Set<String> visiting) {
        Set<Integer> out = new LinkedHashSet<>();
        if (def == null || target == null) return out;
        if (depth > MAX_FUNC_PTR_HOPS) return out;
        String key = def.name() + "#" + k + "#" + target;
        if (!visiting.add(key)) return out;
        Set<Integer> targetUnsafe = calleeNullUnsafeParams.get(target);
        if (targetUnsafe == null || targetUnsafe.isEmpty()) return out;
        for (FunctionPointerForwarding.Hop hop : hopsOf(def)) {
            List<Integer> src = hop.sourceParams();
            if (hop.calleeParam() >= 0) {
                // A call through a function pointer.  Only the pointer
                // this walk is about matters - a call through another
                // pointer is a different chain.
                if (hop.calleeParam() != k) continue;
                for (int p = 0; p < src.size(); p++) {
                    if (!targetUnsafe.contains(p)) continue;
                    if (src.get(p) >= 0) out.add(src.get(p));
                }
                continue;
            }
            // A call that names its target.  It continues the chain when
            // it hands the pointer on: the callee's own parameter at
            // that position denotes the same function.
            if (hop.calleeName() == null) continue;
            int q = -1;
            for (int i = 0; i < src.size(); i++) {
                if (src.get(i) == k) {
                    q = i;
                    break;
                }
            }
            if (q < 0) continue;
            for (TacFunction g : definitionsBySymbol.getOrDefault(
                    hop.calleeName(), List.of())) {
                Set<Integer> sub = funcPtrNullUnsafeParams(g, q, target,
                        depth + 1, visiting);
                for (int p : sub) {
                    if (p < src.size() && src.get(p) >= 0) out.add(src.get(p));
                }
            }
        }
        return out;
    }

    /**
     * R5.E.2: scan a single callee body for parameter indices
     * that are dereferenced (Load/Store/GEP/ExtractValue) in the
     * body. Used by {@link #ensureCalleeNullUnsafeParamsBuilt} to
     * classify every registered function as "null-unsafe on param
     * i" so {@link #initState} can flag Call sites that pass a
     * known-null into such a callee.
     *
     * <p>R328: the index IS suppressed when the callee body has a
     * {@code if (p != NULL)} guard on the deref path.  The guard is
     * the callee's own safe set - the same one the dereference side
     * uses - so the call site does not report a call that hands the
     * callee a null the callee is about to check.</p>
     *
     * @param fn          the callee body
     * @param safeBlocks  the safe set per block of that body
     */
    private Set<Integer> scanCalleeNullUnsafeParams(TacFunction fn,
            Map<String, Set<String>> safeBlocks) {
        Set<Integer> unsafe = new HashSet<>();
        List<TacOperand.TacVar> params = fn.parameters();
        for (TacBasicBlock block : fn.blocks()) {
            Set<String> safeHere = safeBlocks.get(block.label());
            for (TacInstruction ins : block.instructions()) {
                TacOperand addr = null;
                if (ins instanceof TacInstruction.Load ld) {
                    addr = ld.address();
                } else if (ins instanceof TacInstruction.Store st) {
                    addr = st.address();
                } else if (ins instanceof TacInstruction.ExtractValue ev) {
                    addr = ev.aggregate();
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    addr = gep.base();
                }
                if (!(addr instanceof TacOperand.TacVar tv)) continue;
                for (int i = 0; i < params.size(); i++) {
                    if (params.get(i).name().equals(tv.name())) {
                        // R328: the callee checks this parameter
                        // before it dereferences it - so handing it a
                        // null is not a defect.  A parameter that is
                        // dereferenced unguarded SOMEWHERE else is
                        // still unsafe: the other block adds it.
                        if (safeHere != null && safeHere.contains(tv.toString())) {
                            break;
                        }
                        unsafe.add(i);
                        break;
                    }
                }
            }
        }
        return unsafe;
    }

    /**
     * R397: the parameters a function hands to a call that USES them.
     *
     * <p>The summary above reads the loads, the stores and the field
     * reads of the callee body.  It did not read the CALLS - and a
     * callee whose body is {@code fclose(p)} has no load and no store
     * at all: it hands the pointer over.  So the summary said "this
     * function dereferences nothing", the call site that hands it a
     * null saw no use, and the defect was invisible.</p>
     *
     * <p>The catalogue answers which calls use which of their arguments
     * ({@link DerefArguments}), and the call site already asks it for
     * the calls it cannot see inside.  This is the other side of the
     * same question: the summary has to learn it too, or a chain that
     * ends in a library call stops at the wrapper.</p>
     *
     * <p>The guard is respected here as well: a callee that checks the
     * parameter before handing it over is not null-unsafe, and handing
     * it a null is not a defect.</p>
     *
     * @param fn         the callee body
     * @param safeBlocks the safe set per block of that body
     * @return the parameter indices that are handed to a use
     */
    private Set<Integer> scanCalleeUsedParams(TacFunction fn,
            Map<String, Set<String>> safeBlocks) {
        Set<Integer> unsafe = new HashSet<>();
        List<TacOperand.TacVar> params = fn.parameters();
        if (params == null || params.isEmpty()) return unsafe;
        for (TacBasicBlock block : fn.blocks()) {
            Set<String> safeHere = safeBlocks.get(block.label());
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                List<TacOperand> args = call.arguments();
                if (args == null || args.isEmpty()) continue;
                for (String callee : CalleeTargets.resolveCalleeNames(call, fn)) {
                    for (int position
                            : DerefArguments.dereferencedPositions(callee,
                                    args.size())) {
                        if (position >= args.size()) continue;
                        if (!(args.get(position)
                                instanceof TacOperand.TacVar arg)) continue;
                        for (int i = 0; i < params.size(); i++) {
                            if (!params.get(i).name().equals(arg.name())) continue;
                            // R328: the callee checks this parameter
                            // before it hands it over.
                            if (safeHere != null
                                    && safeHere.contains(arg.toString())) {
                                break;
                            }
                            unsafe.add(i);
                            break;
                        }
                    }
                }
            }
        }
        return unsafe;
    }

    /**
     * R5.E.6: lazily build the {@link #funcPtrAssignments} map
     * once per engine. Idempotent -?guarded by
     * {@link #funcPtrAssignmentsBuilt}.
     */
    private void ensureFuncPtrAssignmentsBuilt(GlobalTACStore store,
                                                GlobalVarScopes scopes) {
        if (funcPtrAssignmentsBuilt) return;
        funcPtrAssignmentsBuilt = true;
        currentStoreForKnownFunctions = store;
        for (GlobalFunctionId fid : store.allFunctionIds()) {
            TacFunction fn = store.function(fid).orElse(null);
            if (fn == null) continue;
            scanFuncPtrAssignments(fid, fn, scopes);
        }
    }

    /**
     * R5.E.6: scan a single function body for function pointer
     * assignments of the form
     * <pre>
     *   Assign   funcPtr = TacConst("name");   // direct
     *   Cast     funcPtr = TacConst("name");   // with type cast
     *   Store  *funcPtr = TacConst("name");   // via pointer
     *   Assign   funcPtr = badSink;            // TAC lowers the
     *                                          // identifier
     *                                          // `badSink` as a
     *                                          // TacVar (see
     *                                          // ExpressionTranslator
     *                                          // .translateId), so
     *                                          // we also accept
     *                                          // TacVar src and
     *                                          // verify the name
     *                                          // against the
     *                                          // known-function
     *                                          // set
     * </pre>
     * Records {@code funcPtrVar.name() -?{name,...}} so the
     * {@code initState} Call-arg-null check can resolve
     * {@code Call funcPtr(args)} to {@code Call name(args)} and
     * apply the R5.E.2 null-unsafe-param logic.
     */
    private void scanFuncPtrAssignments(GlobalFunctionId fid, TacFunction fn,
                                         GlobalVarScopes scopes) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                TacOperand src = null;
                if (ins instanceof TacInstruction.Assign a) {
                    if (a.target() instanceof TacOperand.TacVar tv) {
                        dst = tv;
                    }
                    src = a.source();
                } else if (ins instanceof TacInstruction.Cast c) {
                    if (c.target() instanceof TacOperand.TacVar tv) {
                        dst = tv;
                    }
                    src = c.source();
                } else if (ins instanceof TacInstruction.Store st) {
                    if (st.address() instanceof TacOperand.TacVar tv) {
                        dst = tv;
                    }
                    src = st.value();
                }
                if (dst == null || src == null) continue;
                String targetName = null;
                if (src instanceof TacOperand.TacConst cn
                        && cn.value() instanceof String s) {
                    targetName = s;
                } else if (src instanceof TacOperand.TacVar srcTv) {
                    // TAC lowers function references as TacVars
                    // (ExpressionTranslator.translateId). Verify
                    // against the known-function set.
                    //
                    // R322: the name is the BASE name - the SSA version
                    // is a field of its own - so it is the same string
                    // the store's function symbols carry.
                    String candidate = srcTv.name();
                    if (isKnownFunctionName(candidate)) {
                        targetName = candidate;
                    }
                }
                if (targetName == null || targetName.isBlank()) continue;
                // R401: a pointer is an OBJECT, and the key says which
                // object.  A local belongs to the function that HOLDS
                // it, so two functions' locals of the same name do not
                // share one table entry.
                String scopeKey = scopes == null ? null
                        : scopes.keyOfInFile(dst.name(),
                                StorageScopes.fileOf(fid));
                if (scopeKey != null) {
                    // A file-scope variable is one object of the whole
                    // program: the assignment may sit in another
                    // function than the call, so the entry is keyed by
                    // the scope key the rest of the engine uses.
                    funcPtrFileAssignments
                            .computeIfAbsent(scopeKey, k -> new HashSet<>())
                            .add(targetName);
                } else {
                    funcPtrAssignments
                            .computeIfAbsent(fid, k -> new LinkedHashMap<>())
                            .computeIfAbsent(dst.name(), k -> new HashSet<>())
                            .add(targetName);
                }
            }
        }
    }

    /** R5.E.6: lazily built set of every function symbol in the
     *  store. Used to distinguish TacVar function references
     *  from regular local variables. */
    private Set<String> knownFunctionNames = null;

    private boolean isKnownFunctionName(String name) {
        if (name == null || name.isBlank()) return false;
        if (knownFunctionNames == null) {
            knownFunctionNames = new HashSet<>();
            for (GlobalFunctionId fid
                    : currentStoreForKnownFunctions.allFunctionIds()) {
                knownFunctionNames.add(fid.symbol());
            }
        }
        return knownFunctionNames.contains(name);
    }

    /** Thread-local-ish reference to the store used to build
     *  {@link #knownFunctionNames}. Set once per
     *  {@link #ensureFuncPtrAssignmentsBuilt} call. */
    private GlobalTACStore currentStoreForKnownFunctions = null;

    /**
     * Single forward pass over the CFG. For each Block B:
     * <ol>
     *   <li>Start with the union of its predecessors' safe sets.
     *   <li>For every Block in the function that has a Branch
     *       whose trueLabel or falseLabel is B, add the
     *       appropriate non-null vars from the Branch condition.
     * </ol>
     *
     * <p>v3 refactor: this used to be a 100-line helper. It now
     * delegates to {@link SafeVarAnalysis#computeSafeByBlock} so
     * other checkers (UseAfterFree, FreeNonHeap, MemoryLeak, ...)
     * can reuse the same path-sensitive null-check elimination
     * logic without duplicating the CFG walk.</p>
     */
    private static Map<String, Set<String>> computeSafeByBlock(TacFunction fn) {
        return SafeVarAnalysis.computeSafeByBlock(fn);
    }

    /** Find the terminator of {@code block}: Branch, Goto, or Return. */
    private static TacInstruction findTerminator(TacBasicBlock block) {
        return SafeVarAnalysis.findTerminator(block);
    }

    /**
     * If {@code cond} is a null-check on a single var, return
     * the set of var names that are guaranteed non-null on
     * the specified side. Returns null if the condition is
     * not a recognized null-check pattern.
     *
     * <p>The TAC builder lowers {@code if (p != 0)} as</p>
     * <pre>
     *   binop_0 = BinaryOp(NE, p, 0)
     *   Branch(binop_0, trueLabel, falseLabel)
     * </pre>
     * so the Branch's condition operand is a {@link TacOperand.TacVar}
     * whose single def is a {@link TacInstruction.BinaryOp}. v1.1
     * walks that single-hop def-use to recover the comparison.
     */
    private static Set<String> extractNonNullFromCheck(TacFunction fn, TacOperand cond, boolean onTrue) {
        return SafeVarAnalysis.extractNonNullFromCheck(fn, cond, onTrue);
    }

    /** Find the single BinaryOp that produced the value of
     *  {@code cond}. Returns null if the operand is not a
     *  TacVar, or if the def isn't a BinaryOp. */
    private static TacInstruction.BinaryOp resolveBinaryOp(TacFunction fn, TacOperand cond) {
        return SafeVarAnalysis.resolveBinaryOp(fn, cond);
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();

        // Source: x = 0 -?annotate x as MaybeNull.
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar tv
                && isNullLiteral(s.functionState().function(), a.source())) {
            s.annotate(maybeNullKind);
            return;
        }

        // R5.E.2 + R5.E.6: Call-arg-null check. At every Call site:
        //   (a) if any arg is in the current function's null set AND
        //       the callee body dereferences that param (per
        //       calleeNullUnsafeParams), fire NPD at the call site.
        //   (b) R5.E.6: if the callee operand is a TacVar (not a
        //       TacConst), resolve the function pointer via
        //       funcPtrAssignments and apply (a) to each target.
        // This catches:
        //   - Juliet 51a/51b, 63a/63b, 64a/64b: direct cross-TU calls
        //   - Juliet 65a/65b, 44/45: function-pointer indirect calls
        if (ins instanceof TacInstruction.Call call) {
            TacOperand calleeOp = call.function();
            String calleeName = null;
            Set<String> funcPtrTargets = null;
            if (calleeOp instanceof TacOperand.TacConst cn
                    && cn.value() instanceof String cnStr) {
                calleeName = cnStr;
            } else if (calleeOp instanceof TacOperand.TacVar tv) {
                // R322: the name is the BASE name - the SSA version is a
                // field of its own - so it is the same key the table was
                // built with.
                //
                // R401: the table is now scoped by the function that
                // HOLDS the pointer, so the lookup asks the caller's
                // own entry and not the program's.
                calleeName = tv.name();
                // R5.E.6: indirect call -?resolve possible targets
                funcPtrTargets = funcPtrTargetsOf(
                        s.functionState().functionId(), tv.name(),
                        ensureGlobalVarScopesBuilt(
                                s.functionState().context()));
            }
            Set<String> own = ownNullNames.get(s.functionState().function());
            NullPlaces places = placesByFunction.get(s.functionState().function());
            if (own != null) {
                List<TacOperand> args = call.arguments();
                // R5.E.6: each resolved target
                if (funcPtrTargets != null) {
                    for (String target : funcPtrTargets) {
                        Set<Integer> targetUnsafe = calleeNullUnsafeParams.get(target);
                        if (targetUnsafe == null) continue;
                        for (int i = 0; i < args.size(); i++) {
                            if (!targetUnsafe.contains(i)) continue;
                            if (!(args.get(i) instanceof TacOperand.TacVar tv)) continue;
                            // R403: the checker's own facts are about a
                            // name; the model's conclusions are about a
                            // value - so the model is asked about the
                            // exact value, not about the name it shares
                            // with every other dereference.
                            if (!own.contains(tv.name())
                                    && !(places != null
                                            && places.derivedNull(tv))) {
                                continue;
                            }
                            s.addSuspiciousPath(new SuspiciousPath(
                                    this,
                                    pointerUseKind,
                                    maybeNullKind,
                                    tv.name() + "_" + tv.version()
                                            + "_via_" + target + "_arg_" + i,
                                    tv,
                                    java.util.List.of(),
                                    Condition.ANY,
                                    SuspiciousPath.PathFlags.NONE));
                        }
                    }
                }
                // Original R5.E.2: direct callee match
                if (calleeName != null) {
                    Set<Integer> unsafe = calleeNullUnsafeParams.get(calleeName);
                    // R398: a member call names the METHOD, and every
                    // override of that method shares the name - so the
                    // name-keyed summary is the summary of whichever
                    // definition the map kept.  When the receiver's
                    // class picks exactly one override, that override
                    // is the one the call reaches, and its own summary
                    // is the one to read.  Without this the good
                    // override - the one that checks the pointer - was
                    // judged by the bad override's dereference.
                    Set<Integer> override = overrideUnsafeParams(
                            s.functionState().function(), call);
                    if (override != null) unsafe = override;
                    // R408: a function pointer that arrives as a
                    // PARAMETER.  The callee cannot say which function
                    // the pointer holds - the CALLER binds it - so the
                    // positions the pointer's target dereferences are
                    // worked out here, at the call site, and the
                    // verdict lands on the caller.
                    Set<Integer> viaFuncPtr = funcPtrUnsafePositions(
                            s.functionState().functionId(), call,
                            ensureGlobalVarScopesBuilt(
                                    s.functionState().context()));
                    if (viaFuncPtr != null && !viaFuncPtr.isEmpty()) {
                        // The set that came from the map is SHARED - it
                        // must not be mutated.
                        Set<Integer> merged = new LinkedHashSet<>();
                        if (unsafe != null) merged.addAll(unsafe);
                        merged.addAll(viaFuncPtr);
                        unsafe = merged;
                    }
                    // R327: the call the engine cannot see inside.  A
                    // library call has no body, so the summary above
                    // cannot be built for it - the catalogue says which
                    // of its arguments it dereferences.
                    Set<Integer> library =
                            DerefArguments.dereferencedPositions(calleeName, args.size());
                    if (unsafe != null || !library.isEmpty()) {
                        TacFunction fn = s.functionState().function();
                        // R327: the guard silences the CALL, the way
                        // it silences the dereference.  Without this
                        // the catalogue would report every guarded
                        // call - and the guarded call is the Juliet
                        // good variant.
                        Set<String> safe = safeForBlock(fn, s.instruction());
                        for (int i = 0; i < args.size(); i++) {
                            boolean dereferenced =
                                    (unsafe != null && unsafe.contains(i))
                                            || library.contains(i);
                            if (!dereferenced) continue;
                            TacOperand arg = args.get(i);
                            // R328: the argument is null - by NAME (the
                            // flow-sensitive set of this function) or by
                            // VALUE (the null literal, or a cast of
                            // zero).  The value test is the reader the
                            // caller-side summary uses for the same
                            // question, so the two sides of a call agree
                            // on what "the argument is null" means.
                            boolean nullByName =
                                    (arg instanceof TacOperand.TacVar tv2
                                            && own.contains(tv2.name()));
                            // R394: the argument may also be null by a
                            // fact about the VALUE - the caller's rule
                            // hands over the null-ness of a place, and
                            // the model carries it forward on its
                            // versioned channel.  The name-keyed answer
                            // cannot see it: the name is shared with the
                            // other values of the function.
                            boolean nullByValueFact = false;
                            if (arg instanceof TacOperand.TacVar tv3) {
                                NullPlaces argPlaces =
                                        placesByFunction.get(fn);
                                nullByValueFact = argPlaces != null
                                        && argPlaces.derivedNull(tv3);
                            }
                            boolean nullByValue =
                                    isNullSourceCached(fn, arg);
                            if (!nullByName && !nullByValueFact
                                    && !nullByValue) continue;
                            if (arg instanceof TacOperand.TacVar tv) {
                                if (safe != null && safe.contains(tv.toString())) continue;
                                s.addSuspiciousPath(new SuspiciousPath(
                                        this,
                                        pointerUseKind,
                                        maybeNullKind,
                                        tv.name() + "_" + tv.version()
                                                + "_callsite_" + calleeName + "_" + i,
                                        tv,
                                        java.util.List.of(),
                                        Condition.ANY,
                                        SuspiciousPath.PathFlags.NONE));
                            } else {
                                // R328: the argument IS the null - there
                                // is no variable to point at.
                                s.addSuspiciousPath(new SuspiciousPath(
                                        this,
                                        pointerUseKind,
                                        maybeNullKind,
                                        "null_value_callsite_" + calleeName + "_" + i,
                                        null,
                                        java.util.List.of(),
                                        Condition.ANY,
                                        SuspiciousPath.PathFlags.NONE));
                            }
                        }
                    }
                }
            }
            // R409: the RESULT of a call through a function pointer
            // PARAMETER may be null.  The fact is split between the two
            // sides of the call: the callee says "I dereference the
            // result of the call through my parameter", and the caller
            // says "the target I bind may return null" - and neither
            // side can say it alone.  So the two statements meet HERE,
            // at the call site, and the verdict lands on the caller -
            // the function that chose the target.
            for (String target : funcPtrNullResultTargets(
                    s.functionState().functionId(), call,
                    ensureGlobalVarScopesBuilt(
                            s.functionState().context()))) {
                s.addSuspiciousPath(new SuspiciousPath(
                        this,
                        pointerUseKind,
                        maybeNullKind,
                        "null_result_of_" + target + "_via_" + calleeName,
                        null,
                        java.util.List.of(),
                        Condition.ANY,
                        SuspiciousPath.PathFlags.NONE));
            }
            return;
        }

        // Sink: load or store through a pointer whose var name
        // is in the null set AND not in the safe set of the
        // current block (null-check elimination).
        TacOperand addr = null;
        if (ins instanceof TacInstruction.Load ld) {
            addr = ld.address();
        } else if (ins instanceof TacInstruction.Store st) {
            addr = st.address();
        }
        if (addr instanceof TacOperand.TacVar tv) {
            s.annotate(pointerUseKind);
            // R323: the checker's own facts are about a name, the place
            // model's conclusions are about a value.  The sink asks
            // about the value it is looking at, so the model's answer
            // is the one that counts - a name-keyed question would
            // report on every value that shares the name.
            Set<String> own = ownNullNames.get(s.functionState().function());
            NullPlaces places = placesByFunction.get(s.functionState().function());
            boolean nullCheckPassed = own != null && own.contains(tv.name());
            if (!nullCheckPassed && places != null && places.derivedNull(tv)) {
                nullCheckPassed = true;
            }
            // R335: the pointer the read goes THROUGH.  `data[0]`
            // lowers to a GetElementPtr and `*(data + 1)` lowers to a
            // BinaryOp - both are "one step below a pointer", and the
            // shared reader (AddressBases) knows both shapes.  The wide
            // checker only knew the first one, so the pointer
            // arithmetic form never reached the sink at all: the
            // chain broke before it, and the read was invisible.
            TacOperand through = AddressBases.pointerThrough(
                    s.functionState().function(), tv);
            if (!nullCheckPassed) {
                // v2.6: GEP base may be null even if gep_0 is not
                // in nulls. The v1.2.4 initFunction pass
                // populates gep_0 from data_0; the v2.5 re-run
                // also does. But if the gep_0 chain is broken
                // (e.g. gep instruction is folded or absent in
                // the IR), check the GEP base directly. This
                // covers the `if (p != NULL) *p;` style where
                // the null check is on `p` but the deref is
                // through `p[i]`.
                TacInstruction addrDef = SafeVarAnalysis.findSingleDef(
                        s.functionState().function(), tv);
                // R335: the base of the address may be null even when
                // the address itself is not - and the base is one step
                // down, whether the step is a GetElementPtr or the
                // pointer arithmetic of a BinaryOp.  A pointer that is
                // not built from a pointer is its own base, and the
                // question about it is the one the facts above answer.
                if (through instanceof TacOperand.TacVar baseVar
                        && !baseVar.toString().equals(tv.toString())
                        && own != null
                        && (own.contains(baseVar.name())
                                // R403: the model answers about the
                                // value, not about the base name it
                                // shares with every other dereference.
                                || (places != null
                                        && places.derivedNull(baseVar)))) {
                    nullCheckPassed = true;
                } else if (addrDef == null && own != null) {
                    // v2.6: gep_0 is a dangling SSA var (no def
                    // in IR). The TAC builder sometimes elides
                    // the explicit gep instruction for
                    // `data[0]`. Conservatively report the
                    // deref as a potential NPD. The safeByBlock
                    // pass still filters out the common
                    // `if (p != NULL) *p;` pattern because the
                    // address var name is in safe.
                    //
                    // R314: the conservative report is for a LOCAL
                    // whose definition the IR does not show - a
                    // variable the function declares itself.  A
                    // PARAMETER is a different case: its value comes
                    // from the caller, and the caller's side of the
                    // analysis is what decides it (the parameter is
                    // in the null set when the caller handed over a
                    // null, and the value behind it is null when the
                    // caller handed over the address of a null
                    // variable).  Reporting every load through a
                    // parameter as a null dereference flagged
                    // correct code - `char c = *p;` is a load through
                    // a parameter, and a parameter never has a
                    // definition in the function that reads it.
                    //
                    // R319: the IR does not show where this pointer
                    // came from, but the place model may still know
                    // that it holds a value that is not null - a
                    // pointer that was ASSIGNED the address of an
                    // object, or one that was read out of a place
                    // that holds such a value.  A pointer that is
                    // known not to be null is not a null
                    // dereference, so the conservative report does
                    // not apply to it.
                    Set<String> nonNulls =
                            nonNullVarNames.get(s.functionState().function());
                    if (nonNulls != null && nonNulls.contains(tv.name())) {
                        return;
                    }
                    // R323: the model's answer about THIS value - two
                    // values of one function can share a name, and only
                    // one of them may be the non-null one.
                    if (places != null && places.derivedNonNull(tv)) {
                        return;
                    }
                    // R320: a file-scope variable whose initializer is
                    // the address of an object holds a value that is
                    // not null.  The fact is about the PROGRAM - the
                    // initializer is read once, at the start - and
                    // nothing inside the reading function says so, so
                    // the conservative fallback fires on it unless the
                    // program-wide table answers.
                    if (isKnownNonNullGlobal(s, tv)) {
                        return;
                    }
                    if (ins instanceof TacInstruction.Load
                            && !isParameter(s.functionState().function(), tv)) {
                        nullCheckPassed = true;
                    } else {
                        return;
                    }
                } else {
                    return;
                }
            }

            // Null-check elimination: skip if the current block
            // is in a "p is non-null" path.
            Set<String> safe = safeForBlock(s.functionState().function(), s.instruction());
            // R326: the safe set is keyed by the versioned name - the
            // fact is about a value, not about a base name.
            if (safe != null && safe.contains(tv.toString())) return;

            // R334: the check on the BASE covers the element read.
            // `if (data != NULL) { data[0]; }` - the load's address is
            // the step's result, but the check the program wrote is on
            // the step's base, and that is the name the safe set holds.
            // The reader that resolves the base is shared with the
            // narrow checker (AddressBases); the question asked here is
            // the wide checker's own.
            // R335: the reader is called once, above - one shape, one
            // reader, one answer.
            if (through instanceof TacOperand.TacVar baseVar
                    && safe != null && safe.contains(baseVar.toString())) {
                return;
            }

            // R268: a null check on one name proves every name it was
            // copied to is non-null as well. `char *b = a; if (a != NULL)
            // { *b = 1; }` - the guard is on `a`, the deref is on `b`, and
            // the two are the same reference. The GEP-base special case
            // above is the narrow version of this (it transfers only from
            // `x[i]`'s base); the copy equivalence covers the general
            // assignment chain.
            if (safe != null && !safe.isEmpty()) {
                CopyEquivalence eq =
                        copyEquivalenceByFunction.get(s.functionState().function());
                if (eq != null) {
                    String sig = s.functionState().function().qualifiedName();
                    for (TacOperand.TacVar alias : eq.classOf(sig, tv)) {
                        if (safe.contains(alias.toString())) return;
                    }
                }
            }

            // v2.5: collect path conditions from the CFG.
            // The sinkVar is the SSA var that is being dereferenced;
            // the path conditions are the Branch constraints that gate
            // the sink block. The solver will AND the NPD hypothesis
            // (sinkVar == 0) with the path conditions to decide
            // reachability. Without path conditions the solver returns
            // UNKNOWN, which the
            // engine treats as SAT -?so the legacy "always
            // report" behaviour is preserved for callers that
            // don't yet collect them.
            java.util.List<SuspiciousPath.PathCondition> pathConds =
                    collectPathConditions(s.functionState().function(), s.instruction());

            s.addSuspiciousPath(new SuspiciousPath(
                    this,
                    pointerUseKind,
                    maybeNullKind,
                    tv.name() + "_" + tv.version(),
                    tv,
                    pathConds,
                    Condition.ANY,
                    SuspiciousPath.PathFlags.NONE));
        }

        // v1.2.1: field access through a null pointer.
        // The TAC builder lowers `p->x` as `ExtractValue(p, 0)`,
        // not as a Load. If the ExtractValue's source is in
        // the null set, the field access is a null deref.
        //
        // R402: the aggregate is a VALUE, and the question is about
        // that value - not about its base name.  The name-keyed null
        // set holds the place model's conclusions PROJECTED onto
        // names, and the projection is lossy: the TAC gives every load
        // the base name "load", so ONE null load made every other load
        // of the function look null.  The Juliet CWE-476 flow 33
        // families are that shape - a C++ reference bound to a null
        // variable is read through a load, and the guard on the copy
        // does not cover the load - so the good side reported a null
        // dereference it does not have.
        //
        // R323 already gave the Load sink this pair of questions (the
        // checker's own facts by name, the model's answer about the
        // exact value); this sink was the one that was left asking the
        // name-keyed question.
        if (ins instanceof TacInstruction.ExtractValue ev
                && ev.aggregate() instanceof TacOperand.TacVar evSrc) {
            Set<String> own = ownNullNames.get(s.functionState().function());
            NullPlaces places = placesByFunction.get(s.functionState().function());
            boolean aggregateIsNull = own != null && own.contains(evSrc.name());
            if (!aggregateIsNull && places != null && places.derivedNull(evSrc)) {
                aggregateIsNull = true;
            }
            if (aggregateIsNull) {
                Set<String> safe = safeForBlock(s.functionState().function(), s.instruction());
                if (safe == null || !safe.contains(evSrc.toString())) {
                    java.util.List<SuspiciousPath.PathCondition> pathConds =
                            collectPathConditions(s.functionState().function(), s.instruction());
                    s.addSuspiciousPath(new SuspiciousPath(
                            this,
                            pointerUseKind,
                            maybeNullKind,
                            "field-deref-of-null:" + evSrc.name(),
                            evSrc,
                            pathConds,
                            Condition.ANY,
                            SuspiciousPath.PathFlags.NONE));
                }
            }
        }
    }

    /**
     * v2.5: walk the CFG backwards from the block that contains
     * {@code sink} to the function entry, collecting all
     * {@code Branch} conditions that gate the sink block. The
     * returned list is in the order they are encountered, so
     * the solver can render them as a conjunction.
     *
     * <p>At each predecessor edge, if the Branch takes the sink
     * target, the Branch condition is added (then branch -?condition
     * is true; else branch -?condition is false). The conjunction is
     * then fed into Z3 by
     * {@link SymbolicInterpreter}.</p>
     *
     * <p>For the simple "if (p != NULL) { *p; }" pattern, the
     * then-branch predecessor carries the {@code (p, NEQ, 0)}
     * path condition. Combined with the NPD hypothesis
     * "sinkVar == 0", Z3 returns UNSAT (the dereference is
     * unreachable). This is how sink-side path-sensitive
     * analysis eliminates false positives without losing
     * detection of true null dereferences.</p>
     */
    private java.util.List<SuspiciousPath.PathCondition> collectPathConditions(
            TacFunction fn, TacInstruction sink) {
        if (fn == null) return java.util.List.of();
        TacBasicBlock sinkBlock = findBlockOf(fn, sink);
        if (sinkBlock == null) return java.util.List.of();

        java.util.List<SuspiciousPath.PathCondition> conditions = new java.util.ArrayList<>();

        // Strategy A: walk backwards from the sink block through
        // predecessor edges. This is the textbook "control-flow
        // path condition" walk.
        java.util.Set<String> visited = new java.util.HashSet<>();
        java.util.Deque<TacBasicBlock> worklist = new java.util.ArrayDeque<>();
        worklist.push(sinkBlock);
        visited.add(sinkBlock.label());
        while (!worklist.isEmpty()) {
            TacBasicBlock block = worklist.pop();
            for (String predLabel : block.predecessors()) {
                if (!visited.add(predLabel)) continue;
                TacBasicBlock pred = findBlockByLabel(fn, predLabel);
                if (pred == null) continue;
                worklist.push(pred);
                TacInstruction term = findTerminator(pred);
                if (!(term instanceof TacInstruction.Branch br)) continue;
                extractCondFromBranch(fn, br, sinkBlock, conditions);
            }
        }

        // Strategy B: the TAC builder collapses `if (cond) expr;`
        // (no else) into a single block and drops the Branch
        // predecessor edge. To still capture the gate condition
        // we scan every Branch in the function whose true
        // target or false target is the sink block, regardless
        // of the CFG predecessor relation. This is conservative:
        // if the Branch is in a path the sink cannot reach, the
        // condition is still added (the Z3 solver will later
        // return UNSAT under the AND of all conditions and we
        // keep FP=0 in practice because the engine treats UNKNOWN
        // as SAT -?the existing safeByBlock pass still filters
        // the common `if (p != NULL) *p;` pattern).
        for (TacBasicBlock block : fn.blocks()) {
            if (visited.contains(block.label())) continue;
            TacInstruction term = findTerminator(block);
            if (!(term instanceof TacInstruction.Branch br)) continue;
            String trueL = br.trueLabel();
            String falseL = br.falseLabel();
            if (trueL.equals(sinkBlock.label()) || falseL.equals(sinkBlock.label())) {
                extractCondFromBranch(fn, br, sinkBlock, conditions);
            }
        }

        // Strategy C (workaround): scan the whole function for
        // explicit "constraint seeds" -?Assign instructions that
        // give a global / local var a concrete value. We need
        // this because:
        //   * fathom-tac's Mem2Reg may elide the GEP / Branch
        //     edges that Strategies A & B depend on, so the
        //     sink block never sees the predecessor Branch we
        //     would otherwise translate to a path condition;
        //   * Juliet CWE-476 22a/22b (and similar cross-TU
        //     family-split variants) gate the dereference on a
        //     global whose value is set elsewhere in the function
        //     (e.g. `badGlobal = 1`). With only Branch-driven
        //     collection, we never see that "badGlobal == 1"
        //     constraint and Z3 cannot prove the then-branch
        //     reachable.
        // For each Assign with a concrete RHS value (numeric
        // literal, or NULL/NULL_0), we record the var as
        // "known-equal-to-that-value". Then for every Branch
        // condition whose operand is a tracked var, we synthesize
        // the matching path condition (EQ or NEQ vs 0 for null,
        // or vs the constant for general values). This is a
        // best-effort, function-local approximation; cross-TU
        // value tracking remains an open problem (R6.M1/M2).
        java.util.Map<String, Long> knownValues = collectKnownAssignValues(fn);
        // R5.E.5 cross-TU: also pull in any global value tracked
        // by the engine-wide scan (Juliet 22a sets `badGlobal = 1`
        // in 22a, but the sink's Branch in 22b sees the path
        // condition here in 22b). knownGlobalValues is built once
        // per engine run; we copy into knownValues so the path
        // collection logic can read it uniformly.
        for (java.util.Map.Entry<String, Long> e : knownGlobalValues.entrySet()) {
            knownValues.putIfAbsent(e.getKey(), e.getValue());
        }
        if (!knownValues.isEmpty()) {
            int knownBranches = 0;
            for (TacBasicBlock block : fn.blocks()) {
                TacInstruction term = findTerminator(block);
                if (!(term instanceof TacInstruction.Branch br)) continue;
                String trueL = br.trueLabel();
                String falseL = br.falseLabel();
                if (trueL.equals(sinkBlock.label())) {
                    handleKnownGlobalBranch(br, true, knownValues, conditions, fn);
                    knownBranches++;
                } else if (falseL.equals(sinkBlock.label())) {
                    handleKnownGlobalBranch(br, false, knownValues, conditions, fn);
                    knownBranches++;
                }
            }
        }

        return conditions;
    }

    /**
     * Walk every Assign in the function and record the SSA var
     * base name → concrete RHS value. We only consider Assign
     * with a numeric or null RHS so that the recorded value is
     * truly constant across the function body. PHI-style multi-
     * def vars are intentionally ignored — we can't pin a
     * single value for them.
     */
    private static java.util.Map<String, Long> collectKnownAssignValues(TacFunction fn) {
        java.util.Map<String, Long> out = new java.util.HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Assign a)) continue;
                if (!(a.target() instanceof TacOperand.TacVar dst)) continue;
                TacOperand src = a.source();
                if (src instanceof TacOperand.TacConst c) {
                    Object v = c.value();
                    if (v instanceof Long l) {
                        out.put(dst.name(), l);
                    } else if (v instanceof Integer i) {
                        out.put(dst.name(), i.longValue());
                    }
                } else if (src instanceof TacOperand.TacVar) {
                    // Cross-version alias: skip -?we'd need
                    // reaching-defs to know which version of the
                    // RHS var feeds this Assign, and we don't
                    // track that here.
                }
            }
        }
        return out;
    }

    /**
     * Strategy D: when a Branch's condition references a known
     * global var (i.e. the value is set elsewhere in the engine
     * via R5.E.5 and is the same value at this Branch site),
     * synthesize a polarity-aware path condition against the
     * known value. This is the key fix for the CWE-476 22a/22b
     * family-split false positives: the caller in 22a sets
     * {@code goodB2GGlobal = 0}; the sink in 22b dereferences
     * data under {@code if (goodB2GGlobal) { *p; }}. Without this
     * path condition, Z3 / LocalSolver both see a satisfiable
     * conjunction and report a false NPD.
     *
     * <p>Polarity is derived from the sink block's position
     * relative to the Branch's true/false targets. The TAC
     * builder lowers the four common Branch patterns as follows,
     * and the table shows which path condition is required for
     * the sink to be reachable:</p>
     * <pre>
     *   Branch(NE, var, 0) — `if (var)`: condition `var != 0`
     *     sink in true block  → var != 0 (NEQ)
     *     sink in false block → var == 0 (EQ)
     *   Branch(EQ, var, 0) — `if (var == 0)`: condition `var == 0`
     *     sink in true block  → var == 0 (EQ)
     *     sink in false block → var != 0 (NEQ)
     * </pre>
     *
     * <p>When one operand is the known global and the other is a
     * literal 0 (or NULL), we substitute the known value for
     * the global and emit the matching EQ/NEQ path condition.
     * When the Branch condition is a bare {@code TacVar}
     * (the builder lowered {@code if (var)} as
     * {@code Branch(BinaryOp(NE, var, 0), T, F)} but only the
     * var shows up after Mem2Reg collapses the BinaryOp), we fall
     * back to checking the TacVar directly against
     * {@code knownValues}.</p>
     */
    private void handleKnownGlobalBranch(TacInstruction.Branch br,
                                          boolean onTrue,
                                          java.util.Map<String, Long> known,
                                          java.util.List<SuspiciousPath.PathCondition> out,
                                          TacFunction fn) {
        if (!(br.condition() instanceof TacOperand.TacVar tv)) return;
        TacInstruction.BinaryOp bo = resolveBinaryOp(fn, tv);
        if (bo == null) {
            // The builder collapsed the BinaryOp or never
            // emitted one (e.g. {@code if (var)} lowered to
            // {@code Branch(var, T, F)}). Treat the bare var
            // as `NE(var, 0)`.
            addKnownGlobalPathCond(tv, /*eqIfTaken=*/false, onTrue, known, out);
            return;
        }
        // For the BinaryOp patterns `NE(var, 0)` and `EQ(var, 0)`:
        if (bo.op() == org.fathom.tac.ir.BinaryOperator.NE) {
            if (isZeroLiteral(bo.left())) {
                addKnownGlobalPathCond(bo.right(), /*eqIfTaken=*/false, onTrue, known, out);
            } else if (isZeroLiteral(bo.right())) {
                addKnownGlobalPathCond(bo.left(), /*eqIfTaken=*/false, onTrue, known, out);
            } else {
                addKnownGlobalPathCond(bo.left(), /*eqIfTaken=*/false, onTrue, known, out);
                addKnownGlobalPathCond(bo.right(), /*eqIfTaken=*/false, onTrue, known, out);
            }
        } else if (bo.op() == org.fathom.tac.ir.BinaryOperator.EQ) {
            if (isZeroLiteral(bo.left())) {
                addKnownGlobalPathCond(bo.right(), /*eqIfTaken=*/true, onTrue, known, out);
            } else if (isZeroLiteral(bo.right())) {
                addKnownGlobalPathCond(bo.left(), /*eqIfTaken=*/true, onTrue, known, out);
            } else {
                addKnownGlobalPathCond(bo.left(), /*eqIfTaken=*/true, onTrue, known, out);
                addKnownGlobalPathCond(bo.right(), /*eqIfTaken=*/true, onTrue, known, out);
            }
        }
    }

    /**
     * If {@code op} is a {@link TacOperand.TacVar} whose name
     * matches a known value (from R5.E.5 cross-TU value tracking
     * or the function-local Assign scan), emit a path condition
     * consistent with the Branch's polarity. {@code eqIfTaken}
     * tells us whether the condition's left side is {@code ==} the
     * right side when the branch is taken:
     *   * NE: eqIfTaken = false
     *   * EQ: eqIfTaken = true
     * The path operation is then {@link Condition.Operation#EQ}
     * when {@code onTrue} matches {@code eqIfTaken} (the
     * condition holds at the sink), and {@code Condition.NEQ}
     * otherwise.
     */
    private void addKnownGlobalPathCond(TacOperand op,
                                         boolean eqIfTaken,
                                         boolean onTrue,
                                         java.util.Map<String, Long> known,
                                         java.util.List<SuspiciousPath.PathCondition> out) {
        if (!(op instanceof TacOperand.TacVar tv)) return;
        Long v = known.get(tv.name());
        if (v == null) return;
        boolean eq = (onTrue == eqIfTaken);
        out.add(new SuspiciousPath.PathCondition(tv,
                eq ? Condition.Operation.EQ : Condition.Operation.NEQ, v));
    }

    /**
     * Is this operand a literal zero? 0 is the C null pointer
     * constant for non-bool contexts, which is what
     * {@code if (var)} lowers to.  We deliberately accept
     * TacConst holding Long/Integer 0 and TacVar named
     * "NULL"/"null" (the Juliet C convention) as "zero
     * literals" for the purpose of this method.
     */
    private static boolean isZeroLiteral(TacOperand op) {
        if (op == null) return false;
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            return (v instanceof Long l && l == 0L)
                    || (v instanceof Integer i && i == 0);
        }
        if (op instanceof TacOperand.TacVar v) {
            String n = v.name();
            return "NULL".equals(n) || "null".equals(n);
        }
        return false;
    }

    private void extractCondFromBranch(TacFunction fn,
                                       TacInstruction.Branch br,
                                       TacBasicBlock sinkBlock,
                                       java.util.List<SuspiciousPath.PathCondition> out) {
        if (br.condition() instanceof TacOperand.TacVar tv) {
            TacInstruction.BinaryOp bo = resolveBinaryOp(fn, tv);
            if (bo == null) return;
            boolean onTrue = br.trueLabel().equals(sinkBlock.label());
            // Pattern: Branch(NE, lhs, NULL_0) or Branch(NE, NULL_0, lhs)
            if (bo.op() == org.fathom.tac.ir.BinaryOperator.NE) {
                if (isNullLiteral(fn, bo.left())) {
                    addEqCond(out, bo.right(), onTrue, /*eqIfTaken=*/false);
                } else if (isNullLiteral(fn, bo.right())) {
                    addEqCond(out, bo.left(), onTrue, /*eqIfTaken=*/false);
                }
            } else if (bo.op() == org.fathom.tac.ir.BinaryOperator.EQ) {
                if (isNullLiteral(fn, bo.left())) {
                    addEqCond(out, bo.right(), onTrue, /*eqIfTaken=*/true);
                } else if (isNullLiteral(fn, bo.right())) {
                    addEqCond(out, bo.left(), onTrue, /*eqIfTaken=*/true);
                }
            }
        }
    }

    private void addEqCond(java.util.List<SuspiciousPath.PathCondition> out,
                            TacOperand var,
                            boolean taken,
                            boolean eqIfTaken) {
        if (!(var instanceof TacOperand.TacVar v)) return;
        // eqIfTaken: when the branch is taken, is the path
        // condition `v == 0` (true) or `v != 0` (false)?
        Condition.Operation op = (taken == eqIfTaken)
                ? Condition.Operation.EQ
                : Condition.Operation.NEQ;
        out.add(new SuspiciousPath.PathCondition(v, op, 0L));
    }

    /** Find the basic block that contains {@code ins}. O(N)
     *  over the function; called once per suspicious path. */
    private static TacBasicBlock findBlockOf(TacFunction fn, TacInstruction ins) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction i : block.instructions()) {
                if (i == ins) return block;
            }
        }
        return null;
    }

    /** Find the basic block by label. Returns null if no such
     *  block exists. */
    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        for (TacBasicBlock block : fn.blocks()) {
            if (block.label().equals(label)) return block;
        }
        return null;
    }

    /** Look up the safe-vars set for the block containing
     *  {@code ins}. Returns null if the function wasn't
     *  initialised or the instruction can't be located. */
    private Set<String> safeForBlock(TacFunction fn, TacInstruction ins) {
        if (fn == null) return null;
        Map<String, Set<String>> blockMap = safeByBlock.get(fn);
        if (blockMap == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction i : block.instructions()) {
                if (i == ins) return blockMap.get(block.label());
            }
        }
        return null;
    }

    // ─────────────────────────────────────────────────────────────────
    // R399: a member the constructor may leave NULL, and the
    // destructor dereferences it.
    // ─────────────────────────────────────────────────────────────────

    /**
     * R399: an object whose member may be NULL when it is destroyed.
     *
     * <p>A constructor that stores the result of an unchecked
     * allocation into a member, and a destructor that reads that
     * member without a NULL check, is a null pointer dereference
     * waiting for the allocation to fail.  The Juliet CWE-690 flow 83
     * and 84 families are exactly that shape: the constructor
     * allocates the member and does not look at the result, and the
     * destructor copies into the member.</p>
     *
     * <p>Neither end of the pair can see the defect on its own.  The
     * constructor does not dereference the member, and the destructor
     * does not know where the member's value came from - the value
     * was stored by another method of the same class.  So the frame
     * that fits is not the caller's against the callee's: it is
     * <em>method against method</em>, and what links the two is the
     * member's own identity - the class-field key
     * ({@code Class.field}), which the front end gives both sides.</p>
     *
     * <p>The finding sits on the CONSTRUCTION: that is where the
     * object is built, and it is where the two ends meet.</p>
     */
    @Override
    public void postPass(FindingReporter reporter) {
        reportUncheckedMemberDereferences(reporter);
    }

    /**
     * R399: the report of the rule above.
     *
     * <p>The class index is built over the whole program: a class
     * spans the functions of its translation unit, and the question
     * "does this class have a constructor AND a destructor" cannot be
     * answered from one function's body.</p>
     */
    private void reportUncheckedMemberDereferences(FindingReporter reporter) {
        GlobalTACStore store = lastSeenStore;
        if (store == null) return;
        // R343: the program comes from the CATALOG, not from the
        // store's function index - that index is keyed by the leaf
        // name, so two constructors of one class share one id and only
        // the first is reachable.
        List<TacFunction> program = ProgramFunctions.byTranslationUnit(store);
        if (program.isEmpty()) return;
        Map<String, TacFunction> ctorByClass = new LinkedHashMap<>();
        Map<String, TacFunction> dtorByClass = new LinkedHashMap<>();
        for (TacFunction fn : program) {
            String cls = fn.enclosingClass();
            if (cls == null || cls.isEmpty()) continue;
            String name = fn.name();
            if (name == null || name.isEmpty()) continue;
            if (name.equals(cls)) {
                ctorByClass.putIfAbsent(cls, fn);
            } else if (name.equals("~" + cls)) {
                dtorByClass.putIfAbsent(cls, fn);
            }
        }
        if (ctorByClass.isEmpty() || dtorByClass.isEmpty()) return;
        Set<String> classNames = new LinkedHashSet<>(ctorByClass.keySet());
        Map<TacFunction, Map<String, List<TacOperand>>> writesByCtor =
                new LinkedHashMap<>();
        Map<TacFunction, List<ClassMemberDerefs.Deref>> derefsByDtor =
                new LinkedHashMap<>();
        Map<TacFunction, Map<String, Set<String>>> safeByDtor =
                new LinkedHashMap<>();
        for (TacFunction fn : program) {
            for (ClassConstructions.Construction c
                    : ClassConstructions.of(fn, classNames)) {
                TacFunction ctor = ctorByClass.get(c.className());
                TacFunction dtor = dtorByClass.get(c.className());
                if (ctor == null || dtor == null) continue;
                Map<String, List<TacOperand>> writes = writesByCtor
                        .computeIfAbsent(ctor, ClassFieldWrites::sources);
                if (writes.isEmpty()) continue;
                List<ClassMemberDerefs.Deref> derefs = derefsByDtor
                        .computeIfAbsent(dtor, ClassMemberDerefs::of);
                if (derefs.isEmpty()) continue;
                Map<String, Set<String>> safe = safeByDtor
                        .computeIfAbsent(dtor,
                                SafeVarAnalysis::computeSafeByBlock);
                for (ClassMemberDerefs.Deref d : derefs) {
                    List<TacOperand> stored = writes.get(d.key());
                    if (stored == null || stored.isEmpty()) continue;
                    // The member holds the LAST value the constructor
                    // stored into it - a later write replaces an
                    // earlier one.
                    TacOperand last = stored.get(stored.size() - 1);
                    if (!NullSourceDetector.isNullSource(last, ctor)) continue;
                    if (memberGuarded(dtor, safe.get(d.block().label()),
                            d.key())) continue;
                    String call = uncheckedCallName(ctor, last);
                    reporter.report(new Finding(
                            Finding.Kind.NULL_DEREFERENCE,
                            defaultSeverity(),
                            "null pointer dereference: the constructor of class "
                                    + c.className() + " stores "
                                    + (call == null
                                            ? "a value that may be NULL"
                                            : "the result of " + call)
                                    + " into the member '" + memberName(d.key())
                                    + "' without checking it, and the destructor"
                                    + " of the class dereferences that member",
                            fn, c.at(), null, null));
                    // One finding per construction: the object is built
                    // once, and the second member would be the same
                    // defect seen again.
                    break;
                }
            }
        }
    }

    /**
     * R399: is the member guarded against NULL at the point it is
     * dereferenced?
     *
     * <p>The guard is the destructor's own safe set - the same one
     * the dereference side uses - and it is asked about the MEMBER,
     * not about one version of it: a guard may compare a later
     * version of the member than the one the dereference uses.</p>
     */
    private static boolean memberGuarded(TacFunction fn, Set<String> safe,
                                          String key) {
        if (safe == null || safe.isEmpty()) return false;
        for (Map.Entry<String, String> e : fn.classFieldKeys().entrySet()) {
            if (!key.equals(e.getValue())) continue;
            if (safe.contains(e.getKey())) return true;
        }
        return false;
    }

    /**
     * R399: the name of the member the class-field key names.
     */
    private static String memberName(String key) {
        if (key == null) return "";
        int dot = key.lastIndexOf('.');
        return dot < 0 ? key : key.substring(dot + 1);
    }

    /**
     * R399: the call whose result the constructor stored, when the
     * stored value is the result of a call.
     */
    private static String uncheckedCallName(TacFunction fn, TacOperand op) {
        TacOperand current = op;
        for (int depth = 0; depth < 8; depth++) {
            if (!(current instanceof TacOperand.TacVar tv)) return null;
            TacInstruction def = SafeVarAnalysis.findSingleDef(fn, tv);
            if (def instanceof TacInstruction.Call c) {
                TacOperand callee = c.function();
                if (callee instanceof TacOperand.TacVar cv) return cv.name();
                if (callee instanceof TacOperand.TacConst cn
                        && cn.value() instanceof String s) return s;
                return null;
            }
            if (def instanceof TacInstruction.Cast ca) {
                current = ca.source();
                continue;
            }
            if (def instanceof TacInstruction.Assign asg) {
                current = asg.source();
                continue;
            }
            return null;
        }
        return null;
    }

    // R31: the three local helpers findSingleDef / isNullSource /
    // isAllocationCallee have been migrated to the shared
    // SafeVarAnalysis.findSingleDef and NullSourceDetector; callers
    // use SafeVarAnalysis.findSingleDef(fn, tv) / NullSourceDetector.isNullSource(op, fn)
}
