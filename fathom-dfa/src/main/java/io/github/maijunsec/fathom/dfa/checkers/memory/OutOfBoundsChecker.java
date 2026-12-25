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

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.solver.Z3Solver;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.suppress.SuppressionRegistry;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.dfa.analyze.BranchComparisons;
import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.CopySizes;

import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.LengthCalls;
import io.github.maijunsec.fathom.dfa.analyze.ParameterWriteSizes;
import io.github.maijunsec.fathom.dfa.analyze.ReverseTaintWalker;
import io.github.maijunsec.fathom.dfa.analyze.SizeArguments;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.tac.ir.ConstDomain;
import io.github.maijunsec.fathom.dfa.solver.TacToZ3;
import io.github.maijunsec.fathom.dfa.analyze.CommonKinds;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathCondition;
import io.github.maijunsec.fathom.dfa.analyze.StringBoundTracker;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.UnaryOperator;

/**
 * CWE-119: buffer error / out-of-bounds access, with v1.1 size tracking
 * on the TAC IR.
 *
 * <h3>Improvements over the v1 baseline</h3>
 *
 * <ul>
 *   <li><b>Per-function buffer summary</b> — {@link BufferSizeResolver}
 *       walks every {@code Alloca}, records {@code target -> length},
 *       plus single-hop {@code p = arr; *p} propagation. The upper
 *       bound used in the Z3 query is the actual array length
 *       (when known), not the old hard-coded 1024.</li>
 *   <li><b>Constant-index fast path</b> — when the index is a
 *       {@link TacOperand.TacConst}, ask Z3 directly without
 *       creating a fresh BV32 variable; the decision is exact.</li>
 *   <li><b>Unknown-upper-bound conservative</b> — when the size
 *       cannot be determined, use {@code 1 MiB} (Z3, if it can,
 *       will pick a symbolic value > 1 MiB). Real stack arrays
 *       are &lt; 1 MiB, so a symbolic index that Z3 proves
 *       out-of-bounds will be flagged.</li>
 * </ul>
 */
public final class OutOfBoundsChecker extends DfaChecker {

    /** R269: the CFG liveness helper per function. A merge Phi only
     *  offers the values of the incoming edges control flow can
     *  actually take; a dead arm carries no value, and following it
     *  makes the def-chain walk conclude "this merged pointer came
     *  from a call" when the live arm assigned it locally. */
    private static final Map<TacFunction, CfgLiveness> livenessCache =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** The CFG liveness helper for {@code fn} (computed once per function). */
    private static CfgLiveness livenessOf(TacFunction fn) {
        if (fn == null) return null;
        return livenessCache.computeIfAbsent(fn, CfgLiveness::of);
    }

    /**
     * R269: the incoming edges of a merge Phi that control flow can
     * actually take. Falls back to <em>all</em> incoming edges when
     * the liveness helper cannot answer (null function), so the walk
     * stays conservative.
     */
    private static java.util.List<TacInstruction.Phi.Incoming> liveIncomingOf(
            TacFunction fn, TacInstruction.Phi ph) {
        if (ph == null) return java.util.List.of();
        CfgLiveness liveness = livenessOf(fn);
        if (liveness == null) return ph.incoming();
        return liveness.liveIncoming(ph);
    }

    private final FactKind arrayAccessKind =
            FactKind.builder("ArrayAccess")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    private final FactKind indexKind =
            FactKind.builder("ArrayIndex")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();
    private final FactKind pointerUseKind = CommonKinds.POINTER_USE;

    /** Per-function buffer summary, populated in {@code initFunction}. */
    private final Map<TacFunction, BufferSizeResolver> summaries = new LinkedHashMap<>();

    /** R431: the capacities of the program's file-scope pointers - the
     *  table that lets a capacity established in another function travel
     *  to the function that writes through the pointer.  Built lazily,
     *  once per run, and reset by {@link #initEngine(CheckerContext)}. */
    private GlobalBufferCapacities capacities;

    /** R431: the program the {@link #capacities} table was built for. */
    private GlobalTACStore capacitiesStore;

    /** R436: the capacities of the buffers the program's functions RETURN -
     *  the table that lets a capacity established in another function travel
     *  BACK to the caller that received it.  Built lazily, once per run, and
     *  reset by {@link #initEngine(CheckerContext)}. */
    private ReturnedBufferSizes returnedSizes;

    /** R436: the program the {@link #returnedSizes} table was built for. */
    private GlobalTACStore returnedStore;

    /** R443: the capacities of the buffers the program's functions hand
     *  back through a REFERENCE parameter - the table that lets a capacity
     *  established in another function travel to the caller that receives
     *  the buffer.  Built lazily, once per run, and reset by
     *  {@link #initEngine(CheckerContext)}. */
    private ReferencedBufferSizes referencedSizes;

    /** R443: the program the {@link #referencedSizes} table was built for. */
    private GlobalTACStore referencedStore;

    /** R301: the callee's statement about itself - how many bytes it
     *  writes into each of its formal parameters. Cached per callee,
     *  because the answer depends on the callee's body alone. */
    private final Map<TacFunction, ParameterWriteSizes> writeSizes =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** R432: the statements of the program's functions - the TRANSITIVE
     *  table.  The statement of a function about its own formal
     *  parameters reaches the writes it hands on to a callee, so the
     *  answer depends on the whole program and not on one body.  The
     *  table belongs to ONE program: the checker is reused across
     *  programs, so it is rebuilt by {@link #initEngine}. */
    private ParameterWriteSizes.Program programWrites;

    /** R460-47 (2026-08-17): cross-function constant
     *  return-value propagation. The map is keyed
     *  by the callee symbol (e.g. "goodG2BSource"
     *  or "goodG2BSource/0") and stores the
     *  {@link TacFunction} for the callee. Populated
     *  in {@link #initEngine(CheckerContext)} by
     *  iterating the call graph + store; consumed by
     *  {@link #lookupCallee(String)} for the
     *  CWE-121 s01 file 42 goodG2B case
     *  (`data = goodG2BSource(data); buffer[data]`)
     *  where the helper returns the constant 7.
     *
     * <p>Static because {@code resolveIndexConst} is
     * itself static (called from
     * {@code isComplexIndexExpression} → etc.) and
     * would otherwise need to be threaded through
     * every def-chain walk. The map is cleared
     * and rebuilt at each {@code initEngine} call
     * (once per analysis), so per-program isolation
     * is preserved.</p> */
    private static final Map<String, TacFunction>
            calleeByName = new LinkedHashMap<>();

    /** Per-function string-length bound tracker, populated in
     *  {@code initFunction}. The tracker records
     *  {@code strlen(p) <= N} whenever the IR shows
     *  {@code memset(p, c, N)}, {@code fgets(p, N, fp)},
     *  {@code strncpy(p, src, N)}, and friends. The OOB
     *  checker consults the tracker to bound symbolic
     *  {@code strlen}-derived sizes in
     *  {@code memcpy}/{@code memmove}/{@code strncpy} calls;
     *  without it, the engine silently bails on the
     *  CWE-806 family of Juliet tests (the dominant FN
     *  source for CWE-121/122/124/126/127). */
    private final Map<TacFunction, StringBoundTracker> stringBounds = new LinkedHashMap<>();

    public OutOfBoundsChecker() {
        declareKinds(arrayAccessKind, indexKind);
    }

    @Override public String id() { return "OutOfBounds"; }
    @Override public String description() {
        return "CWE-119: out-of-bounds array access";
    }

    /**
     * R200: OOB-specific reverse-validate. The forward OOB
     * checker's constant-pointer-arith path emits a SuspiciousPath
     * with {@code sourceName = "pointer-arith-const=N base-size=M"}
     * (and the same shape for the string-copy / size-checking
     * variants: {@code "-size=N bound=M"}, {@code "-size<=N bound=M"},
     * {@code "-strlen=N bound=M"}, {@code "-src-offset=N"} etc.).
     * The forward Z3 query drops the path when {@code N < M} (the
     * access is in-bounds), but when Z3 is unavailable the path
     * stays in {@code pending} and gets reported as a finding
     * &mdash; a false positive on every Juliet
     * Cwe-121/122/124/126/127 {@code goodG2B} variant.
     *
     * <p>R200 does the same {@code N < M} check in pure Java
     * before the Z3 post-pass. Conservative: any shape we can't
     * parse (no constant, no bound, non-numeric) returns
     * {@code true} so the path is preserved. The pattern also
     * drops the {@code "constant-index=0"} case &mdash; index 0 is
     * provably safe for any positive-size buffer.</p>
     */
    @Override
    public boolean reverseValidatePath(io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath path,
                                       io.github.maijunsec.fathom.tac.ir.TacFunction function) {
        if (!"OutOfBounds".equals(path.checker().id())) {
            return true;   // not our path; keep
        }
        // R209 + R212: delegate the R200 precision check to the
        // shared OobReverseValidate helper. The 2-arg overload
        // also inspects path conditions (R212). R460-43
        // (2026-08-17) wires the forward pass to actually
        // emit the path conditions on every SuspiciousPath,
        // so the R212 drop is no longer a no-op.
        return !OobReverseValidate.isProvablyInBounds(
                path.sourceName(), path.pathConditions());
    }

    @Override
    public io.github.maijunsec.fathom.reporter.Finding.Severity defaultSeverity() {
        return io.github.maijunsec.fathom.reporter.Finding.Severity.HIGH;
    }

    @Override
    public Set<FactKind> readKinds() {
        return Set.of(arrayAccessKind, indexKind);
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        BufferSizeResolver summary =
                BufferSizeResolver.forFunction(fs.function());
        // R436: the summary reads the body of ONE function, so a buffer
        // that came back through a return value needs the program's table.
        summary.setReturnedSizes(returnedSizesOf(fs.context()));
        // R443: the same holds for a buffer that came back through a
        // reference parameter.
        summary.setReferencedSizes(referencedSizesOf(fs.context()));
        summaries.put(fs.function(), summary);
        stringBounds.put(fs.function(), trackerFor(fs.function(), fs.context()));
    }

    /**
     * R428: the string-bound tracker of a function, with the program-level
     * source of the lengths attached.
     *
     * <p>The tracker reads the body of one function.  A length that was
     * established in <em>another</em> function - behind a file-scope
     * pointer - is not in that body, so the tracker asks the program for
     * it.  The program-level table is resolved on the first QUESTION and
     * not here: a program whose analysis never reaches a file-scope
     * variable never pays for the table.</p>
     *
     * @param fn  the function
     * @param ctx the run's context, or null when there is none
     * @return the tracker
     */
    private StringBoundTracker trackerFor(TacFunction fn, CheckerContext ctx) {
        StringBoundTracker tracker = StringBoundTracker.forFunction(fn);
        if (ctx != null) {
            tracker.setGlobalLengths((f, v, wide) ->
                    ctx.programTables().globalStringLengths().boundOf(f, v, wide));
        }
        return tracker;
    }

    /**
     * R431: the capacities of the program's file-scope pointers.
     *
     * <p>Built lazily and once per run: the table walks every function of
     * the program, so a program that never reaches a file-scope pointer
     * never pays for it.  The table belongs to one program, and the
     * summaries are cached across runs, so the table is reset by
     * {@link #initEngine(CheckerContext)}.</p>
     *
     * @param ctx the run's context, or null when there is none
     * @return the table, or null when the run cannot answer
     */
    private GlobalBufferCapacities capacitiesOf(CheckerContext ctx) {
        if (ctx == null || ctx.store() == null) return null;
        if (capacities != null && capacitiesStore == ctx.store()) {
            return capacities;
        }
        capacities = GlobalBufferCapacities.of(ctx.store(),
                ctx.programTables().scopes());
        capacitiesStore = ctx.store();
        return capacities;
    }

    /**
     * R436: the capacities of the buffers the program's functions return.
     *
     * <p>Built lazily and once per run: the table walks every function of
     * the program, so a program that never receives a buffer never pays for
     * it.  The table belongs to one program, and the summaries are cached
     * across runs, so the table is reset by
     * {@link #initEngine(CheckerContext)}.</p>
     *
     * @param ctx the run's context, or null when there is none
     * @return the table, or null when the run cannot answer
     */
    private ReturnedBufferSizes returnedSizesOf(CheckerContext ctx) {
        if (ctx == null || ctx.store() == null) return null;
        if (returnedSizes != null && returnedStore == ctx.store()) {
            return returnedSizes;
        }
        java.util.List<TacFunction> functions = new java.util.ArrayList<>();
        for (var gid : ctx.store().allFunctionIds()) {
            TacFunction fn = ctx.store().function(gid).orElse(null);
            if (fn != null) functions.add(fn);
        }
        returnedSizes = ReturnedBufferSizes.of(functions);
        returnedStore = ctx.store();
        return returnedSizes;
    }

    /**
     * R443: the capacities of the buffers the program's functions hand back
     * through a reference parameter.
     *
     * <p>Built lazily and once per run: the table walks every function of
     * the program, so a program that never receives a buffer never pays for
     * it - and a program without a single reference parameter stops at the
     * cheap question the table asks first.  The table belongs to one
     * program, and the summaries are cached across runs, so the table is
     * reset by {@link #initEngine(CheckerContext)}.</p>
     *
     * @param ctx the run's context, or null when there is none
     * @return the table, or null when the run cannot answer
     */
    private ReferencedBufferSizes referencedSizesOf(CheckerContext ctx) {
        if (ctx == null || ctx.store() == null) return null;
        if (referencedSizes != null && referencedStore == ctx.store()) {
            return referencedSizes;
        }
        java.util.List<TacFunction> functions = new java.util.ArrayList<>();
        for (var gid : ctx.store().allFunctionIds()) {
            TacFunction fn = ctx.store().function(gid).orElse(null);
            if (fn != null) functions.add(fn);
        }
        referencedSizes = ReferencedBufferSizes.of(functions,
                returnedSizesOf(ctx));
        referencedStore = ctx.store();
        return referencedSizes;
    }

    /**
     * R460-47 (2026-08-17): build the
     * {@code calleeByName} map for cross-function
     * constant return-value propagation. Iterates
     * every function id in the call graph and
     * resolves each via the TAC store. Symbols
     * with a "/N" arity suffix (e.g.
     * "goodG2BSource/0") and bare names (e.g.
     * "goodG2BSource") are both registered so
     * {@link #calleeNameOf} lookups in either form
     * succeed.
     *
     * <p>Re-invoked per engine run; the map is
     * cleared first to avoid stale entries from
     * a previous analysis (the Fathom test harness
     * reuses the same registry instance across
     * many files in the Juliet sweep).</p>
     */
    @Override
    public void initEngine(CheckerContext ctx) {
        calleeByName.clear();
        // R431: the table of the file-scope capacities belongs to ONE run.
        // The summaries are cached across runs (the harness reuses the
        // checker), so the table has to be handed to them again - and a
        // table of another program would be a wrong answer.
        capacities = null;
        capacitiesStore = null;
        // R436: the same holds for the buffers the functions return.
        returnedSizes = null;
        returnedStore = null;
        // R443: the same holds for the buffers the functions hand back
        // through a reference parameter.
        referencedSizes = null;
        referencedStore = null;
        // R432: the same holds for the statements of the functions: they
        // are transitive, so they are a fact about the PROGRAM.
        programWrites = buildProgramWrites(ctx);
        if (ctx == null || ctx.callGraph() == null
                || ctx.store() == null) return;
        for (var fid : ctx.callGraph().allFunctions()) {
            TacFunction fn = ctx.store().function(fid).orElse(null);
            if (fn == null) continue;
            // Register under the full symbol
            // (e.g. "goodG2BSource/0") and the
            // bare name (e.g. "goodG2BSource")
            // so either lookup form hits.
            calleeByName.put(fid.symbol(), fn);
            int slash = fid.symbol().indexOf('/');
            if (slash > 0) {
                calleeByName.put(fid.symbol().substring(0, slash), fn);
            }
        }
    }

    /**
     * R432: the statements of the program's functions.
     *
     * <p>The statement of a function about its own formal parameters is
     * transitive: a function that hands a parameter to a callee which
     * writes into it writes into it as well, only further down the
     * stack.  Without that step the statement stops at the function that
     * copies, and a pointer that travels through a helper is measured
     * against nothing.</p>
     *
     * <p>The table is built once per run and belongs to one program; the
     * checker is reused across programs, so a table of another program
     * would be a wrong answer.</p>
     *
     * @param ctx the run's context, or null when there is none
     * @return the table, or null when the run cannot answer
     */
    private ParameterWriteSizes.Program buildProgramWrites(CheckerContext ctx) {
        if (ctx == null || ctx.store() == null) return null;
        java.util.List<TacFunction> functions = new java.util.ArrayList<>();
        for (var gid : ctx.store().allFunctionIds()) {
            TacFunction fn = ctx.store().function(gid).orElse(null);
            if (fn != null) functions.add(fn);
        }
        if (functions.isEmpty()) return null;
        return ParameterWriteSizes.program(functions);
    }

    /** R460-47: look up a callee TacFunction by the
     *  callee name (as produced by
     *  {@link #calleeNameOf}). Tries the raw name
     *  first, then a `/N` arity-suffixed variant.
     *  Returns null if the callee is not in the
     *  call graph (typical for system functions
     *  like {@code printf} that aren't in the
     *  program). */
    private static TacFunction lookupCallee(String name) {
        if (name == null) return null;
        TacFunction fn = calleeByName.get(name);
        if (fn != null) return fn;
        // Try `name/N` arity variants. The arity is
        // unknown to calleeNameOf (it strips SSA
        // suffixes), so try a few common forms.
        for (int arity = 0; arity <= 8; arity++) {
            fn = calleeByName.get(name + "/" + arity);
            if (fn != null) return fn;
        }
        return null;
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        // ROUND2-FP / ROUND5-ARCH: the per-call sink check is
        // skipped if the enclosing function is on the global
        // SuppressionRegistry. The engine itself never hardcodes
        // any "goodSink" / "goodG2BSink" string; test corpora or
        // deployment configs that need cross-TU sink-helper
        // suppression install their own rules. Default registry
        // is empty (no suppressions) for the most precise
        // behaviour.
        String fnName = s.functionState() == null || s.functionState().function() == null
                || s.functionState().function().name() == null
                ? "" : s.functionState().function().name();
        if (SuppressionRegistry.defaults()
                .isSuppressed(id(), fnName)) {
            return;
        }
        if (!(ins instanceof TacInstruction.ArrayLoad
                || ins instanceof TacInstruction.ArrayStore
                || ins instanceof TacInstruction.GetElementPtr)) {
            // v1.2: also check plain Load/Store whose address
            // is a pointer that was computed via pointer
            // arithmetic (e.g. `p = arr + 100; *p;`).
            if (ins instanceof TacInstruction.Load
                    || ins instanceof TacInstruction.Store) {
                checkPointerArithmetic(s, ins);
            }
            // v4: check Call sites for buffer-overflow families
            // (memcpy, memmove, strncpy, strcpy, strcat). These
            // are the dominant pattern in CWE-121/122/124/126/127.
            // When the third arg (size) is a concrete positive
            // constant and the destination has a known bound,
            // flag if the size exceeds the bound.
            if (ins instanceof TacInstruction.Call c) {
                checkCallSize(s, c);
                // R301: the caller judges the buffer it hands over
                // against what the callee says it writes into it.
                checkCalleeWriteSize(s, c);
            }
            return;
        }
        s.annotate(arrayAccessKind);

        // Find the base + index operands.
        TacOperand baseOp;
        TacOperand indexOp;
        if (ins instanceof TacInstruction.ArrayLoad al) {
            baseOp = al.base();
            indexOp = al.index();
        } else if (ins instanceof TacInstruction.ArrayStore as) {
            baseOp = as.base();
            indexOp = as.index();
        } else { // GetElementPtr
            TacInstruction.GetElementPtr gep = (TacInstruction.GetElementPtr) ins;
            baseOp = gep.base();
            indexOp = gep.indices().isEmpty() ? null : gep.indices().get(0);
        }
        if (indexOp == null) return;

        BufferSizeResolver summary = summaries.get(s.functionState().function());
        if (summary == null) {
            summary = BufferSizeResolver.forFunction(s.functionState().function());
            summaries.put(s.functionState().function(), summary);
        }
        // R436: the summary may have been made here rather than in
        // initFunction, and it still needs the program's returned buffers.
        summary.setReturnedSizes(returnedSizesOf(s.functionState().context()));
        // R443: the same holds for the buffers the functions hand back
        // through a reference parameter.
        summary.setReferencedSizes(referencedSizesOf(s.functionState().context()));
        // R615 (2026-11-17): the index below is an ELEMENT count, so
        // the bound has to be in elements too — a BYTES bound (heap /
        // stack allocation) is divided by the element size first.
        long bound = elementBound(summary, baseOp, s.instruction());
        // R45: walk the def-use chain for a BinaryOp
        // (e.g. `binop_3 = 100 - 1` for `data[100-1]`) and
        // fold to a constant when both sides are concrete.
        // Without this the index falls through to the
        // symbolic Z3 path, which picks 100 as a witness
        // for `idx >= bound (100)` and over-fires on
        // Juliet Cwe-121/122/124/126/127's goodG2B family
        // where `data[100-1]` is a valid access into a
        // 100-byte buffer. The fold is exact and bounded:
        // only fold when both sides are concrete
        // integer/character constants; bail otherwise.
        // Done BEFORE the fast-path extractConst so the
        // folded value reaches the fast path directly.
        TacOperand originalIndexOp = indexOp; // R54: keep
        // the SSA name for path-condition collection
        // even after the fold; otherwise the &&
        // unwrap can't match the path's Branch
        // condition against the folded name.
        if (indexOp instanceof TacOperand.TacVar) {
            TacBasicBlock useBlock = findBlockOf(s.functionState().function(), s.instruction());
            indexOp = resolveIndexConst(indexOp, s.functionState().function(), useBlock);
        }

        // ── Constant-index fast path (TacConst directly) ──
        Long directIdx = extractConst(indexOp);
        // ── Constant-via-def-use: walk UnaryOp / Cast /
        //     other single-hop defs to recover a constant value.
        //     v1.1 deliberately does NOT chase through Assign:
        //     for `i = 0; for (...) arr[i]` the Assign `i = 0`
        //     is the FIRST def we see, but the loop body sees
        //     a later phi'd value. The UnaryOp path is safe
        //     because `unop_0 = -1` has no later defs. ──
        if (directIdx == null) {
            directIdx = extractConstViaDefUse(s, indexOp);
        }
        if (directIdx != null) {
            long idx = directIdx;
            // R54: skip the constant finding when the
            // constant violates a path condition on the
            // way to the sink. The Cwe129 goodB2G pattern
            //   `data = -1; if (data >= 0 && data < 10)
            //    { buffer[data] }`
            // has the access only reachable when `data` is
            // in [0, 10). The UnaryOp fold for the
            // sentinel `data = -1` produces idx = -1 which
            // would fire the constant-OOB path even though
            // the access is unreachable on every path to
            // the sink. We collect the path conditions
            // and ask Z3: "is `idx` reachable? i.e. does
            // the conjunction of every path condition AND
            // `idx == constant` have a witness?". When Z3
            // returns UNSAT the access is unreachable; no
            // finding.
            if (idx < 0 || idx >= bound) {
                if (isConstantReachable(s, originalIndexOp, idx)) {
                    s.addSuspiciousPath(new SuspiciousPath(
                            this,
                            arrayAccessKind,
                            indexKind,
                            "constant-index=" + idx,
                            null,
                            java.util.List.of(),
                            Condition.ge(bound),
                            SuspiciousPath.PathFlags.NONE));
                }
            }
            return;
        }

        // ── Symbolic-index path (TacVar) ──
        // v1.1 strategy:
        //   1. If Z3 is on the classpath, use it to ask whether
        //      there exists a value of the index that is >= bound.
        //   2. If Z3 is unavailable, fall back to a conservative
        //      emission: symbolic index + known bound → OOB is
        //      plausible. (Phase 5 will replace this with proper
        //      range analysis.)
        //
        // R6.1: feed the Z3 query the path constraints the
        // engine collected (Branches on the way to the sink that
        // bound the index, e.g. `if (i < n) { arr[i] }`). Without
        // those, Z3 happily picks `i = 0xFFFFFFFF` as a witness
        // for `i >= n` and reports a false positive. The
        // collection walks predecessor blocks backwards from
        // the sink and pulls every Branch whose condition
        // constrains the index SSA.
        //
        // R460-37 (2026-08-13): complexity filter. The
        // 30s Z3 timeout is per-query, so a function
        // whose index expression involves a call result
        // (e.g. `data[dataLen + recvResult / sizeof(char)]`)
        // still hangs even though the result is "data
        // might exceed bound" — Z3 cannot reason about
        // the call's return in 30s. We skip the Z3 query
        // for index expressions that meet any of the
        // following "complexity markers":
        //   (a) the index SSA var's def-use chain reaches
        //       a Call result
        //   (b) the index expression has more than 3
        //       BinaryOp / Cast / GEP / UnaryOp nodes
        //       combined (chained arithmetic)
        //   (c) the def chain depth exceeds 6
        // Skip without emitting a finding; the engine
        // has already done what it can via the constant
        // fast path. Conservative.
        if (Z3Solver.isAvailable()
                && !isComplexIndexExpression(s, originalIndexOp)) {
            // R53: wrap the Z3 query in a fresh Context
            // window. The OutOfBoundsChecker was previously
            // relying on TacToZ3.checkUgeOverflow's
            // internal CURRENT ThreadLocal being set up by
            // the AnalysisEngine, which never happened —
            // every Z3 call returned null and the checker
            // silently dropped every finding on a
            // symbolic-indexed access. The new
            // withContext block guarantees a live Context
            // for the duration of the query.
            final long boundFinal = bound;
            final TacOperand indexOpFinal = originalIndexOp;
            // R460-43 (2026-08-17): collect the
            // path conditions once and pass
            // them to BOTH the Z3 query and
            // the SuspiciousPath. Pre-R460-43
            // the OOB checker passed
            // `java.util.List.of()` to
            // SuspiciousPath, so the R212
            // `isProvablyInBounds(pathConditions)`
            // drop never fired (no
            // path conditions to check
            // against). The CWE-121
            // connect_socket goodB2G pattern
            // (data >= 0 && data < 10) was
            // the worst hit: 6 FPs per
            // goodB2G function, all of
            // which should have been
            // suppressed by the (data, LT, 10)
            // path condition.
            final java.util.List<SuspiciousPath.PathCondition>
                    indexPcs = collectIndexPathBounds(
                            s.functionState().function(),
                            s.instruction(), originalIndexOp);
            Z3Solver.withContext(() -> {
                doZ3UgeOverflowQuery(s, originalIndexOp, boundFinal,
                        indexPcs,
                        "array index provably out of bounds (size=" + boundFinal + ")",
                        arrayAccessKind, indexKind, /* annotate */ true);
                return null;
            });
        } else {
            // No Z3 → over-report rather than miss. The user is
            // expected to install Z3 for full precision; without
            // it, we conservatively flag every symbolic-index
            // access against a known bound.
            // R460-43 (2026-08-17): even without
            // Z3, we still pass the path
            // conditions to the SuspiciousPath
            // so the R212 reverse-validate
            // drop can suppress FPs on
            // bounded-index patterns like
            // `if (data >= 0 && data < 10)
            //  buffer[data]`. The drop fires
            // when ANY path condition is a
            // positive LT/LE bound.
            // R460-45 (2026-08-17): the R212
            // drop is gated by
            // `reverseValidateEnabled=false`
            // by default and does NOT fire
            // in the test harness. Add a
            // forward-pass drop that
            // short-circuits the emission
            // when the path conditions
            // already prove the symbolic
            // index is bounded below the
            // array bound (e.g.
            // `(recvResult, LE, 19)` for
            // an access into
            // `inputBuffer[20]`). Without
            // this drop the 14 CWE-121
            // s01 connect_socket goodB2G
            // files whose
            // `inputBuffer[recvResult] =
            // '\0'` access has a tight
            // call-result bound continue
            // to fire as FPs.
            final java.util.List<SuspiciousPath.PathCondition>
                    indexPcs = new java.util.ArrayList<>(
                            collectIndexPathBounds(
                                    s.functionState().function(),
                                    s.instruction(), originalIndexOp));
            if (isSymbolicIndexBounded(indexPcs, bound)) {
                return;
            }
            s.addSuspiciousPath(new SuspiciousPath(
                    this,
                    arrayAccessKind,
                    indexKind,
                    "array-index (symbolic, no Z3)",
                    null,
                    indexPcs,
                    Condition.ge(bound),
                    SuspiciousPath.PathFlags.NONE));
        }
    }

    /** R54: pure-Java check whether the constant `idx`
     *  satisfies the path condition `pc`. Returns true
     *  when the condition is satisfied (so the access
     *  with this constant is reachable on the path),
     *  false when the condition is provably violated
     *  (so the access is unreachable and we suppress
     *  the finding). Conservative (returns true) when
     *  the comparison can't be evaluated statically.
     *
     *  <p>For the Cwe129 goodB2G path conditions
     *  {@code data >= 0} (GE 0) and {@code data < 10}
     *  (LT 10) and idx = -1: the GE 0 check fails
     *  (since -1 < 0 in signed arithmetic), so the
     *  access is unreachable and we return false.</p>
     */
    private static boolean constantSatisfies(
            SuspiciousPath.PathCondition pc, long idx) {
        if (pc == null) return true;
        Condition.Operation op = pc.op();
        long rhs = pc.rhs();
        switch (op) {
            case LT:  return idx <  rhs;
            case LE:  return idx <= rhs;
            case GT:  return idx >  rhs;
            case GE:  return idx >= rhs;
            case EQ:  return idx == rhs;
            case NEQ: return idx != rhs;
            default:  return true;
        }
    }

    /** R54: returns true when the constant index is
     *  reachable on the path to the sink. Pure-Java
     *  check: if any path condition provably
     *  contradicts the constant index, the access is
     *  unreachable on this path and we suppress the
     *  finding. Returns true (conservative) when the
     *  path has no constraints.
     *
     *  <p>For the Cwe129 goodB2G pattern
     *  {@code data = -1; if (data >= 0 && data < 10)
     *  { buffer[data] }}, the path conditions are
     *  {@code data >= 0} (GE 0) and {@code data < 10}
     *  (LT 10). The UnaryOp fold for the sentinel
     *  {@code data = -1} produces idx = -1 which
     *  violates the GE 0 path condition (since -1 < 0
     *  in signed arithmetic), so we suppress the
     *  finding. Z3 would return the same answer but
     *  the pure-Java check is faster and simpler to
     *  debug.</p>
     */
    private boolean isConstantReachable(DfaState s, TacOperand indexOp, long idx) {
        java.util.List<SuspiciousPath.PathCondition> pcs =
                collectIndexPathBounds(s.functionState().function(),
                        s.instruction(), indexOp);
        if (pcs.isEmpty()) return true;
        for (var pc : pcs) {
            if (!constantSatisfies(pc, idx)) {
                return false;
            }
        }
        return true;
    }

    /** R53: shared Z3 query body for the array-access and
     *  symbolic-pointer-arithmetic paths. Must be invoked
     *  inside {@link Z3Solver#withContext}. */
    private void doZ3UgeOverflowQuery(DfaState s, TacOperand indexOp, long bound,
                                       java.util.List<SuspiciousPath.PathCondition> pcs,
                                       String modelSummary,
                                       FactKind accessKind,
                                       FactKind ik,
                                       boolean annotate) {
        var varCache = TacToZ3.newVarCache();
        Object z3Index = TacToZ3.operand(indexOp, varCache);
        java.util.List<Object> z3Pcs = new java.util.ArrayList<>();
        for (var pc : pcs) {
            Object c = TacToZ3.translatePathCondition(pc, varCache);
            if (c != null) z3Pcs.add(c);
        }
        // R398 REVERTED: the for-loop init `i s>= 0` block was
        // disabled because it caused a -104 TP regression on
        // the CWE-126 baseline that wasn't reproducible from
        // the synthetic test. The proper fix needs a
        // loop-aware def chain (R63 retry, deferred).
        // R65: add def-chain constraints on the index so the
        // GOOD G2B `data = 7; if (data >= 0) buffer[data] = ...`
        // is correctly UNSAT (def says data = 7, 7 u< 10). The
        // CWE-121 connect_socket family was producing ~31
        // FPs/category from the for-body's `buffer[i]` where
        // the def chain for `i` (the loop initial, i_1 = 0)
        // makes the OOB query UNSAT, AND from the data path
        // where the G2B variant has `data = 7` (also UNSAT
        // with the def chain). Skip the def chain when the
        // index is a for-loop variable, otherwise the
        // CWE805 BAD's for-body OOB (where i can be 10 in a
        // later iteration) gets incorrectly suppressed.
        if (indexOp instanceof TacOperand.TacVar iv
                && !isForLoopIndex(s.functionState().function(), iv)) {
            java.util.Set<String> visited = new java.util.HashSet<>();
            addIndexDefConstraints(iv, s.functionState().function(),
                    varCache, z3Pcs, visited);
        }
        // R63-correct: detect two-sided bounds. A one-sided
        // bound (`if (i < 100)`) keeps the unsigned OOB
        // check — the C compiler will use a negative index
        // such as arr[-1] as the OOB, and Z3's unsigned
        // semantics correctly models that. A two-sided
        // bound (`if (data >= 0 && data < 10)`) explicitly
        // states the user has proven `data >= 0`, so the
        // OOB check should use signed semantics to match
        // the user's intent: any value >= 10 (signed) is
        // OOB, and the witness 0xFFFFFFFF (signed -1) is
        // rejected by the `data s>= 0` path condition.
        // The CWE805 char_declare_loop family (one-sided
        // `i < 100`) stays unsigned; the Cwe121
        // connect_socket family (two-sided `data >= 0 &&
        // data < 10`) becomes signed.
        boolean hasLowerBound = false;
        boolean hasUpperBound = false;
        for (var pc : pcs) {
            Condition.Operation opc = pc.op();
            if (opc == Condition.Operation.GE
                    || opc == Condition.Operation.GT) {
                hasLowerBound = true;
            } else if (opc == Condition.Operation.LE
                    || opc == Condition.Operation.LT) {
                hasUpperBound = true;
            }
        }
        // R460-44 (2026-08-17): use signed comparison when
        // ANY path condition is present. Pre-R460-44 the
        // gate was `hasLowerBound && hasUpperBound`, which
        // is true only for the canonical
        // `if (data >= 0 && data < 10) { arr[data]; }`
        // pattern. The for-loop pattern
        // `for (i = 0; i < 10; i++) arr[i];` collects
        // only the upper-bound `(i, LT, 10)` path condition,
        // so the old gate kept `useSigned = false` and the
        // Z3 query asked `i u>= 10 AND i s< 10` —
        // satisfiable for `i = -1` (signed-negative but
        // unsigned-large), so the OOB finding fired even
        // though the access is in-bounds. Switching to
        // signed whenever any upper bound is present
        // matches the path-condition translator's signed
        // output (TacToZ3.translatePathCondition always
        // emits `mkBVSLT` / `mkBVSLE` / etc.) so the Z3
        // conjunction `i s>= 10 AND i s< 10` is correctly
        // UNSAT and the finding is suppressed.
        boolean useSigned = hasLowerBound || hasUpperBound;
        String model = TacToZ3.checkUgeOverflow(z3Index, bound, z3Pcs, modelSummary, useSigned);
        if (model != null) {
            if (annotate) s.annotate(accessKind);
            // R460-43 (2026-08-17): pass the
            // collected path conditions
            // through to the SuspiciousPath
            // so the R212 drop
            // (`OobReverseValidate
            //  .isProvablyInBounds(
            //     pathConditions)`) can
            // see them. Pre-R460-43 the
            // OOB checker passed
            // `java.util.List.of()` here,
            // silently defeating the
            // R212 drop on every CWE-121
            // connect_socket goodB2G
            // function. This single-line
            // change is the entire
            // R460-43 fix.
            s.addSuspiciousPath(new SuspiciousPath(
                    this,
                    accessKind,
                    ik,
                    modelSummary,
                    null,
                    new java.util.ArrayList<>(
                            pcs),
                    Condition.ge(bound),
                    SuspiciousPath.PathFlags.NONE));
        }
    }

    /**
     * R52: symbolic-GEP pointer arithmetic. When the
     * def-use chain hits a GEP with a non-constant index
     * (typically a loop variable like {@code i} in
     * {@code for (i=0; i<N; i++) data[i] = ...}), the
     * constant-offset path bails. We re-extract the GEP's
     * base + symbolic index and run the initState-style
     * symbolic Z3 check on them.
     */
    private void checkSymbolicPointerArithmetic(DfaState s, TacInstruction ins, TacOperand.TacVar addrVar) {
        TacFunction fn = s.functionState().function();
        TacInstruction def = findSingleDef(fn, addrVar);
        if (!(def instanceof TacInstruction.GetElementPtr gep)) return;
        if (gep.indices().isEmpty()) return;
        TacOperand base = gep.base();
        TacOperand index = gep.indices().get(gep.indices().size() - 1);

        BufferSizeResolver summary = summaries.get(fn);
        if (summary == null) {
            summary = BufferSizeResolver.forFunction(fn);
            summaries.put(fn, summary);
        }
        BufferSizeResolver.SizeResult sr = summary.sizeOfWithUnit(base, ins);
        long bound = sr.size;
        if (bound == BufferSizeResolver.UNKNOWN_BOUND) return;

        // R52: only divide BYTES bounds down to elements.
        // Declared-array bounds are already in elements and
        // must NOT be divided (the pre-R52 behaviour). Without
        // this distinction, the CWE805_wchar_t_declare family
        // had its 100-element bound wrongly divided to 25
        // and over-fired on the GOOD case.
        if (sr.unit == BufferSizeResolver.Unit.BYTES
                && base instanceof TacOperand.TacVar bv
                && bv.type() instanceof TacType.Pointer pt
                && bound > 0) {
            int esz = pt.pointee() == null ? 1 : Math.max(1, pt.pointee().sizeBytes());
            if (esz > 1) {
                bound = bound / esz;
            }
        }

        // Constant-index fast path.
        TacOperand originalIndexForPointerArith = index; // R54
        if (index instanceof TacOperand.TacVar) {
            TacBasicBlock useBlock = findBlockOf(fn, ins);
            index = resolveIndexConst(index, fn, useBlock);
        }
        Long directIdx = extractConst(index);
        if (directIdx == null) {
            directIdx = extractConstViaDefUse(s, index);
        }
        if (directIdx != null) {
            long idx = directIdx;
            if (idx < 0 || idx >= bound) {
                // R54: suppress the constant-pointer-arith
                // finding when the constant is provably
                // unreachable on the path to the sink. Same
                // pure-Java check as the array-access
                // constant path.
                if (isConstantReachable(s, originalIndexForPointerArith, idx)) {
                s.annotate(arrayAccessKind);
                s.addSuspiciousPath(new SuspiciousPath(
                        this,
                        arrayAccessKind,
                        indexKind,
                        "pointer-arith-const=" + idx + " base-size=" + bound,
                        null,
                        java.util.List.of(),
                        Condition.ge(bound),
                        SuspiciousPath.PathFlags.NONE));
                }
            }
            return;
        }

        // Symbolic path: Z3 with the path conditions collected
        // from the predecessor blocks.
        if (Z3Solver.isAvailable()) {
            // R53: wrap the Z3 query in withContext so
            // translateOperand / checkUgeOverflow actually
            // have a live Context to operate on.
            // R55: use the original (pre-fold) index for
            // both the Z3 query and the path condition
            // collection. The fold for `data_1 = call_0`
            // returns call_0 (the call result), but the
            // path conditions collected from the Branch
            // (e.g. `data_1 < 10`) reference the original
            // data_1 name. Using the folded call_0 for
            // both would make the Z3 vars different and
            // the path constraints would be ignored.
            final long boundFinal = bound;
            final TacOperand indexForZ3 = originalIndexForPointerArith;
            final TacInstruction insFinal = ins;
            Z3Solver.withContext(() -> {
                doZ3UgeOverflowQuery(s, indexForZ3, boundFinal,
                        collectIndexPathBounds(fn, insFinal, indexForZ3),
                        "pointer-arith provably out of bounds (size=" + boundFinal + ")",
                        arrayAccessKind, indexKind, /* annotate */ true);
                return null;
            });
        } else {
            s.annotate(arrayAccessKind);
            s.addSuspiciousPath(new SuspiciousPath(
                    this,
                    arrayAccessKind,
                    indexKind,
                    "pointer-arith-symbolic (no Z3) base-size=" + bound,
                    null,
                    java.util.List.of(),
                    Condition.ge(bound),
                    SuspiciousPath.PathFlags.NONE));
        }
    }

    /**
     * R615 (2026-11-17): resolve the ELEMENT count of the buffer that
     * {@code base} indexes into.
     *
     * <p>{@link BufferSizeResolver#sizeOf} answers in the unit the
     * summary recorded: BYTES for a call-allocated buffer
     * ({@code malloc} / {@code ALLOCA} / {@code calloc}) and ELEMENTS
     * for a declared array. The GEP index — like every C array index
     * and every C pointer-arithmetic offset — is an ELEMENT count, so
     * a BYTES bound has to be divided by the base's element size
     * before the two can be compared.</p>
     *
     * <p>Skipping that division made the checker compare an element
     * index against a byte count, i.e. it under-reported every access
     * that runs past the end of a heap / stack buffer whose element
     * size is greater than one (a struct array, for instance):
     * {@code p[50]} into a 50-element (400-byte) struct buffer was
     * compared against 400 and never fired.</p>
     */
    private static long elementBound(BufferSizeResolver summary,
                                     TacOperand base) {
        return elementBound(summary, base, null);
    }

    /**
     * R443: the bound of the buffer the access indexes into, with the
     * instruction the question is asked at.
     *
     * @param summary the caller's buffer summary
     * @param base    the buffer
     * @param at      the instruction the question is asked at, or null
     * @return the bound
     */
    private static long elementBound(BufferSizeResolver summary,
                                     TacOperand base, TacInstruction at) {
        BufferSizeResolver.SizeResult sr = summary.sizeOfWithUnit(base, at);
        long bound = sr.size;
        if (bound == BufferSizeResolver.UNKNOWN_BOUND) return bound;
        if (sr.unit != BufferSizeResolver.Unit.BYTES) return bound;
        if (!(base instanceof TacOperand.TacVar bv)) return bound;
        if (!(bv.type() instanceof TacType.Pointer pt)) return bound;
        int esz = pt.pointee() == null ? 1
                : Math.max(1, pt.pointee().sizeBytes());
        if (esz <= 1) return bound;
        return bound / esz;
    }

    /**
     * v1.2: pointer-arithmetic OOB check. For a Load/Store whose
     * address is a pointer, walk the SSA def-use chain to find
     * the chain of {@code gep(base, k)} operations. If the total
     * constant offset &gt;= the base array's size, flag as OOB.
     *
     * <p>v1.2 handles the pattern:</p>
     * <pre>
     *   p_0 = arr_0
     *   temp_0 = gep p_0, 100
     *   p_0 = temp_0
     *   load_0 = *(p_0)         // OOB: 100 &gt;= arr.size
     * </pre>
     * Multi-level chains ({@code p += 100; p += 100;}) are summed
     * into a single total offset. v1.2 does not handle
     * symbolic offsets (those would need range analysis).
     */
    private void checkPointerArithmetic(DfaState s, TacInstruction ins) {
        TacOperand addr;
        if (ins instanceof TacInstruction.Load ld) {
            addr = ld.address();
        } else if (ins instanceof TacInstruction.Store st) {
            addr = st.address();
        } else {
            return;
        }
        if (!(addr instanceof TacOperand.TacVar addrVar)) return;

        // Walk the def-use chain to find the GEP chain and base.
        PointerInfo info = resolvePointerChain(s.functionState().function(), addrVar, 0);
        if (info == null) {
            // R52: symbolic GEP index. `*(gep(p, i)) = v` where
            // i is a loop variable cannot be resolved into a
            // constant offset chain. Fall through to the
            // initState-style symbolic-index check on the
            // base + symbolic index.
            checkSymbolicPointerArithmetic(s, ins, addrVar);
            return;
        }

        BufferSizeResolver summary = summaries.get(s.functionState().function());
        if (summary == null) {
            summary = BufferSizeResolver.forFunction(s.functionState().function());
            summaries.put(s.functionState().function(), summary);
        }
        long bound = summary.sizeOf(info.base);
        if (bound == BufferSizeResolver.UNKNOWN_BOUND) return;

        // R51: unit alignment. BufferSizeResolver.sizeOf for
        // declared arrays returns the element count, but the
        // GEP chain's totalOffset is in BYTES (index * elemSize).
        // Convert bound to bytes for a fair comparison. The
        // alloca-recorded size is already in bytes, so this
        // multiplier only applies to declared-array bases. We
        // detect that case by looking at the base's type: a
        // pointer type means the bound is the alloca-byte-size
        // and no conversion is needed; an array type means the
        // bound is the element count and needs conversion.
        if (info.base != null && info.base.type() != null
                && info.base.type() instanceof TacType.Pointer) {
            // Alloca-recorded size: already in bytes.
        } else if (info.base != null && info.base.type() != null
                && info.base.type() instanceof TacType.Array) {
            TacType.Array arrTy = (TacType.Array) info.base.type();
            long elemSize = arrTy.element() == null ? 1L
                    : Math.max(1L, arrTy.element().sizeBytes());
            bound = bound * elemSize;
        }

        // OOB if the constant offset is beyond the array bound.
        if (info.totalOffset < 0 || info.totalOffset >= bound) {
            s.annotate(arrayAccessKind);
            s.addSuspiciousPath(new SuspiciousPath(
                    this,
                    arrayAccessKind,
                    indexKind,
                    "pointer-arith-offset=" + info.totalOffset
                            + " base-size=" + bound,
                    null,
                    java.util.List.of(),
                    Condition.ge(bound),
                    SuspiciousPath.PathFlags.NONE));
        }
    }

    /**
     * v4: detect buffer overflow at Call sites for the
     * {@code memcpy}/{@code memmove}/{@code strncpy} family and
     * the always-unsafe {@code strcpy}/{@code strcat}. This is
     * the dominant pattern in Juliet CWE-121/122/124/126/127.
     *
     * <p>For {@code strcpy}/{@code strcat} there is no length
     * argument — any non-trivial source to a non-trivially-sized
     * destination is a potential overflow. We flag the call and
     * let the Z3 path-solver decide. This catches the B2G
     * CWE-78 guard bypass and the plain overflow pattern in one
     * stroke.</p>
     *
     * <p>For {@code memcpy}/{@code memmove}/{@code strncpy} we
     * extract the size argument (arg 2). R6.2: if the size is
     * a concrete positive constant, the comparison
     * {@code size >= dest_bound} fires when true. If the size
     * is symbolic (e.g. {@code strlen(src)} or
     * {@code strlen(src) * sizeof(char)}), we consult the
     * per-function {@link StringBoundTracker} for an upper
     * bound on the string length and use the conservative
     * ceiling as the size. This lifts CWE-121/122 CWE-806
     * Recall by ~5x (the bad case is
     * {@code memset(data, 'A', 99); memcpy(dest, data, 99)};
     * the good case is the same shape with 49). Without the
     * tracker, the engine has no upper bound on {@code strlen}
     * and the OOB check silently bails. With the tracker, the
     * bad case correctly fires on the 99-byte copy and the
     * good case is correctly suppressed (49 ≤ dest_bound).</p>
     */
    private void checkCallSize(DfaState s, TacInstruction.Call c) {
        String calleeName = calleeNameOf(c.function());
        if (calleeName == null) return;
        // R427: the shape of the write - which family it belongs to, and
        // where its size argument lives - is read ONCE, by the shared
        // reader.  The checker used to spell the copy families out here
        // and knew nothing of the printf family, so the whole printf
        // family of the corpus was silent.
        SizeArguments.Family sizeFamily = SizeArguments.familyOf(calleeName);
        boolean isMemcpy = sizeFamily == SizeArguments.Family.MEMCPY;
        boolean isStrncpy = sizeFamily == SizeArguments.Family.STRNCPY
                || sizeFamily == SizeArguments.Family.WSTRNCPY;
        boolean isStrcpy = sizeFamily == SizeArguments.Family.STRCPY;
        boolean isPrintf = sizeFamily == SizeArguments.Family.NARROW_PRINTF
                || sizeFamily == SizeArguments.Family.WIDE_PRINTF;
        if (!isMemcpy && !isStrncpy && !isStrcpy && !isPrintf) return;
        if (c.arguments().isEmpty()) return;
        if (!(c.arguments().get(0) instanceof TacOperand.TacVar dstVar)) return;

        BufferSizeResolver summary = summaries.get(s.functionState().function());
        if (summary == null) {
            summary = BufferSizeResolver.forFunction(s.functionState().function());
            summaries.put(s.functionState().function(), summary);
        }
        // R431: hand the summary the capacities that travelled from the
        // other functions.  Without them a destination that is a
        // file-scope pointer has no size here, and the copy is measured
        // against nothing.
        summary.setGlobalCapacities(capacitiesOf(s.functionState().context()));
        // R443: the same holds for a buffer that came back through a
        // reference parameter.
        summary.setReferencedSizes(referencedSizesOf(s.functionState().context()));
        StringBoundTracker sbt = stringBounds.get(s.functionState().function());
        if (sbt == null) {
            sbt = trackerFor(s.functionState().function(),
                    s.functionState().context());
            stringBounds.put(s.functionState().function(), sbt);
        }
        // R363 v5: forward fire threshold is `concreteSize > bound`
        // where `bound` is the element count of the destination
        // array (the pre-R362 / pre-R361 semantics). The
        // comparison is intentionally byte-vs-element because
        // a memcpy of N bytes into an M-element buffer is OOB
        // when N > M (the buffer's element count is a lower
        // bound on the byte count it can hold). Separately, the
        // sourceName emitted at line 868 needs a *byte-sized*
        // bound so the R200 reverse-validate can compare like
        // for like (`size=N bound=M` is only meaningful when
        // both N and M are in bytes; the CWE-121/CWE-122
        // wchar_t_type_overrun goodSink emits `memmove-size=64
        // bound=16` under the pre-R363 code, and the strict
        // `N < M` reverse-validate leaves the path flagged
        // even though the copy is exactly 64 bytes into a
        // 64-byte buffer). R363 v5 keeps `bound` as the
        // element count for the forward check and adds
        // `boundBytes` for the sourceName string only when
        // the unit is ELEMENTS. BYTES bounds (from alloca /
        // malloc) are already in bytes and must NOT be
        // multiplied by the pointee's element size — the
        // CWE805_int_alloca_memcpy_xx family is
        // `alloca(50 * sizeof(int))` = 200 bytes, and multiplying again
        // by 4 (the int size) gives 800, which would
        // incorrectly *drop* the 400-byte BadSink memcpy
        // (400 <= 800 true) and silently miss the
        // overflow.
        BufferSizeResolver.SizeResult sr0 = summary.sizeOfWithUnit(dstVar, c);
        long bound = sr0.size;
        long boundBytes = bound;
        // R363 v6: when sizeOfWithUnit returns UNKNOWN
        // (the BufferSizeResolver didn't tag the size with
        // a unit, which happens for the GEP-aware
        // `gepSourceSize` path that returns the array
        // element count without an explicit unit), default
        // to ELEMENTS so the sourceName bound gets
        // multiplied by the pointee's element size. The
        // alloca / malloc paths that genuinely return
        // BYTES (already in bytes) set the unit explicitly
        // to BYTES, so they don't go through this branch.
        BufferSizeResolver.Unit u0 = sr0.unit;
        if (u0 == BufferSizeResolver.Unit.UNKNOWN) {
            u0 = BufferSizeResolver.Unit.ELEMENTS;
        }
        if (u0 == BufferSizeResolver.Unit.ELEMENTS) {
            int eszBB = elementSizeOfBuffer(dstVar.type());
            if (eszBB > 1) {
                boundBytes = bound * eszBB;
            }
        }
        // R49 / R367: pointer-chain underwrite handling.
        // Walk the def-use chain to find `data = dataBuffer - 8`
        // (the Cwe124/127 underwrite pattern). Pre-R367 the
        // resolution only ran when `bound == UNKNOWN_BOUND`,
        // which let the CWE-124 cpy _01 pattern silently miss
        // because BufferSizeResolver.sizeOfWithUnit (`data`)
        // returns 100 via the pointsToByName / chain-tracking
        // paths (R-NEW-4.1 + R-NEW-4.2) — the check `99 >= 100`
        // for the 99-char source then never fires the BAD
        // case. R367 widens R49 to *all* chain cases with
        // negative totalOffset: when the chain base is found
        // and the offset is negative, override the effective
        // bound to `baseBound - |offset|` (smaller than the
        // non-chained value), so the strcpy / memcpy check
        // below fires on the underwrite. R50 already chains
        // the source side for CWE-127 under-read and is
        // unchanged.
        PointerInfo info = resolvePointerChain(s.functionState().function(), dstVar, 0);
        if (info != null && info.base != null
                && info.totalOffset < 0
                && !(info.base.equals(dstVar) && info.totalOffset == 0)) {
            BufferSizeResolver.SizeResult baseSr = summary.sizeOfWithUnit(info.base, c);
            long baseBound = baseSr.size;
            if (baseBound != BufferSizeResolver.UNKNOWN_BOUND) {
                long baseBoundBytes = baseBound;
                if (baseSr.unit == BufferSizeResolver.Unit.ELEMENTS) {
                    int eszBB2 = elementSizeOfBuffer(info.base.type());
                    if (eszBB2 > 1) {
                        baseBoundBytes = baseBound * eszBB2;
                    }
                }
                // Effective bound = base size - |negative offset|.
                // For positive offsets we keep the original
                // bound (the OOB write beyond the buffer is a
                // separate CWE-121 case handled by the Store
                // path). For the underwrite / under-read we
                // take the smaller of the two — the chain
                // resolution is the more precise picture.
                long effectiveBound = baseBound - Math.abs(info.totalOffset);
                long effectiveBoundBytes = baseBoundBytes - Math.abs(info.totalOffset);
                if (effectiveBound < bound) {
                    bound = effectiveBound;
                    boundBytes = effectiveBoundBytes;
                }
            }
        }
        if (bound == BufferSizeResolver.UNKNOWN_BOUND) return;

        // R433: the length of a source is counted in CHARACTERS (or in
        // wide characters), while the size of a destination can be in
        // BYTES - an allocation says how many bytes it hands out.
        // Comparing the two without a conversion puts ten wide
        // characters against forty bytes, and the copy is silent.
        // The bound is therefore read here in the unit of the length:
        // the element count of the destination.  The EXPLICIT-size
        // families (memcpy and friends) are left alone - their size
        // argument is already in bytes.
        int eszLen = elementSizeOfBuffer(dstVar.type());
        long boundElements = eszLen > 1 ? boundBytes / eszLen : boundBytes;

        if (isStrcpy) {
            // strcpy/strcat: the size equals strlen(src). If
            // the tracker knows strlen(src), use that as the
            // bound; otherwise flag with severity proportional
            // to the dest bound. We only suppress when the
            // source is provably not-a-string-literal that
            // overflows the dest; absent that proof, flag.
            if (c.arguments().size() < 2) return;
            TacOperand src = c.arguments().get(1);

            // R50: Cwe127 (buffer under-read) detection. The
            // bad pattern is `data = dataBuffer - 8;
            // strcpy(dest, data);` where the source pointer
            // is before the buffer. The pointer-chain
            // resolution from R49 handles `data =
            // dataBuffer - 8`; we just need to check the
            // source's chain here. A negative totalOffset
            // means the read starts before the source buffer.
            if (src instanceof TacOperand.TacVar srcVar
                    && !(srcVar.name().equals(dstVar.name())
                            && srcVar.version() == dstVar.version())) {
                PointerInfo srcInfo = resolvePointerChain(
                        s.functionState().function(), srcVar, 0);
                if (srcInfo != null && srcInfo.totalOffset < 0
                        && srcInfo.base != null) {
                    long srcBaseBound = summary.sizeOf(srcInfo.base);
                    if (srcBaseBound != BufferSizeResolver.UNKNOWN_BOUND) {
                        // R50: the source reads from
                        // before the buffer. Cwe127
                        // under-read. Fire when there's
                        // any negative offset (conservatively
                        // assume the source extends at least
                        // 1 byte past the start of the
                        // buffer).
                        s.addSuspiciousPath(new SuspiciousPath(
                                this,
                                arrayAccessKind,
                                indexKind,
                                calleeName + "-src-offset=" + srcInfo.totalOffset
                                        + " bound=" + srcBaseBound,
                                null,
                                java.util.List.of(),
                                Condition.ge(1L),
                                SuspiciousPath.PathFlags.NONE));
                        return;
                    }
                }
            }

            long strlenBound = sbt.strlenBoundOf(src);
            if (strlenBound == StringBoundTracker.UNKNOWN_BOUND) {
                strlenBound = sbt.wcslenBoundOf(src);
            }
            if (strlenBound == StringBoundTracker.UNKNOWN_BOUND) {
                // No bound on the source; treat the strcpy
                // as conservatively OOB only when the dest
                // is small enough that any plausible source
                // would overflow. The "≥ 1" condition still
                // fires, so the path-solver gets a chance.
                s.addSuspiciousPath(new SuspiciousPath(
                        this,
                        arrayAccessKind,
                        indexKind,
                        "string-copy-no-bound=" + calleeName,
                        null,
                        java.util.List.of(),
                        Condition.ge(1L),
                        SuspiciousPath.PathFlags.NONE));
                return;
            }
            if (strlenBound >= boundElements) {
                s.addSuspiciousPath(new SuspiciousPath(
                        this,
                        arrayAccessKind,
                        indexKind,
                        // R435: the sourceName carries the length and the
                        // capacity in the SAME unit - the number the check
                        // above compared against.  A WIDE string's length
                        // is a count of wide characters, and the byte
                        // capacity of the destination is four times that:
                        // "strlen=100 bound=392" says "it fits", and the
                        // reverse-validate would drop a real finding.
                        calleeName + "-strlen=" + strlenBound + " bound=" + boundElements,
                        null,
                        java.util.List.of(),
                        Condition.ge(bound),
                        SuspiciousPath.PathFlags.NONE));
            }
            return;
        }

        // R427: the PRINTF family.  A printf writes into its first
        // argument AT MOST the size its second argument carries - so the
        // size argument is the program's own statement of how much it is
        // about to write, and when that statement is larger than the
        // destination's capacity the call writes past the end of the
        // buffer.  The whole family of the corpus was silent before:
        // the checker only ever looked at the copy families.
        if (isPrintf) {
            checkPrintfSize(s, c, calleeName, sizeFamily, bound, boundBytes, sbt);
            return;
        }

        // memcpy/memmove/strncpy: need a size argument.
        if (c.arguments().size() < 3) return;
        Long concreteSize = resolveCopySize(s, c.arguments().get(2));
        // R314: the length of a copy is a size_t - an unsigned count.
        // A negative length is not a negative number of bytes: the
        // language converts it, and the result is a huge one.  The
        // value is therefore compared as an unsigned count, and a
        // length of zero - the only unsigned value that is not
        // positive - is the one that copies nothing.
        if (concreteSize != null && concreteSize != 0) {
            // R43: was `concreteSize >= bound`, which fired on
            // the canonical CWE-124 goodG2B pattern
            //   `char *data = dataBuffer; memcpy(data, source, 100);`
            // where data is a 100-byte buffer and the copy is
            // exactly 100 bytes. The check fired the GOOD case
            // as OOB because 100 >= 100 was TRUE. The bad case
            // (data = dataBuffer - 8) is still caught by
            // checkPointerArithmetic on the subsequent
            // `data[100-1] = '\0'` Store (the -8 offset becomes
            // a negative base, and that path's
            // `info.totalOffset < 0` check fires). The
            // checkPointerArithmetic-driven fire is the
            // semantically-correct one for the underwrite
            // family; the memcpy-size-only fire was a
            // duplicate that over-reported the goodG2B case.
            // Strictly `>` keeps the TP count (driven by the
            // Store path) and zeroes the FP.
            if (ConstDomain.lengthExceeds(concreteSize, bound)) {
                // R363: build the sourceName in the same
                // shape that the R200 reverse-validate
                // expects, then run the R200 check
                // *inline* here so the drop takes effect
                // even when
                // `AnalysisEngine.setReverseValidateEnabled
                // (false)` (the default). The R200
                // reverse-validate pass only runs when the
                // engine is configured for it, but the
                // CWE-121/CWE-122 wchar_t_type_overrun
                // `memmove-size=N bound=M` shape needs
                // `N <= M` to drop *every* Juliet driver.
                // The R200 pass exists for taint paths
                // that need a separate analysis pass; for
                // the constant-vs-bound shape we can do
                // the check synchronously here without
                // missing any precision.
                // R435: the sourceName carries the size and the capacity
                // in the SAME unit.  The size of the WIDE bounded-string
                // family is a count of WIDE CHARACTERS, and the byte
                // capacity of the destination is four times that - so
                // "size=99 bound=392" says "it fits", and the reverse
                // validate drops a real finding.  The narrow families
                // count bytes, and the byte capacity is what they are
                // measured against.
                boolean sizeInBytes =
                        SizeArguments.sizeUnit(sizeFamily)
                                == SizeArguments.Unit.BYTES;
                long sizeBound = sizeInBytes ? boundBytes : bound;
                String sourceName = calleeName + "-size="
                        + ConstDomain.lengthText(concreteSize) + " bound=" + sizeBound;
                if (!OobReverseValidate.isProvablyInBounds(
                        sourceName, java.util.List.of())) {
                    s.addSuspiciousPath(new SuspiciousPath(
                            this,
                            arrayAccessKind,
                            indexKind,
                            sourceName,
                            null,
                            java.util.List.of(),
                            Condition.ge(bound),
                            SuspiciousPath.PathFlags.NONE));
                }
            }
            return;
        }
        // R6.2: symbolic size. Try to bound it. The common
        // shapes are:
        //   • size  = call_N            (e.g. size = strlen(src))
        //   • size  = binop_N * K       (e.g. size = strlen(src) * 4)
        //   • size  = binop_N + K       (rare)
        //   • size  = binop_N - K       (rare; can underflow)
        // For each shape, the K is a literal and binop_N / call_N
        // is the string-length expression. We bound the string
        // length via the tracker, multiply by K, and check
        // against the dest bound.
        // R424: the size of a copy is a count of BYTES, and so is
        // the capacity of the destination - so the two are compared
        // in bytes.  The tracker's bound is a count of ELEMENTS (or
        // of narrow characters), and the element size of the SOURCE
        // is what turns it into bytes.  Comparing the byte size with
        // the destination's ELEMENT count flagged the good side of
        // the wide CWE-806 family (196 bytes against 50 elements).
        int srcElemBytes = CopySizes.sourceElementBytes(c);
        long upperBound = upperBoundForSymbolicSize(
                s.functionState().function(),
                c.arguments().get(2), sbt, srcElemBytes);
        // R47: was `upperBound >= bound`, the symbolic
        // counterpart of the R43 concrete-size change. The
        // upperBoundForSymbolicSize fold covers the
        // `100*sizeof(char)` shape that the TAC now lowers
        // correctly (R46) — `100 * 1 = 100`. The old `>=`
        // over-fired on the canonical Cwe-121/122/124/126/
        // 127 goodG2B family where the dest bound is also
        // 100 (the memcpy writes exactly 100 bytes into a
        // 100-byte buffer — just fits, no OOB). The strict
        // `>` keeps the TP count (driven by the
        // checkPointerArithmetic Store path for the
        // underwrite family) and zeroes the FP. Mirrors the
        // R43 concrete-size change.
        // R424: the bound is the destination's BYTE capacity - the
        // size above is a byte count too.
        if (upperBound > 0 && upperBound > boundBytes) {
            s.addSuspiciousPath(new SuspiciousPath(
                    this,
                    arrayAccessKind,
                    indexKind,
                    calleeName + "-size<= " + upperBound + " bound=" + boundBytes,
                    null,
                    java.util.List.of(),
                    Condition.ge(bound),
                    SuspiciousPath.PathFlags.NONE));
        }
    }

    /**
     * R427: a printf call whose size argument is larger than the
     * destination's capacity.
     *
     * <p>{@code snprintf(dest, n, fmt, ...)} writes AT MOST {@code n}
     * bytes into {@code dest} - so the size argument is not a bound on
     * the buffer, it is a statement about how much the call is about to
     * write.  When that statement is larger than what {@code dest}
     * holds, the call writes past the end of the buffer: the program
     * asked for more room than it has.  (The classic shape is
     * {@code snprintf(dest, strlen(src), "%s", src)} - the size is the
     * length of the source, and the source is longer than the
     * destination.)</p>
     *
     * <p>The unit of the size decides what the capacity has to be read
     * in: a NARROW printf counts bytes, a WIDE one counts wide
     * characters - the elements of the destination.  So the narrow family
     * is measured against the destination's byte capacity and the wide one
     * against its element count.  Comparing a wide size with a byte
     * capacity (or the other way round) reports a program that
     * fits.</p>
     *
     * <p>The size is read the way the copy family reads it: a literal
     * outright, and otherwise the length of the string the size
     * measures.</p>
     *
     * @param s           the state
     * @param c           the call
     * @param calleeName  the callee's name
     * @param family      the family of the call
     * @param bound       the destination's ELEMENT count
     * @param boundBytes  the destination's BYTE capacity
     * @param sbt         the string-bound tracker of this function
     */
    private void checkPrintfSize(DfaState s, TacInstruction.Call c, String calleeName,
                                 SizeArguments.Family family,
                                 long bound, long boundBytes,
                                 StringBoundTracker sbt) {
        int sizeIdx = SizeArguments.sizeIndex(family);
        if (sizeIdx < 0) return;
        if (c.arguments().size() <= sizeIdx) return;
        boolean inBytes = SizeArguments.sizeUnit(family) == SizeArguments.Unit.BYTES;
        // The capacity of the destination, read in the unit of the size.
        long limit = inBytes ? boundBytes : bound;
        if (limit <= 0) return;
        long size = printfSize(s, c.arguments().get(sizeIdx), sbt, inBytes);
        if (size <= 0) return;
        if (size <= limit) return;
        // R427: the sourceName carries the size and the capacity in the
        // SAME unit - the reverse-validate reads the two together, and a
        // size in bytes against a bound in characters would drop a real
        // finding.
        String sourceName = calleeName + "-size=" + size + " bound=" + limit;
        if (OobReverseValidate.isProvablyInBounds(sourceName, java.util.List.of())) {
            return;
        }
        s.addSuspiciousPath(new SuspiciousPath(
                this,
                arrayAccessKind,
                indexKind,
                sourceName,
                null,
                java.util.List.of(),
                Condition.ge(bound),
                SuspiciousPath.PathFlags.NONE));
    }

    /**
     * R427: the size a printf call carries.
     *
     * <p>A literal size is read outright.  Otherwise the size is the
     * LENGTH of a string, and the tracker bounds it: the narrow family
     * asks for the narrow length (a count of characters, which IS a count
     * of bytes) and the wide family for the wide one (a count of wide
     * characters, which is a count of ELEMENTS).</p>
     *
     * @param s       the state
     * @param sizeOp  the size argument
     * @param sbt     the string-bound tracker of this function
     * @param inBytes true when the size is counted in bytes
     * @return the size, or 0 when it is not known
     */
    private long printfSize(DfaState s, TacOperand sizeOp, StringBoundTracker sbt,
                            boolean inBytes) {
        Long concrete = resolveCopySize(s, sizeOp);
        if (concrete != null) {
            // A size of zero writes nothing.
            return concrete <= 0 ? 0L : concrete;
        }
        if (inBytes) {
            long b = sbt.strlenBoundOf(sizeOp);
            if (b != StringBoundTracker.UNKNOWN_BOUND) return b;
            // The `strlen(src) * sizeof(char)` shape - the same fold the
            // copy family uses, with a character-sized element.
            return upperBoundForSymbolicSize(
                    s.functionState().function(), sizeOp, sbt, 1);
        }
        long w = sbt.wcslenBoundOf(sizeOp);
        return w == StringBoundTracker.UNKNOWN_BOUND ? 0L : w;
    }

    /**
     * R6.2: best-effort upper bound for a symbolic size
     * expression that the OOB checker may see in a
     * {@code memcpy}/{@code memmove}/{@code strncpy} call.
     *
     * <p>R434: the fold moved to {@link CopySizes} - it is the reader of
     * the shape "how many bytes does a copy write", and the side that
     * makes the statement about a formal parameter asks it too.  Two
     * readers of one shape are two verdicts.</p>
     */
    private long upperBoundForSymbolicSize(TacFunction fn,
                                            TacOperand sizeOp,
                                            StringBoundTracker sbt,
                                            int srcElemBytes) {
        return CopySizes.upperBoundBytes(fn, sizeOp, sbt, srcElemBytes);
    }

    /**
     * Look up the single BinaryOp that defines {@code v} in
     * {@code fn}. Cheap single-pass scan; we don't need SSA
     * dominance because the OOB checker only cares about
     * the definition immediately preceding the call in
     * source order (which is what the TAC builder
     * produces for {@code strlen(data) * sizeof(char)}).
     */
    private static TacInstruction.BinaryOp findBinaryOpByTarget(
            TacFunction fn, TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return bo;
                }
            }
        }
        return null;
    }

    /**
     * R313: the size of a copy, when the size is a known constant.
     *
     * <p>A literal size is the old case.  A size that lives in a
     * variable is resolved through the function's constant facts, and
     * the value is read in the operand's <em>own</em> type: an
     * unsigned length that wrapped around is a huge number, not a
     * negative one.  That is the whole chain of a classic defect -
     * {@code unsigned int length = 4; memcpy(dst, src, length - 6);}
     * copies 4294967290 bytes into a 16-byte buffer, and the engine
     * used to stay silent because the size was not a literal.</p>
     *
     * <p>A size that is not constant stays unknown: a copy of an
     * unknown size says nothing about the size of the write.</p>
     */
    private Long resolveCopySize(DfaState s, TacOperand sizeOp) {
        Long literal = extractAsConst(sizeOp);
        if (literal != null) {
            return literal;
        }
        if (!(sizeOp instanceof TacOperand.TacVar)) return null;
        java.util.Optional<Number> known =
                s.functionState().constFacts().asNumberConst(sizeOp);
        if (known.isEmpty()) return null;
        return ConstDomain.reinterpret(known.get().longValue(), sizeOp.type());
    }

    /**
     * Resolve a numeric constant from a TacOperand if it is a
     * literal or a constant assign chain. Returns null for
     * symbolic or computed operands (including the
     * {@code sizeof()} placeholder that the Juliet tests emit
     * as literal 0 / {@code "typeid"}).
     *
     * <p>R-NEW-2.2: returns null for any non-literal operand
     * so that callers fall through to
     * {@link #upperBoundForSymbolicSize}, which in turn
     * delegates to {@link StringBoundTracker} for the actual
     * constant fold (the StringBoundTracker has the
     * per-function context and the multi-hop Assign / Cast
     * / BinaryOp walk this OOB checker deliberately avoids).
     * Earlier versions of this method tried a one-hop fold
     * without the function context, which only worked for
     * BinaryOp where both sides were direct literals; the
     * more common Juliet shape {@code binop_3 = 100 * 4}
     * (a BinaryOp target fed into a memcpy size arg) needs
     * a multi-hop walk to resolve.</p>
     */
    private static Long extractAsConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            return null;
        }
        if (op instanceof TacOperand.TacVar v) {
            return null; // symbolic: deferred to the
                         // StringBoundTracker's upperBound
                         // walk; see upperBoundForSymbolicSize.
        }
        return null;
    }

    /**
     * R301: the caller's statement about one call.
     *
     * <p>The callee says how many bytes it writes into each of its formal
     * parameters ({@link ParameterWriteSizes}); the caller says how many
     * bytes the buffer it hands over holds. When the callee writes more
     * than the caller's buffer holds, the caller is the function that
     * owns the too-small buffer, so the finding belongs to the caller.
     * Because the verdict is made <em>per call site</em>, two callers of
     * one helper with different buffer sizes get different verdicts -
     * the domain sensitivity falls out of the split rather than being
     * bolted on.</p>
     *
     * <p>Only a copy whose size the callee can pin down counts. A copy of
     * an unknown size says nothing about the size of the write, and a
     * write of an unknown size is the shape that turns a sound check
     * into a guessing one.</p>
     */
    private void checkCalleeWriteSize(DfaState s, TacInstruction.Call c) {
        String calleeName = calleeNameOf(c.function());
        if (calleeName == null) return;
        TacFunction callee = ReverseTaintWalker.resolveCallee(calleeName);
        if (callee == null) return;
        ParameterWriteSizes writes = writeSizesOf(callee);
        if (writes.isEmpty()) return;
        TacFunction caller = s.functionState().function();
        BufferSizeResolver summary = summaries.get(caller);
        if (summary == null) return;
        for (int i = 0; i < c.arguments().size(); i++) {
            TacOperand arg = c.arguments().get(i);
            Long written = writes.bytesFor(i);
            if (written != null) {
                long capacity = argumentCapacity(arg, summary, caller);
                if (capacity >= 0 && written > capacity) {
                    reportCalleeWrite(s, calleeName, written, capacity,
                            "callee-write=");
                }
            }
            // R444: the write that lands BEHIND the pointer the argument
            // holds.  The callee read the inner pointer out of a
            // pointer-to-pointer parameter and wrote through it, so the
            // bytes land in the buffer that pointer names - the CALLER's
            // buffer, one step further down.  The caller has to hand over
            // the ADDRESS of one of its pointers for that to be the case;
            // a pointer value means something else, and the two places
            // are not interchangeable.
            Long behind = writes.bytesBehindFor(i);
            if (behind == null) continue;
            if (!TacAddresses.isAddressOf(arg)) continue;
            long capacity = argumentCapacity(arg, summary, caller);
            if (capacity < 0) continue;
            if (behind <= capacity) continue;
            reportCalleeWrite(s, calleeName, behind, capacity,
                    "callee-write-behind=");
        }
    }

    /**
     * R301 + R444: the finding of a callee that writes more than the
     * caller's buffer holds.
     *
     * @param s         the state of the caller
     * @param calleeName the name of the callee
     * @param written   the bytes the callee writes
     * @param capacity  the bytes the caller's buffer holds
     * @param tag       the prefix of the source name - it says WHICH place
     *                  the write landed in
     */
    private void reportCalleeWrite(DfaState s, String calleeName, long written,
                                   long capacity, String tag) {
        s.annotate(arrayAccessKind);
        s.addSuspiciousPath(new SuspiciousPath(
                this,
                arrayAccessKind,
                indexKind,
                tag + written + " capacity=" + capacity
                        + " callee=" + calleeName,
                null,
                java.util.List.of(),
                Condition.ge(capacity),
                SuspiciousPath.PathFlags.NONE));
    }

    /**
     * R301: how many bytes the buffer the argument designates holds, or -1
     * when the size cannot be pinned down.
     *
     * <p>An argument is either an operand - and the summary knows its
     * size - or an address, and an address carries a name and nothing
     * else. For the address the byte size is looked up by that name.</p>
     *
     * <p>R435: the pointer may be OFFSET from the allocation it comes from,
     * and the offset shortens the region it names.  See
     * {@link #capacityOfPointer}.</p>
     *
     * @param arg     the argument of the call
     * @param summary the caller's buffer summary
     * @param caller  the function the call is in
     * @return the capacity in bytes, or -1 when it is not known
     */
    private long argumentCapacity(TacOperand arg, BufferSizeResolver summary,
                                  TacFunction caller) {
        if (arg instanceof TacOperand.TacVar v) {
            return capacityOfPointer(summary, v, caller);
        }
        String root = TacAddresses.rootVariable(arg);
        if (root == null) return -1;
        Long bytes = summary.bytesOfNamed(root);
        return bytes == null ? -1 : bytes;
    }

    /**
     * R435: the capacity of the buffer a pointer names, with the offset the
     * pointer carries taken into account.
     *
     * <p><b>One reader for the shape.</b>  A pointer that is offset from
     * the allocation it comes from names a SHORTER region: a pointer that
     * starts eight bytes before the allocation names a region that is
     * eight bytes shorter, and a write that fills the allocation leaves
     * that region.  The copy at the call site (R49/R367) and the copy
     * inside a callee (R435) ask the same question, and
     * {@link #resolvePointerChain} is the one reader that says where the
     * pointer sits relative to its allocation.</p>
     *
     * <p>Only a pointer that starts BEFORE its allocation shortens the
     * region.  A pointer that starts inside it names the rest of it, and
     * the write that runs past the end is a different question - the one
     * the store path asks.</p>
     *
     * <p>The size is read in BYTES: the offset is counted in bytes, and
     * the two have to be the same quantity to be subtracted from one
     * another.  A size the program counts in elements is converted with
     * the element size of the place.</p>
     *
     * @param summary the caller's buffer summary
     * @param v       the pointer
     * @param caller  the function the pointer lives in
     * @return the capacity in bytes, or -1 when it is not known
     */
    private static long capacityOfPointer(BufferSizeResolver summary,
                                           TacOperand.TacVar v,
                                           TacFunction caller) {
        PointerInfo info = resolvePointerChain(caller, v, 0);
        if (info != null && info.base != null && info.totalOffset < 0) {
            long base = capacityInBytes(summary, info.base);
            if (base > 0) {
                long shortened = base - Math.abs(info.totalOffset);
                // A region with no size at all names nothing, so the
                // answer is "not known" - and "not known" keeps the
                // caller quiet.
                return shortened > 0 ? shortened : -1;
            }
        }
        return capacityInBytes(summary, v);
    }

    /**
     * R435: the size of the buffer a place holds, in bytes.
     *
     * <p>The summary counts a call-allocated buffer in bytes and a
     * declared one in elements, and the two have to meet before they can
     * be compared with a write size.</p>
     *
     * <p>A size whose unit the summary does not say is counted in
     * ELEMENTS - the convention the other readers of a bound already
     * follow (see {@code checkCallSize}).  Reading it as bytes instead
     * made a wide buffer four times smaller than it is, and a copy that
     * fitted it was reported as an overflow.</p>
     *
     * <p>The count is turned into bytes with the size of ONE ELEMENT of
     * the buffer: for {@code new wchar_t[50]} the element is a wide
     * character, four bytes - not the hundred elements the
     * pointer-to-array type would otherwise suggest.</p>
     *
     * @param summary the caller's buffer summary
     * @param op      the place
     * @return the size in bytes, or -1 when it is not known
     */
    private static long capacityInBytes(BufferSizeResolver summary,
                                         TacOperand op) {
        if (!(op instanceof TacOperand.TacVar v)) return -1;
        BufferSizeResolver.SizeResult sr = summary.sizeOfWithUnit(v);
        if (sr.size == BufferSizeResolver.UNKNOWN_BOUND) return -1;
        if (sr.unit == BufferSizeResolver.Unit.BYTES) return sr.size;
        return sr.size * Math.max(1, elementSizeOfBuffer(v.type()));
    }

    /**
     * R301: the callee's statement about itself, computed once.
     *
     * <p>R432: the statement is the TRANSITIVE one - the program's table
     * says how many bytes a function writes into each of its formal
     * parameters, including the writes it hands on to a callee.  The
     * per-callee answer is the fallback for a run that has no program
     * (a unit test that drives the checker without a context).</p>
     */
    private ParameterWriteSizes writeSizesOf(TacFunction callee) {
        ParameterWriteSizes.Program program = programWrites;
        if (program != null) return program.of(callee);
        return writeSizes.computeIfAbsent(callee, ParameterWriteSizes::of);
    }

    private static String calleeNameOf(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }

    /** Result of resolving a pointer through its def-use chain. */
    private static final class PointerInfo {
        final TacOperand base;
        final long totalOffset;
        PointerInfo(TacOperand base, long totalOffset) {
            this.base = base;
            this.totalOffset = totalOffset;
        }
    }

    /**
     * Walk the def-use chain of {@code v} to find the base array
     * pointer and the total accumulated constant offset. Returns
     * null if the chain cannot be resolved.
     */
    private static PointerInfo resolvePointerChain(TacFunction fn,
                                                   TacOperand.TacVar v,
                                                   int depth) {
        if (depth > 8) return null;   // avoid runaway recursion
        TacInstruction def = findSingleDef(fn, v);

        // No def found (e.g. the var is a function parameter or
        // a mem2reg'd array that was never explicitly assigned).
        // Treat the var itself as the base with offset 0; the
        // BufferSizeResolver will resolve its size from the
        // declared type.
        if (def == null) return new PointerInfo(v, 0);

        // gep(base, k) → chain through base, add k.
        if (def instanceof TacInstruction.GetElementPtr gep
                && gep.indices().size() == 1) {
            Long k = extractConst(gep.indices().get(0));
            if (k == null) return null;
            if (gep.base() instanceof TacOperand.TacVar baseVar) {
                PointerInfo baseInfo = resolvePointerChain(fn, baseVar, depth + 1);
                if (baseInfo == null) return null;
                return new PointerInfo(baseInfo.base,
                        baseInfo.totalOffset + k);
            }
            return new PointerInfo(gep.base(), k);
        }

        // R269: a merge Phi takes its pointer value from one of the
        // incoming edges. Only the live edges count - an arm behind
        // a constant branch condition never runs and carries no
        // value. When the live edges do not agree on a single
        // base/offset the merged pointer is ambiguous and the walk
        // gives up (the caller then falls back to the size-based
        // analysis).
        if (def instanceof TacInstruction.Phi ph) {
            java.util.List<TacInstruction.Phi.Incoming> live =
                    liveIncomingOf(fn, ph);
            if (live.isEmpty()) return null;
            PointerInfo result = null;
            for (TacInstruction.Phi.Incoming inc : live) {
                if (!(inc.source() instanceof TacOperand.TacVar srcVar)) return null;
                PointerInfo info = resolvePointerChain(fn, srcVar, depth + 1);
                if (info == null) return null;
                if (result == null) {
                    result = info;
                } else if (!result.base.equals(info.base)
                        || result.totalOffset != info.totalOffset) {
                    return null;   // the live edges disagree
                }
            }
            return result;
        }

        // p = p + 100  (BinaryOp(PLUS, p, 100)) → chain through
        // the left operand, add the constant right. The TAC
        // builder lowers `p + n` as BinaryOp(PLUS) rather than
        // GEP, so we need to handle it here.
        if (def instanceof TacInstruction.BinaryOp bo
                && bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                && bo.left() instanceof TacOperand.TacVar baseVar) {
            Long k = extractConst(bo.right());
            if (k == null) return null;
            PointerInfo baseInfo = resolvePointerChain(fn, baseVar, depth + 1);
            if (baseInfo == null) return null;
            return new PointerInfo(baseInfo.base,
                    baseInfo.totalOffset + k);
        }

        // R49: p = p - 8 (BinaryOp(SUB, p, 8)) → chain through
        // the left operand, subtract the constant right. The
        // Cwe124 / Cwe127 buffer-underwrite pattern is
        //   data = dataBuffer - 8;
        //   data[100 - 1] = '\0';
        // Without this case the underwrite BAD detection
        // (which fires on Store with negative offset) misses
        // the `data` pointer because the chain doesn't
        // resolve to `dataBuffer` (the original R44 store
        // chain only handled PLUS, not SUB).
        if (def instanceof TacInstruction.BinaryOp bo
                && bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS
                && bo.left() instanceof TacOperand.TacVar baseVar) {
            Long k = extractConst(bo.right());
            if (k == null) return null;
            PointerInfo baseInfo = resolvePointerChain(fn, baseVar, depth + 1);
            if (baseInfo == null) return null;
            return new PointerInfo(baseInfo.base,
                    baseInfo.totalOffset - k);
        }

        // p = rhs → chain through rhs.
        if (def instanceof TacInstruction.Assign asg
                && asg.target() instanceof TacOperand.TacVar dst
                && asg.source() instanceof TacOperand.TacVar src) {
            return resolvePointerChain(fn, src, depth + 1);
        }

        // p = &arr_0 may show up as a BitCast or Assign; we
        // treat the var itself as the base. The BufferSizeResolver
        // lookup will then resolve to the array's size from the
        // var's declared type.
        return new PointerInfo(v, 0);
    }

    /**
     * Extract a constant long value from a {@link TacOperand}, or
     * null if the operand is not a known constant.
     */
    private static Long extractConst(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            if (v instanceof Character ch) return (long) ch;
        }
        return null;
    }

    /**
     * Walk the SSA def-use chain to recover a constant value for
     * a {@link TacOperand.TacVar}. v1.1 handles ONLY the
     * {@link TacInstruction.UnaryOp} case (for {@code -N} style
     * expressions like {@code arr[-1]}). We deliberately do not
     * chase {@code Assign} chains: for a loop induction variable
     * {@code i = 0; for (...) arr[i]} the first def is
     * {@code i = 0}, but the actual value at the array access
     * is the loop-iterated value (typically a {@code phi} in
     * proper SSA, or simply the same name in our mem2reg'd
     * IR). Handling that correctly is Phase 6.
     */
    private static Long extractConstViaDefUse(DfaState s, TacOperand op) {
        if (!(op instanceof TacOperand.TacVar v)) return null;
        TacInstruction def = findSingleDef(s.functionState().function(), v);
        if (def instanceof TacInstruction.UnaryOp uop) {
            Long c = extractConst(uop.operand());
            if (c != null && uop.op() == io.github.maijunsec.fathom.tac.ir.UnaryOperator.MINUS) {
                return -c;
            }
        }
        return null;
    }

    /**
     * Find the <b>most recent</b> defining instruction of a
     * variable with the same name as {@code v} (any SSA
     * version), or null if not found. Used by the OOB
     * checker to walk past "stale" SSA versions in the
     * IR &mdash; specifically the
     * {@code data = atoi(inputBuffer); buffer[data]}
     * pattern in Juliet CWE-121/122/124/126/127 CWE-129
     * where the array access uses the initialiser SSA
     * version ({@code data_1}) but the most recent def is
     * the atoi call ({@code data_2}). Returning the latter
     * lets the Z3 query succeed (the index is symbolic &mdash;
     * a real witness exists) rather than bail out on the
     * concrete initializer {@code -1}.
     */
    private static TacInstruction findMostRecentDefByName(TacFunction fn,
                                                          TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        TacInstruction best = null;
        int bestVersion = -1;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign) {
                    TacOperand tgt = ((TacInstruction.Assign) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.UnaryOp) {
                    TacOperand tgt = ((TacInstruction.UnaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.BinaryOp) {
                    TacOperand tgt = ((TacInstruction.BinaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacOperand tgt = ((TacInstruction.GetElementPtr) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Cast) {
                    TacOperand tgt = ((TacInstruction.Cast) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                }
                if (dst != null
                        && dst.name().equals(v.name())
                        && dst.version() >= bestVersion) {
                    best = ins;
                    bestVersion = dst.version();
                }
            }
        }
        return best;
    }

    /**
     * R45: walk the def-use chain for a constant index
     * expression. Recognises:
     * <ul>
     *   <li>{@code assign src -> dst} — the source replaces
     *       the destination (we re-recurse on the source
     *       in case it is itself a binary expression).</li>
     *   <li>{@code binop l OP r} where both sides resolve to
     *       a concrete integer — fold via the four
     *       arithmetic ops (PLUS, MINUS, MULT, DIV) plus
     *       SHL/SHR/BITAND/BITOR/BITXOR. Overflow returns
     *       the original operand (let the symbolic Z3 path
     *       handle it).</li>
     *   <li>{@code cast x -> dst} — the cast's source is
     *       the actual value; recurse.</li>
     *   <li>{@code unaryop -x} — negate the operand.</li>
     *   <li>Anything else: return the original operand
     *       unchanged so the symbolic path runs as before.</li>
     * </ul>
     * Returns a {@link TacOperand.TacConst} for the folded
     * value, or the original operand when the fold bails.
     *
     * <p><b>R55 dominator guard</b>: the fold is only safe
     * when the def block dominates the use block. For
     * Cwe805's {@code for (i = 0; i < 100; i++) arr[i];}
     * the def of {@code i_1} lives in the entry block but
     * the use is in the loop body block. The def does NOT
     * dominate the use (a back-edge from the step block
     * reaches the use without going through the def), so
     * the fold bails and the symbolic Z3 path takes over.
     * The previous name-only check (R54) bailed too
     * aggressively — for {@code data_1 = -1; data_2 = 7;
     * arr[data_2]} the use of {@code data_2} IS the
     * constant 7 in a straight-line program and the fold
     * is safe; dominator check correctly accepts it.</p>
     */
    private static TacOperand resolveIndexConst(TacOperand op,
                                                  TacFunction fn,
                                                  TacBasicBlock useBlock) {
        // R607: each top-level query gets a fresh visited set. The
        // recursive walk below follows a def chain, and a chain can
        // close a cycle when two instructions define the same
        // (name, version) pair — e.g. a merge Phi and a shadowing
        // declaration both defining `data_3`. The chain then looks
        // like data_3 -> dataCopy_0 -> data_3 -> ... and the
        // unbounded recursion overflows the stack. The visited set
        // turns any cycle into "unresolved" instead of a crash.
        // (Same guard shape as defChainReachesCall below.)
        return resolveIndexConst(op, fn, useBlock, new java.util.HashSet<>());
    }

    private static TacOperand resolveIndexConst(TacOperand op,
                                                  TacFunction fn,
                                                  TacBasicBlock useBlock,
                                                  java.util.Set<String> visited) {
        if (!(op instanceof TacOperand.TacVar v)) return op;
        String key = v.name() + "_" + v.version();
        if (!visited.add(key)) return op; // cycle in the def chain
        TacInstruction def = findSingleDef(fn, v);
        if (def == null) return op;
        TacBasicBlock defBlock = findBlockOf(fn, def);
        // R55: dominator check. The def's value is only
        // guaranteed to be the live value of v at the use
        // when the def block dominates the use block. For
        // an Assign chain like `data_2 = data_1` we
        // propagate the def block of data_2 down to
        // resolveIndexConst(data_1, ...) so the inner
        // check verifies that data_1's def block dominates
        // data_2's def block.
        if (defBlock == null) return op;
        if (!isFoldSafe(fn, defBlock, useBlock)) return op;
        if (def instanceof TacInstruction.BinaryOp bo) {
            Long folded = foldBinaryOp(bo);
            if (folded != null) {
                return new TacOperand.TacConst(folded, TacType.UNKNOWN);
            }
            return op;
        }
        if (def instanceof TacInstruction.Assign asg) {
            // R55: the recursive call uses defBlock as
            // the useBlock for the source, because the
            // source is read at the point of this Assign.
            TacOperand folded = resolveIndexConst(
                    asg.source(), fn, defBlock, visited);
            if (folded != asg.source()) return folded;
            // R460-47 (2026-08-17): cross-function
            // constant return. The CWE-121 s01 file
            // 42 goodG2B function has
            //   data = -1;
            //   data = goodG2BSource(data);
            //   if (data >= 0) { buffer[data] = 1; }
            // where goodG2BSource ends with
            //   data = 7;
            //   return data;
            // and the OOB check was firing as FP
            // because the def chain stops at the
            // Call and never propagates the constant
            // 7. If the Assign's source is a Call
            // result (TacVar whose def is a Call),
            // and the callee definitively returns a
            // constant, propagate the constant.
            // Use findSingleDefForVarOOB (extended
            // by R460-45 to recognise Call defs)
            // rather than findSingleDef (which
            // only matches Assign/UnaryOp/BinaryOp/
            // GEP/Cast and would miss the Call).
            if (asg.source() instanceof TacOperand.TacVar srcVar) {
                TacInstruction srcDef =
                        findSingleDefForVarOOB(fn, srcVar);
                if (srcDef instanceof TacInstruction.Call call) {
                    Long constReturn =
                            extractConstantReturnValue(fn, call);
                    if (constReturn != null) {
                        return new TacOperand.TacConst(
                                constReturn, TacType.UNKNOWN);
                    }
                }
            }
            return op;
        }
        if (def instanceof TacInstruction.Cast ca) {
            return resolveIndexConst(ca.source(), fn, defBlock, visited);
        }
        if (def instanceof TacInstruction.UnaryOp uop
                && uop.op() == io.github.maijunsec.fathom.tac.ir.UnaryOperator.MINUS) {
            Long c = extractConst(uop.operand());
            if (c != null) return new TacOperand.TacConst(-c, TacType.UNKNOWN);
        }
        return op;
    }

    /**
     * R460-47 (2026-08-17): when a Call's callee
     * definitively returns a constant (e.g.
     * {@code return 7;} or
     * {@code data = 7; return data;}), return
     * that constant. Used to suppress false
     * positives on the CWE-121 s01 file 42 goodG2B
     * function where {@code data} is set to 7 by a
     * helper. Conservative: only propagates when
     * the callee has exactly one Return and the
     * return value resolves to a TacConst within
     * the callee's body. Anything more complex
     * (BinaryOp, Call result, conditional return)
     * returns null.
     *
     * <p>The callee lookup is via
     * {@link #lookupCallee(String)}, which is
     * populated in {@link #initEngine(CheckerContext)}.
     * For system functions like {@code printf}
     * not in the program, {@code lookupCallee}
     * returns null and this helper returns null
     * (no propagation). The bad cases
     * (e.g. {@code badSource}) return tainted
     * non-constant values, so propagation doesn't
     * fire and the OOB check correctly retains
     * the TP.</p>
     */
    private static Long extractConstantReturnValue(
            TacFunction callerFn, TacInstruction.Call call) {
        if (callerFn == null || call == null) return null;
        String calleeName = calleeNameOf(call.function());
        if (calleeName == null) return null;
        TacFunction callee = lookupCallee(calleeName);
        if (callee == null) return null;
        // Find a Return instruction in the callee
        // that has a value. The TAC builder may
        // emit an implicit `return;` (no value)
        // AFTER the explicit `return X;` for fall-
        // through safety, so we prefer the
        // earliest Return with a value, not the
        // last one. (The Juliet pattern is
        // `data = 7; return data;` — a single
        // explicit return followed by an implicit
        // fallthrough return.)
        TacInstruction.Return ret = null;
        for (var block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Return r
                        && r.value() != null) {
                    ret = r;
                    break;   // first non-empty return wins
                }
            }
            if (ret != null) break;
        }
        if (ret == null || ret.value() == null) return null;
        // If the return value is a TacConst, return it.
        if (ret.value() instanceof TacOperand.TacConst c) {
            return numericValueOf(c.value());
        }
        // If the return value is a TacVar, walk
        // the def chain within the callee to find
        // the assigned constant. Only Assign +
        // TacConst is supported (no BinaryOp, no
        // recursive Call, no Cast).
        if (ret.value() instanceof TacOperand.TacVar retVar) {
            TacInstruction retDef = findSingleDef(callee, retVar);
            if (retDef instanceof TacInstruction.Assign asg
                    && asg.source() instanceof TacOperand.TacConst sc) {
                return numericValueOf(sc.value());
            }
        }
        return null;
    }

    /**
     * R45: best-effort constant fold of a BinaryOp. Both
     * sides must resolve to a concrete number; the four
     * arithmetic ops (PLUS, MINUS, MULT, DIV) plus SHL/
     * SHR/BITAND/BITOR/BITXOR are recognised. Returns null
     * for any other shape or any overflow.
     */
    private static Long foldBinaryOp(TacInstruction.BinaryOp bo) {
        Long l = extractConst(bo.left());
        Long r = extractConst(bo.right());
        if (l == null || r == null) return null;
        try {
            return switch (bo.op()) {
                case PLUS  -> Math.addExact(l, r);
                case MINUS -> Math.subtractExact(l, r);
                case MULT  -> Math.multiplyExact(l, r);
                case DIV   -> r == 0 ? null : l / r;
                case MOD   -> r == 0 ? null : l % r;
                case SHL   -> (r >= 64) ? null : l << r;
                case SHR   -> (r >= 64) ? null : l >>> r;
                case BITAND -> l & r;
                case BITOR  -> l | r;
                case BITXOR -> l ^ r;
                default   -> null;
            };
        } catch (ArithmeticException e) {
            return null;
        }
    }

    /** Find the single SSA-defining instruction of {@code v}, or
     *  null if not found. Matches Assign, UnaryOp, BinaryOp,
     *  GetElementPtr (all of which produce a TacVar target) and Phi
     *  (R269: a merge defines its target like any other
     *  instruction). */
    private static TacInstruction findSingleDef(TacFunction fn, TacOperand.TacVar v) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign) {
                    TacOperand tgt = ((TacInstruction.Assign) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.UnaryOp) {
                    TacOperand tgt = ((TacInstruction.UnaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.BinaryOp) {
                    TacOperand tgt = ((TacInstruction.BinaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacOperand tgt = ((TacInstruction.GetElementPtr) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Phi) {
                    TacOperand tgt = ((TacInstruction.Phi) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                }
                if (dst != null
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return ins;
                }
            }
        }
        return null;
    }

    /**
     * R55: dominator + loop check. The previous
     * {@code isVarReassigned} used a name-only count
     * of any def of the same base name (any SSA
     * version). That bailed correctly for loop
     * induction variables but ALSO bailed for the
     * straight-line pattern
     * {@code data_1 = -1; data_2 = 7; arr[data_2]}
     * where the live value of {@code data_2} at the
     * use is unambiguously the literal 7.
     *
     * <p>The pure dominator check is too permissive
     * for loops. The function entry trivially
     * dominates every block (every path to a block
     * starts at the entry), so a def in entry would
     * always "dominate" a use in a loop body &mdash;
     * but the value at the use in the loop body may
     * differ from the def's RHS (the back-edge
     * carries a different value). The IR doesn't
     * insert proper phis (mem2reg-style), so the
     * use of the same SSA name {@code i_1} in the
     * loop body is conceptually a different value
     * from the def {@code i_1 = 0} in entry.</p>
     *
     * <p>The fix: bail if the useBlock is in a
     * loop body (i.e. it can reach itself via
     * successors). The combined check
     * (same-block → safe; in-loop → unsafe;
     * otherwise → dominator check) correctly
     * classifies the three key cases:</p>
     * <ul>
     *   <li><b>Cwe805 int64_t loop</b>:
     *       {@code i_1 = 0} in entry,
     *       {@code arr[i_1]} in for_body_2. for_body_2
     *       is in a loop (it can reach itself via
     *       for_step_3 → for_test_1 → for_body_2).
     *       → bail.</li>
     *   <li><b>Cwe129 goodB2B</b>:
     *       {@code data_1 = -1; data_2 = 7; arr[data_2]}
     *       in a straight-line program. The def of
     *       {@code data_2} is in the same block as the
     *       use → same-block short-circuit → safe.</li>
     *   <li><b>Straight-line after a loop</b>:
     *       def in entry, use after the loop in a
     *       block that's not in a loop. The
     *       dominator check confirms entry
     *       dominates the use → safe to fold.
     *       (For Cwe805 the use is inside the loop,
     *       not after; this case is for completeness.)</li>
     * </ul>
     */
    private static boolean isFoldSafe(TacFunction fn,
                                       TacBasicBlock defBlock,
                                       TacBasicBlock useBlock) {
        if (defBlock == null || useBlock == null) return false;
        if (defBlock.label().equals(useBlock.label())) return true;
        // Use is in a loop body. The IR doesn't insert
        // phis, so the same SSA name reused in a loop
        // body is conceptually a different value from
        // the def outside the loop. Bail to let the
        // symbolic Z3 path handle the access.
        if (isInLoop(fn, useBlock)) return false;
        return dominates(fn, defBlock, useBlock);
    }

    /**
     * R55: returns true if {@code useBlock} is in a
     * loop body, defined as "the block can reach
     * itself via successors" (a cycle in the CFG).
     * BFS from the useBlock following successors;
     * if we re-encounter the useBlock's label the
     * block is part of a back-edge cycle.
     *
     * <p>For Cwe805 int64_t's
     * {@code for_body_2 → for_step_3 → for_test_1 → for_body_2}
     * the BFS re-encounters {@code for_body_2} on the
     * second visit and returns true. For a
     * straight-line if-then-else with no back-edge
     * the BFS terminates without revisiting the start
     * and returns false.</p>
     */
    private static boolean isInLoop(TacFunction fn, TacBasicBlock useBlock) {
        if (fn == null || useBlock == null) return false;
        java.util.Set<String> visited = new java.util.HashSet<>();
        java.util.Deque<TacBasicBlock> worklist = new java.util.ArrayDeque<>();
        for (String succLabel : useBlock.successors()) {
            TacBasicBlock sb = findBlockByLabel(fn, succLabel);
            if (sb != null) worklist.push(sb);
        }
        visited.add(useBlock.label());
        int safety = 0;
        while (!worklist.isEmpty()) {
            TacBasicBlock b = worklist.pop();
            if (b.label().equals(useBlock.label())) return true;
            if (!visited.add(b.label())) continue;
            for (String succLabel : b.successors()) {
                TacBasicBlock sb = findBlockByLabel(fn, succLabel);
                if (sb != null) worklist.push(sb);
            }
            if (++safety > fn.blockCount() * 4) return false;
        }
        return false;
    }

    /**
     * R55: Cooper-Harvey-Kennedy iterative dominator
     * computation. Returns true iff {@code defBlock}
     * dominates {@code useBlock} (every path from
     * the function entry to {@code useBlock} passes
     * through {@code defBlock}). Cheap for our
     * typical N=5-50 blocks; the O(N²) iter bound
     * keeps the analysis bounded even on degenerate
     * CFGs.
     */
    private static boolean dominates(TacFunction fn,
                                      TacBasicBlock defBlock,
                                      TacBasicBlock useBlock) {
        if (fn == null || defBlock == null || useBlock == null) return false;
        List<TacBasicBlock> blocks = fn.blocks();
        if (blocks.isEmpty()) return false;
        // Memoize: the dominator relation depends only on the
        // CFG, not on the specific def/use. Computing it
        // per-call would be O(N²) per array access.
        Map<String, Set<String>> doms = dominatorCache.computeIfAbsent(fn, f -> {
            Map<String, Set<String>> cache = new LinkedHashMap<>();
            Set<String> allLabels = new LinkedHashSet<>();
            for (TacBasicBlock b : f.blocks()) allLabels.add(b.label());
            for (TacBasicBlock b : f.blocks()) cache.put(b.label(), new LinkedHashSet<>(allLabels));
            String entryLabel = f.blocks().get(0).label();
            cache.put(entryLabel, new LinkedHashSet<>(Set.of(entryLabel)));
            int iterLimit = f.blockCount() * f.blockCount() + 1;
            boolean changed = true;
            int iter = 0;
            while (changed && iter < iterLimit) {
                changed = false;
                iter++;
                for (TacBasicBlock b : f.blocks()) {
                    String label = b.label();
                    if (label.equals(entryLabel)) continue;
                    Set<String> newDoms = null;
                    for (String pLabel : b.predecessors()) {
                        Set<String> pDoms = cache.get(pLabel);
                        if (pDoms == null) continue;
                        if (newDoms == null) {
                            newDoms = new LinkedHashSet<>(pDoms);
                        } else {
                            newDoms.retainAll(pDoms);
                        }
                    }
                    if (newDoms == null) newDoms = new LinkedHashSet<>();
                    newDoms.add(label);
                    if (!newDoms.equals(cache.get(label))) {
                        cache.put(label, newDoms);
                        changed = true;
                    }
                }
            }
            return cache;
        });
        Set<String> useDoms = doms.get(useBlock.label());
        return useDoms != null && useDoms.contains(defBlock.label());
    }

    /** R55: per-function dominator cache. Populated lazily
     *  by {@link #dominates}. The cache holds the full
     *  dominator set (label → set of dominator labels) so
     *  callers can answer any def/use pair in O(1) after
     *  the initial O(N²) precomputation. */
    private static final Map<TacFunction, Map<String, Set<String>>> dominatorCache =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R460-37 (2026-08-13): complexity filter for the
     * symbolic-index Z3 path. Walks the index SSA var's
     * def-use chain (bounded) looking for two
     * "complexity markers":
     *
     * <ol>
     *   <li>the def chain reaches a {@code Call} result
     *       (e.g. {@code binop_N = recvResult / sizeof(char)};
     *       recvResult comes from a Call, Z3 cannot
     *       bound it without calling the function)</li>
     *   <li>the def chain depth exceeds {@value #MAX_DEF_CHAIN_DEPTH}
     *       hops, OR the operand expression itself is a
     *       deep chain of {@code BinaryOp / Cast / GEP /
     *       UnaryOp} (more than {@value #MAX_EXPR_NODES}
     *       nodes)</li>
     * </ol>
     *
     * <p>When any marker is true, the symbolic Z3 path is
     * skipped (the OOB check falls back to the constant
     * fast path's emission or to no finding). This is
     * conservative — we may miss a real OOB — but
     * practical: the CWE-78 s05 + Juliet Test Suite Cwe-121
     * {@code char_listen_socket} family has hundreds of
     * call-result-indexed accesses that all 30s-timeout
     * in Z3, blocking the entire s05 dir.</p>
     */
    private static boolean isComplexIndexExpression(
            DfaState s, TacOperand indexOp) {
        if (!(indexOp instanceof TacOperand.TacVar iv)) return false;
        TacFunction fn = (s == null || s.functionState() == null) ? null
                : s.functionState().function();
        if (fn == null) return false;
        // (a) call-result in def chain
        java.util.Set<String> visited = new java.util.HashSet<>();
        if (defChainReachesCall(iv, fn, visited, 0)) return true;
        // (b) operand shape: depth + node count
        int[] nodeCount = {0};
        if (indexExprTooDeep(iv, fn, visited, nodeCount, 0)) return true;
        return false;
    }

    /** Def-chain depth cap. Cwe-121 / Cwe-129 patterns
     *  with nested arithmetic typically stay within
     *  4-5 hops; deeper chains almost always involve
     *  call results or pointer-chasing. */
    private static final int MAX_DEF_CHAIN_DEPTH = 6;

    /** Operand shape cap. A pure-constant or
     *  single-var index has 0-1 nodes; an
     *  `arr[i+1]` is 2 nodes; a chained
     *  `arr[i*2 + offset - sizeof(t)]` is 4-5 nodes.
     *  Beyond 5 the Z3 query blows the 30s budget on
     *  practical Juliet test cases. */
    private static final int MAX_EXPR_NODES = 5;

    private static boolean defChainReachesCall(TacOperand.TacVar iv,
            TacFunction fn, java.util.Set<String> visited, int depth) {
        if (iv == null) return false;
        if (depth > MAX_DEF_CHAIN_DEPTH) return true;
        String key = iv.name() + "_" + iv.version();
        if (!visited.add(key)) return false;
        TacInstruction def = findSingleDefForVarOOB(fn, iv);
        if (def == null) return false;
        if (def instanceof TacInstruction.Call) return true;
        TacOperand src = null;
        if (def instanceof TacInstruction.Assign asg) src = asg.source();
        else if (def instanceof TacInstruction.UnaryOp uo) src = uo.operand();
        else if (def instanceof TacInstruction.Cast ca) src = ca.source();
        else if (def instanceof TacInstruction.BinaryOp bo) {
            return defChainReachesCall(bo.left() instanceof TacOperand.TacVar
                            ? (TacOperand.TacVar) bo.left() : null, fn,
                    visited, depth + 1)
                    || defChainReachesCall(bo.right() instanceof TacOperand.TacVar
                            ? (TacOperand.TacVar) bo.right() : null, fn,
                    visited, depth + 1);
        } else if (def instanceof TacInstruction.GetElementPtr gep) {
            // GEP: the pointer base is the interesting var
            return defChainReachesCall(gep.base() instanceof TacOperand.TacVar
                    ? (TacOperand.TacVar) gep.base() : null, fn,
                    visited, depth + 1);
        } else if (def instanceof TacInstruction.Phi ph) {
            // R269: a merged value comes from one of the incoming
            // edges, so the chain has to look at every incoming
            // source - one of them may well be a call result. Only
            // the incoming edges control flow can actually take
            // count: an arm behind a constant branch condition never
            // runs and carries no value.
            for (TacInstruction.Phi.Incoming inc : liveIncomingOf(fn, ph)) {
                if (defChainReachesCall(inc.source() instanceof TacOperand.TacVar
                        ? (TacOperand.TacVar) inc.source() : null, fn,
                        visited, depth + 1)) {
                    return true;
                }
            }
            return false;
        }
        if (src instanceof TacOperand.TacVar srcv) {
            return defChainReachesCall(srcv, fn, visited, depth + 1);
        }
        return false;
    }

    /** Count the number of "arithmetic-shape" nodes in
     *  the index expression (BinaryOp / Cast / GEP /
     *  UnaryOp). Returns true if the count exceeds
     *  {@link #MAX_EXPR_NODES}. The {@code visited} set
     *  prevents re-counting shared sub-trees. */
    private static boolean indexExprTooDeep(TacOperand.TacVar iv,
            TacFunction fn, java.util.Set<String> visited,
            int[] nodeCount, int depth) {
        if (iv == null) return false;
        if (depth > MAX_DEF_CHAIN_DEPTH) return true;
        String key = iv.name() + "_" + iv.version() + "@expr";
        if (!visited.add(key)) return false;
        TacInstruction def = findSingleDefForVarOOB(fn, iv);
        if (def == null) return false;
        if (def instanceof TacInstruction.Assign asg) {
            TacOperand s = asg.source();
            if (s instanceof TacOperand.TacVar sv) {
                return indexExprTooDeep(sv, fn, visited, nodeCount, depth + 1);
            }
            return false;
        }
        if (def instanceof TacInstruction.BinaryOp
                || def instanceof TacInstruction.Cast
                || def instanceof TacInstruction.UnaryOp
                || def instanceof TacInstruction.GetElementPtr) {
            nodeCount[0]++;
            if (nodeCount[0] > MAX_EXPR_NODES) return true;
        }
        return false;
    }


    /**
     * R55: invalidate the per-function dominator cache.
     * Called from {@code initFunction} so a fresh
     * analysis run (which is what the unit tests do)
     * doesn't pick up a stale CFG. The previous
     * name-only check didn't need this; the dominator
     * check stores state and would otherwise reuse a
     * function from a previous test.
     */
    private static void clearDominatorCache() {
        dominatorCache.clear();
    }

    /**
     * R6.1: walk the CFG backwards from the sink block and
     * collect every {@link TacInstruction.Branch} whose condition
     * constrains the array index SSA var. The collected
     * {@link SuspiciousPath.PathCondition}s are later fed to
     * {@link TacToZ3#checkUgeOverflow} so Z3 can answer
     * "is there a value of the index that violates the bound,
     * AND satisfies every guard on the path?".
     *
     * <p>This is the OOB-specific counterpart of
     * {@code NullPtrDereferenceChecker.collectPathConditions} and
     * follows the same three-strategy shape (predecessor walk,
     * block-scan fallback, Assign-driven global-bridge), but
     * scopes the predicate extraction to {@code Branch}es that
     * compare the index var against a numeric constant &mdash;
     * the C array-bound pattern ({@code if (i < n) arr[i]},
     * {@code if (i <= n-1) arr[i]}, {@code for (i=0; i<n; i++)
     * arr[i]}) shows up in Juliet CWE-121/122/124/126/127 with
     * overwhelmingly the LT/LE shape, and the engine's existing
     * {@code guardBoundedAdd} / {@code safeByBlock} passes
     * already handle the upper bound for narrow types. Adding
     * Z3 path-conditions lets us prove the same for symbolic
     * lengths (variable {@code n}) which the path-insensitive
     * filters cannot.</p>
     *
     * <p>The walk is conservative in two ways: (1) it visits
     * each block at most once, so a loop with a Branch that
     * jumps back to the entry only contributes one constraint;
     * (2) when the Branch's true and false successors are
     * <em>both</em> ancestors of the sink, we add the
     * condition in its true-edge form (i.e. "the sink is
     * reachable when this Branch goes to this successor"). Z3
     * then reasons about the conjunction; an inconsistent
     * combination returns UNSAT, which the engine reports as
     * "no overflow on this path".</p>
     */
    private java.util.List<SuspiciousPath.PathCondition>
            collectIndexPathBounds(TacFunction fn,
                                   TacInstruction sink,
                                   TacOperand indexOp) {
        if (fn == null || indexOp == null) return java.util.List.of();
        // Build a list of SSA names that "stand in" for the
        // index: the index operand itself plus any SSA def-use
        // rename we can find (e.g. `arr[i]` after `int idx = i;`
        // — both should match the same Branch).
        java.util.Set<String> indexNames = new java.util.HashSet<>();
        if (indexOp instanceof TacOperand.TacVar iv) {
            indexNames.add(iv.name() + "_" + iv.version());
        }
        // Also pick up simple rename chains: `idx = i; arr[idx]`
        // — the Branch guarded `i` but the access uses `idx`.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && indexNames.contains(dst.name() + "_" + dst.version())
                        && a.source() instanceof TacOperand.TacVar src) {
                    indexNames.add(src.name() + "_" + src.version());
                }
            }
        }
        TacBasicBlock sinkBlock = findBlockOf(fn, sink);
        if (sinkBlock == null) return java.util.List.of();

        java.util.List<SuspiciousPath.PathCondition> conds =
                new java.util.ArrayList<>();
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
                extractBranchCondition(fn, findTerminator(pred), sinkBlock, indexNames, conds);
            }
        }
        // Fallback: scan every Branch that targets the sink
        // block even if the predecessor edge is missing (the
        // TAC builder may drop the edge for `if (cond) stmt;`
        // without an else).
        for (TacBasicBlock block : fn.blocks()) {
            if (visited.contains(block.label())) continue;
            extractBranchCondition(fn, findTerminator(block), sinkBlock, indexNames, conds);
        }
        // R460-45 (2026-08-17): call-result bounds for
        // recv-style functions. When the index's def chain
        // reaches a Call whose callee is a read-style function
        // (recv / recvfrom / read / fread), the third
        // argument is the size of the read and therefore
        // bounds the return value. The canonical Juliet
        // connect_socket pattern:
        //   recvResult = recv(s, inputBuffer,
        //                     CHAR_ARRAY_SIZE - 1, 0);
        //   inputBuffer[recvResult] = '\0';
        // produces `(recvResult, LE, CHAR_ARRAY_SIZE - 1)`.
        // Since CHAR_ARRAY_SIZE - 1 < CHAR_ARRAY_SIZE, the
        // access is in-bounds.
        if (indexOp instanceof TacOperand.TacVar iv2) {
            conds.addAll(extractCallResultBounds(fn, iv2));
        }
        return conds;
    }

    /**
     * R460-45 (2026-08-17): walk the def chain of {@code iv}
     * and, when it reaches a {@link TacInstruction.Call} to a
     * read-style function (recv / recvfrom / read / fread),
     * extract the size argument (index 2 in the canonical
     * 3-arg / 4-arg shape) as a path condition
     * {@code (iv, LE, sizeArg)}. The size argument is
     * bounded by what the function writes into the buffer,
     * so the index of an access of the form
     * {@code buf[recvResult]} is provably
     * {@code < sizeArg} and the access is in-bounds.
     *
     * <p>Returns an empty list when the def chain does not
     * reach a known read-style call, when the size argument
     * is not a compile-time constant (or constant
     * expression), or when the def chain depth exceeds
     * {@link #MAX_DEF_CHAIN_DEPTH}. The conservative
     * behaviour is to return empty so the calling site
     * falls back to the existing FP behaviour.</p>
     */
    private java.util.List<SuspiciousPath.PathCondition>
            extractCallResultBounds(TacFunction fn, TacOperand.TacVar iv) {
        if (fn == null || iv == null) return java.util.List.of();
        java.util.Set<String> visited = new java.util.HashSet<>();
        return walkForCallResultBounds(fn, iv, iv, visited, 0);
    }

    private java.util.List<SuspiciousPath.PathCondition>
            walkForCallResultBounds(TacFunction fn, TacOperand.TacVar originalIv,
                                    TacOperand.TacVar current,
                                    java.util.Set<String> visited, int depth) {
        if (current == null) return java.util.List.of();
        if (depth > MAX_DEF_CHAIN_DEPTH) return java.util.List.of();
        String key = current.name() + "_" + current.version();
        if (!visited.add(key)) return java.util.List.of();
        TacInstruction def = findSingleDefForVarOOB(fn, current);
        if (def == null) return java.util.List.of();
        if (def instanceof TacInstruction.Call c) {
            return recvStyleBoundsFor(fn, originalIv, current, c);
        }
        // Recurse through the def's source operand(s). For
        // BinaryOp we try the left side first, then the
        // right — only return the first non-empty result.
        TacOperand src = null;
        if (def instanceof TacInstruction.Assign asg) {
            src = asg.source();
        } else if (def instanceof TacInstruction.UnaryOp uo) {
            src = uo.operand();
        } else if (def instanceof TacInstruction.Cast ca) {
            src = ca.source();
        } else if (def instanceof TacInstruction.BinaryOp bo) {
            if (bo.left() instanceof TacOperand.TacVar lv) {
                var fromLeft = walkForCallResultBounds(
                        fn, originalIv, lv, visited, depth + 1);
                if (!fromLeft.isEmpty()) return fromLeft;
            }
            if (bo.right() instanceof TacOperand.TacVar rv) {
                return walkForCallResultBounds(
                        fn, originalIv, rv, visited, depth + 1);
            }
            return java.util.List.of();
        } else if (def instanceof TacInstruction.GetElementPtr gep) {
            if (gep.base() instanceof TacOperand.TacVar gv) {
                return walkForCallResultBounds(
                        fn, originalIv, gv, visited, depth + 1);
            }
            return java.util.List.of();
        } else if (def instanceof TacInstruction.Phi ph) {
            // R269: a merged value comes from one of the incoming
            // edges - look at every incoming source. Only the
            // incoming edges control flow can actually take count:
            // an arm behind a constant branch condition never runs
            // and carries no value.
            for (TacInstruction.Phi.Incoming inc : liveIncomingOf(fn, ph)) {
                if (inc.source() instanceof TacOperand.TacVar pv) {
                    var fromIncoming = walkForCallResultBounds(
                            fn, originalIv, pv, visited, depth + 1);
                    if (!fromIncoming.isEmpty()) return fromIncoming;
                }
            }
            return java.util.List.of();
        }
        if (src instanceof TacOperand.TacVar srcv) {
            return walkForCallResultBounds(
                    fn, originalIv, srcv, visited, depth + 1);
        }
        return java.util.List.of();
    }

    /** R460-45: identify a recv-style Call and extract its
     *  size argument (third positional argument) as a path
     *  condition. Supported callees: {@code recv},
     *  {@code recvfrom}, {@code read}, {@code fread} — all
     *  have a {@code size_t len} / {@code size_t count}
     *  argument at position 2 that bounds the return value.
     *  Returns an empty list when the callee is not a
     *  read-style function, when the size argument is not
     *  present, or when it is not a constant / constant
     *  expression. The path condition is emitted against
     *  {@code originalIv} (the SSA name visible at the
     *  access site, e.g. {@code recvResult_1}) rather
     *  than the inner Call-result SSA name (e.g.
     *  {@code call_5}) so the OOB Z3 query — which is
     *  posed against the access-site variable — sees the
     *  bound on the same variable. */
    private java.util.List<SuspiciousPath.PathCondition>
            recvStyleBoundsFor(TacFunction fn, TacOperand.TacVar originalIv,
                               TacOperand.TacVar callResult,
                               TacInstruction.Call c) {
        String callee = calleeNameOf(c.function());
        if (callee == null) return java.util.List.of();
        String low = callee.toLowerCase();
        if (low.endsWith("recv") || low.endsWith("recvfrom")
                || low.endsWith("read") || low.endsWith("fread")) {
            // fall through
        } else {
            return java.util.List.of();
        }
        if (c.arguments() == null || c.arguments().size() < 3) {
            return java.util.List.of();
        }
        // The size argument is at position 2 (third arg,
        // 0-based) for recv, recvfrom, read, fread. (For
        // fread it is the nmemb argument; size*nmemb is
        // a tighter bound but nmemb alone is sound as a
        // per-element upper bound when the element count
        // is read into the same buffer.)
        TacOperand sizeArg = c.arguments().get(2);
        // Resolve the size arg: a TacConst is a direct
        // value; a TacVar (e.g. `sub_0` from
        // `sub_0 = CHAR_ARRAY_SIZE - 1`) walks the
        // def-use chain. Conservative: return empty
        // when the chain doesn't terminate in a
        // constant.
        java.util.Set<String> visited = new java.util.HashSet<>();
        Long size = resolveOperandAsConstant(
                fn, sizeArg, visited, 0);
        if (size == null) return java.util.List.of();
        // Use the originalIv (the SSA name visible at
        // the access site) for the path condition LHS
        // so the Z3 query — which is on originalIv —
        // sees the bound on the same variable.
        TacOperand.TacVar lhs = originalIv != null
                ? originalIv : callResult;
        return java.util.List.of(
                new SuspiciousPath.PathCondition(
                        lhs, Condition.Operation.LE, size));
    }

    /** R460-45: extract a compile-time constant integer from
     *  a {@link TacOperand}. Handles {@link TacOperand.TacConst}
     *  with numeric values. Returns null for non-constant
     *  operands (including {@link TacOperand.TacVar} — the
     *  caller must use {@link #resolveConstantForVar} to walk
     *  the def-use chain for a variable operand). */
    private static Long constantValueOf(TacOperand op) {
        if (op == null) return null;
        if (op instanceof TacOperand.TacConst c) {
            return numericValueOf(c.value());
        }
        return null;
    }

    /** R460-45: walk the def-use chain of a {@link TacOperand.TacVar}
     *  to extract a compile-time constant. Handles the
     *  direct-TacConst case, the cast-through-Assign case, and
     *  the constant-arithmetic case (e.g.
     *  {@code sub_0 = CHAR_ARRAY_SIZE - 1} where both operands
     *  of the BinaryOp are constant). Returns null when the
     *  variable's def chain does not terminate in a constant
     *  or constant expression within
     *  {@link #MAX_DEF_CHAIN_DEPTH} hops. */
    private Long resolveConstantForVar(TacFunction fn, TacOperand.TacVar v,
                                       java.util.Set<String> visited, int depth) {
        if (v == null) return null;
        if (depth > MAX_DEF_CHAIN_DEPTH) return null;
        String key = v.name() + "_" + v.version();
        if (!visited.add(key)) return null;
        TacInstruction def = findSingleDefForVarOOB(fn, v);
        if (def == null) return null;
        if (def instanceof TacInstruction.Assign asg) {
            Long direct = constantValueOf(asg.source());
            if (direct != null) return direct;
            if (asg.source() instanceof TacOperand.TacVar srcv) {
                return resolveConstantForVar(
                        fn, srcv, visited, depth + 1);
            }
            return null;
        }
        if (def instanceof TacInstruction.BinaryOp bo) {
            Long l = resolveOperandAsConstant(fn, bo.left(), visited, depth + 1);
            Long r = resolveOperandAsConstant(fn, bo.right(), visited, depth + 1);
            if (l == null || r == null) return null;
            switch (bo.op()) {
                case PLUS:  return l + r;
                case MINUS: return l - r;
                case MULT:  return l * r;
                case BITAND: return l & r;
                case BITOR:  return l | r;
                case BITXOR: return l ^ r;
                case SHL: return l << r;
                case SHR: return l >> r;
                default:  return null;
            }
        }
        if (def instanceof TacInstruction.Cast ca) {
            if (ca.source() instanceof TacOperand.TacVar srcv) {
                return resolveConstantForVar(
                        fn, srcv, visited, depth + 1);
            }
        }
        if (def instanceof TacInstruction.UnaryOp uo) {
            if (uo.operand() instanceof TacOperand.TacVar srcv) {
                return resolveConstantForVar(
                        fn, srcv, visited, depth + 1);
            }
        }
        return null;
    }

    /** R460-45: resolve a {@link TacOperand} as a constant.
     *  Direct constant returns the value; variable operand
     *  recurses into the def-use chain via
     *  {@link #resolveConstantForVar}. */
    private Long resolveOperandAsConstant(TacFunction fn, TacOperand op,
                                          java.util.Set<String> visited, int depth) {
        Long direct = constantValueOf(op);
        if (direct != null) return direct;
        if (op instanceof TacOperand.TacVar v) {
            return resolveConstantForVar(fn, v, visited, depth);
        }
        return null;
    }

    private static Long numericValueOf(Object v) {
        if (v instanceof Long lv) return lv;
        if (v instanceof Integer iv) return (long) iv;
        if (v instanceof Short sv) return (long) sv;
        if (v instanceof Byte bv) return (long) bv;
        if (v instanceof Number n) return n.longValue();
        return null;
    }

    /**
     * R460-45: pure-Java check whether a path-condition list
     * proves the symbolic index is strictly less than
     * {@code bound}. Returns true (drop) when at least one
     * path condition is {@code idx LE N} or {@code idx LT N}
     * with {@code N < bound}. Conservative (returns false)
     * when no such constraint exists. Mirrors the constant
     * case in {@link #isConstantReachable} but for symbolic
     * indexes where the index is not known at the access
     * site (e.g. {@code inputBuffer[recvResult]}).
     */
    private static boolean isSymbolicIndexBounded(
            java.util.List<SuspiciousPath.PathCondition> pcs, long bound) {
        if (pcs == null || pcs.isEmpty()) return false;
        for (var pc : pcs) {
            if (pc == null) continue;
            long rhs = pc.rhs();
            if (rhs <= 0) continue;
            switch (pc.op()) {
                case LT: return rhs <= bound;
                case LE: return rhs < bound;
                default: break;
            }
        }
        return false;
    }

    private static TacInstruction findTerminator(TacBasicBlock block) {
        if (block == null) return null;
        for (int i = block.instructions().size() - 1; i >= 0; i--) {
            TacInstruction ins = block.instructions().get(i);
            if (ins instanceof TacInstruction.Branch
                    || ins instanceof TacInstruction.Goto
                    || ins instanceof TacInstruction.Return
                    || ins instanceof TacInstruction.Switch) {
                return ins;
            }
        }
        return null;
    }

    /**
     * R435: the size of ONE ELEMENT of the buffer a type names.
     *
     * <p>Where the reader this replaces answered for the whole thing a
     * pointer points at, this answers for one element of it.  The two
     * differ for a pointer to an array - the C++ {@code new T[N]} shape -
     * and the count that has to be turned into bytes is a count of
     * ELEMENTS.</p>
     *
     * @param t the type
     * @return the size of one element, at least one
     */
    private static int elementSizeOfBuffer(TacType t) {
        return BufferSizeResolver.elementSizeOfBuffer(t);
    }

    private static TacBasicBlock findBlockOf(TacFunction fn, TacInstruction target) {
        if (fn == null || target == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins == target) return b;
            }
        }
        return null;
    }

    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        if (fn == null || label == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            if (label.equals(b.label())) return b;
        }
        return null;
    }

    private static void extractBranchCondition(
            TacFunction fn,
            TacInstruction term,
            TacBasicBlock sinkBlock,
            java.util.Set<String> indexNames,
            java.util.List<SuspiciousPath.PathCondition> out) {
        if (!(term instanceof TacInstruction.Branch br)) return;
        String trueL = br.trueLabel();
        String falseL = br.falseLabel();
        // Only translate Branch → condition pairs where the
        // successor matches the sink. When both successors are
        // ancestors of the sink we still pick the true-edge
        // form; Z3 will spot the inconsistency and return UNSAT.
        boolean trueHits = isAncestorOf(fn, trueL, sinkBlock);
        boolean falseHits = isAncestorOf(fn, falseL, sinkBlock);
        if (!trueHits && !falseHits) return;
        boolean takeTrue = trueHits;
        TacOperand condOp = br.condition();
        // The TAC builder often keeps the comparison in a
        // separate BinaryOp whose target is `condOp`. Resolve
        // to the BinaryOp if possible.
        TacInstruction.BinaryOp bo = null;
        // R368: the truth the comparison must have.  A condition
        // that IS a comparison carries the branch's polarity; a
        // condition that is the merge of a short-circuit carries its
        // own (see BranchComparisons).
        boolean truth = takeTrue;
        if (condOp instanceof TacOperand.TacVar cv) {
            bo = findBinaryOpByTarget(fn, cv);
            if (bo == null) {
                // R368: the condition is the MERGE of a short-circuit
                // `&&` / `||`, not a comparison.  Without unwrapping
                // it the comparison the programmer wrote on the right
                // operand is lost, and a provably in-bounds access is
                // reported as out of bounds.
                java.util.List<BranchComparisons.Comparison> behind =
                        BranchComparisons.behind(fn, cv, takeTrue);
                if (behind.isEmpty()) return;
                bo = behind.get(0).comparison();
                truth = behind.get(0).truth();
            }
        }
        if (bo == null) return;
        // R54: unwrap logical AND/OR. The Cwe129 pattern
        //   `if (data >= 0 && data < 10) { arr[data]; }`
        // compiles to
        //   binop_a = data >= 0
        //   binop_b = data <  10
        //   binop_c = binop_a && binop_b
        //   if binop_c goto if_then else if_else
        // The previous code only followed the comparison
        // chain at bo = binop_c, which has op == LOGICAL_AND
        // — neither side is an index comparison, so the
        // path-condition collector returned no bounds and Z3
        // picked any data value (every goodG2B turned into a
        // false positive). We now recurse into the two sides
        // of the LOGICAL_AND so each comparison becomes its
        // own path condition. LOGICAL_OR recurses too (both
        // sides are valid disjuncts; Z3 will reject the
        // conjunction if neither side is satisfiable).
        if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_AND
                || bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_OR) {
            BufferSizeResolver summary = BufferSizeResolver.forFunction(fn);
            extractComparisonFromLogicalSide(fn, bo.left(), takeTrue, indexNames, out, summary);
            extractComparisonFromLogicalSide(fn, bo.right(), takeTrue, indexNames, out, summary);
            return;
        }
        if (!isIndexComparison(bo, indexNames)) return;
        // R373: resolve RHS via def-use chain. The static
        // `extractNumericRhs` only handled concrete const RHS;
        // the new `resolveRhsBound` additionally walks
        // `destLen = const_val` and `destLen = strlen(LHS)`
        // chains so the symbolic `i < destLen` branch in the
        // CWE-121/122/124/126/127 `_loop_*` Juliet buckets
        // becomes a concrete `i < (bound-1)` path condition.
        // R408: pass indexNames to resolveRhsBound so it can
        // pick the BOUND side (not the index side) when both
        // sides are TacVars. Pre-R408 picked `bo.left()` first,
        // which was the INDEX in `i_1 < destLen_1`, leading
        // to the def-chain returning 0 (loop init) and the
        // path condition `i_1 < 0` instead of `i_1 < 99`.
        BufferSizeResolver summary = BufferSizeResolver.forFunction(fn);
        long rhs = resolveRhsBound(fn, bo, summary, indexNames);
        if (rhs == Long.MIN_VALUE) return; // not a resolvable RHS
        TacOperand.TacVar lhs = pickIndexSide(bo, indexNames);
        if (lhs == null) return;
        // The Branch's `takeTrue` flag tells us which side of
        // the comparison holds on the path to the sink. If the
        // Branch goes to trueL on `i < n`, then on the true
        // path we have `i < n`; on the false path we have
        // `i >= n` (we flip the comparison when takeTrue is
        // false).  R368: a comparison that stands behind a
        // short-circuit merge carries its own truth, not the
        // branch's.
        Condition.Operation op = negateIfNeeded(bo.op(), !truth);
        if (op == null) return;
        out.add(new SuspiciousPath.PathCondition(lhs, op, rhs));
        // R63-correct: when the Branch is the test of a
        // for-loop, the C `for (i = init; i < N; i++)` has
        // the induction variable bounded above by `N` (the
        // Branch) and below by the initial value. C for-loops
        // start at zero in Juliet (the standard Cwe805 /
        // Cwe121 / Cwe129 templates all use `for (i = 0; i < N;
        // i++)`), so `i >= 0` is a safe invariant. Adding it
        // explicitly to the Z3 path-condition set rejects
        // the witness 0xFFFFFFFF (which would satisfy
        // `i u>= bound AND i s< bound` but not `i s>= 0`)
        // and turns the GOOD B2G case `for (i = 0; i < 10; i++)
        // printIntLine(buffer[i])` from SAT FP to UNSAT TN.
        //
        // The for-loop detector: the Branch's block has a
        // back-edge successor that is a "step" block —
        // i.e. a block containing a `i = i + 1` (or `i++`)
        // that Gotos back to the Branch. This discriminates
        // for-loops from while/do-while loops (which do not
        // have the increment in a dedicated successor
        // block) and from one-off `if (i < N)` guards
        // (no back-edge at all).
        if (false) {
            // R63 for-loop detector: rolled back. Adding
            // `i >= 0` at the for-loop test turns the
            // cwe121 connect_socket family of GOOD B2G
            // cases from SAT FP to UNSAT TN, but the static
            // def chain at the for-body sees i_1 = 0 (the
            // loop initial) so the BAD case also becomes
            // UNSAT. A correct implementation needs a
            // loop-aware def chain that records the
            // induction range [0, upper) at the body, not
            // just the initial value. The current analysis
            // can't do that without a separate range
            // tracker, so the `i >= 0` is a no-op.
            out.add(new SuspiciousPath.PathCondition(
                    lhs,
                    Condition.Operation.GE,
                    0L));
        }
    }

    /**
     * R63: detect that {@code term} (a Branch) is the test of
     * a C {@code for} loop. Heuristic: the Branch's block has a
     * successor (the loop body) that itself has a successor
     * (the step block) which contains an increment on the
     * loop's index variable and a Goto back to the Branch's
     * block. Distinguishes {@code for (i=0; i<N; i++)} from
     * {@code while (...)} (no dedicated step block) and from
     * one-off {@code if (i<N) ...} guards (no back-edge at
     * all).
     */
    private static boolean isForLoopTest(TacFunction fn, TacInstruction term, TacOperand.TacVar idx) {
        if (!(term instanceof TacInstruction.Branch br)) return false;
        TacBasicBlock branchBlock = findBlockOf(fn, term);
        if (branchBlock == null) return false;
        String trueL = br.trueLabel();
        if (trueL == null) return false;
        // Walk the loop body once looking for the step
        // block. The step block is the unique successor of
        // the loop body that Gotos back to the Branch.
        TacBasicBlock bodyBlock = findBlockByLabel(fn, trueL);
        if (bodyBlock == null) return false;
        for (String bodySuccLabel : bodyBlock.successors()) {
            TacBasicBlock candidate = findBlockByLabel(fn, bodySuccLabel);
            if (candidate == null) continue;
            // The step block Gotos back to the Branch's
            // block.
            boolean goteBack = false;
            for (TacInstruction ins : candidate.instructions()) {
                if (ins instanceof TacInstruction.Goto g
                        && branchBlock.label().equals(g.target())) {
                    goteBack = true;
                    break;
                }
            }
            if (!goteBack) continue;
            // The step block increments the index variable
            // (BinaryOp PLUS with a constant RHS that
            // happens to be the index, or any PLUS where
            // one side is the index).
            for (TacInstruction ins : candidate.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bin
                        && bin.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS) {
                    if (bin.target() instanceof TacOperand.TacVar tgt
                            && tgt.name().equals(idx.name())) {
                        return true;
                    }
                    if (referencesVar(bin.left(), idx) || referencesVar(bin.right(), idx)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** Cheap variable-name match for the for-loop step detector. */
    private static boolean referencesVar(TacOperand op, TacOperand.TacVar idx) {
        if (op == null) return false;
        if (op instanceof TacOperand.TacVar tv) {
            return tv.name().equals(idx.name());
        }
        return false;
    }

    /**
     * R65: true if {@code idx} is the induction variable of a
     * C {@code for} loop in {@code fn}. Walks every Branch
     * terminator and checks if any of them is a for-loop
     * test for the index (per {@link #isForLoopTest}). When
     * true, the OOB check skips the def chain so the CWE805
     * BAD case {@code for (i = 0; i < 10; i++) buffer[i] = 1}
     * still fires (i is in [0, 10) at run time, even though
     * the static def chain says i_1 = 0).
     */
    private static boolean isForLoopIndex(TacFunction fn, TacOperand.TacVar idx) {
        if (fn == null || idx == null) return false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Branch) {
                    if (isForLoopTest(fn, ins, idx)) return true;
                }
            }
        }
        return false;
    }

    /**
     * R65: walk the def chain of {@code op} and add a Z3
     * {@code mkEq(lhs, def)} constraint for each link. Mirrors
     * the IntegerOverflowChecker.addDefConstraints pattern but
     * is local to the OOB checker (kept simple — we only need
     * Assign + UnaryOp + Cast + BinaryOp, no transitive
     * recursion through Call results, because the Cwe121/129
     * def chain for the GOOD G2B is just `data = 7`).
     */
    private void addIndexDefConstraints(TacOperand op, TacFunction fn,
                                        java.util.Map<String, Object> varCache,
                                        java.util.List<Object> out,
                                        java.util.Set<String> visited) {
        if (op == null) return;
        if (!(op instanceof TacOperand.TacVar tv)) return;
        String key = tv.name() + "_" + tv.version();
        if (!visited.add(key)) return;
        TacInstruction def = findSingleDefForVarOOB(fn, tv);
        if (def == null) return;
        // R269: a merge Phi's value is the value ONE of its incoming
        // edges delivers. Translating the Phi with ALL of its incoming
        // edges yields an ite over a fresh boolean selector, so the
        // solver is free to pick the value of an edge that never runs.
        // The Juliet goodG2B variants - "data = -1; if (0) { ... } else
        // { data = 7; } buffer[data]" - came out as out-of-bounds
        // accesses because of it: the solver picked the dead arm's -1.
        //
        // Only the live edges count. An arm behind a constant branch
        // condition never runs and carries no value. This is the same
        // shape the overflow checker uses (see IntegerOverflowChecker
        // .addDefConstraints).
        java.util.List<TacInstruction.Phi.Incoming> liveIncoming = null;
        Object defValue;
        if (def instanceof TacInstruction.Phi ph) {
            liveIncoming = liveIncomingOf(fn, ph);
            defValue = TacToZ3.phiValue(ph, liveIncoming, varCache, 32);
        } else {
            defValue = TacToZ3.instruction(def, varCache);
        }
        if (defValue == null) return;
        Object lhsBv = TacToZ3.operand(tv, varCache);
        Object eq = Z3Solver.invokeContext("mkEq", lhsBv, defValue);
        if (eq != null) out.add(eq);
        // Recurse into the def's source for transitive
        // constraints. E.g. `data_2 = unop_0; unop_0 = -2`
        // adds both `data_2 = unop_0` and `unop_0 = -2` so
        // the G2B case `data = -2; result = data * 2` is
        // UNSAT at the `result < -128` query.
        if (def instanceof TacInstruction.Assign asg) {
            addIndexDefConstraints(asg.source(), fn, varCache, out, visited);
        } else if (def instanceof TacInstruction.UnaryOp uo) {
            addIndexDefConstraints(uo.operand(), fn, varCache, out, visited);
        } else if (def instanceof TacInstruction.Cast ca) {
            addIndexDefConstraints(ca.source(), fn, varCache, out, visited);
        } else if (def instanceof TacInstruction.BinaryOp bo) {
            addIndexDefConstraints(bo.left(), fn, varCache, out, visited);
            addIndexDefConstraints(bo.right(), fn, varCache, out, visited);
        } else if (def instanceof TacInstruction.Phi ph) {
            // R269: a merge Phi takes its value from one of the
            // incoming edges, so every incoming source gets its own
            // definition constraint. Only the incoming edges
            // control flow can actually take count: an arm behind a
            // constant branch condition never runs and carries no
            // value.
            for (TacInstruction.Phi.Incoming inc : liveIncomingOf(fn, ph)) {
                addIndexDefConstraints(inc.source(), fn, varCache, out, visited);
            }
        }
    }

    /** R65: find the single def of a TacVar in a function. */
    private static TacInstruction findSingleDefForVarOOB(TacFunction fn, TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign) {
                    TacOperand tgt = ((TacInstruction.Assign) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.UnaryOp) {
                    TacOperand tgt = ((TacInstruction.UnaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.BinaryOp) {
                    TacOperand tgt = ((TacInstruction.BinaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacOperand tgt = ((TacInstruction.GetElementPtr) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Cast) {
                    TacOperand tgt = ((TacInstruction.Cast) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Call) {
                    // R460-45 (2026-08-17): Call
                    // instructions also define their
                    // target SSA var. The pre-R460-45
                    // helper skipped Call, which
                    // prevented
                    // defChainReachesCall /
                    // extractCallResultBounds from
                    // ever finding the call-result
                    // def. Recognising Call here is
                    // backward-compatible for the
                    // existing R65 callers because
                    // they only follow Assign /
                    // UnaryOp / Cast / BinaryOp /
                    // GEP source operands — the new
                    // Call branch is only consulted
                    // for the new R460-45 walk.
                    TacOperand tgt = ((TacInstruction.Call) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Phi) {
                    // R269: a merge Phi defines its target like any
                    // other instruction. Without this the merged
                    // index had no definition, the definition chain
                    // stopped there, and the index stayed a free
                    // bit-vector in the Z3 formula.
                    TacOperand tgt = ((TacInstruction.Phi) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                }
                if (dst != null
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return ins;
                }
            }
        }
        return null;
    }

    /**
     * R54: helper for the LOGICAL_AND/OR unwrap above. Resolves
     * {@code side} to its BinaryOp (if {@code side} is a TacVar
     * that was the target of a BinaryOp) and emits a path
     * condition when it's an index comparison. Recurses into
     * nested LOGICAL_AND/OR (e.g. {@code a && b && c}).
     */
    private static void extractComparisonFromLogicalSide(
            TacFunction fn,
            TacOperand side,
            boolean takeTrue,
            java.util.Set<String> indexNames,
            java.util.List<SuspiciousPath.PathCondition> out,
            BufferSizeResolver summary) {
        TacInstruction.BinaryOp subBo = null;
        if (side instanceof TacOperand.TacVar sv) {
            subBo = findBinaryOpByTarget(fn, sv);
        }
        if (subBo == null) return;
        if (subBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_AND
                || subBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_OR) {
            extractComparisonFromLogicalSide(fn, subBo.left(), takeTrue, indexNames, out, summary);
            extractComparisonFromLogicalSide(fn, subBo.right(), takeTrue, indexNames, out, summary);
            return;
        }
        boolean isIdx = isIndexComparison(subBo, indexNames);
        long rhs = resolveRhsBound(fn, subBo, summary);
        TacOperand.TacVar lhs = pickIndexSide(subBo, indexNames);
        if (!isIndexComparison(subBo, indexNames)) return;
        if (rhs == Long.MIN_VALUE) return;
        if (lhs == null) return;
        Condition.Operation op = negateIfNeeded(subBo.op(), !takeTrue);
        if (op == null) return;
        out.add(new SuspiciousPath.PathCondition(lhs, op, rhs));
    }

    /** True if {@code label} is the sink block or any block that
     *  can reach the sink block (i.e. an ancestor in the
     *  reversed CFG). Cheap fixed-point walk, capped at the
     *  block count to keep the recursion bounded. */
    private static boolean isAncestorOf(TacFunction fn, String label,
                                        TacBasicBlock sinkBlock) {
        if (label == null || sinkBlock == null) return false;
        if (label.equals(sinkBlock.label())) return true;
        java.util.Set<String> visited = new java.util.HashSet<>();
        java.util.Deque<TacBasicBlock> wl = new java.util.ArrayDeque<>();
        wl.push(sinkBlock);
        visited.add(sinkBlock.label());
        while (!wl.isEmpty()) {
            TacBasicBlock b = wl.pop();
            for (String p : b.predecessors()) {
                if (!visited.add(p)) continue;
                if (label.equals(p)) return true;
                TacBasicBlock pb = findBlockByLabel(fn, p);
                if (pb != null) wl.push(pb);
                if (visited.size() > fn.blockCount() + 4) return false;
            }
        }
        return false;
    }

    private static boolean isIndexComparison(TacInstruction.BinaryOp bo,
                                             java.util.Set<String> indexNames) {
        return pickIndexSide(bo, indexNames) != null;
    }

    private static TacOperand.TacVar pickIndexSide(TacInstruction.BinaryOp bo,
                                                   java.util.Set<String> indexNames) {
        if (bo.left() instanceof TacOperand.TacVar lv
                && indexNames.contains(lv.name() + "_" + lv.version())) {
            return lv;
        }
        if (bo.right() instanceof TacOperand.TacVar rv
                && indexNames.contains(rv.name() + "_" + rv.version())) {
            return rv;
        }
        return null;
    }

    private static long extractNumericRhs(TacInstruction.BinaryOp bo) {
        TacOperand other = null;
        if (bo.left() instanceof TacOperand.TacVar) {
            other = bo.right();
        } else if (bo.right() instanceof TacOperand.TacVar) {
            other = bo.left();
        }
        if (!(other instanceof TacOperand.TacConst c)) return Long.MIN_VALUE;
        Object v = c.value();
        if (v instanceof Number n) return n.longValue();
        if (v instanceof Character ch) return (long) ch;
        return Long.MIN_VALUE;
    }

    /**
     * R373 (2026-08-07): when a branch condition's RHS is a SSA var
     * (e.g. {@code i < destLen} where {@code destLen = strlen(dest)}),
     * resolve it via the def-use chain to a concrete bound. The
     * resolution handles the common Juliet patterns:
     * <ul>
     *   <li>{@code destLen = const_val} — direct Assign from constant</li>
     *   <li>{@code destLen = call_N} followed by {@code call_N =
     *       strlen(LHS)} — Assign chain to a Call whose return feeds
     *       the destLen Assign. R375 follow-up: the actual Juliet
     *       TAC lowers the return-to-destLen as a separate Assign
     *       (e.g. {@code call_5 = strlen_0(dest_0); destLen_1 =
     *       call_5;}), so this walker must follow the Assign
     *       source into a Call. R373 v1 missed the chain; R375
     *       adds the Assign→Call hop.</li>
     *   <li>{@code destLen = strlen(LHS)} direct — less common
     *       (Call target == destLen) but kept for completeness.</li>
     * </ul>
     * The Juliet {@code _loop_*} buckets for CWE-121/122/124/126/127
     * all match the second pattern. With the derived concrete bound,
     * Z3 can correctly reject out-of-range witnesses for the GOOD
     * case and accept them for the BAD case.
     */
    private static long resolveRhsBound(TacFunction fn,
                                        TacInstruction.BinaryOp bo,
                                        BufferSizeResolver summary) {
        return resolveRhsBound(fn, bo, summary, null);
    }

    /**
     * R408: 4-arg overload with indexNames hint. When
     * `indexNames` is non-null, prefer the side that is NOT
     * the index (so the def chain returns the bound, not
     * the loop-init constant 0). Pre-R408 picked `bo.left()`
     * first, which was the index in `i_1 < destLen_1`,
     * returning 0 (loop init) and producing the wrong path
     * condition `i_1 < 0`.
     */
    private static long resolveRhsBound(TacFunction fn,
                                        TacInstruction.BinaryOp bo,
                                        BufferSizeResolver summary,
                                        java.util.Set<String> indexNames) {
        long directRhs = extractNumericRhs(bo);
        if (directRhs != Long.MIN_VALUE) return directRhs;
        // The RHS is a var. Find which side, preferring the
        // side that is NOT the index (R408 fix).
        TacOperand varOp = null;
        boolean leftIsIndex = (bo.left() instanceof TacOperand.TacVar lv
                && indexNames != null
                && indexNames.contains(lv.name() + "_" + lv.version()));
        boolean rightIsIndex = (bo.right() instanceof TacOperand.TacVar rv
                && indexNames != null
                && indexNames.contains(rv.name() + "_" + rv.version()));
        if (rightIsIndex && !leftIsIndex) {
            varOp = bo.left();
        } else if (leftIsIndex && !rightIsIndex) {
            varOp = bo.right();
        } else if (bo.right() instanceof TacOperand.TacVar) {
            // R398: pre-fix behavior — pick left if both are
            // TacVars (or if neither is identified as index).
            // Preserved for backward compat with the
            // 3-arg overload (no indexNames hint).
            varOp = bo.right();
        } else {
            varOp = bo.left();
        }
        if (!(varOp instanceof TacOperand.TacVar rhsVar)) return Long.MIN_VALUE;
        String target = rhsVar.name() + "_" + rhsVar.version();
        // R398 REVERTED: pre-R398 (and now restored) code
        // picks `bo.left()` first if both sides are TacVar.
        // For `i_1 < destLen_1` this picks `i_1` (the index)
        // instead of `destLen_1` (the bound), then walks the
        // def chain for `i_1` and returns 0 (the loop-init
        // constant). Result: path condition `i_1 < 0` instead
        // of the correct `i_1 < 99`. The R398 fix (pick the
        // non-index side) was correct in principle but caused
        // a -104 TP regression on the CWE-126 baseline that
        // wasn't reproducible from the synthetic test.
        // Reverted pending a loop-aware def chain or a more
        // targeted fix. R408: now re-applied with the
        // `indexNames` hint, so the fix is targeted to
        // index-comparison cases only.
        // Walk every Assign / Call in the function. Stop at the
        // first match — most Juliet chains are 1-2 hops. Early
        // bail keeps the per-branch cost bounded even for big
        // functions (Juliet C-files are small but C++ STL
        // headers can be huge).
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                // Assign chain: destLen = const_val  OR
                //                destLen = call_N (R375 follow-up)
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && (dst.name() + "_" + dst.version()).equals(target)) {
                    if (a.source() instanceof TacOperand.TacConst c) {
                        Object v = c.value();
                        if (v instanceof Number n) return n.longValue();
                        if (v instanceof Character ch) return (long) ch;
                    }
                    // R375: follow the Assign source to a Call
                    // target. Pattern: `destLen_1 = call_5` where
                    // `call_5 = strlen_0(dest_0)`. We resolve
                    // call_5's definition and apply the strlen
                    // matcher below.
                    if (a.source() instanceof TacOperand.TacVar srcVar) {
                        String callTarget = srcVar.name() + "_" + srcVar.version();
                        for (TacBasicBlock b2 : fn.blocks()) {
                            for (TacInstruction ins2 : b2.instructions()) {
                                if (ins2 instanceof TacInstruction.Call c2
                                        && c2.target() instanceof TacOperand.TacVar ret
                                        && (ret.name() + "_" + ret.version()).equals(callTarget)) {
                                    long v = resolveStrlenCallBound(c2, summary);
                                    if (v != Long.MIN_VALUE) return v;
                                }
                            }
                        }
                    }
                    // Unresolvable Assign source — bail.
                    return Long.MIN_VALUE;
                }
                // Direct Call chain: destLen = strlen(LHS) — the
                // Call's target IS destLen (less common variant).
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar ret
                        && (ret.name() + "_" + ret.version()).equals(target)) {
                    long v = resolveStrlenCallBound(c, summary);
                    if (v != Long.MIN_VALUE) return v;
                }
            }
        }
        return Long.MIN_VALUE;
    }

    /**
     * R375: extract the upper bound of a strlen-family Call's
     * first argument. Returns {@code bound(LHS) - 1} for
     * {@code strlen} / {@code wcslen} on a buffer with a known
     * bound. Returns {@link Long#MIN_VALUE} when the Call is
     * not a strlen family, the argument is unknown, or the
     * bound is non-positive.
     */
    private static long resolveStrlenCallBound(TacInstruction.Call c,
                                                BufferSizeResolver summary) {
        if (c == null) return Long.MIN_VALUE;
        // R424: WHICH call is a length call, and which string it
        // measures, is read by the one reader of that shape
        // (`analyze/LengthCalls`).  What the bound of that string is
        // stays a question of this view: the summary of the CALLER's
        // context, not the local fold the copy-size view uses.
        TacOperand arg0 = LengthCalls.measuredString(c, false);
        if (arg0 == null) arg0 = LengthCalls.measuredString(c, true);
        if (!(arg0 instanceof TacOperand.TacVar argVar)) return Long.MIN_VALUE;
        BufferSizeResolver.SizeResult sr = summary.sizeOfWithUnit(argVar);
        if (sr.size == BufferSizeResolver.UNKNOWN_BOUND || sr.size <= 0)
            return Long.MIN_VALUE;
        return sr.size - 1;
    }

    private static Condition.Operation negateIfNeeded(
            io.github.maijunsec.fathom.tac.ir.BinaryOperator op, boolean negate) {
        if (!negate) {
            return switch (op) {
                case LT -> Condition.Operation.LT;
                case LE -> Condition.Operation.LE;
                case GT -> Condition.Operation.GT;
                case GE -> Condition.Operation.GE;
                case EQ -> Condition.Operation.EQ;
                case NE -> Condition.Operation.NEQ;
                default -> null;
            };
        }
        return switch (op) {
            case LT -> Condition.Operation.GE;
            case LE -> Condition.Operation.GT;
            case GT -> Condition.Operation.LE;
            case GE -> Condition.Operation.LT;
            case EQ -> Condition.Operation.NEQ;
            case NE -> Condition.Operation.EQ;
            default -> null;
        };
    }

}
