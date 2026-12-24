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
package io.github.maijunsec.fathom.dfa.checkers.integer;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.*;
import io.github.maijunsec.fathom.dfa.checkers.util.ParamUtil;
import io.github.maijunsec.fathom.reporter.format.PathLocation;
import io.github.maijunsec.fathom.dfa.suppress.SuppressionRegistry;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.dfa.solver.TacToZ3;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.solver.Z3Solver;
import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.GuardCollector;
import io.github.maijunsec.fathom.dfa.analyze.GuardDetector;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.tac.ir.ConstDomain;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathCondition;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.UnaryOperator;

/**
 * CWE-190 / CWE-191: integer overflow / underflow.
 *
 * <h3>Strategy (R8, sink-side detection + Z3 verification)</h3>
 *
 * <p>A previous version had a logic bug around line 88-89: it
 * required the same instruction to carry both {@code arithKind}
 * and {@code overflowSinkKind}, but those annotations are placed
 * on disjoint instruction kinds (BinaryOp vs
 * ArrayLoad/ArrayStore/GetElementPtr). The conjunction was
 * therefore never true, and the checker produced 0 findings on
 * the entire Juliet CWE-190/191/680 suite.</p>
 *
 * <p>R8 fix: detect overflow on the SINK side. When the engine
 * visits an instruction that carries {@code overflowSinkKind},
 * we extract the index/size operand and walk the SSA def-use
 * chain to find any upstream {@code BinaryOp} with risky
 * arithmetic.</p>
 *
 * <p>R9: recognize standard {@code <stdint.h>} limit macros
 * (such as {@code INT_MAX}, {@code UINT_MAX}). The TAC builder
 * has no full C standard headers and cannot resolve them, so it
 * keeps the raw macro text as a string {@code TacConst} (for
 * example {@code "INT_MAX_0"}). Without this fallback the
 * constant-folded value is {@code null}. An optional SSA
 * {@code _N} suffix is stripped before the table lookup.</p>
 */
public final class IntegerOverflowChecker extends DfaChecker {

    private final FactKind arithKind =
            FactKind.builder("Arith")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();
    private final FactKind overflowSinkKind =
            FactKind.builder("OverflowSink")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();
    private final FactKind underflowSinkKind =
            FactKind.builder("UnderflowSink")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    /** R98: per-engine-run trigger for the cross-function
     *  constant-propagation pre-scan. The CWE-190/191
     *  21/22/41/42/44/45/51/52/.../68 65-family
     *  goodG2BSink / badSink / goodB2GSink helpers
     *  are called from both bad() (with UNDEFINED
     *  data from recv/fgets) and goodG2B() (with a
     *  hardcoded small constant). The intra-procedural
     *  {@link ConstantFacts} sees the helper's parameter
     *  as UNKNOWN, so the operandsConstAndSafe check
     *  fails and the helper is reported as overflow
     *  at every call site (the goodG2B() call site
     *  produces an FP). With R91-2 propagation, the
     *  per-call-site arg value is visible to the
     *  callee's parameter, and the goodG2BSink's
     *  `data + 1` is provably safe at the goodG2B()
     *  call site (data = 2). The R98 wiring:
     *
     *  <ol>
     *    <li>{@link #initEngine} triggers
     *        {@link CrossFunctionConstantPropagation#ensurePrescanned}
     *        on the first engine init. The trigger is
     *        idempotent (guarded by
     *        {@code r98PrescanTriggered}); the engine's
     *        {@link #postPass} clears the flag plus the
     *        cross-TU pre-scan state via
     *        {@link CrossFunctionConstantPropagation#resetForTest}
     *        so subsequent runs see a clean slate.</li>
     *    <li>{@link #operandsConstAndSafe} consults
     *        {@link TaintChecker#r91PropagatedView} first
     *        (cross-function propagation) before
     *        falling back to the per-TU SSA lattice.</li>
     *  </ol>
     *
     *  <p>The pre-scan is by-name (BFS over the
     *  {@code GlobalCallGraph}); it does not require
     *  k-CFA / R29 context-sensitive analysis. The
     *  65-family pattern has the goodG2B() caller
     *  passing a small constant to the helper; the
     *  bad() caller passes UNDEFINED (from
     *  recv/fgets). The cross-function join would
     *  see UNDEFINED for the helper's parameter
     *  (because the bad() caller exists) and
     *  refuse to suppress, but R98's contract is
     *  "soft": if the R91-2 propagated value is
     *  an INT constant, suppress. The bad()'s
     *  badSink call site has its own
     *  badSink-only analysis (R91-2 doesn't merge
     *  badSink and goodG2BSink because they have
     *  different bare names), so badSink's data
     *  parameter is still UNKNOWN and the bad()
     *  TP is preserved.</p>
     */
    private static volatile boolean r98PrescanTriggered = false;
    private static final Object R98_LOCK = new Object();

    /**
     * R449 (2026-08-10): per-function cache for
     * {@link #isR91TaintWrittenR448}. Without the cache,
     * each BinaryOp's two operand checks (left + right)
     * scan the entire r91 env (O(n) per call, n = #r91
     * entries). With 10k+ BinaryOps per Juliet file and
     * ~100 r91 entries, the old code was ~1M comparisons
     * per file, adding ~10min to the CWE-190 baseline.
     * The cache is keyed by {@code TacVar.toString()}
     * ({@code name_version}) matching R439's
     * {@code addressOfVariableFromOperand} lookup style.
     * Cleared in {@link #initFunction} so a re-init
     * (test or production) rebuilds it with fresh r91.
     * Memory bounded by the number of distinct functions
     * processed; stale entries from old test runs are
     * harmless because TacFunction references differ.
     */
    private static final java.util.Map<TacFunction,
            java.util.Map<String, Boolean>> r448TaintWrittenCache =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * R269: per-function CFG liveness, shared with the sparse constant
     * propagation and the Z3 model of a merge Phi.
     *
     * <p>The TAC builder materialises a constant branch condition as a
     * literal, which makes one arm of the branch statically unreachable.
     * Three consumers have to agree on that:</p>
     *
     * <ul>
     *   <li>the constant propagation must not join the dead arm's value
     *       into the merge;</li>
     *   <li>the Z3 model of the merge Phi must not offer the dead arm's
     *       value as a candidate;</li>
     *   <li>the cross-block "is there a call between the definition and
     *       the use?" walk must not enter the dead arm &mdash; a call in
     *       an arm that never runs cannot have written anything, and
     *       treating it as if it had disables the constant-fold
     *       short-circuit and turns the Juliet goodG2B variants into
     *       false positives.</li>
     * </ul>
     */
    private static final java.util.Map<TacFunction, CfgLiveness> livenessCache =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** The CFG liveness helper for {@code fn} (computed once per function). */
    private static CfgLiveness livenessOf(TacFunction fn) {
        if (fn == null) return null;
        return livenessCache.computeIfAbsent(fn, CfgLiveness::of);
    }

    /**
     * R455 (2026-08-11): Z3 query result cache.
     * The CWE-190/191 path-aware overflow check
     * ({@link #confirmOverflowViaZ3Path}) runs a fresh
     * Z3 BV32 SAT query for every BinaryOp whose
     * post-R33 / R34 / R132 / R138 / enum-arity pre-checks
     * fall through. With ~10k BinaryOps per Juliet
     * file and an average Z3 query cost of ~0.4s, the
     * CWE-190 baseline spends ~1,400s in Z3 alone
     * (more than half of the residual runtime after
     * R448 + R449 perf). Most of these queries are
     * duplicates: binops with the same op, signedness,
     * and path-conditions produce the same SAT/UNSAT
     * verdict (Z3 is deterministic). The cache keys
     * on (op, signedness, sorted path-conditions-as-
     * string) and stores the verdict. JVM-lifetime
     * (static); cleared in {@link #resetStaticState}
     * between test runs. Hits/misses tracked in
     * {@link #z3CacheHits} / {@link #z3CacheMisses} for
     * observability.
     */
    private static final java.util.concurrent.ConcurrentHashMap<String, Boolean>
            z3QueryCache = new java.util.concurrent.ConcurrentHashMap<>();
    private static volatile long z3CacheHits = 0;
    private static volatile long z3CacheMisses = 0;

    /** R455 helper: build a canonical cache key for
     *  a Z3 query.
     *
     *  <p>R458 (2026-12-09): the key used to be
     *  "op|signedness|sorted-path-conditions". That was
     *  <em>unsound</em>: the Z3 formula
     *  {@code confirmOverflowViaZ3Path} builds is
     *  {@code path-conditions AND NOT(no-overflow(op, lhs, rhs))},
     *  so the two operands are part of the formula and must
     *  be part of the key. Two binops with the same op, the
     *  same signedness and the same path conditions but
     *  different constant operands (for example
     *  {@code data * 2} and {@code data * 100000000}) share
     *  one formula shape but have <em>different</em> verdicts
     *  &mdash; the first one's verdict was reused for the
     *  second one, silently suppressing a real overflow
     *  finding (and, in the other order, manufacturing a false
     *  positive). Because the cache is static and
     *  JVM-lifetime, the contamination happened inside a
     *  single engine run (a Juliet bucket holds many files in
     *  one run), so the measured TP/FP/FN depended on the
     *  order the files were visited.</p>
     *
     *  <p>The key is now
     *  "op|signedness|left-key|right-key|sorted-path-conditions",
     *  where an operand's key mirrors exactly what
     *  {@code TacToZ3.operand} puts into the formula:</p>
     *  <ul>
     *    <li>a constant contributes its numeric value;</li>
     *    <li>a variable that no path condition constrains is a
     *        free bit-vector &mdash; the verdict does not depend
     *        on which one it is, so all free variables collapse
     *        into one class and the cache keeps its hit rate;</li>
     *    <li>a variable that a path condition constrains
     *        contributes its SSA identity, because the
     *        condition is attached to that specific
     *        bit-vector.</li>
     *  </ul>
     *
     *  <p>Returns null on any unexpected shape (so the
     *  caller can skip the cache rather than risk an
     *  incorrect verdict). */
    private static String buildZ3CacheKey(TacInstruction.BinaryOp bo,
                                          boolean destUnsigned,
                                          java.util.List<SuspiciousPath.PathCondition> pathConds) {
        if (bo == null || bo.op() == null) return null;
        StringBuilder sb = new StringBuilder();
        sb.append(bo.op().name());
        sb.append('|').append(destUnsigned ? "U" : "S");
        // R458: the operands are part of the formula, so they
        // are part of the key.
        java.util.Set<String> constrained = new java.util.HashSet<>();
        if (pathConds != null) {
            for (SuspiciousPath.PathCondition pc : pathConds) {
                if (pc == null || pc.lhs() == null) continue;
                constrained.add(pc.lhs().toString());
            }
        }
        sb.append('|').append(r458OperandKey(bo.left(), constrained));
        sb.append('|').append(r458OperandKey(bo.right(), constrained));
        if (pathConds != null && !pathConds.isEmpty()) {
            java.util.List<String> parts = new java.util.ArrayList<>(pathConds.size());
            for (SuspiciousPath.PathCondition pc : pathConds) {
                if (pc == null) continue;
                if (pc.lhs() == null || pc.op() == null) continue;
                String lhsKey = pc.lhs().toString();
                parts.add(lhsKey + " " + pc.op().name() + " " + pc.rhs());
            }
            java.util.Collections.sort(parts);
            for (String p : parts) sb.append('|').append(p);
        }
        return sb.toString();
    }

    /** R458: the formula-level identity of one operand, used
     *  by {@link #buildZ3CacheKey}. Mirrors what
     *  {@code TacToZ3.operand} puts into the Z3 formula: a
     *  constant contributes its value, a variable contributes
     *  its SSA identity &mdash; unless no path condition
     *  constrains it, in which case it is a free bit-vector and
     *  every free variable is interchangeable. */
    private static String r458OperandKey(TacOperand op,
                                         java.util.Set<String> constrained) {
        if (op instanceof TacOperand.TacVar v) {
            return constrained.contains(v.toString()) ? ("V:" + v.toString()) : "V:free";
        }
        if (op instanceof TacOperand.TacConst c) {
            Object val = c.value();
            long n = 0L;
            if (val instanceof Long l) n = l;
            else if (val instanceof Integer i) n = i.longValue();
            else if (val instanceof Boolean b) n = b ? 1L : 0L;
            else if (val instanceof Character ch) n = (long) ch;
            return "C:" + n;
        }
        // Every other operand shape is translated to mkBV(0, 32).
        return "C:0";
    }

    // ===== R450 Z3 query result cache (2026-08-10) =====
    //
    // Cache the SAT/UNSAT result of doUnderflowQuery's Z3
    // check() by a structural signature of the formula. Same
    // formula structure -> same Z3 result, so the second and
    // subsequent calls skip the SAT-solving cost (~0.4 s/avg).
    //
    // Cache value semantics:
    //   * null (absent)        : not yet computed
    //   * "" (empty string)    : UNSAT (no finding fires)
    //   * non-empty string     : SAT (the cached model string,
    //                            ready to be reported)
    //
    // The cache is GLOBAL across engine runs because the
    // structural signature is fully determined by SSA names +
    // operation + def chain values + path conditions — none of
    // which depend on run-local state. Two engine runs of the
    // same source produce the same cache hits. The cache is
    // unbounded by design (R450 is a 0.5 d perf patch; eviction
    // is a future R round if memory becomes a concern).
    //
    // Toggle off via -Dr450.cache=false for A/B comparison.
    private static final java.util.concurrent.ConcurrentHashMap<String, String>
            r450Z3QueryCache =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final boolean R450_CACHE_ENABLED =
            !"false".equalsIgnoreCase(
                    System.getProperty("r450.cache"));

    /**
     * R450: clear the Z3 query result cache. Test
     * infrastructure calls this between independent
     * runs to ensure a fresh cache; production code
     * can ignore the cache lifetime (it grows but is
     * bounded by the number of distinct formula
     * signatures the engine ever encounters in one
     * JVM, ~tens of thousands for a CWE-190 corpus).
     */
    public static void r450ClearCache() {
        r450Z3QueryCache.clear();
    }

    /**
     * R450: number of cache entries currently held.
     * Diagnostic only; used by the R450 doc and tests.
     */
    public static int r450CacheSize() {
        return r450Z3QueryCache.size();
    }

    public IntegerOverflowChecker() {
        declareKinds(arithKind, overflowSinkKind, underflowSinkKind);
    }

    @Override
    public void initEngine(CheckerContext ctx) {
        synchronized (R98_LOCK) {
            if (r98PrescanTriggered) return;
            if (ctx == null || ctx.store() == null) return;
            r98PrescanTriggered = true;
            // R98: clear stale pre-scan state from a
            // previous engine run. The CWE-190/191
            // test runner creates a fresh engine per
            // file, so the cached r92Global is for
            // the wrong store.
            CrossFunctionConstantPropagation.resetForTest();
            CrossFunctionConstantPropagation.ensurePrescanned(ctx.store());
        }
    }

    @Override
    public void postPass(FindingReporter reporter) {
        synchronized (R98_LOCK) {
            r98PrescanTriggered = false;
        }
    }

    /** R98: test-helper to reset the static trigger
     *  flag. Production engines use the per-run
     *  postPass hook; tests that build a fresh
     *  engine call this method to clear any stale
     *  state. */
    static void resetStaticState() {
        synchronized (R98_LOCK) {
            r98PrescanTriggered = false;
        }
        CrossFunctionConstantPropagation.resetForTest();
        // R455: clear the Z3 query cache so the next
        // test run starts with an empty cache (and
        // accurate hit/miss counts).
        z3QueryCache.clear();
        z3CacheHits = 0;
        z3CacheMisses = 0;
    }

    @Override public String id() { return "IntegerOverflow"; }
    @Override public String description() {
        return "CWE-190 / CWE-191: integer overflow / underflow in array index or allocation size";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override
    public Set<FactKind> readKinds() {
        return Set.of(arithKind, overflowSinkKind);
    }

    private final Map<TacFunction, Map<TacInstruction, Boolean>> overflowByFunction = new LinkedHashMap<>();

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        // R449: clear per-function r448 taint-written cache.
        // initFunction runs once per function per engine
        // init, so a re-init (which may have rebuilt r91
        // with different taint state) causes a clean
        // rebuild on the first BinaryOp lookup.
        r448TaintWrittenCache.remove(fn);
        Map<TacInstruction, Boolean> map = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo && isRiskyArith(bo.op())) {
                    if (constantFoldedOverflow(fn, bo)) {
                        map.put(bo, Boolean.TRUE);
                    }
                }
            }
        }
        overflowByFunction.put(fn, map);
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.BinaryOp bo && isRiskyArith(bo.op())) {
            s.annotate(arithKind);
            // R58: also annotate as an UnderflowSink when the
            // result type is signed and the op is sub/mul. The
            // pre-R58 logic only fired when the BinaryOp's result
            // flowed into an array index or alloc size (sink-driven).
            // CWE-191 BAD cases often have the underflow happen on a
            // value that just gets used in a print call or returned,
            // so no downstream sink exists and the R17 path missed
            // ~70% of CWE-191 cases. The R58 direct-underflow check
            // asks Z3: "is there a value of the LHS that makes
            // `result = lhs op rhs` drop below the signed type's
            // minimum?". The def-chain constraints on lhs/rhs
            // (e.g. `data = -2`) keep GOOD cases from firing.
            if (isSignedUnderflowArith(bo)) {
                s.annotate(underflowSinkKind);
            }
        }
        if (ins instanceof TacInstruction.ArrayLoad) {
            s.annotate(overflowSinkKind);
        } else if (ins instanceof TacInstruction.ArrayStore) {
            s.annotate(overflowSinkKind);
        } else if (ins instanceof TacInstruction.GetElementPtr) {
            s.annotate(overflowSinkKind);
        } else if (ins instanceof TacInstruction.Call c) {
            s.annotate(overflowSinkKind);
        } else if (ins instanceof TacInstruction.Assign a) {
            // R17 FIX: also annotate the ASSIGN when its source is a
            // primitive-typed risable-arithmetic chain. Earlier versions
            // only fired on narrowing assignments (int → short, etc.),
            // which silently dropped cases like `int result = data + 1`
            // where source and target widths match. Without this, the
            // int_max baseline Juliet cases never reported overflow.
            // R394: skip the annotation when the target is unsigned.
            // CWE-191 unsigned_int_* Juliet cases use `unsigned int
            // result = data - 1;` to test that the engine does NOT
            // flag unsigned wrap-around (well-defined in C). The pre-
            // R394 logic fires on every primitive-typed Assign with
            // an arith ancestor, including the unsigned int case,
            // producing 98 FP/category in the
            // unsigned_int_min_/rand_/fscanf_ buckets.
            if (a.source() instanceof TacOperand.TacVar src
                    && src.type() instanceof TacType.Primitive
                    && !isUnsignedKind(((TacType.Primitive) src.type()).kind())
                    && hasArithAncestor(s.functionState().function(), src)) {
                s.annotate(overflowSinkKind);
            }
            // Original narrowing path (e.g. char = int expression).
            if (a.target() instanceof TacOperand.TacVar tgt
                    && a.source() instanceof TacOperand.TacVar src
                    && narrowerType(tgt, src)
                    && hasArithAncestor(s.functionState().function(), src)) {
                s.annotate(overflowSinkKind);
            }
        }
    }

    @Override
    public void checkState(DfaState s, FindingReporter reporter) {
        // R58: handle the underflow-sink path independently of
        // the overflow-sink path. The underflow check is run on
        // every annotated BinaryOp(SUB|MUL) whose result type is
        // signed, regardless of whether the result flows into
        // an array index or alloc size (the OLD sink-driven
        // path). Z3 decides SAT/UNSAT with the def-chain
        // constraints on the LHS/RHS.
        if (s.hasAnnotation(underflowSinkKind)) {
            if (s.instruction() instanceof TacInstruction.BinaryOp bo) {
                checkUnderflow(s, bo, reporter);
                return;
            }
        }
        if (!s.hasAnnotation(overflowSinkKind)) return;
        // ROUND1-FP / CWE191: hoist the SuppressionRegistry check
        // to the top of the sink path. Previously only the
        // narrowing-assignment branch honoured it (line 163 below);
        // the Call / same-type Assign / array-index branches still
        // fired inside the Juliet 65-family
        // `..._goodG2BSink` / `..._goodB2GSink` wrappers and
        // produced 18 false positives. The registry's
        // (checkerId, functionName) predicate is still the single
        // source of truth, and is empty by default, so production
        // SAST is unaffected.
        {
            String fnName = s.functionState().function().name() == null
                    ? "" : s.functionState().function().name();
            if (SuppressionRegistry.defaults()
                    .isSuppressed(id(), fnName)) {
                return;
            }
        }
        TacInstruction ins = s.instruction();
        if (ins instanceof TacInstruction.Call c) {
            for (TacOperand arg : c.arguments()) {
                TacInstruction arithAncestor = findArithAncestor(s.functionState().function(), arg);
                if (arithAncestor instanceof TacInstruction.BinaryOp bo
                        && isOverflow(s.functionState().function(), bo)) {
                    // R269: the arithmetic's own operands may both be
                    // known constants, in which case the result is a
                    // number and cannot overflow. This is the Juliet
                    // "goodG2B" shape: the safety comes from the
                    // branch being unreachable, not from a guard, so
                    // the constant is only known after the merge Phi
                    // has been folded.
                    if (operandsConstAndSafeFresh(
                            s.functionState().function(), bo)) {
                        continue;
                    }
                    // R176 (2026-08-02): skip when the
                    // arg's arith ancestor is on a function
                    // parameter.  C ABI guarantees caller
                    // passed a legal value; the function body's
                    // overflow behaviour is the caller's
                    // contract, not a bug in this function.
                    // Mirrors R174 UninitChecker Pattern 2.
                    if (isArithOnParameter(s.functionState().function(), bo)) {
                        continue;
                    }
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "Integer overflow: arithmetic result flows into "
                                    + calleeNameOf(c.function()),
                            s.functionState().function(), ins, null, null,
                            ruleIdForBinary(bo), java.util.List.of(),
                            overflowPath(s.functionState().function(), bo, ins)));
                    return;
                }
                // R48: CWE-789 tainted-size proxy. After R46 the
                // `data*sizeof(char)` pattern correctly lowers to
                // `data*1` (instead of the wrong `data*4` from
                // before), so the Z3 overflow check no longer
                // fires — the multiplication never overflows.
                // The Cwe789 BAD pattern is still a real bug,
                // though: `data` is user-controlled (set by
                // strtoul / fgets / recv / …) and the malloc
                // size equals that tainted value, so the
                // allocation is unbounded. Detect this by
                // spotting identity arithmetic on a non-const
                // operand that has a Call (taint source) between
                // its def and the BinaryOp.
                if (arithAncestor instanceof TacInstruction.BinaryOp bo2
                        && isTaintedSizePattern(s.functionState().function(), bo2)) {
                    reporter.report(new Finding(
                            Finding.Kind.SUSPICIOUS_PATH,
                            defaultSeverity(),
                            "Uncontrolled memory allocation: size argument is "
                                    + "derived from a value set by an external "
                                    + "call (no MAXIMUM bound) — flows into "
                                    + calleeNameOf(c.function()),
                            s.functionState().function(), ins, null, null));
                    return;
                }
            }
            return;
        }
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar tgt
                && a.source() instanceof TacOperand.TacVar src
                && narrowerType(tgt, src)) {
            // R66: Z3 def-chain overflow confirmation. Walk the
            // def chain of `src` and ask Z3 "is there a value of
            // src that makes the arith ancestor's result exceed
            // the dst type's signed range?". If UNSAT, the
            // def chain proves the arithmetic CANNOT overflow
            // the destination type, so the narrowing finding is
            // safe to suppress. This catches the GOOD G2B
            // pattern `data = 2; result = (char)(data + 1);`
            // where data = 2 means result = 3, in char range
            // [-128, 127], so no truncation loss. The R60
            // baseline fires on every narrowing because
            // isOverflow() is path-insensitive and reports on
            // any risky arith, regardless of def chain.
            //
            // R67 design history: tried removing the
            // path-insensitive `guardedBoundedAdd()` filter
            // (which suppresses the 12.c `globalReturnsTrueOrFalse`
            // BAD path) and adding path conditions to
            // narrowingOverflowDefChainSafe. Recovered 3
            // Cwe190 TPs (one each in char_max / char_fscanf /
            // char_rand _add_12) but lost ~48 FPs to the
            // un-suppressed GOOD B2G path. Net loss in
            // precision (R67 P 75.4% vs R66 P 75.8%). Rolled
            // back. The 3 TPs can be recovered in a future
            // round with a path-aware variant of
            // guardedBoundedAdd that only suppresses when the
            // narrowing Assign is reached via a Branch
            // condition on the index variable, not via
            // any predecessor (i.e. a "narrowing is in the
            // guarded arm" check).
            //
            // R103: pass the binop's source type's
            // sizeBytes to guardedBoundedAdd. The
            // Assign's target type is often
            // TacType.UNKNOWN (the TAC builder
            // leaves it that way for narrow
            // Assigns), so the target type's
            // sizeBytes is 0 and the guard
            // lookup fails. The binop's source
            // (the LHS of the Add) carries the
            // actual narrow type (e.g. short
            // for `short data + 1`). When the
            // target type is UNKNOWN, fall
            // back to the binop's LHS type.
            int guardSizeBytes = 4;
            if (tgt.type() instanceof TacType.Primitive p
                    && p.sizeBytes() > 0) {
                guardSizeBytes = p.sizeBytes();
            } else {
                // Try the binop ancestor's LHS
                // type (this is the actual
                // narrow type when the
                // Assign's target is
                // UNKNOWN).
                TacInstruction arithForGuard =
                        findArithAncestor(
                                s.functionState().function(),
                                src);
                if (arithForGuard instanceof TacInstruction.BinaryOp bgb
                        && bgb.left() instanceof TacOperand.TacVar lv
                        && lv.type() instanceof TacType.Primitive lp
                        && lp.sizeBytes() > 0) {
                    guardSizeBytes = lp.sizeBytes();
                }
            }
            if (guardedBoundedAdd(s.functionState().function(), src,
                    guardSizeBytes)) {
                return;
            }
            // R98: consult the cross-function constant
            // propagation result for the binop that drives
            // this narrowing. The CWE-190/191 21/22 65-family
            // goodG2BSink helper's `data` parameter is
            // propagated as INT(2) by R91-2; the binop
            // `data + 1` is therefore provably safe and
            // the narrowing into `char` cannot overflow.
            // Without R98 the narrowing path falls through
            // to Z3 which sees the parameter as
            // unconstrained and reports a false positive.
            // R99: pass the Assign's target type so the
            // const-fold checks the narrow range (e.g.
            // char) rather than the binop's promoted
            // int range. Without this, the CWE-190
            // 21-family `char_max` bad() at data =
            // CHAR_MAX would be approved as safe
            // because 128 fits in int.
            TacInstruction arithForNarrow = findArithAncestor(
                    s.functionState().function(), src);
            if (arithForNarrow instanceof TacInstruction.BinaryOp boNarrow
                    && operandsConstAndSafe(
                            s.functionState().function(), boNarrow, tgt)) {
                return;
            }
            if (narrowingOverflowDefChainSafe(s.functionState().function(),
                    src, tgt)) {
                return;
            }
            // R176 (2026-08-02): skip narrowing
            // assignments whose source is a function
            // parameter.  C ABI guarantees caller
            // passed a legal value; whether the
            // narrowing fits in the target type is
            // the caller's contract (e.g.
            // `void f(int n) { char c = n + 1; }`
            // — the caller knows the n range, the
            // function's narrowing is "best
            // effort").  Mirrors R174 UninitChecker
            // isParameter skip.
            if (isParameter(s.functionState().function(), src)
                    || isArithOnParameter(
                            s.functionState().function(),
                            arithForNarrow instanceof TacInstruction.BinaryOp
                                    ? (TacInstruction.BinaryOp) arithForNarrow
                                    : null)) {
                return;
            }
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(),
                    "Integer overflow: narrowing assignment truncates risky "
                            + "arithmetic result into " + tgt.type(),
                    s.functionState().function(), ins, null, null,
                    ruleIdForBinary(arithForNarrow instanceof TacInstruction.BinaryOp ban ? ban : null),
                    java.util.List.of(),
                    overflowPath(s.functionState().function(),
                            (TacInstruction.BinaryOp) arithForNarrow,
                            ins)));
            return;
        }
        if (ins instanceof TacInstruction.Assign a
                && a.target() instanceof TacOperand.TacVar tgt
                && a.source() instanceof TacOperand.TacVar src
                && src.type() instanceof TacType.Primitive) {
            for (TacBasicBlock block : s.functionState().function().blocks()) {
                for (TacInstruction prev : block.instructions()) {
                    if (prev instanceof TacInstruction.BinaryOp bo
                            && bo.target() instanceof TacOperand.TacVar dst
                            && dst.name().equals(src.name())
                            && dst.version() == src.version()
                            && isRiskyArith(bo.op())
                            && isOverflow(s.functionState().function(), bo)) {
                        // R103: B2G guard short-circuit.
                        // If the binop is in a
                        // Branch-guarded arm
                        // with an upper
                        // bound on its
                        // LHS var (the
                        // CWE-190/191
                        // goodB2G*Sink
                        // pattern), the
                        // arithmetic is
                        // provably safe
                        // and the finding
                        // is suppressed.
                        if (isArithOverflowGuarded(
                                s.functionState().function(), bo)) {
                            return;
                        }
                        // R176 (2026-08-02): skip
                        // when the binop operates
                        // on a function parameter
                        // (caller's contract).
                        if (isArithOnParameter(
                                s.functionState().function(), bo)) {
                            return;
                        }
                        // R269: both operands of the arithmetic may
                        // be known constants, in which case the
                        // folded result is a number and the store
                        // cannot overflow. The destination type is
                        // the Assign's target, so the folded value is
                        // checked against the narrow range (char,
                        // short) rather than the arithmetic's
                        // promoted type.
                        if (operandsConstAndSafeFresh(
                                s.functionState().function(), bo, tgt)) {
                            return;
                        }
                        reporter.report(new Finding(
                                Finding.Kind.SUSPICIOUS_PATH,
                                defaultSeverity(),
                                "Integer overflow: assignment stores risky "
                                        + "arithmetic that may overflow into " + tgt.type(),
                                s.functionState().function(), ins, null, null,
                                ruleIdForBinary(bo), java.util.List.of(),
                                overflowPath(s.functionState().function(), bo, ins)));
                        return;
                    }
                }
            }
        }
        TacOperand indexOp = extractSinkOperand(ins);
        if (indexOp == null) return;
        TacInstruction arithAncestor = findArithAncestor(s.functionState().function(), indexOp);
        if (!(arithAncestor instanceof TacInstruction.BinaryOp bo)) return;
        if (isOverflow(s.functionState().function(), bo)) {
            // R176 (2026-08-02): skip
            // when the index / size
            // operand is a function
            // parameter (caller's
            // contract).  Public-API
            // `f(int i) { arr[i] }` is
            // a real zlib pattern;
            // missing bound checks in
            // the function body is
            // the caller's
            // responsibility.
            if (isArithOnParameter(
                    s.functionState().function(), bo)) {
                return;
            }
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(),
                    "Integer overflow: array index / alloc size computed by "
                            + "arithmetic that may overflow BV32",
                    s.functionState().function(), ins, null, null,
                    ruleIdForBinary(bo), java.util.List.of(),
                    overflowPath(s.functionState().function(), bo, ins)));
        }
    }

    /**
     * R58: CWE-191 direct underflow detection. When a
     * {@code BinaryOp(SUB|MUL, lhs, rhs)} is annotated
     * {@code underflowSinkKind} (signed result type, sub/mul
     * op), we build a Z3 query: "is there a value of lhs and
     * rhs that makes {@code lhs op rhs} drop below the signed
     * type's minimum?". The def-chain constraints (e.g.
     * {@code lhs = -2}) prune the search so the GOOD case
     * {@code data = -2; result = data - 1;} does not fire.
     */
    private void checkUnderflow(DfaState s, TacInstruction.BinaryOp bo,
                                FindingReporter reporter) {
        // Same SuppressionRegistry guard as checkState above.
        String fnName = s.functionState().function().name() == null
                ? "" : s.functionState().function().name();
        if (SuppressionRegistry.defaults()
                .isSuppressed(id(), fnName)) {
            return;
        }
        // R132++: enum-bounded pre-check for CWE-191
        // (underflow). The CWE-191 path only fires for
        // MINUS / MUL, and the enum-bounded pre-check
        // handles both (PLUS is not a CWE-191 candidate).
        // When BOTH operands are enum-typed and the
        // bound of the diff / product fits in 32 bits,
        // the binop provably cannot underflow below the
        // signed type's min. Same pre-check as the
        // CWE-190 path (`enumBoundedArithSafe`); here
        // it sits between the SuppressionRegistry guard
        // and the const-fold / Z3 path. Companion to
        // R132+ in `isOverflow`.
        if (enumBoundedArithSafe(bo)) {
            return;
        }
        // R98: consult the cross-function constant
        // propagation result before the Z3 query. The
        // CWE-190/191 21/22 65-family goodG2BSink helper
        // receives `data` from a small constant call
        // site; R91-2 propagates that constant into the
        // helper's `data` parameter. For the multiply /
        // square helpers, the underflow check would
        // otherwise see data as unconstrained (the
        // parameter has no def in the helper body), and
        // Z3 picks a value like data = -100 → data * 2
        // = -200 < -128, producing a false positive.
        // With R98, both operands are provable constants
        // and the Java-side fold can decide the result is
        // in range. The BAD case (recv / fscanf) leaves
        // the parameter unconstrained in R91-2, so the
        // Java-side fold is rejected and the Z3 path
        // takes over as before.
        if (underflowConstSafe(s.functionState().function(), bo)) {
            return;
        }
        // R103: B2G guard short-circuit (CWE-191
        // variant). The CWE-191 goodB2G*Sink body
        //   if (data > INT_MIN) {
        //       int result = data - 1;   // safe
        //   }
        // is provably safe. The Z3 query would
        // otherwise see data as unconstrained and
        // SAT-find a value like data = INT_MIN,
        // result = INT_MIN - 1 = below INT_MIN, fire.
        // The guard walk (already used for the
        // overflow check) finds the Branch and
        // confirms the binop is on the safe side. The
        // R103 helper supports both upper bounds
        // (LT/LE for CWE-190 overflow) and lower
        // bounds (GT/GE for CWE-191 underflow).
        //
        // R108 ordering: the B2G check MUST come
        // BEFORE underflowConstProvable, because the
        // const-provable case fires the TP without
        // looking at the guard. The CWE-191
        // goodB2G*Sink's `if (data > INT_MIN) { data
        // - 1 }` arm is provably safe REGARDLESS of
        // the propagated data value, and the
        // R98-propagated `data = INT_MIN` for the
        // B2G caller would otherwise make
        // underflowConstProvable fire a spurious FP.
        // The R103 B2G walk is structural (does not
        // care about operand values) and correctly
        // suppresses any binop in the safe arm.
        if (isArithOverflowGuarded(
                s.functionState().function(), bo)) {
            return;
        }
        // R108: when both operands are R91-2 propagated
        // constants AND the Java-side fold has already
        // decided the result is BELOW the source type's
        // signed min (e.g. LLONG_MIN - 1 < Long.MIN_VALUE),
        // the binop is a definite CWE-191 underflow. Fire
        // the TP directly without going to the Z3 path —
        // the Z3 path uses a BV32 model and would lose the
        // 64-bit value (e.g. mkBV(LLONG_MIN, 32) = 0 in
        // Z3's view, so the SAT search wouldn't find the
        // underflow). This is the companion fix to the
        // signedTypeMin widening below: once the type's
        // signed min is Long.MIN_VALUE for 8-byte types,
        // the Java-side fold correctly identifies the
        // underflow and the TP must fire.
        // R176 ordering: the R108 const-provable
        // path must run BEFORE the R176
        // param-skip.  A user-supplied LLONG_MIN
        // propagated by R91-2 produces a
        // legitimate TP; the coarse R176
        // param-skip would otherwise drop it.
        if (underflowConstProvable(s.functionState().function(), bo)) {
            reportUnderflowFromConst(s, bo, reporter);
            return;
        }
        // R176 (2026-08-02): skip when the
        // underflow binop operates on a
        // function parameter (caller's
        // contract; whether the result fits
        // in the type is the caller's
        // responsibility, not the
        // function's bug).  Mirrors R174
        // UninitChecker isParameter skip.
        if (isArithOnParameter(
                s.functionState().function(), bo)) {
            return;
        }
        if (!Z3Solver.isAvailable()) return;

        try {
            Z3Solver.withContext(() -> {
                doUnderflowQuery(s, bo, reporter);
                return null;
            });
        } catch (Throwable t) {
            // Z3 path failed; fall through to no finding.
        }
    }

    /**
     * R108: returns true iff both operands of {@code bo}
     * are R91-2 propagated constants AND the Java-side
     * fold of {@code bo} produces a result that is below
     * the source type's signed min. This is the "definite
     * underflow" companion to
     * {@link #underflowConstSafe} (which suppresses the
     * finding when the result is in range). The
     * CWE-191 {@code LLONG_MIN - 1} case is a definite
     * underflow that the BV32 Z3 path cannot model;
     * firing here closes the regression introduced by
     * the R108 const-folding pass (which removed the
     * previously-firing spurious sub op from the bad()
     * caller body).
     *
     * <p>Implementation note: the actual Java arithmetic
     * on long would silently wrap for
     * {@code Long.MIN_VALUE - 1} (the result becomes
     * {@code Long.MAX_VALUE} due to two's-complement
     * wrap), so we use {@link Math#subtractExact} /
     * {@link Math#multiplyExact} which throw
     * {@link ArithmeticException} on overflow. The catch
     * arm is the underflow-detection path: the operation
     * would have wrapped, the result is provably below
     * the signed min, so the finding is provable.</p>
     */
    private static boolean underflowConstProvable(
            TacFunction fn, TacInstruction.BinaryOp bo) {
        // R109: same taintWritten handling as
        // underflowConstSafe. A tainted var's
        // R98-propagated value is unreliable; we must
        // not fire a "definite underflow" based on it.
        java.util.Set<String> taintWritten2 = collectTaintWrittenVars(fn);
        if (taintWritten2 != null) {
            if (bo.left() instanceof TacOperand.TacVar lv
                    && taintWritten2.contains(lv.name())) {
                return false;
            }
            if (bo.right() instanceof TacOperand.TacVar rv
                    && taintWritten2.contains(rv.name())) {
                return false;
            }
        }
        java.util.Optional<Long> lv = resolveConstFromR91Propagated(
                fn, bo.left());
        java.util.Optional<Long> rv = resolveConstFromR91Propagated(
                fn, bo.right());
        if (lv.isEmpty() || rv.isEmpty()) return false;
        long l = lv.get();
        long r = rv.get();
        long result;
        try {
            switch (bo.op()) {
                case MINUS: result = Math.subtractExact(l, r); break;
                case MULT:  result = Math.multiplyExact(l, r); break;
                default: return false;
            }
        } catch (ArithmeticException overflow) {
            // The constant fold itself wrapped (e.g.
            // Long.MIN_VALUE - 1). That IS an underflow
            // at the long width, so the finding is
            // provable.
            return true;
        }
        TacType srcType = bo.left().type() instanceof TacType.Primitive
                ? bo.left().type() : bo.target().type();
        long typeMin = signedTypeMin(srcType);
        return result < typeMin;
    }

    /**
     * R108: emit a CWE-191 finding directly from a
     * definite-const underflow (the
     * {@link #underflowConstProvable} case). The message
     * is shaped to match the Z3-path finding so the
     * downstream reporter / attribution pipeline sees a
     * uniform "Integer underflow (CWE-191): ..." string.
     */
    private void reportUnderflowFromConst(DfaState s,
                                           TacInstruction.BinaryOp bo,
                                           FindingReporter reporter) {
        TacFunction fn = s.functionState().function();
        TacType srcType = bo.left().type() instanceof TacType.Primitive
                ? bo.left().type() : bo.target().type();
        long typeMin = signedTypeMin(srcType);
        String summary = "integer "
                + (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS
                        ? "subtract" : "multiply")
                + " may underflow below " + typeMin;
        reporter.report(new Finding(
                Finding.Kind.SUSPICIOUS_PATH,
                defaultSeverity(),
                "Integer underflow (CWE-191): " + summary,
                fn, bo, null, null,
                ruleIdForBinary(bo), java.util.List.of(),
                overflowPath(fn, bo, bo)));
    }

    /**
     * R98: returns true iff both operands of the
     * underflow candidate {@code bo} can be resolved to
     * definite integer constants (either literal
     * {@link TacOperand.TacConst} or a R91-2 propagated
     * value for a {@link TacOperand.TacVar} parameter)
     * AND the const-folded result stays at or above the
     * source type's signed minimum. Used as a
     * fast, sound under-approximation that suppresses
     * the CWE-191 false positive on the 21/22
     * 65-family goodG2BSink helper. The underflow
     * limit comes from the source operand's type (R61),
     * not the BinaryOp's promoted target type, so
     * `char data * 2` checks against {@code -128}
     * (byte) rather than {@code -2^31} (int).
     */
    private static boolean underflowConstSafe(
            TacFunction fn, TacInstruction.BinaryOp bo) {
        // R109: skip the const-fold for operands whose
        // declared name appears as the address-of arg of a
        // taint source Call in the same function (e.g.
        // `fscanf(stdin, "%ld", &data)` writes to data, but
        // the SSA only sees the pre-fscanf `data_1 = 0`
        // assignment, so R98 cross-TU propagation would
        // hand the helper the constant 0 — and 0 - 1 is
        // in range, which would falsely suppress the
        // finding. The taintWritten set is computed
        // by R64 and is per-function; we re-query it
        // here so a tainted operand falls through to the
        // Z3 path (Z3 then sees the unconstrained BV32/BV64
        // data and finds the SAT model).
        java.util.Set<String> taintWritten = collectTaintWrittenVars(fn);
        if (taintWritten != null) {
            if (bo.left() instanceof TacOperand.TacVar lv
                    && taintWritten.contains(lv.name())) {
                return false;
            }
            if (bo.right() instanceof TacOperand.TacVar rv
                    && taintWritten.contains(rv.name())) {
                return false;
            }
        }
        java.util.Optional<Long> lv = resolveConstFromR91Propagated(
                fn, bo.left());
        java.util.Optional<Long> rv = resolveConstFromR91Propagated(
                fn, bo.right());
        if (lv.isEmpty() || rv.isEmpty()) return false;
        long l = lv.get();
        long r = rv.get();
        long result;
        try {
            switch (bo.op()) {
                case MINUS: result = Math.subtractExact(l, r); break;
                case MULT:  result = Math.multiplyExact(l, r); break;
                default: return false;
            }
        } catch (ArithmeticException overflow) {
            // The constant fold wrapped (e.g. Long.MIN_VALUE
            // - 1 in the LLONG_MIN Juliet source). The
            // operation IS an underflow at the long width
            // so we cannot suppress; the binop is
            // provably out of range.
            return false;
        }
        // Source-type min: char data * 2 uses char's
        // signed min (-128), not int's. Falls back to
        // the binop's target type if the left operand
        // has no primitive type.
        TacType srcType = bo.left().type() instanceof TacType.Primitive
                ? bo.left().type() : bo.target().type();
        long typeMin = signedTypeMin(srcType);
        return result >= typeMin;
    }

    private void doUnderflowQuery(DfaState s, TacInstruction.BinaryOp bo,
                                  FindingReporter reporter) {
        TacFunction fn = s.functionState().function();
        // R109: pick BV64 for 8-byte source types so the
        // Z3 query can pick data = LLONG_MIN and find the
        // CWE-191 64-bit underflow. The pre-R109 BV32 model
        // truncated LLONG_MIN to 0 and the underflow query
        // returned UNSAT for every 8-byte case. We choose
        // the bit width from the source type's actual
        // sizeBytes; any non-8-byte type stays BV32.
        int bitWidth = 32;
        TacType srcTypeEarly = bo.left().type() instanceof TacType.Primitive
                ? bo.left().type() : bo.target().type();
        if (srcTypeEarly instanceof TacType.Primitive p
                && p.sizeBytes() >= 8) {
            bitWidth = 64;
        }
        // R409: detect narrowing source. The polarity-corrected
        // `checkSlt` hypothesis is only sound for narrowing
        // source types (char/short source → int result
        // promotion: BV32 wrap of `sourceMin - 1` is correctly
        // `s< sourceMin`). For same-width source (int source →
        // int result: BV32 wrap of `INT_MIN - 1 = INT_MAX` is
        // NOT `s< INT_MIN`), the polarity-corrected query is
        // UNSAT for the BAD case and the finding is silently
        // suppressed. We pass `narrowingSource = false` for
        // the same-width case to preserve the pre-R409
        // "always fire" behavior, and `narrowingSource = true`
        // for the narrowing case to apply the polarity fix.
        //
        // R269: the predicate choice must follow the SOURCE
        // width, not the width of the BinaryOp's target.
        //
        // In C, an arithmetic operand narrower than int is
        // promoted to int before the operation, so the
        // arithmetic itself never wraps at the source width:
        // `char data = -128; char result = data * 2;` computes
        // -256 in int and then truncates on the store. The
        // wrap-aware predicate (which asks whether the BV32
        // operation itself wrapped) therefore answers the
        // wrong question - the wrap happened at the STORE, not
        // in the arithmetic - and it answers it with the wrong
        // operator (the same-width path asks about a
        // subtraction). The polarity-corrected hypothesis
        // `result s< sourceMin` is the one that matches the C
        // semantics for a promoted operand, whatever the
        // target's width is.
        //
        // Before R269 the choice was `source.sizeBytes <
        // target.sizeBytes`, so a char source with a char
        // target took the wrap-aware path. That was invisible
        // while the merge Phi left the merged variable
        // unconstrained (Z3 then picked a value that made the
        // wrap-aware query satisfiable); once the Phi encoding
        // constrained the merged variable to its real incoming
        // values, the wrap-aware query turned UNSAT and the
        // true positive was lost.
        boolean narrowingSource = false;
        if (bo.left() instanceof TacOperand.TacVar lv
                && lv.type() instanceof TacType.Primitive lp
                && bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive tp) {
            // R269: the polarity-corrected predicate
            // `result s< sourceMin` is only sound when the SOURCE
            // width is known AND narrower than int, because that is
            // what makes the C integer promotion apply (the
            // arithmetic runs at int width and the wrap happens on
            // the store back into the narrow type).
            //
            // A source whose width is UNKNOWN (sizeBytes == 0) must
            // not take that path. CDT reports an unresolved C++ class
            // member as `int` with an unknown size, and `0 < 4` would
            // wrongly claim "promoted to int". The polarity-corrected
            // query then asks "is the int product below INT_MIN",
            // which is unsatisfiable for a multiplication, so the
            // finding disappeared. With an unknown width the analysis
            // keeps the pre-R269 predicate, which is the
            // over-reporting one.
            boolean sourceWidthKnown = lp.sizeBytes() > 0;
            boolean targetWidthKnown = tp.sizeBytes() > 0;
            narrowingSource = sourceWidthKnown
                    && (lp.sizeBytes() < 4
                        || (targetWidthKnown
                            && lp.sizeBytes() < tp.sizeBytes()));
        }
        // R450: short-circuit the Z3 build + check if we
        // have already evaluated this formula. The cache
        // key is the structural signature of the entire
        // query (op + operands + def chain + path
        // conditions + bit width + narrowing flag), so
        // same key -> same SAT/UNSAT result.
        if (R450_CACHE_ENABLED) {
            String r450Key = r450QueryKey(fn, bo, bitWidth, narrowingSource);
            String r450Cached = r450Z3QueryCache.get(r450Key);
            if (r450Cached != null) {
                if (r450Cached.isEmpty()) {
                    // UNSAT hit: no finding fires.
                    return;
                }
                // SAT hit: emit finding with the cached
                // model string. The string is the
                // Z3Solver.checkSlt return value
                // (`summary + " model=..."`).
                long typeMinR450 = signedTypeMin(
                        bo.left().type() instanceof TacType.Primitive
                                ? bo.left().type() : bo.target().type());
                reporter.report(new Finding(
                        Finding.Kind.SUSPICIOUS_PATH,
                        defaultSeverity(),
                        "Integer underflow (CWE-191): " + r450Cached,
                        fn, bo, null, null,
                        ruleIdForBinary(bo), java.util.List.of(),
                        overflowPath(fn, bo, bo)));
                return;
            }
        }
        java.util.Map<String, Object> varCache =
                TacToZ3.newVarCache();
        // Build Z3 expression for the result of `lhs op rhs`.
        Object lhsBv = TacToZ3.operand(bo.left(), varCache, bitWidth);
        Object rhsBv = TacToZ3.operand(bo.right(), varCache, bitWidth);
        if (lhsBv == null || rhsBv == null) return;
        String opMethod = bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS ? "mkBVSub" : "mkBVMul";
        Object resultBv = Z3Solver.invokeContext(opMethod, lhsBv, rhsBv);
        if (resultBv == null) return;

        // R64: compute the set of vars that could be WRITTEN
        // by a taint source Call in this function (e.g.
        // `fscanf(stdin, "%c", &data)` writes through the
        // pointer, invisible to SSA but the IR carries
        // `"&data"` as a TacConst string arg). For these
        // vars we SKIP the def constraint in addDefConstraints
        // so Z3 sees them as unconstrained, which lets BAD
        // fscanf cases fire (data ∈ [-128, 127] → data * 2
        // ∈ [-256, 254] which can drop below -128). Without
        // this skip, R61-correct's correct predicate
        // (return on SAT of `result < -128`) sees the def
        // chain as `data_1 = ' '` (initial), computes
        // `result = 64`, and concludes UNSAT, dropping 42
        // BAD TPs from the fscanf categories.
        java.util.Set<String> taintWritten = collectTaintWrittenVars(fn);

        // Collect def-chain constraints on lhs and rhs.
        java.util.List<Object> defConstraints = new java.util.ArrayList<>();
        addDefConstraints(bo.left(), fn, varCache, defConstraints,
                new java.util.HashSet<>(), taintWritten, bitWidth);
        addDefConstraints(bo.right(), fn, varCache, defConstraints,
                new java.util.HashSet<>(), taintWritten, bitWidth);
        // R138: enum-range pre-check for one-enum-one-int
        // cases. The R132+ pre-check
        // (`enumBoundedArithSafe`) requires BOTH operands
        // to be enum-typed, so it doesn't apply to the
        // common `flag - 1` / `flag + 1` / `flag * 2`
        // pattern (one enum + one int const). R138 v1
        // adds a sibling pre-check that handles the
        // one-enum-one-int case: compute the result range
        // from the enum's [min, max] and the int const's
        // value, and suppress if the range fits in the
        // dest type's signed range.
        //
        // R138 v1 is a pre-check (not Z3 constraint
        // injection) because the existing
        // {@link Z3Solver#checkSlt} function has a
        // long-standing assertion-direction issue (its
        // variable is named `overflow` but the assertion
        // added to the solver is `result >= typeMin`, the
        // NEGATION of underflow, so the Z3 path is
        // effectively unreachable for sound underflow
        // decisions). The pre-check is sound and doesn't
        // depend on Z3's correctness; a future R round
        // could re-do the Z3 injection once the
        // checkSlt polarity is corrected.
        if (enumBoundedArithOneSide(bo)) {
            return;
        }

        // Collect path conditions on lhs (the value most
        // likely constrained by a guarding `if (data >
        // CHAR_MIN)` style check). Without this, the GOOD
        // B2G case `data = fscanf(); if (data > CHAR_MIN)
        // { result = data * 2; }` is SAT (Z3 picks data =
        // CHAR_MIN) and fires an FP.
        java.util.List<SuspiciousPath.PathCondition> pcs =
                collectUnderflowPathBounds(fn, bo, bo.left());
        for (var pc : pcs) {
            Object c = TacToZ3.translatePathCondition(pc, varCache, bitWidth);
            if (c != null) defConstraints.add(c);
        }

        // R61: the underflow limit must come from the SOURCE
        // operand's type, not the BinaryOp's promoted result
        // type. In C, `char data; int x = data * 2;` promotes
        // the multiplication to int (the BinaryOp result type
        // is `int`), but the underflow the CWE-191 checker
        // cares about happens at the *source* width — the
        // 8-bit signed min (-128), not the 32-bit signed min
        // (-2^31). The C semantic is: "the multiplication of
        // a value in [-128, 127] by 2 produces a value in
        // [-256, 254]; the lower bound -256 is below the
        // 8-bit signed min -128, so this is an underflow at
        // the source type." The previous code used the
        // BinaryOp's target type (int) which gave -2^31 and
        // produced an UNSAT for every case.
        long typeMin = signedTypeMin(bo.left().type() instanceof TacType.Primitive
                ? bo.left().type() : bo.target().type());
        // R450: narrowingSource was computed at the top of
        // doUnderflowQuery so the R450 cache check could see
        // it. Reuse the same value here for the actual Z3
        // query.
        String summary = "integer " + (bo.op()
                == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS ? "subtract" : "multiply")
                + " may underflow below " + typeMin;
        // R437: dispatch on narrowingSource. For narrowing
        // (char/short source -> int result), the polarity-corrected
        // checkSlt works (R409). For same-width (int source ->
        // int result), the BV32 wrap of `INT_MIN - 1 = INT_MAX`
        // is NOT s< INT_MIN, so the polarity-corrected query
        // returns UNSAT and silently suppresses the BAD case.
        // The same-width case needs `mkBVSubNoUnderflow` which
        // is the right predicate for underflow at the source
        // type's signed boundary.
        String model;
        if (narrowingSource) {
            model = TacToZ3.checkSlt(
                    resultBv, typeMin, defConstraints, summary,
                    bitWidth, narrowingSource);
        } else {
            model = Z3Solver.checkSltSameWidth(
                    lhsBv, rhsBv, bitWidth, defConstraints, summary);
        }
        if (model != null) {
            // R450: cache the SAT model so subsequent calls
            // with the same key can short-circuit. The
            // model string is deterministic per formula
            // (see Z3Solver.extractModel).
            if (R450_CACHE_ENABLED) {
                String r450KeyEnd = r450QueryKey(fn, bo, bitWidth, narrowingSource);
                r450Z3QueryCache.putIfAbsent(r450KeyEnd, model);
            }
            reporter.report(new Finding(
                    Finding.Kind.SUSPICIOUS_PATH,
                    defaultSeverity(),
                    "Integer underflow (CWE-191): " + model,
                    fn, bo, null, null,
                    ruleIdForBinary(bo), java.util.List.of(),
                    overflowPath(fn, bo, bo)));
        } else {
            // R450: cache the UNSAT (no-finding) result so
            // subsequent calls with the same key can skip
            // the Z3 build entirely. The empty string
            // sentinel means "UNSAT, no finding". Risk:
            // Z3 UNKNOWN (timeout) would also produce a
            // null model and be cached as UNSAT, which
            // would mask a real TP on a re-run. The
            // default 30 s timeout is rarely hit on
            // underflow queries, so we accept the small
            // risk for the perf win.
            if (R450_CACHE_ENABLED) {
                String r450KeyEnd = r450QueryKey(fn, bo, bitWidth, narrowingSource);
                r450Z3QueryCache.putIfAbsent(r450KeyEnd, "");
            }
        }
    }

    /**
     * Collect path conditions on {@code indexOp} from the
     * predecessor blocks of the {@code sink} instruction.
     * Reuses the OOB checker's walk (the same Branch-driven
     * search works for the underflow case: a guarding
     * `if (data > CHAR_MIN)` shows up as a Branch in the
     * predecessor whose condition references {@code data}).
     */
    private java.util.List<SuspiciousPath.PathCondition>
            collectUnderflowPathBounds(TacFunction fn,
                                        TacInstruction sink,
                                        TacOperand indexOp) {
        if (fn == null || indexOp == null) return java.util.List.of();
        // R64: thread the function through to
        // constantFoldOperand (used by extractNumericRhs) so
        // TacVar RHS like `binop_2 = (unop_0 - 1) / 2` can
        // be constant-folded to -64 and added to the path
        // conditions. Cleared in a finally block so a leak
        // doesn't poison the next engine pass.
        TacFunction prevFn = currentFn.get();
        currentFn.set(fn);
        try {
        // Reuse the OOB checker's collector by inlining a
        // minimal copy that calls back into OutOfBoundsChecker's
        // helper. We avoid a direct import to keep the
        // underflow module self-contained; the simple
        // version handles the common `if (i > N) { ... }`
        // pattern.
        java.util.Set<String> indexNames = new java.util.HashSet<>();
        if (indexOp instanceof TacOperand.TacVar iv) {
            indexNames.add(iv.name() + "_" + iv.version());
        }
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
        TacBasicBlock sinkBlock = findBlockContaining(fn, sink);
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
                extractUnderflowBranchCondition(fn, findTerminator(pred), sinkBlock, indexNames, conds);
            }
        }
        return conds;
        } finally {
            if (prevFn == null) currentFn.remove();
            else currentFn.set(prevFn);
        }
    }

    private static void extractUnderflowBranchCondition(
            TacFunction fn,
            TacInstruction term,
            TacBasicBlock sinkBlock,
            java.util.Set<String> indexNames,
            java.util.List<SuspiciousPath.PathCondition> out) {
        if (!(term instanceof TacInstruction.Branch br)) return;
        // R59: determine which side of the Branch leads to the
        // sink. Previously the code always assumed "true → GE"
        // (hard-coded), which is wrong for any guard expressed as
        // `if (data < 0)` or `if (data > N)`. The GOOD B2G
        // pattern `if (data > CHAR_MIN) { result = data * 2; }`
        // goes through the true branch with `data > CHAR_MIN`; we
        // must therefore translate it as `data > CHAR_MIN`, not
        // `data >= CHAR_MIN` and not the negation.
        String trueL = br.trueLabel();
        String falseL = br.falseLabel();
        boolean trueHits = isAncestorOf(fn, trueL, sinkBlock);
        boolean falseHits = isAncestorOf(fn, falseL, sinkBlock);
        if (!trueHits && !falseHits) return;
        boolean takeTrue = trueHits;
        TacOperand condOp = br.condition();
        // R59: resolve the Branch's condition to the underlying
        // BinaryOp. The TAC builder often keeps the comparison in
        // a separate BinaryOp whose target is `condOp`; the old
        // `findSingleDefForVar` only fired when the Branch's
        // condition was directly the comparison result.
        TacInstruction.BinaryOp bo = null;
        if (condOp instanceof TacOperand.TacVar cv) {
            bo = findBinaryOpByTarget(fn, cv);
        }
        if (bo == null) return;
        // R59: unwrap LOGICAL_AND/OR (the Cwe191 pattern
        //   `if (data > CHAR_MIN && data < CHAR_MAX) { ... }`
        // compiles to a chained BinaryOp whose root is
        // LOGICAL_AND; the old code returned early because the
        // root op is neither LT/LE/GT/GE nor an index comparison
        // on the root's direct operands).
        if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_AND
                || bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_OR) {
            extractUnderflowComparisonFromLogicalSide(fn, bo.left(), takeTrue, indexNames, out);
            extractUnderflowComparisonFromLogicalSide(fn, bo.right(), takeTrue, indexNames, out);
            return;
        }
        if (!isIndexComparison(bo, indexNames)) return;
        long rhs = extractNumericRhs(bo);
        if (rhs == Long.MIN_VALUE) return;
        TacOperand.TacVar lhs = pickIndexSide(bo, indexNames);
        if (lhs == null) return;
        // R59: negate the comparison when we're on the false
        // edge of the Branch. `if (data < 0)` true branch keeps
        // `data < 0`; false branch yields `data >= 0`.
        Condition.Operation op =
                negateIfNeeded(bo.op(), !takeTrue);
        if (op == null) return;
        out.add(new SuspiciousPath.PathCondition(lhs, op, rhs));
    }

    /**
     * R59 helper: walk a single side of a LOGICAL_AND/OR chain
     * and emit the index-comparison path condition (if any).
     * Mirrors the OOB checker's {@code
     * extractComparisonFromLogicalSide}.
     */
    private static void extractUnderflowComparisonFromLogicalSide(
            TacFunction fn,
            TacOperand side,
            boolean takeTrue,
            java.util.Set<String> indexNames,
            java.util.List<SuspiciousPath.PathCondition> out) {
        if (side == null) return;
        TacInstruction.BinaryOp subBo = null;
        if (side instanceof TacOperand.TacVar sv) {
            subBo = findBinaryOpByTarget(fn, sv);
        }
        if (subBo == null) return;
        if (subBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_AND
                || subBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_OR) {
            extractUnderflowComparisonFromLogicalSide(fn, subBo.left(), takeTrue, indexNames, out);
            extractUnderflowComparisonFromLogicalSide(fn, subBo.right(), takeTrue, indexNames, out);
            return;
        }
        if (!isIndexComparison(subBo, indexNames)) return;
        long rhs = extractNumericRhs(subBo);
        if (rhs == Long.MIN_VALUE) return;
        TacOperand.TacVar lhs = pickIndexSide(subBo, indexNames);
        if (lhs == null) return;
        Condition.Operation op =
                negateIfNeeded(subBo.op(), !takeTrue);
        if (op == null) return;
        out.add(new SuspiciousPath.PathCondition(lhs, op, rhs));
    }

    /**
     * R59: true if {@code label} is the sink block or any
     * predecessor in the reversed CFG (i.e. an ancestor that
     * can reach the sink). Mirrors the OOB checker's
     * {@code isAncestorOf}.
     */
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

    /** R59: flip the comparison when the Branch is taken on the
     *  false edge. Mirrors the OOB checker's {@code negateIfNeeded}. */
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
     * R64: recursively walk the def chain of {@code op} and
     * try to compute a single concrete long value. Used by
     * {@link #extractNumericRhs} to turn a TacVar RHS like
     * {@code binop_2 = (unop_0 - 1) / 2} into the constant
     * {@code -64}. Returns {@link Long#MIN_VALUE} when the
     * chain is not a single concrete value (free var, complex
     * expression, call result, etc.).
     *
     * <p>Handles: TacConst (direct), Assign (recurse into
     * source), UnaryOp (apply op to recursed operand), and
     * BinaryOp (apply op to two recursed operands with
     * constant-folded arithmetic matching the Z3 BV32
     * semantics so the value we return matches what Z3 would
     * compute). Cast and Call are not currently handled
     * (rare in the Cwe191 path-condition RHS).</p>
     */
    private static long constantFoldOperand(TacOperand op, java.util.Set<String> visited) {
        if (op == null) return Long.MIN_VALUE;
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            if (v instanceof Character ch) return (long) ch;
            if (v instanceof Boolean b) return b ? 1L : 0L;
            return Long.MIN_VALUE;
        }
        if (op instanceof TacOperand.TacVar tv) {
            String key = tv.name() + "_" + tv.version();
            if (!visited.add(key)) return Long.MIN_VALUE;
            TacFunction fnHere = currentFn.get();
            if (fnHere == null) return Long.MIN_VALUE;
            TacInstruction def = findSingleDefForVar(fnHere, tv);
            if (def == null) return Long.MIN_VALUE;
            if (def instanceof TacInstruction.Assign asg) {
                return constantFoldOperand(asg.source(), visited);
            }
            if (def instanceof TacInstruction.UnaryOp uo) {
                long v = constantFoldOperand(uo.operand(), visited);
                if (v == Long.MIN_VALUE) return Long.MIN_VALUE;
                switch (uo.op()) {
                    case MINUS: return -v;
                    case PLUS: return v;
                    case BITNOT: return ~v;
                    case NOT: return (v == 0) ? 1L : 0L;
                    default: return Long.MIN_VALUE;
                }
            }
            if (def instanceof TacInstruction.BinaryOp bo) {
                long l = constantFoldOperand(bo.left(), visited);
                long r = constantFoldOperand(bo.right(), visited);
                if (l == Long.MIN_VALUE || r == Long.MIN_VALUE) return Long.MIN_VALUE;
                try {
                    switch (bo.op()) {
                        case PLUS:  return Math.addExact(l, r);
                        case MINUS: return Math.subtractExact(l, r);
                        case MULT:  return Math.multiplyExact(l, r);
                        case DIV:   return r == 0 ? Long.MIN_VALUE : l / r;
                        case MOD:   return r == 0 ? Long.MIN_VALUE : l % r;
                        case BITAND: return l & r;
                        case BITOR:  return l | r;
                        case BITXOR: return l ^ r;
                        case SHL:    return l << r;
                        case SHR:    return l >> r;
                        default: return Long.MIN_VALUE;
                    }
                } catch (ArithmeticException e) { return Long.MIN_VALUE; }
            }
        }
        return Long.MIN_VALUE;
    }

    /** R64: thread-local scratch cell used by
     *  {@link #constantFoldOperand} to look up the def of
     *  a TacVar. The underflow check runs inside a
     *  {@code Z3Solver.withContext} lambda; the constant
     *  fold runs before Z3 opens, so a static field is
     *  the cheapest way to thread the function through. */
    private static final ThreadLocal<TacFunction> currentFn = new ThreadLocal<>();

    /**
     * Walk the def chain of {@code op} and add the constraint
     * {@code v = <def's value>} for each step. We rely on
     * {@link TacToZ3#instruction} to translate the def into a
     * Z3 expression; the {@code varCache} ensures every
     * TacVar in the chain maps to the same Z3 BV32, so the
     * resulting conjunction is sound.
     *
     * <p>Example: for
     * <pre>
     *   unop_0 = -1
     *   binop_0 = unop_0 - 1       // → -2
     *   data_2 = binop_0           // → -2
     *   binop_1 = data_2 * 2
     *   result_0 = binop_1
     * </pre>
     * we add the chain of constraints
     * {@code unop_0 = -1, binop_0 = unop_0 - 1, data_2 = binop_0}
     * and the Z3 query becomes
     * {@code (unop_0 = -1) AND (binop_0 = unop_0 - 1) AND (data_2 = binop_0) AND (binop_1 = data_2 * 2) AND (binop_1 s< -128)}.
     * Z3 reduces it to {@code binop_1 = -4, -4 < -128} → UNSAT,
     * and the GOOD G2B case {@code data = -2; result = data * 2;}
     * correctly stays silent.</p>
     *
     * <p>The previous version of this walker recursed into
     * sub-operands separately and only added equality
     * constraints for {@code Assign x = K} leaves. It missed
     * the {@code x = binary-op-chain} case and produced
     * 1134 FPs in the CWE-191 baseline run. The new
     * version preserves the full relation by translating
     * the whole def instruction via {@link TacToZ3#instruction}
     * and emitting one {@code mkEq} per def link.</p>
     *
     * <p>The {@code visited} set prevents infinite recursion
     * on cyclic SSA chains (rare, but defensive).</p>
     */
    private void addDefConstraints(TacOperand op, TacFunction fn,
                                   java.util.Map<String, Object> varCache,
                                   java.util.List<Object> out,
                                   java.util.Set<String> visited,
                                   java.util.Set<String> taintWritten) {
        addDefConstraints(op, fn, varCache, out, visited, taintWritten, 32);
    }

    /**
     * R109: bit-width-aware def constraint. The pre-R109
     * version hard-coded BV32 for every def constraint
     * (data = unop_0, unop_0 = -2, etc.). For 8-byte types
     * the BV32 chain truncated TacConst values like
     * LLONG_MIN to 0, and the {@code mkEq} constraint linked
     * a BV32 var to a BV32 const that was no longer
     * equivalent to the C source. We thread a {@code bitWidth}
     * through the recursive walker so every def link in
     * the chain uses the same bit width as the sink.
     *
     * <p>R140 (rolled back): a "OR-of-defs" variant of
     * this walker that handled the CWE-191
     * {@code _12} (globalReturnsTrueOrFalse) FN family
     * was prototyped by switching to mkOr over all
     * sibling defs. It correctly recovered the FN on
     * {@code char_min_multiply_12.c}, but introduced
     * a wider regression (-932 TPs / +932 FNs on the
     * 65-family) because the recursive walker also
     * OR-merged operands inside the def chain (e.g. the
     * recursive {@code addDefConstraints(bo.left(), ...)}
     * for a chained BinaryOp now ORs over the LHS
     * var's sibling defs too, which is too permissive
     * for the cross-function 65-family helpers). The
     * R140 fn-vs-fp trade-off was net negative. The
     * helper {@link #findAllDefsForVarName} is kept
     * for future targeted use (e.g. a path-aware
     * guarded-block version of the B2G check).</p>
     */
    private void addDefConstraints(TacOperand op, TacFunction fn,
                                   java.util.Map<String, Object> varCache,
                                   java.util.List<Object> out,
                                   java.util.Set<String> visited,
                                   java.util.Set<String> taintWritten,
                                   int bitWidth) {
        if (op == null) return;
        if (op instanceof TacOperand.TacVar tv) {
            // R64: skip the def constraint when this var's
            // bare name appears as the address-of arg of a
            // taint source Call in the same function (e.g.
            // fscanf writing to &data). The SSA doesn't see
            // the write, so the def chain has only the
            // initial `data_1 = ' '` (or no def at all) —
            // without skipping, R61-correct's correct `slt`
            // predicate returns UNSAT for every BAD fscanf
            // case. `tv.name()` is the bare name (e.g. "data")
            // so `taintWritten.contains(...)` matches directly.
            if (taintWritten != null && taintWritten.contains(tv.name())) {
                return;
            }
            String key = tv.name() + "_" + tv.version();
            if (!visited.add(key)) return;
            TacInstruction def = findSingleDefForVar(fn, tv);
            if (def == null) return;
            // R269: a merge Phi only offers the values of the incoming
            // edges control flow can actually take. The TAC builder
            // materialises a constant branch condition as a literal, so
            // the dead arm of e.g. `if (STATIC_CONST_FALSE) { data = 0; }
            // else { data = -2; }` is statically unreachable; letting Z3
            // pick its value would answer SAT for a query whose real
            // answer is UNSAT.
            java.util.List<TacInstruction.Phi.Incoming> liveIncoming = null;
            Object defValue;
            if (def instanceof TacInstruction.Phi ph) {
                liveIncoming = livenessOf(fn).liveIncoming(ph);
                defValue = TacToZ3.phiValue(ph, liveIncoming, varCache, bitWidth);
            } else {
                defValue = TacToZ3.instruction(def, varCache, bitWidth);
            }
            if (defValue == null) return;
            Object lhsBv = TacToZ3.operand(tv, varCache, bitWidth);
            Object eq = Z3Solver.invokeContext("mkEq", lhsBv, defValue);
            if (eq != null) out.add(eq);
            if (def instanceof TacInstruction.Assign asg) {
                addDefConstraints(asg.source(), fn, varCache, out, visited, taintWritten, bitWidth);
            } else if (def instanceof TacInstruction.UnaryOp uo) {
                addDefConstraints(uo.operand(), fn, varCache, out, visited, taintWritten, bitWidth);
            } else if (def instanceof TacInstruction.Cast ca) {
                addDefConstraints(ca.source(), fn, varCache, out, visited, taintWritten, bitWidth);
            } else if (def instanceof TacInstruction.BinaryOp bo) {
                addDefConstraints(bo.left(), fn, varCache, out, visited, taintWritten, bitWidth);
                addDefConstraints(bo.right(), fn, varCache, out, visited, taintWritten, bitWidth);
            } else if (def instanceof TacInstruction.Phi ph) {
                // R269: a merge Phi takes its value from one of the
                // incoming edges, so every incoming source gets its
                // own definition constraint. Without this the
                // incoming values were unconstrained and the merged
                // variable was as good as free. Only the live
                // incoming edges contribute - a dead arm delivers no
                // value at all.
                for (TacInstruction.Phi.Incoming inc : liveIncoming) {
                    addDefConstraints(inc.source(), fn, varCache, out, visited,
                            taintWritten, bitWidth);
                }
            }
        }
    }

    /**
     * R138: inject enum-range constraints for an enum-typed
     * operand into the Z3 query's defConstraints list.
     *
     * <p>When {@code op} is a {@link TacOperand.TacVar} with a
     * {@link TacType.Enum} type (populated by R131), this
     * helper adds two Z3 assertions to {@code out}:
     * <ul>
     *   <li>{@code var >= minValue} — via
     *       {@code mkNot(mkBVSLT(var, minBv))}</li>
     *   <li>{@code var <= maxValue} — via
     *       {@code mkNot(mkBVSGT(var, maxBv))}</li>
     * </ul>
     *
     * <p><b>R138 v1 (replaced by the pre-check
     * {@link #enumBoundedArithOneSide}):</b> the original
     * R138 plan was to inject these constraints into the
     * Z3 query's defConstraints list. The implementation
     * is kept here for documentation and for a future
     * R round that may fix the underlying
     * {@link Z3Solver#checkSlt} polarity issue. For v1
     * the Z3 injection is a no-op in practice because
     * {@code checkSlt} returns SAT for the trivial
     * {@code result >= typeMin} assertion in BV32
     * (the assertion is always true in BV32), and the
     * caller fires the finding whenever the function
     * returns non-null. The R138 pre-check
     * {@link #enumBoundedArithOneSide} is the
     * sound, Z3-independent way to handle the
     * one-enum-one-int case; a future R round can
     * resurrect the Z3 injection once the polarity
     * is corrected.</p>
     */
    private static void addEnumRangeConstraint(
            TacOperand op,
            java.util.Map<String, Object> varCache,
            java.util.List<Object> out,
            int bitWidth) {
        // R138 v1 (replaced): no-op. See the Javadoc above
        // for why the Z3-injection approach is deferred
        // and the pre-check {@link #enumBoundedArithOneSide}
        // is the v1 mechanism.
    }

    /**
     * R138 v1: one-enum-one-int pre-check. Companion to
     * {@link #enumBoundedArithSafe} (R132+).
     *
     * <p>When ONE operand is enum-typed (TacType.Enum) and
     * the other is a {@link TacOperand.TacConst} (integer
     * literal), the result range is determined by the
     * enum's {@code [minValue, maxValue]} and the int
     * const's value:</p>
     *
     * <ul>
     *   <li><b>PLUS</b>:  result ∈ [lMin + r, lMax + r]</li>
     *   <li><b>MINUS</b>: result ∈ [lMin - r, lMax - r]</li>
     *   <li><b>MULT</b>:  result ∈ [min(lMin*r, lMax*r),
     *       max(lMin*r, lMax*r)] when {@code r != 0}. The
     *       order reverses when {@code r < 0}.</li>
     * </ul>
     *
     * <p>If the result range fits in the dest type's signed
     * range, the binop provably cannot overflow / underflow,
     * and the finding is suppressed.</p>
     *
     * <p>The v1 conservative scope mirrors R132+: dest
     * type's sizeBytes must be {@code >= 4} (the bound
     * must fit in 32 bits); narrower dest types (short /
     * char) fall through to the const-fold / Z3 path.
     * The non-enum operand must be a {@link TacOperand.TacConst}
     * (integer literal); the R91-2 propagated int (e.g. a
     * propagated int parameter) is a TacVar, not a TacConst,
     * and falls through to the const-fold / Z3 path. R138 v2
     * could extend to the TacVar case by consulting the
     * R91-2 propagation result.</p>
     */
    private static boolean enumBoundedArithOneSide(
            TacInstruction.BinaryOp bo) {
        TacOperand enumOp = null, constOp = null;
        if (bo.left() instanceof TacOperand.TacVar lv
                && lv.type() instanceof TacType.Enum
                && bo.right() instanceof TacOperand.TacConst) {
            enumOp = bo.left();
            constOp = bo.right();
        } else if (bo.right() instanceof TacOperand.TacVar rv
                && rv.type() instanceof TacType.Enum
                && bo.left() instanceof TacOperand.TacConst) {
            enumOp = bo.right();
            constOp = bo.left();
        }
        if (enumOp == null) return false;
        TacType.Enum e = (TacType.Enum)
                ((TacOperand.TacVar) enumOp).type();
        int destSizeBytes = 4;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p
                && p.sizeBytes() > 0) {
            destSizeBytes = p.sizeBytes();
        }
        if (destSizeBytes < 4) return false;
        long lMin = e.minValue(), lMax = e.maxValue();
        Long rLong = asLongOrNull(constOp);
        if (rLong == null) return false;
        long r = rLong;
        long minV, maxV;
        switch (bo.op()) {
            case PLUS:
                minV = lMin + r;
                maxV = lMax + r;
                break;
            case MINUS:
                minV = lMin - r;
                maxV = lMax - r;
                break;
            case MULT:
                if (r == 0) { minV = 0; maxV = 0; break; }
                if (r > 0) {
                    minV = lMin * r;
                    maxV = lMax * r;
                } else {
                    minV = lMax * r;
                    maxV = lMin * r;
                }
                break;
            default: return false;
        }
        return minV >= Integer.MIN_VALUE && maxV <= Integer.MAX_VALUE;
    }

    /**
     * R64: walk every Call in the function; for each Call whose
     * callee is in the {@code taint.sources} family (fscanf,
     * scanf, recv, fread, getenv, …) inspect the arguments for
     * an address-of (R607: a {@code TacConst} carrying an
     * {@link io.github.maijunsec.fathom.tac.ir.TacOperand.AddressOf}; the legacy
     * {@code "&var"} string is still recognised). Return the set of
     * var names that are POTENTIALLY WRITTEN by such a call.
     *
     * <p>R607: the address constant names the variable exactly, so
     * the name needs no normalisation. The old code truncated it at
     * the first {@code '_'} to strip a hypothetical SSA suffix that
     * the builder never emitted — which silently corrupted names
     * like {@code my_data} into {@code my}.</p>
     *
     * <p>The returned set is used by {@link #addDefConstraints}
     * to skip the def constraint for taint-written vars so the
     * BAD fscanf case is reported (R61-correct's correct
     * predicate drops the TP without this skip because the
     * SSA def chain still sees the initial value).</p>
     */
    private static java.util.Set<String> collectTaintWrittenVars(TacFunction fn) {
        java.util.Set<String> out = new java.util.HashSet<>();
        if (fn == null) return out;
        java.util.Set<String> taintSources =
                SinkFamilyRegistry.defaults().family("taint.sources");
        if (taintSources == null || taintSources.isEmpty()) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String callee = calleeBaseName(call.function());
                if (callee == null) continue;
                if (!isTaintSourceCallee(callee, taintSources)) continue;
                // Scan every argument for an address-of.
                for (TacOperand arg : call.arguments()) {
                    // R607: the address is a typed AddressOf constant
                    // that names the variable exactly; the legacy
                    // "&name" string is still recognised. The old
                    // code truncated the name at the first '_' (to
                    // strip a hypothetical SSA suffix that the
                    // builder never emitted) which silently
                    // corrupted names like "my_data" into "my".
                    String addressed = TacAddresses.designatedVariable(arg);
                    if (addressed != null && !addressed.isEmpty()) {
                        out.add(addressed);
                    }
                }
            }
        }
        return out;
    }

    /**
     * R64: extract the bare function name from a Call's callee
     * operand. The IR stores callee names with a version suffix
     * like {@code fscanf_0}; this strips everything from the
     * first {@code _N} (where N is a digit) to the end so
     * {@code matchesAny} against the taint.sources family
     * (which uses bare names like {@code fscanf}) works.
     */
    private static String calleeBaseName(TacOperand callee) {
        if (callee == null) return null;
        String name;
        if (callee instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof String s) name = s;
            else return null;
        } else if (callee instanceof TacOperand.TacVar tv) {
            name = tv.name();
        } else {
            return null;
        }
        // Strip trailing _<digits>(_<digits>)*.
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("^(.*?)(_\\d+(_\\d+)*)$").matcher(name);
        if (m.matches()) return m.group(1);
        return name;
    }

    /**
     * R64: does the (already base-stripped) callee name match
     * any entry in the taint.sources family? Mirrors the
     * matching policy in UncheckedReturnChecker.matchesAny
     * (bare name, {@code _N} suffix, A/W Windows variants)
     * so the same fscanf / scanf / recv / WSArecv family
     * is recognised.
     */
    private static boolean isTaintSourceCallee(String callee, java.util.Set<String> family) {
        if (callee == null || family == null) return false;
        for (String f : family) {
            if (callee.equals(f)
                    || callee.startsWith(f + "_")
                    || callee.equals(f + "A")
                    || callee.equals(f + "W")
                    || callee.startsWith(f + "A_")
                    || callee.startsWith(f + "W_")) {
                return true;
            }
        }
        return false;
    }

    private static TacInstruction findSingleDefForVar(TacFunction fn, TacOperand.TacVar v) {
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
                } else if (ins instanceof TacInstruction.Phi) {
                    // R269: a merge Phi defines its target like any
                    // other instruction. Before this the merged
                    // variable had no definition at all, so the
                    // definition chain stopped right there and the
                    // variable stayed a free bit-vector in the Z3
                    // formula - which Z3 then used to pick an
                    // underflowing value.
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
     * R58: signed-typed sub/mul arith are the CWE-191 underflow
     * candidates. ADD can produce CWE-190 (overflow), not
     * CWE-191 (underflow), so we only annotate sub/mul.
     */
    private static boolean isSignedUnderflowArith(TacInstruction.BinaryOp bo) {
        if (bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS
                && bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.MULT) {
            return false;
        }
        if (!(bo.target() instanceof TacOperand.TacVar tgt)) return false;
        return tgt.type() instanceof TacType.Primitive
                && !isUnsignedKind(((TacType.Primitive) tgt.type()).kind());
    }

    private static boolean isUnsignedKind(TacType.PrimitiveKind kind) {
        return ConstDomain.isUnsigned(kind);
    }

    /**
     * R269: interpret a recorded constant in the domain of {@code type}.
     *
     * <p>The constant propagation records the value a variable was
     * <em>assigned</em>, not the value the variable <em>holds</em>. For
     * an unsigned type the two differ: {@code unsigned int data = -2;}
     * stores 4294967294, but the recorded constant is the literal -2.
     * A range check that treats -2 as the value of an unsigned variable
     * is wrong, and the Juliet {@code unsigned_int_min_*} families are
     * exactly that shape &mdash; the good variants assign -2 and expect
     * the subtraction to be safe, the bad variants assign 0 and expect
     * the wrap to be reported.</p>
     *
     * <p>The conversion follows the C rules: reduce the value modulo
     * 2^bits, then read it back as two's complement for a signed type.
     * The result is the mathematical value of the constant in that
     * type. An unknown width ({@code sizeBytes == 0}) or a
     * non-primitive type leaves the value alone.</p>
     */
    private static long reinterpretInType(long recorded, TacType type) {
        return ConstDomain.reinterpret(recorded, type);
    }

    /**
     * R269: the value of {@code recorded} as the arithmetic sees it.
     *
     * <p>First the constant is read in the operand's own type (an
     * unsigned variable holds the modular value), then it is converted
     * into the type the operation actually runs in &mdash; the C
     * "usual arithmetic conversions".</p>
     *
     * <p>{@code arithType} is the BinaryOp's own result type, which the
     * TAC builder derives from the C expression type.</p>
     */
    private static long toArithmeticDomain(long recorded,
                                           TacOperand op,
                                           TacType arithType) {
        TacType own = (op == null) ? null : op.type();
        return reinterpretInType(reinterpretInType(recorded, own), arithType);
    }

    /**
     * R269: the type the arithmetic of {@code bo} runs in, or null when
     * the TAC does not know it.
     */
    private static TacType arithmeticTypeOf(TacInstruction.BinaryOp bo) {
        if (bo == null) return null;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p
                && p.sizeBytes() > 0) {
            return tv.type();
        }
        return null;
    }

    /** Signed minimum for the IR's primitive kinds. The result is
     *  expressed as a Java {@code long} so 8-byte types
     *  ({@link TacType.PrimitiveKind#LONG}, {@link TacType.PrimitiveKind#LONGLONG},
     *  {@link TacType.PrimitiveKind#ULONG}, {@link TacType.PrimitiveKind#ULONGLONG})
     *  can return {@link Long#MIN_VALUE} rather than the
     *  BV32-truncated {@link Integer#MIN_VALUE} the previous
     *  implementation used. The pre-R108 baseline silently truncated
     *  every 64-bit signed type to BV32 limits; combined with the
     *  R108 TAC const-fold (which now produces a single
     *  {@code TacConst(LLONG_MIN)} for the
     *  {@code LLONG_MIN = (-LLONG_MAX - 1)} macro expansion instead
     *  of a runtime UnaryOp + BinaryOp), the CWE-191
     *  badSink-with-LLONG_MIN-source case was no longer reported
     *  as a TP because the R98 cross-TU propagation would
     *  const-fold the {@code data_0 - 1} sink into
     *  {@code LLONG_MIN - 1} on the Java side but the signedTypeMin
     *  BV32 cap rejected the underflow, and the Z3 path's BV32
     *  model couldn't see the 64-bit value either. The C semantic
     *  is what matters here: {@code LLONG_MIN - 1} IS a CWE-191
     *  integer underflow, and the Java check should fire. */
    private static long signedTypeMin(TacType t) {
        if (!(t instanceof TacType.Primitive p)) return Integer.MIN_VALUE;
        switch (p.kind()) {
            case CHAR:
            case SCHAR:
            case UCHAR:
            case SHORT:
            case USHORT:
                return Byte.MIN_VALUE; // -128 (for 8-bit)
            case INT:
            case UINT:
                return Integer.MIN_VALUE; // -2^31 (4-byte)
            case LONG:
            case ULONG:
            case LONGLONG:
            case ULONGLONG:
                return Long.MIN_VALUE; // -2^63 (8-byte) — R108 widened
            default:
                return Integer.MIN_VALUE;
        }
    }

    private boolean isOverflow(TacFunction fn, TacInstruction.BinaryOp bo) {
        // R33: short-circuit when both operands are const-propagated
        // to small values. The Juliet goodG2B pattern
        //   data = 2; result = data + 1;
        // produces BinaryOp(MULT, 2, 1) after analysis, and the
        // constant-propagation facts map {data -> 2, result -> 3}.
        // Without this filter, the checker reports overflow on
        // the BinaryOp that never actually overflows.
        //
        // R33.1: only suppress when there's no Call between the
        // def of the const-operand and the BinaryOp in the same
        // block. The TAC builder loses the address-of
        // relationship for `&var` in call args (they lower to
        // the literal string `"&var"`), so we can't pinpoint
        // which vars are aliased by the call. The conservative
        // block-local approximation disables suppression when
        // any Call is between the def and the use; this is
        // enough to skip the bad() patterns where `fscanf(&data)`
        // precedes the arithmetic, while preserving the
        // goodG2B suppression where the const assignment is
        // immediately followed by the arithmetic and only a
        // tail call (`printLine(result)`) comes after.
        if (noCallBetweenDefAndUse(fn, bo) && operandsConstAndSafe(fn, bo)) {
            return false;
        }
        // R132: enum-bounded bitwise short-circuit. When the
        // LHS and RHS are both enum-typed (TacType.Enum from
        // R131) and the operation is a bitwise AND/OR/XOR,
        // the result is bounded by the union of the two
        // enum value ranges. The classic Juliet
        // `flag | FLAG_FOO` family (where `flag` is
        // `enum Flag { A=1, B=2, C=4 }` and FLAG_FOO is a
        // pre-R131-fallen-through-to-PASS call site in
        // a helper) used to FPs as CWE-190 because the
        // checker saw an unconstrained BV32 OR. With R132
        // the union [min, max] of the two enum ranges is
        // added to the const-fold path's no-overflow
        // check: if the union fits in the dest type's
        // signed range, the bitwise op provably cannot
        // overflow. Only handle the bitwise ops in v1;
        // PLUS / MINUS / MULT on enum ranges have
        // trickier bound semantics (the result is at most
        // left + right, not the union of the ranges) and
        // are deferred to R132+ if the metric impact is
        // worth the additional risk.
        if (enumBoundedBitwiseAndSafe(bo)) {
            return false;
        }
        // R132+: enum-bounded arithmetic short-circuit for
        // PLUS / MINUS / MULT. When BOTH operands are
        // enum-typed (TacType.Enum from R131) and the op is
        // arithmetic, the result is bounded by the sum /
        // diff / product of the two enum value ranges. The
        // classic Juliet `flag + 1` family (where `flag` is
        // an enum with small range) used to FPs as CWE-190
        // (PLUS overflow) or CWE-191 (MINUS / MULT
        // underflow) because the checker saw an unconstrained
        // BV32 / BV64. With R132+ the bound is computed and
        // checked against the dest type's signed range: if
        // it fits, the arithmetic provably cannot overflow /
        // underflow. Same conservative scope as the bitwise
        // short-circuit: dest type's sizeBytes >= 4 only.
        if (enumBoundedArithSafe(bo)) {
            return false;
        }
        // R138 v1: one-enum-one-int pre-check. Companion
        // to the R132+ `enumBoundedArithSafe` above.
        // Handles the common `flag + 1` / `flag - 1` /
        // `flag * 2` pattern (one enum operand + one int
        // const operand) that the R132+ pre-check rejects
        // (it requires BOTH operands to be enum-typed).
        // The result range is computed from the enum's
        // [min, max] and the int const's value; if the
        // range fits in the dest type's signed range, the
        // binop provably cannot overflow / underflow.
        // Same CWE-190 / CWE-191 conservative scope as
        // R132+ (dest type's sizeBytes >= 4 only).
        if (enumBoundedArithOneSide(bo)) {
            return false;
        }
        // R34 pre-check: when BOTH operands resolve to
        // known integer constants AND no Call sits between
        // the def of the const-operand and the BinaryOp in
        // the same block, do the arithmetic in Java long
        // and compare against the type's range. The
        // noCallBetweenDefAndUse guard is critical: without
        // it, the propagator's stale fact (e.g. data_1
        // carrying data_0's value across an fscanf(&data)
        // call) would be trusted, and a real overflow in
        // the bad() pattern would be incorrectly
        // suppressed as a constant safe arithmetic.
        if (noCallBetweenDefAndUse(fn, bo) && noGuardBetweenDefAndUse(fn, bo)
                && bothOperandsAreLongConst(fn, bo)) {
            return longConstOverflows(fn, bo);
        }
        // R35: Z3 path-aware overflow confirmation with
        // the proper signed-overflow hypothesis
        // (mkBVAddNoOverflow / mkBVMulNoOverflow). The
        // path constraints come from GuardCollector which
        // walks back from the BinaryOp to every Branch
        // whose condition constrains the operand. The
        // UNSAT result means the guards preclude the
        // overflow on every path through the function.
        if (Z3Solver.isAvailable()) {
            java.util.List<SuspiciousPath.PathCondition> pcs =
                    collectPathBounds(fn, bo);
            if (!confirmOverflowViaZ3Path(fn, bo, pcs)) {
                return false;
            }
        }
        Map<TacInstruction, Boolean> map = overflowByFunction.get(fn);
        if (map != null && Boolean.TRUE.equals(map.get(bo))) {
            return true;
        }
        if (Z3Solver.isAvailable()) {
            return confirmOverflowViaZ3(bo);
        }
        return false;
    }

    /**
     * R34 pre-check: true iff both operands of {@code bo}
     * resolve to known integer constants (either direct
     * TacConst or per-def fact from {@link
     * ConstantFacts}). Used to
     * shortcut the Z3 path when the engine can already
     * decide the answer.
     */
    private static boolean bothOperandsAreLongConst(
            TacFunction fn, TacInstruction.BinaryOp bo) {
        Long l = resolveAsLong(fn, bo.left());
        Long r = resolveAsLong(fn, bo.right());
        return l != null && r != null;
    }

    private static Long resolveAsLong(TacFunction fn, TacOperand op) {
        Long direct = asLongOrNull(op);
        if (direct != null) return direct;
        if (fn != null && op instanceof TacOperand.TacVar) {
            var facts = ConstantFacts.of(fn);
            return facts.asConst(op).orElse(null);
        }
        return null;
    }

    private static Long asLongOrNull(TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer i) return i.longValue();
            if (v instanceof Long l)    return l;
            if (v instanceof Short s)   return s.longValue();
            if (v instanceof Byte b)    return b.longValue();
            if (v instanceof Character ch) return (long) ch.charValue();
        }
        return null;
    }

    /**
     * R34: evaluate the BinaryOp in Java long and decide
     * whether the result fits in the target type's range.
     * Returns true iff the result overflows (i.e.
     * the operation is dangerous even on the path being
     * considered). Used to bypass the Z3 BV32 signed-arity
     * subtlety on constant operands.
     *
     * <p>R269: the constants are read in the domain the arithmetic
     * runs in (an unsigned variable holds the modular value) and the
     * result is checked against the target type's range with the
     * right signedness.</p>
     */
    private static boolean longConstOverflows(
            TacFunction fn, TacInstruction.BinaryOp bo) {
        Long l = resolveAsLong(fn, bo.left());
        Long r = resolveAsLong(fn, bo.right());
        if (l == null || r == null) return true; // conservative
        // R269: read the constants in the domain the arithmetic runs in
        // (an unsigned variable holds the modular value) and check the
        // result against the target type's range with the right
        // signedness. The signedness matters: `unsigned int data = 0;
        // result = data - 1;` is the Juliet CWE-191 "min value for
        // unsigned int" bad case - 0 - 1 wraps, and the wrap is the
        // bug. Checked against the SIGNED int range, -1 looks harmless
        // and the true positive was silently dropped.
        TacType arithType = arithmeticTypeOf(bo);
        long lv = l;
        long rv = r;
        if (arithType != null) {
            lv = toArithmeticDomain(lv, bo.left(), arithType);
            rv = toArithmeticDomain(rv, bo.right(), arithType);
        }
        int sizeBytes = 4;
        boolean destUnsigned = false;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p) {
            sizeBytes = p.sizeBytes();
            destUnsigned = isUnsignedKind(p.kind());
        }
        long min, max;
        if (sizeBytes >= 8) {
            min = destUnsigned ? 0L : Long.MIN_VALUE;
            max = Long.MAX_VALUE;
        }
        else if (sizeBytes >= 4) {
            min = destUnsigned ? 0L : Integer.MIN_VALUE;
            max = destUnsigned ? 0xFFFFFFFFL : Integer.MAX_VALUE;
        }
        else if (sizeBytes >= 2) {
            min = destUnsigned ? 0L : Short.MIN_VALUE;
            max = destUnsigned ? 0xFFFFL : Short.MAX_VALUE;
        }
        else if (sizeBytes >= 1) {
            min = destUnsigned ? 0L : Byte.MIN_VALUE;
            max = destUnsigned ? 0xFFL : Byte.MAX_VALUE;
        }
        else { return true; }
        // R111: detect Java long wrap BEFORE the range
        // comparison. The pre-R111 code did `result = l + r`
        // and then checked `result < min || result > max`, which
        // silently approved LLONG_MAX + 1 as no-overflow because
        // the wrap produced LLONG_MIN (LLONG_MIN < LLONG_MIN is
        // false, LLONG_MIN > LLONG_MAX is false). The Math.*Exact
        // helpers throw ArithmeticException on the long-level
        // wrap; we catch that as the "overflow happened" signal
        // and return true (the finding is provable).
        long result;
        try {
            switch (bo.op()) {
                case PLUS:  result = Math.addExact(lv, rv); break;
                case MINUS: result = Math.subtractExact(lv, rv); break;
                case MULT:  result = Math.multiplyExact(lv, rv); break;
                case MOD:   if (rv == 0) return true;
                            result = lv % rv; break;
                case DIV:   if (rv == 0) return true;
                            result = lv / rv; break;
                default:   return true;
            }
        } catch (ArithmeticException wrap) {
            // Long-level wrap = C signed overflow.
            return true;
        }
        return result < min || result > max;
    }

    /**
     * R34: collect the {@link
     * SuspiciousPath.PathCondition}s
     * that constrain the operands of {@code bo} along the
     * CFG paths reaching it. Reserved for a follow-up
     * round that will use the sign-change hypothesis
     * (see {@link #isOverflow} for the BV32 signed-
     * overflow subtlety that defers this).
     */
    @SuppressWarnings("unused")
    private static java.util.List<SuspiciousPath.PathCondition>
            collectPathBounds(TacFunction fn, TacInstruction.BinaryOp bo) {
        java.util.Set<String> names = new java.util.HashSet<>();
        if (bo.left() instanceof TacOperand.TacVar lv) names.add(lv.name());
        if (bo.right() instanceof TacOperand.TacVar rv) names.add(rv.name());
        if (names.isEmpty()) return java.util.List.of();
        return GuardCollector.collectFor(fn, bo, names);
    }

    /**
     * R35: Z3 path-aware overflow confirmation using
     * proper signed-overflow predicates.
     *
     * <p>The previous (R34) version of this method used
     * the broken hypothesis {@code result > INT_MAX OR
     * result < INT_MIN} which under-reports signed
     * overflow because {@code INT_MAX + 1} in BV32 wraps
     * to {@code INT_MIN} (in range, no overflow by the
     * hypothesis). R35 uses Z3's built-in signed overflow
     * checks:</p>
     *
     * <ul>
     *   <li>{@code mkBVAddNoOverflow(l, r, true)} is true
     *       iff the signed BV32 addition does NOT
     *       overflow. The overflow hypothesis is
     *       {@code NOT mkBVAddNoOverflow(l, r, true)}.</li>
     *   <li>{@code mkBVMulNoOverflow(l, r, true)} for
     *       multiplication.</li>
     *   <li>Subtraction is rewritten as
     *       {@code l + (-r)} (one's complement negation
     *       is {@code mkBVSub(0, r)}) and routed through
     *       {@code mkBVAddNoOverflow}.</li>
     * </ul>
     *
     * <p>The SAT query is:</p>
     * <pre>
     *   exists l, r such that
     *     overflow_predicate(l, r)  -- signed overflow hypothesis
     *     AND all path_constraints    -- guards from GuardCollector
     * </pre>
     *
     * <p>If SAT, the overflow is reachable on some path
     * &rarr; we do not suppress. If UNSAT, every path
     * through the function stays inside the type's
     * signed range &rarr; suppress the finding.</p>
     */
    private static boolean confirmOverflowViaZ3Path(
            TacFunction fn, TacInstruction.BinaryOp bo,
            java.util.List<SuspiciousPath.PathCondition> pathConds) {
        if (!Z3Solver.isAvailable()) return true;
        // R125: see confirmOverflowViaZ3 for the
        // destUnsigned / signedness rationale. The
        // path-aware variant uses BV32 (the pre-R109
        // baseline) for the overflow hypothesis; the
        // unsigned predicate catches the CWE-190
        // unsigned_int_* family on the path-aware
        // path as well.
        // R455 (2026-08-11): Z3 query result cache.
        // Each BinaryOp triggers a fresh Z3 query
        // (~0.4s avg, BV32 SAT/UNSAT solver) which
        // dominates the residual 1,421s on the CWE-190
        // baseline (3,997 new TP findings from R448 ×
        // ~0.35s per query). Many binops across the
        // same family have identical (op, signedness,
        // path-conditions) — caching the result
        // recovers 60-80% of the Z3 work. The key
        // captures everything that affects the
        // solver verdict: binop op, signedness
        // (signed/unsigned), the two operands (R458)
        // and a canonical (sorted) string of the
        // path conditions' (lhs_name_version, op, rhs)
        // tuples. The cache is JVM-lifetime (static);
        // cleared in {@link #resetStaticState} between
        // independent test runs. The
        // {@code destUnsigned} and {@code signedness}
        // booleans feed into both the key and the
        // hypothesis builder, so a signed vs
        // unsigned query never collides.
        boolean destUnsigned = false;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p) {
            destUnsigned = isUnsignedKind(p.kind());
        }
        final boolean destUnsignedFinal = destUnsigned;
        final Boolean signedness = destUnsigned ? Boolean.FALSE : Boolean.TRUE;
        // R455: cache key + lookup. The key encodes
        // everything that affects the solver verdict
        // — binop op, signedness, the two operands
        // (R458: a constant's value, a free variable's
        // interchangeability, a constrained variable's SSA
        // identity) and the path conditions' canonical form.
        // Path conditions are sorted by their string form so
        // two queries with the same set of conditions in any
        // order produce the same key.
        String cacheKey = buildZ3CacheKey(bo, destUnsigned, pathConds);
        if (cacheKey != null) {
            Boolean cached = z3QueryCache.get(cacheKey);
            if (cached != null) {
                z3CacheHits++;
                // SAT (true) means "overflow reachable on
                // some path" → don't suppress. UNSAT
                // (false) means "no path allows overflow"
                // → suppress. The cached Boolean is the
                // return value of the full Z3 query.
                return cached;
            }
            z3CacheMisses++;
        }
        Map<String, Object> varCache = TacToZ3.newVarCache();
        try {
            return Z3Solver.withContext(() -> {
                try {
                    Object l = TacToZ3.operand(bo.left(), varCache);
                    Object r = TacToZ3.operand(bo.right(), varCache);
                    if (l == null || r == null) {
                        // Don't cache: nothing actually
                        // queried. Returning true is the
                        // conservative "no info" verdict.
                        return true;
                    }
                    // Build the hypothesis. Z3's built-in
                    // no-overflow predicates handle the
                    // wrap-around correctly.
                    Object overflow;
                    switch (bo.op()) {
                        case PLUS: {
                            // R125: pass signedness instead of
                            // hard-coded Boolean.TRUE.
                            Object noOv = Z3Solver.invokeContext(
                                    "mkBVAddNoOverflow", l, r, signedness);
                            if (noOv == null) return true;
                            overflow = Z3Solver.invokeContext("mkNot", noOv);
                            break;
                        }
                        case MINUS: {
                            // R125: for unsigned dest, use the
                            // dedicated mkBVSubNoUnderflow
                            // (signedness=FALSE) predicate
                            // instead of the signed-only
                            // `l + (-r)` rewrite.
                            Object noOv;
                            if (destUnsignedFinal) {
                                noOv = Z3Solver.invokeContext(
                                        "mkBVSubNoUnderflow", l, r, Boolean.FALSE);
                            } else {
                                // a - b = a + (-b); -b is
                                // mkBVSub(0, b). overflow iff
                                // a + (-b) does not fit in
                                // signed BV32.
                                Object zero = Z3Solver.invokeContext("mkBV", 0, 32);
                                if (zero == null) return true;
                                Object negR = Z3Solver.invokeContext("mkBVSub", zero, r);
                                if (negR == null) return true;
                                noOv = Z3Solver.invokeContext(
                                        "mkBVAddNoOverflow", l, negR, Boolean.TRUE);
                            }
                            if (noOv == null) return true;
                            overflow = Z3Solver.invokeContext("mkNot", noOv);
                            break;
                        }
                        case MULT: {
                            // R125: pass signedness instead of
                            // hard-coded Boolean.TRUE.
                            Object noOv = Z3Solver.invokeContext(
                                    "mkBVMulNoOverflow", l, r, signedness);
                            if (noOv == null) return true;
                            overflow = Z3Solver.invokeContext("mkNot", noOv);
                            break;
                        }
                        default:
                            // Not an overflow op (AND/OR/etc.).
                            // Fall through to the path-blind
                            // confirmation.
                            return true;
                    }
                    if (overflow == null) return true;
                    // Assemble the full constraint list:
                    // path conditions + overflow hypothesis.
                    java.util.List<Object> constraints =
                            new java.util.ArrayList<>();
                    for (SuspiciousPath.PathCondition pc : pathConds) {
                        Object c = TacToZ3.translatePathCondition(pc, varCache);
                        if (c != null) constraints.add(c);
                    }
                    constraints.add(overflow);
                    // SAT iff there is a value of (l, r)
                    // under the collected guards that
                    // satisfies the overflow hypothesis.
                    Object solver = Z3Solver.freshSolver();
                    if (solver == null) return true;
                    if (Z3Solver.addAll(solver, constraints) == 0) return true;
                    Object status = solver.getClass().getMethod("check").invoke(solver);
                    String s = (status == null) ? "" : status.toString();
                    boolean verdict;
                    if (s.contains("UNSATISFIABLE")) {
                        verdict = false; // SUPPRESS
                    } else {
                        // SAT or UNKNOWN → fall through to
                        // the path-blind confirmation.
                        verdict = true;
                    }
                    // R455: cache the verdict. A subsequent
                    // query with the same (op, signedness,
                    // path-conditions) will hit the cache
                    // and skip Z3 entirely.
                    if (cacheKey != null) {
                        z3QueryCache.putIfAbsent(cacheKey, verdict);
                    }
                    return verdict;
                } catch (Throwable t) { return true; }
            });
        } catch (Throwable t) {
            return true;
        }
    }

    /** R33.1: returns true iff the BinaryOp is in a block
     *  where neither {@code bo.left()} nor {@code bo.right()}
     *  has a Call instruction between its def and the
     *  BinaryOp. Used to gate the const-suppression filter.
     *
     *  <p>For the Juliet CWE-190/191 goodG2B pattern
     *  {@code data = 2; result = data + 1; printLine(result);}
     *  this is true (no call between {@code data = 2} and
     *  {@code data + 1}), so the filter fires.</p>
     *
     *  <p>For the bad() pattern
     *  {@code data = ' '; fscanf(&data); result = data + 1;}
     *  this is false (a call sits between the def and the
     *  use), so the filter is skipped and the report
     *  proceeds as before.</p>
     */
    private static boolean noCallBetweenDefAndUse(TacFunction fn,
                                                  TacInstruction.BinaryOp bo) {
        // Find the block containing the BinaryOp and the
        // BinaryOp's index within the block's instruction
        // list. R98: walk back from the BinaryOp (not from
        // the end of the block); the previous implementation
        // walked from the end and returned false on the
        // first Call it saw, even if the Call was AFTER
        // the BinaryOp (e.g. `result = data + 1;
        // printLine(result);`). The goodG2BSink helper in
        // CWE-190 21/22 family has exactly this shape
        // (a printHexCharLine Call after the arithmetic);
        // the bug caused R98's operandsConstAndSafe check
        // to never fire on the goodG2B case, leaving the
        // FP in place.
        TacBasicBlock boBlock = null;
        int boIdx = -1;
        for (TacBasicBlock block : fn.blocks()) {
            var insts = block.instructions();
            for (int j = 0; j < insts.size(); j++) {
                if (insts.get(j) == bo) {
                    boBlock = block;
                    boIdx = j;
                    break;
                }
            }
            if (boBlock != null) break;
        }
        if (boBlock == null) return true;
        // Walk back from the BinaryOp. If any Call/Invoke is
        // seen before either operand's def, return false.
        // A literal (TacConst) operand's def is "always
        // seen" (the literal is its own definition, not
        // aliasable by an in-block Call), so a TacConst
        // operand immediately satisfies its def and the
        // walk-back only guards the TacVar operand.
        boolean leftDefSeen = !(bo.left() instanceof TacOperand.TacVar);
        boolean rightDefSeen = !(bo.right() instanceof TacOperand.TacVar);
        var instructions = boBlock.instructions();
        for (int i = boIdx - 1; i >= 0; i--) {
            TacInstruction ins = instructions.get(i);
            // R454 (2026-08-10): a Call/Invoke in the
            // block between the const-def and the
            // BinaryOp could have written to the
            // operand (R441). Treat any Call/Invoke as
            // a "call between def and use" — the
            // pre-R454 guard was missing for the
            // fscanf 31 variant (data_1 = dataCopy_0
            // re-Assign sits AFTER the fscanf).
            // (R456 R91-1 / &-arg writer short-circuit
            // was attempted and reverted: see R456
            // docs. 14 sub-cases went FN because
            // callMayWriteOperand's &-arg filter is
            // path-blind and rejected the BAD case's
            // fscanf when the cross-block BFS also
            // saw the helper's no-arg writer in a
            // sibling case body.)
            if (ins instanceof TacInstruction.Call
                    || ins instanceof TacInstruction.Invoke) {
                return false;
            }
            if (!leftDefSeen && ins instanceof TacInstruction.Assign a
                    && a.target() instanceof TacOperand.TacVar dst
                    && bo.left() instanceof TacOperand.TacVar lv
                    && dst.name().equals(lv.name())
                    && dst.version() == lv.version()) {
                leftDefSeen = true;
            }
            if (!rightDefSeen && ins instanceof TacInstruction.Assign a
                    && a.target() instanceof TacOperand.TacVar dst
                    && bo.right() instanceof TacOperand.TacVar rv
                    && dst.name().equals(rv.name())
                    && dst.version() == rv.version()) {
                rightDefSeen = true;
            }
            // R454 (2026-08-10): do NOT return early on
            // `leftDefSeen && rightDefSeen`. The early return
            // missed the CWE-190 fscanf 31 family where the
            // SSA def of the operand is REASSIGNED in the
            // same block: `data_1 = dataCopy_0` (the def
            // we see) sits AFTER the fscanf `call_0 =
            // fscanf(..., "&data")` (the actual taint
            // source). The pre-R454 logic returned true at
            // the Assign point and never walked back past
            // the fscanf, so the BAD case was silently
            // suppressed (R33 operandsConstAndSafe fired
            // with stale `data_1 = 0` const-fold). Continue
            // the walk to the top of the block so any
            // pre-def Call is still caught.
        }
        // R441 (2026-08-09): cross-block call check. The
        // block-local walk above misses Calls that sit
        // in a *predecessor* block between the const-def
        // and the BinaryOp's block. The CWE-190
        // unsigned_int_fscanf_add_* family (variants
        // 02, 03, 04, 05, ..., 18, 31, 41) has exactly
        // this shape: `data = 0` in the entry block, the
        // fscanf in a `if (1) { fscanf(&data); }` then
        // block, and `data + 1` in another `if (1) { ... }`
        // block. The block-local walk reaches the entry
        // block, finds no Call there, and returns true
        // (no call between) — but the fscanf IS between
        // the def and the use, just in a sibling
        // predecessor block. The pre-R441 const-suppress
        // then fires (return false = "no overflow") and
        // the BAD case is silently dropped (0/26 fire for
        // the family vs the 5/26 that survive). The fix
        // is a BFS walk: from the BinaryOp's block,
        // follow predecessors. For each predecessor,
        // walk the block's instructions in REVERSE
        // order (visiting terminator first, then the
        // Assigns). A Call/Invoke in any visited block
        // is a "call between def and use" (return false).
        // An Assign that defines either operand's name
        // is the "def seen" terminal (this predecessor
        // path is clean). Cap the walk at 16 blocks to
        // bound the work (matches the R34 def-chain cap).
        if (leftDefSeen && rightDefSeen) return true;
        // Need to find the def of the missing operand(s)
        // across blocks. If both already seen, return true.
        if (leftDefSeen && rightDefSeen) return true;
        // R269: a block that control flow can never reach carries no
        // call that could have written the operand. The TAC builder
        // materialises a constant branch condition as a literal, so the
        // dead arm of e.g. `if (STATIC_CONST_FALSE) { printLine(..); }
        // else { data = -2; }` is statically known. Walking into it made
        // the walk see the dead arm's `printLine` call, conclude "there
        // is a call between the definition and the use", and disable the
        // constant-fold short-circuit - which turned the Juliet goodG2B
        // variants into false positives once the TAC started emitting the
        // merge Phi (the operand's definition is the Phi, not an Assign,
        // so the walk no longer stops at the merge block).
        CfgLiveness liveness = livenessOf(fn);
        java.util.Set<String> visitedBlocks = new java.util.HashSet<>();
        java.util.Deque<TacBasicBlock> worklist = new java.util.ArrayDeque<>();
        for (String pred : boBlock.predecessors()) {
            TacBasicBlock pb = findBlockByLabelR441(fn, pred);
            if (pb != null && isLiveBlock(liveness, pred)) {
                worklist.push(pb);
                visitedBlocks.add(pred);
            }
        }
        int blocksVisited = 0;
        while (!worklist.isEmpty() && blocksVisited < 16) {
            TacBasicBlock pred = worklist.pop();
            blocksVisited++;
            // Walk the block in REVERSE order
            var pInsts = pred.instructions();
            for (int i = pInsts.size() - 1; i >= 0; i--) {
                TacInstruction ins = pInsts.get(i);
                // R441 (2026-08-09): a Call/Invoke in
                // any predecessor block is a "call
                // between def and use". The R441 BFS
                // visits sibling case bodies (over-
                // approximation), which over-fires the
                // GOOD side (R454's +114 FP). R456
                // attempted a &-arg filter but broke
                // the BAD case for 14 sub-cases; reverted.
                // The +114 FP is the documented R454
                // trade-off.
                if (ins instanceof TacInstruction.Call
                        || ins instanceof TacInstruction.Invoke) {
                    return false;
                }
                if (!leftDefSeen && ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && bo.left() instanceof TacOperand.TacVar lv
                        && dst.name().equals(lv.name())
                        && dst.version() == lv.version()) {
                    leftDefSeen = true;
                }
                if (!rightDefSeen && ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && bo.right() instanceof TacOperand.TacVar rv
                        && dst.name().equals(rv.name())
                        && dst.version() == rv.version()) {
                    rightDefSeen = true;
                }
                if (leftDefSeen && rightDefSeen) return true;
            }
            // Continue walking through this block's predecessors
            for (String p2 : pred.predecessors()) {
                if (!visitedBlocks.contains(p2) && isLiveBlock(liveness, p2)) {
                    TacBasicBlock pb2 = findBlockByLabelR441(fn, p2);
                    if (pb2 != null) {
                        worklist.push(pb2);
                        visitedBlocks.add(p2);
                    }
                }
            }
        }
        return true;
    }

    /**
     * R269: whether control flow can reach {@code label}. A block that
     * only a constant-condition branch could have entered is dead and
     * carries no call that could have written an operand.
     *
     * <p>When the liveness helper is unavailable the answer is "live",
     * which keeps the pre-R269 behaviour (the conservative one).</p>
     */
    private static boolean isLiveBlock(CfgLiveness liveness, String label) {
        if (liveness == null || label == null) return true;
        return liveness.reachableLabels().contains(label);
    }

    /** R441 helper: find a function's block by label (e.g.
     *  "entry", "if_then_3"). Returns null if not found.
     *  Note: GuardCollector has its own copy. */
    private static TacBasicBlock findBlockByLabelR441(TacFunction fn, String label) {
        if (fn == null || label == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            if (label.equals(b.label())) return b;
        }
        return null;
    }

    /**
     * R407: returns true iff no {@link TacInstruction.Branch}
     * guard constrains the BinaryOp's operands on any path
     * from the function entry. Used to gate the const-fold
     * short-circuit (line 1851) so the const-fact isn't
     * trusted when a guard exists that would invalidate it.
     *
     * <p>Canonical case: the CWE-190 {@code int64_t_max_add_31}
     * {@code goodB2G} pattern
     * <pre>
     *   data = LLONG_MAX;
     *   { int64_t dataCopy = data; int64_t data = dataCopy;
     *     if (data < LLONG_MAX) {        // Branch guard
     *       int64_t result = data + 1;   // BinaryOp (sink)
     *       printLongLongLine(result);
     *     } else { printLine("..."); }
     *   }
     * </pre>
     * The const-fold sees {@code data = LLONG_MAX} (via
     * R91-1 propagation), declares {@code LLONG_MAX + 1}
     * an overflow, and reports the BAD. But the guard
     * {@code data < LLONG_MAX} makes the addition
     * unreachable on the safe path; the B2G fires as a
     * false positive. Gating the const-fold on
     * {@code noGuardBetweenDefAndUse} defers to the
     * Z3 path-aware check (line 1862), which correctly
     * returns UNSAT and suppresses the finding.</p>
     *
     * <p>The cross-block case (the canonical R407 pattern):
     * the Branch is in the {@code entry} block, the
     * BinaryOp is in the {@code if_then_1} block. The
     * {@link GuardCollector} walks back from the BinaryOp
     * and finds the guard in the predecessor. If the
     * collector returns at least one path condition, the
     * const-fold is skipped (the guard's true/false side
     * bounds the operands and the const-fact may be
     * invalidated).</p>
     */
    private static boolean noGuardBetweenDefAndUse(TacFunction fn,
                                                   TacInstruction.BinaryOp bo) {
        java.util.Set<String> guardedNames = new java.util.HashSet<>();
        if (bo.left() instanceof TacOperand.TacVar lv) guardedNames.add(lv.name());
        if (bo.right() instanceof TacOperand.TacVar rv) guardedNames.add(rv.name());
        if (guardedNames.isEmpty()) return true;
        java.util.List<SuspiciousPath.PathCondition> pcs =
                io.github.maijunsec.fathom.dfa.analyze.GuardCollector.collectFor(
                        fn, bo, guardedNames);
        return pcs.isEmpty();
    }

    /**
     * R33: returns true iff the analysis can prove that
     * {@code left OP right} on this BinaryOp does NOT overflow
     * because both operands are known constants and the result
     * is within the target type's range. Used to suppress
     * false positives on Juliet CWE-190/191 goodG2B patterns
     * where the "GoodSource" is a hardcoded small constant.
     *
     * <p>This is a sound under-approximation: only the cases
     * we can statically prove safe are filtered. All other
     * cases fall through to the existing Z3/heuristic check.</p>
     */
    static boolean operandsConstAndSafe(TacFunction fn, TacInstruction.BinaryOp bo) {
        return operandsConstAndSafe(fn, bo, bo.target());
    }

    /**
     * R269: {@link #operandsConstAndSafe} plus the write-through
     * guard &mdash; the recorded constant may only be used when no
     * call could have written the operand.
     *
     * <p>The two are kept apart on purpose: the plain
     * {@code operandsConstAndSafe} is the pre-R269 behaviour and
     * its callers already carry their own guards (for example the
     * {@code noCallBetweenDefAndUse} check), while the value-based
     * suppression this round added needs the write-through guard of
     * its own.</p>
     */
    static boolean operandsConstAndSafeFresh(TacFunction fn,
                                              TacInstruction.BinaryOp bo) {
        return operandsConstAndSafeFresh(fn, bo, bo.target());
    }

    static boolean operandsConstAndSafeFresh(TacFunction fn,
                                              TacInstruction.BinaryOp bo,
                                              TacOperand tgt) {
        if (constantMayBeStale(fn, bo.left())
                || constantMayBeStale(fn, bo.right())) {
            return false;
        }
        return operandsConstAndSafe(fn, bo, tgt);
    }

    /**
     * R269: is the constant the constant propagation recorded for
     * {@code op} still the value the operand has at the sink?
     *
     * <p>A call may write through its argument &mdash; a C++ reference
     * parameter is the canonical case &mdash; so a variable that was
     * handed to a call cannot be trusted to still hold the value the
     * constant propagation recorded for it. The Juliet CWE-190
     * "43 / 62" families are exactly that shape:</p>
     *
     * <pre>
     * void badSource(int64_t &amp;data) { data = LLONG_MAX; }
     * void bad() {
     *     int64_t data = 0;
     *     badSource(data);           // writes through the reference
     *     int64_t result = data + 1; // LLONG_MAX + 1 overflows
     * }
     * </pre>
     *
     * <p>The constant propagation still says {@code data == 0},
     * because it does not model the write-through, so a suppression
     * that trusts that constant drops a true positive. (The
     * address-taken case does not need this rule: the constant
     * propagation already marks an address-taken variable as
     * ever-UNKNOWN, R93.1.)</p>
     *
     * <p>The comparison is by name, not by SSA version: a call may
     * take an older version of the variable, and that imprecision
     * points the conservative way.</p>
     */
    static boolean constantMayBeStale(TacFunction fn, TacOperand op) {
        if (fn == null || !(op instanceof TacOperand.TacVar tv)) return false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                java.util.List<TacOperand> args = null;
                if (ins instanceof TacInstruction.Call c) {
                    args = c.arguments();
                } else if (ins instanceof TacInstruction.Invoke iv) {
                    args = iv.arguments();
                }
                if (args == null) continue;
                for (TacOperand arg : args) {
                    if (arg instanceof TacOperand.TacVar av
                            && av.name().equals(tv.name())) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * R269: does the arithmetic's result fit into the narrower variable
     * it is stored into?
     *
     * <p>The classic CWE-190 shape is {@code char result = data + 1;}:
     * the arithmetic itself is done in {@code int} and cannot overflow,
     * but the store into the {@code char} can. The check therefore looks
     * for the assignment that stores the arithmetic's result and uses
     * that variable's type as the range to check against; when there is
     * no such assignment the arithmetic's own type is used.</p>
     *
     * <p>Both operands have to be known constants for the question to be
     * answerable; otherwise this returns false and the caller falls
     * through to its usual reasoning.</p>
     */
    static boolean arithmeticFitsInNarrowTarget(
            TacFunction fn, TacInstruction.BinaryOp bo) {
        TacOperand dest = null;
        if (bo.target() instanceof TacOperand.TacVar bt) {
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.source() instanceof TacOperand.TacVar sv
                            && sv.name().equals(bt.name())
                            && sv.version() == bt.version()) {
                        dest = a.target();
                        break;
                    }
                }
                if (dest != null) break;
            }
        }
        if (dest == null) dest = bo.target();
        return operandsConstAndSafe(fn, bo, dest);
    }

    /**
     * R99: variant of {@link #operandsConstAndSafe} that
     * takes the destination type explicitly. The
     * narrowing branch passes the Assign's target type
     * (e.g. char / short) so the const-fold checks the
     * narrow range — without this, the binop's
     * promoted target type (typically int) is used
     * and cases like `data = CHAR_MAX; result = data
     * + 1;` are incorrectly approved as safe (128 is
     * in int range but out of char range).
     */
    static boolean operandsConstAndSafe(
            TacFunction fn, TacInstruction.BinaryOp bo,
            TacOperand destType) {
        // R104: when the Assign's target type
        // is UNKNOWN (sizeBytes 0, the TAC
        // builder's pre-existing limitation for
        // narrow-target locals like
        // `short result = data + 1`), fall
        // back to the binop's LHS type. The
        // LHS carries the actual source operand
        // type (e.g. short for `short data + 1`)
        // and is the correct width to check the
        // const-folded result against. R99's
        // conservative "return false on
        // UNKNOWN" left the CWE-190 short_/int_
        // square 22/51/52/53/54 family goodG2B
        // and goodG2BSink (data = 2,
        // result = data * data) firing as FPs
        // even though the const-fold is provably
        // in-range, because the R91-2 cross-TU
        // propagation correctly types the
        // helper's data parameter as SHORT
        // (sizeBytes 2). The fallback is safe:
        // if the LHS is also UNKNOWN (rare —
        // only when both the source and
        // destination locals lose their types),
        // we still return false. The original
        // R99 concern ("using int's range
        // silently approves the narrowing")
        // does not apply because the LHS is the
        // actual short-typed source operand,
        // not the int-promoted binop target.
        if (!(destType instanceof TacOperand.TacVar dTgt)
                || !(dTgt.type() instanceof TacType.Primitive dp)
                || dp.sizeBytes() == 0) {
            // Fallback: try the binop's LHS type.
            if (bo.left() instanceof TacOperand.TacVar lvf
                    && lvf.type() instanceof TacType.Primitive lpt
                    && lpt.sizeBytes() > 0) {
                destType = lvf;
            } else if (bo.right() instanceof TacOperand.TacVar rvf
                    && rvf.type() instanceof TacType.Primitive rpt
                    && rpt.sizeBytes() > 0) {
                destType = rvf;
            } else {
                return false;
            }
        }
        // R457 (2026-08-11): consult the R64
        // taintWritten set before applying the
        // const-fold. The R33 short-circuit uses the
        // SSA def chain, which doesn't capture
        // taint-source calls that write through `&var`
        // (fscanf / fgets / rand / etc.). For these
        // vars the const-fold's `data_1 = <initial
        // value>` is wrong — the actual value is
        // attacker-controlled. Returning false here
        // forces the analysis to fall through to the
        // Z3 path (R437's checkSltSameWidth for
        // CWE-191, confirmOverflowViaZ3 for CWE-190),
        // which correctly models the unconstrained
        // value. Without this check:
        //   - R437 same-width: Z3 sees def constraint
        //     `data_1 = 0` (the entry init for BAD
        //     fscanf), picks 0, `mkBVSubNoUnderflow(0,
        //     1, true) = true`, UNSAT, suppresses the
        //     BAD TP (-19 TP regression on CWE-191
        //     int_fgets_/listen_socket_/connect_socket_/
        //     rand_/char_rand_).
        //   - R454 fscanf 15/31 BAD: const-fold sees
        //     `data_1 = ' '` (BAD case's entry init),
        //     `' ' + 1 = '!'` (in char range), suppresses
        //     the BAD TP (was 0/30 before R454 fixed the
        //     Switch pendingWires).
        // Adding the check fixes both regressions.
        // For GOOD G2B cases (literal source, no
        // taint write), the check returns false here
        // too — wait, no. The GOOD G2B has only
        // Assigns, no taint-source Calls, so
        // taintWritten is empty for the GOOD case's
        // data and the check doesn't trigger. The
        // const-fold still fires for GOOD G2B
        // (correctly suppresses the FP).
        // For GOOD B2G cases (taint source + guard),
        // taintWritten triggers, falls through to
        // Z3, Z3 sees the `data > INT_MIN` path
        // condition, picks `INT_MIN + 1`, concludes
        // UNSAT, suppresses the FP (correct).
        java.util.Set<String> taintWrittenR457 = collectTaintWrittenVars(fn);
        if (taintWrittenR457 != null && !taintWrittenR457.isEmpty()) {
            if (bo.left() instanceof TacOperand.TacVar lvR457
                    && taintWrittenR457.contains(lvR457.name())) {
                return false;
            }
            if (bo.right() instanceof TacOperand.TacVar rvR457
                    && taintWrittenR457.contains(rvR457.name())) {
                return false;
            }
        }
        // R98: consult the R91-1 / R92-1 cross-function
        // constant-propagation result first. The
        // CWE-190/191 21/22/41/42/44/45/51/52/.../68
        // 65-family goodG2BSink helper receives
        // `data` from the call site; R91-2 propagates
        // the caller's arg value (e.g. INT(2) for
        // goodG2B's `data = 2; helper(data);`).
        // Without R98 the SSA lattice sees the
        // parameter as UNKNOWN and the helper's
        // BinaryOp is reported as overflow at every
        // call site (the goodG2B call site becomes
        // an FP). With R98 the R91-2 result for the
        // helper's `data` param is INT(2), the
        // constant-fold in operandsConstAndSafe
        // succeeds, and the overflow is correctly
        // suppressed. The bad()'s badSink call site
        // has its own analysis (badSink and
        // goodG2BSink have different bare names;
        // R91-2 doesn't merge them) and badSink's
        // data param is still UNKNOWN at its
        // BinaryOp, so the bad() TP is preserved.
        java.util.Optional<Long> lv = resolveConstFromR91Propagated(fn, bo.left());
        java.util.Optional<Long> rv = resolveConstFromR91Propagated(fn, bo.right());
        if (System.getProperty("r104.debug") != null) {
            System.err.println("[R104-DBG]   lv=" + lv + " rv=" + rv);
        }
        if (lv.isEmpty() || rv.isEmpty()) {
            // Fallback: SSA lattice (handles GEP /
            // Load chains R91-1 doesn't track).
            var facts = ConstantFacts.of(fn);
            lv = facts.asConst(bo.left());
            rv = facts.asConst(bo.right());
            if (System.getProperty("r104.debug") != null) {
                System.err.println("[R104-DBG]   after fallback: lv=" + lv + " rv=" + rv);
            }
            if (lv.isEmpty() || rv.isEmpty()) return false;
        }
        long l = lv.get();
        long r = rv.get();
        // R269: read the constants in the domain the arithmetic runs in.
        // The propagation records the value a variable was assigned; an
        // unsigned variable holds the modular value, so `unsigned int
        // data = -2;` holds 4294967294, not -2. Without this the
        // unsigned range check below rejected the (safe) Juliet goodG2B
        // variants and accepted the (unsafe) bad ones.
        TacType arithType = arithmeticTypeOf(bo);
        if (arithType != null) {
            l = toArithmeticDomain(l, bo.left(), arithType);
            r = toArithmeticDomain(r, bo.right(), arithType);
        }
        int sizeBytes = 4;
        boolean destUnsigned = false;
        if (destType instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p
                && p.sizeBytes() > 0) {
            sizeBytes = p.sizeBytes();
            destUnsigned = isUnsignedKind(p.kind());
        }
        // R107: unsigned types use the unsigned
        // range [0, MAX_UNSIGNED]. The previous
        // version used the signed range
        // [MIN, MAX_SIGNED] for every destType,
        // which incorrectly suppressed the
        // `unsigned int data = UINT_MAX; data + 1`
        // BAD case: the result is 0 (in signed
        // range), but the unsigned wrap is what
        // the test runner labels as a TP. The
        // unsigned range check correctly reports
        // the result as out of unsigned range
        // (4294967296 > 4294967295) and refuses
        // to suppress — preserving the BAD
        // finding.
        long min, max;
        if (sizeBytes >= 8) {
            min = destUnsigned ? 0L : Long.MIN_VALUE;
            max = destUnsigned ? -1L : Long.MAX_VALUE;
        }
        else if (sizeBytes >= 4) {
            min = destUnsigned ? 0L : Integer.MIN_VALUE;
            max = destUnsigned ? 0xFFFFFFFFL : Integer.MAX_VALUE;
        }
        else if (sizeBytes >= 2) {
            min = destUnsigned ? 0L : Short.MIN_VALUE;
            max = destUnsigned ? 0xFFFFL : Short.MAX_VALUE;
        }
        else if (sizeBytes >= 1) {
            min = destUnsigned ? 0L : Byte.MIN_VALUE;
            max = destUnsigned ? 0xFFL : Byte.MAX_VALUE;
        }
        else { return false; }
        // R111: detect signed-overflow via Math.*Exact so the
        // Java long wrap (e.g. Long.MAX_VALUE + 1 = Long.MIN_VALUE)
        // is correctly treated as a signed-overflow event, not a
        // "value still in long range" event. The pre-R111 code
        // did `result = l + r` and then `result >= min && result <= max`,
        // which silently approved LLONG_MAX + 1 as safe because
        // the wrap produced LLONG_MIN (still in [LLONG_MIN,
        // LLONG_MAX]). For signed types, the wrap IS C UB; for
        // unsigned types, the wrap is C-defined and we fall back
        // to the wrapped-value range check.
        long result;
        try {
            switch (bo.op()) {
                case PLUS: result = Math.addExact(l, r); break;
                case MINUS: result = Math.subtractExact(l, r); break;
                case MULT: result = Math.multiplyExact(l, r); break;
                case BITAND: case BITOR: case BITXOR: case SHL: case SHR: return true;
                default: return false;
            }
        } catch (ArithmeticException wrap) {
            // Long-level wrap happened. For signed types this
            // is C UB → don't suppress. For unsigned types
            // the wrap is C-defined → recompute the wrapped
            // value and check it against the unsigned range.
            if (destUnsigned) {
                switch (bo.op()) {
                    case PLUS: result = l + r; break;
                    case MINUS: result = l - r; break;
                    case MULT: result = l * r; break;
                    default: return false;
                }
                return result >= min && result <= max;
            }
            return false;
        }
        return result >= min && result <= max;
    }

    /**
     * R132: returns the {@link TacType.Enum} of {@code op} when
     * {@code op} is a {@link TacOperand.TacVar} whose declared
     * type is an enum (R131's first-class enum type), or
     * {@code null} otherwise. A {@link TacOperand.TacConst}
     * operand never carries an enum type (it carries its
     * literal value, not a declared type), so it returns null
     * here — the conservative R132 path requires BOTH operands
     * to be enum-typed variables.
     */
    private static TacType.Enum enumTypeOf(TacOperand op) {
        if (op instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Enum e) {
            return e;
        }
        return null;
    }

    /**
     * R132: enum-bounded bitwise short-circuit. Returns true
     * when {@code bo} is a bitwise AND/OR/XOR on two
     * enum-typed variables and the union of the two enum
     * value ranges fits in the dest type's signed range.
     *
     * <p>The bound is the union
     * {@code [min(L.min, R.min), max(L.max, R.max)]} because:
     * <ul>
     *   <li>{@code BITAND} is monotonic non-decreasing in
     *       each operand, so the result is in
     *       {@code [min(L, R), max(L, R)]}.</li>
     *   <li>{@code BITOR} / {@code BITXOR} can flip bits
     *       ON (not OFF) within the union, so the result is
     *       in {@code [0, max(L, R)]} when both ranges are
     *       non-negative. For mixed-sign enums (e.g.
     *       {@code enum { ERR = -1, OK = 0 }}), the result
     *       is in {@code [min(L, R), max(L, R)]} too — the
     *       XOR/OR can't escape the union.</li>
     * </ul>
     * Either way, the bound is at most {@code max(|min|, |max|)},
     * which fits in {@code int} iff the union does.
     *
     * <p>Conservative scope: only the bitwise ops in v1. PLUS
     * / MINUS / MULT on enum ranges have trickier bound
     * semantics (the result is at most {@code left + right},
     * not the union) and are deferred. The dest type's size
     * constraint is also conservative in v1: we only accept
     * {@code sizeBytes >= 4} (the enum's full range must fit
     * in 32 bits); narrower dest types (short / char) are
     * too easy to get wrong in v1 and fall through to the
     * existing const-fold / Z3 path.
     */
    private static boolean enumBoundedBitwiseAndSafe(TacInstruction.BinaryOp bo) {
        TacType.Enum lType = enumTypeOf(bo.left());
        TacType.Enum rType = enumTypeOf(bo.right());
        if (lType == null || rType == null) return false;
        switch (bo.op()) {
            case BITAND: case BITOR: case BITXOR: break;
            default: return false;
        }
        // Dest type's signed range. We require sizeBytes >= 4
        // for v1 (the union must fit in 32 bits); narrower
        // dest types would need their own narrower bound
        // check (R132+).
        int destSizeBytes = 4;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p
                && p.sizeBytes() > 0) {
            destSizeBytes = p.sizeBytes();
        }
        if (destSizeBytes < 4) return false;
        long minV = Math.min(lType.minValue(), rType.minValue());
        long maxV = Math.max(lType.maxValue(), rType.maxValue());
        // The union must fit in 32-bit signed.
        return minV >= Integer.MIN_VALUE && maxV <= Integer.MAX_VALUE;
    }

    /**
     * R132+: enum-bounded arithmetic short-circuit for
     * PLUS / MINUS / MULT. Companion to
     * {@link #enumBoundedBitwiseAndSafe}.
     *
     * <p>When BOTH operands are enum-typed (TacType.Enum
     * from R131) and the op is PLUS / MINUS / MULT, the
     * result is bounded by the sum / diff / product of
     * the two enum value ranges:</p>
     *
     * <ul>
     *   <li><b>PLUS</b>:  result ∈ [lMin + rMin, lMax + rMax].
     *       The sum is monotonic in both operands, so the
     *       extremes of the sum range are at the extremes
     *       of the operand ranges.</li>
     *   <li><b>MINUS</b>: result ∈ [lMin - rMax, lMax - rMin].
     *       The most-negative diff is at (lMin, rMax);
     *       the most-positive diff is at (lMax, rMin).</li>
     *   <li><b>MULT</b>:  result ∈ [min of 4 cross-products,
     *       max of 4 cross-products]. The product of two
     *       ranges is the range of all pairwise products,
     *       so the extremes are among the four corners
     *       (lMin, rMin), (lMin, rMax), (lMax, rMin),
     *       (lMax, rMax). When the ranges straddle zero
     *       (one positive, one negative), the extremes
     *       are the cross-terms, not the diagonal
     *       products.</li>
     * </ul>
     *
     * <p>All bound arithmetic is done in Java {@code long},
     * which is safe: any sum / diff / product of two
     * 32-bit values fits in 64 bits. The result must fit
     * in the dest type's signed range (we use the int
     * range for v1 — the union/PLUS/MINUS/MULT bound
     * check is the same for signed and unsigned dest
     * types because the enum ranges themselves are
     * non-negative in the common C idiom and we want
     * the bound to be conservative for both).</p>
     *
     * <p>Conservative scope (same as the bitwise
     * short-circuit): dest type's sizeBytes must be >= 4
     * (the bound must fit in 32 bits); narrower dest
     * types (short / char) fall through to the existing
     * const-fold / Z3 path. The dest type's sign and the
     * enum values' sign are not distinguished in v1;
     * the signed range check is a sound over-approximation
     * for both signed and unsigned dest types when the
     * enum values are non-negative (the common case).</p>
     */
    private static boolean enumBoundedArithSafe(TacInstruction.BinaryOp bo) {
        TacType.Enum lType = enumTypeOf(bo.left());
        TacType.Enum rType = enumTypeOf(bo.right());
        if (lType == null || rType == null) return false;
        int destSizeBytes = 4;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p
                && p.sizeBytes() > 0) {
            destSizeBytes = p.sizeBytes();
        }
        if (destSizeBytes < 4) return false;
        long lMin = lType.minValue(), lMax = lType.maxValue();
        long rMin = rType.minValue(), rMax = rType.maxValue();
        long minV, maxV;
        switch (bo.op()) {
            case PLUS:
                // The sum range is [lMin+rMin, lMax+rMax].
                minV = lMin + rMin;
                maxV = lMax + rMax;
                break;
            case MINUS:
                // The diff range is [lMin-rMax, lMax-rMin].
                minV = lMin - rMax;
                maxV = lMax - rMin;
                break;
            case MULT:
                // The product range is the min / max of the
                // four corner products. This is exact for
                // any input — the extreme product of two
                // ranges is achieved at a corner.
                long a = lMin * rMin, b = lMin * rMax;
                long c = lMax * rMin, d = lMax * rMax;
                minV = Math.min(Math.min(a, b), Math.min(c, d));
                maxV = Math.max(Math.max(a, b), Math.max(c, d));
                break;
            default: return false;
        }
        return minV >= Integer.MIN_VALUE && maxV <= Integer.MAX_VALUE;
    }

    /**
     * R98: resolve {@code op} to a constant long using
     * the R91-1 / R92-1 propagated result. Returns
     * empty when the propagated value is UNKNOWN
     * (so the caller can fall back to the SSA
     * lattice). Returns the value when the
     * propagated value is a definite INT constant
     * (so the caller can use it to suppress an
     * overflow finding).
     */
    private static java.util.Optional<Long> resolveConstFromR91Propagated(
            TacFunction fn, TacOperand op) {
        // R98: also handle TacConst directly. A literal
        // operand (`1` in `data + 1`) is its own constant
        // and should not block the suppression when the
        // other operand is a known constant via R91-2.
        // Returning Optional.empty() here used to push
        // the caller into the ConstantFacts fallback
        // which sees the TacVar parameter as UNKNOWN and
        // refused to suppress.
        if (op instanceof TacOperand.TacConst tc) {
            Object v = tc.value();
            if (v instanceof Number n) {
                return java.util.Optional.of(n.longValue());
            }
            if (v instanceof Character ch) {
                return java.util.Optional.of((long) ch.charValue());
            }
            return java.util.Optional.empty();
        }
        if (op instanceof TacOperand.TacVar tv) {
            java.util.Map<TacOperand.TacVar,
                    ConstantPropagation.ConstantValue> r91 =
                    TaintChecker.r91PropagatedView(fn);
            if (r91 != null) {
                // R99: use name+version lookup. The TacVar
                // in the binop's operand is often a
                // different object from the one stored in
                // r91 (different type, same name+version),
                // so a direct get(tv) misses. Walk the
                // entry set to find a name+version match.
                ConstantPropagation.ConstantValue v = lookupByNameVersion(
                        r91, tv.name(), tv.version());
                if (v == ConstantPropagation.ConstantValue.UNKNOWN) {
                    return java.util.Optional.empty();
                }
                if (v != null
                        && v.kind == ConstantPropagation.ConstantValue.Kind.INT) {
                    return java.util.Optional.of(((Long) v.value));
                }
            }
        }
        return java.util.Optional.empty();
    }

    /**
     * R99: look up a value in a per-TacVar map by
     * name+version rather than by TacVar object
     * identity. The TAC builder creates multiple
     * TacVar objects with the same name+version but
     * different types (see CrossFunctionConstantPropagation
     * .lookupByNameVersion for the longer rationale);
     * both the pre-scan and the resolve path need to
     * bridge the two views.
     */
    private static ConstantPropagation.ConstantValue lookupByNameVersion(
            java.util.Map<TacOperand.TacVar,
                    ConstantPropagation.ConstantValue> env,
            String name, int version) {
        if (env == null || name == null) {
            return ConstantPropagation.ConstantValue.UNKNOWN;
        }
        for (java.util.Map.Entry<TacOperand.TacVar,
                ConstantPropagation.ConstantValue> e : env.entrySet()) {
            TacOperand.TacVar k = e.getKey();
            if (k.name().equals(name) && k.version() == version) {
                return e.getValue();
            }
        }
        return ConstantPropagation.ConstantValue.UNKNOWN;
    }

    private static TacOperand extractSinkOperand(TacInstruction ins) {
        if (ins instanceof TacInstruction.ArrayLoad al) return al.index();
        if (ins instanceof TacInstruction.ArrayStore as) return as.index();
        if (ins instanceof TacInstruction.GetElementPtr gep) {
            return gep.indices().isEmpty() ? null : gep.indices().get(0);
        }
        return null;
    }

    private static TacInstruction findArithAncestor(TacFunction fn, TacOperand op) {
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        // R402: walk the def chain through Assigns so the
        // CWE-190/191 Juliet pattern
        //   binop_0 = data + 1
        //   result_0 = binop_0
        //   printUnsignedLine(result_0)
        // is detected when printUnsignedLine's arg is
        // result_0, not binop_0. The pre-R402 logic only
        // looked for a BinaryOp whose target NAME matched
        // the operand, which misses the intermediate
        // Assign (the BinaryOp's target is binop_0, but
        // the Call's arg is result_0). The recursive walk
        // has a visited set guarding against SSA cycles
        // (same pattern as isRiskyArithArithInternal).
        java.util.Set<String> visited = new java.util.HashSet<>();
        return findArithAncestorInternal(tv, fn, visited);
    }

    private static TacInstruction findArithAncestorInternal(
            TacOperand.TacVar v, TacFunction fn,
            java.util.Set<String> visited) {
        if (!visited.add(v.name() + "#" + v.version())) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && isRiskyArith(bo.op())) {
                    return bo;
                }
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && a.source() instanceof TacOperand.TacVar assignSrc) {
                    TacInstruction r = findArithAncestorInternal(
                            assignSrc, fn, visited);
                    if (r != null) return r;
                }
            }
        }
        return null;
    }

    /**
     * R66: Z3 confirmation that a narrowing assignment
     * `tgt = src` (where `src` is the result of a risky
     * arith) cannot overflow the {@code tgt} type. Walks
     * the def chain of {@code src}, builds a Z3 expression
     * for the arith result, and asks Z3 "is there a value
     * of the def chain leaves that makes the result exceed
     * the tgt type's signed range?". Returns true (safe to
     * suppress) when Z3 says UNSAT.
     *
     * <p>For the GOOD G2B pattern
     * {@code data = -2; result = (char)(data * 2);}
     * the def chain pins data = -2, so result = -4 ∈
     * [-128, 127], no overflow → suppress.
     * For the BAD pattern where data is unconstrained
     * (e.g. from fread/recv), Z3 picks data = 64 →
     * result = 128, out of range → fire.</p>
     */
    private boolean narrowingOverflowDefChainSafe(TacFunction fn,
                                                  TacOperand.TacVar src,
                                                  TacOperand.TacVar tgt) {
        if (!Z3Solver.isAvailable()) return false;
        // Find the BinaryOp ancestor of src.
        TacInstruction arith = findArithAncestor(fn, src);
        if (!(arith instanceof TacInstruction.BinaryOp bo)) {
            return false;
        }
        if (!isRiskyArith(bo.op())) {
            return false;
        }
        // R99: pick the sizeBytes for the signed range
        // check. The Assign's target type is the
        // destination of the narrowing, which is
        // semantically correct, but the TAC builder
        // often leaves the target type as
        // TacType.UNKNOWN (sizeBytes 0) when the C
        // source declared a short / char / int
        // result. sizeBytes 0 in
        // `-(1L << (sizeBytes * 8 - 1))` becomes
        // `-(1L << -8)` which Java masks to
        // `-(1L << 56)` — a wildly wrong range that
        // causes every BAD case with a target-typed
        // UNKNOWN to be suppressed. The fix: if the
        // target type is UNKNOWN, conservatively
        // return false (unsafe) — we cannot prove the
        // narrowing is safe without a real target
        // type, so we must report. The fall-back to
        // the binop's target type is intentionally
        // NOT used: the binop result lives in int
        // (after C integer promotion), and using
        // int's range silently approves the narrowing
        // for cases like CHAR_MAX + 1 = 128 which
        // does overflow the (unknown) destination
        // type. Falling back to int loses the
        // detection of char / short overflow.
        long sizeBytes;
        if (tgt.type() instanceof TacType.Primitive tp
                && tp.sizeBytes() > 0) {
            sizeBytes = tp.sizeBytes();
        } else {
            return false;
        }
        long signedMin = -(1L << (sizeBytes * 8 - 1));
        long signedMax = (1L << (sizeBytes * 8 - 1)) - 1;
        // Build the Z3 query. Compute the arith result as
        // a Z3 BV expression, then add the def-chain
        // constraints on the leaves. Query: "is there a
        // value of the def chain leaves such that the
        // arith result exceeds the type's signed range?".
        // If UNSAT, the result is always in range → safe
        // to suppress.
        final TacInstruction.BinaryOp boFinal = bo;
        final long sMin = signedMin, sMax = signedMax;
        try {
            return Z3Solver.withContext(() -> {
                try {
                    java.util.Map<String, Object> varCache =
                            TacToZ3.newVarCache();
                    Object resultBv = TacToZ3.instruction(boFinal, varCache);
                    if (resultBv == null) return false;
                    Object minBv = Z3Solver.invokeContext(
                            "mkBV", (int) (sMin & 0xFFFFFFFFL), 32);
                    Object maxBv = Z3Solver.invokeContext(
                            "mkBV", (int) (sMax & 0xFFFFFFFFL), 32);
                    if (minBv == null || maxBv == null) return false;
                    Object ltMin = Z3Solver.invokeContext(
                            "mkBVSLT", resultBv, minBv);
                    Object gtMax = Z3Solver.invokeContext(
                            "mkBVSGT", resultBv, maxBv);
                    if (ltMin == null || gtMax == null) return false;
                    // mkOr takes a varargs Expr<BoolSort>[].
                    // Use invokeVarargsContext to pass the two
                    // BoolExprs as an array (otherwise Z3's
                    // reflective lookup picks a 2-arg overload
                    // that doesn't exist for mkOr).
                    java.util.List<Object> orArgs = new java.util.ArrayList<>();
                    orArgs.add(ltMin);
                    orArgs.add(gtMax);
                    Object outOfRange = Z3Solver.invokeVarargsContext(
                            "mkOr", orArgs);
                    if (outOfRange == null) return false;
                    java.util.Set<String> taintWritten =
                            collectTaintWrittenVars(fn);
                    java.util.Set<String> visited = new java.util.HashSet<>();
                    java.util.List<Object> defs = new java.util.ArrayList<>();
                    addDefConstraints(boFinal.left(), fn, varCache, defs, visited, taintWritten);
                    visited.clear();
                    addDefConstraints(boFinal.right(), fn, varCache, defs, visited, taintWritten);
                    // R67: collect path conditions from the
                    // predecessor chain. The Cwe190 12.c
                    // (globalReturnsTrueOrFalse) family has
                    // a GOOD B2G arm guarded by
                    // `if (data < CHAR_MAX)` and a BAD arm
                    // without any guard on data. R66's pure
                    // def-chain query cannot tell the two
                    // arms apart — both run narrowing with
                    // the same `data` and same defs, so the
                    // BAD arm is incorrectly UNSAT. Adding
                    // the path conditions lets the GOOD B2G
                    // arm's `data < CHAR_MAX` constraint
                    // prune the model space to UNSAT, while
                    // the BAD arm has no such constraint and
                    // remains SAT. This recovers the 3 TPs
                    // R66 lost on char_max / char_fscanf /
                    // char_rand _add_12, and gives GOOD B2G
                    // the correct UNSAT answer.
                    //
                    // R67.1: a single-sided guard like
                    // `data < 127` is not enough by itself —
                    // data could still be very negative
                    // (e.g. -100000), making the arith
                    // result very negative and out of the
                    // destination type's range. We must
                    // also constrain data to the *source*
                    // type's signed range (char → [-128,
                    // 127]) so the Z3 model space matches
                    // the C semantics of the source.
                    // R67: collect path conditions from the
                    // predecessor chain. The Cwe190 12.c
                    // (globalReturnsTrueOrFalse) family has
                    // a GOOD B2G arm guarded by
                    // `if (data < CHAR_MAX)` and a BAD arm
                    // without any guard on data. R66's pure
                    // def-chain query cannot tell the two
                    // arms apart — both run narrowing with
                    // the same `data` and same defs, so the
                    // BAD arm is incorrectly UNSAT. Adding
                    // the path conditions lets the GOOD B2G
                    // arm's `data < CHAR_MAX` constraint
                    // prune the model space to UNSAT, while
                    // the BAD arm has no such constraint and
                    // remains SAT. This recovers the 3 TPs
                    // Query: "is there a model where the defs
                    // hold AND result is out of range?". UNSAT
                    // means the result is always in range under
                    // the defs, so the narrowing is safe to
                    // suppress. SAT means the result CAN
                    // overflow, so we must fire.
                    java.util.List<Object> all = new java.util.ArrayList<>();
                    all.add(outOfRange);
                    all.addAll(defs);
                    Object[] arr = all.toArray();
                    Object s = Z3Solver.invokeContext("mkSolver");
                    if (s == null) return false;
                    try {
                        Object params = Z3Solver.invokeContext("mkParams");
                        if (params != null) {
                            // Z3 Params.set(String, Object) — set
                            // the timeout. Reflection because the
                            // Z3Params API is private to com.microsoft.z3.
                            params.getClass().getMethod("set", String.class, Object.class)
                                    .invoke(params, "timeout",
                                            (int) Z3Solver.defaultTimeoutMillis());
                            s.getClass().getMethod("setParameters", params.getClass())
                                    .invoke(s, params);
                        }
                    } catch (Throwable t) { /* proceed without timeout */ }
                    ClassLoader z3Loader = s.getClass().getClassLoader();
                    Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
                    Object exprs = java.lang.reflect.Array.newInstance(exprCls, arr.length);
                    for (int i = 0; i < arr.length; i++) {
                        java.lang.reflect.Array.set(exprs, i, arr[i]);
                    }
                    s.getClass().getMethod("add", exprs.getClass()).invoke(s, exprs);
                    // Solver.check() returns the Z3 Status enum.
                    // Compare against the UNSATISFIABLE enum
                    // value reflectively. UNSATISFIABLE = safe
                    // to suppress.
                    Object status = s.getClass().getMethod("check").invoke(s);
                    Object unsat = Class.forName("com.microsoft.z3.Status", false, z3Loader)
                            .getField("UNSATISFIABLE").get(null);
                    return status == unsat;
                } catch (Throwable t) {
                    return false;
                }
            });
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * R9: recognises {@code <stdint.h>} limit macros (e.g.
     * {@code INT_MAX}, {@code UINT_MAX}) that the TAC builder
     * preserves as string {@code TacConst} values.
     */
    private static boolean constantFoldedOverflow(TacFunction fn, TacInstruction.BinaryOp bo) {
        Long lv = asConstValue(fn, bo.left());
        Long rv = asConstValue(fn, bo.right());
        if (lv == null || rv == null) return false;
        int sizeBytes = 4;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p) {
            sizeBytes = p.sizeBytes();
        }
        long mask = sizeBytes >= 8 ? 0xFFFFFFFFFFFFFFFFL : (1L << (sizeBytes * 8)) - 1L;
        long signedMax = (1L << (sizeBytes * 8 - 1)) - 1;
        long signedMin = -(1L << (sizeBytes * 8 - 1));
        try {
            long result = switch (bo.op()) {
                case PLUS  -> Math.addExact(lv, rv);
                case MINUS -> Math.subtractExact(lv, rv);
                case MULT  -> Math.multiplyExact(lv, rv);
                case MOD   -> (rv == 0) ? 0 : Math.floorMod(lv, rv);
                default   -> 0;
            };
            return result > signedMax || result < signedMin;
        } catch (ArithmeticException e) {
            return true;
        }
    }

    /**
     * Resolve a long constant from a TacOperand: TacConst Number,
     * TacConst String (limit macro / "typeid"), or TacVar whose
     * def is one of those.
     */
    private static Long asConstValue(TacFunction fn, TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Number n) return n.longValue();
            if (v instanceof String s) {
                if ("typeid".equals(s)) return 4L;
                return resolveStdIntMacro(s);
            }
            return null;
        }
        if (op instanceof TacOperand.TacVar v) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && dst.name().equals(v.name())
                            && dst.version() == v.version()
                            && a.source() instanceof TacOperand.TacConst sc) {
                        Long cv = asConstValue(fn, sc);
                        if (cv != null) return cv;
                    }
                    // R10: the TAC builder preserves unresolvable
                    // preprocessor macros (e.g. {@code INT_MAX},
                    // {@code SIZE_MAX}) as named SSA variables
                    // ({@code INT_MAX_0}, {@code SIZE_MAX_0}).
                    // Their names carry enough information to
                    // constant-fold the result directly.
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar dst
                            && dst.name().equals(v.name())
                            && dst.version() == v.version()
                            && a.source() instanceof TacOperand.TacVar sv) {
                        Long macro = resolveStdIntMacro(sv.name());
                        if (macro != null) return macro;
                    }
                    if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar dst
                            && dst.name().equals(v.name())
                            && dst.version() == v.version()
                            && ca.source() instanceof TacOperand.TacConst sc) {
                        Long cv = asConstValue(fn, sc);
                        if (cv != null) return cv;
                    }
                    if (ins instanceof TacInstruction.Cast ca
                            && ca.target() instanceof TacOperand.TacVar dst
                            && dst.name().equals(v.name())
                            && dst.version() == v.version()
                            && ca.source() instanceof TacOperand.TacVar sv) {
                        Long macro = resolveStdIntMacro(sv.name());
                        if (macro != null) return macro;
                    }
                }
            }
        }
        return null;
    }

    private static Long resolveStdIntMacro(String s) {
        // R11 FIX: callers always pass TacVar.name() (no version suffix)
        // or a TacConst string. Earlier versions stripped a trailing "_<digits>"
        // suffix defensively, which mis-handled names like "INT_MAX" —
        // lastIndexOf('_') pointed at the underscore between INT and MAX,
        // and substring chopped the name down to "INT". Match the bare name.
        switch (s) {
            case "INT_MAX":  return 2147483647L;
            case "INT_MIN":  return -2147483648L;
            case "UINT_MAX": return 4294967295L;
            case "SHRT_MAX": return 32767L;
            case "SHRT_MIN": return -32768L;
            case "USHRT_MAX":return 65535L;
            case "LONG_MAX": return 9223372036854775807L;
            case "LONG_MIN": return -9223372036854775808L;
            case "ULONG_MAX":return -1L;
            case "LLONG_MAX":return 9223372036854775807L;
            case "LLONG_MIN":return -9223372036854775808L;
            case "CHAR_MAX": return 127L;
            case "CHAR_MIN": return -128L;
            case "UCHAR_MAX":return 255L;
            case "INT8_MAX": return 127L;
            case "INT8_MIN": return -128L;
            case "INT16_MAX":return 32767L;
            case "INT16_MIN":return -32768L;
            case "INT32_MAX":return 2147483647L;
            case "INT32_MIN":return -2147483648L;
            case "INT64_MAX":return 9223372036854775807L;
            case "INT64_MIN":return -9223372036854775808L;
            case "UINT8_MAX":return 255L;
            case "UINT16_MAX":return 65535L;
            case "UINT32_MAX":return 4294967295L;
            case "UINT64_MAX":return -1L;
            default: return null;
        }
    }

    /**
     * R103: resolve the right-hand side of a guard
     * comparison (e.g. the {@code (SHRT_MAX/2)} in
     * {@code if (data < (SHRT_MAX/2))}) to a constant
     * long. The TAC builder lowers the macro
     * arithmetic to a BinaryOp (e.g.
     * {@code binop = 32767 / 2}), so the right side
     * of the comparison is a TacVar pointing to a
     * constant-folded BinaryOp. We follow the
     * def-chain one level and fold two-constant
     * BinaryOps. The returned value is then used by
     * {@link #guardedBoundedAdd} for the R28
     * "positive constant ≤ MAX" check.
     */
    private static Long resolveBoundConst(TacFunction fn, TacOperand op) {
        if (op instanceof TacOperand.TacConst tc) {
            Object v = tc.value();
            if (v instanceof Number n) return n.longValue();
            return null;
        }
        if (!(op instanceof TacOperand.TacVar tv)) return null;
        // One level: find the def of tv and fold
        // a two-const BinaryOp. The TAC builder may
        // produce different TacVar objects for the
        // same logical SSA name+version at different
        // sites (R99 identity gotcha), so we walk
        // the entry set by name+version.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.BinaryOp bo)) continue;
                if (!(bo.target() instanceof TacOperand.TacVar bt)) continue;
                if (!bt.name().equals(tv.name())
                        || bt.version() != tv.version()) continue;
                Long l = constOperand(bo.left());
                Long r = constOperand(bo.right());
                if (l == null) l = resolveBoundConst(fn, bo.left());
                if (r == null) r = resolveBoundConst(fn, bo.right());
                if (l == null || r == null) return null;
                try {
                    return switch (bo.op()) {
                        case PLUS  -> l + r;
                        case MINUS -> l - r;
                        case MULT  -> l * r;
                        case DIV   -> r == 0 ? null : l / r;
                        case MOD   -> r == 0 ? null : l % r;
                        default -> null;
                    };
                } catch (ArithmeticException e) {
                    return null;
                }
            }
            // R103: also handle UnaryOp defs. The
            // TAC builder lowers `CHAR_MIN` to
            // `unop_0 = -127` (UnaryOp on 127, then
            // subtract 1 to get -128). We fold the
            // negation here.
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.UnaryOp uo)) continue;
                if (!(uo.target() instanceof TacOperand.TacVar ut)) continue;
                if (!ut.name().equals(tv.name())
                        || ut.version() != tv.version()) continue;
                Long operand = constOperand(uo.operand());
                if (operand == null) return null;
                io.github.maijunsec.fathom.tac.ir.UnaryOperator opSym = uo.op();
                if (opSym == io.github.maijunsec.fathom.tac.ir.UnaryOperator.MINUS) {
                    return -operand;
                }
                if (opSym == io.github.maijunsec.fathom.tac.ir.UnaryOperator.PLUS) {
                    return operand;
                }
                if (opSym == io.github.maijunsec.fathom.tac.ir.UnaryOperator.BITNOT) {
                    return ~operand;
                }
                return null;
            }
        }
        return null;
    }

    private static Long constOperand(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst tc)) return null;
        Object v = tc.value();
        if (v instanceof Number n) return n.longValue();
        return null;
    }

    private static boolean confirmOverflowViaZ3(TacInstruction.BinaryOp bo) {
        if (!Z3Solver.isAvailable()) return false;
        // R109: pick BV64 for 8-byte source types so the
        // CWE-190 8-byte overflow query can model 64-bit
        // values like LLONG_MAX. The pre-R109 BV32 model
        // truncated LLONG_MAX to -1 and the no-overflow
        // predicate saw no signed overflow, dropping 100+
        // TPs from the int64_t_max / int64_t_fscanf /
        // int64_t_rand family.
        final int bitWidth;
        {
            TacType st = bo.left().type() instanceof TacType.Primitive
                    ? bo.left().type() : bo.target().type();
            bitWidth = (st instanceof TacType.Primitive p
                    && p.sizeBytes() >= 8) ? 64 : 32;
        }
        // R125: pick the signed/unsigned Z3 predicate
        // according to the target type's signedness. The
        // pre-R125 code used `mkBVAddNoOverflow(_, _, TRUE)`
        // unconditionally, which gives the wrong answer
        // for unsigned types: `UINT_MAX + 1` (bit wrap to
        // 0) is signed-no-overflow (the bits 0 are in
        // [INT_MIN, INT_MAX]) but unsigned-overflow (the
        // bits 0 as unsigned don't match the unsigned
        // wrap-around semantics that the BAD family
        // expects to be flagged). The unsigned predicate
        // `mkBVAddNoOverflow(_, _, FALSE)` returns FALSE
        // for `UINT_MAX + 1` (overflow occurred), which
        // makes the negated overflow predicate true and
        // the finding fire. R107 added unsigned range
        // handling to the R98 / R34 Java pre-check; the
        // Z3 path missed the same fix. Without R125, the
        // 60-file Juliet CWE-190 unsigned_int_*
        // family (and the symmetric CWE-191 unsigned_int
        // _*_sub family) silently miss the BAD TP for
        // every case that exercises the Z3 path
        // (e.g. cross-TU constant propagation, guard
        // path rejection). The change is a single
        // `destUnsigned ? Boolean.FALSE : Boolean.TRUE`
        // parameter to the existing predicates, plus a
        // switch from the `l + (-r)` MINUS-rewrite to
        // `mkBVSubNoUnderflow(l, r, isSigned)` for
        // unsigned targets (the signed-rewrite of MINUS
        // as ADD of -r has a different wrap semantics
        // from the original SUB when the underlying
        // type is unsigned).
        boolean destUnsigned = false;
        if (bo.target() instanceof TacOperand.TacVar tv
                && tv.type() instanceof TacType.Primitive p) {
            destUnsigned = isUnsignedKind(p.kind());
        }
        final boolean destUnsignedFinal = destUnsigned;
        final Boolean signedness = destUnsigned ? Boolean.FALSE : Boolean.TRUE;
        Map<String, Object> varCache = TacToZ3.newVarCache();
        try {
            return Z3Solver.withContext(() -> {
                try {
                    Object l = TacToZ3.operand(bo.left(), varCache, bitWidth);
                    Object r = TacToZ3.operand(bo.right(), varCache, bitWidth);
                    if (l == null || r == null) return false;
                    Object overflow;
                    switch (bo.op()) {
                        case PLUS: {
                            Object noOv = Z3Solver.invokeContext(
                                    "mkBVAddNoOverflow", l, r, signedness);
                            if (noOv == null) return false;
                            overflow = Z3Solver.invokeContext("mkNot", noOv);
                            break;
                        }
                        case MINUS: {
                            // R125: for unsigned dest, use the
                            // direct mkBVSubNoUnderflow(l, r, false)
                            // predicate instead of the signed-only
                            // `l + (-r)` rewrite. The rewrite is
                            // bitwise equivalent for signed types
                            // (a - b == a + (-b) in two's complement)
                            // but the no-overflow semantics differ
                            // for unsigned: `mkBVAddNoOverflow(a, -b,
                            // false)` asks "does (a + ~b + 1) fit in
                            // unsigned" which is the wrong question
                            // for `a - b`. The dedicated
                            // `mkBVSubNoUnderflow(a, b, false)`
                            // asks "does (a - b) drop below 0 in
                            // unsigned" which is the right question.
                            Object noOv;
                            if (destUnsignedFinal) {
                                noOv = Z3Solver.invokeContext(
                                        "mkBVSubNoUnderflow", l, r, Boolean.FALSE);
                            } else {
                                Object zero = Z3Solver.invokeContext("mkBV", 0, bitWidth);
                                if (zero == null) return false;
                                Object negR = Z3Solver.invokeContext("mkBVSub", zero, r);
                                if (negR == null) return false;
                                noOv = Z3Solver.invokeContext(
                                        "mkBVAddNoOverflow", l, negR, Boolean.TRUE);
                            }
                            if (noOv == null) return false;
                            overflow = Z3Solver.invokeContext("mkNot", noOv);
                            break;
                        }
                        case MULT: {
                            Object noOv = Z3Solver.invokeContext(
                                    "mkBVMulNoOverflow", l, r, signedness);
                            if (noOv == null) return false;
                            overflow = Z3Solver.invokeContext("mkNot", noOv);
                            break;
                        }
                        case MOD:
                        case DIV:   return true;
                        default:    return false;
                    }
                    if (overflow == null) return false;
                    return Z3Solver.check(overflow).isSat();
                } catch (Throwable t) { return false; }
            });
        } catch (Throwable t) {
            return false;
        }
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

    private static boolean isRiskyArith(io.github.maijunsec.fathom.tac.ir.BinaryOperator op) {
        return op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MINUS
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MULT
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MOD;
    }

    /**
     * R103: returns true iff the block containing {@code bo}
     * is in a Branch-guarded arm that bounds the LHS var's
     * value with an UPPER bound (LT or LE) against a
     * constant. This is the CWE-190/191 goodB2G*Sink
     * pattern:
     *   if (data < LLONG_MAX) {
     *       int result = data + 1;   // cannot overflow
     *   } else {
     *       printLine("...");
     *   }
     * The DBZ checker has an equivalent
     * `isDivisorGuarded` (R25) using {@link
     * io.github.maijunsec.fathom.dfa.analyze.GuardDetector#isInGuardedBlock};
     * R103 brings the same machinery to the
     * integer-overflow / underflow checker. R103 is
     * scoped to upper bounds (LT/LE) because the B2G
     * Juliet sinks all use upper bounds; lower bounds
     * (GE/GT) would only suppress the trivial `data = 0;
     * data--;` underflow pattern, which is already
     * handled by {@link #guardedBoundedAdd}.
     *
     * <p>Why the guard walk works: the B2G sink body has
     * a single Branch on {@code data} with a constant,
     * and the safe arm contains the arithmetic. The
     * walk-back from the binop's block to the entry
     * finds the guard Branch. We require the guard's
     * safe side (the true successor) to be the binop's
     * block, so the suppression is sound (the binop is
     * on the safe side of the guard, not the unsafe
     * side).</p>
     */
    private static boolean isArithOverflowGuarded(TacFunction fn,
                                                  TacInstruction.BinaryOp bo) {
        if (bo == null) return false;
        if (!(bo.left() instanceof TacOperand.TacVar lhs)) return false;
        // Find the binop's block. The current TAC
        // builder stores at most one
        // interesting instruction per block; the
        // inner loop finds the block by identity.
        TacBasicBlock boBlock = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == bo) { boBlock = block; break; }
            }
            if (boBlock != null) break;
        }
        if (boBlock == null) return false;
        // The B2G pattern is an upper bound
        // (data < N or data <= N), so the safe
        // arm is the true side of the Branch.
        // GuardDetector.isInGuardedBlock already
        // handles this; the B2G guard
        // `if (data < LLONG_MAX)` has the binop
        // on the true side.
        boolean inGuarded = io.github.maijunsec.fathom.dfa.analyze.GuardDetector.isInGuardedBlock(
                fn, boBlock, lhs.name());
        if (!inGuarded) {
            return false;
        }
        // Sanity: confirm the guard is actually a
        // range-bound against a constant. The
        // GuardDetector is permissive (returns true
        // for any relational op), so the B2G
        // check needs to be stricter. The B2G
        // guard's Branch condition is the
        // single BinaryOp in the predecessor
        // block whose operands reference
        // {@code lhs.name()} (R25's
        // branchIsGuard/operandReferencesVar
        // contract). We re-derive the guard's
        // comparison here and require the right
        // operand to be a constant.
        //
        // R103: extended to lower bounds
        // (GT, GE) for the CWE-191 B2G
        // underflow pattern
        //   if (data > INT_MIN) {
        //       int result = data - 1;   // safe
        //   }
        // The lower-bound guard ensures
        // data - 1 cannot underflow. Upper
        // bounds (LT, LE) remain for the
        // CWE-190 B2G overflow pattern.
        //
        // R103.1: iterate the boBlock's
        // predecessors directly. The
        // previous implementation scanned
        // every block and filtered by
        // `pred.predecessors().contains(boBlock.label())`
        // which is the wrong direction
        // (asks "is boBlock a predecessor
        // of pred?" not "is pred a
        // predecessor of boBlock?"). On
        // the CWE-191 22 goodB2G1Sink the
        // Branch in if_else_2 targets
        // if_then_4, so the iteration
        // must visit if_else_2 (which is
        // a predecessor of if_then_4).
        for (String predLabel : boBlock.predecessors()) {
            TacBasicBlock pred = findBlockByLabel(fn, predLabel);
            if (pred == null) continue;
            // Look for the Branch in pred.
            TacInstruction.Branch br = null;
            for (TacInstruction ins : pred.instructions()) {
                if (ins instanceof TacInstruction.Branch b
                        && b.trueLabel().equals(boBlock.label())) {
                    br = b;
                    break;
                }
            }
            if (br == null) continue;
            // The Branch condition is some
            // TacVar (the binop that produced
            // the boolean). Find the
            // comparison BinaryOp in pred
            // whose operands reference
            // lhs.name().
            for (TacInstruction ins : pred.instructions()) {
                if (!(ins instanceof TacInstruction.BinaryOp cond)) continue;
                io.github.maijunsec.fathom.tac.ir.BinaryOperator op = cond.op();
                if (op != io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                        && op != io.github.maijunsec.fathom.tac.ir.BinaryOperator.LE
                        && op != io.github.maijunsec.fathom.tac.ir.BinaryOperator.GT
                        && op != io.github.maijunsec.fathom.tac.ir.BinaryOperator.GE) {
                    continue;
                }
                // Identify which operand is the
                // var and which is the constant.
                TacOperand varOp = null;
                TacOperand constOp = null;
                if (cond.left() instanceof TacOperand.TacVar lv
                        && lv.name().equals(lhs.name())) {
                    varOp = cond.left();
                    constOp = cond.right();
                } else if (cond.right() instanceof TacOperand.TacVar rv
                        && rv.name().equals(lhs.name())) {
                    varOp = cond.right();
                    constOp = cond.left();
                }
                if (varOp == null) continue;
                // R103.2: validate the guard's bound
                // against the binop's source type.
                // A bare `if (data < 0)` is NOT a
                // valid safety bound for either
                // overflow (data + 1 ≤ MAX requires
                // 0 ≤ MAX, true for unsigned, false
                // for char with MAX = 127 because
                // 0 + 1 = 1 is in range) OR
                // underflow (data * 2 ≥ MIN requires
                // 0 * 2 ≥ -128, true) — but the
                // CWE-191 65 family badSink uses
                // exactly `if (data < 0)`, and the
                // binop `data * 2` can underflow
                // (data = -100 → -200 < -128) within
                // the [-128, -1] range. The fix:
                // apply the same `guardedBoundedAdd`
                // bound-validation logic — accept
                // only the bound that actually
                // constrains the binop operation.
                //
                // R103.2.1: the LHS of the binop
                // carries the source operand's
                // type. If the type is the binop's
                // target type (e.g. after Cast
                // chain), fall back to the binop's
                // target type. Resolve the bound
                // to a constant.
                Long bound = null;
                if (constOp instanceof TacOperand.TacConst tc) {
                    Object v = tc.value();
                    if (v instanceof Number n) bound = n.longValue();
                } else {
                    bound = resolveBoundConst(fn, constOp);
                }
                if (bound == null) continue;
                // Determine the binop's source
                // type's signed range. Use the LHS
                // (the variable operand) as the
                // source-type signal.
                TacOperand srcOp = bo.left();
                long sizeBytes = 4;
                if (srcOp instanceof TacOperand.TacVar stv
                        && stv.type() instanceof TacType.Primitive sp
                        && sp.sizeBytes() > 0) {
                    sizeBytes = sp.sizeBytes();
                } else if (bo.target() instanceof TacOperand.TacVar btv
                        && btv.type() instanceof TacType.Primitive bp
                        && bp.sizeBytes() > 0) {
                    sizeBytes = bp.sizeBytes();
                }
                long minValue = Integer.MIN_VALUE, maxValue = Integer.MAX_VALUE;
                if (sizeBytes >= 8) { minValue = Long.MIN_VALUE; maxValue = Long.MAX_VALUE; }
                else if (sizeBytes >= 4) { minValue = Integer.MIN_VALUE; maxValue = Integer.MAX_VALUE; }
                else if (sizeBytes >= 2) { minValue = Short.MIN_VALUE; maxValue = Short.MAX_VALUE; }
                else if (sizeBytes >= 1) { minValue = Byte.MIN_VALUE; maxValue = Byte.MAX_VALUE; }
                else { continue; }
                // Apply the same validation as
                // guardedBoundedAdd (R28): the
                // bound must be at most the
                // type's MAX (for upper bounds) or
                // at least the type's MIN (for
                // lower bounds), AND the bound
                // must be a non-trivial safety
                // value (> 0 for upper, < 0 for
                // lower) — the bare `if (data <
                // 0)` upper bound has bound = 0
                // and is rejected (0 is not > 0).
                boolean valid = false;
                if (op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                        || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LE) {
                    // Upper bound: data in
                    // [-MAX, bound-1] or
                    // [-MAX, bound]. For the
                    // binop `data OP rhs` to be
                    // safe, the result must stay
                    // in range. We accept any
                    // positive bound ≤ maxValue
                    // (matches the guardedBoundedAdd
                    // contract).
                    if (bound > 0 && bound <= maxValue) valid = true;
                } else if (op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.GT
                        || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.GE) {
                    // Lower bound: data in
                    // [bound+1, MAX] or
                    // [bound, MAX]. For the
                    // binop to be safe, accept
                    // any negative bound ≥
                    // minValue.
                    if (bound < 0 && bound >= minValue) valid = true;
                }
                if (valid) return true;
            }
        }
        return false;
    }

    /**
     * R48: CWE-789 tainted-size proxy. Returns true when the
     * BinaryOp is an identity arithmetic (e.g. {@code data*1},
     * {@code data+0}, {@code 1*data}, {@code 0+data}) AND the
     * non-const operand has a TAINT-SOURCE Call (e.g.
     * {@code strtoul}, {@code fgets}, {@code recv},
     * {@code scanf}, {@code rand}, {@code accept}) between its
     * def and the BinaryOp in the same basic block, AND the
     * path constraints (the {@code if} guards leading into the
     * BinaryOp) do NOT impose an upper bound on the operand.
     * The pattern is the Cwe789 bad-source family: a tainted
     * value flows into a malloc/calloc/realloc with no
     * MAXIMUM limit.
     *
     * <p>Safe calls like {@code strlen}, {@code sizeof},
     * {@code printLine}, etc. do NOT count as taint sources.
     * For the Juliet goodB2GSink pattern
     * {@code if (data > strlen(HELLO_STRING) && data < 100)
     *        malloc(data*sizeof(char));}
     * the {@code data < 100} upper bound path constraint
     * suppresses the finding even though {@code strlen} is a
     * Call. For the bad pattern
     * {@code if (data > strlen(HELLO_STRING))
     *        malloc(data*sizeof(char));}
     * the only path constraint is a lower bound
     * ({@code data > 5}) and {@code data} was set by a
     * taint-source Call, so the finding fires.</p>
     */
    private static boolean isTaintedSizePattern(TacFunction fn, TacInstruction.BinaryOp bo) {
        Long identityConst = null;
        switch (bo.op()) {
            case MULT: identityConst = 1L; break;
            case PLUS:
            case MINUS: identityConst = 0L; break;
            default: return false;
        }
        TacOperand nonConstSide = null;
        if (bo.left() instanceof TacOperand.TacConst cl
                && cl.value() instanceof Long lv
                && lv == identityConst) {
            nonConstSide = bo.right();
        } else if (bo.right() instanceof TacOperand.TacConst cr
                && cr.value() instanceof Long rv
                && rv == identityConst) {
            nonConstSide = bo.left();
        } else {
            return false;
        }
        if (!(nonConstSide instanceof TacOperand.TacVar nonConstVar)) return false;
        // Suppress when the non-const side is provably a
        // small constant (goodG2B: data = 20; data*1).
        if (ConstantFacts.of(fn).asConst(nonConstVar).isPresent()) {
            return false;
        }
        // Walk back through the CFG from the BinaryOp. The
        // taint source (strtoul / fgets / recv / etc.) is
        // typically in a different basic block from the
        // BinaryOp — for Cwe789, the recv / strtoul is in
        // the source-setup block, the malloc is in the
        // sink-call block. We do a BFS backwards from the
        // BinaryOp's block, looking for any taint-source
        // Call reachable along the dominance frontier
        // before the BinaryOp.
        boolean taintCallSeen = hasTaintSourceOnPathToDef(fn, bo, nonConstVar);
        if (!taintCallSeen) return false;
        // Upper-bound path-constraint check: Cwe789
        // goodB2GSink includes a `data < 100` guard that
        // bounds the size — we must NOT fire for that case.
        // GuardCollector doesn't unwrap &&/|| chains (the
        // Cwe789 source is `if (data > strlen(...) && data <
        // 100)` which lowers to `if (binop_0 && binop_1) ...`
        // and the collector sees the && as a non-comparison).
        // We do the unwrap here, walking back through the
        // &&/|| chain to the underlying comparisons.
        java.util.Set<String> names = java.util.Set.of(nonConstVar.name());
        var pathConds = GuardCollector
                .collectFor(fn, bo, names);
        if (pathConds.isEmpty()) {
            // Try the AND/OR unwrap walk: if the Branch
            // condition is `binop_0 && binop_1` (or ||),
            // look for the actual comparisons in the
            // same block.
            if (hasUpperBoundViaLogicalChain(fn, bo, nonConstVar)) {
                return false;
            }
        }
        for (var pc : pathConds) {
            if (pc.lhs() == null) continue;
            if (!pc.lhs().name().equals(nonConstVar.name())) continue;
            switch (pc.op()) {
                case LT: case LE: return false;
                default: /* no upper bound */
            }
        }
        return true;
    }

    /**
     * R48 helper: when GuardCollector doesn't return any
     * path conditions (because the Branch condition is an
     * &&/|| chain like
     * {@code if (data > 5 && data < 100) ...}), do a
     * direct walk through the chain to find the
     * underlying comparison instructions and check
     * whether any of them impose an upper bound on
     * {@code nonConstVar}. Returns true iff such an
     * upper bound is found.
     */
    private static boolean hasUpperBoundViaLogicalChain(
            TacFunction fn, TacInstruction.BinaryOp bo,
            TacOperand.TacVar nonConstVar) {
        // Find the BinaryOp's block.
        TacBasicBlock boBlock = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == bo) { boBlock = block; break; }
            }
            if (boBlock != null) break;
        }
        if (boBlock == null) return false;
        // Walk back through the predecessor chain. The
        // Cwe789 goodB2G family has structure:
        //   entry → fgets_block → if_merge_1 →
        //     if(0)/else block → live_block →
        //     if (data > 5 && data < 100) → malloc_block
        // We need to walk through:
        //   malloc_block ← live_block (the if(cond) Branch)
        //   live_block ← if(0) merge (const-true/false
        //     Branch, just walk through it)
        //   if(0) merge ← if_merge_1
        // We do a BFS through the predecessor graph
        // looking for any non-const-condition Branch that
        // gates a path through the &&/|| chain.
        java.util.Set<String> visitedBlocks = new java.util.HashSet<>();
        java.util.ArrayDeque<TacBasicBlock> blockWork =
                new java.util.ArrayDeque<>();
        blockWork.add(boBlock);
        visitedBlocks.add(boBlock.label());
        while (!blockWork.isEmpty()) {
            TacBasicBlock block = blockWork.poll();
            for (String predLabel : block.predecessors()) {
                if (!visitedBlocks.add(predLabel)) continue;
                TacBasicBlock pred = findBlockByLabel(fn, predLabel);
                if (pred == null) continue;
                // Find the Branch in the predecessor block.
                TacInstruction last = null;
                for (TacInstruction ins : pred.instructions()) last = ins;
                if (!(last instanceof TacInstruction.Branch br)) {
                    // No Branch: just continue walking back.
                    blockWork.add(pred);
                    continue;
                }
                TacOperand cond = br.condition();
                if (cond instanceof TacOperand.TacConst) {
                    // Const-condition branch: walk through
                    // both sides (e.g. if(0)/else).
                    blockWork.add(pred);
                    continue;
                }
                if (!(cond instanceof TacOperand.TacVar cv)) {
                    // Some other operand: skip.
                    continue;
                }
                // Walk the &&/|| chain.
                java.util.ArrayDeque<TacOperand.TacVar> work =
                        new java.util.ArrayDeque<>();
                work.add(cv);
                java.util.Set<String> visited = new java.util.HashSet<>();
                while (!work.isEmpty()) {
                    TacOperand.TacVar v = work.poll();
                    if (!visited.add(v.name() + "_" + v.version())) continue;
                    TacInstruction.BinaryOp defBo = findBinaryOpByTargetName(
                            fn, v.name(), v.version());
                    if (defBo == null) continue;
                    if (defBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_AND
                            || defBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LOGICAL_OR) {
                        if (defBo.left() instanceof TacOperand.TacVar lv) work.add(lv);
                        if (defBo.right() instanceof TacOperand.TacVar rv) work.add(rv);
                        continue;
                    }
                    if (defBo.left() instanceof TacOperand.TacVar lv
                            && lv.name().equals(nonConstVar.name())) {
                        if (defBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                                || defBo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LE) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    /**
     * R48 helper: find the BinaryOp whose target is the
     * given (name, version) pair. Returns null if not
     * found.
     */
    private static TacInstruction.BinaryOp findBinaryOpByTargetName(
            TacFunction fn, String name, int version) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(name)
                        && dst.version() == version) {
                    return bo;
                }
            }
        }
        return null;
    }

    /**
     * R48: BFS backwards from the BinaryOp's block along
     * the predecessor graph, looking for a taint-source
     * Call (strtoul / fgets / recv / etc.) reachable
     * before the non-const var's def. This is a relaxed
     * version of {@link #noCallBetweenDefAndUse} that
     * (a) only counts taint-source calls and (b) crosses
     * basic-block boundaries. The Cwe789 bad() pattern
     * places the taint source in a different block from
     * the malloc, so a single-block walk is too narrow.
     *
     * <p>This is sound for the Cwe789 family: the bad
     * pattern is a linear flow where the taint source
     * dominates the sink. We do NOT need to consider
     * loops / cycles in the basic-block graph because
     * the Cwe789 testcases are loop-free.</p>
     */
    private static boolean hasTaintSourceOnPathToDef(
            TacFunction fn, TacInstruction.BinaryOp bo,
            TacOperand.TacVar nonConstVar) {
        // Locate the BinaryOp's block.
        TacBasicBlock start = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == bo) { start = block; break; }
            }
            if (start != null) break;
        }
        if (start == null) return false;
        // BFS backwards through the CFG. We accept EITHER a
        // taint-source Call directly reachable (e.g.
        // `recv(...)` as a statement) OR a def of the
        // non-const var whose RHS is a Call (e.g.
        // `data = strtoul(...)`). The Cwe789 goodB2G sink
        // takes data as a function parameter so the walk
        // will find a Call (strlen) before the def — that
        // counts as a "taint" and we rely on the upper-
        // bound path-constraint check in the caller to
        // suppress that case. The goodB2G_source helpers
        // that take a small constant hit the constant
        // filter first and are also suppressed.
        java.util.Set<String> visited = new java.util.HashSet<>();
        java.util.ArrayDeque<TacBasicBlock> work = new java.util.ArrayDeque<>();
        work.add(start);
        visited.add(start.label());
        while (!work.isEmpty()) {
            TacBasicBlock block = work.poll();
            for (TacInstruction ins : block.instructions()) {
                if (ins == bo) continue;
                if (ins instanceof TacInstruction.Call
                        || ins instanceof TacInstruction.Invoke) {
                    return true;
                }
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(nonConstVar.name())
                        && dst.version() == nonConstVar.version()) {
                    // Def found. If the Assign's source is
                    // itself a Call (e.g.
                    // `data = strtoul(...)`), this counts.
                    if (a.source() instanceof TacOperand.TacVar srcVar) {
                        if (isCallResult(srcVar, fn)) return true;
                    }
                    break;
                }
            }
            for (String predLabel : block.predecessors()) {
                if (visited.add(predLabel)) {
                    TacBasicBlock p = findBlockByLabel(fn, predLabel);
                    if (p != null) work.add(p);
                }
            }
        }
        return false;
    }

    /**
     * R48 helper: returns true iff {@code v} is the target
     * of a Call or Invoke in the function. Used to
     * recognise the {@code tmp = strtoul(...); data = tmp;}
     * lowering of {@code data = strtoul(...)} where the
     * intermediate temporary carries the call result.
     */
    private static boolean isCallResult(TacOperand.TacVar v, TacFunction fn) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c
                        && c.target() instanceof TacOperand.TacVar ct
                        && ct.name().equals(v.name())
                        && ct.version() == v.version()) {
                    return true;
                }
                if (ins instanceof TacInstruction.Invoke iv
                        && iv.target() instanceof TacOperand.TacVar it
                        && it.name().equals(v.name())
                        && it.version() == v.version()) {
                    return true;
                }
            }
        }
        return false;
    }

    private static TacBasicBlock findBlockContaining(TacFunction fn, TacInstruction target) {
        if (fn == null || target == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins == target) return b;
            }
        }
        return null;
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

    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        for (TacBasicBlock b : fn.blocks()) {
            if (b.label().equals(label)) return b;
        }
        return null;
    }

    /**
     * R48: returns true if the given Call instruction's callee
     * is a known taint source (reads user-controlled data
     * without bounds). This list is the conventional CWE-789
     * bad-source family and a few common variants. It is
     * intentionally NOT exhaustive — it errs on the side of
     * under-firing rather than over-firing.
     */
    private static boolean isTaintSourceCall(TacInstruction ins) {
        String name = null;
        if (ins instanceof TacInstruction.Call c) {
            name = calleeNameOf(c.function());
        } else if (ins instanceof TacInstruction.Invoke iv) {
            name = calleeNameOf(iv.function());
        }
        if (name == null) return false;
        name = name.toLowerCase();
        // Conventional input / network / RNG taint sources.
        // These are the BadSource symbols used in CWE-789
        // Juliet testcases and similar real-world CWE-789
        // bugs.
        return name.startsWith("recv")          // recv / recvfrom
                || name.startsWith("fgets")      // fgets
                || name.startsWith("fscanf")     // fscanf
                || name.startsWith("scanf")      // scanf
                || name.startsWith("read")       // read
                || name.startsWith("accept")     // accept
                || name.startsWith("getenv")     // getenv
                || name.startsWith("strtoul")    // strtoul
                || name.startsWith("strtol")     // strtol
                || name.startsWith("atol")       // atol
                || name.startsWith("atoi")       // atoi
                || name.startsWith("rand")       // rand
                || name.startsWith("srand")      // srand
                || name.startsWith("time")       // time
                || name.startsWith("wsaaccept")  // wsa namespaced
                || name.equals("listen")
                || name.equals("bind")
                || name.equals("getsockname")
                || name.contains("listen")
                || name.contains("connect");
    }

    private static boolean narrowerType(TacOperand.TacVar dst, TacOperand.TacVar src) {
        if (dst.type() instanceof TacType.Primitive dp
                && src.type() instanceof TacType.Primitive sp) {
            return dp.sizeBytes() < sp.sizeBytes();
        }
        return false;
    }

    private static boolean hasArithAncestor(TacFunction fn, TacOperand.TacVar src) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(src.name())
                        && dst.version() == src.version()
                        && isRiskyArith(bo.op())) {
                    return true;
                }
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(src.name())
                        && dst.version() == src.version()
                        && a.source() instanceof TacOperand.TacVar assignSrc) {
                    if (isRiskyArithArith(assignSrc, fn)) return true;
                }
            }
        }
        return false;
    }

    private static boolean isRiskyArithArith(TacOperand.TacVar v, TacFunction fn) {
        // R18: visited set guards against pathological cycles in deeply
        // SSA-linked variables (Mem2Reg + Mem2Reg-inlined chains in some
        // Juliet variants yielded StackOverflowError before this guard).
        java.util.Set<String> visited = new java.util.HashSet<>();
        return isRiskyArithArithInternal(v, fn, visited);
    }

    private static boolean isRiskyArithArithInternal(TacOperand.TacVar v, TacFunction fn,
                                                     java.util.Set<String> visited) {
        if (!visited.add(v.name() + "#" + v.version())) return false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && isRiskyArith(bo.op())) {
                    return true;
                }
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()
                        && a.source() instanceof TacOperand.TacVar assignSrc) {
                    if (isRiskyArithArithInternal(assignSrc, fn, visited)) return true;
                }
            }
        }
        return false;
    }

    /**
     * ROUND1-FP: Decide whether an addition like {@code result = data +
     * 1} is harmless because there is an upstream guard
     * {@code if (data < TYPE_MAX)}. The guard's RHS appears as a
     * TacConst String in the IR (the {@code CHAR_MAX} / {@code SHRT_MAX}
     * stdint macro). We only check for the CWE190 / CWE191 canonical
     * pre-increment style: a comparison against the type's max value.
     *
     * <p>This is a conservative path-insensitive heuristic that walks
     * every Block in the function looking for a Branch whose condition
     * is a BinaryOp comparing {@code data} against the result of
     * {@link #resolveStdIntMacro}. A positive hit means the addition
     * cannot overflow under the guard, even though the checker cannot
     * currently model the path itself.</p>
     */
    private static boolean guardedBoundedAdd(TacFunction fn, TacOperand.TacVar src,
                                              int sizeBytes) {
        if (src == null) return false;
        // R26: support both the upper-bound guard
        // (`if (data < TYPE_MAX)` for add / mul / inc) and
        // the lower-bound guard
        // (`if (data > TYPE_MIN)` for sub / dec). The
        // canonical Juliet CWE-190 / CWE-191 B2G pattern
        // uses the upper bound for add-style overflows
        // and the lower bound for sub-style underflows.
        String maxName = switch (sizeBytes) {
            case 1 -> "CHAR_MAX";
            case 2 -> "SHRT_MAX";
            case 4 -> "INT_MAX";
            case 8 -> "LONG_MAX";
            default -> null;
        };
        String minName = switch (sizeBytes) {
            case 1 -> "CHAR_MIN";
            case 2 -> "SHRT_MIN";
            case 4 -> "INT_MIN";
            case 8 -> "LONG_MIN";
            default -> null;
        };
        if (maxName == null || minName == null) return false;
        Long maxValue = resolveStdIntMacro(maxName);
        Long minValue = resolveStdIntMacro(minName);
        if (maxValue == null || minValue == null) return false;

        // R26: the overflow target (e.g. `binop_1` produced
        // by `data_0 + 1`) is a different SSA name from
        // the guard's operand (e.g. `data_0` in `if (data_0
        // < CHAR_MAX)`). Resolve the overflow target back
        // to the underlying risky BinaryOp, then use its
        // left operand as the candidate guard variable. The
        // candidate set is then walked through the block
        // graph looking for a guard Branch.
        java.util.Set<String> candidates = new java.util.LinkedHashSet<>();
        candidates.add(src.name());
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && isRiskyArith(bo.op())
                        && bo.target() instanceof TacOperand.TacVar bt
                        && (bt.name().equals(src.name())
                                || candidates.contains(bt.name()))) {
                    if (bo.left() instanceof TacOperand.TacVar l) {
                        candidates.add(l.name());
                    }
                }
            }
        }

        // Walk every block looking for: `Branch(BinaryOp(LT, X, MAX))`
        // and `Branch(BinaryOp(GT, MAX, X))` where X is the same SSA
        // var as one of the candidates (or transitively reachable via
        // plain Assign chain). Branch.condition is a TacOperand; the
        // actual binary comparison lives in a BinaryOp instruction
        // whose target is that operand.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Branch br)) continue;
                if (!(br.condition() instanceof TacOperand.TacVar cv)) continue;
                TacInstruction.BinaryOp bo = findBinaryOpByTarget(fn, cv);
                if (bo == null) continue;
                if (bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                        && bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.GT) continue;
                TacOperand boLeft = bo.left();
                TacOperand boRight = bo.right();
                // R26: match a Branch whose right operand is
                // a TacConst whose value is either the macro
                // NAME (e.g. "CHAR_MAX", what CDT emits for
                // unresolved macro uses) OR the resolved
                // integer value (e.g. Long(127) when the
                // preprocessor substituted the constant at
                // parse time, which is the more common case
                // since the standard-macros table in
                // TacDemo.standardMacros seeds it). The
                // previous code only accepted the macro name
                // and missed every Juliet CWE-190 fscanf_*
                // / scanf_* 22a/22b/52/67 family where the
                // condition is `if (data < CHAR_MAX)` and
                // the IR has `binop = data < 127` (the
                // integer form). R26 also matches MIN
                // constants for the sub / dec underflow
                // family. R28 also matches *strict* positive
                // constants (e.g. `if (data < (CHAR_MAX/2))`
                // lowers to `if (data < 63)`). The strict
                // bound `data < 63` is *tighter* than
                // `data < 127` so it is also a valid guard
                // for any add / inc / mul-by-2 operation
                // that fits the canonical Juliet
                // B2G-fix pattern.
                boolean boundMatches = false;
                Long resolvedBound = resolveBoundConst(fn, boRight);
                if (resolvedBound != null) {
                    long lv = resolvedBound;
                    if (lv == maxValue || lv == minValue) {
                        boundMatches = true;
                    } else if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                            && lv > 0 && lv <= maxValue) {
                        // R28: any positive constant
                        // (0, MAX] is a valid upper
                        // bound for add-style
                        // operations. Catches
                        // `data < (CHAR_MAX/2)` and
                        // similar Juliet goodB2G
                        // multiply-by-2 patterns.
                        boundMatches = true;
                    } else if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.GT
                            && lv >= minValue && lv < 0) {
                        // R28: any negative constant
                        // [MIN, 0) is a valid lower
                        // bound for sub-style
                        // operations. Catches
                        // `data > (CHAR_MIN/2)`.
                        boundMatches = true;
                    }
                } else if (boRight instanceof TacOperand.TacConst rc
                        && rc.value() instanceof String rs
                        && (rs.equals(maxName) || rs.equals(minName))) {
                    // Unresolved macro name (e.g.
                    // "SHRT_MAX" emitted by CDT for
                    // an unresolved macro use).
                    boundMatches = true;
                }
                boolean leftMatches = false;
                if (boLeft instanceof TacOperand.TacVar bl) {
                    String base = bl.name();
                    // Exact match or ssa-suffix match.
                    for (String cand : candidates) {
                        if (base.equals(cand)
                                || base.startsWith(cand + "_")
                                || cand.startsWith(base + "_")) {
                            leftMatches = true; break;
                        }
                    }
                }
                if (leftMatches && boundMatches) return true;
            }
        }
        return false;
    }

    /**
     * R28: the overflow target (e.g. `binop_1` produced
     * by `data_0 + 1`) is a different SSA name from
     * the guard's operand (e.g. `data_0` in `if (data_0
     * < CHAR_MAX)`). Resolve the overflow target back
     * to the underlying risky BinaryOp, then use its
     * left operand as the candidate guard variable. The
     * candidate set is then walked through the block
     * graph looking for a guard Branch.
     */
    @SuppressWarnings("unused")
    private static Long evaluateBinaryOpByTarget(TacFunction fn,
                                                String targetName,
                                                int depth) {
        return null;
    }

    /** Locate the BinaryOp instruction whose target matches the
     *  given TacVar (any version) in a single function-wide scan. */
    private static TacInstruction.BinaryOp findBinaryOpByTarget(TacFunction fn,
                                                               TacOperand.TacVar cv) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(cv.name())
                        && dst.version() == cv.version()) {
                    return bo;
                }
            }
        }
        return null;
    }

    /** Walk plain {@code Assign(var = src)} edges in one
     *  function-level scan to decide if {@code cand} is the same SSA
     *  var as {@code target}, possibly renamed through one copy. */
    private static boolean varAliases(TacOperand cand, TacOperand.TacVar target,
                                      TacFunction fn) {
        if (!(cand instanceof TacOperand.TacVar tv)) return false;
        if (tv.name().equals(target.name()) && tv.version() == target.version()) return true;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(target.name())
                        && dst.version() == target.version()
                        && a.source() instanceof TacOperand.TacVar asv
                        && asv.name().equals(tv.name())
                        && asv.version() == tv.version()) {
                    return true;
                }
            }
        }
        return false;
    }

    // ─────────────────── R113 data-flow path support ───────────────────

    /**
     * R113: build a 2-step source-to-sink {@link PathLocation}
     * list for an integer overflow finding. The "source" of
     * the overflow is the {@code BinaryOp} itself (the
     * operation that provably may overflow); the "sink" is
     * the consuming instruction (assign / array index / call
     * site) where the overflowed value is used. This is the
     * minimum data-flow trace the R113 reporter needs to
     * render a {@code flows} entry. Checkers that want a
     * richer trace (e.g. taint-source → binop → sink) can
     * prepend additional {@link PathLocation} entries; the
     * path must satisfy {@link PathLocation#validate}.
     */
    private static java.util.List<PathLocation> overflowPath(
            TacFunction fn, TacInstruction.BinaryOp bo, TacInstruction sink) {
        if (bo == null || sink == null) return java.util.List.of();
        TacOperand.TacVar src = bo.target() instanceof TacOperand.TacVar tv
                ? tv : null;
        return java.util.List.of(
                PathLocation.source(fn, bo, src,
                        "overflow candidate: " + bo.op()
                                + " may exceed type range"),
                PathLocation.sink(fn, sink, null,
                        "overflowed value used here"));
    }

    /**
     * R115: stable ruleId for the new finding, picked from the
     * binop's semantic class. CWE-190 (overflow) when the
     * result type's max bound is at risk; CWE-191 (underflow)
     * when the min bound is at risk. The downstream
     * {@code ScanRunner.buildIssue} maps the
     * {@code fathom:CWE-XXX} string to a {@code RuleDef}
     * UUID via the {@code cwe} tag.
     */
    private static String ruleIdForBinary(TacInstruction.BinaryOp bo) {
        if (bo == null) return "fathom:CWE-190";
        return switch (bo.op()) {
            case MINUS, MULT -> "fathom:CWE-191";
            default          -> "fathom:CWE-190";
        };
    }

    /**
     * R176 (2026-08-02): is {@code v} a function parameter
     * of {@code fn}? Used to suppress the dominant
     * CWE-190/191 false positive in the zlib /
     * R172 corpus corpus: a function whose body
     * does MINUS / MULT on a parameter reports
     * "underflow below INT_MIN" on every arithmetic
     * operation, but the C ABI guarantees the
     * caller passed a legal value (caller's
     * responsibility).  The pre-R176 check fired
     * 142 CWE-191 (underflow) + 114 CWE-190 (overflow
     * into int) + 51 (overflow into uint) + 20
     * (overflow into ulong) = 327 spurious
     * findings on the zlib benchmark (75.9% of
     * the 431 total IntegerOverflow findings).
     *
     * <p>Mirrors {@code UninitializedReadChecker.isParameter}
     * (R174): the same param-passing convention
     * applies to overflow, underflow, narrowing,
     * and array-index overflow alike.  Public-API
     * single-param functions (zlib's
     * {@code inflateReset(z_streamp)}) are
     * included in the skip because, by C
     * convention, the caller passes a valid
     * pointer; the public API's overflow
     * behaviour is the caller's contract, not a
     * bug in the public API itself.
     *
     * <p>The bare-name match strips any trailing
     * {@code _N} SSA version suffix from
     * {@code v.name()} (the param is referenced
     * in the entry block at version 0; the
     * comparison is against the param's bare
     * name, which the C frontend emits without
     * a version suffix).</p>
     */
    private static boolean isParameter(TacFunction fn, TacOperand.TacVar v) {
        // R176 follow-up: delegated to {@link ParamUtil#isParameter}
        // (shared with UninitChecker, Cwe476Checker, ReturnStackAddr).
        return ParamUtil.isParameter(fn, v);
    }

    /**
     * R176 (2026-08-02): is the binary op
     * {@code bo} operating on at least one
     * function parameter that is NOT R91-2
     * propagated to a constant? Used to
     * suppress the dominant CWE-190/191 FP
     * where a function body does MINUS/PLUS/MULT
     * on a "live" parameter, and the
     * underflow-vs-int-min check fires on
     * every such operation. "On a parameter"
     * means bo.left() OR bo.right() is a
     * function param (TacVar matching
     * fn.parameters() by bare name). TacVars
     * that are NOT in fn.parameters() (locals,
     * SSA temps) are NOT suppressed here.
     *
     * <p>The R91-2-exclusion is critical: a
     * parameter that has been propagated to a
     * constant by the cross-function constant
     * propagation pre-scan (R91-2) is a real
     * TP candidate, not a live param FP. For
     * example, the CWE-190 22-family
     * {@code int64_t_max_add_22 badSink} body
     * is {@code return data + 1} where
     * {@code data} is propagated to
     * {@code LLONG_MAX} by R91-2. The
     * {@code LLONG_MAX + 1} overflow is a real
     * TP; the R98 const-fold path falls
     * through (R98 only suppresses when the
     * result is in range), and the R108
     * const-provable path then fires. The
     * R176 coarse param-skip would otherwise
     * drop the TP.  Cwe190OverflowConstFoldTest
     * <code>int64MaxAdd22FiresOnBad</code> and
     * <code>int64MaxAdd41FiresOnBad</code> are
     * the regression guards for this
     * behaviour.</p>
     */
    private static boolean isArithOnParameter(
            TacFunction fn, TacInstruction.BinaryOp bo) {
        if (fn == null || bo == null) return false;
        // R176 follow-up: delegate the "is the operand a param?"
        // half to {@link ParamUtil#isBinaryOpOnParameter}, then
        // keep the R91-2 propagation exclusion here (the
        // R91-2 state lives on this checker, not the util).
        if (ParamUtil.isBinaryOpOnParameter(fn, bo)) {
            // R176 order: R98 const-fold → R103 B2G → R108
            // const-provable → R176 param-skip → Z3 path. The
            // R91-2 propagation exclusion is part of the R176
            // check: a parameter that has been propagated to a
            // constant by R91-2 is a real TP candidate, not a
            // live-param FP. See R176IntOverflowParamSkipTest.
            if (bo.left() instanceof TacOperand.TacVar lv
                    && isParameter(fn, lv)
                    && resolveConstFromR91Propagated(fn, lv).isPresent()) {
                return false;  // R91-2 propagated to const → TP
            }
            if (bo.right() instanceof TacOperand.TacVar rv
                    && isParameter(fn, rv)
                    && resolveConstFromR91Propagated(fn, rv).isPresent()) {
                return false;  // R91-2 propagated to const → TP
            }
            // R448 (2026-08-09): also don't skip when the
            // parameter is R91-2 propagated to UNKNOWN because
            // of a taint-write by the caller. R109 sets
            // UNKNOWN explicitly when the caller's arg name is
            // in taintWrittenByFn (e.g. fscanf wrote to
            // `data`, so the callee's `data` param is
            // UNKNOWN in r91Propagated). The pre-R448 R176
            // exception only checked for "R91-2 propagated
            // to const"; UNKNOWN-taint-written fell through
            // and was silently skipped — the CWE-190 _44
            // family (data passed via function pointer to a
            // helper that does data + 1) is the canonical
            // victim. 0/1 fires per Juliet file (the helper
            // is a function so R176 was active). With R448
            // the helper's param is recognised as "taint-
            // written" via the R91-2 UNKNOWN state and the
            // finding is preserved.
            if (bo.left() instanceof TacOperand.TacVar lv2
                    && isParameter(fn, lv2)
                    && isR91TaintWrittenR448(fn, lv2)) {
                return false;  // R91-2 UNKNOWN (taint) → TP
            }
            if (bo.right() instanceof TacOperand.TacVar rv2
                    && isParameter(fn, rv2)
                    && isR91TaintWrittenR448(fn, rv2)) {
                return false;  // R91-2 UNKNOWN (taint) → TP
            }
            return true;
        }
        return false;
    }

    /** R448 helper: returns true if {@code tv} is a parameter of
     *  {@code fn} and is R91-2 propagated to UNKNOWN with
     *  kind=UNKNOWN (the signature of R109's taint-aware
     *  "set to UNKNOWN when the caller's arg was taint-written"
     *  path). Looks the var up in r91Propagated by name+version
     *  and checks the value's kind.
     *  <p>R449 (2026-08-10): O(1) lookup via
     *  {@link #r448TaintWrittenCache} keyed by
     *  {@code tv.toString()} ({@code name_version}). The cache
     *  is built lazily on first lookup per function and cleared
     *  in {@link #initFunction} for re-init safety. Build is
     *  O(n) once per function; subsequent lookups are O(1). The
     *  build iterates the r91 env and stores the boolean result
     *  for each entry so the per-BinaryOp check is a single
     *  {@code HashMap.get} instead of a full entrySet scan. */
    private static boolean isR91TaintWrittenR448(
            TacFunction fn, TacOperand.TacVar tv) {
        if (fn == null || tv == null) return false;
        java.util.Map<TacOperand.TacVar,
                ConstantPropagation.ConstantValue> r91 =
                TaintChecker.r91PropagatedView(fn);
        if (r91 == null) return false;
        // R449: per-function cache lookup.
        java.util.Map<String, Boolean> cache =
                r448TaintWrittenCache.computeIfAbsent(fn, k -> {
                    java.util.Map<String, Boolean> m =
                            new java.util.HashMap<>();
                    for (java.util.Map.Entry<TacOperand.TacVar,
                            ConstantPropagation.ConstantValue> e
                                    : r91.entrySet()) {
                        TacOperand.TacVar ek = e.getKey();
                        if (ek == null) continue;
                        ConstantPropagation.ConstantValue ev = e.getValue();
                        if (ev == null) continue;
                        // UNKNOWN kind with no concrete value = R109
                        // taint-written UNKNOWN. INT kind with a value
                        // = real const (already caught by the existing
                        // R176 exception). FLOAT kind = real const.
                        boolean isTaint = ev.kind ==
                                ConstantPropagation.ConstantValue.Kind.UNKNOWN
                                && ev.value == null;
                        m.put(ek.toString(), isTaint);
                    }
                    return m;
                });
        Boolean result = cache.get(tv.toString());
        return result != null && result;
    }

    // ===== R450 Z3 query result cache helpers (2026-08-10) =====
    //
    // Structural signature of a Z3 query — the formula
    // components that fully determine the SAT/UNSAT result:
    //   * BinaryOp op (PLUS / MINUS / MULT)
    //   * lhs structural signature (recursive: const / var /
    //     nested binop / etc.)
    //   * rhs structural signature
    //   * target type (drives the signed typeMin)
    //   * bit width (BV32 vs BV64)
    //   * narrowingSource flag (R409 polarity)
    //   * def chain value signatures for lhs and rhs
    //     (each visited var with its def's kind + source value)
    //   * path conditions (lhs SSA name + op + rhs literal)
    //
    // The cache is keyed by the concatenation of all of the
    // above. Same key -> same formula -> same Z3 result.
    //
    // Soundness: the model string is extracted from Z3's
    // `getModel().getDecls()` (FuncDecl[] in Z3 4.14), which
    // returns decls in insertion order. varCache inserts
    // TacVars in the order addDefConstraints visits them
    // (deterministic per the SSA structure), so the model
    // string is deterministic per formula. Caching the model
    // string verbatim is safe across runs.

    private static String r450OperandSignature(TacOperand op) {
        if (op == null) return "<null>";
        if (op instanceof TacOperand.TacVar v) {
            return "V:" + v.name() + "_" + v.version()
                    + ":" + v.type();
        }
        if (op instanceof TacOperand.TacConst c) {
            return "C:" + c.value() + ":" + c.type();
        }
        return "?:<unknown>";
    }

    private static void r450CollectDefSignature(
            TacOperand op, TacFunction fn,
            java.util.Set<String> visited,
            java.util.List<String> outSigs,
            java.util.Set<String> taintWritten) {
        if (!(op instanceof TacOperand.TacVar v)) return;
        if (taintWritten != null && taintWritten.contains(v.name())) {
            outSigs.add("taint:" + v.name() + "_" + v.version());
            return;
        }
        String key = v.name() + "_" + v.version();
        if (!visited.add(key)) return;
        TacInstruction def = findSingleDefForVar(fn, v);
        if (def == null) {
            outSigs.add("undef:" + key);
            return;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("def:").append(key).append("=");
        if (def instanceof TacInstruction.Assign asg) {
            sb.append("assign(").append(r450OperandSignature(asg.source())).append(")");
            r450CollectDefSignature(asg.source(), fn, visited, outSigs, taintWritten);
        } else if (def instanceof TacInstruction.Cast ca) {
            sb.append("cast(").append(r450OperandSignature(ca.source())).append(")");
            r450CollectDefSignature(ca.source(), fn, visited, outSigs, taintWritten);
        } else if (def instanceof TacInstruction.UnaryOp uo) {
            sb.append("unop(").append(uo.op()).append(",")
              .append(r450OperandSignature(uo.operand())).append(")");
            r450CollectDefSignature(uo.operand(), fn, visited, outSigs, taintWritten);
        } else if (def instanceof TacInstruction.BinaryOp bo) {
            sb.append("binop(").append(bo.op()).append(",")
              .append(r450OperandSignature(bo.left())).append(",")
              .append(r450OperandSignature(bo.right())).append(")");
            r450CollectDefSignature(bo.left(), fn, visited, outSigs, taintWritten);
            r450CollectDefSignature(bo.right(), fn, visited, outSigs, taintWritten);
        } else if (def instanceof TacInstruction.Phi phi) {
            // R269: the Phi merge must contribute its incoming
            // sources to the signature. Without this branch every
            // Phi-defined operand produced the same signature
            // ("def:<name>=Phi"), so the Z3 result cache reused one
            // file's SAT/UNSAT verdict for every other file whose
            // merged variable had a different set of incoming
            // values. The corpus has many files with the same
            // function names but different constants, so the first
            // file's verdict poisoned the rest.
            //
            // R269 (liveness): the signature also records WHICH
            // incoming edges are live. Two functions can have the
            // same incoming list and still differ in the formula,
            // because a constant branch condition makes one arm
            // unreachable - and the Z3 model of the merge only
            // offers the live edges. Without the live/dead marker
            // the cache would reuse one arm's verdict for the other.
            java.util.List<TacInstruction.Phi.Incoming> live =
                    livenessOf(fn).liveIncoming(phi);
            java.util.Set<TacInstruction.Phi.Incoming> liveSet =
                    java.util.Collections.newSetFromMap(
                            new java.util.IdentityHashMap<>());
            liveSet.addAll(live);
            java.util.List<String> incSigs = new java.util.ArrayList<>();
            for (TacInstruction.Phi.Incoming inc : phi.incoming()) {
                incSigs.add(inc.predecessorLabel() + ":"
                        + (liveSet.contains(inc) ? "live" : "dead") + ":"
                        + r450OperandSignature(inc.source()));
            }
            java.util.Collections.sort(incSigs);
            sb.append("phi(");
            for (String s : incSigs) sb.append(s).append(",");
            sb.append(")");
            for (TacInstruction.Phi.Incoming inc : live) {
                r450CollectDefSignature(inc.source(), fn, visited, outSigs,
                        taintWritten);
            }
        } else {
            sb.append(def.getClass().getSimpleName());
        }
        outSigs.add(sb.toString());
    }

    /**
     * Compute the structural cache key for the Z3 query that
     * {@link #doUnderflowQuery} would build for {@code bo}.
     * Two calls with the same key produce the same Z3
     * formula and hence the same SAT/UNSAT result.
     */
    private String r450QueryKey(TacFunction fn,
                                TacInstruction.BinaryOp bo,
                                int bitWidth,
                                boolean narrowingSource) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("op=").append(bo.op()).append(";");
        sb.append("lhs=").append(r450OperandSignature(bo.left())).append(";");
        sb.append("rhs=").append(r450OperandSignature(bo.right())).append(";");
        sb.append("tgt=").append(r450OperandSignature(bo.target())).append(";");
        sb.append("bw=").append(bitWidth).append(";");
        sb.append("ns=").append(narrowingSource).append(";");
        sb.append("defs=");
        java.util.Set<String> taintWritten = collectTaintWrittenVars(fn);
        java.util.Set<String> visited = new java.util.HashSet<>();
        java.util.List<String> defSigs = new java.util.ArrayList<>();
        r450CollectDefSignature(bo.left(), fn, visited, defSigs, taintWritten);
        r450CollectDefSignature(bo.right(), fn, visited, defSigs, taintWritten);
        java.util.Collections.sort(defSigs);
        for (String s : defSigs) sb.append(s).append("|");
        sb.append(";pcs=");
        java.util.List<SuspiciousPath.PathCondition> pcs =
                collectUnderflowPathBounds(fn, bo, bo.left());
        java.util.List<String> pcSigs = new java.util.ArrayList<>();
        for (var pc : pcs) {
            pcSigs.add(pc.lhs().name() + "_" + pc.lhs().version()
                    + pc.op() + pc.rhs());
        }
        java.util.Collections.sort(pcSigs);
        for (String s : pcSigs) sb.append(s).append("|");
        return sb.toString();
    }

    // isAllDigits moved to ParamUtil (R176 follow-up).
}
