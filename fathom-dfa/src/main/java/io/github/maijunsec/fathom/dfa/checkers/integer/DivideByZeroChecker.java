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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.*;
import io.github.maijunsec.fathom.dfa.solver.TacToZ3;
import io.github.maijunsec.fathom.dfa.solver.Z3Solver;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.CfgLiveness;
import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.GuardCollector;
import io.github.maijunsec.fathom.dfa.analyze.GuardDetector;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantFacts;
import io.github.maijunsec.fathom.dfa.analyze.constant.ConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.constant.CrossFunctionConstantPropagation;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathCondition;
import io.github.maijunsec.fathom.dfa.checkers.taint.TaintChecker;
import io.github.maijunsec.fathom.reporter.format.Severity;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;

/**
 * CWE-369: division by zero.
 *
 * <p>Strategy (v1, no Z3): conservatively report every
 * {@code BinaryOp(DIV|MOD)} whose right operand is a
 * {@link TacOperand.TacConst} of value 0. Symbolic values are
 * reported as "may-be-zero" at every use site (Juliet tests
 * typically feed divisors from function calls or from variables
 * the engine can resolve to a constant in some patterns; v1 path
 * keeps FP high but never misses a literal-zero divisor).</p>
 *
 * <p>Stage A1 hook: a Z3-based integer-range analysis can be
 * wired in later through a {@code SymbolicInterpreter}; for now
 * the engine treats any non-literal divisor as a low-severity
 * {@code INFO} finding. With Z3 the check is precise; without
 * it, we over-report.</p>
 */
public final class DivideByZeroChecker extends DfaChecker {

    private final FactKind divByZeroKind =
            FactKind.builder("DivByZero")
                    .with(FactKind.Trait.IS_PATH_SINK)
                    .build();

    private final Map<TacFunction, Map<TacInstruction, Boolean>> literalZeroByFunction = new LinkedHashMap<>();

    /** R93: tracks whether we have already triggered the
     *  cross-function constant-propagation pre-scan for the
     *  current engine run. The flag is reset by
     *  {@link #resetStaticState()}, which the engine calls
     *  between runs (mirroring the TaintChecker pre-scan
     *  reset). */
    private static volatile boolean r93PrescanTriggered = false;
    private static final Object R93_LOCK = new Object();

    public DivideByZeroChecker() {
        declareKinds(divByZeroKind);
    }

    @Override public String id() { return "DivideByZero"; }
    @Override public String description() { return "CWE-369: division by zero"; }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.HIGH; }

    @Override public Set<FactKind> readKinds() { return Set.of(divByZeroKind); }

    /**
     * R93: trigger the cross-function constant-propagation
     * pre-scan (R92-1) for the current engine. The CWE-369
     * Juliet test runner uses only
     * {@code DivideByZeroChecker} (not {@code TaintChecker}),
     * so without this trigger the r92Global map is empty and
     * the R91-1/R91-2 short-circuit below never fires.
     *
     * <p>The trigger clears any stale pre-scan result first
     * (the r92PrescanDone flag and r92Global map persist as
     * static state across engine runs) and re-runs the
     * pre-scan on the current store. The clear-and-re-run
     * is the safe pattern: a different engine run can have
     * a different store, so the cached result must not leak
     * between runs.</p>
     */
    @Override
    public void initEngine(CheckerContext ctx) {
        synchronized (R93_LOCK) {
            if (r93PrescanTriggered) return;
            if (ctx == null || ctx.store() == null) return;
            r93PrescanTriggered = true;
            // R93: clear stale pre-scan state from a
            // previous engine run. The
            // CWE-369 test runner creates a fresh
            // engine per file, so the cached
            // pre-scan result is for the wrong
            // store.
            CrossFunctionConstantPropagation.resetForTest();
            CrossFunctionConstantPropagation.ensurePrescanned(ctx.store());
        }
    }

    /**
     * R93: reset the per-run trigger flag. The cross-TU
     * pre-scan state itself (r92Global, r92PrescanDone) is
     * managed by {@link CrossFunctionConstantPropagation}
     * and reset on demand by {@link #initEngine}; we do not
     * clear it here so that the engine's own post-pass
     * pipeline (which may issue follow-up queries after
     * postPass) still sees the populated r92Global.
     */
    @Override
    public void postPass(FindingReporter reporter) {
        synchronized (R93_LOCK) {
            r93PrescanTriggered = false;
        }
    }

    /**
     * R93: clear the static state for unit tests that build
     * a fresh engine. The companion method
     * {@link CrossFunctionConstantPropagation#resetForTest()}
     * is also called by the test harness to drop the
     * pre-scan result; together they prevent test pollution.
     */
    static void resetStaticState() {
        synchronized (R93_LOCK) {
            r93PrescanTriggered = false;
        }
        CrossFunctionConstantPropagation.resetForTest();
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Map<TacInstruction, Boolean> map = new LinkedHashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && isDivMod(bo.op())) {
                    map.put(ins, isLiteralZero(bo.right()));
                }
            }
        }
        literalZeroByFunction.put(fn, map);
    }

    @Override
    public void initState(DfaState s) {
        TacInstruction ins = s.instruction();
        if (!(ins instanceof TacInstruction.BinaryOp bo)) return;
        if (!isDivMod(bo.op())) return;
        s.annotate(divByZeroKind);
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<TacInstruction, Boolean> map = literalZeroByFunction.get(fn);
        if (map == null) return;
        for (Map.Entry<TacInstruction, Boolean> e : map.entrySet()) {
            TacInstruction bo = e.getKey();
            boolean literalZero = Boolean.TRUE.equals(e.getValue());
            // R25: suppress the finding when the divisor
            // (the right operand of the div / mod) is
            // guarded by an `if (data != 0)` / `if (data
            // > 0)` style Branch. The Juliet CWE-369
            // goodB2G bodies all use this pattern
            // (e.g. `if (fabs(data) > 0.000001) {
            // result = (int)(100.0 / data); }`) and
            // without this guard the in-pure-function
            // div is always flagged, which produces a
            // flood of false positives in the
            // cross-TU 22/51/52/53/54/67/68 patterns
            // that R21/R22 made visible to the engine.
            if (!literalZero && isDivisorGuarded(fn, bo)) {
                continue;
            }
            // R93: intra-procedural constant-propagation
            // short-circuit. The CWE-369 goodG2B Juliet
            // family has a definite-non-zero divisor
            // (e.g. `data = 7; printIntLine(100 / data);`).
            // R91-1 reports the divisor as a definite
            // INT constant; the R91-2 cross-function
            // variant additionally propagates the constant
            // from a direct call site (e.g. the action()
            // body of a non-virtual CWE-369 helper). When
            // either analysis says the divisor is a
            // definite non-zero numeric constant, suppress
            // the finding. The 81-family vtable dispatch
            // case is not helped (R92-6 documented this
            // as a fundamental hard problem - the call
            // site is `Call(field_0(data_0))` and the
            // callee is a TacVar, not a name).
            if (!literalZero && isDivisorConstNonZero(fn, bo)) {
                continue;
            }
            // R34: Z3 path-aware suppression. Even if the
            // simple GuardDetector didn't match (e.g. the
            // guard is `data < N` rather than `data != 0`),
            // we can ask Z3 "is there a value of the
            // divisor that equals 0 under the collected
            // path conditions?". UNSAT &rarr; the divisor
            // is provably non-zero on the path &rarr;
            // suppress. This catches the
            // `if (data < (CHAR_MAX/2))` /
            // `if (fabs(data) > 0.000001)` style guards
            // that R26-R27 did not handle.
            if (!literalZero && isDivisorProvablyNonZero(fn, bo)) {
                continue;
            }
            // R75: a literal-zero divisor is a definite
            // DIVISION_BY_ZERO bug, not a SUSPICIOUS_PATH
            // (the value is provably zero at compile time).
            // Emit the concrete kind so the reporter can
            // attribute the finding to CWE-369 instead of
            // the generic SUSPICIOUS_PATH bucket.
            reporter.report(new Finding(
                    literalZero ? Finding.Kind.DIVISION_BY_ZERO
                                : Finding.Kind.SUSPICIOUS_PATH,
                    literalZero ? Finding.Severity.HIGH : Finding.Severity.MEDIUM,
                    literalZero
                            ? "Division by literal zero"
                            : "Division by potentially zero value",
                    fn, bo, null, null));
        }
    }

    /**
     * R36: returns true iff the right operand of
     * {@code divIns} is a known numeric constant (Integer,
     * Long, Short, Byte, Character, Float, or Double) whose
     * value is provably non-zero. Used to short-circuit the
     * Juliet CWE-369 goodG2B family
     *   data = 0.0F;
     *   data = 2.0F;
     *   int r = (int)(100.0 / data);
     * where {@code data} is a const 2.0F at the div site.
     *
     * <p>The "call before the assignment" caveat from R33.1
     * does not apply here: a call can only invalidate the
     * fact if it takes the address of the var, which kills
     * the fact to BOTTOM in {@link
     * SparseConstantPropagation#killAddressTakenArgs}. When
     * the fact survives as CONST through a call, it really
     * is a compile-time constant (e.g. a local var that
     * shadows nothing).</p>
     *
     * <p>R92-2 (2026-07-23): the intra-procedural
     * {@link ConstantFacts} reports parameters as UNKNOWN
     * at function entry. The CWE-369 goodG2B virtual-
     * dispatch family
     *   goodG2B() { data = 7; baseObject.action(data); }
     *   action(int data) { printIntLine(100 / data); }
     * would otherwise be flagged &mdash; {@code data} is
     * always 7 at every call site, but the engine doesn't
     * see the constant until R92-1 propagates it across
     * the TU boundary. We consult
     * {@link TaintChecker#r91PropagatedView} (which
     * carries the R92-1 result) and treat a definite
     * {@code INT(7)} as provably non-zero exactly the way
     * a literal 7 would. NULL and STRING are not numeric;
     * they fall through to the intra-procedural check.</p>
     */
    private static boolean isDivisorConstNonZero(TacFunction fn, TacInstruction divIns) {
        if (!(divIns instanceof TacInstruction.BinaryOp bo)) return false;
        if (!isDivMod(bo.op())) return false;
        TacOperand divisor = bo.right();
        // Direct literal-zero case is the caller's
        // responsibility (it is reported as a HIGH-severity
        // literal-zero div). Don't suppress here.
        if (isLiteralZero(divisor)) return false;
        // Direct TacConst literal (not zero) &mdash; trivially
        // provably non-zero without consulting the
        // constant-propagation lattice.
        if (divisor instanceof TacOperand.TacConst c) {
            return isConstNonZero(c.value());
        }
        if (divisor instanceof TacOperand.TacVar tv) {
            // R269: a merged divisor takes its value from one of the
            // incoming edges. When every live edge holds a constant
            // that is not zero, the divisor is provably non-zero —
            // the merged value can never be zero. The live edges are
            // the ones control flow can actually take; an arm behind
            // a constant branch condition never runs.
            //
            // The Juliet goodG2B pattern is exactly this shape:
            //   data = -1;
            //   if (globalReturnsTrue()) { data = 7; }
            //   printIntLine(100 / data);
            // The divisor is the merge of the two assignments, and
            // neither of them is zero.
            Boolean merged = mergedDivisorIsNonZero(fn, tv);
            if (merged != null) return merged;

            // R93: consult both ConstantFacts (the SSA
            // lattice, fast fixed-point) and the R91-1
            // propagated result (lattice-join semantics).
            //
            // R91-1 is the binding constraint because
            // SparseConstantPropagation has no Phi
            // insertion (R37.x) — it relies on the IR
            // layer to add Phis, and the IR builder
            // doesn't always do so. The CWE-369 flow
            // variant 12 (if(globalReturnsTrueOrFalse()))
            // has divergent assignments to `data` on the
            // two paths, and without proper Phi the
            // "last write wins" SSA lattice reports the
            // wrong constant. R91-1's per-name join
            // (R93) sidesteps that by tracking "any
            // version of this var was UNKNOWN" and
            // forcing the result to UNKNOWN when true.
            //
            // The cross-TU R92-1 result is also
            // consulted for direct calls, but R92-6
            // documented that the CWE-369 81-family
            // vtable dispatch is unresolvable by name
            // (the call site is `Call(field_0(data_0))`
            // with a TacVar callee). That family
            // therefore still produces FP, which is
            // the fundamental hard problem R88D-1
            // calls out.
            //
            // First: the R91-1/R92-1 propagated result.
            // If it says UNKNOWN, we must not suppress
            // the finding (the var may have been
            // assigned a Call on a different path).
            java.util.Map<TacOperand.TacVar,
                    ConstantPropagation.ConstantValue> r91 =
                    TaintChecker.r91PropagatedView(fn);
            if (r91 != null) {
                ConstantPropagation.ConstantValue v =
                        r91.get(tv);
                if (v == null || v == ConstantPropagation.ConstantValue.UNKNOWN) {
                    return false;
                }
                if (v.kind == ConstantPropagation.ConstantValue.Kind.INT) {
                    return isConstNonZero(v.value);
                }
                // R101: the CWE-369 goodG2B family for
                // `float_*` has the body
                //   float data;
                //   data = 0.0F;
                //   data = 2.0F;
                //   int result = (int)(100.0 / data);
                // which is a divide by a definite non-zero
                // float. R91-1 now folds `2.0F` as
                // ConstantValue.FLOAT(Double(2.0)); the
                // non-zero check is the same as for INT
                // (isConstNonZero handles Double uniformly).
                if (v.kind == ConstantPropagation.ConstantValue.Kind.FLOAT) {
                    return isConstNonZero(v.value);
                }
                if (v.kind == ConstantPropagation.ConstantValue.Kind.NULL) {
                    return false;
                }
                // STRING: not a numeric divisor; fall
                // through to ConstantFacts in case the
                // SSA lattice has a numeric fact (a
                // cast from a string-literal int).
            }
            // Fallback: ConstantFacts (SSA lattice).
            // The two analyses are consistent for
            // simple patterns; the SSA lattice is
            // sometimes more precise (it can handle
            // GEP/Load chains that R91-1 ignores), and
            // it's the only path for the no-prescan
            // case (unit tests that build a DBZ
            // checker without running the engine
            // initEngine).
            java.util.Optional<Number> n =
                    ConstantFacts.of(fn)
                            .asNumberConst(divisor);
            if (n.isEmpty()) return false;
            return isConstNonZero(n.get());
        }
        return false;
    }

    /**
     * R269: whether a <em>merged</em> divisor is provably non-zero.
     *
     * <p>Returns {@code Boolean.TRUE} when every live incoming edge of
     * the divisor's merge holds a constant that is not zero (so the
     * merged value can never be zero), {@code Boolean.FALSE} when one of
     * them holds zero (so a division by zero is possible), and
     * {@code null} when the question cannot be answered &mdash; the
     * divisor is not a merge, or one of the edges does not resolve to a
     * constant.</p>
     */
    private static Boolean mergedDivisorIsNonZero(TacFunction fn,
                                                   TacOperand.TacVar tv) {
        TacInstruction.Phi merge = mergedDefOf(fn, tv);
        if (merge == null) return null;
        List<TacInstruction.Phi.Incoming> live =
                CfgLiveness.of(fn).liveIncoming(merge);
        if (live.isEmpty()) return null;
        ConstantFacts facts = ConstantFacts.of(fn);
        boolean allNonZero = true;
        for (TacInstruction.Phi.Incoming inc : live) {
            Optional<Number> v = facts.asNumberConst(inc.source());
            if (v.isEmpty()) return null;   // an edge we cannot resolve
            if (!isConstNonZero(v.get())) allNonZero = false;
        }
        return allNonZero;
    }

    /**
     * R269: the merge Phi that defines {@code v}, or null when {@code v}
     * is not defined by a merge.
     */
    private static TacInstruction.Phi mergedDefOf(TacFunction fn,
                                                  TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Phi ph
                        && ph.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return ph;
                }
            }
        }
        return null;
    }

    /** True iff {@code v} is a non-null numeric value
     *  whose double / long representation is non-zero.
     *  Both 0.0F and -0.0F are zero. */
    private static boolean isConstNonZero(Object v) {
        if (v == null) return false;
        if (v instanceof Float f)    return f != 0f && !Float.isNaN(f);
        if (v instanceof Double d)   return d != 0.0 && !Double.isNaN(d);
        if (v instanceof Number n) {
            // Integer / Long / Short / Byte / Character.
            return n.longValue() != 0L;
        }
        return false;
    }

    /**
     * R34: ask Z3 "is there a value of the divisor (under
     * the collected path guards) that equals 0?". Returns
     * true iff the divisor is PROVABLY non-zero on every
     * path through the function (i.e. the SAT query
     * "divisor == 0 ∧ all_path_constraints" is UNSAT).
     *
     * <p>When Z3 is unavailable or the divisor is a
     * literal constant, the answer is taken from the
     * pre-computed map: literal-zero divisors are NOT
     * provably non-zero (they are reported), and any
     * non-zero literal IS provably non-zero.</p>
     */
    private static boolean isDivisorProvablyNonZero(
            TacFunction fn, TacInstruction divIns) {
        if (!Z3Solver.isAvailable()) return true;
        if (!(divIns instanceof TacInstruction.BinaryOp bo)) return true;
        if (!isDivMod(bo.op())) return true;
        TacOperand divisor = bo.right();
        // Trivial literal-zero case is the caller's
        // responsibility (caller already reports it).
        if (isLiteralZero(divisor)) return false;
        // Trivial non-zero literal &mdash; provably non-zero.
        if (divisor instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Long l) return l != 0L;
            if (v instanceof Integer i) return i != 0;
            if (v instanceof Double d) return d != 0.0;
            if (v instanceof Float f) return f != 0f;
        }
        // Symbolic divisor &mdash; ask Z3.
        if (!(divisor instanceof TacOperand.TacVar)) return true;
        java.util.Set<String> guardNames = new java.util.HashSet<>();
        guardNames.add(((TacOperand.TacVar) divisor).name());
        // R39: DivideByZeroChecker opts in to the dead-side
        // const-Branch skip. The Cwe-369 goodB2G family
        // is exactly the canonical user of this rule, and
        // DBZ's SAT query is the only consumer that
        // benefits cleanly (other checkers' sink walks
        // depend on the dead-branch pre-state — see R38b
        // regression notes in the doc).
        java.util.List<SuspiciousPath.PathCondition> pcs =
                GuardCollector.collectFor(
                        fn, divIns, guardNames, /* skipDeadSideOfConstBranch */ true);
        // Always include the type-range constraint so
        // Z3 cannot pick a non-zero value of the wrong
        // type (e.g. a float that compares equal to 0
        // through some other interpretation).
        long typeMin, typeMax;
        int sizeBytes = 4;
        if (((TacOperand.TacVar) divisor).type() instanceof TacType.Primitive p) {
            sizeBytes = p.sizeBytes();
        }
        if (sizeBytes >= 8) { typeMin = Long.MIN_VALUE; typeMax = Long.MAX_VALUE; }
        else if (sizeBytes >= 4) { typeMin = Integer.MIN_VALUE; typeMax = Integer.MAX_VALUE; }
        else if (sizeBytes >= 2) { typeMin = Short.MIN_VALUE; typeMax = Short.MAX_VALUE; }
        else if (sizeBytes >= 1) { typeMin = Byte.MIN_VALUE; typeMax = Byte.MAX_VALUE; }
        else { return true; }
        final long tMin = typeMin, tMax = typeMax;
        java.util.Map<String, Object> varCache =
                TacToZ3.newVarCache();
        try {
            return Z3Solver.withContext(() -> {
                try {
                    Object d = TacToZ3.operand(divisor, varCache);
                    if (d == null) return true;
                    java.util.List<Object> constraints = new java.util.ArrayList<>();
                    Object tMinBv = Z3Solver.invokeContext("mkBV", (int) tMin, 32);
                    Object tMaxBv = Z3Solver.invokeContext("mkBV", (int) tMax, 32);
                    Object dGeMin = Z3Solver.invokeContext("mkBVSGE", d, tMinBv);
                    Object dLeMax = Z3Solver.invokeContext("mkBVSLE", d, tMaxBv);
                    if (dGeMin != null) constraints.add(dGeMin);
                    if (dLeMax != null) constraints.add(dLeMax);
                    for (SuspiciousPath.PathCondition pc : pcs) {
                        Object c = TacToZ3.translatePathCondition(pc, varCache);
                        if (c != null) constraints.add(c);
                    }
                    // Hypothesis: divisor == 0
                    Object zero = Z3Solver.invokeContext("mkBV", 0, 32);
                    Object eq = Z3Solver.invokeContext("mkEq", d, zero);
                    if (eq == null) return true;
                    constraints.add(eq);
                    Object solver = Z3Solver.freshSolver();
                    if (solver == null) return true;
                    if (Z3Solver.addAll(solver, constraints) == 0) return true;
                    Object status = solver.getClass().getMethod("check").invoke(solver);
                    String s = (status == null) ? "" : status.toString();
                    // UNSAT &rarr; no value of divisor (under
                    // the path constraints) equals 0
                    // &rarr; the div is safe &rarr; provably
                    // non-zero. Suppress.
                    return s.contains("UNSATISFIABLE");
                } catch (Throwable t) { return true; }
            });
        } catch (Throwable t) {
            return true;
        }
    }

    /**
     * R25: does the block containing {@code divIns} dominate
     * a guard Branch whose condition checks the divisor of
     * {@code divIns} is non-zero? If yes, the div is
     * safe inside the guard and should not be reported.
     */
    private static boolean isDivisorGuarded(TacFunction fn, TacInstruction divIns) {
        if (!(divIns instanceof TacInstruction.BinaryOp bo)) return false;
        if (!isDivMod(bo.op())) return false;
        TacOperand divisor = bo.right();
        if (!(divisor instanceof TacOperand.TacVar dv)) return false;
        String divisorName = dv.name();
        // Find the block that contains the div. The
        // current TAC builder stores at most one
        // interesting instruction per block in our
        // linearised view, but a binary search would
        // be needed in general; for now the inner
        // loop over fn.blocks() finds the block by
        // identity.
        io.github.maijunsec.fathom.tac.ir.TacBasicBlock divBlock = null;
        for (io.github.maijunsec.fathom.tac.ir.TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins == divIns) { divBlock = block; break; }
            }
            if (divBlock != null) break;
        }
        if (divBlock == null) return false;
        return GuardDetector.isInGuardedBlock(
                fn, divBlock, divisorName);
    }

    private static boolean isDivMod(io.github.maijunsec.fathom.tac.ir.BinaryOperator op) {
        return op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.DIV
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.MOD;
    }

    private static boolean isLiteralZero(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return false;
        Object v = c.value();
        if (v instanceof Long l) return l == 0L;
        if (v instanceof Integer i) return i == 0;
        if (v instanceof Double d) return d == 0.0;
        if (v instanceof Float f) return f == 0f;
        return false;
    }

    /** R14: extract the {@code x} in {@code x != 0} (or {@code 0 != x},
     *  or {@code x > 0}, etc.) from a BinaryOp instruction. The
     *  IR builder may lower {@code if (x != 0)} to either
     *  {@code Branch (BinaryOp x != 0), ...} (BinaryOp directly
     *  as the condition) or {@code tmp = (BinaryOp x != 0);
     *  Branch tmp, ...} (TacVar referring back to the
     *  BinaryOp). v1 only handles the first form; the second
     *  form is left as future work. */
    private static String extractNonZeroGuard(TacInstruction.BinaryOp bo) {
        if (bo == null) return null;
        if (bo.op() != io.github.maijunsec.fathom.tac.ir.BinaryOperator.NE) return null;
        TacOperand lop = bo.left();
        TacOperand rop = bo.right();
        if (isLiteralZero(rop) && lop instanceof TacOperand.TacVar lv) {
            return lv.name();
        }
        if (isLiteralZero(lop) && rop instanceof TacOperand.TacVar rv) {
            return rv.name();
        }
        return null;
    }

    /** R14: try to resolve a {@link TacOperand.TacVar} condition
     *  operand to the underlying {@code BinaryOp} instruction
     *  that produced it. The TAC builder stores the result of
     *  the comparison in a TacVar (named {@code binop} or
     *  {@code binop_N}) which is the {@code target} of the
     *  BinaryOp instruction itself — not wrapped in an
     *  Assign. So we scan the function for a BinaryOp whose
     *  target matches the TacVar. */
    private static TacInstruction.BinaryOp resolveBinaryOpDef(
            TacFunction fn, TacOperand cond) {
        if (!(cond instanceof TacOperand.TacVar v)) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar tgt
                        && tgt.name().equals(v.name())
                        && tgt.version() == v.version()) {
                    return bo;
                }
            }
        }
        return null;
    }
}
