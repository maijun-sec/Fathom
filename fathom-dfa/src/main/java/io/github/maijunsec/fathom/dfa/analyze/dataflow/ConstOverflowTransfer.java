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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.solver.TacToZ3;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;

/**
 * R460-5 + R460-8 (2026-08-12): const-propagation transfer
 * function with Z3 overflow detection.
 *
 * <p>Extends {@link ConstTransfer} with a hook that
 * uses Z3 to verify whether a const-folded BinaryOp
 * would overflow (for CWE-190) or underflow (for
 * CWE-191). When an overflow is detected, the
 * produced var's fact is marked as
 * {@link ConstValue#CONFLICT} (semantically:
 * "this const value is unsafe — overflow").</p>
 *
 * <h3>R460-8 update: symbolic Z3 check</h3>
 *
 * <p>For the all-const case, no Z3 is needed — the
 * engine can check overflow by hand. For the
 * <em>symbolic</em> case (one operand is a const
 * literal, the other is a non-const var), R460-8
 * uses Z3 to check if the operation can overflow
 * for any value of the symbolic operand. The Z3
 * check is wired in {@link #checkSymbolicOverflowZ3}.</p>
 */
public class ConstOverflowTransfer extends ConstTransfer {

    /** Detected overflow facts: var → (binary-op-instruction, kind).
     *  Kind is "overflow" (CWE-190) or "underflow" (CWE-191). */
    public static class OverflowFact {
        public final TacInstruction.BinaryOp instruction;
        public final String kind;
        public OverflowFact(TacInstruction.BinaryOp ins, String kind) {
            this.instruction = ins;
            this.kind = kind;
        }
    }

    private final Set<OverflowFact> overflowFacts = new HashSet<>();
    /** Track BinaryOp instructions already checked
     *  to avoid double-counting during fixpoint
     *  iteration (the engine re-processes the
     *  same instruction multiple times until
     *  facts stabilize). */
    private final Set<TacInstruction.BinaryOp> seenBinaryOps =
            new HashSet<>();
    private TacProgram currentProgram;
    private TacFunction currentFunction;
    private long typeMin = Integer.MIN_VALUE;
    private long typeMax = Integer.MAX_VALUE;
    private int typeSizeBytes = 4;
    /** R460-13c (2026-08-12): path conditions at
     * the current program point. When a guard
     * already constrains the result var to a
     * safe range, suppress the finding. */
    private PathCondition pathCondition = new PathCondition();

    public ConstOverflowTransfer() {
        super();
    }

    public void setCurrentProgram(TacProgram prog) {
        this.currentProgram = prog;
    }

    /** R460-13d (2026-08-12): set the function
     *  currently being analyzed. Used to compute
     *  the taint-written set (vars written by
     *  fscanf / recv / etc. via `&var` TacConst
     *  args) so the const-fold can return
     *  UNKNOWN for tainted operands (instead of
     *  incorrectly folding to the const init
     *  value). The legacy
     *  {@code IntegerOverflowChecker.collectTaintWrittenVars}
     *  uses the same pattern; R460 adopts it. */
    public void setCurrentFunction(TacFunction fn) {
        this.currentFunction = fn;
    }

    public void setTypeRange(long min, long max, int sizeBytes) {
        this.typeMin = min;
        this.typeMax = max;
        this.typeSizeBytes = sizeBytes;
    }

    /** R460-13c: install a path condition for the
     *  current program point. When a guard already
     *  constrains the result var to a safe range
     *  (e.g. {@code if (data < MAX) data + 1;}),
     *  the finding is suppressed. */
    public void setPathCondition(PathCondition pc) {
        this.pathCondition = pc == null ? new PathCondition() : pc;
    }

    /** R460-13c: read-only view of the current
     *  path condition. Used by tests and by the
     *  shadow checker to attribute suppressed
     *  findings. */
    public PathCondition getPathCondition() {
        return pathCondition;
    }

    /** Get all detected overflow facts (read-only view). */
    public Set<OverflowFact> getOverflowFacts() {
        return new HashSet<>(overflowFacts);
    }

    /** Reset overflow detection state (e.g. between functions). */
    public void resetOverflowState() {
        overflowFacts.clear();
        seenBinaryOps.clear();
    }

    @Override
    public ConstValue transferWithFacts(TacInstruction ins, ConstValue outFact,
                                        Map<TacOperand.TacVar, ConstValue> facts) {
        ConstValue v = super.transferWithFacts(ins, outFact, facts);
        // After super's const-fold, check for overflow.
        if (ins instanceof TacInstruction.BinaryOp b) {
            // R460-13d (2026-08-12): if either operand
            // is a taint-written var (e.g. fscanf
            // wrote to it via `&var`), the const-fold
            // result is unreliable — the actual value
            // at the use site is attacker-controlled,
            // not the const init value. Force v to
            // UNKNOWN so the symbolic Z3 path runs
            // and Z3 sees the unconstrained var.
            // Without this, the Juliet fscanf
            // patterns (BAD case) are silently
            // suppressed because data_1 = 0 (the
            // const init) folds to 0 * 2 = 0.
            if (v != null && !v.isUnknown() && !v.isConflict()
                    && hasTaintWrittenOperand(b)) {
                v = ConstValue.UNKNOWN;
            }
            // Skip if already seen (fixpoint iteration
            // re-processes the same instruction).
            if (seenBinaryOps.add(b)) {
                // 1. All-const case: check by hand
                checkBinaryOpOverflow(b, v);
                // 2. Symbolic case: check with Z3
                if (v.isUnknown() || v.isConflict()) {
                    checkSymbolicOverflowZ3(b, facts);
                }
            }
        }
        return v;
    }

    /** R460-13d (2026-08-12): return true if either
     *  operand of {@code b} is in the
     *  taint-written set (i.e. was written to by
     *  a taint-source call like fscanf, recv,
     *  etc.). Mirrors
     *  {@code IntegerOverflowChecker.collectTaintWrittenVars}
     *  from the legacy checker. */
    private boolean hasTaintWrittenOperand(TacInstruction.BinaryOp b) {
        if (currentFunction == null) return false;
        Set<String> taintWritten = collectTaintWrittenVars(currentFunction);
        if (taintWritten.isEmpty()) return false;
        return isTaintedVar(b.left(), taintWritten)
                || isTaintedVar(b.right(), taintWritten);
    }

    private static boolean isTaintedVar(TacOperand op,
                                        Set<String> taintWritten) {
        if (op instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            // Match either the bare name or the
            // stripped-SSA form. The legacy code
            // strips at the first '_' (so
            // "data_0" → "data"), and the R460
            // engine uses the same convention.
            int u = n.indexOf('_');
            String bare = (u >= 0) ? n.substring(0, u) : n;
            return taintWritten.contains(bare) || taintWritten.contains(n);
        }
        return false;
    }

    /**
     * R460-13d: collect vars written by taint
     * sources (e.g. fscanf's {@code &var} arg). Same
     * logic as
     * {@code IntegerOverflowChecker.collectTaintWrittenVars}.
     * R607: the argument is an address-of constant that names
     * the variable exactly (the legacy {@code "&var"} string is
     * still recognised).
     */
    private static Set<String> collectTaintWrittenVars(TacFunction fn) {
        Set<String> out = new HashSet<>();
        if (fn == null) return out;
        Set<String> taintSources =
                io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry.defaults()
                        .family("taint.sources");
        if (taintSources == null || taintSources.isEmpty()) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                String callee = bareCalleeName(call.function());
                if (callee == null) continue;
                if (!taintSources.contains(callee)) continue;
                for (TacOperand arg : call.arguments()) {
                    // R607: the address is a typed AddressOf constant
                    // naming the variable exactly; the legacy
                    // "&name" string is still recognised. The old
                    // first-underscore truncation corrupted names
                    // like "my_data" into "my".
                    String addressed = TacAddresses.designatedVariable(arg);
                    if (addressed != null && !addressed.isEmpty()) {
                        out.add(addressed);
                    }
                }
            }
        }
        return out;
    }

    private static String bareCalleeName(TacOperand callee) {
        if (callee instanceof TacOperand.TacVar tv) {
            return tv.name();
        }
        if (callee instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof String s) return s;
        }
        return null;
    }

    /**
     * All-const case: check if the folded value
     * is out of the destination type range.
     */
    private void checkBinaryOpOverflow(TacInstruction.BinaryOp b,
                                        ConstValue folded) {
        if (folded == null || folded.isUnknown()
                || folded.isConflict()) {
            return;
        }
        long value = foldedAsLong(folded);
        // R460-13c: if a path condition already
        // constrains the result to a safe range,
        // suppress the finding. The folded value
        // might be INT_MAX (which fires the
        // all-const check), but if the path
        // condition says the result is in
        // [-MAX/2, MAX/2], the finding is a FP.
        if (isSuppressedByPathCondition(b, value)) {
            return;
        }
        if (value < typeMin || value > typeMax) {
            String kind = (value < typeMin)
                    ? "underflow"
                    : "overflow";
            overflowFacts.add(new OverflowFact(b, kind));
        }
    }

    /**
     * R460-13c: if the path condition constrains
     * the result var to a range that is entirely
     * within [typeMin, typeMax], the finding is
     * suppressed. Currently a coarse check that
     * uses the result var's name (and its
     * operands' names for compound expressions)
     * to look up ranges in the path condition.
     */
    private boolean isSuppressedByPathCondition(TacInstruction.BinaryOp b,
                                                long folded) {
        if (pathCondition == null) return false;
        if (folded >= typeMin && folded <= typeMax) return false;
        // The folded value is out of range. If
        // the path condition constrains the
        // result var to a range that doesn't
        // include folded, the finding is
        // suppressed.
        if (b.target() instanceof TacOperand.TacVar target) {
            String name = target.name();
            PathCondition.Range r = pathCondition.rangeOf(name);
            if (r.max < folded || r.min > folded) {
                return true;
            }
        }
        return false;
    }

    private long foldedAsLong(ConstValue v) {
        if (v == null) return 0;
        switch (v.kind) {
            case INT: return v.longVal;
            case LONG: return v.longVal;
            case FLOAT: return (long) v.doubleVal;
            case DOUBLE: return (long) v.doubleVal;
            default: return 0;
        }
    }

    /**
     * R460-13b (2026-08-12): Full Z3 result-BV check.
     *
     * <p>For a BinaryOp where one or both operands are
     * non-const, build the result BV via
     * {@link TacToZ3#instruction} and ask Z3 "is there a
     * value of the symbolic operand(s) that makes the
     * result overflow (CWE-190, {@code s> typeMax}) or
     * underflow (CWE-191, {@code s< typeMin})?".</p>
     *
     * <p>This replaces the R460-8 coarse check that
     * only used {@code checkSlt} on the left operand.
     * The new check builds the proper result expression
     * (e.g. {@code mkBVAdd(left, right)} for PLUS) and
     * applies the signed-compare predicate. This is
     * sound for CWE-190/191 detection at the bit
     * width of the destination type.</p>
     */
    public boolean checkSymbolicOverflowZ3(TacInstruction.BinaryOp b,
                                            Map<TacOperand.TacVar, ConstValue> facts) {
        if (currentProgram == null) return false;
        if (!io.github.maijunsec.fathom.dfa.solver.Z3Solver.isAvailable()) return false;
        // R460-13d (2026-08-12): dispatch on op
        // and use the same-width BV-aware
        // predicates. The result-BV sgt check
        // is sound only for the narrowing case
        // (BV32 wrap suppresses the same-width
        // case). The mkBVAddNoOverflow /
        // mkBVMulNoOverflow / mkBVSubNoUnderflow
        // predicates correctly detect the wrap.
        // R460-14 (2026-08-12): translate path
        // condition to Z3 constraints and pass
        // as defConstraints to suppress FPs for
        // the `if (x < MAX) x + 1;` pattern.
        int bw = typeSizeBytes == 8 ? 64 : 32;
        io.github.maijunsec.fathom.dfa.solver.Z3Solver.withContext(() -> {
            Map<String, Object> varCache = TacToZ3.newVarCache();
            try {
                Object leftBV = TacToZ3.operand(b.left(), varCache, bw);
                Object rightBV = TacToZ3.operand(b.right(), varCache, bw);
                if (leftBV == null || rightBV == null) return null;
                // Build path-condition constraints
                // on the left operand (the value most
                // likely to be guard-bounded).
                List<Object> pcConstraints =
                        pathConditionToZ3(b.left(), varCache, bw);
                if (b.op() == BinaryOperator.MINUS) {
                    // CWE-191: same-width underflow
                    // (mkBVSubNoUnderflow).
                    String model = TacToZ3.checkSltSameWidth(
                            leftBV, rightBV, bw,
                            pcConstraints,
                            "R460-14 underflow");
                    if (model != null) {
                        overflowFacts.add(new OverflowFact(b, "underflow"));
                    }
                } else if (b.op() == BinaryOperator.PLUS) {
                    // CWE-190: same-width overflow
                    // (mkBVAddNoOverflow).
                    String model = TacToZ3.checkSgtSameWidth(
                            leftBV, rightBV, bw,
                            pcConstraints,
                            "R460-14 overflow+");
                    if (model != null) {
                        overflowFacts.add(new OverflowFact(b, "overflow"));
                    }
                } else if (b.op() == BinaryOperator.MULT) {
                    // CWE-190: same-width overflow
                    // (mkBVMulNoOverflow).
                    String model = TacToZ3.checkMultOverflow(
                            leftBV, rightBV, bw,
                            pcConstraints,
                            "R460-14 overflow*");
                    if (model != null) {
                        overflowFacts.add(new OverflowFact(b, "overflow"));
                    }
                } else if (b.op() == BinaryOperator.SHL) {
                    Object resultBV = TacToZ3.instruction(b, varCache, bw);
                    if (resultBV == null) return null;
                    String model = TacToZ3.checkSgt(
                            resultBV, typeMax,
                            pcConstraints,
                            "R460-14 overflow<<", bw);
                    if (model != null) {
                        overflowFacts.add(new OverflowFact(b, "overflow"));
                    }
                }
            } catch (Exception ignored) { }
            return null;
        });
        return overflowFacts.stream().anyMatch(f -> f.instruction == b);
    }

    /**
     * R460-14 (2026-08-12): translate the
     * current {@link PathCondition} into Z3
     * constraints on the named var.
     *
     * <p>If the path condition constrains the
     * var to a range entirely within
     * [typeMin, typeMax], the Z3 query can
     * use the path condition as a hypothesis
     * (the same trick the legacy
     * {@code IntegerOverflowChecker} uses via
     * {@code collectPathBounds}). The result
     * is FP suppression for
     * {@code if (data < MAX) data * 2;}
     * patterns.</p>
     */
    private List<Object> pathConditionToZ3(TacOperand op,
                                          Map<String, Object> varCache,
                                          int bw) {
        List<Object> out = new ArrayList<>();
        if (pathCondition == null || pathCondition.getRanges().isEmpty()) {
            return out;
        }
        if (!(op instanceof TacOperand.TacVar tv)) return out;
        PathCondition.Range r = pathCondition.rangeOf(tv.name());
        // If the path condition is unbounded
        // (Long.MIN/MAX), no useful constraint.
        if (r.min == Long.MIN_VALUE && r.max == Long.MAX_VALUE) {
            return out;
        }
        // For same-width BV: lift the path
        // range to BV and add `var >= r.min`
        // and `var <= r.max` as constraints.
        try {
            Object varBV = varCache.get("bw" + bw + ":"
                    + tv.name() + "_" + tv.version());
            if (varBV == null) {
                // Re-fetch if cache miss (defensive).
                varBV = TacToZ3.operand(op, varCache, bw);
            }
            if (varBV == null) return out;
            int minI = (int) (r.min & 0xFFFFFFFFL);
            int maxI = (int) (r.max & 0xFFFFFFFFL);
            Object minBV = io.github.maijunsec.fathom.dfa.solver.Z3Solver
                    .invokeContext("mkBV", minI, bw);
            Object maxBV = io.github.maijunsec.fathom.dfa.solver.Z3Solver
                    .invokeContext("mkBV", maxI, bw);
            Object geMin = io.github.maijunsec.fathom.dfa.solver.Z3Solver
                    .invokeContext("mkBVSGE", varBV, minBV);
            Object leMax = io.github.maijunsec.fathom.dfa.solver.Z3Solver
                    .invokeContext("mkBVSLE", varBV, maxBV);
            if (geMin != null) out.add(geMin);
            if (leMax != null) out.add(leMax);
        } catch (Throwable ignored) { }
        return out;
    }

    /** CWE-190 detection: are any of the recorded facts
     *  overflow (positive) kind? */
    public boolean hasOverflow() {
        for (OverflowFact f : overflowFacts) {
            if ("overflow".equals(f.kind)) return true;
        }
        return false;
    }

    /** CWE-191 detection: are any of the recorded facts
     *  underflow (negative) kind? */
    public boolean hasUnderflow() {
        for (OverflowFact f : overflowFacts) {
            if ("underflow".equals(f.kind)) return true;
        }
        return false;
    }
}
