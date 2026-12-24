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
package io.github.maijunsec.fathom.dfa.analyze;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R368: the comparisons a branch condition stands for.
 *
 * <p>The front end lowers a short-circuit {@code &&} / {@code ||} into
 * a MERGE, not into a straight-line binary operation:</p>
 *
 * <pre>
 *   if (a &amp;&amp; b) { sink(); }
 *   -&gt;
 *   branch a -&gt; rhs / skip
 *   rhs:  b' = (b != 0) ; goto merge
 *   skip: goto merge
 *   merge: result = phi(rhs -&gt; b', skip -&gt; 0)
 *          branch result -&gt; then / else
 * </pre>
 *
 * <p>A reader that only understands "the condition is a comparison"
 * sees NO comparison on that branch, so every constraint the
 * programmer wrote on the RIGHT operand is lost.  The access
 * {@code buffer[data]} under {@code if (data &gt;= 0 &amp;&amp; data &lt; 10)}
 * is then reported as out of bounds, although the program bounds the
 * index.  The Juliet "goodB2G" half of the CWE-121 / CWE-122 /
 * CWE-124 / CWE-126 / CWE-127 families is exactly that shape, and
 * every one of its files was reported.</p>
 *
 * <h2>The truth of the comparison depends on the edge</h2>
 *
 * <p>The merge carries a CONSTANT on the edge the short circuit
 * skips: 0 for {@code &&}, 1 for {@code ||}.  That constant says which
 * edge can reach a branch that takes the merge as TRUE:</p>
 *
 * <ul>
 *   <li>{@code &&}, branch needs the merge TRUE: the skip edge holds
 *       0, so it cannot be the edge that was taken - the RIGHT
 *       operand's comparison is what holds;</li>
 *   <li>{@code &&}, branch needs the merge FALSE: the skip edge holds
 *       0, so it CAN be the edge that was taken - the right operand's
 *       comparison is not constrained, and nothing is claimed;</li>
 *   <li>{@code ||} is the mirror image of the two above.</li>
 * </ul>
 *
 * <p>So the reader is polarity-aware: it answers "which comparison
 * does this condition stand for, and must that comparison hold?".
 * A condition that cannot be resolved that way yields nothing, and
 * the caller then stays as it was - a missed guard is a false
 * positive, a WRONG guard is a false negative, and only the first is
 * acceptable.</p>
 *
 * <p>This is the one reader of the shape.  {@link GuardCollector} has
 * a private unwrapping of the same merge, but it answers a different
 * question - "which comparison guards this variable" - and it does not
 * model the polarity, so it cannot be reused here.</p>
 */
public final class BranchComparisons {

    private BranchComparisons() { }

    /**
     * A comparison a condition stands for, and the truth that
     * comparison must have for the condition to hold.
     *
     * @param comparison the comparison the condition stands for
     * @param truth      whether that comparison must HOLD (true) or
     *                   must NOT hold (false)
     */
    public record Comparison(TacInstruction.BinaryOp comparison, boolean truth) { }

    /** How deep the unwrapping may follow a chain of definitions. */
    private static final int MAX_DEPTH = 8;

    /**
     * The comparisons the condition stands for.
     *
     * @param fn            the function the condition lives in
     * @param condition     the branch's condition operand
     * @param requiredTruth whether the condition must hold (true) or
     *                      must not hold (false) on the path of interest
     * @return the comparisons, in the order they were found; empty when
     *         the condition cannot be resolved
     */
    public static List<Comparison> behind(TacFunction fn,
                                          TacOperand condition,
                                          boolean requiredTruth) {
        List<Comparison> out = new ArrayList<>();
        collect(fn, condition, requiredTruth, out, 0);
        return out;
    }

    /**
     * The walk behind {@link #behind}.
     *
     * @param fn            the function the condition lives in
     * @param cond          the operand to resolve
     * @param truth         whether the operand must hold
     * @param out           the comparisons found so far
     * @param depth         the current depth
     */
    private static void collect(TacFunction fn,
                                TacOperand cond,
                                boolean truth,
                                List<Comparison> out,
                                int depth) {
        if (fn == null || cond == null || depth > MAX_DEPTH) return;
        if (!(cond instanceof TacOperand.TacVar v)) return;
        TacInstruction def = definitionOf(fn, v);
        if (def == null) return;
        if (def instanceof TacInstruction.Phi ph) {
            collectFromMerge(fn, ph, truth, out, depth);
            return;
        }
        if (def instanceof TacInstruction.Assign a) {
            collect(fn, a.source(), truth, out, depth + 1);
            return;
        }
        if (def instanceof TacInstruction.BinaryOp bo) {
            // The builder puts an `x != 0` around the truth of an
            // operand.  It is only a BOOLEAN when the operand is a
            // comparison result: `x != 0` on an arbitrary int says
            // "x is not zero", not "x is in range".  So the wrapper
            // is peeled only then - and the truth is preserved,
            // because `x != 0` holds exactly when the comparison
            // holds.
            if (isZeroTest(bo, BinaryOperator.NE)
                    && bo.left() instanceof TacOperand.TacVar lv
                    && isComparisonResult(fn, lv)) {
                collect(fn, lv, truth, out, depth + 1);
                return;
            }
            // `x == 0` holds exactly when the comparison does NOT hold.
            if (isZeroTest(bo, BinaryOperator.EQ)
                    && bo.left() instanceof TacOperand.TacVar lv
                    && isComparisonResult(fn, lv)) {
                collect(fn, lv, !truth, out, depth + 1);
                return;
            }
            if (isComparison(bo.op())) {
                out.add(new Comparison(bo, truth));
                return;
            }
        }
    }

    /**
     * The comparison behind a short-circuit merge.
     *
     * <p>The merge of a short circuit carries the truth of the right
     * operand on the edge that evaluated it and a CONSTANT on the edge
     * that skipped it.  The constant decides whether the edge that
     * evaluated the right operand is the one that was taken.</p>
     *
     * @param fn    the function the merge lives in
     * @param ph    the merge
     * @param truth whether the merge must hold
     * @param out   the comparisons found so far
     * @param depth the current depth
     */
    private static void collectFromMerge(TacFunction fn,
                                         TacInstruction.Phi ph,
                                         boolean truth,
                                         List<Comparison> out,
                                         int depth) {
        TacInstruction.Phi.Incoming constant = null;
        TacInstruction.Phi.Incoming other = null;
        for (TacInstruction.Phi.Incoming inc : ph.incoming()) {
            if (inc.source() instanceof TacOperand.TacConst) {
                if (constant == null) constant = inc;
            } else if (other == null) {
                other = inc;
            }
        }
        // Not the short-circuit shape: either no constant edge, or
        // more than one candidate edge.  Nothing can be claimed.
        if (constant == null || other == null) return;
        Boolean constantTruth = truthOf(constant.source());
        if (constantTruth == null) return;
        // The edge that holds the constant can be the edge that was
        // taken, so the other edge is not constrained: say nothing.
        if (constantTruth == truth) return;
        collect(fn, other.source(), truth, out, depth + 1);
    }

    /**
     * The instruction that defines {@code v}, or null.
     *
     * @param fn the function
     * @param v  the variable
     * @return the defining instruction
     */
    private static TacInstruction definitionOf(TacFunction fn,
                                               TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign a) {
                    dst = asVar(a.target());
                } else if (ins instanceof TacInstruction.BinaryOp bo) {
                    dst = asVar(bo.target());
                } else if (ins instanceof TacInstruction.Phi ph) {
                    dst = asVar(ph.target());
                } else if (ins instanceof TacInstruction.Cast c) {
                    dst = asVar(c.target());
                } else if (ins instanceof TacInstruction.UnaryOp u) {
                    dst = asVar(u.target());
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

    /** The variable an operand names, or null. */
    private static TacOperand.TacVar asVar(TacOperand op) {
        return op instanceof TacOperand.TacVar tv ? tv : null;
    }

    /** Whether the operator is a comparison. */
    private static boolean isComparison(BinaryOperator op) {
        return op == BinaryOperator.EQ || op == BinaryOperator.NE
                || op == BinaryOperator.LT || op == BinaryOperator.LE
                || op == BinaryOperator.GT || op == BinaryOperator.GE;
    }

    /**
     * Whether the variable holds a COMPARISON result, i.e. a 0/1 value
     * that says whether a comparison held.
     *
     * <p>This is what makes the `x != 0` wrapper peelable: on an
     * arbitrary int the wrapper says "x is not zero", and peeling it
     * would turn a range check into a non-zero check.</p>
     *
     * @param fn the function
     * @param v  the variable
     * @return whether the variable holds a comparison result
     */
    private static boolean isComparisonResult(TacFunction fn,
                                              TacOperand.TacVar v) {
        TacInstruction def = definitionOf(fn, v);
        if (!(def instanceof TacInstruction.BinaryOp bo)) return false;
        return isComparison(bo.op());
    }

    /** Whether the operation is a comparison of a variable against zero. */
    private static boolean isZeroTest(TacInstruction.BinaryOp bo,
                                       BinaryOperator op) {
        return bo.op() == op
                && bo.right() instanceof TacOperand.TacConst c
                && c.value() instanceof Number n
                && n.longValue() == 0L;
    }

    /**
     * The truth of a constant operand, or null when it is not a
     * number.
     *
     * @param op the constant
     * @return the truth
     */
    private static Boolean truthOf(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return null;
        Object v = c.value();
        if (v instanceof Number n) return n.longValue() != 0L;
        if (v instanceof Boolean b) return b;
        return null;
    }
}
