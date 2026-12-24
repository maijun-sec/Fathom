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

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R389: how many times a canonical loop's body runs.
 *
 * <p>The TAC builder records the induction triple of a canonical
 * {@code for (T i = init; i OP bound; i += step)} loop in the
 * {@link LoopInfo} side-table (R132): the initial value, the bound, the
 * comparison operator and the step.  Those four facts are enough to
 * answer the question a control-flow path asks - "does this loop's body
 * run at least once?" - and that question is not academic:</p>
 *
 * <pre>
 *   for (k = 0; k &lt; 1; k++) {
 *       free(data);          // the release ALWAYS happens
 *   }
 * </pre>
 *
 * <p>The CFG of that loop has an edge from the header straight to the
 * exit - the "the condition is false" arm.  A path walk that only knows
 * about the CFG reads that edge as "the loop can be skipped", and a leak
 * checker that asks "is there a path to the exit that does NOT release
 * the block?" finds one - and reports a leak on a program that releases
 * the block on every path.  That is the Juliet
 * {@code CWE401_Memory_Leak__*__17} family (the "for loops" flow
 * variant), and it is a false positive of the engine, not of the
 * corpus.</p>
 *
 * <p>The loop's own condition says the opposite: the first evaluation
 * compares {@code 0 < 1}, which holds, so the body runs before the
 * condition can ever be false.  The exit is reachable only THROUGH the
 * body.  That is the fact this reader answers.</p>
 *
 * <h3>What is NOT modelled</h3>
 *
 * <ul>
 *   <li>A loop whose bound is not an integer literal has no count here:
 *       {@code for (k = 0; k &lt; n; k++)} may run zero times, and the
 *       answer stays "unknown", which is the conservative direction.</li>
 *   <li>A loop that is not canonical (a {@code while}, a
 *       {@code do-while}, a range-for, a {@code for(;;)}) carries no
 *       induction triple at all, so it has no count either.</li>
 *   <li>The comparison's domain is not modelled: the count is computed
 *       only when the initial value and the bound are both
 *       non-negative, because then the signed and the unsigned reading
 *       of the comparison agree.  A negative literal leaves the count
 *       unknown rather than guessing.</li>
 * </ul>
 *
 * <p>The reader is a pure consumer of the IR: it adds no instruction and
 * changes no side-table.</p>
 */
public final class LoopTripCount {

    /**
     * The exact number of iterations, per loop header.  Only the loops
     * whose count is a finite number are in here.
     */
    private final Map<String, Long> iterationsByHeader = new LinkedHashMap<>();

    /**
     * The headers whose body is known to run at least once.  A loop is
     * in here when the comparison holds at its FIRST evaluation; the
     * exact count is not needed for that, and a loop that never ends
     * (a counter that walks away from its bound) is in here too.
     */
    private final Set<String> mandatoryHeaders = new LinkedHashSet<>();

    private LoopTripCount() { }

    /**
     * The trip counts of a function's loops.
     *
     * @param fn the function
     * @return the counts; empty when the function has no canonical loop
     */
    public static LoopTripCount of(TacFunction fn) {
        LoopTripCount out = new LoopTripCount();
        if (fn == null) return out;
        Map<String, LoopInfo> infos = fn.loopInfos();
        if (infos == null || infos.isEmpty()) return out;
        for (Map.Entry<String, LoopInfo> e : infos.entrySet()) {
            LoopInfo info = e.getValue();
            if (info == null) continue;
            Boolean first = firstEvaluationHolds(info);
            if (first == null) continue;
            if (first) out.mandatoryHeaders.add(e.getKey());
            Long n = tripCount(info);
            if (n != null) out.iterationsByHeader.put(e.getKey(), n);
        }
        return out;
    }

    /**
     * Whether the loop with this header runs its body at least once.
     *
     * @param headerLabel the loop's header label
     * @return true when the body is known to run
     */
    public boolean runsAtLeastOnce(String headerLabel) {
        return headerLabel != null && mandatoryHeaders.contains(headerLabel);
    }

    /**
     * The exact number of iterations of the loop with this header.
     *
     * @param headerLabel the loop's header label
     * @return the count, or null when it cannot be computed
     */
    public Long iterations(String headerLabel) {
        return headerLabel == null ? null : iterationsByHeader.get(headerLabel);
    }

    /**
     * Whether the loop's condition holds at its FIRST evaluation.
     *
     * <p>This is the fact a path walk needs: when the condition holds
     * at the first evaluation, the body runs before the loop can be
     * left, so the exit is reachable only through the body.</p>
     *
     * @param info the loop's record
     * @return true when the condition holds, false when it does not, and
     *         null when the question cannot be answered
     */
    public static Boolean firstEvaluationHolds(LoopInfo info) {
        if (info == null || !info.isCanonical()) return null;
        Long init = literalOf(info.initExpr());
        Long bound = literalOf(info.boundExpr());
        if (init == null || bound == null) return null;
        // The comparison's domain (signed vs unsigned) is not modelled:
        // the two readings agree only for non-negative operands.
        if (init < 0L || bound < 0L) return null;
        BinaryOperator op = info.comparisonOp();
        if (op == null) return null;
        switch (op) {
            case LT: return init < bound;
            case LE: return init <= bound;
            case GT: return init > bound;
            case GE: return init >= bound;
            default: return null;
        }
    }

    /**
     * The number of times the loop's body runs.
     *
     * <p>The count is the number of values the induction variable takes
     * while the comparison holds, starting at the initial value and
     * moving by the step.  A counter that walks AWAY from its bound
     * (a decreasing counter compared with {@code <}) never ends, and
     * its count is not a number - such a loop has no count here, but it
     * does run its body at least once when the comparison holds at the
     * first evaluation (see
     * {@link #firstEvaluationHolds(LoopInfo)}).</p>
     *
     * @param info the loop's record
     * @return the count, or null when it cannot be computed
     */
    public static Long tripCount(LoopInfo info) {
        if (info == null || !info.isCanonical()) return null;
        Long init = literalOf(info.initExpr());
        Long bound = literalOf(info.boundExpr());
        Long step = literalOf(info.stepExpr());
        if (init == null || bound == null || step == null) return null;
        if (init < 0L || bound < 0L) return null;
        if (step == 0L) return null;      // the counter never moves
        BinaryOperator op = info.comparisonOp();
        if (op == null) return null;
        long magnitude = Math.abs(step);
        // A counter that moves TOWARDS the bound ends; a counter that
        // moves AWAY from it satisfies the comparison for ever once it
        // satisfies it at all - and such a loop has no finite count.
        boolean towards = (op == BinaryOperator.LT || op == BinaryOperator.LE)
                ? step > 0L
                : step < 0L;
        if (!towards) return null;
        switch (op) {
            case LT:
                return bound > init ? ceilDiv(bound - init, magnitude) : 0L;
            case LE:
                return bound >= init ? floorDiv(bound - init, magnitude) + 1L : 0L;
            case GT:
                return init > bound ? ceilDiv(init - bound, magnitude) : 0L;
            case GE:
                return init >= bound ? floorDiv(init - bound, magnitude) + 1L : 0L;
            default:
                return null;
        }
    }

    /**
     * The integer value of a literal operand.
     *
     * @param op the operand
     * @return the value, or null when the operand is not an integer
     *         literal
     */
    private static Long literalOf(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return null;
        Object raw = c.value();
        if (raw instanceof Number num) return num.longValue();
        if (raw instanceof Character ch) return (long) ch.charValue();
        return null;
    }

    /** The quotient of {@code a / b}, rounded up. */
    private static long ceilDiv(long a, long b) {
        return (a + b - 1L) / b;
    }

    /** The quotient of {@code a / b}, rounded down. */
    private static long floorDiv(long a, long b) {
        return a / b;
    }
}
