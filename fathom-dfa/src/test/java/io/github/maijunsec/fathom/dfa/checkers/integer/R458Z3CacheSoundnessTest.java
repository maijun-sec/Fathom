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

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.Condition;
import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.solver.Z3Solver;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathCondition;
import io.github.maijunsec.fathom.tac.ir.TacFunction;

/**
 * R458 (2026-12-09): the R455 Z3 query cache key must be SOUND.
 *
 * <p>The R455 cache keys the verdict of
 * {@code confirmOverflowViaZ3Path} on
 * {@code (binop op, dest signedness, sorted path conditions)}.
 * The Z3 formula that produces that verdict is
 * {@code path-conditions AND NOT(no-overflow(op, lhs, rhs))},
 * so the key must also capture the two operands: a
 * constant operand contributes its <em>value</em> to the
 * formula, and a variable operand contributes its
 * <em>name</em> (the Z3 constant's name).</p>
 *
 * <p>The R455 key captured neither. Two binops with the
 * same op, the same signedness and the same path
 * conditions but different constant operands therefore
 * shared one cache entry, so whichever ran first decided
 * the verdict for both. In the Juliet corpus a bucket
 * holds many files in one engine run, so the contamination
 * happens <em>inside a single run</em> and the result
 * depends on the order the files were visited &mdash;
 * which is exactly the kind of order-dependence that
 * makes a baseline number unreproducible.</p>
 *
 * <p>This test pins the invariant at two levels:</p>
 * <ol>
 *   <li>the key builder must distinguish two binops whose
 *       only difference is a constant operand;</li>
 *   <li>the verdict for {@code data * 100000000} under
 *       {@code -100 < data < 100} must not be the verdict
 *       that was computed for {@code data * 2} under the
 *       same guard.</li>
 * </ol>
 */
public class R458Z3CacheSoundnessTest {

    /** Int32 type used by the synthetic binops. */
    private static TacType.Primitive intType() {
        return new TacType.Primitive(TacType.PrimitiveKind.INT, 4);
    }

    /** {@code result = <var> * <factor>} with an int32 target. */
    private static TacInstruction.BinaryOp mul(String varName, int version, long factor) {
        return new TacInstruction.BinaryOp(
                new TacOperand.TacVar("result", 0, intType(), 0),
                BinaryOperator.MULT,
                new TacOperand.TacVar(varName, version, intType(), 0),
                new TacOperand.TacConst((int) factor, intType()));
    }

    /** The guard {@code -100 < data < 100}, as two path conditions. */
    private static List<SuspiciousPath.PathCondition> guard() {
        TacOperand.TacVar data = new TacOperand.TacVar("data", 0, intType(), 0);
        return List.of(
                new SuspiciousPath.PathCondition(data, Condition.Operation.GT, -100L),
                new SuspiciousPath.PathCondition(data, Condition.Operation.LT, 100L));
    }

    /** Call the private {@code confirmOverflowViaZ3Path}. */
    private static boolean verdict(TacInstruction.BinaryOp bo,
                                   List<SuspiciousPath.PathCondition> pcs) throws Exception {
        java.lang.reflect.Method m = IntegerOverflowChecker.class.getDeclaredMethod(
                "confirmOverflowViaZ3Path",
                io.github.maijunsec.fathom.tac.ir.TacFunction.class,
                TacInstruction.BinaryOp.class,
                List.class);
        m.setAccessible(true);
        // The method ignores its function argument; it only
        // looks at the binop and the path conditions.
        return (Boolean) m.invoke(null, null, bo, pcs);
    }

    /** Call the private {@code buildZ3CacheKey}. */
    private static String cacheKey(TacInstruction.BinaryOp bo,
                                   List<SuspiciousPath.PathCondition> pcs) throws Exception {
        java.lang.reflect.Method m = IntegerOverflowChecker.class.getDeclaredMethod(
                "buildZ3CacheKey",
                TacInstruction.BinaryOp.class,
                boolean.class,
                List.class);
        m.setAccessible(true);
        return (String) m.invoke(null, bo, false, pcs);
    }

    /**
     * Two binops that differ only in a constant operand must
     * not share a cache entry: the constant's value is part
     * of the Z3 formula, so it is part of the verdict.
     */
    @Test
    void cacheKeyMustDistinguishConstantOperands() throws Exception {
        String safe = cacheKey(mul("data", 0, 2L), guard());
        String over = cacheKey(mul("data", 0, 100000000L), guard());
        assertNotEquals(safe, over,
                "R458: the Z3 cache key must include the operands' values; "
                + "otherwise two different formulas share one verdict");
    }

    /**
     * The end-to-end consequence: {@code data * 2} under
     * {@code -100 < data < 100} cannot overflow int32 (so the
     * finding is suppressed), while {@code data * 100000000}
     * under the same guard can (so the finding must survive).
     */
    @Test
    void verdictMustNotBeReusedAcrossDifferentOperands() throws Exception {
        assumeTrue(Z3Solver.isAvailable(), "Z3 is not on the classpath");
        IntegerOverflowChecker.resetStaticState();

        // Sanity check on the fixture itself: the first
        // query must be UNSAT (no overflow reachable). If
        // this fails the fixture is wrong, not the checker.
        boolean safe = verdict(mul("data", 0, 2L), guard());
        assertFalse(safe,
                "R458 fixture sanity: data*2 with -100 < data < 100 cannot overflow int32");

        // The second query has the same op, the same
        // signedness and the same path conditions, but a
        // factor that does overflow. It must get its own
        // verdict.
        boolean over = verdict(mul("data", 0, 100000000L), guard());
        assertTrue(over,
                "R458: data*100000000 with -100 < data < 100 can overflow int32; "
                + "the verdict must not be reused from the data*2 query");
    }
}
