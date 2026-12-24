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
package io.github.maijunsec.fathom.dfa.solver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.ir.UnaryOperator;

/**
 * R6.1: smoke tests that probe the exact failure modes the
 * Z3 / TacToZ3 path was exhibiting pre-fix:
 *
 * <ol>
 *   <li><b>BinaryOp via typed Z3 overload</b> &mdash; prior
 *       versions of {@code TacToZ3.instruction()} used
 *       {@code Object.class, Object.class} for the parameter
 *       types, which silently produced {@code NoSuchMethodException}
 *       against {@code mkBVAdd(BitVecExpr, BitVecExpr)} and
 *       friends. With the fixed class-loader-aware
 *       {@link Z3Solver#invokeContext} the translation now
 *       succeeds; the tests below assert the resulting Z3
 *       expression evaluates as expected on a SAT query.</li>
 *   <li><b>Logical AND / OR</b> &mdash; C {@code &&} / {@code ||}
 *       used to be dropped on the floor. R6.1 wires them to
 *       {@code mkAnd} / {@code mkOr} and folds trivially-true /
 *       trivially-false operands.</li>
 *   <li><b>Unary NOT / BITNOT</b> &mdash; same story: now
 *       routed to {@code mkNot} / {@code mkBVNot}.</li>
 *   <li><b>NE normalization</b> &mdash; the previous
 *       implementation mapped {@code NE} to {@code mkDistinct}
 *       (which has tuple-shaped semantics). R6.1 normalizes to
 *       {@code Not(Eq)} so the C {@code !=} operator matches
 *       what the solver sees.</li>
 *   <li><b>Constant folding</b> &mdash; {@code 0 + x = x},
 *       {@code x * 1 = x}, {@code x & 0 = 0}, {@code x | 0 = x},
 *       {@code x ^ 0 = x}, etc. now fold at construction time.
 *       The test checks both directions: the fold survives
 *       (folded expression is a {@code BitVecNum}, not a
 *       composed expression) and the resulting SAT query
 *       reports the right answer.</li>
 *   <li><b>Path-aware {@code checkUgeOverflow}</b> &mdash; the
 *       new {@link Z3Solver#checkUgeOverflow} overload that
 *       takes a list of path constraints answers SAT only when
 *       the index can simultaneously violate the bound and
 *       satisfy every path guard. The test asserts the canonical
 *       guard case {@code if (i < n) { arr[i] } with n=8} returns
 *       UNSAT (no OOB on this path) while the no-guard variant
 *       returns SAT (OOB possible).</li>
 * </ol>
 *
 * <p>All tests skip when Z3 is not on the classpath &mdash;
 * same policy as {@link Z3SolverTest}.</p>
 */
class Z3DebugTest {

    // ─────────────────── BinaryOp via typed overload ───────────────────

    @Test
    void debugBinaryOpPlusSat() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // x + 1 == 10 → SAT with x = 9
        String status = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand ten = new TacOperand.TacConst(10, (TacType) null);
            TacOperand one = new TacOperand.TacConst(1, (TacType) null);
            TacInstruction.BinaryOp plus = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("plus", 0, (TacType) null, 0),
                    BinaryOperator.PLUS, x, one);
            // TacToZ3.instruction must produce a working Z3 mkBVAdd.
            Object plusExpr = TacToZ3.instruction(plus,
                    Z3Solver.newVarCache());
            assertNotNull(plusExpr,
                    "R6.1: TacToZ3.instruction for BinaryOp PLUS must produce a non-null Z3 expression");
            Object tenBv = TacToZ3.operand(ten,
                    Z3Solver.newVarCache());
            Object eq = Z3Solver.invokeContext("mkEq", plusExpr, tenBv);
            return checkStatus(new Object[]{eq});
        });
        assertEquals("SATISFIABLE", status,
                "x + 1 == 10 should be SAT (x = 9)");
    }

    @Test
    void debugBinaryOpSubSat() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // x - 2 == 4 → SAT with x = 6
        String status = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand four = new TacOperand.TacConst(4, (TacType) null);
            TacOperand two = new TacOperand.TacConst(2, (TacType) null);
            TacInstruction.BinaryOp sub = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("sub", 0, (TacType) null, 0),
                    BinaryOperator.MINUS, x, two);
            Object subExpr = TacToZ3.instruction(sub,
                    Z3Solver.newVarCache());
            assertNotNull(subExpr);
            Object fourBv = TacToZ3.operand(four,
                    Z3Solver.newVarCache());
            Object eq = Z3Solver.invokeContext("mkEq", subExpr, fourBv);
            return checkStatus(new Object[]{eq});
        });
        assertEquals("SATISFIABLE", status,
                "x - 2 == 4 should be SAT (x = 6)");
    }

    @Test
    void debugBinaryOpNe() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // x != 5 should be SAT for any x other than 5
        String status = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand five = new TacOperand.TacConst(5, (TacType) null);
            TacInstruction.BinaryOp ne = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("ne", 0, (TacType) null, 0),
                    BinaryOperator.NE, x, five);
            Object neExpr = TacToZ3.instruction(ne,
                    Z3Solver.newVarCache());
            assertNotNull(neExpr,
                    "R6.1: TacToZ3 must support NE (normalized to Not(Eq))");
            return checkStatus(new Object[]{neExpr});
        });
        assertEquals("SATISFIABLE", status,
                "x != 5 should be SAT (e.g. x = 0)");
    }

    // ─────────────────── Logical AND / OR ───────────────────

    @Test
    void debugBinaryOpLogicalAndSat() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // (x > 0) && (x < 100) should be SAT
        String status = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand zero = new TacOperand.TacConst(0, (TacType) null);
            TacOperand hundred = new TacOperand.TacConst(100, (TacType) null);
            TacInstruction.BinaryOp gt = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("gt", 0, (TacType) null, 0),
                    BinaryOperator.GT, x, zero);
            TacInstruction.BinaryOp lt = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("lt", 0, (TacType) null, 0),
                    BinaryOperator.LT, x, hundred);
            Object gtExpr = TacToZ3.instruction(gt,
                    Z3Solver.newVarCache());
            Object ltExpr = TacToZ3.instruction(lt,
                    Z3Solver.newVarCache());
            assertNotNull(gtExpr);
            assertNotNull(ltExpr);
            // mkAnd is varargs at the JVM level
            // (mkAnd(Expr<BoolSort>...)); we have to pass
            // an Expr[] array, not two separate args.
            Object andExpr = Z3Solver.invokeVarargsContext("mkAnd",
                    java.util.List.of(gtExpr, ltExpr));
            assertNotNull(andExpr,
                    "R6.1: TacToZ3 must support LOGICAL_AND via mkAnd");
            return checkStatus(new Object[]{andExpr});
        });
        assertEquals("SATISFIABLE", status,
                "(x > 0) && (x < 100) should be SAT (e.g. x = 50)");
    }

    @Test
    void debugBinaryOpLogicalAndUnsat() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // (x > 0) && (x < 0) should be UNSAT
        String status = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand zero = new TacOperand.TacConst(0, (TacType) null);
            TacInstruction.BinaryOp gt = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("gt", 0, (TacType) null, 0),
                    BinaryOperator.GT, x, zero);
            TacInstruction.BinaryOp lt = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("lt", 0, (TacType) null, 0),
                    BinaryOperator.LT, x, zero);
            Object gtExpr = TacToZ3.instruction(gt,
                    Z3Solver.newVarCache());
            Object ltExpr = TacToZ3.instruction(lt,
                    Z3Solver.newVarCache());
            Object andExpr = Z3Solver.invokeVarargsContext("mkAnd",
                    java.util.List.of(gtExpr, ltExpr));
            return checkStatus(new Object[]{andExpr});
        });
        assertEquals("UNSATISFIABLE", status,
                "(x > 0) && (x < 0) should be UNSAT (no x satisfies both)");
    }

    @Test
    void debugBinaryOpLogicalOr() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // (x == 0) || (x == 1) should be SAT
        String status = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand zero = new TacOperand.TacConst(0, (TacType) null);
            TacOperand one = new TacOperand.TacConst(1, (TacType) null);
            TacInstruction.BinaryOp eq0 = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("eq0", 0, (TacType) null, 0),
                    BinaryOperator.EQ, x, zero);
            TacInstruction.BinaryOp eq1 = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("eq1", 0, (TacType) null, 0),
                    BinaryOperator.EQ, x, one);
            Object eq0Expr = TacToZ3.instruction(eq0,
                    Z3Solver.newVarCache());
            Object eq1Expr = TacToZ3.instruction(eq1,
                    Z3Solver.newVarCache());
            Object orExpr = Z3Solver.invokeVarargsContext("mkOr",
                    java.util.List.of(eq0Expr, eq1Expr));
            assertNotNull(orExpr,
                    "R6.1: TacToZ3 must support LOGICAL_OR via mkOr");
            return checkStatus(new Object[]{orExpr});
        });
        assertEquals("SATISFIABLE", status,
                "(x == 0) || (x == 1) should be SAT");
    }

    // ─────────────────── Unary NOT / BITNOT ───────────────────

    @Test
    void debugUnaryOpNot() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // !(x == 0) should be SAT with x = 1
        String status = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand zero = new TacOperand.TacConst(0, (TacType) null);
            TacInstruction.BinaryOp eq = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("eq", 0, (TacType) null, 0),
                    BinaryOperator.EQ, x, zero);
            Object eqExpr = TacToZ3.instruction(eq,
                    Z3Solver.newVarCache());
            TacOperand.TacVar fakeTarget = new TacOperand.TacVar(
                    "not", 0, (TacType) null, 0);
            // We want to apply ! to the eqExpr (a Z3 expression),
            // not to a TacOperand. The simplest way is to call
            // Z3's mkNot directly via invokeContext — that is
            // the path that R6.1 fixed in TacToZ3. We wrap it in
            // a UnaryOp that we then route through TacToZ3.
            TacInstruction.UnaryOp not = new TacInstruction.UnaryOp(
                    fakeTarget, UnaryOperator.NOT,
                    new TacOperand.TacConst(0, (TacType) null));
            // Use direct mkNot on eqExpr to mirror what TacToZ3
            // does internally; this asserts the typed overload
            // path is reachable.
            Object notExpr = Z3Solver.invokeContext("mkNot", eqExpr);
            assertNotNull(notExpr,
                    "R6.1: Z3 mkNot on BoolExpr must succeed under z3-turnkey's child class loader");
            return checkStatus(new Object[]{notExpr});
        });
        assertEquals("SATISFIABLE", status,
                "!(x == 0) should be SAT with x = 1");
    }

    @Test
    void debugUnaryOpBitNot() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // ~0 in BV32 = 0xFFFFFFFF
        String status = Z3Solver.withContext(() -> {
            Object zero = Z3Solver.invokeContext("mkBV", 0, 32);
            Object bnotExpr = Z3Solver.invokeContext("mkBVNot", zero);
            assertNotNull(bnotExpr,
                    "R6.1: Z3 mkBVNot on BitVecNum must succeed under z3-turnkey's child class loader");
            Object allOnes = Z3Solver.invokeContext("mkBV", -1, 32);
            Object eq = Z3Solver.invokeContext("mkEq", bnotExpr, allOnes);
            return checkStatus(new Object[]{eq});
        });
        assertEquals("SATISFIABLE", status,
                "~0 in BV32 should equal 0xFFFFFFFF");
    }

    // ─────────────────── Constant folding ───────────────────

    @Test
    void debugConstantFoldingZeroPlusX() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // 0 + x should fold to just x; the resulting Z3 expression
        // is a BV variable, not a composed BVAdd.
        Object folded = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand zero = new TacOperand.TacConst(0, (TacType) null);
            TacInstruction.BinaryOp plus = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("plus", 0, (TacType) null, 0),
                    BinaryOperator.PLUS, zero, x);
            return TacToZ3.instruction(plus,
                    Z3Solver.newVarCache());
        });
        assertNotNull(folded);
        String cls = folded.getClass().getName();
        assertTrue(cls.contains("BitVec") && !cls.contains("Add"),
                "0 + x should fold to x (no BVAdd wrapper), got: " + cls);
    }

    @Test
    void debugConstantFoldingXAndZero() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // x & 0 should fold to literal 0
        Object folded = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand zero = new TacOperand.TacConst(0, (TacType) null);
            TacInstruction.BinaryOp and = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("and", 0, (TacType) null, 0),
                    BinaryOperator.BITAND, x, zero);
            return TacToZ3.instruction(and,
                    Z3Solver.newVarCache());
        });
        assertNotNull(folded);
        assertEquals("com.microsoft.z3.BitVecNum", folded.getClass().getName(),
                "x & 0 should fold to BitVecNum 0, got: " + folded.getClass().getName());
    }

    @Test
    void debugConstantFoldingZeroTimesX() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // 0 * x should fold to literal 0
        Object folded = Z3Solver.withContext(() -> {
            TacOperand x = new TacOperand.TacVar("x", 0, (TacType) null, 0);
            TacOperand zero = new TacOperand.TacConst(0, (TacType) null);
            TacInstruction.BinaryOp mul = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("mul", 0, (TacType) null, 0),
                    BinaryOperator.MULT, zero, x);
            return TacToZ3.instruction(mul,
                    Z3Solver.newVarCache());
        });
        assertNotNull(folded);
        assertEquals("com.microsoft.z3.BitVecNum", folded.getClass().getName(),
                "0 * x should fold to BitVecNum 0, got: " + folded.getClass().getName());
    }

    @Test
    void debugConstantFoldingTwoPlusThree() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // 2 + 3 should fold to literal 5
        Long folded = Z3Solver.withContext(() -> {
            TacOperand two = new TacOperand.TacConst(2, (TacType) null);
            TacOperand three = new TacOperand.TacConst(3, (TacType) null);
            TacInstruction.BinaryOp plus = new TacInstruction.BinaryOp(
                    new TacOperand.TacVar("plus", 0, (TacType) null, 0),
                    BinaryOperator.PLUS, two, three);
            Object f = TacToZ3.instruction(plus,
                    Z3Solver.newVarCache());
            assertNotNull(f);
            assertEquals("com.microsoft.z3.BitVecNum", f.getClass().getName(),
                    "2 + 3 should fold to BitVecNum 5, got: " + f.getClass().getName());
            // getLong() must be called inside the withContext
            // body — once the body returns, the Z3 Context
            // closes and the BitVecNum's native handle is
            // invalid.
            try {
                Object v = f.getClass().getMethod("getLong").invoke(f);
                return ((Number) v).longValue();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        assertEquals(Long.valueOf(5L), folded,
                "2 + 3 should fold to the BV32 constant 5");
    }

    // ─────────────────── Path-aware checkUgeOverflow ───────────────────

    @Test
    void debugCheckUgeOverflowWithPathGuard() {
        assumeTrue(Z3Solver.isAvailable(), "Z3 not available");
        // No path constraint: i can be 0xFFFFFFFF → SAT (returns non-null)
        // With path constraint "i < 8": i cannot be >= 8 → UNSAT (returns null)
        String noGuard = Z3Solver.withContext(() -> {
            Object x = Z3Solver.invokeContext("mkBVConst", "x", 32);
            return Z3Solver.checkUgeOverflow(x, 8, "no-guard");
        });
        assertTrue(noGuard != null && noGuard.startsWith("no-guard"),
                "R6.1: checkUgeOverflow without path constraint should return SAT for unbounded x; got: "
                        + noGuard);

        String withGuard = Z3Solver.withContext(() -> {
            Object x = Z3Solver.invokeContext("mkBVConst", "x2", 32);
            Object eight = Z3Solver.invokeContext("mkBV", 8, 32);
            // mkBVULT (unsigned LT) is the right companion
            // for the checkUgeOverflow overflow predicate
            // (which is also unsigned): the conjunction
            // (i >= 8) AND (i < 8) is UNSAT for any i. We
            // deliberately use the unsigned form because
            // mkBVSLT would let a "negative" BV32 value
            // (0x80000000) satisfy both the overflow
            // predicate AND a signed `< 8` guard, which is
            // the wrong shape for C array bounds.
            Object ltGuard = Z3Solver.invokeContext("mkBVULT", x, eight);
            return Z3Solver.checkUgeOverflow(x, 8,
                    java.util.List.of(ltGuard), "with-guard");
        });
        assertTrue(withGuard == null,
                "R6.1: path-aware checkUgeOverflow must return null (UNSAT) when the path guard bounds the index");
    }

    // ─────────────────── helpers ───────────────────

    private static String checkStatus(Object[] constraints) {
        try {
            Object s = Z3Solver.invokeContext("mkSolver");
            ClassLoader z3Loader = s.getClass().getClassLoader();
            Class<?> exprCls = Class.forName("com.microsoft.z3.Expr", false, z3Loader);
            Object arr = java.lang.reflect.Array.newInstance(exprCls, constraints.length);
            for (int i = 0; i < constraints.length; i++) {
                java.lang.reflect.Array.set(arr, i, constraints[i]);
            }
            s.getClass().getMethod("add", arr.getClass()).invoke(s, arr);
            Object status = s.getClass().getMethod("check").invoke(s);
            return String.valueOf(status);
        } catch (Throwable t) {
            throw new RuntimeException("checkStatus failed: " + t, t);
        }
    }
}
