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

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/**
 * R198: regression test that locks in the Z3 method-name
 * correctness fix from R192 (SHR / SHL camelCase → ALL-CAPS) and
 * the R197 audit (no other R192-class silent drops). Every
 * {@code mkBV*} / {@code mk*} method invoked through the
 * reflective wrappers in {@link Z3Solver} and {@link TacToZ3}
 * is probed here; if any of them return null (which means
 * "Z3 context call failed"), the test fails.
 *
 * <p>Pre-R192 the SHR / SHL probes would silently return null
 * and every CWE-190 / CWE-191 finding whose Z3 formula needed
 * a shift op would be dropped. R198 exercises every BinaryOp
 * shape we care about so a future Z3 method-name typo would
 * be caught immediately rather than silently dropping findings.</p>
 */
class R198Z3MethodNameRegressionTest {

    @Test
    void r198_z3BinaryOpMethods_allResolveNonNull() {
        assumeTrue(Z3Solver.isAvailable(),
                "Z3 not on classpath; install z3-turnkey or set up com.microsoft.z3");
        Boolean ok = Z3Solver.withContext(() -> {
            Object a = Z3Solver.invokeContext("mkBV", 1, 32);
            Object b = Z3Solver.invokeContext("mkBV", 2, 32);
            assertNotNull(a, "mkBV(1, 32)");
            assertNotNull(b, "mkBV(2, 32)");

            // Every BinaryOp Z3 method that TacToZ3 looks up
            // (R192 + R197 audit list). Each must resolve to a
            // non-null Z3 expression; null here means
            // "method-not-found in Z3 4.14 API" which is exactly
            // the R192 class of leak.
            Map<String, Object> probe = new LinkedHashMap<>();
            probe.put("mkBVAdd",    Z3Solver.invokeContext("mkBVAdd",    a, b));
            probe.put("mkBVSub",    Z3Solver.invokeContext("mkBVSub",    a, b));
            probe.put("mkBVMul",    Z3Solver.invokeContext("mkBVMul",    a, b));
            probe.put("mkBVSDiv",   Z3Solver.invokeContext("mkBVSDiv",   b, a));
            probe.put("mkBVSMod",   Z3Solver.invokeContext("mkBVSMod",   b, a));
            probe.put("mkBVAND",    Z3Solver.invokeContext("mkBVAND",    a, b));
            probe.put("mkBVOR",     Z3Solver.invokeContext("mkBVOR",     a, b));
            probe.put("mkBVXOR",    Z3Solver.invokeContext("mkBVXOR",    a, b));
            // R192 fix: ALL-CAPS shift ops
            probe.put("mkBVSHL",    Z3Solver.invokeContext("mkBVSHL",    a, b));
            probe.put("mkBVASHR",   Z3Solver.invokeContext("mkBVASHR",   a, b));
            probe.put("mkBVNot",    Z3Solver.invokeContext("mkBVNot",    a));
            probe.put("mkBVSLT",    Z3Solver.invokeContext("mkBVSLT",    a, b));
            probe.put("mkBVSLE",    Z3Solver.invokeContext("mkBVSLE",    a, b));
            probe.put("mkBVSGT",    Z3Solver.invokeContext("mkBVSGT",    a, b));
            probe.put("mkBVSGE",    Z3Solver.invokeContext("mkBVSGE",    a, b));
            probe.put("mkBVULT",    Z3Solver.invokeContext("mkBVULT",    a, b));
            probe.put("mkBVUGT",    Z3Solver.invokeContext("mkBVUGT",    a, b));
            probe.put("mkBVUGE",    Z3Solver.invokeContext("mkBVUGE",    a, b));
            probe.put("mkEq",       Z3Solver.invokeContext("mkEq",       a, b));
            probe.put("mkNot",      Z3Solver.invokeContext("mkNot",      Z3Solver.invokeContext("mkEq", a, b)));

            StringBuilder bad = new StringBuilder();
            for (Map.Entry<String, Object> e : probe.entrySet()) {
                if (e.getValue() == null) {
                    if (bad.length() > 0) bad.append(", ");
                    bad.append(e.getKey());
                }
            }
            return bad.length() == 0;
        });
        assertTrue(Boolean.TRUE.equals(ok),
                "Z3 method(s) returned null (R192-class leak)");
    }

    @Test
    void r198_z3LogicalAndOr_varargsResolveNonNull() {
        // R197 fix: the LOGICAL_AND / LOGICAL_OR short-circuit fold
        // in TacToZ3 calls isZ3True / isZ3False to detect a
        // constant BoolExpr and skip the mkAnd / mkOr call. R198
        // confirms the underlying varargs mkAnd / mkOr methods
        // resolve (so the fold path itself isn't broken).
        assumeTrue(Z3Solver.isAvailable(),
                "Z3 not on classpath; install z3-turnkey or set up com.microsoft.z3");
        Boolean ok = Z3Solver.withContext(() -> {
            Object trueBv = Z3Solver.invokeContext("mkTrue");
            Object falseBv = Z3Solver.invokeContext("mkFalse");
            assertNotNull(trueBv, "mkTrue()");
            assertNotNull(falseBv, "mkFalse()");

            // mkAnd / mkOr take BoolExpr varargs; both true and
            // false are BoolExpr. mkAnd(true, true) and
            // mkOr(false, false) must be non-null (i.e. the
            // methods exist in Z3 4.14 and the varargs dispatch
            // can find them). The R197 short-circuit fold lives
            // above this layer in TacToZ3.
            Object andExpr = Z3Solver.invokeVarargsContext("mkAnd",
                    List.of(trueBv, trueBv));
            Object orExpr = Z3Solver.invokeVarargsContext("mkOr",
                    List.of(falseBv, falseBv));
            return andExpr != null && orExpr != null;
        });
        assertTrue(Boolean.TRUE.equals(ok),
                "mkAnd / mkOr varargs returned null (Z3 method missing)");
    }

    @Test
    void r198_tacToZ3_binaryOp_allOpsReturnNonNull() {
        // Higher-level smoke test: build every BinaryOp we care
        // about, run through TacToZ3.instruction, and assert
        // non-null. Catches the R192 class of bug at the layer
        // where it actually mattered (TAC IR -> Z3).
        assumeTrue(Z3Solver.isAvailable(),
                "Z3 not on classpath; install z3-turnkey or set up com.microsoft.z3");
        Boolean ok = Z3Solver.withContext(() -> {
            Map<String, Object> varCache = Z3Solver.newVarCache();
            TacOperand.TacVar x = new TacOperand.TacVar("x", 0, null, 0);
            Object xExpr = Z3Solver.translateOperand(x, varCache);
            assertNotNull(xExpr, "translateOperand(x)");
            varCache.put(x.name() + "_" + x.version(), xExpr);

            Map<BinaryOperator, TacOperand> probe = new LinkedHashMap<>();
            probe.put(BinaryOperator.PLUS,   new TacOperand.TacConst(1, (TacType) null));
            probe.put(BinaryOperator.MINUS,  new TacOperand.TacConst(1, (TacType) null));
            probe.put(BinaryOperator.MULT,   new TacOperand.TacConst(2, (TacType) null));
            probe.put(BinaryOperator.DIV,    new TacOperand.TacConst(2, (TacType) null));
            probe.put(BinaryOperator.MOD,    new TacOperand.TacConst(2, (TacType) null));
            probe.put(BinaryOperator.BITAND, new TacOperand.TacConst(7, (TacType) null));
            probe.put(BinaryOperator.BITOR,  new TacOperand.TacConst(7, (TacType) null));
            probe.put(BinaryOperator.BITXOR, new TacOperand.TacConst(7, (TacType) null));
            probe.put(BinaryOperator.SHL,    new TacOperand.TacConst(2, (TacType) null));
            probe.put(BinaryOperator.SHR,    new TacOperand.TacConst(2, (TacType) null));

            StringBuilder bad = new StringBuilder();
            for (Map.Entry<BinaryOperator, TacOperand> e : probe.entrySet()) {
                TacOperand.TacVar target = new TacOperand.TacVar("t", 0, null, 0);
                TacInstruction.BinaryOp insn = new TacInstruction.BinaryOp(
                        target, e.getKey(), x, e.getValue());
                Object result = TacToZ3.instruction(insn, varCache);
                if (result == null) {
                    if (bad.length() > 0) bad.append(", ");
                    bad.append(e.getKey());
                }
            }
            return bad.length() == 0;
        });
        assertTrue(Boolean.TRUE.equals(ok),
                "TacToZ3.instruction returned null for some BinaryOp");
    }
}
