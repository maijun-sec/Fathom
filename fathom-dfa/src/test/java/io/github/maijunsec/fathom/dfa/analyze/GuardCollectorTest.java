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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R34 unit tests for {@link GuardCollector}. The collector
 * is the input side of the Z3 path-aware FP suppression
 * pipeline; tests here exercise the CFG walk that turns
 * a {@code if (data &lt; CHAR_MAX)} Branch into a
 * {@link SuspiciousPath.PathCondition} that Z3 can AND
 * into its overflow hypothesis.
 */
class GuardCollectorTest {

    private static TacFunction firstFn(String src) {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        return prog.functions().get(0);
    }

    /** Find the LAST BinaryOp in {@code fn} (the "sink" for
     *  the path collector). Tests use programs where the
     *  last BinaryOp is the one inside the guarded body;
     *  the guard BinaryOp is the first one. */
    private static TacInstruction.BinaryOp lastBinop(TacFunction fn) {
        TacInstruction.BinaryOp last = null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo) last = bo;
            }
        }
        if (last == null) throw new AssertionError("no BinaryOp in " + fn.name());
        return last;
    }

    // ---------------------------------------------------------------
    // 1. classic Juliet CWE-190 goodB2G pattern
    // ---------------------------------------------------------------
    @Test
    void collectsGuardForIntLessThanConstant() {
        String src = "void f() {\n"
                   + "    int data = 0;\n"
                   + "    if (data < 100) {\n"
                   + "        int result = data + 1;\n"
                   + "    }\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacInstruction.BinaryOp sink = lastBinop(fn);
        List<SuspiciousPath.PathCondition> conds =
                GuardCollector.collectFor(fn, sink, Set.of("data"));
        assertFalse(conds.isEmpty(),
                "expected at least one path condition from the `if (data < 100)` Branch");
        boolean dataConstrained = conds.stream()
                .anyMatch(pc -> pc.lhs().name().equals("data"));
        assertTrue(dataConstrained,
                "expected a PathCondition for data, got: " + conds);
    }

    // ---------------------------------------------------------------
    // 2. no guard → empty list (sound — fall through to old behaviour)
    // ---------------------------------------------------------------
    @Test
    void noGuardYieldsEmpty() {
        String src = "void f() {\n"
                   + "    int data = 0;\n"
                   + "    int result = data + 1;\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacInstruction.BinaryOp binop = lastBinop(fn);
        List<SuspiciousPath.PathCondition> conds =
                GuardCollector.collectFor(fn, binop, Set.of("data"));
        assertTrue(conds.isEmpty(),
                "no guard should yield empty list, got: " + conds);
    }

    // ---------------------------------------------------------------
    // 3. the guard `data != 0` for divide-by-zero
    // ---------------------------------------------------------------
    @Test
    void collectsNeGuardForDivisor() {
        String src = "void f() {\n"
                   + "    int data = 0;\n"
                   + "    if (data != 0) {\n"
                   + "        int q = 100 / data;\n"
                   + "    }\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacInstruction.BinaryOp div = lastBinop(fn);
        List<SuspiciousPath.PathCondition> conds =
                GuardCollector.collectFor(fn, div, Set.of("data"));
        assertFalse(conds.isEmpty(), "expected `data != 0` guard");
    }

    // ---------------------------------------------------------------
    // 4. guarded via single-var form
    // ---------------------------------------------------------------
    @Test
    void singleVarConvenienceOverload() {
        String src = "void f() {\n"
                   + "    int data = 0;\n"
                   + "    if (data < 50) {\n"
                   + "        int r = data + 2;\n"
                   + "    }\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacInstruction.BinaryOp binop = lastBinop(fn);
        io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar dataVar =
                new io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar("data", 0, (io.github.maijunsec.fathom.tac.ir.TacType) null);
        List<SuspiciousPath.PathCondition> conds =
                GuardCollector.collectFor(fn, binop, dataVar);
        assertNotNull(conds);
    }

    // ---------------------------------------------------------------
    // 5. the comparison constant is captured (e.g. 127 for CHAR_MAX)
    // ---------------------------------------------------------------
    @Test
    void guardRhsConstantIsPreserved() {
        String src = "void f() {\n"
                   + "    int data = 0;\n"
                   + "    if (data < 127) {\n"
                   + "        int r = data + 1;\n"
                   + "    }\n"
                   + "}\n";
        TacFunction fn = firstFn(src);
        TacInstruction.BinaryOp binop = lastBinop(fn);
        List<SuspiciousPath.PathCondition> conds =
                GuardCollector.collectFor(fn, binop, Set.of("data"));
        assertFalse(conds.isEmpty());
        boolean found127 = conds.stream().anyMatch(pc ->
                pc.lhs().name().equals("data")
                        && pc.rhs() == 127L);
        assertTrue(found127, "expected a data < 127 condition, got: " + conds);
    }

    // ---------------------------------------------------------------
    // 6. null / empty inputs are safe
    // ---------------------------------------------------------------
    @Test
    void nullInputsReturnEmpty() {
        TacFunction fn = firstFn("void f() {}\n");
        assertTrue(GuardCollector.collectFor(null, null, (io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar) null)
                .isEmpty());
        assertTrue(GuardCollector.collectFor(fn, null, "x").isEmpty());
        assertTrue(GuardCollector.collectFor(fn, null, Set.of("x")).isEmpty());
    }
}
