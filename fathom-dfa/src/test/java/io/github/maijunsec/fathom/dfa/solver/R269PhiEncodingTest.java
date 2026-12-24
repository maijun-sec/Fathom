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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R269: the Z3 translation of a merge {@link TacInstruction.Phi}.
 *
 * <p>Before R269 the translator had no case for a Phi and returned
 * null, so every caller dropped the definition constraint of a
 * merged variable: the variable stayed a free bit-vector in the
 * formula and Z3 was free to pick any value for it. The canonical
 * damage was a CWE-191 underflow finding on
 * {@code data = -2; result = data * 2} once the TAC started
 * emitting the merge Phi that the join really has.</p>
 *
 * <p>The encoding is the standard one: a fresh boolean selector per
 * incoming edge and a chain of {@code mkITE} terms. This test pins
 * the property that matters &mdash; the merged value is one of the
 * incoming values, not a third one.</p>
 */
class R269PhiEncodingTest {

    private static final String SOURCE_DECL =
            "extern void printLine(const char *);\n";

    private static TacFunction buildFunction(String body) {
        String program = SOURCE_DECL + body;
        IASTTranslationUnit tu = TacDemo.parse(program);
        TacProgram prog = new TacBuilder().build(tu);
        assertNotNull(prog.functions().get(0), "no function built");
        return prog.functions().get(0);
    }

    private static TacInstruction.Phi findPhi(TacFunction fn) {
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Phi p) return p;
            }
        }
        return null;
    }

    /** The instruction that defines {@code v}. */
    private static TacInstruction findDef(TacFunction fn,
                                         TacOperand.TacVar v) {
        for (var block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = null;
                if (ins instanceof TacInstruction.Assign a) {
                    target = a.target();
                } else if (ins instanceof TacInstruction.BinaryOp b) {
                    target = b.target();
                } else if (ins instanceof TacInstruction.UnaryOp u) {
                    target = u.target();
                }
                if (target instanceof TacOperand.TacVar tv
                        && tv.name().equals(v.name())
                        && tv.version() == v.version()) {
                    return ins;
                }
            }
        }
        return null;
    }

    @Test
    void phiTranslatesToAnIteOverItsIncomingValues() {
        assumeTrue(Z3Solver.isAvailable(),
                "Z3 not on classpath; install z3-turnkey or set up com.microsoft.z3");
        TacFunction fn = buildFunction("""
                void f() {
                    int data = -1;
                    if (5 != 5) {
                        printLine("dead");
                    } else {
                        data = 7;
                    }
                    int r = 100 / data;
                }
                """);
        TacInstruction.Phi phi = findPhi(fn);
        assertNotNull(phi, "the join must produce a merge Phi");

        Boolean ok = Z3Solver.withContext(() -> {
            Map<String, Object> varCache = TacToZ3.newVarCache();
            Object phiValue = TacToZ3.instruction(phi, varCache);
            if (phiValue == null) return false;
            // The translation has to be a conditional expression,
            // not a bare variable.
            if (!String.valueOf(phiValue).contains("ite")) return false;

            List<Object> constraints = new ArrayList<>();
            // Tie every incoming value to its own definition, the
            // way the definition chain does.
            for (TacInstruction.Phi.Incoming inc : phi.incoming()) {
                if (!(inc.source() instanceof TacOperand.TacVar src)) {
                    continue;
                }
                TacInstruction def = findDef(fn, src);
                if (def == null) return false;
                Object defValue = TacToZ3.instruction(def, varCache);
                Object lhs = TacToZ3.operand(src, varCache);
                Object eq = Z3Solver.invokeContext("mkEq", lhs, defValue);
                if (eq == null) return false;
                constraints.add(eq);
            }
            // A third value must be impossible: the merged variable
            // is one of -1 and 7, never 99.
            Object third = Z3Solver.invokeContext("mkBV", 99, 32);
            Object eq3 = Z3Solver.invokeContext("mkEq", phiValue, third);
            if (eq3 == null) return false;
            constraints.add(eq3);

            Z3Solver.SolverResult r = Z3Solver.check(
                    constraints.toArray());
            return r.isUnsat();
        });
        assertTrue(Boolean.TRUE.equals(ok),
                "the merged variable must not be able to take a value "
                        + "outside its incoming values");
    }

    @Test
    void phiTranslationIsCachedPerQuery() {
        assumeTrue(Z3Solver.isAvailable(),
                "Z3 not on classpath; install z3-turnkey or set up com.microsoft.z3");
        TacFunction fn = buildFunction("""
                void f() {
                    int data = -1;
                    if (5 != 5) {
                        printLine("dead");
                    } else {
                        data = 7;
                    }
                    int r = 100 / data;
                }
                """);
        TacInstruction.Phi phi = findPhi(fn);
        assertNotNull(phi, "the join must produce a merge Phi");

        Boolean same = Z3Solver.withContext(() -> {
            Map<String, Object> varCache = TacToZ3.newVarCache();
            Object first = TacToZ3.instruction(phi, varCache);
            Object second = TacToZ3.instruction(phi, varCache);
            return first != null && first == second;
        });
        assertTrue(Boolean.TRUE.equals(same),
                "the same Phi must translate to the same expression "
                        + "within one query");
    }
}
