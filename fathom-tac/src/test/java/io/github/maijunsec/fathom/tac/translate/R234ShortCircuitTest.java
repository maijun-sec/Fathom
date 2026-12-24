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
package io.github.maijunsec.fathom.tac.translate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R234 &mdash; the logical operators short-circuit.
 *
 * <p>{@code a && b} does not evaluate {@code b} when {@code a} is
 * false.  Lowered as a straight-line binary operation, that is lost,
 * and with it the whole point of writing the guard: the dereference
 * inside {@code b} becomes reachable on a path where the guard does
 * not hold, so every "the pointer is checked first" pattern reports a
 * null dereference that cannot happen.</p>
 *
 * <p>The lowering is a branch plus a merge, the same shape a
 * conditional expression uses.  These tests pin the shape, because the
 * shape is what the guard machinery reads: the dereference has to sit
 * behind the branch that carries the comparison.</p>
 */
class R234ShortCircuitTest {

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    private static TacFunction function(TacProgram prog, String name) {
        for (TacFunction fn : prog.functions()) {
            if (fn.name().equals(name)) return fn;
        }
        throw new AssertionError("no function named " + name + " in "
                + prog.functions().stream().map(TacFunction::name).toList());
    }

    private static TacBasicBlock block(TacFunction fn, String label) {
        for (TacBasicBlock b : fn.blocks()) {
            if (b.label().equals(label)) return b;
        }
        throw new AssertionError("no block labelled " + label + " in "
                + fn.blocks().stream().map(TacBasicBlock::label).toList());
    }

    private static List<TacInstruction> instructions(TacFunction fn) {
        List<TacInstruction> out = new ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) out.addAll(b.instructions());
        return out;
    }

    // ─────────────────────────── && ───────────────────────────

    @Test
    void andDoesNotEvaluateTheRightOperandWhenTheLeftIsFalse() {
        TacProgram prog = build(String.join("\n",
                "int f(int *p) {",
                "  if (p != 0 && *p == 1) { return 1; }",
                "  return 0;",
                "}"));
        TacFunction fn = function(prog, "f");

        // The logical operator itself is gone: there is no straight-line
        // binary operation that evaluates both operands.
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.BinaryOp bo) {
                assertFalse(bo.op() == BinaryOperator.LOGICAL_AND,
                        "the logical operator must not be lowered to a binary "
                                + "operation: " + bo);
            }
        }

        // The dereference sits behind a branch.
        TacInstruction.Branch branch = null;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Branch b) {
                branch = b;
                break;
            }
        }
        assertNotNull(branch, "the short circuit must produce a branch");

        TacBasicBlock rhs = block(fn, branch.trueLabel());
        boolean loadInRhs = false;
        for (TacInstruction ins : rhs.instructions()) {
            if (ins instanceof TacInstruction.Load) loadInRhs = true;
        }
        assertTrue(loadInRhs,
                "the right operand must be in the block the branch reaches when "
                        + "the left one held; it was in " + describe(fn));
    }

    @Test
    void andProducesAMergeWithTheTwoResults() {
        TacProgram prog = build(String.join("\n",
                "int f(int a, int b) {",
                "  int r = a && b;",
                "  return r;",
                "}"));
        TacFunction fn = function(prog, "f");

        TacInstruction.Phi phi = null;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Phi p) {
                phi = p;
                break;
            }
        }
        assertNotNull(phi, "the result of && is a merge of two values: "
                + describe(fn));
        assertEquals(2, phi.incoming().size(),
                "the merge has one arm per side of the branch");
    }

    // ─────────────────────────── || ───────────────────────────

    @Test
    void orDoesNotEvaluateTheRightOperandWhenTheLeftIsTrue() {
        TacProgram prog = build(String.join("\n",
                "int f(int *p) {",
                "  if (p == 0 || *p == 1) { return 1; }",
                "  return 0;",
                "}"));
        TacFunction fn = function(prog, "f");

        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.BinaryOp bo) {
                assertFalse(bo.op() == BinaryOperator.LOGICAL_OR,
                        "the logical operator must not be lowered to a binary "
                                + "operation: " + bo);
            }
        }

        TacInstruction.Branch branch = null;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Branch b) {
                branch = b;
                break;
            }
        }
        assertNotNull(branch, "the short circuit must produce a branch");

        // For "||" the right operand is reached on the FALSE edge of
        // the branch: the left operand being true already decides the
        // result.
        TacBasicBlock rhs = block(fn, branch.falseLabel());
        boolean loadInRhs = false;
        for (TacInstruction ins : rhs.instructions()) {
            if (ins instanceof TacInstruction.Load) loadInRhs = true;
        }
        assertTrue(loadInRhs,
                "the right operand must be in the block the branch reaches when "
                        + "the left one did not hold; it was in " + describe(fn));
    }

    // ───────────────────── the value of the operator ─────────────────────

    @Test
    void theResultIsZeroOrOne() {
        TacProgram prog = build(String.join("\n",
                "int f(int a, int b) {",
                "  int r = a && b;",
                "  return r;",
                "}"));
        TacFunction fn = function(prog, "f");

        // The skipped arm contributes a constant: 0 for "&&", 1 for "||".
        boolean sawConstant = false;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Phi phi) {
                for (TacInstruction.Phi.Incoming in : phi.incoming()) {
                    if (in.source() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst c
                            && c.value() instanceof Long v
                            && (v == 0L || v == 1L)) {
                        sawConstant = true;
                    }
                }
            }
        }
        assertTrue(sawConstant,
                "the skipped arm of the merge is a 0/1 constant: " + describe(fn));
    }

    private static String describe(TacFunction fn) {
        StringBuilder sb = new StringBuilder();
        for (TacBasicBlock b : fn.blocks()) {
            sb.append('\n').append(b.label()).append(':');
            for (TacInstruction ins : b.instructions()) {
                sb.append("\n    ").append(ins);
            }
        }
        return sb.toString();
    }
}
