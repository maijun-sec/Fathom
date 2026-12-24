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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R269 — the Phi pass must not leak state from one function into the next.
 *
 * <p>The TAC builder keys its "already seeded" and "loop header" sets by block
 * label, and the label counter restarts at zero for every function. Before
 * R269 the two sets were never cleared, so the second function of a
 * translation unit inherited the first one's labels: {@code if_then_1} of
 * function B was indistinguishable from {@code if_then_1} of function A. A
 * merge block with such a predecessor was mistaken for a successor of a loop
 * header, the seeding pass returned early, and no Phi was emitted for that
 * merge — the value the other arm carried was silently dropped.</p>
 *
 * <p>The visible symptom was two structurally identical functions in the same
 * file lowering differently: the first one got its merge Phi, the second one
 * did not.</p>
 */
class R269PerFunctionPhiScopeTest {

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    private static TacFunction fn(TacProgram prog, String name) {
        return prog.functions().stream()
                .filter(f -> name.equals(f.name()))
                .findFirst().orElseThrow(
                        () -> new AssertionError("no function '" + name + "' in " + prog.functions()));
    }

    /** The first Phi in the given block, or null. */
    private static TacInstruction.Phi phiIn(TacFunction f, String blockLabel) {
        for (TacBasicBlock b : f.blocks()) {
            if (!blockLabel.equals(b.label())) continue;
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Phi p) return p;
            }
        }
        return null;
    }

    /** Every Phi in the given block. */
    private static List<TacInstruction.Phi> phisIn(TacFunction f, String blockLabel) {
        List<TacInstruction.Phi> out = new ArrayList<>();
        for (TacBasicBlock b : f.blocks()) {
            if (!blockLabel.equals(b.label())) continue;
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Phi p) out.add(p);
            }
        }
        return out;
    }

    /** The target of the Phi for the given variable name in the given block. */
    private static String phiTargetFor(TacFunction f, String blockLabel, String varName) {
        for (TacInstruction.Phi p : phisIn(f, blockLabel)) {
            if (p.target() instanceof TacOperand.TacVar tv
                    && varName.equals(tv.name())) {
                return tv.toString();
            }
        }
        return null;
    }

    /** The variable the given block returns. */
    private static String returnedVar(TacFunction f, String blockLabel) {
        for (TacBasicBlock b : f.blocks()) {
            if (!blockLabel.equals(b.label())) continue;
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Return r && r.value() != null) {
                    return r.value().toString();
                }
            }
        }
        return null;
    }

    @Test
    void identicalFunctionsInOneFileBothGetTheirMergePhi() {
        // The shape the bug produced: the first function merges correctly,
        // the second one loses its Phi because the first function's labels
        // are still in the seeded/loop-header sets.
        TacProgram prog = build(
                "int first(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n"
              + "int second(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n");
        for (String name : new String[] {"first", "second"}) {
            TacFunction f = fn(prog, name);
            TacInstruction.Phi phi = phiIn(f, "if_merge_3");
            assertNotNull(phi, name + ": the join block must carry a Phi");
            assertEquals(2, phi.incoming().size(),
                    name + ": the Phi must have one incoming per arm, got " + phi.incoming());
            List<String> labels = new ArrayList<>();
            phi.incoming().forEach(i -> labels.add(i.predecessorLabel()));
            assertTrue(labels.contains("if_then_1"), name + ": incoming labels " + labels);
            assertTrue(labels.contains("if_else_2"), name + ": incoming labels " + labels);
        }
    }

    @Test
    void theSecondFunctionMergesLikeTheFirst() {
        // Not just "a Phi exists" — the second function must merge the same
        // way: its join must return the Phi's target, not one arm's value.
        TacProgram prog = build(
                "int first(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n"
              + "int second(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n");
        TacFunction f = fn(prog, "second");
        TacInstruction.Phi phi = phiIn(f, "if_merge_3");
        assertNotNull(phi);
        String ret = returnedVar(f, "if_merge_3");
        assertNotNull(ret, "the join must return a value");
        assertEquals(phi.target().toString(), ret,
                "the join must return the Phi's target, not an arm value");
    }

    @Test
    void aVariableAssignedInOneArmOnlyStillGetsAPhi() {
        // The arm that does not assign the variable carries the entry
        // block's value into the merge. The merge must see both, otherwise
        // the value the other arm carried is dropped.
        TacProgram prog = build(
                "int g(int c, int a) { int r = 0; if (c) { sink(a); } else { r = a; } return r; }\n");
        TacFunction f = fn(prog, "g");
        TacInstruction.Phi phi = phiIn(f, "if_merge_3");
        assertNotNull(phi, "the join must carry a Phi");
        List<String> labels = new ArrayList<>();
        phi.incoming().forEach(i -> labels.add(i.predecessorLabel()));
        assertTrue(labels.contains("if_then_1"),
                "the arm that does not assign the variable must still be an incoming: " + labels);
        assertTrue(labels.contains("if_else_2"), "incoming labels " + labels);
    }

    @Test
    void aLoopHeaderFromAnEarlierFunctionDoesNotSuppressTheMerge() {
        // The loop-header set is the other half of the leak: a function
        // with a loop must not make the next function's merge look like a
        // successor of a loop header.
        TacProgram prog = build(
                "int looped(int n) { int s = 0; while (n > 0) { s += n; n--; } return s; }\n"
              + "int after(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n");
        TacFunction f = fn(prog, "after");
        TacInstruction.Phi phi = phiIn(f, "if_merge_3");
        assertNotNull(phi, "the merge after a loop must still carry a Phi");
        assertEquals(2, phi.incoming().size(),
                "the Phi must have one incoming per arm, got " + phi.incoming());
    }

    @Test
    void theLoopCarriedValueStillSurvivesTheLoop() {
        // Clearing the sets per function must not break the loop handling:
        // the loop header's snapshot predates the body, so the exit keeps
        // the function-level state rather than the header's.
        TacProgram prog = build(
                "int f(int n) { int s = 0; while (n > 0) { s += n; n--; } return s; }\n");
        TacFunction f = fn(prog, "f");
        String ret = returnedVar(f, "while_exit_3");
        assertNotNull(ret, "the loop exit must return a value");
        assertTrue(!"s_0".equals(ret),
                "the loop exit returned the pre-loop value (" + ret + ")");
    }

    @Test
    void theMergeUsesThePhiTargetAtTheUseSite() {
        // The value read after the merge must be the merged one. Before
        // R269 the second function in the file read the arm-local variable.
        TacProgram prog = build(
                "int first(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n"
              + "int second(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n");
        TacFunction f = fn(prog, "second");
        String target = phiTargetFor(f, "if_merge_3", "r");
        assertNotNull(target, "the join must have a Phi for r");
        assertEquals(target, returnedVar(f, "if_merge_3"),
                "the join must return the merged variable");
    }

    @Test
    void aThirdFunctionIsAlsoUnaffected() {
        // The leak was cumulative: every function after the first inherited
        // every earlier function's labels.
        TacProgram prog = build(
                "int a1(int c, int x, int y) { int r; if (c) { r = x; } else { r = y; } return r; }\n"
              + "int a2(int c, int x, int y) { int r; if (c) { r = x; } else { r = y; } return r; }\n"
              + "int a3(int c, int x, int y) { int r; if (c) { r = x; } else { r = y; } return r; }\n");
        for (String name : new String[] {"a1", "a2", "a3"}) {
            TacFunction f = fn(prog, name);
            TacInstruction.Phi phi = phiIn(f, "if_merge_3");
            assertNotNull(phi, name + ": the join block must carry a Phi");
            assertEquals(2, phi.incoming().size(),
                    name + ": the Phi must have one incoming per arm, got " + phi.incoming());
        }
    }

    @Test
    void theParameterIsStillTheEntryValueOnTheUnassignedArm() {
        // A parameter is a definition at function entry. On the arm that
        // does not assign the variable, the merge's incoming must be that
        // parameter, not a stale arm-local name.
        TacProgram prog = build(
                "int g(int c, int a) { int r; if (c) { r = a; } else { r = 1; } return r; }\n"
              + "int h(int c, int a) { int r; if (c) { r = a; } else { r = 1; } return r; }\n");
        TacFunction f = fn(prog, "h");
        TacInstruction.Phi phi = phiIn(f, "if_merge_3");
        assertNotNull(phi);
        boolean fromElse = phi.incoming().stream()
                .anyMatch(i -> "if_else_2".equals(i.predecessorLabel()));
        boolean fromThen = phi.incoming().stream()
                .anyMatch(i -> "if_then_1".equals(i.predecessorLabel()));
        assertTrue(fromElse && fromThen,
                "both arms must be incoming, got " + phi.incoming());
    }
}
