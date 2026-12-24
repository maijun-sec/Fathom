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
 * R607 — merge Phi nodes at if/else join points.
 *
 * <p>Before R607 an {@code if}/{@code else} whose arms both assigned the
 * same variable produced <em>no</em> merge node: the join block simply
 * inherited whichever version was lowered last, so the other arm's value
 * was silently dropped. The R37 Phi pass that was supposed to fix this
 * had been disabled because the per-block def state was function-level
 * monotonic — a block-local definition leaked into the sibling branch,
 * so both incoming edges of the merge pointed at the same value.</p>
 *
 * <p>R607 makes the def state block-local (seeded from the CFG
 * predecessors) and re-enables the merge Phi.</p>
 */
class R607MergePhiTest {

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

    /** The merge Phi of the given block, or null. */
    private static TacInstruction.Phi phiIn(TacFunction f, String blockLabel) {
        for (TacBasicBlock b : f.blocks()) {
            if (!blockLabel.equals(b.label())) continue;
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Phi p) return p;
            }
        }
        return null;
    }

    /** The variable a block returns. */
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
    void ifElseMergeEmitsPhiWithBothArms() {
        TacProgram prog = build(
                "int f(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n");
        TacFunction f = fn(prog, "f");
        TacInstruction.Phi phi = phiIn(f, "if_merge_3");
        assertNotNull(phi, "the join block must carry a Phi");
        assertEquals(2, phi.incoming().size(),
                "the Phi must have one incoming per arm, got " + phi.incoming());
        List<String> labels = new ArrayList<>();
        phi.incoming().forEach(i -> labels.add(i.predecessorLabel()));
        assertTrue(labels.contains("if_then_1"), "incoming labels " + labels);
        assertTrue(labels.contains("if_else_2"), "incoming labels " + labels);
    }

    @Test
    void mergeReturnsThePhiResult() {
        // Pre-R607 the join returned the ELSE arm's value unconditionally.
        TacProgram prog = build(
                "int f(int c, int a, int b) { int r; if (c) { r = a; } else { r = b; } return r; }\n");
        TacFunction f = fn(prog, "f");
        TacInstruction.Phi phi = phiIn(f, "if_merge_3");
        assertNotNull(phi);
        assertEquals(phi.target().toString(), returnedVar(f, "if_merge_3"),
                "the join must return the Phi's target");
    }

    @Test
    void nestedIfElseBuildsNestedPhis() {
        TacProgram prog = build(
                "int f(int c, int a, int b, int d) { int r;"
              + " if (c) { r = a; } else if (d) { r = b; } else { r = 0; } return r; }\n");
        TacFunction f = fn(prog, "f");
        TacInstruction.Phi inner = phiIn(f, "if_merge_6");
        assertNotNull(inner, "the inner join must carry a Phi");
        TacInstruction.Phi outer = phiIn(f, "if_merge_3");
        assertNotNull(outer, "the outer join must carry a Phi");
        // The outer Phi's incoming from the inner join must be the inner
        // Phi's target — not a raw arm value.
        boolean wired = outer.incoming().stream()
                .anyMatch(i -> i.source().toString().equals(inner.target().toString()));
        assertTrue(wired, "outer Phi must take the inner Phi's target as an incoming");
    }

    @Test
    void branchLocalDefDoesNotLeakIntoSiblingBranch() {
        // The R37 leak: after `if (c) { data = "x"; }`, the else branch's
        // lookup of `data` used to resolve to the then branch's
        // `data_2` instead of the entry block's `data_1`.
        TacProgram prog = build(
                "int f(int c, char *p) { char *data = \"init\";"
              + " if (c) { data = \"then\"; } else { sink(data); } return 0; }\n");
        TacFunction f = fn(prog, "f");
        // Find the argument of the call in the else block.
        String argInElse = null;
        for (TacBasicBlock b : f.blocks()) {
            if (!"if_else_2".equals(b.label())) continue;
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Call call && !call.arguments().isEmpty()) {
                    argInElse = call.arguments().get(0).toString();
                }
            }
        }
        assertNotNull(argInElse, "expected a call in the else branch");
        // The entry block defines data_0; the then branch defines data_1.
        // The else branch must read data_0, not data_1.
        assertEquals("data_0", argInElse,
                "the else branch must read the entry block's definition");
    }

    @Test
    void loopCarriedValueSurvivesTheLoop() {
        // A loop's join must still see the value the loop body last
        // produced — the loop header's snapshot predates the body, so
        // the loop header's successors keep the function-level state.
        TacProgram prog = build(
                "int f(int n) { int s = 0; while (n > 0) { s += n; n--; } return s; }\n");
        TacFunction f = fn(prog, "f");
        String ret = returnedVar(f, "while_exit_3");
        assertNotNull(ret, "the loop exit must return a value");
        // The body defines s_1; the exit must NOT return the pre-loop s_0.
        assertTrue(!"s_0".equals(ret),
                "the loop exit returned the pre-loop value (" + ret + ")");
    }

    @Test
    void ternaryStillEmitsItsOwnPhi() {
        TacProgram prog = build("int f(int c, int a, int b) { return c ? a : b; }\n");
        TacFunction f = fn(prog, "f");
        boolean found = false;
        for (TacBasicBlock b : f.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Phi) found = true;
            }
        }
        assertTrue(found, "the ternary must still produce a Phi");
    }
}
