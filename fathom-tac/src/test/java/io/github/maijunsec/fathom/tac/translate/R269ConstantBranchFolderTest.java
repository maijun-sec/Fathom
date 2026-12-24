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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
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
 * R269 — a branch on a file-scope constant must be folded into a literal.
 *
 * <p>A file-scope object with a constant initializer has one value for the
 * whole program, so exactly one of the branch's two arms never runs. When
 * the condition stays a variable in the TAC, nothing downstream can see
 * that: the merge block's Phi keeps the dead arm's incoming edge, the
 * merged value has two candidates, and every consumer that has to resolve
 * the merged value gives up. That is what turned the Juliet {@code goodG2B}
 * variants of the "05".."15" flow variants into false positives once the
 * TAC started emitting the merge Phi.</p>
 */
class R269ConstantBranchFolderTest {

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

    /** The condition of the first Branch of the function, or null. */
    private static TacOperand branchCondition(TacFunction f) {
        for (TacBasicBlock b : f.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Branch br) return br.condition();
            }
        }
        return null;
    }

    /** The labels of the blocks that are reachable from the entry. */
    private static List<String> branchTargets(TacFunction f) {
        for (TacBasicBlock b : f.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Branch br) {
                    List<String> out = new ArrayList<>();
                    out.add(br.trueLabel());
                    out.add(br.falseLabel());
                    return out;
                }
            }
        }
        return List.of();
    }

    @Test
    void aBranchOnAFileScopeConstantBecomesALiteral() {
        TacProgram prog = build(
                "static int flag = 0;\n"
              + "int f(void) { if (flag) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertNotNull(cond, "the function must have a branch");
        TacOperand.TacConst c = assertInstanceOf(TacOperand.TacConst.class, cond,
                "the condition must be folded into a literal, got " + cond);
        assertEquals(0L, ((Number) c.value()).longValue(),
                "the folded condition must carry the global's value");
    }

    @Test
    void aBranchOnATrueFileScopeConstantBecomesALiteral() {
        TacProgram prog = build(
                "static int flag = 1;\n"
              + "int f(void) { if (flag) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        TacOperand.TacConst c = assertInstanceOf(TacOperand.TacConst.class, cond,
                "the condition must be folded into a literal, got " + cond);
        assertEquals(1L, ((Number) c.value()).longValue(),
                "the folded condition must carry the global's value");
    }

    @Test
    void aLocalThatShadowsTheGlobalKeepsTheVariable() {
        // The local's value decides the branch, not the global's.
        TacProgram prog = build(
                "static int flag = 0;\n"
              + "int f(void) { int flag = 1; if (flag) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacVar.class, cond,
                "a shadowing local must keep the branch a variable, got " + cond);
    }

    @Test
    void aVolatileGlobalIsNotFolded() {
        // A volatile object may change under the programmer's feet, so its
        // value does not decide the branch.
        TacProgram prog = build(
                "static volatile int flag = 0;\n"
              + "int f(void) { if (flag) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacVar.class, cond,
                "a volatile global must keep the branch a variable, got " + cond);
    }

    @Test
    void aGlobalWithoutALiteralInitializerIsNotFolded() {
        TacProgram prog = build(
                "int other(void);\n"
              + "static int flag = other();\n"
              + "int f(void) { if (flag) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacVar.class, cond,
                "a global with a non-literal initializer must keep the branch a variable, got " + cond);
    }

    @Test
    void aBranchOnALocalVariableIsNotFolded() {
        TacProgram prog = build(
                "int f(int flag) { if (flag) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacVar.class, cond,
                "a parameter must keep the branch a variable, got " + cond);
    }

    @Test
    void theFoldKeepsTheTwoArmsOfTheBranch() {
        // Folding the condition must not change the CFG shape: both arms
        // are still there, only the condition became a literal.
        TacProgram prog = build(
                "static int flag = 0;\n"
              + "int f(void) { if (flag) { return 1; } return 0; }\n");
        TacFunction f = fn(prog, "f");
        List<String> targets = branchTargets(f);
        assertEquals(2, targets.size(), "the branch must still have two arms");
        assertTrue(targets.stream().allMatch(l -> l != null),
                "both arm labels must survive the fold, got " + targets);
    }

    @Test
    void aComparisonAgainstAFileScopeConstantBecomesALiteral() {
        // A const object cannot be modified after its definition, so the
        // comparison decides its branch at translation time. The Juliet
        // corpus writes this shape as `if (STATIC_CONST_FIVE == 5)`.
        TacProgram prog = build(
                "static const int five = 5;\n"
              + "int f(void) { if (five == 5) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacConst.class, cond,
                "a comparison against a file-scope constant must fold into a "
                + "literal, got " + cond);
    }

    @Test
    void aComparisonAgainstAShadowedConstantKeepsTheVariable() {
        // A local of the same name shadows the global, so the local's
        // value decides the comparison.
        TacProgram prog = build(
                "static const int five = 5;\n"
              + "int f(int c) { int five = c; if (five == 5) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacVar.class, cond,
                "a shadowing local must keep the comparison a runtime "
                + "operation, got " + cond);
    }

    @Test
    void aComparisonAgainstANeverAssignedGlobalBecomesALiteral() {
        // The corpus's own constants are not declared const, but they are
        // never assigned: "The variables below are not defined as const,
        // but are never assigned any other value, so a tool should be able
        // to identify that reads of these will always return their
        // initialized values."
        TacProgram prog = build(
                "static int five = 5;\n"
              + "int f(void) { if (five == 5) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacConst.class, cond,
                "a comparison against a never-assigned file-scope constant "
                + "must fold into a literal, got " + cond);
    }

    @Test
    void aComparisonAgainstAnAssignedGlobalKeepsTheVariable() {
        // A file-scope variable that is assigned somewhere is not a
        // constant: the value it is read with depends on the path.
        TacProgram prog = build(
                "static int five = 5;\n"
              + "void g(void) { five = 3; }\n"
              + "int f(void) { if (five == 5) { return 1; } return 0; }\n");
        TacOperand cond = branchCondition(fn(prog, "f"));
        assertInstanceOf(TacOperand.TacVar.class, cond,
                "an assigned file-scope variable must keep the comparison a "
                + "runtime operation, got " + cond);
    }
}
