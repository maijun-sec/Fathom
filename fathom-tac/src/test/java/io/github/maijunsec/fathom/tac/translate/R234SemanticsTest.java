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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R234 &mdash; the semantics that were flattened into something else.
 *
 * <p>Three constructs were lowered into a shape that no longer said
 * what the source said:</p>
 *
 * <ul>
 *   <li>a compound assignment to anything but a plain variable lost
 *       the old value <em>and</em> the write;</li>
 *   <li>a {@code continue} inside a {@code switch} left the switch
 *       instead of continuing the enclosing loop;</li>
 *   <li>a {@code case} on a character constant was read as
 *       {@code case 0}.</li>
 * </ul>
 */
class R234SemanticsTest {

    private static TacProgram build(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.TacDemo.parse(source);
        return new TacBuilder().build(tu);
    }

    private static TacFunction function(TacProgram prog, String name) {
        for (TacFunction fn : prog.functions()) {
            if (fn.name().equals(name)) return fn;
        }
        throw new AssertionError("no function named " + name);
    }

    private static List<TacInstruction> instructions(TacFunction fn) {
        List<TacInstruction> out = new ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) out.addAll(b.instructions());
        return out;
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

    // ───────────────────── compound assignment ─────────────────────

    @Test
    void compoundAssignmentToAnElementKeepsTheOldValue() {
        TacProgram prog = build(String.join("\n",
                "void f(int *buf, int i) {",
                "  buf[i] += 3;",
                "}"));
        TacFunction fn = function(prog, "f");

        // The old value has to be read ...
        boolean reads = false;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Load) reads = true;
        }
        assertTrue(reads,
                "a compound assignment has to read the old value: " + describe(fn));

        // ... combined with the right operand ...
        boolean combines = false;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS) {
                combines = true;
                assertTrue(bo.left() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar,
                        "the left operand of the addition is the old value: " + bo);
            }
        }
        assertTrue(combines,
                "the compound assignment has to combine the old value with the "
                        + "right one: " + describe(fn));

        // ... and written back.
        boolean writes = false;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Store) writes = true;
        }
        assertTrue(writes,
                "the result of the compound assignment has to be written back: "
                        + describe(fn));
    }

    @Test
    void compoundAssignmentToAVariableKeepsTheOldValue() {
        TacProgram prog = build(String.join("\n",
                "void f(int x) {",
                "  x += 3;",
                "}"));
        TacFunction fn = function(prog, "f");

        boolean combines = false;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.BinaryOp bo
                    && bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.PLUS) {
                combines = true;
            }
        }
        assertTrue(combines,
                "x += 3 has to add to the old value: " + describe(fn));
    }

    // ───────────────────── continue inside a switch ─────────────────────

    @Test
    void continueInsideASwitchContinuesTheLoop() {
        TacProgram prog = build(String.join("\n",
                "void f(int x) {",
                "  for (int i = 0; i < 10; i++) {",
                "    switch (x) {",
                "      case 1: continue;",
                "      case 2: break;",
                "    }",
                "  }",
                "}"));
        TacFunction fn = function(prog, "f");

        List<String> caseTargets = new ArrayList<>();
        for (TacBasicBlock b : fn.blocks()) {
            if (!b.label().startsWith("case_body")) continue;
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.Goto g) {
                    caseTargets.add(g.target());
                }
            }
        }
        assertTrue(caseTargets.size() >= 2,
                "the switch has a continue and a break: " + describe(fn));
        assertNotEquals(caseTargets.get(0), caseTargets.get(1),
                "a continue must not leave the switch the way a break does: "
                        + describe(fn));
    }

    // ───────────────────── case on a character ─────────────────────

    @Test
    void aCaseOnACharacterKeepsTheCharacter() {
        TacProgram prog = build(String.join("\n",
                "int f(char c) {",
                "  switch (c) {",
                "    case 'a': return 1;",
                "    case 'b': return 2;",
                "  }",
                "  return 0;",
                "}"));
        TacFunction fn = function(prog, "f");

        List<Long> values = new ArrayList<>();
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Switch sw) {
                for (TacInstruction.Case c : sw.cases()) {
                    values.add(c.value());
                }
            }
        }
        assertEquals(2, values.size(), "the switch has two cases: " + describe(fn));
        assertEquals((long) 'a', values.get(0),
                "case 'a' must dispatch on the character: " + describe(fn));
        assertEquals((long) 'b', values.get(1),
                "case 'b' must dispatch on the character: " + describe(fn));
    }

    @Test
    void aCaseOnAnIntegerIsUnchanged() {
        TacProgram prog = build(String.join("\n",
                "int f(int c) {",
                "  switch (c) {",
                "    case 7: return 1;",
                "  }",
                "  return 0;",
                "}"));
        TacFunction fn = function(prog, "f");

        TacInstruction.Switch sw = null;
        for (TacInstruction ins : instructions(fn)) {
            if (ins instanceof TacInstruction.Switch s) sw = s;
        }
        assertNotNull(sw, "the switch was lowered: " + describe(fn));
        assertEquals(1, sw.cases().size());
        assertEquals(7L, sw.cases().get(0).value());
    }
}
