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
package io.github.maijunsec.fathom.tac;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * Smoke tests for {@link io.github.maijunsec.fathom.tac.translate.StatementTranslator}.
 */
class StatementTranslatorTest {

    private static TacFunction firstFunction(TacProgram prog) {
        return prog.functions().get(0);
    }

    @Test
    void translatesIf() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("STMT.IF").source()));
        assertNotNull(fn);
        long branchCount = fn.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .filter(i -> i instanceof TacInstruction.Branch).count();
        assertTrue(branchCount >= 1, "expected at least one Branch in if-else");
    }

    @Test
    void translatesWhile() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("STMT.WHILE").source()));
        long branchCount = fn.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .filter(i -> i instanceof TacInstruction.Branch).count();
        assertTrue(branchCount >= 1, "expected Branch in while loop");
    }

    @Test
    void translatesFor() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("STMT.FOR").source()));
        long count = fn.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .filter(i -> i instanceof TacInstruction.Branch
                          || i instanceof TacInstruction.Goto).count();
        assertTrue(count >= 2, "expected branch + goto in for-loop");
    }

    @Test
    void translatesSwitch() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("STMT.SWITCH_FALLTHROUGH").source()));
        boolean hasSwitch = fn.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .anyMatch(i -> i instanceof TacInstruction.Switch);
        assertTrue(hasSwitch, "expected a Switch instruction");
    }

    @Test
    void translatesReturn() {
        TacBasicBlock entry = firstFunction(TacTestSupport.build(CxxSnippets.byId("STMT.RETURN").source()))
                .blocks().get(0);
        boolean hasReturn = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.Return);
        assertTrue(hasReturn, "expected a Return instruction");
    }

    @Test
    void translatesGotoAndLabel() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("STMT.GOTO").source()));
        boolean hasGoto = fn.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .anyMatch(i -> i instanceof TacInstruction.Goto);
        assertTrue(hasGoto, "expected a Goto instruction");
    }

    @Test
    void translatesDoWhile() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("STMT.DO").source()));
        assertNotNull(fn);
        assertTrue(fn.blockCount() >= 2, "expected at least body+test blocks");
    }
}