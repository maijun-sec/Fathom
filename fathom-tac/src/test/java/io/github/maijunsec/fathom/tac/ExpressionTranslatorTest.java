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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * Smoke tests for {@link io.github.maijunsec.fathom.tac.translate.ExpressionTranslator}.
 */
class ExpressionTranslatorTest {

    private static TacBasicBlock firstBlock(TacProgram prog) {
        TacFunction fn = prog.functions().get(0);
        return fn.blocks().get(0);
    }

    private static TacInstruction firstNonComment(TacBasicBlock block) {
        for (TacInstruction ins : block.instructions()) {
            if (!(ins instanceof TacInstruction.Comment)) return ins;
        }
        throw new AssertionError("no real instruction found");
    }

    @Test
    void translatesArithmetic() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.BINARY.ADD").source()));
        TacInstruction first = firstNonComment(entry);
        assertInstanceOf(TacInstruction.BinaryOp.class, first,
                "first non-comment must be a BinaryOp");
    }

    @Test
    void translatesComparison() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.BINARY.LT").source()));
        TacInstruction first = firstNonComment(entry);
        assertInstanceOf(TacInstruction.BinaryOp.class, first);
    }

    @Test
    void translatesFunctionCall() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.CALL.SIMPLE").source()));
        boolean found = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.Call);
        assertTrue(found, "expected a Call instruction");
    }

    @Test
    void translatesArrayAccess() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.MEMORY.LOAD_ARRAY").source()));
        boolean found = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.Load);
        assertTrue(found, "expected a Load instruction for array access");
    }

    @Test
    void translatesFieldAccess() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.MEMORY.LOAD_FIELD").source()));
        boolean found = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.ExtractValue);
        assertTrue(found, "expected an ExtractValue instruction for field access");
    }

    @Test
    void translatesTernary() {
        TacProgram prog = TacTestSupport.build(CxxSnippets.byId("EXPR.SPECIAL.TERNARY").source());
        boolean foundPhi = prog.functions().get(0).blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .anyMatch(i -> i instanceof TacInstruction.Phi);
        assertTrue(foundPhi, "expected a Phi instruction from ternary");
    }

    @Test
    void translatesLiterals() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.LITERAL.INT").source()));
        boolean has42 = entry.instructions().stream()
                .filter(i -> i instanceof TacInstruction.Assign)
                .map(i -> ((TacInstruction.Assign) i).source())
                .filter(o -> o instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst)
                .map(o -> ((io.github.maijunsec.fathom.tac.ir.TacOperand.TacConst) o).value())
                .anyMatch(v -> v instanceof Long && ((Long) v) == 42L);
        assertTrue(has42, "expected literal 42 in the AST");
    }

    @Test
    void translatesCompoundAssignment() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.BINARY.PLUS_ASSIGN").source()));
        boolean hasBinary = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.BinaryOp);
        assertTrue(hasBinary, "compound assignment should lower to a BinaryOp");
    }

    @Test
    void translatesDereference() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.UNARY.DEREF").source()));
        boolean hasLoad = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.Load);
        assertTrue(hasLoad, "expected a Load instruction from dereference");
    }

    @Test
    void translatesNew() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("MEM.STACK_VS_HEAP").source()));
        boolean hasAlloc = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.Alloc);
        assertTrue(hasAlloc, "expected an Alloc from new");
    }

    @Test
    void translatesCast() {
        TacBasicBlock entry = firstBlock(TacTestSupport.build(CxxSnippets.byId("EXPR.CAST.STATIC").source()));
        boolean hasCast = entry.instructions().stream().anyMatch(i -> i instanceof TacInstruction.Cast);
        assertTrue(hasCast, "expected a Cast instruction");
    }

    @Test
    void emptySnippetDoesNotCrash() {
        TacProgram prog = TacTestSupport.build(CxxSnippets.byId("DECL.VAR.GLOBAL_NO_INIT").source());
        assertEquals(true, prog != null);
    }
}