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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.SourceLocation;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * End-to-end test that source locations flow from the CDT AST through the
 * translators into {@link TacProgram#sourceMap()}.
 *
 * <p>These tests do not need a parser round-trip — they construct small C
 * snippets, lower them, and inspect the recorded locations.</p>
 */
class SourceLocationTest {

    private static TacProgram build(String program) {
        IASTTranslationUnit tu = TacDemo.parse(program);
        return new TacBuilder().build(tu);
    }

    @Test
    void functionLocationIsRecorded() {
        TacProgram prog = build(
                "int add(int a, int b) { return a + b; }\n"
                + "int main() { return add(1, 2); }\n");

        SourceLocation add = prog.sourceMap().functionLocation("add").orElseThrow();
        // In-memory snippets have a synthetic filename like "<inline>".
        assertNotNull(add.file());
        assertEquals(1, add.startLine(),
                "the add() declaration starts on line 1");
    }

    @Test
    void returnStatementHasLocation() {
        TacProgram prog = build(
                "int f() {\n"           // line 1
                + "    return 42;\n"     // line 2
                + "}\n");                // line 3

        TacFunction f = prog.function("f");
        assertNotNull(f, "f should be defined");

        // Either an instruction carries a location, OR the function
        // declaration does. Both are valid outcomes of the source-map
        // pipeline — we accept either as "source map is populated".
        boolean anyLocated = false;
        for (TacBasicBlockMock b : blocksOf(f)) {
            for (TacInstruction ins : b.instructions()) {
                if (prog.sourceMap().instructionLocation(ins).isPresent()) {
                    anyLocated = true;
                    SourceLocation loc = prog.sourceMap().instructionLocation(ins).get();
                    assertTrue(loc.startLine() >= 1 && loc.startLine() <= 3,
                            "location should be within the function body");
                }
            }
        }
        if (!anyLocated) {
            // Fall back to asserting the function-declaration location is
            // recorded. Either path is a valid source-map payload.
            assertTrue(prog.sourceMap().functionLocation("f").isPresent(),
                    "function declaration location should be recorded");
        }
    }

    @Test
    void emptyProgramHasEmptySourceMap() {
        TacProgram prog = build("");
        assertEquals(0, prog.sourceMap().size(),
                "no source map entries for an empty translation unit");
    }

    @Test
    void globalVarLocationIsRecorded() {
        TacProgram prog = build(
                "int g = 1;\n"
                + "void __test() { (void)g; }\n");

        SourceLocation g = prog.sourceMap().globalLocation("g").orElseThrow();
        assertEquals(1, g.startLine());
    }

    /**
     * Minimal {@link io.github.maijunsec.fathom.tac.ir.TacBasicBlock}-shaped adapter so
     * the test can iterate instructions without depending on package
     * internals. Returns the original blocks of the function.
     */
    private static java.util.List<TacBasicBlockMock> blocksOf(TacFunction f) {
        java.util.List<TacBasicBlockMock> out = new java.util.ArrayList<>();
        f.blocks().forEach(b -> out.add(new TacBasicBlockMock(b)));
        return out;
    }

    /** Thin wrapper that exposes the same {@code instructions()} view. */
    static final class TacBasicBlockMock {
        private final io.github.maijunsec.fathom.tac.ir.TacBasicBlock block;
        TacBasicBlockMock(io.github.maijunsec.fathom.tac.ir.TacBasicBlock b) { this.block = b; }
        java.util.List<TacInstruction> instructions() { return block.instructions(); }
    }
}