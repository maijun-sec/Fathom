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

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * Smoke tests for {@link io.github.maijunsec.fathom.tac.translate.DeclarationTranslator}.
 */
class DeclarationTranslatorTest {

    private static TacFunction firstFunction(TacProgram prog) {
        return prog.functions().get(0);
    }

    @Test
    void parsesLocalVar() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("DECL.VAR.LOCAL").source()));
        assertNotNull(fn);
        assertTrue(fn.blockCount() >= 1);
    }

    @Test
    void parsesLocalArray() {
        TacFunction fn = firstFunction(TacTestSupport.build(CxxSnippets.byId("DECL.VAR.LOCAL_ARRAY").source()));
        assertNotNull(fn);
    }

    @Test
    void parsesStaticGlobal() {
        TacProgram prog = TacTestSupport.buildProgram(
                "static int g = 42;\nvoid __test() { (void)g; }\n");
        assertNotNull(prog);
    }

    @Test
    void parsesExternalDecl() {
        TacProgram prog = TacTestSupport.buildProgram(
                "extern int g;\nvoid __test() { (void)g; }\n");
        assertNotNull(prog);
    }

    @Test
    void parsesStructDecl() {
        TacProgram prog = TacTestSupport.buildProgram(
                "struct S { int x; int y; };\nvoid __test() { struct S s; (void)s; }\n");
        assertNotNull(prog);
    }

    @Test
    void parsesEnumDecl() {
        // An enum declared at file scope does not produce a function body,
        // so we wrap it in a __test() function so the translators fire.
        TacFunction fn = firstFunction(TacTestSupport.buildProgram(
                "enum E { A=1, B };\n"
                + "void __test() { enum E e = A; (void)e; }\n"));
        boolean hasAssign = fn.blocks().get(0).instructions().stream()
                .anyMatch(i -> i instanceof TacInstruction.Assign);
        assertTrue(hasAssign, "enum initialiser should lower as an Assign");
    }

    @Test
    void enumDeclHasTacTypeEnum() {
        // R131: a `enum E {...}` declaration's decl-spec
        // resolves to TacType.Enum (not TacType.UNKNOWN as in
        // pre-R131). The value range [minValue, maxValue] is
        // carried on the type itself so a downstream analysis
        // (IntegerOverflowChecker, BAD_EQ) can consult it
        // without going through the R134 EnumDeclInfo side
        // table.
        TacFunction fn = firstFunction(TacTestSupport.buildProgram(
                "enum E { A, B = 5, C };\n"
                + "void __test() { enum E e = A; (void)e; }\n"));
        // Find an Assign whose target's type is TacType.Enum.
        boolean hasEnumTypedAssign = false;
        for (var block : fn.blocks()) {
            for (var ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a) {
                    if (a.target() instanceof io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar tgt
                            && tgt.type() instanceof io.github.maijunsec.fathom.tac.ir.TacType.Enum e) {
                        // enum E { A, B=5, C } → A=0, B=5, C=6.
                        assertEquals("E", e.name());
                        assertEquals(0L, e.minValue(),
                                "min should be the smallest enumerator value");
                        assertEquals(6L, e.maxValue(),
                                "max should be the largest enumerator value");
                        hasEnumTypedAssign = true;
                    }
                }
            }
        }
        assertTrue(hasEnumTypedAssign,
                "expected at least one Assign to a TacType.Enum variable");
    }

    @Test
    void parsesTypedef() {
        TacProgram prog = TacTestSupport.buildProgram(
                "typedef int I32;\nvoid __test() { I32 x = 1; (void)x; }\n");
        assertNotNull(prog);
    }

    @Test
    void parsesFunctionDefinition() {
        TacProgram prog = TacTestSupport.buildProgram(
                "int add(int a, int b) { return a + b; }\n");
        assertNotNull(prog);
        assertTrue(prog.functions().size() >= 1);
    }

    @Test
    void parsesMainFunction() {
        TacProgram prog = TacTestSupport.buildProgram(
                "int main() { return 0; }\n");
        TacFunction main = prog.function("main");
        assertNotNull(main);
    }

    @Test
    void parsesMultiDecl() {
        TacProgram prog = TacTestSupport.buildProgram(
                "void __test() { int a, b, c; (void)a; (void)b; (void)c; }\n");
        assertNotNull(prog);
    }

    @Test
    void parsesVolatileDecl() {
        TacProgram prog = TacTestSupport.buildProgram(
                "void __test() { volatile int v = 0; (void)v; }\n");
        assertNotNull(prog);
    }

    @Test
    void parsesConstDecl() {
        TacProgram prog = TacTestSupport.buildProgram(
                "void __test() { const int c = 1; (void)c; }\n");
        assertNotNull(prog);
    }
}