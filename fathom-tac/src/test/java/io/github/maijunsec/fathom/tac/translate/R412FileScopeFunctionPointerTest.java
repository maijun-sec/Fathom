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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R412: a file-scope POINTER-to-function declaration is not dropped.
 *
 * <p>The declarator of {@code int *(*fp)(void)} carries its name on a
 * NESTED declarator, so the name of the outer node is empty - and the
 * declaration used to be given up on.  With the declaration gone the
 * variable never reached the global table, and an analysis that asks
 * "which function does this pointer hold?" had no key for the name: the
 * binding was filed as a local one and only the function that made it
 * could see it.</p>
 *
 * <p>What is pinned here:</p>
 * <ul>
 *   <li>a file-scope pointer-to-function is a file-scope VARIABLE - it is
 *       in the global table, with the linkage its declaration says;</li>
 *   <li>a block-scope one is not - the assignment that uses the pointer
 *       introduces the name anyway, and declaring it there would renumber
 *       the SSA versions of every program that has such a local;</li>
 *   <li>an ordinary file-scope pointer is still a global - the recovery
 *       does not change the shapes that already worked.</li>
 * </ul>
 */
class R412FileScopeFunctionPointerTest {

    @Test
    @DisplayName("a file-scope pointer to a function is a file-scope variable")
    void fileScopeFunctionPointerIsAGlobal() {
        TacProgram prog = build(
                "static int *(*fp)(void);\n"
                + "int *use(void) { return fp(); }\n");
        TacProgram.GlobalVariable g = prog.globalByName("fp");
        assertNotNull(g,
                "the declaration should be in the global table; globals: "
                        + names(prog));
        assertEquals(TacProgram.Linkage.INTERNAL, g.linkage(),
                "a `static` file-scope variable is one object per translation "
                        + "unit");
    }

    @Test
    @DisplayName("a pointer to a function without a storage class has external linkage")
    void fileScopeFunctionPointerWithoutStorageClassIsExternal() {
        TacProgram prog = build(
                "int *(*fp)(void);\n"
                + "int *use(void) { return fp(); }\n");
        TacProgram.GlobalVariable g = prog.globalByName("fp");
        assertNotNull(g,
                "the declaration should be in the global table; globals: "
                        + names(prog));
        assertEquals(TacProgram.Linkage.EXTERNAL, g.linkage(),
                "a file-scope variable without `static` is one object for the "
                        + "whole program");
    }

    @Test
    @DisplayName("a block-scope pointer to a function is not a global")
    void blockScopeFunctionPointerIsNotAGlobal() {
        TacProgram prog = build(
                "void f(void) {\n"
                + "  int *(*fp)(void);\n"
                + "  fp = 0;\n"
                + "}\n");
        assertNull(prog.globalByName("fp"),
                "a block-scope variable is not a file-scope one; globals: "
                        + names(prog));
    }

    @Test
    @DisplayName("an ordinary file-scope pointer is still a global")
    void ordinaryFileScopePointerIsStillAGlobal() {
        TacProgram prog = build(
                "static int *p;\n"
                + "int *use(void) { return p; }\n");
        TacProgram.GlobalVariable g = prog.globalByName("p");
        assertNotNull(g,
                "the ordinary shape must keep working; globals: " + names(prog));
        assertEquals(TacProgram.Linkage.INTERNAL, g.linkage(),
                "a `static` file-scope variable is one object per translation "
                        + "unit");
    }

    @Test
    @DisplayName("the recovered declaration keeps the name of the program")
    void recoveredDeclarationKeepsTheName() {
        TacProgram prog = build(
                "static int *(*r412_get)(void);\n"
                + "void bind(void) { r412_get = 0; }\n");
        assertTrue(prog.globalByName("r412_get") != null,
                "the declaration should keep the name the source spells; "
                        + "globals: " + names(prog));
    }

    // ------------------------------------------------------------ helpers

    private static TacProgram build(String source) {
        return new TacBuilder().build(TacDemo.parse(source));
    }

    /** A readable list of the names in the global table - for failure messages. */
    private static List<String> names(TacProgram prog) {
        List<String> out = new ArrayList<>();
        for (TacProgram.GlobalVariable g : prog.globals()) {
            out.add(g.name() + ":" + g.linkage());
        }
        return out;
    }
}
