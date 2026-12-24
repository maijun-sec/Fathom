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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R413: the program says which functions it DECLARES.
 *
 * <p>A declaration of a function - {@code extern int system(const char
 * *cmd);} - is a file-scope declaration like any other, so the front end
 * puts it in the global table.  The table does not say what the name is:
 * a file-scope variable and a file-scope function look the same there.</p>
 *
 * <p>An analysis that has to tell the two apart cannot rebuild the fact.
 * The C front end lowers a reference to a function to a plain variable -
 * {@code cmd_fn fn = system;} becomes {@code fn_0 = system_0} - so the
 * name {@code system} is the only thing that says which function the
 * pointer holds, and the reader has to know that the name names a
 * function.</p>
 *
 * <p>What is pinned here:</p>
 * <ul>
 *   <li>a declared function is in the program's list;</li>
 *   <li>a file-scope VARIABLE is not - the list says what the name is;</li>
 *   <li>a pointer to a function is not one - it is a variable, and the
 *       variable is not a function;</li>
 *   <li>a function the unit DEFINES is not in the list either - the
 *       store's function table already carries it.</li>
 * </ul>
 */
class R413DeclaredFunctionTest {

    @Test
    @DisplayName("a declared function is in the program's list")
    void declaredFunctionIsInTheList() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "void f(void) { char buf[8]; system(buf); }\n");
        assertTrue(prog.declaredFunctions().contains("system"),
                "the declaration should say which function it declares; the list is "
                        + prog.declaredFunctions());
    }

    @Test
    @DisplayName("a file-scope variable is not a declared function")
    void fileScopeVariableIsNotADeclaredFunction() {
        TacProgram prog = build(
                "static int counter = 0;\n"
                + "void f(void) { counter = counter + 1; }\n");
        assertFalse(prog.declaredFunctions().contains("counter"),
                "a variable is not a function; the list is "
                        + prog.declaredFunctions());
    }

    @Test
    @DisplayName("a pointer to a function is a variable, not a function")
    void pointerToFunctionIsNotADeclaredFunction() {
        TacProgram prog = build(
                "static int *(*fp)(void);\n"
                + "void f(void) { fp = 0; }\n");
        assertFalse(prog.declaredFunctions().contains("fp"),
                "a pointer to a function is a variable; the list is "
                        + prog.declaredFunctions());
    }

    @Test
    @DisplayName("a function the unit defines is not in the declared list")
    void definedFunctionIsNotInTheDeclaredList() {
        TacProgram prog = build(
                "static int helper(int x) { return x + 1; }\n"
                + "void f(void) { helper(1); }\n");
        assertFalse(prog.declaredFunctions().contains("helper"),
                "a definition is in the store's function table, not in the list of "
                        + "declarations; the list is " + prog.declaredFunctions());
    }

    @Test
    @DisplayName("the list keeps every declaration of the unit")
    void theListKeepsEveryDeclaration() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "extern void *malloc(unsigned long n);\n"
                + "void f(void) { char buf[8]; system(buf); malloc(8); }\n");
        List<String> declared = prog.declaredFunctions();
        assertTrue(declared.contains("system"),
                "the list should carry every declaration; it is " + declared);
        assertTrue(declared.contains("malloc"),
                "the list should carry every declaration; it is " + declared);
    }

    // ------------------------------------------------------------ helpers

    private static TacProgram build(String source) {
        return new TacBuilder().build(TacDemo.parse(source));
    }

    /** A readable list of the names in the global table - for failure messages. */
    private static List<String> names(TacProgram prog) {
        List<String> out = new ArrayList<>();
        for (TacProgram.GlobalVariable g : prog.globals()) {
            out.add(g.name());
        }
        return out;
    }
}
