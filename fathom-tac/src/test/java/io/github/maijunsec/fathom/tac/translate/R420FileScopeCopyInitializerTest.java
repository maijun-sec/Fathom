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

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R420: the COPY of a file-scope pointer carries the VARIABLE it copies.
 *
 * <p>The initializer of a file-scope object has no instruction to live in
 * - the file-scope branch of the declaration translator cannot emit an
 * Assign - so the global's own record carries it.  R417 taught that
 * record to carry the ADDRESS of the function a file-scope pointer holds;
 * a COPY was left out, because a copy is not an address.</p>
 *
 * <p>A copy is a fact the program states: the initializer names the
 * file-scope variable whose value it takes.  So the record carries the
 * VARIABLE, and the reader of the program's function-pointer targets reads
 * that shape as the edge it already knows from a local copy.</p>
 *
 * <p>What is pinned here:</p>
 * <ul>
 *   <li>the copy of a file-scope pointer carries the VARIABLE - in the
 *       typedef form and in the direct declarator form;</li>
 *   <li>the pointer that holds the ADDRESS still carries the address;</li>
 *   <li>the copy of a FUNCTION still carries the name of the function.</li>
 * </ul>
 */
class R420FileScopeCopyInitializerTest {

    @Test
    @DisplayName("the copy of a file-scope pointer carries the variable")
    void theCopyOfAFileScopePointerCarriesTheVariable() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "typedef int (*cmd_fn)(const char *);\n"
                + "cmd_fn other = &system;\n"
                + "cmd_fn copy = other;\n");
        TacOperand value = initializerOf(prog, "copy");
        assertNotNull(value,
                "the global should carry its initializer; the globals are "
                        + describe(prog));
        assertInstanceOf(TacOperand.TacVar.class, value,
                "the copy hands over the VALUE of the other pointer, so the "
                        + "IR should carry the variable and not the name of "
                        + "it; the value is " + value);
        assertTrue("other".equals(((TacOperand.TacVar) value).name()),
                "the variable the copy takes its value from is the one the "
                        + "initializer names; the value is " + value);
    }

    @Test
    @DisplayName("the copy in the direct declarator form carries the variable")
    void theCopyInTheDirectDeclaratorFormCarriesTheVariable() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "int (*other)(const char *) = &system;\n"
                + "int (*copy)(const char *) = other;\n");
        TacOperand value = initializerOf(prog, "copy");
        assertNotNull(value,
                "the global should carry its initializer; the globals are "
                        + describe(prog));
        assertInstanceOf(TacOperand.TacVar.class, value,
                "the direct declarator form has to carry the variable as "
                        + "well; the value is " + value);
        assertTrue("other".equals(((TacOperand.TacVar) value).name()),
                "the variable the copy takes its value from is the one the "
                        + "initializer names; the value is " + value);
    }

    @Test
    @DisplayName("the pointer that holds the address still carries the address")
    void thePointerThatHoldsTheAddressStillCarriesTheAddress() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "typedef int (*cmd_fn)(const char *);\n"
                + "cmd_fn holder = &system;\n");
        TacOperand value = initializerOf(prog, "holder");
        assertNotNull(value,
                "the global should carry its initializer; the globals are "
                        + describe(prog));
        assertTrue(value instanceof TacOperand.TacConst,
                "the address of a function is a constant value and must not "
                        + "change; the value is " + value);
    }

    @Test
    @DisplayName("the copy of a function still carries the name")
    void theCopyOfAFunctionStillCarriesTheName() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "int (*holder)(const char *) = system;\n");
        TacOperand value = initializerOf(prog, "holder");
        assertNotNull(value,
                "the global should carry its initializer; the globals are "
                        + describe(prog));
        assertTrue(value instanceof TacOperand.TacConst,
                "the name of a function is what the binding is, and it must "
                        + "not change; the value is " + value);
    }

    // ------------------------------------------------------------ helpers

    private static TacProgram build(String source) {
        return new TacBuilder().build(TacDemo.parse(source));
    }

    /** The initializer the global table records for a name, or null. */
    private static TacOperand initializerOf(TacProgram prog, String name) {
        for (TacProgram.GlobalVariable g : prog.globals()) {
            if (name.equals(g.name())) return g.initializer();
        }
        return null;
    }

    /** A readable list of the globals - for failure messages. */
    private static String describe(TacProgram prog) {
        List<String> out = new ArrayList<>();
        for (TacProgram.GlobalVariable g : prog.globals()) {
            out.add(g.name() + " = " + g.initializer());
        }
        return out.toString();
    }
}
