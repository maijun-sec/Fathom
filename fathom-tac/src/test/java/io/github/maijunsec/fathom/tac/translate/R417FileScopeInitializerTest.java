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

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacAddresses;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R417: a file-scope function pointer KEEPS its initializer.
 *
 * <p>The recovery of a pointer-to-function declaration - the one that has
 * to read the raw signature, because the typed AST does not expose the
 * name and the initializer - registers the variable as a global when the
 * declaration sits at file scope, but it emitted no value for it: there
 * is no function body to hold an assignment.  So the binding the pointer
 * holds was not in the program, and a call through it reached no
 * sink.</p>
 *
 * <p>The global's own record now carries the initializer, as the ADDRESS
 * of the function - the shape the typedef form of the same declaration
 * already used, so the reader of the program's function-pointer targets
 * reads both with one rule.</p>
 *
 * <p>What is pinned here:</p>
 * <ul>
 *   <li>the direct declarator at file scope keeps its initializer;</li>
 *   <li>the typedef form at file scope keeps the one it always had -
 *       the same shape;</li>
 *   <li>a COPY records the VARIABLE it takes its value from: R420 changed
 *       this - the copy used to record nothing, so the fact that the copy
 *       holds the value of another file-scope pointer was not in the IR at
 *       all;</li>
 *   <li>the LOCAL form is unchanged - it still carries a name, not an
 *       address.</li>
 * </ul>
 */
class R417FileScopeInitializerTest {

    @Test
    @DisplayName("the direct declarator at file scope keeps its initializer")
    void theDirectDeclaratorAtFileScopeKeepsItsInitializer() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "int (*fp)(const char *) = &system;\n");
        TacOperand.AddressOf address = addressOf(initializerOf(prog, "fp"));
        assertNotNull(address,
                "the global should carry the address of the function it holds; "
                        + "the global table is " + describe(prog));
        assertEquals("system", address.baseName(),
                "the address should designate the function the pointer holds; "
                        + "the global table is " + describe(prog));
    }

    @Test
    @DisplayName("the typedef form at file scope keeps the same shape")
    void theTypedefFormAtFileScopeKeepsTheSameShape() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "typedef int (*cmd_fn)(const char *);\n"
                + "cmd_fn fp = &system;\n");
        TacOperand.AddressOf address = addressOf(initializerOf(prog, "fp"));
        assertNotNull(address,
                "the global should carry the address of the function it holds; "
                        + "the global table is " + describe(prog));
        assertEquals("system", address.baseName(),
                "the address should designate the function the pointer holds; "
                        + "the global table is " + describe(prog));
    }

    @Test
    @DisplayName("a copy records the variable it takes its value from")
    void aCopyRecordsTheVariableItTakesItsValueFrom() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "int (*other)(const char *) = &system;\n"
                + "int (*fp)(const char *) = other;\n");
        TacOperand value = initializerOf(prog, "fp");
        assertNotNull(value,
                "a copy hands over whatever the other pointer holds - so the "
                        + "global should carry the VARIABLE it takes its value "
                        + "from (R420 changed this: the fact was not in the IR "
                        + "at all before); the global table is " + describe(prog));
        assertTrue(value instanceof TacOperand.TacVar,
                "the copy carries the variable, not the address of the "
                        + "variable; the value is " + value);
        assertEquals("other", ((TacOperand.TacVar) value).name(),
                "the variable the copy takes its value from is the one the "
                        + "initializer names; the value is " + value);
    }

    @Test
    @DisplayName("the local form is unchanged - it carries a name, not an address")
    void theLocalFormIsUnchanged() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "void f(void) { int (*fp)(const char *) = &system; fp(0); }\n");
        TacOperand value = localValueOf(prog, "f", "fp");
        assertNotNull(value,
                "the local declaration should carry its initializer; the "
                        + "functions are " + describe(prog));
        assertTrue(value instanceof TacOperand.TacConst,
                "the local form carries a name, not an address, and it must "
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

    /** The address a constant carries, or null when it carries none. */
    private static TacOperand.AddressOf addressOf(TacOperand value) {
        if (!(value instanceof TacOperand.TacConst cn)) return null;
        return TacAddresses.addressOf(cn);
    }

    /** The value the local declaration of a variable carries. */
    private static TacOperand localValueOf(TacProgram prog, String function,
                                           String variable) {
        for (TacFunction fn : prog.functions()) {
            if (!function.equals(fn.name())) continue;
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Assign a
                            && a.target() instanceof TacOperand.TacVar tv
                            && variable.equals(tv.name())) {
                        return a.source();
                    }
                }
            }
        }
        return null;
    }

    /** A readable list of the global table - for failure messages. */
    private static String describe(TacProgram prog) {
        List<String> out = new ArrayList<>();
        for (TacProgram.GlobalVariable g : prog.globals()) {
            out.add(g.name() + " = " + g.initializer());
        }
        return out.toString();
    }
}
