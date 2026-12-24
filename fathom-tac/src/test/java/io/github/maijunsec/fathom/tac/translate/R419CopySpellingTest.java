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
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R419: the COPY of a file-scope pointer carries the VARIABLE, not its name.
 *
 * <p>The recovery of a pointer-to-function declaration has to read the raw
 * signature, and the raw signature does not give the variable - so the
 * initializer used to be written down as a STRING CONSTANT holding the
 * name of whatever the declaration names.  That is right for a FUNCTION
 * (the name is the function's name) and wrong for a VARIABLE: the reader
 * of a binding value cannot tell "this string is the name of a function"
 * from "this string is the name of a pointer".</p>
 *
 * <p>The file-scope variables of the unit are known, so the copy of one of
 * them is resolved to the variable - the same shape the typedef form has
 * and the same shape the reader of R418 follows.</p>
 *
 * <p>What is pinned here:</p>
 * <ul>
 *   <li>the copy of a file-scope pointer in the direct declarator form
 *       carries the VARIABLE;</li>
 *   <li>the copy of a FUNCTION still carries a string - the name of the
 *       function is what the binding is;</li>
 *   <li>the typedef form is unchanged - it always carried the variable.</li>
 * </ul>
 */
class R419CopySpellingTest {

    @Test
    @DisplayName("the copy of a file-scope pointer carries the variable")
    void theCopyOfAFileScopePointerCarriesTheVariable() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "int (*other)(const char *) = &system;\n"
                + "void f(void) { int (*fp)(const char *) = other; fp(0); }\n");
        TacOperand value = localValueOf(prog, "f", "fp");
        assertNotNull(value,
                "the local declaration should carry its initializer; the "
                        + "functions are " + describe(prog));
        assertInstanceOf(TacOperand.TacVar.class, value,
                "the copy hands over the VALUE of the other pointer, so the "
                        + "IR should carry the variable and not the name of "
                        + "it; the value is " + value);
    }

    @Test
    @DisplayName("the copy of a function still carries the name")
    void theCopyOfAFunctionStillCarriesTheName() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "void f(void) { int (*fp)(const char *) = system; fp(0); }\n");
        TacOperand value = localValueOf(prog, "f", "fp");
        assertNotNull(value,
                "the local declaration should carry its initializer; the "
                        + "functions are " + describe(prog));
        assertTrue(value instanceof TacOperand.TacConst,
                "the name of a function is what the binding is, and it must "
                        + "not change; the value is " + value);
    }

    @Test
    @DisplayName("the typedef form is unchanged - it carried the variable")
    void theTypedefFormIsUnchangedItCarriedTheVariable() {
        TacProgram prog = build(
                "extern int system(const char *cmd);\n"
                + "typedef int (*cmd_fn)(const char *);\n"
                + "int (*other)(const char *) = &system;\n"
                + "void f(void) { cmd_fn fp = other; fp(0); }\n");
        TacOperand value = localValueOf(prog, "f", "fp");
        assertNotNull(value,
                "the local declaration should carry its initializer; the "
                        + "functions are " + describe(prog));
        assertInstanceOf(TacOperand.TacVar.class, value,
                "the typedef form always carried the variable; the value is "
                        + value);
    }

    // ------------------------------------------------------------ helpers

    private static TacProgram build(String source) {
        return new TacBuilder().build(TacDemo.parse(source));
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

    /** A readable list of the functions - for failure messages. */
    private static String describe(TacProgram prog) {
        List<String> out = new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            out.add(fn.name());
        }
        return out.toString();
    }
}
