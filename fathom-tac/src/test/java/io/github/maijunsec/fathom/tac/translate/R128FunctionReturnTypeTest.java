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

import java.util.Optional;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacTestSupport;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R128: verifies that {@link DeclarationTranslator} populates
 * {@link TacFunction#returnType} from the function's declared
 * return type, so downstream checkers (notably
 * {@code UnusedValueChecker}) can suppress void-returning
 * calls via the function's declared type rather than via a
 * hard-coded name whitelist.
 *
 * <p>Pre-R128, the TAC builder always passed {@code null} as
 * the {@code retType} to {@link TacFunction}'s constructor, so
 * the only way to detect a void function was to recognize
 * its name (which is why {@code UnusedValueChecker} had a
 * Juliet-specific {@code JULIET_VOID_HELPERS} name set).
 * R128 wires the type through and removes the name
 * whitelist.</p>
 */
class R128FunctionReturnTypeTest {

    private static TacFunction firstFunctionWithName(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        return null;
    }

    @Test
    void voidReturnTypeIsPopulated() {
        TacProgram prog = TacTestSupport.buildProgram(""
                + "void foo(void) { }\n"
                + "int main(void) { foo(); return 0; }\n");
        TacFunction foo = firstFunctionWithName(prog, "foo");
        assertNotNull(foo, "foo should be in the program");
        // R128: the return type is now `TacType.Void()` rather
        // than null, so callers can use the actual declared
        // type instead of a name whitelist.
        assertTrue(foo.returnType() instanceof TacType.Void,
                "R128: void function should have TacType.Void returnType, "
                        + "was " + foo.returnType());
    }

    @Test
    void intReturnTypeIsPopulated() {
        TacProgram prog = TacTestSupport.buildProgram(""
                + "int answer(void) { return 42; }\n"
                + "int main(void) { int x = answer(); return x; }\n");
        TacFunction answer = firstFunctionWithName(prog, "answer");
        assertNotNull(answer);
        assertTrue(answer.returnType() instanceof TacType.Primitive,
                "R128: int function should have Primitive returnType, "
                        + "was " + answer.returnType());
        TacType.Primitive p = (TacType.Primitive) answer.returnType();
        assertEquals("int", p.tag());
    }

    @Test
    void pointerReturnTypeIsPopulated() {
        TacProgram prog = TacTestSupport.buildProgram(""
                + "char *get_name(void) { return 0; }\n"
                + "int main(void) { char *n = get_name(); return 0; }\n");
        TacFunction getter = firstFunctionWithName(prog, "get_name");
        assertNotNull(getter);
        // Either a Pointer or a Qualified (class-name) TacType
        // is acceptable here; the point is that returnType() is
        // non-null and non-Void.
        assertNotNull(getter.returnType(),
                "R128: pointer-returning function should have non-null returnType");
        assertTrue(!(getter.returnType() instanceof TacType.Void),
                "R128: pointer-returning function should not be TacType.Void");
    }
}
