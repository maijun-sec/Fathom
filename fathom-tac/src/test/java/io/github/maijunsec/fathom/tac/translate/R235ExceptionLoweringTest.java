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

import java.util.List;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacTestSupport;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R235: a C++ try statement reaches the TAC.
 *
 * <p>Before R235 the try body was lowered straight-line, the exception
 * edges were omitted, and a {@code throw} inside it became the constant
 * {@code 0} — so the exception and everything it carried were gone.</p>
 */
class R235ExceptionLoweringTest {

    private static final String SOURCE =
            "int feat(int x) {\n"
            + "  try {\n"
            + "    if (x > 0) { throw x; }\n"
            + "    return 1;\n"
            + "  } catch (int e) {\n"
            + "    return e;\n"
            + "  }\n"
            + "}\n";

    private static TacFunction feature() {
        TacProgram program = TacTestSupport.buildProgram(SOURCE);
        TacFunction fn = program.function("feat");
        assertNotNull(fn, "the function did not reach the TAC");
        return fn;
    }

    private static List<TacInstruction> instructions(TacFunction fn) {
        return fn.blocks().stream().flatMap(b -> b.instructions().stream()).toList();
    }

    @Test
    void theCatchDispatchIsALandingPad() {
        TacInstruction.LandingPad pad = instructions(feature()).stream()
                .filter(TacInstruction.LandingPad.class::isInstance)
                .map(TacInstruction.LandingPad.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(pad, "the try statement has no landing pad");
        assertEquals(1, pad.clauses().size(),
                "the landing pad does not name the catch handler");
        assertNotNull(pad.clauses().get(0).handlerLabel(),
                "the catch clause does not name a handler");
    }

    @Test
    void aThrowIsAnUnwindEdgeToTheLandingPad() {
        TacFunction fn = feature();
        TacInstruction.LandingPad pad = instructions(fn).stream()
                .filter(TacInstruction.LandingPad.class::isInstance)
                .map(TacInstruction.LandingPad.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(pad, "the try statement has no landing pad");
        TacInstruction.Invoke invoke = instructions(fn).stream()
                .filter(TacInstruction.Invoke.class::isInstance)
                .map(TacInstruction.Invoke.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(invoke, "the throw did not become an unwind edge");
        assertEquals(pad.label(), invoke.unwindLabel(),
                "the throw does not unwind to the landing pad");
        assertEquals(1, invoke.arguments().size(),
                "the thrown value did not reach the unwind edge");
    }

    @Test
    void theCatchHandlerIsPartOfTheFunction() {
        // The handler is the code after the landing pad: without it the
        // whole catch clause would be gone from the TAC.
        TacFunction fn = feature();
        boolean bound = instructions(fn).stream()
                .filter(TacInstruction.Assign.class::isInstance)
                .map(TacInstruction.Assign.class::cast)
                .anyMatch(a -> a.target() instanceof TacOperand.TacVar v
                        && v.name().startsWith("e"));
        assertTrue(bound, "the caught variable is not bound to the exception");
    }
}
