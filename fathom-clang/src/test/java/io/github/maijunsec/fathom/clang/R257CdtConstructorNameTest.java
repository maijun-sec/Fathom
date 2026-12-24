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
package io.github.maijunsec.fathom.clang;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R257: the constructor call of the CDT backend was named after the
 * <em>variable</em> it constructs.
 *
 * <p>{@code struct witharg c(3);} lowered to a call of
 * {@code "ctor#c"} - a name that belongs to no function.  The constructor's
 * own body is in the TAC under the name of the class, so the call never
 * reached it: the constructor was unreachable code, and with it every flow
 * that runs through a constructor.</p>
 *
 * <p>R119-2 had tried the type of the variable for this and given up,
 * because the type of a standard-library class such as {@code std::ofstream}
 * is not known to the TAC builder and falls back to {@code int}.  That is
 * true of the library and of nothing else: a class declared in the
 * translation unit is known, and the clang backend already names the same
 * call after the same class.</p>
 */
class R257CdtConstructorNameTest {

    /** Lower a snippet with the CDT backend and return the program. */
    private static TacProgram lowerCdt(String source) {
        IASTTranslationUnit tu = io.github.maijunsec.fathom.tac.preprocess.MacroAugmentedParser
                .builder()
                .withBuiltinDefaults()
                .withObjectLikeFromSource(source)
                .withFunctionLikeFromSource(source)
                .build()
                .parse(source);
        return new TacBuilder().build(tu);
    }

    private static List<TacInstruction> of(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    /** The name of every call the function makes, in order. */
    private static List<String> callNames(List<TacInstruction> instructions) {
        List<String> out = new ArrayList<>();
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Call c
                    && c.function() instanceof TacOperand.TacConst fn) {
                out.add(String.valueOf(fn.value()));
            }
        }
        return out;
    }

    @Test
    void theConstructorCallIsNamedAfterTheClass() {
        TacProgram program = lowerCdt(
                "struct witharg {\n"
                + "    int v;\n"
                + "    witharg(int x) { v = x; }\n"
                + "    ~witharg() { }\n"
                + "};\n"
                + "int feat_use() {\n"
                + "    struct witharg c(3);\n"
                + "    return c.v;\n"
                + "}\n");
        List<String> calls = callNames(of(program, "feat_use"));
        assertTrue(calls.contains("witharg"),
                "the constructor call is not named after the class:\n" + calls);
        assertTrue(calls.stream().noneMatch(n -> n.startsWith("ctor#")),
                "the constructor call is still named after the variable:\n"
                        + calls);
        assertEquals("witharg", calls.get(0),
                "the first call is not the constructor:\n" + calls);
    }
}
