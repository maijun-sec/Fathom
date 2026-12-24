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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.parse.ModeledHeaders;
import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R256: the hole the coverage census found in ordinary corpus code.
 *
 * <p>A cast to a <em>function pointer</em> type carries the parameters of
 * the function prototype as children - they are declarations, not values.
 * libclang reports them, and the front end took the first child that was
 * not a type reference, so it translated a <em>parameter declaration</em> as
 * if it were the value of the cast.  The cast lost its value, and the
 * translator reported an unhandled expression.</p>
 *
 * <p>The census found it in {@code CWE364_Signal_Handler_Race_Condition}:
 * {@code SIG_DFL} is {@code ((void (*)(int))0)}, so every use of the
 * default signal handler was a cast of this shape.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R256FunctionPointerCastTest {

    private static Path python;

    @BeforeAll
    static void setUp() {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
    }

    /** Lower a C snippet with the Clang backend and return the program. */
    private static TacProgram lower(String source) throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r256-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r256.c");
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        List<String> args = new ArrayList<>(List.of("-std=c99"));
        List<String> includes = new ArrayList<>();
        Path modeled = ModeledHeaders.directory("c99");
        if (modeled != null) {
            includes.add(modeled.toString());
        }
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(), args, Map.of(),
                    includes, "c"));
        }
    }

    private static List<TacInstruction> of(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    /** The comments the translator left, joined. */
    private static String comments(List<TacInstruction> instructions) {
        StringBuilder sb = new StringBuilder();
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Comment c) {
                sb.append(c.text()).append('\n');
            }
        }
        return sb.toString();
    }

    /** The casts of the function, in order. */
    private static List<TacInstruction.Cast> casts(List<TacInstruction> instructions) {
        List<TacInstruction.Cast> out = new ArrayList<>();
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Cast c) {
                out.add(c);
            }
        }
        return out;
    }

    @Test
    void aCastToAFunctionPointerKeepsItsValue() throws Exception {
        TacProgram program = lower(
                "typedef void (*handler_t)(int);\n"
                + "#define SIG_DFL ((void (*)(int))0)\n"
                + "int feat_call(void) { handler_t h = SIG_DFL; return 0; }\n");
        List<TacInstruction> instructions = of(program, "feat_call");
        String said = comments(instructions);
        assertFalse(said.contains("PARM_DECL"),
                "the parameter of the function prototype was translated as "
                        + "the value of the cast:\n" + said);
        assertFalse(said.contains("degraded:"),
                "the cast was reported as a loss:\n" + said);

        List<TacInstruction.Cast> casts = casts(instructions);
        assertEquals(1, casts.size(),
                "the cast to the function pointer did not reach the TAC:\n" + said);
        TacOperand source = casts.get(0).source();
        assertTrue(source instanceof TacOperand.TacConst,
                "the value of the cast is not the constant it was written as: "
                        + source);
        assertEquals(Long.valueOf(0L),
                ((TacOperand.TacConst) source).value(),
                "the value of the cast is not the zero it was written as:\n"
                        + said);
    }

    @Test
    void aFunctionUsedAsAValueReachesTheTac() throws Exception {
        TacProgram program = lower(
                "static void feat_handler(int sig) { (void) sig; }\n"
                + "int feat_call(void) {\n"
                + "    void (*h)(int) = feat_handler;\n"
                + "    h(1);\n"
                + "    return 0;\n"
                + "}\n");
        List<TacInstruction> instructions = of(program, "feat_call");
        String said = comments(instructions);
        assertFalse(said.contains("degraded:"),
                "taking the address of a function was reported as a loss:\n"
                        + said);
        // The pointer holds the function: the TAC says what it points at,
        // even though the call through it cannot be resolved to a body.
        boolean named = false;
        for (TacInstruction ins : instructions) {
            if (String.valueOf(ins).contains("feat_handler")) {
                named = true;
            }
        }
        assertTrue(named,
                "the function pointer does not name the function it points "
                        + "at:\n" + said);
    }
}
