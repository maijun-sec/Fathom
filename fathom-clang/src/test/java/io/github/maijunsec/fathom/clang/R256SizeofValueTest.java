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
 * R256: the size a {@code sizeof} denotes was the size of the conversion the
 * compiler wraps it in.
 *
 * <p>The value of a {@code sizeof} is a {@code size_t}, so the compiler
 * wraps it in a conversion to {@code size_t} - and that wrapper starts with
 * the same word as the {@code sizeof} it wraps.  The front end decided
 * whether a cursor was a type-trait expression by its first token, so it
 * took the <em>wrapper</em> for the {@code sizeof} itself and never looked
 * at the expression inside it.  The size that reached the TAC was then the
 * size of the conversion - {@code sizeof(size_t)} - and not the size of the
 * operand.</p>
 *
 * <p>{@code fgets(buf, sizeof(*buf), stdin)} wrote half the buffer size into
 * the TAC, and every check that reasons about the size of a buffer reasoned
 * about the wrong number.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R256SizeofValueTest {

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
        Path dir = Files.createTempDirectory("fathom-clang-r256sz-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r256sz.c");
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

    @Test
    void theSizeOfAStructIsTheSizeOfTheStruct() throws Exception {
        // The struct is three ints wide, so `sizeof(*b)` is 12 - and the
        // size of a `size_t` is 8, which is what the wrong answer was.
        TacProgram program = lower(
                "struct box { int a; int b; int c; };\n"
                + "static int take(int n) { return n; }\n"
                + "int feat_call(struct box *b) { return take(sizeof(*b)); }\n");
        List<TacInstruction> instructions = of(program, "feat_call");

        Long size = null;
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Call c && c.arguments().size() == 1) {
                TacOperand arg = c.arguments().get(0);
                if (arg instanceof TacOperand.TacConst k
                        && k.value() instanceof Long value) {
                    size = value;
                }
            }
        }
        assertNotNull(size,
                "the size the call was given did not reach the TAC:\n"
                        + instructions);
        assertEquals(Long.valueOf(12L), size,
                "the size of the struct is not the size that reached the TAC");
    }
}
