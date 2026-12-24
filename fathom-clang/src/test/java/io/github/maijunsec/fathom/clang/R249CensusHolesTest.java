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
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R249: the two holes the coverage census found in ordinary code.
 *
 * <p>An inline type definition - {@code struct { char a; int b; } v;} - was
 * taken for the <em>initialiser</em> of the variable it belongs to, so the
 * variable's value was unknown and the census saw a construct the front end
 * did not recognise.</p>
 *
 * <p>A GNU statement expression - {@code ({ int t = x + 1; t * 2; })} - was
 * not a construct the front end knew at all: the whole expression, and every
 * statement in it, was missing from the TAC, and the value of the expression
 * was a zero the program never had.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R249CensusHolesTest {

    private static Path python;

    @BeforeAll
    static void setUp() {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
    }

    /** Lower a snippet and return the program. */
    private static TacProgram lower(String source) throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r249-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r249.c");
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(),
                    List.of("-std=c11"),
                    Map.of(),
                    List.of(),
                    "c"));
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

    @Test
    void anInlineTypeDefinitionIsNotTheInitialiserOfItsVariable() throws Exception {
        TacProgram program = lower(
                "struct { char charFirst; int intSecond; } v;\n"
                + "int anon_fn(void) { return v.intSecond; }\n");
        String said = comments(of(program, "anon_fn"));
        assertFalse(said.contains("unhandled"),
                "the inline type definition was taken for the initialiser:\n"
                + said);
        // The member is still read at its own ordinal: the layout of the
        // anonymous type reaches the TAC through the type itself.
        boolean readSecond = false;
        for (TacInstruction ins : of(program, "anon_fn")) {
            if (ins instanceof TacInstruction.ExtractValue e
                    && e.indices().equals(List.of(1))) {
                readSecond = true;
            }
        }
        assertTrue(readSecond,
                "the second member of the anonymous struct was not read at "
                + "its own ordinal");
    }

    @Test
    void aStatementExpressionIsLoweredToItsValue() throws Exception {
        TacProgram program = lower(
                "int stmt_fn(int x) { int y = ({ int t = x + 1; t * 2; }); return y; }\n");
        List<TacInstruction> instructions = of(program, "stmt_fn");
        String said = comments(instructions);
        assertFalse(said.contains("unhandled"),
                "the statement expression was not lowered:\n" + said);

        // The value of the expression is the value of the last expression
        // statement of the block - the multiplication - and it is what
        // `y` is assigned.
        TacOperand multiplied = null;
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.BinaryOp b
                    && "*".equals(b.op().symbol)) {
                multiplied = b.target();
            }
        }
        assertNotNull(multiplied,
                "the multiplication of the statement expression is not in the TAC");
        boolean assigned = false;
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Assign a
                    && a.target() instanceof TacOperand.TacVar v
                    && "y".equals(v.name())
                    && multiplied.equals(a.source())) {
                assigned = true;
            }
        }
        assertTrue(assigned,
                "the value of the statement expression did not reach `y`");
    }

    @Test
    void theCensusSeesNoConstructLeftBehind() throws Exception {
        // The census is the instrument that found both holes: it asks the
        // sidecar how many constructs of the file it looked at and how
        // many of them it did not recognise.
        TacProgram program = lower(
                "struct { char charFirst; int intSecond; } v;\n"
                + "int stmt_fn(int x) { int y = ({ int t = x + 1; t * 2; }); return y; }\n");
        assertEquals(1, program.functions().size(),
                "the function of the file did not reach the TAC");
        for (TacInstruction ins : of(program, "stmt_fn")) {
            if (ins instanceof TacInstruction.Comment c) {
                assertFalse(c.text().contains("unhandled"),
                        "a construct of the file was left behind: " + c.text());
            }
        }
    }
}
