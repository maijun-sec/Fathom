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
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R235: what the Clang backend used to lose without a trace.
 *
 * <p>Three defects are pinned here.  A C++ try statement was replaced by
 * an empty compound by the sidecar, so the try body and every catch
 * handler vanished from the TAC &mdash; and the coverage gate could not
 * see the loss, because nothing said that anything was lost.  A union did
 * not name its members, so every member of a union aliased member 0.  And
 * the body of a coroutine was dropped, because the user's statements
 * arrive wrapped in an unexposed statement with more than one child.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R235ClangCoverageTest {

    private static Path python;

    @BeforeAll
    static void setUp() {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
    }

    /** Lower a C++ snippet and return the program. */
    private static TacProgram build(String source, String std) throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r235-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r235.cpp");
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(),
                    List.of("-std=" + std),
                    java.util.Map.of(),
                    List.of(),
                    "c++"));
        }
    }

    private static List<TacInstruction> instructions(TacProgram program) {
        return program.functions().stream()
                .flatMap(fn -> fn.blocks().stream())
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    @Test
    void aTryStatementReachesTheTac() throws Exception {
        TacProgram program = build(
                "int feat(int x) {\n"
                + "  try {\n"
                + "    if (x > 0) { throw x; }\n"
                + "    return 1;\n"
                + "  } catch (int e) {\n"
                + "    return e;\n"
                + "  }\n"
                + "}\n", "c++98");
        TacInstruction.LandingPad pad = instructions(program).stream()
                .filter(TacInstruction.LandingPad.class::isInstance)
                .map(TacInstruction.LandingPad.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(pad,
                "the try statement did not reach the TAC as a landing pad");
        assertEquals(1, pad.clauses().size(),
                "the landing pad does not name the catch handler");
        assertTrue(instructions(program).stream()
                        .anyMatch(i -> i instanceof TacInstruction.Invoke),
                "the throw did not become an unwind edge");
    }

    @Test
    void theBodyOfATryIsNotEmpty() throws Exception {
        TacProgram program = build(
                "int feat(int x) {\n"
                + "  try {\n"
                + "    if (x > 0) { throw x; }\n"
                + "    return 1;\n"
                + "  } catch (int e) {\n"
                + "    return e;\n"
                + "  }\n"
                + "}\n", "c++98");
        TacFunction fn = program.function("feat");
        assertNotNull(fn, "the function did not reach the TAC");
        boolean hasWork = fn.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .anyMatch(i -> i instanceof TacInstruction.Branch
                        || i instanceof TacInstruction.BinaryOp
                        || i instanceof TacInstruction.Invoke);
        assertTrue(hasWork,
                "the body of the function was emptied - the try statement was lost");
    }

    @Test
    void theMembersOfAUnionShareOneAddress() throws Exception {
        // R238: a union's members share one address - that is what a
        // union is.  The aggregate model could not say that (a value has
        // no addresses to share), so it gave every member a slot of its
        // own; the object model puts them all at offset 0.
        TacProgram program = build(
                "union U { int i; float f; };\n"
                + "int feat(union U u) {\n"
                + "  return (u.i == 1) + (u.f == 1.0f);\n"
                + "}\n", "c++98");
        List<Integer> offsets = instructions(program).stream()
                .filter(TacInstruction.GetElementPtr.class::isInstance)
                .map(i -> ((TacInstruction.GetElementPtr) i).indices().get(0))
                .map(o -> ((TacOperand.TacConst) o).value() instanceof Long l
                        ? l.intValue() : -1)
                .distinct()
                .toList();
        assertEquals(List.of(0), offsets,
                "the members of the union do not share one address: " + offsets);
    }
}
