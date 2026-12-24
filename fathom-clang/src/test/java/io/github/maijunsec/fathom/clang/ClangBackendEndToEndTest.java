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

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.printer.TacPrinter;

/**
 * End-to-end check of the Clang TAC backend: a real libclang parse of a
 * real C file, lowered into the real TAC IR.
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed, so the module still builds on a machine without
 * it — the backend itself refuses to run in that case, by design.</p>
 */
class ClangBackendEndToEndTest {

    private static Path python;
    private static Path sample;

    @BeforeAll
    static void setUp() throws Exception {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
        sample = extractSample();
    }

    private static Path extractSample() throws Exception {
        try (InputStream in = ClangBackendEndToEndTest.class
                .getResourceAsStream("/io/github/maijunsec/fathom/clang/sample.c")) {
            assertNotNull(in, "sample.c is missing from the test resources");
            Path dir = Files.createTempDirectory("fathom-clang-test-");
            dir.toFile().deleteOnExit();
            Path file = dir.resolve("sample.c");
            Files.copy(in, file);
            file.toFile().deleteOnExit();
            return file;
        }
    }

    private static TacProgram build() {
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    sample.toAbsolutePath().toString(),
                    List.of("-std=c11"),
                    java.util.Map.of(),
                    List.of(),
                    "c"));
        }
    }

    private static String text(TacProgram program) {
        return new TacPrinter().format(program);
    }

    @Test
    void parsesAndLowersEveryFunction() {
        TacProgram program = build();
        assertNotNull(program);
        assertFalse(program.functions().isEmpty(), "no function was lowered");
        List<String> names = program.functions().stream().map(TacFunction::name).toList();
        assertTrue(names.contains("add"), "add is missing: " + names);
        assertTrue(names.contains("sum_fields"), "sum_fields is missing: " + names);
        assertTrue(names.contains("loop"), "loop is missing: " + names);
        assertTrue(names.contains("branch"), "branch is missing: " + names);
        assertTrue(names.contains("call_site"), "call_site is missing: " + names);
    }

    @Test
    void lowersArithmeticIntoBinaryOpAndAssign() {
        String tac = text(build());
        // `int c = a + b;` must become a BinaryOp followed by an Assign
        // to the SSA version of `c`.
        //
        // R610: the BinaryOp temporary is named `binop`, not `bin` —
        // the same name the CDT backend uses.  The downstream checkers
        // recognise a pointer-arithmetic temporary by its name prefix
        // (TaintChecker's `startsWith("binop")`, FreeNonHeapChecker's
        // `startsWith("binop")`), so the two backends must agree on
        // the name or the Clang side silently loses the taint flow.
        assertTrue(tac.contains("binop_"), "no BinaryOp was emitted:\n" + tac);
        assertTrue(tac.contains("c_0 = "), "the local `c` was never assigned:\n" + tac);
    }

    @Test
    void lowersFieldAccessThroughAPointer() {
        String tac = text(build());
        assertTrue(tac.contains("field_"),
                "no field access was lowered:\n" + tac);
        assertTrue(tac.contains("extractvalue") || tac.contains("ExtractValue"),
                "the field access did not become an extract:\n" + tac);
    }

    @Test
    void lowersLoopsIntoSeveralBasicBlocks() {
        TacProgram program = build();
        TacFunction loop = program.function("loop");
        assertNotNull(loop);
        assertTrue(loop.blockCount() > 1,
                "the loop produced only " + loop.blockCount() + " block(s)");
        String tac = text(program);
        assertTrue(tac.contains("goto "), "the loop has no back edge:\n" + tac);
    }

    @Test
    void lowersConditionalsIntoABranch() {
        String tac = text(build());
        assertTrue(tac.contains("if "), "no conditional branch was emitted:\n" + tac);
    }

    @Test
    void lowersCallsIntoCallInstructions() {
        String tac = text(build());
        assertTrue(tac.contains("call_"), "no call was lowered:\n" + tac);
    }

    @Test
    void aPoolOfSeveralSidecarsParsesTheSameFile() {
        try (ClangSidecarPool pool = ClangSidecarPool.start(2)) {
            assertEquals(2, pool.size());
            for (int i = 0; i < 4; i++) {
                io.github.maijunsec.fathom.clang.ast.AstTranslationUnit tu = pool.parse(
                        ClangRequest.of(sample.toAbsolutePath().toString(), "c")
                                .withArgs(List.of("-std=c11")));
                assertFalse(tu.declarations().isEmpty(),
                        "the translation unit has no declarations");
            }
        }
    }
}
