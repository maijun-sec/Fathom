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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;
import io.github.maijunsec.fathom.clang.parse.ModeledHeaders;
import io.github.maijunsec.fathom.clang.parse.TargetTriples;
import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.clang.sidecar.ClangSidecarPool;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R612: the gate for "the parse sees the same program the build saw".
 *
 * <p>libclang predefines the macros of the target it was built for.  On a
 * Windows host that is the MSVC target, so a project that was built with
 * a different compiler used to be parsed as a <em>different program</em>:
 * {@code __MINGW32__} and {@code __STDC__} were missing, the MSVC-only
 * branches were taken, and the headers the project includes were not the
 * ones the build used.</p>
 *
 * <p>The gate pins the target and asserts three things:</p>
 * <ol>
 *   <li>the branch the project's compiler would have taken is the branch
 *       that reaches the TAC (and only that one);</li>
 *   <li>{@code size_t} is available under every target — the modeled
 *       system headers derive it from {@code __SIZE_TYPE__}, which is the
 *       type the target actually uses;</li>
 *   <li>a GCC machine triple maps to the Clang spelling that matches the
 *       same platform.</li>
 * </ol>
 */
class ClangTargetAlignmentTest {

    private static Path python;
    private static Path fixture;

    @BeforeAll
    static void setUp() throws Exception {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
        try (InputStream in = ClangTargetAlignmentTest.class
                .getResourceAsStream("/io/github/maijunsec/fathom/clang/target.c")) {
            assertNotNull(in, "target.c is missing from the test resources");
            Path dir = Files.createTempDirectory("fathom-clang-target-");
            dir.toFile().deleteOnExit();
            fixture = dir.resolve("target.c");
            Files.copy(in, fixture);
            fixture.toFile().deleteOnExit();
        }
    }

    /** Parse the fixture the way the product path does, with a target. */
    private static AstTranslationUnit parse(String target) {
        List<String> args = new ArrayList<>(List.of("-std=gnu11"));
        List<String> includes = new ArrayList<>();
        if (target != null) {
            args.add("-target");
            args.add(target);
        }
        Path modeled = ModeledHeaders.directory(null);
        if (modeled != null) {
            includes.add(modeled.toString());
            args.add("-nostdinc");
            args.add("-DFATHOM_MODELLED_SKIP_BOOL");
        }
        try (ClangSidecarPool pool = ClangSidecarPool.start(1)) {
            return pool.parse(new ClangRequest(
                    fixture.toAbsolutePath().toString(), args, Map.of(), includes, "c"));
        }
    }

    private static List<String> tacNames(AstTranslationUnit tu) {
        TacProgram program = io.github.maijunsec.fathom.clang.translate.ClangTranslator.translate(tu);
        List<String> names = new ArrayList<>();
        for (TacFunction fn : program.functions()) {
            names.add(fn.name());
        }
        return names;
    }

    private static List<String> errors(AstTranslationUnit tu) {
        List<String> out = new ArrayList<>();
        for (AstTranslationUnit.Diagnostic d : tu.diagnostics()) {
            if (d.isError()) {
                out.add(d.message());
            }
        }
        return out;
    }

    @Test
    void theMinGwTargetSelectsTheMinGwBranch() {
        AstTranslationUnit tu = parse("x86_64-w64-windows-gnu");
        List<String> names = tacNames(tu);
        assertTrue(names.contains("r612_mingw_only"),
                "the MinGW branch is missing from the TAC: " + names);
        assertFalse(names.contains("r612_msvc_only"),
                "the MSVC-only branch reached the TAC under a MinGW target: " + names);
        assertFalse(names.contains("r612_linux_only"),
                "the Linux branch reached the TAC under a MinGW target: " + names);
        assertTrue(names.contains("r612_stdc_defined"),
                "__STDC__ was not defined under the MinGW target: " + names);
        assertFalse(names.contains("r612_stdc_not_defined"),
                "the __STDC__-undefined branch reached the TAC: " + names);
    }

    @Test
    void theLinuxTargetSelectsTheLinuxBranch() {
        AstTranslationUnit tu = parse("x86_64-unknown-linux-gnu");
        List<String> names = tacNames(tu);
        assertTrue(names.contains("r612_linux_only"),
                "the Linux branch is missing from the TAC: " + names);
        assertFalse(names.contains("r612_msvc_only"),
                "the MSVC-only branch reached the TAC under a Linux target: " + names);
        assertFalse(names.contains("r612_mingw_only"),
                "the MinGW branch reached the TAC under a Linux target: " + names);
        assertTrue(names.contains("r612_stdc_defined"),
                "__STDC__ was not defined under the Linux target: " + names);
    }

    @Test
    void sizeTIsAvailableUnderEveryTarget() {
        for (String target : new String[] {
                "x86_64-w64-windows-gnu", "x86_64-unknown-linux-gnu",
                "x86_64-pc-windows-msvc" }) {
            AstTranslationUnit tu = parse(target);
            List<String> errs = errors(tu);
            List<String> sizeErrs = new ArrayList<>();
            for (String e : errs) {
                if (e.contains("size_t")) {
                    sizeErrs.add(e);
                }
            }
            assertEquals(List.of(), sizeErrs,
                    "size_t is not available under " + target
                            + " (all diagnostics: " + errs + ")");
            assertTrue(tacNames(tu).contains("r612_size_of_int"),
                    "the size_t function is missing under " + target);
        }
    }

    @Test
    void gccMachineTriplesMapToTheClangSpelling() {
        assertEquals("x86_64-w64-windows-gnu",
                TargetTriples.toClangTriple("x86_64-w64-mingw32"));
        assertEquals("i686-w64-windows-gnu",
                TargetTriples.toClangTriple("i686-w64-mingw32"));
        assertEquals("x86_64-unknown-linux-gnu",
                TargetTriples.toClangTriple("x86_64-linux-gnu"));
        assertEquals("aarch64-unknown-linux-gnu",
                TargetTriples.toClangTriple("aarch64-linux-gnu"));
        assertEquals("x86_64-apple-darwin",
                TargetTriples.toClangTriple("x86_64-apple-darwin20"));
        assertEquals("x86_64-pc-windows-msvc",
                TargetTriples.toClangTriple("x86_64-pc-windows-msvc"));
    }

    @Test
    void anUnknownPlatformKeepsTheHostDefault() {
        // A platform we do not recognise must not be guessed at: a wrong
        // triple silently changes which branches of the source exist.
        assertNull(TargetTriples.toClangTriple("sparc-unknown-none"));
        assertNull(TargetTriples.toClangTriple(""));
        assertNull(TargetTriples.toClangTriple(null));
        assertNull(TargetTriples.toClangTriple("nodash"));
    }

    @Test
    void anInvalidTripleIsRejected() {
        // "-target gnu11" makes libclang fail to load the whole
        // translation unit, so the triple has to be validated before it
        // reaches the parser.
        assertTrue(TargetTriples.isValidTriple("x86_64-w64-windows-gnu"));
        assertFalse(TargetTriples.isValidTriple("gnu11"));
        assertFalse(TargetTriples.isValidTriple(""));
        assertFalse(TargetTriples.isValidTriple(null));
        assertThrows(IllegalArgumentException.class,
                () -> TargetTriples.requireValidTriple("gnu11"));
    }
}
