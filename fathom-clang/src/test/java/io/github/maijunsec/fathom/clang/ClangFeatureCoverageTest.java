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

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.printer.TacPrinter;
import io.github.maijunsec.fathom.tac.translate.TacBuilderContext;

/**
 * R609: the gate for "every language construct reaches the TAC".
 *
 * <p>Two probes ({@code features_c.c} and {@code features_cpp.cpp}) carry
 * one language construct per function.  The gate asserts that</p>
 *
 * <ol>
 *   <li>every function of the manifest ends up in the TAC program, and</li>
 *   <li>no function body contains an {@code unhandled ...} marker.</li>
 * </ol>
 *
 * <p>The second assertion is the one that matters.  The translator
 * reports a construct it does not understand with a comment instead of
 * dropping it silently, so "no marker anywhere" is the machine-checkable
 * form of "nothing was skipped".  A construct that the backend cannot
 * lower yet therefore fails the gate loudly rather than quietly
 * disappearing from the analysis.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class ClangFeatureCoverageTest {

    /** The C constructs the backend must lower. */
    private static final List<String> C_FUNCTIONS = List.of(
            "feat_c_scalar_init",
            "feat_c_operators",
            "feat_c_compound_assign",
            "feat_c_incdec",
            "feat_c_pointers",
            "feat_c_arrays",
            "feat_c_designated",
            "feat_c_records",
            "feat_c_bitfields",
            "feat_c_enum",
            "feat_c_typedef",
            "feat_c_helper",
            "feat_c_inline",
            "feat_c_recursive",
            "feat_c_variadic",
            "feat_c_fnptr_target",
            "feat_c_fnptr",
            "feat_c_ifelse",
            "feat_c_loops",
            "feat_c_switch",
            "feat_c_goto",
            "feat_c_expr_forms",
            "feat_c_casts",
            "feat_c_sizeof",
            "feat_c_strings",
            "feat_c_compound_literal",
            "feat_c_static_storage",
            "feat_c_qualified",
            "feat_c_leaf",
            "feat_c_mid",
            "feat_c_chain",
            "feat_c_assign_value",
            "feat_c_ptr_ptr",
            "feat_c_make",
            "feat_c_use_pair");

    /** The C++ constructs the backend must lower. */
    private static final List<String> CPP_FUNCTIONS = List.of(
            "feat_cpp_point::feat_cpp_point",
            "feat_cpp_point::sum",
            "feat_cpp_point::set",
            "feat_cpp_base::value",
            "feat_cpp_derived::value",
            "feat_cpp_ns::helper",
            "feat_cpp_byref",
            "feat_cpp_default",
            "feat_cpp_vec::operator+",
            "feat_cpp_vec::operator+=",
            "feat_cpp_vec::operator==",
            "feat_cpp_tmpl_add",
            "feat_cpp_tmpl_box::get",
            "feat_cpp_lambda",
            "feat_cpp_new_delete",
            "feat_cpp_range_for",
            "feat_cpp_auto",
            "feat_cpp_exception",
            "feat_cpp_counter::bump",
            "feat_cpp_counter::feat_cpp_counter",
            "feat_cpp_outer::make",
            "feat_cpp_friend",
            "feat_cpp_casts",
            "feat_cpp_copyable::feat_cpp_copyable",
            "feat_cpp_copyable::operator=",
            "feat_cpp_constexpr_fn",
            "feat_cpp_enum_class",
            "feat_cpp_delegating::feat_cpp_delegating",
            "feat_cpp_tmpl_member::id",
            "feat_cpp_variadic",
            "feat_cpp_decltype",
            "feat_cpp_trailing",
            "feat_cpp_braced",
            "feat_cpp_this",
            "feat_cpp_overload",
            "feat_cpp_mi3::both");

    private static Path python;
    private static Path cFile;
    private static Path cppFile;

    @BeforeAll
    static void setUp() throws Exception {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
        cFile = extract("/io/github/maijunsec/fathom/clang/features/features_c.c", "features_c.c");
        cppFile = extract("/io/github/maijunsec/fathom/clang/features/features_cpp.cpp", "features_cpp.cpp");
    }

    private static Path extract(String resource, String name) throws Exception {
        try (InputStream in = ClangFeatureCoverageTest.class.getResourceAsStream(resource)) {
            assertNotNull(in, resource + " is missing from the test resources");
            Path dir = Files.createTempDirectory("fathom-clang-features-");
            dir.toFile().deleteOnExit();
            Path file = dir.resolve(name);
            Files.copy(in, file);
            file.toFile().deleteOnExit();
            return file;
        }
    }

    private static TacProgram lower(Path file, String language, String std) {
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(),
                    List.of("-std=" + std),
                    Map.of(),
                    List.of(),
                    language));
        }
    }

    private static List<String> qualifiedNames(TacProgram program) {
        List<String> names = new ArrayList<>();
        for (TacFunction fn : program.functions()) {
            names.add(fn.qualifiedName());
        }
        return names;
    }

    /**
     * The lines that report that a construct was not lowered.
     *
     * <p>R247: the translator marks the comment itself, so this test does
     * not read the text for the word "unhandled".  A name in the source
     * may contain that word - a method called {@code unhandled_exception}
     * would then be reported as a construct the backend did not
     * understand, although it understood it perfectly well.</p>
     */
    private static List<String> unhandledLines(TacProgram program) {
        List<String> out = new ArrayList<>();
        String[] lines = new TacPrinter().format(program).split("\\R");
        String fn = null;
        for (String line : lines) {
            if (line.startsWith("function ")) {
                fn = line.substring("function ".length()).split("\\s")[0];
            }
            if (line.startsWith("// " + TacBuilderContext.DEGRADED)) {
                out.add(fn + ": " + line.trim());
            }
        }
        return out;
    }

    @Test
    void everyCConstructReachesTheTac() {
        TacProgram program = lower(cFile, "c", "c11");
        List<String> names = qualifiedNames(program);
        List<String> missing = new ArrayList<>();
        for (String expected : C_FUNCTIONS) {
            if (!names.contains(expected)) {
                missing.add(expected);
            }
        }
        assertEquals(List.of(), missing,
                "these C functions never reached the TAC: " + missing
                        + "\nlowered: " + names);
    }

    @Test
    void everyCppConstructReachesTheTac() {
        TacProgram program = lower(cppFile, "c++", "c++17");
        List<String> names = qualifiedNames(program);
        List<String> missing = new ArrayList<>();
        for (String expected : CPP_FUNCTIONS) {
            if (!names.contains(expected)) {
                missing.add(expected);
            }
        }
        assertEquals(List.of(), missing,
                "these C++ functions never reached the TAC: " + missing
                        + "\nlowered: " + names);
    }

    /**
     * R611: a function that reaches the TAC is not enough — its
     * <em>body</em> has to reach the TAC as well.
     *
     * <p>Clang parses a dependent template body lazily: the body is only
     * parsed when the template is instantiated.  An uninstantiated
     * template therefore has no body in the AST, and the backend
     * lowered it as an <em>empty</em> function — which satisfies
     * {@link #everyCppConstructReachesTheTac()} while analysing
     * nothing.  The switch {@code -fno-delayed-template-parsing} makes
     * Clang parse every template body at its definition point, and this
     * assertion is what keeps it that way.</p>
     */
    @Test
    void templateBodiesAreLoweredNotJustTheirNames() {
        TacProgram program = lower(cppFile, "c++", "c++17");
        for (String name : List.of("feat_cpp_tmpl_add",
                "feat_cpp_tmpl_box::get",
                "feat_cpp_tmpl_member::id",
                "feat_cpp_variadic")) {
            TacFunction fn = program.function(name);
            assertNotNull(fn, "the template function " + name + " did not lower");
            int meaningful = 0;
            for (var bb : fn.blocks()) {
                for (var ins : bb.instructions()) {
                    if (ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Assign
                            || ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.BinaryOp
                            || ins instanceof io.github.maijunsec.fathom.tac.ir.TacInstruction.Return) {
                        meaningful++;
                    }
                }
            }
            assertTrue(meaningful > 0,
                    "the body of the template function " + name
                            + " was not lowered — the function is empty, so"
                            + " nothing inside it is analysed");
        }
    }

    @Test
    void noCConstructIsSilentlyDropped() {
        TacProgram program = lower(cFile, "c", "c11");
        assertEquals(List.of(), unhandledLines(program),
                "the C backend did not understand these constructs:\n"
                        + String.join("\n", unhandledLines(program)));
    }

    @Test
    void noCppConstructIsSilentlyDropped() {
        TacProgram program = lower(cppFile, "c++", "c++17");
        assertEquals(List.of(), unhandledLines(program),
                "the C++ backend did not understand these constructs:\n"
                        + String.join("\n", unhandledLines(program)));
    }

    @Test
    void aCanonicalForLoopFillsTheLoopSideTable() {
        // R609: the loop-bound rule is a pure consumer of the per-loop
        // side-table.  Without the entry the rule never fires on this
        // backend, because it has no other source for the induction
        // variable.
        TacProgram program = lower(cFile, "c", "c11");
        TacFunction loops = program.function("feat_c_loops");
        assertNotNull(loops, "the loop probe did not lower");
        Map<String, io.github.maijunsec.fathom.tac.ir.LoopInfo> infos = loops.loopInfos();
        assertTrue(!infos.isEmpty(),
                "the for-loop did not fill the loop side-table");
        long canonical = infos.values().stream()
                .filter(io.github.maijunsec.fathom.tac.ir.LoopInfo::isCanonical)
                .count();
        assertTrue(canonical >= 1,
                "the canonical for-loop was not recognised: " + infos.values());
        boolean foundInduction = infos.values().stream()
                .anyMatch(i -> i.isCanonical()
                        && i.inductionVar() != null
                        && "k".equals(i.inductionVar().name()));
        assertTrue(foundInduction,
                "the induction variable was not captured: " + infos.values());
    }

    @Test
    void theLoweredTACCarriesSourceLocations() {
        // R609: an instruction without a location leaves the findings
        // that anchor on it without a file and a line, and the rules
        // that need one never fire at all.
        TacProgram program = lower(cFile, "c", "c11");
        Map<io.github.maijunsec.fathom.tac.ir.TacInstruction, io.github.maijunsec.fathom.tac.ir.SourceLocation> locs =
                program.sourceMap().instructions();
        int total = 0;
        int located = 0;
        for (TacFunction fn : program.functions()) {
            for (var bb : fn.blocks()) {
                for (var ins : bb.instructions()) {
                    total++;
                    if (locs.containsKey(ins)) {
                        located++;
                    }
                }
            }
        }
        assertTrue(total > 0, "the probe did not lower");
        // Phi and Return are synthesised by the CFG builder, so they
        // have no source range of their own; everything else must.
        assertTrue(located * 10 >= total * 9,
                "only " + located + " of " + total + " instructions carry a location");
    }
}
