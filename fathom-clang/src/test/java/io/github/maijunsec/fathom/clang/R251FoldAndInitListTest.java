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

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.parse.ModeledHeaders;
import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R251: the three holes the sharper degradation criterion found.
 *
 * <p>A brace-init list in <em>expression</em> position - the argument of
 * {@code f({1, 2, 3})} - was read as a field-wise aggregate initialisation,
 * so the elements past the first were dropped one by one.  The list of an
 * {@code std::initializer_list} has one member, so it lost every element it
 * had.</p>
 *
 * <p>The CDT backend does not recognise a brace-init list as an expression
 * either, so the same call lost the argument altogether.</p>
 *
 * <p>A fold expression - {@code (args + ... + 0)} - has no cursor kind of
 * its own.  The Clang backend read it as a binary operator and got the
 * <em>opening parenthesis</em> of the fold as the operator, so the whole
 * expression disappeared; the CDT backend <em>summed</em> the operands,
 * whatever operator the fold used.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R251FoldAndInitListTest {

    private static Path python;

    @BeforeAll
    static void setUp() {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
    }

    // ------------------------------------------------------------ clang --

    /** Lower a C++ snippet with the Clang backend and return the program. */
    private static TacProgram lowerCpp(String source) throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r251-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r251.cpp");
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        List<String> args = new ArrayList<>(List.of(
                "-std=c++17", "-nostdinc", "-ferror-limit=0"));
        List<String> includes = new ArrayList<>();
        Path modeled = ModeledHeaders.directory("cpp17");
        if (modeled != null) {
            includes.add(modeled.toString());
        }
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(), args, Map.of(),
                    includes, "c++"));
        }
    }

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

    /** The constants stored into an array, in the order they were stored. */
    private static List<Long> storedConstants(List<TacInstruction> instructions) {
        List<Long> out = new ArrayList<>();
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.ArrayStore s
                    && s.value() instanceof TacOperand.TacConst c
                    && c.value() instanceof Long value) {
                out.add(value);
            }
        }
        return out;
    }

    @Test
    void anInitListArgumentKeepsEveryElement() throws Exception {
        TacProgram program = lowerCpp(
                "#include <initializer_list>\n"
                + "int feat_sum(std::initializer_list<int> l) { return 0; }\n"
                + "int caller() { return feat_sum({1, 2, 3}); }\n");
        List<TacInstruction> instructions = of(program, "caller");
        String said = comments(instructions);
        assertFalse(said.contains("degraded:"),
                "the initialiser list was reported as a loss:\n" + said);
        assertEquals(List.of(1L, 2L, 3L), storedConstants(instructions),
                "the elements of the initialiser list did not all reach the TAC");
    }

    @Test
    void aFoldExpressionIsRecognisedAsAFold() throws Exception {
        TacProgram program = lowerCpp(
                "template <typename... Args> int feat_fold(Args... args) {\n"
                + "    return (args + ... + 0);\n"
                + "}\n"
                + "int caller() { return feat_fold(1, 2, 3); }\n");
        List<TacInstruction> instructions = of(program, "feat_fold");
        String said = comments(instructions);
        assertTrue(said.contains("fold expression"),
                "the fold expression was not recognised as one:\n" + said);
        assertTrue(said.contains("'+'"),
                "the operator of the fold was not recovered:\n" + said);
        assertFalse(said.contains("degraded:"),
                "the fold expression was reported as a loss:\n" + said);
    }

    // ------------------------------------------------------------- cdt --

    @Test
    void theCdtBackendKeepsAnInitListArgument() {
        TacProgram program = lowerCdt(
                "#include <initializer_list>\n"
                + "int feat_sum(std::initializer_list<int> l) { return 0; }\n"
                + "int caller() { return feat_sum({1, 2, 3}); }\n");
        List<TacInstruction> instructions = of(program, "caller");
        String said = comments(instructions);
        assertFalse(said.contains("degraded:"),
                "the initialiser list argument was reported as a loss:\n" + said);
        TacInstruction.Call call = null;
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Call c) {
                call = c;
            }
        }
        assertNotNull(call, "the call did not reach the TAC");
        assertEquals(1, call.arguments().size(),
                "the initialiser list argument was dropped from the call");
        assertEquals(List.of(1L, 2L, 3L), storedConstants(instructions),
                "the elements of the initialiser list did not all reach the TAC");
    }

    @Test
    void theCdtBackendDoesNotSumAFold() {
        TacProgram program = lowerCdt(
                "template <typename... Args> int feat_fold(Args... args) {\n"
                + "    return (args + ... + 0);\n"
                + "}\n"
                + "int caller() { return feat_fold(1, 2, 3); }\n");
        List<TacInstruction> instructions = of(program, "feat_fold");
        String said = comments(instructions);
        assertTrue(said.contains("fold expression"),
                "the fold expression was not recognised as one:\n" + said);
        assertFalse(said.contains("degraded:"),
                "the fold expression was reported as a loss:\n" + said);
        // A fold with `*` used to be lowered as a sum; the value of a fold
        // is not computable from the pattern, so no sum is computed at all.
        TacProgram multiplicative = lowerCdt(
                "template <typename... Args> int feat_mul(Args... args) {\n"
                + "    return (args * ... * 1);\n"
                + "}\n"
                + "int caller() { return feat_mul(1, 2, 3); }\n");
        for (TacInstruction ins : of(multiplicative, "feat_mul")) {
            if (ins instanceof TacInstruction.BinaryOp b) {
                assertFalse("+".equals(b.op().symbol),
                        "the fold was summed instead of being left opaque");
            }
        }
    }
}
