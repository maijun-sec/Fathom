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
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.printer.TacPrinter;

/**
 * End-to-end check of the C++ subset the Clang backend supports.
 *
 * <p>Every case here is a bug that was found by lowering a real C++ file
 * and reading the TAC: the constructor call was mistaken for a call to
 * its first argument, the closure body was inlined into the enclosing
 * function and destroyed its control-flow graph, the receiver of a member
 * call was dropped, the methods of a record never reached the top level,
 * and the body of a function template was never lowered at all.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class ClangCppEndToEndTest {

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
        try (InputStream in = ClangCppEndToEndTest.class
                .getResourceAsStream("/io/github/maijunsec/fathom/clang/sample.cpp")) {
            assertNotNull(in, "sample.cpp is missing from the test resources");
            Path dir = Files.createTempDirectory("fathom-clang-cpp-test-");
            dir.toFile().deleteOnExit();
            Path file = dir.resolve("sample.cpp");
            Files.copy(in, file);
            file.toFile().deleteOnExit();
            return file;
        }
    }

    private static TacProgram build() {
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    sample.toAbsolutePath().toString(),
                    List.of("-std=c++17"),
                    java.util.Map.of(),
                    List.of(),
                    "c++"));
        }
    }

    private static String text(TacProgram program) {
        return new TacPrinter().format(program);
    }

    @Test
    void lowersTheMethodsOfARecord() {
        TacProgram program = build();
        List<String> names = program.functions().stream().map(TacFunction::name).toList();
        assertTrue(names.contains("sum"),
                "the method `sum` is missing: " + names);
        assertTrue(names.contains("set"),
                "the method `set` is missing: " + names);
        assertTrue(names.contains("get"),
                "the method `get` is missing: " + names);
        TacFunction sum = program.function("sum");
        assertNotNull(sum);
        assertEquals("Point", sum.enclosingClass(),
                "the method lost its enclosing class");
    }

    @Test
    void aConstructorCallIsNamedAfterTheClass() {
        String tac = text(build());
        // `Point p(n, n + 1);` used to be lowered as a call to `n` —
        // the constructor call has no callee child, so the first
        // argument was mistaken for the callee.
        assertTrue(tac.contains("\"Point\""),
                "the constructor call is not named after the class:\n" + tac);
        assertFalse(tac.contains("call_0 = n_0("),
                "the constructor call still calls its first argument:\n" + tac);
    }

    @Test
    void aMemberCallKeepsTheMethodNameAsTheCallee() {
        String tac = text(build());
        assertTrue(tac.contains("\"set\""),
                "the member call lost the method name:\n" + tac);
        assertTrue(tac.contains("\"sum\""),
                "the member call lost the method name:\n" + tac);
    }

    @Test
    void aClosureBecomesAFunctionOfItsOwn() {
        TacProgram program = build();
        List<String> names = program.functions().stream().map(TacFunction::name).toList();
        assertTrue(names.stream().anyMatch(n -> n.startsWith("lambda$")),
                "the closure was not lowered as a function: " + names);
        String tac = text(program);
        // The captured variable is passed ahead of the call arguments.
        assertTrue(tac.contains("\"lambda$"),
                "the closure call is not visible:\n" + tac);
    }

    @Test
    void aClosureDoesNotTerminateTheEnclosingFunction() {
        TacProgram program = build();
        TacFunction use = program.function("use");
        assertNotNull(use);
        // The closure's `return` used to end the enclosing function, so
        // the body after the closure was never reached.
        String tac = text(program);
        int closure = tac.indexOf("function lambda$");
        int useStart = tac.indexOf("function use");
        assertTrue(closure > 0 && useStart > 0, "the sample did not lower:\n" + tac);
        String useBody = tac.substring(useStart, closure > useStart ? closure : tac.length());
        assertTrue(useBody.contains("return "),
                "the enclosing function has no return:\n" + useBody);
    }

    @Test
    void lowersTheBodyOfAFunctionTemplate() {
        TacProgram program = build();
        TacFunction twice = program.function("twice");
        assertNotNull(twice, "the function template was not lowered");
        String tac = text(program);
        // R610: the BinaryOp temporary is named `binop` — the same name
        // the CDT backend uses, because the downstream checkers match
        // on that prefix.
        assertTrue(tac.contains("binop_"),
                "the template body was not lowered:\n" + tac);
    }

    @Test
    void reportsThatTemplateInstantiationsAreNotAvailable() {
        String tac = text(build());
        assertTrue(tac.contains("does not expose the instantiations"),
                "the limit of the template support was not reported:\n" + tac);
    }
}
