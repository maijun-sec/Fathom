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
 * R243: {@code delete p} runs the destructor before the memory goes away.
 *
 * <p>The TAC used to free the memory and nothing else, so the
 * destructor's body was unreachable code - and the destructor is where
 * the cleanup usually is.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R243DestructorTest {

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
    private static TacProgram cpp(String source) throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r243-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r243.cpp");
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(),
                    List.of("-std=c++98"),
                    java.util.Map.of(),
                    List.of(),
                    "c++"));
        }
    }

    private static List<TacInstruction> of(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    /** The name of the callee of a call, or "" when it is not a name. */
    private static String calleeOf(TacInstruction.Call call) {
        TacOperand fn = call.function();
        if (fn instanceof TacOperand.TacConst c && c.value() instanceof String s) {
            return s;
        }
        return "";
    }

    @Test
    void deleteRunsTheDestructor() throws Exception {
        TacProgram program = cpp(
                "class T { public: int v; ~T() { v = 0; } };\n"
                + "void f() { T *p = new T(); delete p; }\n");
        List<TacInstruction.Call> calls = of(program, "f").stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .filter(c -> "~T".equals(calleeOf(c)))
                .toList();
        assertEquals(1, calls.size(),
                "the destructor is not called when the object is deleted");
        assertNotNull(calls.get(0).receiver(),
                "the destructor is called without the object to run on");
    }

    @Test
    void theDestructorRunsBeforeTheMemoryIsFreed() throws Exception {
        TacProgram program = cpp(
                "class T { public: int v; ~T() { v = 0; } };\n"
                + "void f() { T *p = new T(); delete p; }\n");
        List<TacInstruction> insns = of(program, "f");
        int callAt = -1;
        int freeAt = -1;
        for (int i = 0; i < insns.size(); i++) {
            TacInstruction ins = insns.get(i);
            if (callAt < 0 && ins instanceof TacInstruction.Call c
                    && "~T".equals(calleeOf(c))) {
                callAt = i;
            }
            if (freeAt < 0 && ins instanceof TacInstruction.Free) {
                freeAt = i;
            }
        }
        assertTrue(callAt >= 0, "the destructor is not called");
        assertTrue(freeAt >= 0, "the memory is not freed");
        assertTrue(callAt < freeAt,
                "the memory is freed before the destructor runs: " + insns);
    }

    @Test
    void deleteOfSomethingThatIsNotAnObjectCallsNoDestructor() throws Exception {
        TacProgram program = cpp(
                "void f() { int *p = 0; delete (void *)p; }\n");
        List<TacInstruction.Call> calls = of(program, "f").stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .filter(c -> calleeOf(c).startsWith("~"))
                .toList();
        assertTrue(calls.isEmpty(),
                "something that is not an object got a destructor: " + calls);
    }
}
