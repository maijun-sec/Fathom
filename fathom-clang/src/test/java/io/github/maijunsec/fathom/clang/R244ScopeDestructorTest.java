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

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R244: a local object is destroyed when its scope ends.
 *
 * <p>C++ destroys an automatic object when its scope ends - on every
 * path that leaves the scope.  The TAC did not: the destructor's body
 * was unreachable code.</p>
 *
 * <p>R244: the objects of a block are destroyed at the end of that
 * block, and a {@code return} - which leaves every scope - destroys
 * everything that is still alive.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R244ScopeDestructorTest {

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
        Path dir = Files.createTempDirectory("fathom-clang-r244-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r244.cpp");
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

    /** The destructor calls of a function, in the order they appear. */
    private static List<TacInstruction.Call> destructors(TacProgram program,
                                                         String fn) {
        List<TacInstruction.Call> out = new ArrayList<>();
        for (TacInstruction ins : of(program, fn)) {
            if (ins instanceof TacInstruction.Call c && "~T".equals(calleeOf(c))) {
                out.add(c);
            }
        }
        return out;
    }

    /** The name of the object a destructor call runs on. */
    private static String destroyed(TacInstruction.Call call) {
        TacOperand recv = call.receiver();
        if (recv instanceof TacOperand.TacVar v) {
            return v.name();
        }
        return "?";
    }

    @Test
    void aLocalObjectIsDestroyedWhenItsScopeEnds() throws Exception {
        TacProgram program = cpp(
                "class T { public: int v; ~T() { v = 0; } };\n"
                + "int f() { T t; t.v = 1; return t.v; }\n");
        List<TacInstruction.Call> calls = destructors(program, "f");
        assertEquals(1, calls.size(),
                "the local object is never destroyed: " + calls);
    }

    @Test
    void aReturnDestroysTheObjectBeforeTheReturn() throws Exception {
        TacProgram program = cpp(
                "class T { public: int v; ~T() { v = 0; } };\n"
                + "int f() { T t; t.v = 1; return t.v; }\n");
        List<TacInstruction> insns = of(program, "f");
        int callAt = -1;
        int returnAt = -1;
        for (int i = 0; i < insns.size(); i++) {
            TacInstruction ins = insns.get(i);
            if (callAt < 0 && ins instanceof TacInstruction.Call c
                    && "~T".equals(calleeOf(c))) {
                callAt = i;
            }
            if (returnAt < 0 && ins instanceof TacInstruction.Return) {
                returnAt = i;
            }
        }
        assertTrue(callAt >= 0, "the object is never destroyed");
        assertTrue(returnAt >= 0, "the function does not return");
        assertTrue(callAt < returnAt,
                "the object is destroyed after the function returned: " + insns);
    }

    @Test
    void theObjectsAreDestroyedInTheReverseOrderOfConstruction() throws Exception {
        // The inner scope ends first, so its object is destroyed first.
        TacProgram program = cpp(
                "class T { public: int v; ~T() { v = 0; } };\n"
                + "int f() { T a; { T b; b.v = 1; } return a.v; }\n");
        List<TacInstruction.Call> calls = destructors(program, "f");
        assertEquals(2, calls.size(),
                "the two objects are not both destroyed: " + calls);
        assertEquals("b", destroyed(calls.get(0)),
                "the inner scope's object is not destroyed first: " + calls);
        assertEquals("a", destroyed(calls.get(1)),
                "the outer scope's object is not destroyed last: " + calls);
    }

    @Test
    void everyPathThatLeavesTheFunctionDestroysTheObject() throws Exception {
        // Two returns: each path out of the function destroys the object
        // on its own way.
        TacProgram program = cpp(
                "class T { public: int v; ~T() { v = 0; } };\n"
                + "int f(int x) { T t; t.v = 1; if (x) { return t.v; }\n"
                + " return t.v; }\n");
        assertEquals(2, destructors(program, "f").size(),
                "one of the two ways out of the function does not destroy the"
                        + " object");
    }
}
