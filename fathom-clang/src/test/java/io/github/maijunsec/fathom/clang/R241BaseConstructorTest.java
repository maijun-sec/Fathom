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
 * R241: a derived object's base is built by the base constructor.
 *
 * <p>C++ builds a derived object in three steps: the base subobjects
 * first, then the members, then the body.  The TAC had only the last
 * two - the base constructor was <em>never called</em>.  The base
 * subobject was therefore never built: the member the base
 * constructor writes was never written, and the base constructor's own
 * body was unreachable code.</p>
 *
 * <p>R241: the base constructor is called on the object the derived
 * constructor is building, before the members are written.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R241BaseConstructorTest {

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
        Path dir = Files.createTempDirectory("fathom-clang-r241-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r241.cpp");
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

    /** The calls of a function. */
    private static List<TacInstruction.Call> calls(TacProgram program, String fn) {
        return of(program, fn).stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .toList();
    }

    @Test
    void theBaseConstructorIsCalledOnTheObjectBeingBuilt() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; Base() { b = 0; } };\n"
                + "class Derived : public Base { public: int d;\n"
                + "  Derived() : Base() { d = 0; } };\n");
        List<TacInstruction.Call> calls = of(program, "Derived").stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .toList();
        assertEquals(1, calls.size(),
                "the derived constructor does not call the base constructor: "
                        + calls);
        TacInstruction.Call call = calls.get(0);
        assertEquals("Base", calleeOf(call),
                "the constructor does not call the base constructor");
        assertNotNull(call.receiver(),
                "the base constructor is called without an object to run on");
    }

    @Test
    void theBaseConstructorRunsBeforeTheMembersAreWritten() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; Base() { b = 0; } };\n"
                + "class Derived : public Base { public: int d;\n"
                + "  Derived() : Base() { d = 0; } };\n");
        List<TacInstruction> insns = of(program, "Derived");
        int callAt = -1;
        int storeAt = -1;
        for (int i = 0; i < insns.size(); i++) {
            TacInstruction ins = insns.get(i);
            if (callAt < 0 && ins instanceof TacInstruction.Call c
                    && "Base".equals(calleeOf(c))) {
                callAt = i;
            }
            if (storeAt < 0 && ins instanceof TacInstruction.Store) {
                storeAt = i;
            }
        }
        assertTrue(callAt >= 0, "the base constructor is not called");
        assertTrue(storeAt >= 0, "the member is not written");
        assertTrue(callAt < storeAt,
                "the member is written before the base constructor runs: "
                        + insns);
    }

    @Test
    void theBaseConstructorGetsTheArgumentsTheInitialiserPasses() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; Base(int v) { b = v; } };\n"
                + "class Derived : public Base { public: int d;\n"
                + "  Derived(int v) : Base(v), d(v) { } };\n");
        List<TacInstruction.Call> calls = of(program, "Derived").stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .toList();
        assertEquals(1, calls.size(),
                "the derived constructor does not call the base constructor: "
                        + calls);
        assertEquals(1, calls.get(0).arguments().size(),
                "the base constructor does not get the argument: "
                        + calls.get(0));
    }

    @Test
    void aMemberInitialiserOfClassTypeIsNotABaseConstructorCall() throws Exception {
        // `t()` is the value the member `t` is given - not a call to
        // another constructor on this object.  The two have the same
        // shape in the AST, so the sidecar has to tell them apart.
        TacProgram program = cpp(
                "class T { public: int v; T() { v = 1; } };\n"
                + "class S { public: T t; S() : t() { } };\n");
        TacFunction ctor = program.function("S");
        assertNotNull(ctor, "the constructor did not reach the TAC");
        TacOperand.TacVar thisObject = ctor.receiverParameter();
        assertNotNull(thisObject,
                "the constructor has no receiver to tell the calls apart");
        List<TacInstruction.Call> onThis = calls(program, "S").stream()
                .filter(c -> thisObject.equals(c.receiver()))
                .toList();
        assertTrue(onThis.isEmpty(),
                "the member initialiser was lowered as a constructor call on"
                        + " this: " + onThis);
    }
}
