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
 * R242: the default constructor C++ gives a class that has none.
 *
 * <p>libclang does not expose the <em>implicit</em> default constructor
 * of a class - a class without a user-written constructor has no
 * constructor cursor at all.  But C++ still has one, and it builds the
 * base subobjects and the class-typed members.  Without it the TAC had
 * no constructor function for such a class at all: {@code Derived x;}
 * called a function that did not exist, and the base constructor never
 * ran.</p>
 *
 * <p>R242: the sidecar synthesises the constructor, and the translator
 * lowers it like any other one.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R242ImplicitConstructorTest {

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
        Path dir = Files.createTempDirectory("fathom-clang-r242-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r242.cpp");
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

    /** The calls of a function, with the name of each callee. */
    private static List<TacInstruction.Call> calls(TacProgram program, String fn) {
        return of(program, fn).stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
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

    /** How many functions of the program carry the given name. */
    private static long countNamed(TacProgram program, String name) {
        return program.functions().stream()
                .filter(f -> f != null && name.equals(f.name()))
                .count();
    }

    @Test
    void aClassWithoutAConstructorHasOneInTheTac() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; Base() { b = 0; } };\n"
                + "class Derived : public Base { public: int d; };\n");
        assertEquals(1, countNamed(program, "Derived"),
                "the class without a constructor has no constructor in the "
                        + "TAC");
    }

    @Test
    void theImplicitConstructorRunsTheBaseConstructor() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; Base() { b = 0; } };\n"
                + "class Derived : public Base { public: int d; };\n");
        List<TacInstruction.Call> calls = calls(program, "Derived");
        assertEquals(1, calls.size(),
                "the implicit constructor does not call the base "
                        + "constructor: " + calls);
        assertEquals("Base", calleeOf(calls.get(0)),
                "the implicit constructor does not call the base constructor");
        assertNotNull(calls.get(0).receiver(),
                "the base constructor is called without an object to run on");
    }

    @Test
    void theImplicitConstructorRunsTheClassTypedMembersConstructor() throws Exception {
        TacProgram program = cpp(
                "class T { public: int v; T() { v = 1; } };\n"
                + "class S { public: T t; };\n");
        List<TacInstruction.Call> calls = calls(program, "S");
        assertEquals(1, calls.size(),
                "the implicit constructor does not call the member's "
                        + "constructor: " + calls);
        assertEquals("T", calleeOf(calls.get(0)),
                "the implicit constructor does not call the member's "
                        + "constructor");
        assertNotNull(calls.get(0).receiver(),
                "the member's constructor is called without the member to "
                        + "run on");
    }

    @Test
    void aClassWithItsOwnConstructorDoesNotGetASecondOne() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; Base() { b = 0; } };\n"
                + "class Derived : public Base { public: int d;\n"
                + "  Derived() : Base() { d = 0; } };\n");
        assertEquals(1, countNamed(program, "Derived"),
                "the class with its own constructor got a second one");
    }
}
