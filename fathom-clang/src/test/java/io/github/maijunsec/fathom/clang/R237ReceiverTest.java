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
import static org.junit.jupiter.api.Assertions.assertNull;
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
 * R237: the receiver of a C++ member call.
 *
 * <p>The receiver cannot be one of the arguments: the sink families
 * recognise their arguments by position, and a member call and a free
 * function of the same name do not agree on those positions.  So the
 * receiver travels in a channel of its own, and the arguments keep the
 * positions they had.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R237ReceiverTest {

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
        Path dir = Files.createTempDirectory("fathom-clang-r237-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r237.cpp");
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

    private static List<TacInstruction> instructionsOf(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    /**
     * The call to the callee named {@code name}.
     *
     * <p>The call is picked by its callee, not by its position: a
     * statement that declares an object of a class type calls the
     * implicit default constructor first, and that call comes before
     * the one the test is about.</p>
     */
    private static TacInstruction.Call callTo(TacProgram program, String fn, String name) {
        return instructionsOf(program, fn).stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .filter(c -> name.equals(calleeName(c.function())))
                .findFirst()
                .orElse(null);
    }

    /**
     * The name of the callee a call names.
     *
     * <p>A member call names its method with a constant, a free
     * function with a variable that holds the function - the name of
     * the variable is the name of the function.</p>
     */
    private static String calleeName(TacOperand function) {
        if (function instanceof TacOperand.TacVar v) {
            return v.name();
        }
        if (function instanceof TacOperand.TacConst c) {
            Object value = c.value();
            return value == null ? "" : value.toString();
        }
        return "";
    }

    @Test
    void aMemberCallCarriesTheReceiver() throws Exception {
        TacProgram program = build(
                "class C { public: int v; int get() { return v; } };\n"
                + "int use() { C c; c.v = 1; return c.get(); }\n", "c++98");
        TacInstruction.Call call = callTo(program, "use", "get");
        assertNotNull(call, "the member call did not reach the TAC");
        assertNotNull(call.receiver(),
                "the member call carries no receiver: the callee cannot see"
                        + " the object it is called on");
    }

    @Test
    void theReceiverIsNotOneOfTheArguments() throws Exception {
        TacProgram program = build(
                "class C { public: int v; int get(int x) { return v + x; } };\n"
                + "int use() { C c; c.v = 1; return c.get(7); }\n", "c++98");
        TacInstruction.Call call = callTo(program, "use", "get");
        assertNotNull(call, "the member call did not reach the TAC");
        assertEquals(1, call.arguments().size(),
                "the receiver took a slot of the arguments: the argument"
                        + " positions the sink families rely on moved");
    }

    @Test
    void aMethodHasAReceiverParameter() throws Exception {
        TacProgram program = build(
                "class C { public: int v; int get() { return v; } };\n", "c++98");
        TacFunction fn = program.function("get");
        assertNotNull(fn, "the method did not reach the TAC");
        assertNotNull(fn.receiverParameter(),
                "the method has no receiver parameter, so `this` is not the"
                        + " object the caller passes");
        assertTrue(fn.parameters().stream()
                        .noneMatch(p -> p.name().equals("this")),
                "the receiver took a slot of the declared parameters");
    }

    @Test
    void anInheritedMethodCallPassesTheEnclosingObject() throws Exception {
        TacProgram program = build(
                "class B { public: int base_value() { return 1; } };\n"
                + "class D : public B { public: int derived_value() "
                + "{ return base_value() + 1; } };\n"
                + "int use() { D d; return d.derived_value(); }\n", "c++98");
        TacInstruction.Call call = callTo(program, "derived_value", "base_value");
        assertNotNull(call, "the inherited method was not called at all");
        assertNotNull(call.receiver(),
                "the inherited method is called without the object it is"
                        + " called on");
    }

    @Test
    void anOrdinaryCallCarriesNoReceiver() throws Exception {
        TacProgram program = build(
                "int plain(int x) { return x + 1; }\n"
                + "int use() { return plain(2); }\n", "c++98");
        TacInstruction.Call call = callTo(program, "use", "plain");
        assertNotNull(call, "the call did not reach the TAC");
        assertNull(call.receiver(),
                "an ordinary call grew a receiver");
    }
}
