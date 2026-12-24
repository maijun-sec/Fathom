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

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.clang.sidecar.ClangPython;
import io.github.maijunsec.fathom.clang.sidecar.ClangRequest;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R256: the constructor of an object was dropped when the type of the object
 * was written with a template or with a typedef.
 *
 * <p>A declaration carries its type and its initialiser as children, and the
 * initialiser of an object of a class is the call of the constructor.  The
 * front end took the first child that was not a type reference as the
 * initialiser - but the type of an object of a template class carries the
 * template reference, and that reference comes <em>before</em> the constructor
 * call.  So the object of a template class had no constructor call in the TAC
 * at all: the object was there, the call that builds it was not, and the
 * constructor's own body was unreachable code.</p>
 *
 * <p>The name of the constructor call had the same kind of problem.  The
 * class of an object written with a typedef is the class the typedef names,
 * not the typedef; and the class of an object of a template class is the
 * template, not the template with its arguments.  The TAC named the record
 * {@code _Holder} and its destructor {@code ~_Holder}, so a constructor call
 * named {@code Holder} pointed at a function that does not exist.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R256ConstructorCallTest {

    private static Path python;

    @BeforeAll
    static void setUp() {
        python = ClangPython.discover();
        assumeTrue(python != null,
                "no Python interpreter with the libclang binding is installed");
        assumeTrue(ClangPython.hasLibclang(python),
                "the discovered Python has no clang.cindex module");
    }

    /** Lower a C++ snippet with the Clang backend and return the program. */
    private static TacProgram lower(String source) throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r256ctor-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r256ctor.cpp");
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        List<String> args = new ArrayList<>(List.of("-std=c++17"));
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(), args, Map.of(),
                    List.of(), "c++"));
        }
    }

    private static List<TacInstruction> of(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    /** The name of every call the function makes, in order. */
    private static List<String> callNames(List<TacInstruction> instructions) {
        List<String> out = new ArrayList<>();
        for (TacInstruction ins : instructions) {
            if (ins instanceof TacInstruction.Call c
                    && c.function() instanceof TacOperand.TacConst fn) {
                out.add(String.valueOf(fn.value()));
            }
        }
        return out;
    }

    @Test
    void theConstructorOfATemplateObjectReachesTheTac() throws Exception {
        TacProgram program = lower(
                "template <class T>\n"
                + "struct Holder {\n"
                + "    T v;\n"
                + "    Holder() { v = T(); }\n"
                + "    ~Holder() { }\n"
                + "};\n"
                + "void feat_call() {\n"
                + "    Holder<int> h;\n"
                + "    (void) h;\n"
                + "}\n");
        List<TacInstruction> instructions = of(program, "feat_call");
        List<String> calls = callNames(instructions);
        assertTrue(calls.contains("Holder"),
                "the constructor of the object of the template class did not "
                        + "reach the TAC:\n" + calls);
        assertFalse(calls.contains("Holder<int>"),
                "the constructor call was named after the type of the object "
                        + "instead of after the class:\n" + calls);
    }

    @Test
    void theConstructorOfATypedefObjectIsNamedAfterTheClass() throws Exception {
        TacProgram program = lower(
                "typedef struct _Holder {\n"
                + "    int v;\n"
                + "    _Holder() { v = 0; }\n"
                + "    ~_Holder() { }\n"
                + "} Holder;\n"
                + "void feat_call() {\n"
                + "    Holder h;\n"
                + "    (void) h;\n"
                + "}\n");
        List<TacInstruction> instructions = of(program, "feat_call");
        List<String> calls = callNames(instructions);
        assertTrue(calls.contains("_Holder"),
                "the constructor of the object was not named after the class "
                        + "the typedef stands for:\n" + calls);
        assertTrue(calls.contains("~_Holder"),
                "the destructor of the object was not named after the class "
                        + "the typedef stands for:\n" + calls);
        assertFalse(calls.contains("Holder"),
                "the constructor call was named after the typedef:\n" + calls);
    }
}
