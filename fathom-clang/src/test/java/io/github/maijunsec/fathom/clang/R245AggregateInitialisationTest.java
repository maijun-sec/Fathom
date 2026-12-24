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
import java.util.HashMap;
import java.util.LinkedHashMap;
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
 * R245: the values an initialisation and a call pass are the values the
 * source passes.
 *
 * <p>An aggregate initialiser names a value for every member it reaches.
 * The TAC kept one value for the whole aggregate - the last element of the
 * list - so every member of an initialised object ended up with the value
 * of one unrelated field, and the members the list did not reach were never
 * written at all.</p>
 *
 * <p>A call whose source left an argument out gets the declared default.
 * The TAC passed a zero instead, so the callee computed with a value the
 * program never had.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R245AggregateInitialisationTest {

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
    private static TacProgram lower(String source, String language,
                                    String std) throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r245-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r245." + ("c++".equals(language) ? "cpp" : "c"));
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(),
                    List.of("-std=" + std),
                    java.util.Map.of(),
                    List.of(),
                    language));
        }
    }

    private static TacProgram cpp(String source) throws Exception {
        return lower(source, "c++", "c++98");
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

    /** The constant an operand holds, or null when it is not a constant. */
    private static Long constantOf(TacOperand operand) {
        if (operand instanceof TacOperand.TacConst c
                && c.value() instanceof Number n) {
            return n.longValue();
        }
        return null;
    }

    /**
     * The constants written into the members of the object named
     * {@code object}, by member ordinal.
     */
    private static Map<Integer, Long> memberStores(TacProgram program,
                                                    String fn,
                                                    String object) {
        List<TacInstruction> insns = of(program, fn);
        TacOperand.TacVar base = null;
        for (TacInstruction ins : insns) {
            if (ins instanceof TacInstruction.Alloca a
                    && object.equals(a.name())) {
                base = a.target();
            }
        }
        assertNotNull(base, "the object " + object + " was never allocated");
        Map<TacOperand.TacVar, Long> ordinalOf = new HashMap<>();
        for (TacInstruction ins : insns) {
            if (ins instanceof TacInstruction.GetElementPtr g
                    && g.base().equals(base)
                    && g.indices().size() == 1) {
                Long ordinal = constantOf(g.indices().get(0));
                if (ordinal != null) {
                    ordinalOf.put(g.target(), ordinal);
                }
            }
        }
        Map<Integer, Long> out = new LinkedHashMap<>();
        for (TacInstruction ins : insns) {
            if (ins instanceof TacInstruction.Store s
                    && s.address() instanceof TacOperand.TacVar a) {
                Long ordinal = ordinalOf.get(a);
                Long value = constantOf(s.value());
                if (ordinal != null && value != null) {
                    out.put(ordinal.intValue(), value);
                }
            }
        }
        return out;
    }

    /** The constants inserted into the members of a value aggregate. */
    private static List<Long> insertedValues(TacProgram program, String fn) {
        List<Long> out = new ArrayList<>();
        for (TacInstruction ins : of(program, fn)) {
            if (ins instanceof TacInstruction.InsertValue iv) {
                Long value = constantOf(iv.value());
                if (value != null) {
                    out.add(value);
                }
            }
        }
        return out;
    }

    @Test
    void anAggregateInitialiserWritesEveryMember() throws Exception {
        TacProgram program = cpp(
                "struct P { int x; int y; };\n"
                + "int f() { P p = {4, 5}; return p.x + p.y; }\n");
        Map<Integer, Long> stores = memberStores(program, "f", "p");
        assertEquals(Long.valueOf(4L), stores.get(0),
                "the first member did not get the first value: " + stores);
        assertEquals(Long.valueOf(5L), stores.get(1),
                "the second member did not get the second value: " + stores);
    }

    @Test
    void aDesignatedInitialiserWritesTheMemberItNames() throws Exception {
        TacProgram program = cpp(
                "struct P { int x; int y; };\n"
                + "int f() { P p = {.y = 7}; return p.y; }\n");
        Map<Integer, Long> stores = memberStores(program, "f", "p");
        assertEquals(Long.valueOf(7L), stores.get(1),
                "the designated member did not get the value: " + stores);
        assertTrue(stores.get(0) == null,
                "the designated value went to the wrong member: " + stores);
    }

    @Test
    void anArrayOfAggregatesKeepsTheMembersOfEveryElement() throws Exception {
        TacProgram program = lower(
                "struct P { int x; int y; };\n"
                + "int f() { struct P a[2] = {{1, 2}, {3, 4}}; return a[1].y; }\n",
                "c", "c99");
        assertEquals(List.of(1L, 2L, 3L, 4L), insertedValues(program, "f"),
                "the elements of the array did not keep their members");
    }

    @Test
    void aCallWithAnOmittedDefaultArgumentPassesTheDeclaredDefault()
            throws Exception {
        TacProgram program = cpp(
                "int g(int a, int b = 3);\n"
                + "int f() { return g(1); }\n");
        TacInstruction.Call call = null;
        for (TacInstruction ins : of(program, "f")) {
            if (ins instanceof TacInstruction.Call c) {
                call = c;
                break;
            }
        }
        assertNotNull(call, "the call did not reach the TAC");
        assertEquals(2, call.arguments().size(),
                "the call has the wrong number of arguments: " + call);
        assertEquals(Long.valueOf(3L), constantOf(call.arguments().get(1)),
                "the omitted argument is not the declared default: " + call);
    }

    @Test
    void aDefaultArgumentIsEvaluatedWhereTheCallIs() throws Exception {
        // A default argument is evaluated where the call is, so a default
        // that names a global passes that global.
        TacProgram program = cpp(
                "int g = 5;\n"
                + "int h(int a, int b = g);\n"
                + "int f() { return h(1); }\n");
        TacInstruction.Call call = null;
        for (TacInstruction ins : of(program, "f")) {
            if (ins instanceof TacInstruction.Call c) {
                call = c;
                break;
            }
        }
        assertNotNull(call, "the call did not reach the TAC");
        assertEquals(2, call.arguments().size(),
                "the call has the wrong number of arguments: " + call);
        TacOperand second = call.arguments().get(1);
        assertTrue(second instanceof TacOperand.TacVar v && "g".equals(v.name()),
                "the default argument is not the global it names: " + call);
    }

    @Test
    void aConstructorCallNamesTheClassAndNotTheElaboratedType()
            throws Exception {
        // The object is written `struct P p`, so its type is spelled
        // "struct P" - but the constructor is the class's, and the class
        // is "P".
        TacProgram program = cpp(
                "struct P { int x; };\n"
                + "int f() { struct P p; return p.x; }\n");
        String callee = "";
        for (TacInstruction ins : of(program, "f")) {
            if (ins instanceof TacInstruction.Call c
                    && !calleeOf(c).startsWith("~")) {
                callee = calleeOf(c);
                break;
            }
        }
        assertEquals("P", callee,
                "the constructor call does not name the class");
    }
}
