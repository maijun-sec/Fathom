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
 * R236: the C++ object model the TAC used to fake.
 *
 * <p>Four defects are pinned here.  {@code this} was the string
 * {@code "this"}, so a member of it was read as the constant zero and
 * every member of the class read the same value.  A method of a base
 * class was reported as a <em>field</em> of the derived class, so a call
 * of an inherited method became "read field 0 and call it" - a call of a
 * constant.  An implicit conversion overwrote the type of the operand it
 * converted, so {@code new Derived()} allocated a {@code Base}.  And a
 * write to a member of {@code this} was dropped: the assignment fell
 * through to a plain temporary and the member was never written.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R236ObjectModelTest {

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
        Path dir = Files.createTempDirectory("fathom-clang-r236-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r236.cpp");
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

    private static List<TacInstruction> instructions(TacProgram program) {
        return program.functions().stream()
                .flatMap(fn -> fn.blocks().stream())
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    private static List<TacInstruction> instructionsOf(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    @Test
    void thisIsAnObjectAndNotAString() throws Exception {
        TacProgram program = build(
                "class C {\n"
                + "public:\n"
                + "  int v;\n"
                + "  int get() { return v; }\n"
                + "};\n"
                + "int use() { C c; return c.get(); }\n", "c++98");
        TacFunction fn = program.function("get");
        assertNotNull(fn, "the method did not reach the TAC");
        List<TacInstruction> body = instructionsOf(program, "get");
        assertFalse(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.Assign a
                                && a.source() instanceof TacOperand.TacConst c
                                && "this".equals(c.value())),
                "`this` is still the string constant \"this\"");
        // R238: the member is read out of the object's memory, so the
        // read is a load from the receiver's address.
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.GetElementPtr),
                "the member of `this` is not read at an offset of the object");
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.Load),
                "the member of `this` is not read out of memory");
    }

    @Test
    void theMembersOfTheObjectAreNotAllTheSameValue() throws Exception {
        TacProgram program = build(
                "class C {\n"
                + "public:\n"
                + "  int a;\n"
                + "  int b;\n"
                + "  int sum() { return a + b; }\n"
                + "};\n", "c++98");
        // R238: the two members sit at two offsets of the object.
        List<Integer> offsets = instructionsOf(program, "sum").stream()
                .filter(TacInstruction.GetElementPtr.class::isInstance)
                .map(i -> ((TacInstruction.GetElementPtr) i).indices().get(0))
                .map(o -> ((TacOperand.TacConst) o).value() instanceof Long l
                        ? l.intValue() : -1)
                .distinct()
                .toList();
        assertEquals(2, offsets.size(),
                "the two members of the object are at the same offset: " + offsets);
    }

    @Test
    void aWriteToAMemberOfThisIsRecorded() throws Exception {
        TacProgram program = build(
                "class C {\n"
                + "public:\n"
                + "  int v;\n"
                + "  void set(int x) { v = x; }\n"
                + "};\n", "c++98");
        // R238: the write goes into the object's memory.
        assertTrue(instructionsOf(program, "set").stream()
                        .anyMatch(i -> i instanceof TacInstruction.Store),
                "the write to the member of `this` was dropped");
    }

    @Test
    void aCallOfAnInheritedMethodCallsTheMethod() throws Exception {
        TacProgram program = build(
                "class B { public: int base_value() { return 1; } };\n"
                + "class D : public B { public: int derived_value() "
                + "{ return base_value() + 1; } };\n"
                + "int use() { D d; return d.derived_value(); }\n", "c++98");
        TacInstruction.Call call = instructionsOf(program, "derived_value").stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(call, "the inherited method was not called at all");
        assertTrue(call.function() instanceof TacOperand.TacConst c
                        && "base_value".equals(c.value()),
                "the inherited method was not called by name: " + call.function());
    }

    @Test
    void aNewExpressionAllocatesTheTypeItNames() throws Exception {
        TacProgram program = build(
                "class B { public: int b; };\n"
                + "class D : public B { public: int d; };\n"
                + "int use() { B *p = new D(); return p->b; }\n", "c++98");
        TacInstruction.Alloc alloc = instructionsOf(program, "use").stream()
                .filter(TacInstruction.Alloc.class::isInstance)
                .map(TacInstruction.Alloc.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(alloc, "the allocation did not reach the TAC");
        assertTrue(alloc.typeName().contains("D"),
                "the object was allocated with the base's layout: " + alloc.typeName());
    }

    @Test
    void aStaticMemberFunctionIsCalledByName() throws Exception {
        TacProgram program = build(
                "class C { public: static int get() { return 1; } };\n"
                + "int use() { return C::get(); }\n", "c++98");
        TacInstruction.Call call = instructionsOf(program, "use").stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(call, "the static member function was not called at all");
        assertTrue(call.function() instanceof TacOperand.TacConst c
                        && "get".equals(c.value()),
                "the static member function was not called by name: " + call.function());
    }

    @Test
    void theAggregateInstructionsPrintWithoutAStrayBracket() {
        TacOperand.TacVar target = new TacOperand.TacVar("f", 0, null);
        TacOperand.TacVar aggregate = new TacOperand.TacVar("c", 0, null);
        TacInstruction.ExtractValue extract =
                new TacInstruction.ExtractValue(target, aggregate, List.of(0));
        TacInstruction.InsertValue insert =
                new TacInstruction.InsertValue(target, aggregate,
                        new TacOperand.TacConst(1L, null), List.of(0));
        assertEquals("f_0 = extractvalue c_0, 0", extract.toString());
        assertEquals("f_0 = insertvalue c_0, 1, 0", insert.toString());
    }
}
