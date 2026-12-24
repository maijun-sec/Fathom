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
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R238: an object lives in memory.
 *
 * <p>R236 made {@code this} an object and R237 made it the object the
 * caller passes, but both kept the object as a <em>value</em>: a member
 * was read with {@code extractvalue} and written with
 * {@code insertvalue}.  A value has no address, so a member that is a
 * buffer could not be handed to a function that writes through it, and
 * two names for one object were two unrelated values.</p>
 *
 * <p>R238 puts the object in memory: a local object is an allocation, a
 * member is at an offset of the object, and a write goes into the
 * object's memory.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R238ObjectMemoryTest {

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
    private static TacProgram build(String source, String std, String lang)
            throws Exception {
        Path dir = Files.createTempDirectory("fathom-clang-r238-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r238." + ("c++".equals(lang) ? "cpp" : "c"));
        Files.writeString(file, source);
        file.toFile().deleteOnExit();
        try (ClangTACFrontend frontend = ClangTACFrontend.create(1)) {
            return frontend.build(new ClangRequest(
                    file.toAbsolutePath().toString(),
                    List.of("-std=" + std),
                    java.util.Map.of(),
                    List.of(),
                    lang));
        }
    }

    private static TacProgram cpp(String source) throws Exception {
        return build(source, "c++98", "c++");
    }

    private static List<TacInstruction> of(TacProgram program, String fn) {
        TacFunction f = program.function(fn);
        assertNotNull(f, "the function " + fn + " did not reach the TAC");
        return f.blocks().stream()
                .flatMap(b -> b.instructions().stream())
                .toList();
    }

    /** The offset a GEP walks to, or {@code -1}. */
    private static int offsetOf(TacInstruction instruction) {
        if (!(instruction instanceof TacInstruction.GetElementPtr gep)) {
            return -1;
        }
        TacOperand index = gep.indices().get(0);
        if (index instanceof TacOperand.TacConst c
                && c.value() instanceof Long l) {
            return l.intValue();
        }
        return -1;
    }

    @Test
    void aLocalObjectIsAllocated() throws Exception {
        TacProgram program = cpp(
                "class C { public: int v; };\n"
                + "int use() { C c; return 0; }\n");
        TacInstruction.Alloca alloca = of(program, "use").stream()
                .filter(TacInstruction.Alloca.class::isInstance)
                .map(TacInstruction.Alloca.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(alloca, "the object was not allocated in memory");
        assertTrue(alloca.allocatedType().toString().contains("C"),
                "the allocation is not of the class: " + alloca.allocatedType());
    }

    @Test
    void aMemberIsReadOutOfTheObject() throws Exception {
        TacProgram program = cpp(
                "class C { public: int v; int get() { return v; } };\n");
        List<TacInstruction> body = of(program, "get");
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.GetElementPtr),
                "the member is not reached at an offset of the object");
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.Load),
                "the member is not read out of memory");
    }

    @Test
    void aMemberIsWrittenIntoTheObject() throws Exception {
        TacProgram program = cpp(
                "class C { public: int v; void set(int x) { v = x; } };\n");
        assertTrue(of(program, "set").stream()
                        .anyMatch(i -> i instanceof TacInstruction.Store),
                "the write to the member did not go into the object's memory");
    }

    @Test
    void theReceiverIsTheAddressOfTheObject() throws Exception {
        TacProgram program = cpp(
                "class C { public: int v; int get() { return v; } };\n"
                + "int use() { C c; return c.get(); }\n");
        TacFunction method = program.function("get");
        assertNotNull(method, "the method did not reach the TAC");
        TacOperand.TacVar receiver = method.receiverParameter();
        assertNotNull(receiver, "the method has no receiver");
        assertTrue(receiver.type() instanceof TacType.Pointer,
                "the receiver is not an address: " + receiver.type());
        // The call passes the address of the object, not its contents.
        TacInstruction.Call call = of(program, "use").stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .filter(c -> c.receiver() != null)
                .findFirst()
                .orElse(null);
        assertNotNull(call, "the member call carries no receiver");
        assertTrue(call.receiver() instanceof TacOperand.TacVar v
                        && v.type() instanceof TacType.Pointer,
                "the receiver is not the address of the object: "
                        + call.receiver());
    }

    @Test
    void aNewExpressionCallsTheConstructorOnTheObject() throws Exception {
        TacProgram program = cpp(
                "class C { public: int v; C() { v = 1; } };\n"
                + "int use() { C *p = new C(); return p->v; }\n");
        List<TacInstruction> body = of(program, "use");
        TacInstruction.Alloc alloc = body.stream()
                .filter(TacInstruction.Alloc.class::isInstance)
                .map(TacInstruction.Alloc.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(alloc, "the object was not allocated");
        TacInstruction.Call ctor = body.stream()
                .filter(TacInstruction.Call.class::isInstance)
                .map(TacInstruction.Call.class::cast)
                .filter(c -> c.receiver() != null)
                .findFirst()
                .orElse(null);
        assertNotNull(ctor, "the constructor was not called on the object");
        assertEquals(alloc.target(), ctor.receiver(),
                "the constructor was not called on the object that was"
                        + " allocated");
    }

    @Test
    void theConstructorWritesIntoTheObject() throws Exception {
        TacProgram program = cpp(
                "class C { public: int v; C() { v = 1; } };\n");
        List<TacInstruction> body = of(program, "C");
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.Store),
                "the constructor does not write into the object");
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.GetElementPtr),
                "the constructor does not reach the member at an offset");
    }

    @Test
    void aMemberInitialiserWritesIntoTheObject() throws Exception {
        TacProgram program = cpp(
                "class C { public: int v; C(int a) : v(a) { } };\n");
        List<TacInstruction> body = of(program, "C");
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.Store),
                "the member initialiser did not write into the object");
    }

    @Test
    void anArrayMemberIsAnAddress() throws Exception {
        // An array member decays to a pointer, so the expression is the
        // address of the array - which is what makes it usable as the
        // buffer of a call that writes through it.
        TacProgram program = cpp(
                "class C { public: char buf[64]; void fill() { buf[0] = 1; } };\n");
        List<TacInstruction> body = of(program, "fill");
        assertTrue(body.stream()
                        .anyMatch(i -> i instanceof TacInstruction.GetElementPtr),
                "the array member is not reached at an offset of the object");
    }

    @Test
    void theMembersOfAUnionShareOneAddress() throws Exception {
        TacProgram program = cpp(
                "union U { int i; float f; };\n"
                + "int use(union U u) { return u.i; }\n");
        List<Integer> offsets = of(program, "use").stream()
                .map(R238ObjectMemoryTest::offsetOf)
                .filter(o -> o >= 0)
                .distinct()
                .toList();
        assertEquals(List.of(0), offsets,
                "the members of the union do not share one address: " + offsets);
    }

    @Test
    void aNestedMemberIsWrittenIntoTheObject() throws Exception {
        // A member of a member is reached through the outer object's
        // memory.  Reading the outer member instead would copy it, and
        // the write would land in the copy - where nobody can see it.
        TacProgram program = cpp(
                "struct Inner { int v; };\n"
                + "class Outer { public: Inner inner; void set(int x) { inner.v = x; } };\n");
        List<TacInstruction> body = of(program, "set");
        TacInstruction.Store store = body.stream()
                .filter(TacInstruction.Store.class::isInstance)
                .map(TacInstruction.Store.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(store, "the write to the nested member did not happen");
        assertTrue(nestedGep(body, store.address()),
                "the nested member was not reached through the outer object");
        assertTrue(body.stream()
                        .filter(TacInstruction.Alloca.class::isInstance)
                        .map(TacInstruction.Alloca.class::cast)
                        .noneMatch(a -> "object".equals(a.name())),
                "the outer member was copied into a slot of its own");
    }

    /** Is the address a GEP whose base is itself a GEP? */
    private static boolean nestedGep(List<TacInstruction> body, TacOperand address) {
        if (!(address instanceof TacOperand.TacVar v)) {
            return false;
        }
        for (TacInstruction i : body) {
            if (i instanceof TacInstruction.GetElementPtr g && g.target().equals(v)) {
                return g.base() instanceof TacOperand.TacVar b
                        && body.stream().anyMatch(x -> x instanceof TacInstruction.GetElementPtr g2
                                && g2.target().equals(b));
            }
        }
        return false;
    }

    @Test
    void cKeepsItsValueSemantics() throws Exception {
        // C is another language: a struct there is a value, and the TAC
        // says so.  The object model is a C++ thing.
        TacProgram program = build(
                "struct S { int x; };\n"
                + "int use(struct S s) { return s.x; }\n", "c89", "c");
        assertTrue(of(program, "use").stream()
                        .anyMatch(i -> i instanceof TacInstruction.ExtractValue),
                "the C struct member is not read as a member of a value");
        assertFalse(of(program, "use").stream()
                        .anyMatch(i -> i instanceof TacInstruction.GetElementPtr),
                "the C struct member was read through memory");
    }
}
