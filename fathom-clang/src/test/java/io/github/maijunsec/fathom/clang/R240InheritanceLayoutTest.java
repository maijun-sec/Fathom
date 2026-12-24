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
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R240: a derived object holds its base class before its own members.
 *
 * <p>R238 put C++ objects in memory: a member is at an offset of the
 * object, so the offset has to be the <em>real</em> one.  For a derived
 * class it was not: the sidecar reported a class's own members but not
 * its base classes, so an inherited member was looked up in the derived
 * class's own member list, where it is not, and fell back to offset 0 —
 * the same offset as the derived class's first member.  A write to the
 * inherited member and a write to the derived member landed on the same
 * place.</p>
 *
 * <p>R240: the sidecar reports the base classes, and the type mapper
 * lays the members out the way the object really has them — the base
 * classes' members first, then the record's own.</p>
 *
 * <p>The test is skipped (not failed) when no Python with the libclang
 * binding is installed.</p>
 */
class R240InheritanceLayoutTest {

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
        Path dir = Files.createTempDirectory("fathom-clang-r240-");
        dir.toFile().deleteOnExit();
        Path file = dir.resolve("r240.cpp");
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

    /** The offsets the function's GEPs walk to. */
    private static List<Long> offsetsOf(TacProgram program, String fn) {
        return of(program, fn).stream()
                .filter(TacInstruction.GetElementPtr.class::isInstance)
                .map(i -> (TacInstruction.GetElementPtr) i)
                .map(g -> g.indices().get(0))
                .map(o -> (o instanceof TacOperand.TacConst c
                        && c.value() instanceof Long l) ? l : -1L)
                .distinct()
                .toList();
    }

    @Test
    void anInheritedMemberIsAtTheBaseOffsetAndTheOwnMemberFollows() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; };\n"
                + "class Derived : public Base { public: int d; };\n"
                + "int use() { Derived x; x.b = 1; x.d = 2; return x.b + x.d; }\n");
        List<Long> offsets = offsetsOf(program, "use");
        assertEquals(List.of(0L, 1L), offsets,
                "the inherited member and the own member are at the same"
                        + " offset: " + offsets);
    }

    @Test
    void theTypeOfADerivedObjectListsTheBaseMembersFirst() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; };\n"
                + "class Derived : public Base { public: int d; };\n"
                + "int use() { Derived x; return x.d; }\n");
        TacInstruction.Alloca alloca = of(program, "use").stream()
                .filter(TacInstruction.Alloca.class::isInstance)
                .map(TacInstruction.Alloca.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(alloca, "the derived object was not allocated");
        TacType type = alloca.allocatedType();
        assertTrue(type instanceof TacType.Struct,
                "the object is not a struct: " + type);
        TacType.Struct s = (TacType.Struct) type;
        assertEquals(List.of("b", "d"), s.fieldNames(),
                "the members of the derived object are not the base's"
                        + " members followed by its own");
    }

    @Test
    void aMethodOfTheDerivedClassReadsTheBaseMemberAtTheBaseOffset() throws Exception {
        TacProgram program = cpp(
                "class Base { public: int b; };\n"
                + "class Derived : public Base { public: int d;\n"
                + "  int both() { return b + d; } };\n");
        assertEquals(List.of(0L, 1L), offsetsOf(program, "both"),
                "the method reads the inherited member and its own member"
                        + " from the same place");
    }

    @Test
    void aMethodOfTheBaseClassReadsItsMemberAtTheBaseOffset() throws Exception {
        // The base subobject is at offset 0, so a method of the base
        // class reads its member there - whatever the runtime type of
        // the object is.
        TacProgram program = cpp(
                "class Base { public: int b; int get() { return b; } };\n"
                + "class Derived : public Base { public: int d; };\n");
        assertEquals(List.of(0L), offsetsOf(program, "get"),
                "the base method does not read its member at offset 0");
    }

    @Test
    void aClassWithTwoBasesGivesEachBaseItsOwnMembers() throws Exception {
        TacProgram program = cpp(
                "class A { public: int a; };\n"
                + "class B { public: int b; };\n"
                + "class D : public A, public B { public: int d; };\n"
                + "int use() { D x; x.a = 1; x.b = 2; x.d = 3;"
                + " return x.a + x.b + x.d; }\n");
        assertEquals(List.of("a", "b", "d"), fieldsOf(program, "use"),
                "the two bases do not get their own members");
        assertEquals(List.of(0L, 1L, 2L), offsetsOf(program, "use"),
                "the members of the two bases and of the class itself do"
                        + " not get their own offsets");
    }

    @Test
    void aDiamondHasTheSharedBaseOnlyOnce() throws Exception {
        // E inherits C (which inherits A) and B.  A is a base of both
        // branches, but the object has one A subobject - so its members
        // are laid out once, and not twice.
        TacProgram program = cpp(
                "class A { public: int a; };\n"
                + "class B { public: int b; };\n"
                + "class C : public A { public: int c; };\n"
                + "class E : public C, public B { public: int e; };\n"
                + "int use() { E y; y.a = 1; y.b = 2; y.c = 3; y.e = 4;"
                + " return y.a + y.b + y.c + y.e; }\n");
        assertEquals(List.of("a", "c", "b", "e"), fieldsOf(program, "use"),
                "the shared base is laid out twice, or out of order");
    }

    /** The field names of the object the function allocates. */
    private static List<String> fieldsOf(TacProgram program, String fn) {
        TacInstruction.Alloca alloca = of(program, fn).stream()
                .filter(TacInstruction.Alloca.class::isInstance)
                .map(TacInstruction.Alloca.class::cast)
                .findFirst()
                .orElse(null);
        assertNotNull(alloca, "the object was not allocated");
        TacType type = alloca.allocatedType();
        assertTrue(type instanceof TacType.Struct,
                "the object is not a struct: " + type);
        return ((TacType.Struct) type).fieldNames();
    }
}
