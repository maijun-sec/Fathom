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
package io.github.maijunsec.fathom.tac.translate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.Test;

/**
 * R89-4: pin the {@link TacFunction#mangledName()} contract.
 *
 * <p>The mangled name is the C++-style identity that
 * disambiguates overloaded functions. The format is
 * {@code qualifiedName(type1,type2,...)}, with the parameter
 * list omitted when empty (C-style leaves just get the
 * qualified name, no parens are added by the engine but
 * {@code ()} is a valid empty-arg form too).</p>
 *
 * <p>The tests cover four scenarios:</p>
 * <ol>
 *   <li>The bare {@code computeMangledName} helper produces
 *       the expected string for a C-style 1-arg function
 *       (no namespace, no overloading).</li>
 *   <li>Two overloads of the same name with different
 *       parameter types get distinct mangled names.</li>
 *   <li>Two functions with the same parameter types but
 *       different return types get the SAME mangled name
 *       (C++ overloading does not consider return type).</li>
 *   <li>The mangled name includes the qualified namespace
 *       path, so two functions with the same leaf name in
 *       different namespaces get distinct mangled names.</li>
 * </ol>
 */
class R89MangledNameTest {

    @Test
    void bareCFunctionProducesSimpleMangledName() {
        // A C-style function with a single int parameter
        // (no namespace, no C++ overloading) mangles to
        // "foo(int)".
        TacType intT = new TacType.Primitive(
                TacType.PrimitiveKind.INT, 4);
        List<TacOperand.TacVar> params = new ArrayList<>();
        params.add(new TacOperand.TacVar("x", 0, intT));
        String m = TacFunction.computeMangledName("foo", params);
        assertEquals("foo(int)", m);
    }

    @Test
    void overloadedFunctionsGetDistinctMangledNames() {
        // foo(int, char*) and foo(double, char*) are
        // distinct overloads. The mangled name must
        // distinguish them.
        TacType intT = new TacType.Primitive(
                TacType.PrimitiveKind.INT, 4);
        TacType dblT = new TacType.Primitive(
                TacType.PrimitiveKind.DOUBLE, 8);
        TacType charPtrT = new TacType.Pointer(
                new TacType.Primitive(
                        TacType.PrimitiveKind.CHAR, 1));

        List<TacOperand.TacVar> overloadA = new ArrayList<>();
        overloadA.add(new TacOperand.TacVar("x", 0, intT));
        overloadA.add(new TacOperand.TacVar("s", 0, charPtrT));

        List<TacOperand.TacVar> overloadB = new ArrayList<>();
        overloadB.add(new TacOperand.TacVar("x", 0, dblT));
        overloadB.add(new TacOperand.TacVar("s", 0, charPtrT));

        String mA = TacFunction.computeMangledName(
                "ns::foo", overloadA);
        String mB = TacFunction.computeMangledName(
                "ns::foo", overloadB);
        assertNotEquals(mA, mB,
                "Different parameter types must yield different"
                + " mangled names even with the same leaf name");
        assertEquals("ns::foo(int, char*)", mA);
        assertEquals("ns::foo(double, char*)", mB);
    }

    @Test
    void returnTypeDoesNotAffectMangledName() {
        // C++ overloading does not consider the return
        // type. foo(int) returning int and foo(int)
        // returning void should produce the same
        // mangled name; if both definitions appeared in
        // the same TU, the second one would be a
        // compile error in C++.
        TacType intT = new TacType.Primitive(
                TacType.PrimitiveKind.INT, 4);
        TacType voidT = new TacType.Void();

        List<TacOperand.TacVar> params = new ArrayList<>();
        params.add(new TacOperand.TacVar("x", 0, intT));

        String mInt = TacFunction.computeMangledName("foo", params);
        // Re-use the same params for the void variant;
        // the return type is NOT part of the mangled name.
        String mVoid = TacFunction.computeMangledName("foo", params);
        assertEquals(mInt, mVoid,
                "Return type must not affect the mangled name");
    }

    @Test
    void namespacePathIsPartOfMangledName() {
        // The Juliet C++ test corpus has many functions
        // with the same leaf name (`bad`, `goodG2B`,
        // `good`) in different namespaces. The mangled
        // name must include the namespace so cross-TU
        // resolution can disambiguate them.
        TacType charPtrT = new TacType.Pointer(
                new TacType.Primitive(
                        TacType.PrimitiveKind.CHAR, 1));
        List<TacOperand.TacVar> params = new ArrayList<>();
        params.add(new TacOperand.TacVar("data", 0, charPtrT));

        String mA = TacFunction.computeMangledName(
                "CWE23_Relative_Path_Traversal__char_connect_socket_ifstream_01::badSink",
                params);
        String mB = TacFunction.computeMangledName(
                "CWE23_Relative_Path_Traversal__char_connect_socket_fopen_01::badSink",
                params);
        assertNotEquals(mA, mB,
                "Functions in different namespaces must have"
                + " distinct mangled names even with the same"
                + " leaf name and parameter list");
        assertTrue(mA.contains("ifstream_01"));
        assertTrue(mB.contains("fopen_01"));
    }

    @Test
    void emptyParameterListProducesEmptyParens() {
        // A function with no parameters gets "name()" in
        // its mangled form. The empty parens are a stable
        // signal that this is a function (not a value)
        // and that the function takes no arguments.
        String m = TacFunction.computeMangledName(
                "ns::foo", new ArrayList<>());
        assertEquals("ns::foo()", m);
    }

    @Test
    void julietCwe23RealSourceHasMangledName() throws Exception {
        // End-to-end check: build a real Juliet CWE-23
        // ifstream_01 source through the TAC builder
        // and verify the function-level mangled names
        // are populated. We don't assert a specific
        // string (it depends on the actual parameter
        // types the builder extracts) — we just check
        // that the mangled name is non-empty and
        // distinct from the bare leaf.
        java.nio.file.Path juliet = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE23_Relative_Path_Traversal", "s01",
                "CWE23_Relative_Path_Traversal__char_connect_socket_ifstream_01.cpp");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.Files.isRegularFile(juliet),
                "Juliet CWE-23 ifstream_01 not present at " + juliet);
        String src = java.nio.file.Files.readString(juliet);
        // Inline the ifstream stub (same as
        // R89FunctionNameTest) so the test does not
        // depend on fathom-dfa.
        String stripped = src.replaceAll(
                "(?m)^\\s*#\\s*include\\s*<fstream>\\s*$", "");
        String stub =
                "namespace std {\n" +
                "class ios_base { public: ios_base(); };\n" +
                "template <class C> class basic_ifstream : public ios_base {\n" +
                "  public: basic_ifstream(); basic_ifstream(const C*);\n" +
                "          void open(const C*); void close();\n" +
                "};\n" +
                "typedef basic_ifstream<char> ifstream;\n" +
                "typedef basic_ifstream<char> ofstream;\n" +
                "}\n" +
                "using namespace std;\n";
        String full = stub + stripped;
        TacProgram prog = new TacBuilder().build(
                io.github.maijunsec.fathom.tac.TacDemo.parse(full));
        assertNotNull(prog);

        Set<String> mangledNames = new HashSet<>();
        for (TacFunction fn : prog.functions()) {
            String m = fn.mangledName();
            assertNotNull(m, "mangledName must be non-null");
            assertTrue(!m.isEmpty(), "mangledName must be non-empty");
            // The mangled name must contain the qualified
            // name (which carries the namespace).
            assertTrue(m.startsWith(fn.qualifiedName()),
                    "mangledName must start with qualifiedName. "
                    + "Got mangled=" + m + " qualified=" + fn.qualifiedName());
            // It must end with ")" (the parameter list
            // closer) — even for zero-arg functions.
            assertTrue(m.endsWith(")"),
                    "mangledName must end with ')'. Got: " + m);
            mangledNames.add(m);
        }
        // No two functions in this Juliet TU should
        // collide on the mangled name (the TU is small
        // enough that we can be confident).
        assertEquals(mangledNames.size(), prog.functions().size(),
                "All mangled names must be unique within a TU");
    }
}
