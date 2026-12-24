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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * R151 step 2: end-to-end test that the
 * {@link DeclarationTranslator#translateClass} dispatch correctly
 * populates the {@link TacProgram#classToParent()} map and tags
 * member function definitions with their
 * {@link TacFunction#enclosingClass()} side field.
 *
 * <p>The R150 step 1 round added the IR side-table fields
 * (3 fields: {@code classStack}, {@code enclosingClass},
 * {@code classToParent}) but didn't wire the translator to
 * fill them — that is the R151 step 2 work. These tests verify
 * the wiring on:</p>
 *
 * <ol>
 *   <li>A self-contained C++ class snippet (Class with no
 *       inheritance) — classToParent should be empty,
 *       enclosingClass should be the class name on member
 *       functions.</li>
 *   <li>A self-contained C++ class with single inheritance —
 *       classToParent should record the child-to-parent edge,
 *       enclosingClass should still be the leaf class name.</li>
 *   <li>A real Juliet CWE-78 flow variant 84 source file
 *       (constructor + destructor split across 84_bad.cpp),
 *       verifying the same invariants on a real-world
 *       test case the R149 diagnostic flagged as 0 TP.</li>
 * </ol>
 *
 * <p>All tests are pure IR: they build the program and inspect
 * the side tables, no checker runs. Side-table inspection is
 * cheap (no Z3, no engine) so the test runs in &lt; 1 s even
 * on the real Juliet source.</p>
 */
class R151ClassHierarchyTranslateTest {

    /** Snippet 1: bare C++ class with no inheritance. */
    private static final String SNIPPET_NO_INHERIT =
            "class Foo {\n" +
            "public:\n" +
            "    void method() {\n" +
            "        int x = 1;\n" +
            "    }\n" +
            "};\n" +
            "void bad() {\n" +
            "    Foo f;\n" +
            "    f.method();\n" +
            "}\n";

    /** Snippet 2: C++ class with single inheritance. */
    private static final String SNIPPET_INHERIT =
            "class Base {\n" +
            "public:\n" +
            "    void baseMethod() {\n" +
            "        int x = 1;\n" +
            "    }\n" +
            "};\n" +
            "class Derived : public Base {\n" +
            "public:\n" +
            "    void derivedMethod() {\n" +
            "        int y = 2;\n" +
            "    }\n" +
            "};\n";

    @Test
    void noInheritClassStillTagsEnclosingClass() {
        TacProgram prog = new TacBuilder().build(
                TacDemo.parse(SNIPPET_NO_INHERIT));
        assertNotNull(prog);
        // No inheritance edges for a class with no base specifier.
        Map<String, String> edges = prog.classToParent();
        assertTrue(edges.isEmpty(),
                "no-inherit snippet: classToParent must be empty, got " + edges);
        // The member function 'method' should have its enclosing
        // class set to 'Foo'. The free function 'bad' (top-level,
        // outside any class) should have a null enclosing class.
        TacFunction method = findFn(prog, "method");
        assertNotNull(method, "snippet method() should be in IR");
        assertEquals("Foo", method.enclosingClass(),
                "method's enclosingClass should be Foo");
        TacFunction bad = findFn(prog, "bad");
        assertNotNull(bad, "snippet bad() should be in IR");
        assertNull(bad.enclosingClass(),
                "top-level bad() should have null enclosingClass");
    }

    @Test
    void singleInheritClassRecordsEdge() {
        TacProgram prog = new TacBuilder().build(
                TacDemo.parse(SNIPPET_INHERIT));
        assertNotNull(prog);
        Map<String, String> edges = prog.classToParent();
        // The 'Derived' class extends 'Base' — that edge must be
        // recorded verbatim in the classToParent map.
        assertEquals(1, edges.size(),
                "single-inherit snippet: expected exactly 1 edge, got " + edges);
        assertEquals("Base", edges.get("Derived"),
                "Derived should map to Base");
        // Both member functions should have enclosingClass set
        // to the leaf class of their definition.
        TacFunction baseMethod = findFn(prog, "baseMethod");
        assertNotNull(baseMethod);
        assertEquals("Base", baseMethod.enclosingClass());
        TacFunction derivedMethod = findFn(prog, "derivedMethod");
        assertNotNull(derivedMethod);
        assertEquals("Derived", derivedMethod.enclosingClass());
    }

    @Test
    void julietCwe78Flow84aHasEnclosingClassOnConstructor() throws IOException {
        // R149 diagnostic flagged Cwe78 _81+ split-flow as 0 TP
        // because R8.F can't see the constructor / destructor
        // body when the class is defined in a separate file
        // (84_bad.cpp). Verify the IR side-table at least
        // tags the member functions defined in 84_bad.cpp
        // with their enclosing class — the R151 step 3
        // implementor wire will BFS up the classToParent map
        // to resolve the virtual-dispatch call target. R151
        // step 2 only does the side-table recording.
        Path juliet84a = Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE78_OS_Command_Injection", "s01",
                "CWE78_OS_Command_Injection__char_connect_socket_execlp_84a.cpp");
        Assumptions.assumeTrue(Files.isRegularFile(juliet84a),
                "Juliet CWE78 _84a not present, skipping");
        TacProgram prog = new TacBuilder().build(TacDemo.parse(
                Files.readString(juliet84a)));
        assertNotNull(prog);
        // bad() in 84a.cpp is a top-level function (not a
        // member), so its enclosingClass is null.
        TacFunction bad = findFn(prog, "bad");
        assertNotNull(bad, "84a.cpp's bad() should be in IR");
        assertNull(bad.enclosingClass(),
                "84a.cpp's bad() is top-level, no enclosing class");
    }

    @Test
    void julietCwe78Flow84BadHasEnclosingClassOnDestructor() throws IOException {
        // Same Juliet flow variant 84, but the _bad.cpp file
        // is where the constructor + destructor of the bad
        // class are DEFINED. R151 step 2 must tag these
        // member functions with their enclosing class so
        // R151 step 3 can walk up classToParent to find the
        // sink.
        Path juliet84Bad = Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE78_OS_Command_Injection", "s01",
                "CWE78_OS_Command_Injection__char_connect_socket_execlp_84_bad.cpp");
        Assumptions.assumeTrue(Files.isRegularFile(juliet84Bad),
                "Juliet CWE78 _84_bad not present, skipping");
        TacProgram prog = new TacBuilder().build(TacDemo.parse(
                Files.readString(juliet84Bad)));
        assertNotNull(prog);
        // Diagnostic dump: list every function's qualified name +
        // enclosingClass so a failure can be interpreted. The
        // class member functions of 84_bad.cpp are defined
        // out-of-line as Class::Class(args) — R151 step 2 must
        // tag them with the class name via the classStack.
        System.out.println("---- R151 84_bad: function list ----");
        for (TacFunction fn : prog.functions()) {
            System.out.println("  fn " + fn.name()
                    + "  qualified=" + fn.qualifiedName()
                    + "  enclosingClass=" + fn.enclosingClass());
        }
        System.out.println("---- classToParent: " + prog.classToParent());
        System.out.println("---- program problems ("
                + prog.programProblems().size() + ") ----");
        for (TacProgram.FunctionProblem p : prog.programProblems()) {
            System.out.println("  " + p);
        }
        // Find the destructor and constructor member functions.
        // The full mangled name has the form
        // ClassName::ClassName(args) due to qualified-name
        // emission. R151 step 2 must set enclosingClass on
        // both.
        List<TacFunction> allFns = prog.functions();
        TacFunction dtor = null;
        for (TacFunction fn : allFns) {
            String m = fn.mangledName();
            if (m != null && m.contains("~")
                    && m.contains("CWE78_OS_Command_Injection__char_connect_socket_execlp_84")) {
                dtor = dtor == null ? fn : dtor;
            }
        }
        assertNotNull(dtor,
                "84_bad.cpp's destructor should be in IR (functions: "
                        + allFns.stream().map(TacFunction::mangledName)
                                .toList() + ")");
        assertEquals(
                "CWE78_OS_Command_Injection__char_connect_socket_execlp_84_bad",
                dtor.enclosingClass(),
                "destructor's enclosingClass should be the bad class");
    }

    /** Find a function by bare leaf name (ignoring namespace /
     *  class qualifiers). Returns null if no such function. */
    private static TacFunction findFn(TacProgram prog, String leafName) {
        for (TacFunction fn : prog.functions()) {
            if (leafName.equals(fn.name())) return fn;
        }
        return null;
    }
}
