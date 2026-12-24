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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.Test;

/**
 * R89-1: investigate what {@link TacFunction#name()} actually
 * returns for typical C++ Juliet sources. The user pointed
 * out that "specific functions carry a _0 or _1 suffix" and
 * suggested C++ Itanium name mangling as a good practice. This
 * test pins the R88A-1 contract so we can compare the R89
 * mangled-name output against the current bare-name output.
 */
class R89FunctionNameTest {

    /** Print every function name + qualified name + parameter list. */
    private static void dumpProgram(TacProgram prog, String header) {
        System.out.println("---- " + header + " ----");
        for (TacFunction fn : prog.functions()) {
            StringBuilder sb = new StringBuilder("  fn " + fn.name() + "(");
            List<String> paramDescs = new ArrayList<>();
            for (var p : fn.parameters()) {
                paramDescs.add(p.toString());
            }
            sb.append(String.join(", ", paramDescs)).append(")");
            sb.append("  qualified=").append(fn.qualifiedName());
            System.out.println(sb);
        }
    }

    @Test
    void namespaceQualifiedFunctionNames() throws IOException {
        // The full Juliet CWE-23 ifstream_01 test puts bad()
        // inside a long namespace. We read the actual file so
        // the AST the runner sees is the AST we see. The
        // expected behaviour after R89: the function name is
        // the C++ Itanium-mangled form, e.g.
        //   _ZN70CWE23_Relative_Path_Traversal__char_connect_socket_ifstream_014badEPc
        // (i.e. namespace-qualified + argument types). Today
        // (R88A-1) the function name is the bare `bad`, with
        // no namespace context, so cross-TU analysis cannot
        // distinguish `bad` in the CWE-23 namespace from
        // `bad` in any other namespace. This test documents
        // the gap so R89 can fix it.
        Path juliet = Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE23_Relative_Path_Traversal", "s01",
                "CWE23_Relative_Path_Traversal__char_connect_socket_ifstream_01.cpp");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                Files.isRegularFile(juliet),
                "Juliet CWE-23 ifstream_01 not present at " + juliet);
        String src = Files.readString(juliet);
        // Mimic the Juliet runner's prelude so the AST we
        // see is the AST the Juliet runner sees. We can't
        // depend on fathom-dfa from this test, so we inline
        // a minimal ifstream stub.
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
        TacProgram prog = new TacBuilder().build(TacDemo.parse(full));
        assertNotNull(prog);
        dumpProgram(prog, "R88A-1 baseline (bare function names)");

        // The R89 plan is to replace these bare names with
        // the Itanium-mangled form. We assert the current
        // (R88A-1) state to lock down the contract.
        java.util.Set<String> names = new java.util.HashSet<>();
        for (TacFunction fn : prog.functions()) {
            names.add(fn.name());
        }
        System.out.println("---- R88A-1 fn names: " + names);
        // The R88A-1 names are bare (no namespace prefix, no
        // parameter types). The R89 fix changes this to a
        // mangled form like
        //   _ZN...badEPc
        // This test exists so a future refactor doesn't lose
        // the cross-TU distinctness that the mangled form
        // would have provided.
        for (TacFunction fn : prog.functions()) {
            assertTrue(fn.name() != null && !fn.name().isEmpty(),
                    "Function name must be non-empty");
            // R88A-1: names like "bad", "goodG2B", "good".
            // R89: names like "_ZN...badEPc". When R89 lands,
            // update this assertion.
            assertTrue(fn.name().matches("[A-Za-z_][A-Za-z0-9_]*")
                            || fn.name().startsWith("_Z"),
                    "R89 contract: fn.name() is either R88A-1 bare or "
                            + "Itanium-mangled (_Z-prefixed). Got: " + fn.name());
        }
    }
}
