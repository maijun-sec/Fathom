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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import org.junit.jupiter.api.Test;

/**
 * R88A-1: C++ member calls ({@code obj.method(args)}) are lowered
 * with the method name as the IR callee when the
 * {@link TacBuilderConfig.Builder#preserveMemberCallName(boolean)}
 * build option is on.
 *
 * <p>The R86 default is to emit a {@code field_N} placeholder, which
 * is what the C++ TAC builder always did. R88A-1 makes
 * {@code ifstream::open} / {@code ofstream::open} /
 * {@code basic_ifstream::close} / etc. reachable from the existing
 * sink-family lookup so the CWE-23 path-traversal Juliet
 * tests fire on the C++ ifstream family.</p>
 *
 * <p>This test runs the R88A-1 path end-to-end: a tiny snippet
 * that uses an {@code ifstream::open} call, with the thread-local
 * flag set, and asserts the IR carries a {@code Call(dst, "open", args)}
 * rather than the legacy {@code Call(dst, field_N, args)} form.</p>
 */
class R88A1MemberCallTest {

    /** Tiny C++ snippet that exercises {@code ifstream::open} and
     *  {@code ifstream::close} on a {@code data} parameter. We
     *  embed the test in a namespace to mirror the Juliet harness
     *  (which puts everything in
     *  {@code CWE23_..._<NN>} namespaces). */
    private static final String SNIPPET =
            "namespace ns {\n" +
            "void bad(char * data) {\n" +
            "    ifstream inputFile;\n" +
            "    inputFile.open((char *)data);\n" +
            "    inputFile.close();\n" +
            "}\n" +
            "}\n";

    /** Whether any instruction in any function / block is a
     *  {@code Call} whose callee {@link TacOperand.TacConst} is
     *  exactly the literal string {@code expected}. */
    private static boolean anyCallHasCallee(TacProgram prog, String expected) {
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Call call
                            && call.function() instanceof TacOperand.TacConst cn
                            && cn.value() instanceof String s
                            && s.equals(expected)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** Whether any call has a callee whose name starts with
     *  {@code field} (the R86 default placeholder). The R86
     *  C++ TAC builder emits member calls as
     *  {@code Call(dst, field_N, args)} where the callee is a
     *  {@link TacOperand.TacVar} named {@code field_N} (the
     *  result of a {@code ExtractValue} of the owner), NOT a
     *  {@link TacOperand.TacConst} — that's the whole point
     *  R88A-1 changes. */
    private static boolean anyCallHasFieldCallee(TacProgram prog) {
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Call call
                            && call.function() instanceof TacOperand.TacVar tv
                            && tv.name().startsWith("field")) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** Hard-reset the thread-local so a failed test (or an earlier
     *  build that threw before its deferred clear) doesn't leak
     *  the flag into the next test. */
    private static void clearThreadLocal() {
        try {
            java.lang.reflect.Field f =
                    TacBuilder.class.getDeclaredField("PRESERVE_MEMBER_CALL");
            f.setAccessible(true);
            ThreadLocal<?> tl = (ThreadLocal<?>) f.get(null);
            tl.remove();
        } catch (Throwable ignore) {
            // best-effort; absence just means the constant name
            // changed and the next maintainer can update this.
        }
    }

    @Test
    void r86DefaultLowersMemberCallAsFieldPlaceholder() {
        clearThreadLocal();
        TacProgram prog = new TacBuilder().build(TacDemo.parse(SNIPPET));
        assertNotNull(prog);
        // Diagnostic dump: print every function's IR and every
        // parse problem so the assertion below can be interpreted
        // correctly. Without this dump a test failure gives no
        // signal of WHY the field_* callee is missing.
        System.out.println("---- R86 default: function list ----");
        for (TacFunction fn : prog.functions()) {
            System.out.println("  fn " + fn.name() + " (" + fn.blocks().size() + " blocks)");
            for (TacBasicBlock b : fn.blocks()) {
                for (TacInstruction ins : b.instructions()) {
                    System.out.println("    " + ins);
                }
            }
        }
        System.out.println("---- program problems (" + prog.programProblems().size() + ") ----");
        for (TacProgram.FunctionProblem p : prog.programProblems()) {
            System.out.println("  " + p);
        }
        for (TacFunction fn : prog.functions()) {
            for (TacProgram.FunctionProblem p : prog.allFunctionProblems().getOrDefault(fn.name(), java.util.List.of())) {
                System.out.println("  " + p);
            }
        }
        assertTrue(anyCallHasFieldCallee(prog),
                "R86 default: member calls should lower to a field_* callee");
        assertFalse(anyCallHasCallee(prog, "open"),
                "R86 default: 'open' should not be a callee name");
    }

    @Test
    void r88A1LowersMemberCallAsMethodName() {
        try {
            TacBuilder.setPreserveMemberCallNameForTU(null);
            TacProgram prog = new TacBuilder().build(TacDemo.parse(SNIPPET));
            assertNotNull(prog);
            // Diagnostic dump (same as R86 default case) so a
            // failure of the assertions below can be interpreted.
            System.out.println("---- R88A-1: function list ----");
            for (TacFunction fn : prog.functions()) {
                System.out.println("  fn " + fn.name() + " (" + fn.blocks().size() + " blocks)");
                for (TacBasicBlock b : fn.blocks()) {
                    for (TacInstruction ins : b.instructions()) {
                        System.out.println("    " + ins);
                    }
                }
            }
            System.out.println("---- program problems (" + prog.programProblems().size() + ") ----");
            for (TacProgram.FunctionProblem p : prog.programProblems()) {
                System.out.println("  " + p);
            }
            assertTrue(anyCallHasCallee(prog, "open"),
                    "R88A-1: inputFile.open should lower to Call(\"open\", ...)");
            assertTrue(anyCallHasCallee(prog, "close"),
                    "R88A-1: inputFile.close should lower to Call(\"close\", ...)");
        } finally {
            clearThreadLocal();
        }
    }

    @Test
    void julietIfstream01LowersOpen() throws java.io.IOException {
        // R88A-1 verification on the real Juliet CWE-23
        // ifstream_01 test. This is the actual case the Juliet
        // runner scores. The snippet above is a tiny isolated
        // variant; if the real Juliet source contains
        // additional constructs (namespace, using-directive,
        // <fstream> include) that change the AST, the
        // translation can fail and we'd never see the
        // expected "open" callee in the IR. So we also run
        // the real source.
        java.nio.file.Path juliet = java.nio.file.Path.of(
                "D:\\work\\tools\\testcase",
                "Juliet_Test_Suite_v1.3_for_C_Cpp-master",
                "C", "testcases", "CWE23_Relative_Path_Traversal", "s01",
                "CWE23_Relative_Path_Traversal__char_connect_socket_ifstream_01.cpp");
        org.junit.jupiter.api.Assumptions.assumeTrue(
                java.nio.file.Files.isRegularFile(juliet),
                "Juliet CWE-23 ifstream_01 not present at " + juliet);
        String src = java.nio.file.Files.readString(juliet);
        // The AbstractJulietTestRunner prepends a C++ header
        // stub and strips selected Juliet #include lines. We
        // can't depend on fathom-dfa from this test, so we
        // inline a minimal substitute: strip <fstream> (the
        // stub provides ifstream) and use a fresh empty
        // prelude. The real runner prepends the C++ stub from
        // modeled_system_headers.h; since we cannot read that
        // resource here either, we re-implement the relevant
        // bits inline (the ifstream/ofstream class decls).
        String stripped = src
                .replaceAll("(?m)^\\s*#\\s*include\\s*<fstream>\\s*$", "");
        // Inline minimal ifstream stub (the runner's CPP_HEADER
        // has a richer one, but this is enough to test the
        // R88A-1 path).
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
        try {
            TacBuilder.setPreserveMemberCallNameForTU(null);
            TacProgram prog = new TacBuilder().build(TacDemo.parse(full));
            assertNotNull(prog);
            System.out.println("---- R88A-1 juliet ifstream_01: function list ----");
            for (TacFunction fn : prog.functions()) {
                System.out.println("  fn " + fn.name() + " (" + fn.blocks().size() + " blocks)");
                for (TacBasicBlock b : fn.blocks()) {
                    for (TacInstruction ins : b.instructions()) {
                        System.out.println("    " + ins);
                    }
                }
            }
            System.out.println("---- program problems (" + prog.programProblems().size() + ") ----");
            for (TacProgram.FunctionProblem p : prog.programProblems()) {
                System.out.println("  " + p);
            }
            for (TacFunction fn : prog.functions()) {
                for (TacProgram.FunctionProblem p : prog.allFunctionProblems().getOrDefault(fn.name(), java.util.List.of())) {
                    System.out.println("  " + p);
                }
            }
            // The bad() function in this test should reach
            // inputFile.open((char *)data) and have the
            // resulting Call's callee be the literal "open"
            // (R88A-1). Without the R88A-1 path the callee
            // is the field_N placeholder (R86 default).
            assertTrue(anyCallHasCallee(prog, "open"),
                    "R88A-1 juliet: real ifstream_01.cpp's open() should lower to Call(\"open\", ...)");
        } finally {
            clearThreadLocal();
        }
    }

    @Test
    void threadLocalIsClearedAfterBuild() {
        // Regression: the R88A-1 flag was originally cleared at
        // the start of build(), which caused ExpressionTranslator
        // (invoked later in the same build) to read the cleared
        // value. The fix defers the clear to the end of build();
        // this test pins the contract so a future "optimisation"
        // doesn't regress it.
        try {
            TacBuilder.setPreserveMemberCallNameForTU(null);
            assertTrue(TacBuilder.preserveMemberCallNameForTU(),
                    "setPreserveMemberCallNameForTU sets the thread-local");
            new TacBuilder().build(TacDemo.parse(SNIPPET));
            assertFalse(TacBuilder.preserveMemberCallNameForTU(),
                    "build() must clear the thread-local at the end");
        } finally {
            clearThreadLocal();
        }
    }
}
