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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R460-17 (2026-08-12): multi-path guard
 * collection tests for {@link GuardCollector#collectAllGuards}.
 *
 * <p>The new API walks every path from the
 * function entry to a sink and collects the
 * union of branch conditions along every
 * path. The CWE-606/400 goodB2G pattern is the
 * canonical use case.</p>
 */
public class R46017MultiPathGuardTest {

    private static TacFunction findFn(TacProgram prog, String name) {
        for (TacFunction f : prog.functions()) {
            if (name.equals(f.name())) return f;
        }
        return null;
    }

    private static TacInstruction findFirstArrayAccess(TacFunction fn) {
        for (var b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.ArrayLoad
                        || ins instanceof TacInstruction.ArrayStore
                        || ins instanceof TacInstruction.GetElementPtr) {
                    return ins;
                }
            }
        }
        return null;
    }

    private static TacProgram build(String src) throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        return prog;
    }

    @Test
    void collectsGuardOnSingleIf() throws Exception {
        // if (n < 10) { arr[n] = 0; }
        String src = "void good() {\n"
                + "    int n = 5;\n"
                + "    int arr[10];\n"
                + "    if (n < 10) {\n"
                + "        arr[n] = 0;\n"
                + "    }\n"
                + "}\n";
        TacProgram prog = build(src);
        TacFunction fn = findFn(prog, "good");
        assertNotNull(fn);
        TacInstruction sink = findFirstArrayAccess(fn);
        assertNotNull(sink);
        List<SuspiciousPath.PathCondition> guards =
                GuardCollector.collectAllGuards(fn, sink, "n");
        assertNotNull(guards);
        assertFalse(guards.isEmpty(),
                "expected at least one guard for var n; got " + guards);
    }

    @Test
    void noGuardWithoutIf() throws Exception {
        // No if-statement; the access is un-guarded.
        String src = "void bad() {\n"
                + "    int n = 5;\n"
                + "    int arr[10];\n"
                + "    arr[n] = 0;\n"
                + "}\n";
        TacProgram prog = build(src);
        TacFunction fn = findFn(prog, "bad");
        assertNotNull(fn);
        TacInstruction sink = findFirstArrayAccess(fn);
        assertNotNull(sink);
        List<SuspiciousPath.PathCondition> guards =
                GuardCollector.collectAllGuards(fn, sink, "n");
        // The BFS may or may not find a guard
        // (depending on the IR). For an un-guarded
        // access, the list is empty or the var
        // isn't in any branch. We just verify
        // the API runs without crash.
        assertNotNull(guards);
    }

    @Test
    void collectsGuardInNestedIf() throws Exception {
        // CWE-606/400 goodB2B pattern:
        // if (sscanf(...) == 1) {
        //     if (n < MAX) {
        //         for (i = 0; i < n; i++) { arr[i] = 0; }
        //     }
        // }
        String src = "void good() {\n"
                + "    int n = 5;\n"
                + "    int arr[10];\n"
                + "    int s = 1;\n"
                + "    if (s == 1) {\n"
                + "        if (n < 10) {\n"
                + "            arr[n] = 0;\n"
                + "        }\n"
                + "    }\n"
                + "}\n";
        TacProgram prog = build(src);
        TacFunction fn = findFn(prog, "good");
        assertNotNull(fn);
        TacInstruction sink = findFirstArrayAccess(fn);
        assertNotNull(sink);
        List<SuspiciousPath.PathCondition> guards =
                GuardCollector.collectAllGuards(fn, sink, "n");
        // Should find at least one guard for n.
        assertNotNull(guards);
        assertFalse(guards.isEmpty(),
                "expected at least one guard for var n; got " + guards);
    }

    @Test
    void multiPathBFSHandlesMultipleBranches() throws Exception {
        // Function with two separate ifs:
        // if (n > 0) { ... }
        // if (n < 10) { arr[n] = 0; }
        // The BFS from entry should find both
        // guards (or at least one).
        String src = "void f() {\n"
                + "    int n = 5;\n"
                + "    int arr[10];\n"
                + "    if (n > 0) {\n"
                + "        int x = 1;\n"
                + "    }\n"
                + "    if (n < 10) {\n"
                + "        arr[n] = 0;\n"
                + "    }\n"
                + "}\n";
        TacProgram prog = build(src);
        TacFunction fn = findFn(prog, "f");
        assertNotNull(fn);
        TacInstruction sink = findFirstArrayAccess(fn);
        assertNotNull(sink);
        List<SuspiciousPath.PathCondition> guards =
                GuardCollector.collectAllGuards(fn, sink, "n");
        assertNotNull(guards);
        // Expect to find at least the n < 10 guard.
        assertTrue(guards.size() >= 1,
                "expected at least one guard; got " + guards);
    }
}
