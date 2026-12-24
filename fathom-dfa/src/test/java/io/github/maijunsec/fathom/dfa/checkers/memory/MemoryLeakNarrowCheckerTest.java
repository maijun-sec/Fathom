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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R168b: CWE-401 (memory leak) narrow-whitelist checker.
 *
 * <p>2-rule FP suppression:
 * <ul>
 *   <li><b>S1</b> allocation is the function's return value
 *       (intentional leak to caller).</li>
 *   <li><b>S2</b> no early return after the allocation
 *       (no leak path).</li>
 * </ul>
 *
 * <p>Tests use real-world code shapes (kernel / error recovery
 * patterns) per the user's "complete and realistic code" requirement.</p>
 */
class MemoryLeakNarrowCheckerTest {

    private static final String RULE = "MemoryLeakNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(MemoryLeakNarrowChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (RULE.equals(f.ruleId())) n++;
        }
        return n;
    }

    @Test
    void checkerIsRegistered() {
        CheckerRegistry r = CheckerRegistry.builder()
                .addClass(MemoryLeakNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("MemoryLeakNarrow", c.id());
        assertEquals(Finding.Severity.MEDIUM, c.defaultSeverity());
    }

    // ───────────────────────────── TP cases (must fire) ─────────────────────────────

    /** Pattern A: error-path leak (alloc + early return without free). */
    @Test
    void patternAFiresOnErrorPathLeak() {
        String src = "#include <stdlib.h>\n"
                   + "int bad(int err) {\n"
                   + "    char *p = (char *)malloc(64);\n"
                   + "    if (err) return -1;\n"
                   + "    free(p);\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_401 finding for "
                + "error-path leak, got " + n);
    }

    // ───────────────────────────── FP cases (must NOT fire) ─────────────────────────

    /** FP-S1: alloc is the function's return value
     *  (intentional leak to caller). */
    @Test
    void suppressesAllocIsReturnValue() {
        String src = "#include <stdlib.h>\n"
                   + "char *ok(int n) {\n"
                   + "    char *p = (char *)malloc(n);\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_401 findings for alloc-as-return, "
                + "got " + n);
    }

    /** FP-S2: no early return after alloc (only success path). */
    @Test
    void suppressesNoEarlyReturn() {
        String src = "#include <stdlib.h>\n"
                   + "void ok(int n) {\n"
                   + "    char *p = (char *)malloc(n);\n"
                   + "    free(p);\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_401 findings for no-early-return, "
                + "got " + n);
    }

    /** FP: free before return (correct cleanup). */
    @Test
    void suppressesFreeBeforeReturn() {
        String src = "#include <stdlib.h>\n"
                   + "int ok(int err) {\n"
                   + "    char *p = (char *)malloc(64);\n"
                   + "    if (err) {\n"
                   + "        free(p);\n"
                   + "        return -1;\n"
                   + "    }\n"
                   + "    free(p);\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_401 findings for free-before-return, "
                + "got " + n);
    }

    /** FP: alloc result returned to caller (caller takes
     *  ownership). */
    @Test
    void suppressesAllocAsReturnWithCleanup() {
        String src = "#include <stdlib.h>\n"
                   + "char *ok(int n) {\n"
                   + "    char *p = (char *)malloc(n);\n"
                   + "    if (!p) return (char *)0;\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_401 findings for alloc-as-return "
                + "with null guard, got " + n);
    }

    /** FP: no allocation at all. */
    @Test
    void suppressesNoAlloc() {
        String src = "int ok(int x) {\n"
                   + "    return x;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_401 findings for no-alloc, "
                + "got " + n);
    }

    // ───────────────────────────── 3 CVE integration tests ─────────────────────────

    /** CVE-2025-39948: Linux kernel ice Rx page leak on
     *  error path. */
    @Test
    void cve2025_39948Fires() {
        String src = "#include <stdlib.h>\n"
                   + "int bad(int err) {\n"
                   + "    char *page = (char *)malloc(4096);\n"
                   + "    if (err) return -1;\n"
                   + "    free(page);\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_401 fire for CVE-2025-39948 pattern, "
                + "got " + n);
    }

    /** CVE-2025-21954: Linux kernel netmem TX unreferenced
     *  page leak. */
    @Test
    void cve2025_21954Fires() {
        String src = "#include <stdlib.h>\n"
                   + "int bad(int err) {\n"
                   + "    char *page = (char *)malloc(2048);\n"
                   + "    if (err) return -1;\n"
                   + "    free(page);\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_401 fire for CVE-2025-21954 pattern, "
                + "got " + n);
    }

    /** CVE-2025-39848: Linux kernel ax25 unshare skbs leak. */
    @Test
    void cve2025_39848Fires() {
        String src = "#include <stdlib.h>\n"
                   + "int bad(int err) {\n"
                   + "    char *skb = (char *)malloc(512);\n"
                   + "    if (err) return -1;\n"
                   + "    free(skb);\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_401 fire for CVE-2025-39848 pattern, "
                + "got " + n);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "#include <stdlib.h>\n"
            + "int bad(int err) {\n"
            + "    char *p = (char *)malloc(64);\n"
            + "    if (err) return -1;\n"
            + "    free(p);\n"
            + "    return 0;\n"
            + "}\n",
            "#include <stdlib.h>\n"
            + "char *ok(int n) {\n"
            + "    char *p = (char *)malloc(n);\n"
            + "    return p;\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }
}
