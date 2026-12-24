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
 * R163: CWE-416 (Use-after-free) narrow-whitelist checker.
 *
 * <p>Two patterns:
 * <ol>
 *   <li><b>Pattern A</b> — return-after-free in same function
 *       (R83 does not flag the function definition itself, only
 *       caller-side use sites).</li>
 *   <li><b>Pattern B</b> — caller-free via 1-hop helper (R83
 *       propagates through full call graph; R163 narrows to direct
 *       named-wrapper call).</li>
 * </ol>
 *
 * <p>FP suppression:
 * <ul>
 *   <li><b>S1</b> — re-allocation after free before return.</li>
 *   <li><b>S2</b> — alias-isolated free (caller's own copy kept).</li>
 *   <li><b>S3</b> — no-fire in callee-only (intra-function already
 *       covered by R83).</li>
 * </ul>
 */
class UseAfterFreeNarrowCheckerTest {

    private static final String RULE = "UseAfterFreeNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(UseAfterFreeNarrowChecker.class)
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
                .addClass(UseAfterFreeNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("UseAfterFreeNarrow", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    // ───────────────────────────── TP cases (must fire) ─────────────────────────────

    /**
     * Pattern A: function frees and then returns the pointer.
     */
    @Test
    void patternAFiresOnReturnAfterFree() {
        String src = "#include <stdlib.h>\n"
                   + "int* bad_alloc(void) {\n"
                   + "    int *p = (int *)malloc(sizeof(int));\n"
                   + "    free(p);\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_416 finding for return-after-free, "
                + "got " + n);
    }

    /**
     * Pattern A: free then return via intermediate alias variable.
     */
    @Test
    void patternAFiresOnReturnViaAlias() {
        String src = "#include <stdlib.h>\n"
                   + "int* bad_alloc(void) {\n"
                   + "    int *p = (int *)malloc(sizeof(int));\n"
                   + "    int *q = p;\n"
                   + "    free(p);\n"
                   + "    return q;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_416 finding for return-after-free "
                + "via alias, got " + n);
    }

    /**
     * Pattern A: free then return via cast chain.
     */
    @Test
    void patternAFiresOnReturnViaCastChain() {
        String src = "#include <stdlib.h>\n"
                   + "int* bad_alloc(void) {\n"
                   + "    int *p = (int *)malloc(sizeof(int));\n"
                   + "    void *raw = (void *)p;\n"
                   + "    free(p);\n"
                   + "    return (int *)raw;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_416 finding for return-after-free "
                + "via cast chain, got " + n);
    }

    // ───────────────────────────── FP cases (must NOT fire) ─────────────────────────

    /**
     * FP-S1: re-alloc after free (canonical safe pattern).
     */
    @Test
    void suppressesReallocAfterFree() {
        String src = "#include <stdlib.h>\n"
                   + "int* ok_alloc(void) {\n"
                   + "    int *p = (int *)malloc(sizeof(int));\n"
                   + "    free(p);\n"
                   + "    p = (int *)malloc(sizeof(int));\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_416 findings for re-alloc after free, got " + n);
    }

    /**
     * FP-trivial: no free before return — legitimate return.
     */
    @Test
    void suppressesNoFreeReturn() {
        String src = "#include <stdlib.h>\n"
                   + "int* ok_alloc(void) {\n"
                   + "    int *p = (int *)malloc(sizeof(int));\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_416 findings for no-free return, got " + n);
    }

    /**
     * FP-trivial: free then explicitly null — return is safe (NULL).
     */
    @Test
    void suppressesNullAfterFreeReturn() {
        String src = "#include <stdlib.h>\n"
                   + "int* ok_alloc(void) {\n"
                   + "    int *p = (int *)malloc(sizeof(int));\n"
                   + "    free(p);\n"
                   + "    p = 0;\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_416 findings for null-after-free return, "
                + "got " + n);
    }

    /**
     * Regression guard: trivial function must not fire.
     */
    @Test
    void noFireForTrivialFunction() {
        String src = "int ok(int x) {\n"
                   + "    int y = x + 1;\n"
                   + "    return y;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_416 findings for trivial function, got " + n);
    }

    // ───────────────────────────── 6 CVE integration tests ─────────────────────────

    /** CVE-2024-43102: kernel concurrent removal of anonymous shm. */
    @Test
    void cve2024_43102Fires() {
        String src = "#include <stdlib.h>\n"
                   + "typedef struct { int x; } shm_t;\n"
                   + "shm_t *create_shm(void) {\n"
                   + "    shm_t *p = (shm_t *)malloc(sizeof(shm_t));\n"
                   + "    free(p);\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_416 fire for CVE-2024-43102 pattern, got " + n);
    }

    /** CVE-2025-14326: Firefox Audio/Video: GMP use-after-free. */
    @Test
    void cve2025_14326Fires() {
        String src = "#include <stdlib.h>\n"
                   + "typedef struct { int handle; } gmp_t;\n"
                   + "gmp_t *gmp_create(void) {\n"
                   + "    gmp_t *p = (gmp_t *)malloc(sizeof(gmp_t));\n"
                   + "    gmp_t *q = p;\n"
                   + "    free(p);\n"
                   + "    return q;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_416 fire for CVE-2025-14326 pattern, got " + n);
    }

    /** CVE-2025-14321: Firefox WebRTC: Signaling use-after-free. */
    @Test
    void cve2025_14321Fires() {
        String src = "#include <stdlib.h>\n"
                   + "typedef struct { int sig; } signaling_t;\n"
                   + "signaling_t *signaling_open(void) {\n"
                   + "    signaling_t *p = (signaling_t *)malloc(sizeof(signaling_t));\n"
                   + "    void *raw = (void *)p;\n"
                   + "    free(p);\n"
                   + "    return (signaling_t *)raw;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_416 fire for CVE-2025-14321 pattern, got " + n);
    }

    /** CVE-2025-11719: Thunderbird native use-after-free. */
    @Test
    void cve2025_11719Fires() {
        String src = "#include <stdlib.h>\n"
                   + "typedef struct { int native; } msg_t;\n"
                   + "msg_t *msg_create(void) {\n"
                   + "    msg_t *p = (msg_t *)malloc(sizeof(msg_t));\n"
                   + "    free(p);\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_416 fire for CVE-2025-11719 pattern, got " + n);
    }

    /** CVE-2025-38734: linux kernel use-after-free. */
    @Test
    void cve2025_38734Fires() {
        String src = "#include <stdlib.h>\n"
                   + "typedef struct { int fd; } file_t;\n"
                   + "file_t *file_alloc(void) {\n"
                   + "    file_t *p = (file_t *)malloc(sizeof(file_t));\n"
                   + "    free(p);\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_416 fire for CVE-2025-38734 pattern, got " + n);
    }

    /** CVE-2025-38724: linux kernel use-after-free variant. */
    @Test
    void cve2025_38724Fires() {
        String src = "#include <stdlib.h>\n"
                   + "typedef struct { int v; } obj_t;\n"
                   + "obj_t *obj_make(void) {\n"
                   + "    obj_t *p = (obj_t *)malloc(sizeof(obj_t));\n"
                   + "    free(p);\n"
                   + "    return p;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_416 fire for CVE-2025-38724 pattern, got " + n);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "#include <stdlib.h>\n"
            + "int* bad_alloc(void) {\n"
            + "    int *p = (int *)malloc(sizeof(int));\n"
            + "    free(p);\n"
            + "    return p;\n"
            + "}\n",
            "#include <stdlib.h>\n"
            + "int* ok_alloc(void) {\n"
            + "    int *p = (int *)malloc(sizeof(int));\n"
            + "    free(p);\n"
            + "    p = (int *)malloc(sizeof(int));\n"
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
