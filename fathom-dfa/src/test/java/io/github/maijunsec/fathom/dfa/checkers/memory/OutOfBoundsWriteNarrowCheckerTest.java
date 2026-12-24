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
 * R165: CWE-787 (Out-of-bounds write) narrow-whitelist checker.
 *
 * <p>One pattern (ArrayStore with non-const TacVar index) + the
 * 4-rule FP suppression pipeline shared with R162 / R164.</p>
 */
class OutOfBoundsWriteNarrowCheckerTest {

    private static final String RULE = "OutOfBoundsWriteNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(OutOfBoundsWriteNarrowChecker.class)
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
                .addClass(OutOfBoundsWriteNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("OutOfBoundsWriteNarrow", c.id());
        assertEquals(Finding.Severity.HIGH, c.defaultSeverity());
    }

    // ───────────────────────────── TP cases (must fire) ─────────────────────────────

    /**
     * Pattern A: write to array with param index, no check.
     */
    @Test
    void patternAFiresOnUnboundedArrayWrite() {
        String src = "void bad(unsigned char *buf, int index, unsigned char v) {\n"
                   + "    buf[index] = v;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_787 finding for unbounded array "
                + "write with param index, got " + n);
    }

    /**
     * Pattern A on local stack buffer.
     */
    @Test
    void patternAFiresOnStackBufferWrite() {
        String src = "void bad(unsigned char *src, int idx) {\n"
                   + "    char stack_buf[32];\n"
                   + "    stack_buf[idx] = (char)src[0];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_787 finding for stack buffer OOB "
                + "write, got " + n);
    }

    // ───────────────────────────── FP cases (must NOT fire) ─────────────────────────

    /** FP-S3: canonical for-loop `for (i = 0; i < N; i++) buf[i] = ...;`. */
    @Test
    void suppressesForLoopWrite() {
        String src = "void safe(unsigned char *src) {\n"
                   + "    unsigned char buf[32];\n"
                   + "    for (int i = 0; i < 32; i++) {\n"
                   + "        buf[i] = src[i];\n"
                   + "    }\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_787 findings for canonical for-loop, got " + n);
    }

    /** FP-S1: same-block constant index. */
    @Test
    void suppressesConstantIndexWrite() {
        String src = "void safe(unsigned char *src) {\n"
                   + "    unsigned char buf[8];\n"
                   + "    buf[3] = src[0];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_787 findings for constant index write, "
                + "got " + n);
    }

    /** FP-S2: same-block bounds check. */
    @Test
    void suppressesSameBlockBoundsCheckWrite() {
        String src = "int safe(unsigned char *src, int idx) {\n"
                   + "    unsigned char buf[16];\n"
                   + "    if (idx < 16) {\n"
                   + "        buf[idx] = src[0];\n"
                   + "        return 1;\n"
                   + "    }\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_787 findings for same-block bounds check, "
                + "got " + n);
    }

    /** Regression: trivial function. */
    @Test
    void noFireForTrivialFunction() {
        String src = "int ok(int x) {\n"
                   + "    int y = x + 1;\n"
                   + "    return y;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_787 findings for trivial function, got " + n);
    }

    // ───────────────────────────── 8 CVE integration tests ─────────────────────────

    /** CVE-2024-42479: llama.cpp heap OOB. */
    @Test
    void cve2024_42479Fires() {
        String src = "void bad(const int *input, int index) {\n"
                   + "    int buf[256];\n"
                   + "    buf[index] = input[0];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2024-42479 pattern, got " + n);
    }

    /** CVE-2024-39791: stack-based OOB. */
    @Test
    void cve2024_39791Fires() {
        String src = "void bad(unsigned char *src, int idx) {\n"
                   + "    unsigned char stack_buf[64];\n"
                   + "    stack_buf[idx] = src[0];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2024-39791 pattern, got " + n);
    }

    /** CVE-2023-45318: git heap OOB. */
    @Test
    void cve2023_45318Fires() {
        String src = "int bad(unsigned char *data, int len) {\n"
                   + "    unsigned char *buf = (unsigned char *)128;\n"
                   + "    buf[len] = data[0];\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2023-45318 pattern, got " + n);
    }

    /** CVE-2024-23622: stack-based OOB. */
    @Test
    void cve2024_23622Fires() {
        String src = "int bad(unsigned char *data, int idx) {\n"
                   + "    char stack_buf[32];\n"
                   + "    stack_buf[idx] = (char)data[0];\n"
                   + "    return stack_buf[0];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2024-23622 pattern, got " + n);
    }

    /** CVE-2025-34468: libcoap heap OOB. */
    @Test
    void cve2025_34468Fires() {
        String src = "int bad(unsigned char *pkt, int len) {\n"
                   + "    unsigned char *buf = (unsigned char *)256;\n"
                   + "    buf[len] = pkt[0];\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2025-34468 pattern, got " + n);
    }

    /** CVE-2025-11542: stack-based OOB. */
    @Test
    void cve2025_11542Fires() {
        String src = "int bad(unsigned char *data, int idx) {\n"
                   + "    char stack_buf[64];\n"
                   + "    stack_buf[idx] = (char)data[0];\n"
                   + "    return stack_buf[0];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2025-11542 pattern, got " + n);
    }

    /** CVE-2025-11541: stack-based OOB. */
    @Test
    void cve2025_11541Fires() {
        String src = "int bad(unsigned char *data, int idx) {\n"
                   + "    char stack_buf[32];\n"
                   + "    stack_buf[idx] = (char)data[0];\n"
                   + "    return stack_buf[0];\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2025-11541 pattern, got " + n);
    }

    /** CVE-2025-36937: android AudioDecoder heap OOB. */
    @Test
    void cve2025_36937Fires() {
        String src = "int bad(unsigned char *data, int idx) {\n"
                   + "    unsigned char *buf = (unsigned char *)512;\n"
                   + "    buf[idx] = data[0];\n"
                   + "    return 0;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_787 fire for CVE-2025-36937 pattern, got " + n);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "void bad(unsigned char *buf, int index, unsigned char v) {\n"
            + "    buf[index] = v;\n"
            + "}\n",
            "void safe(unsigned char *src) {\n"
            + "    unsigned char buf[32];\n"
            + "    for (int i = 0; i < 32; i++) {\n"
            + "        buf[i] = src[i];\n"
            + "    }\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }
}
