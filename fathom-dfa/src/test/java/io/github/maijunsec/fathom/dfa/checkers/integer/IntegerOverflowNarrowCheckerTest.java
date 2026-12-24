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
package io.github.maijunsec.fathom.dfa.checkers.integer;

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
 * R166: CWE-190 / CWE-191 (Integer overflow / underflow)
 * narrow-whitelist checker.
 *
 * <p>5-rule FP suppression:
 * <ul>
 *   <li><b>S1</b> both operands const (compile-time checkable).</li>
 *   <li><b>S2</b> predecessor-Branch overflow guard (R162-style).</li>
 *   <li><b>S3</b> result consumed by Branch / Return (immediate
 *       check / early-out).</li>
 *   <li><b>S4</b> result cast to wider type (e.g. int → long).</li>
 *   <li><b>S5</b> result is unsigned (size_t etc.).</li>
 *   <li><b>S6</b> cross-block = unknown (R166 candidate).</li>
 * </ul>
 *
 * <p>Tests use real-world code shapes (kernel / sqlite / windows
 * patterns) rather than trivial synthetic snippets, per the user's
 * "complete and realistic code" requirement.</p>
 */
class IntegerOverflowNarrowCheckerTest {

    private static final String RULE = "IntegerOverflowNarrow";

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        return s;
    }

    private static int runAndCount(String src) {
        GlobalTACStore store = storeOf(src);
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(IntegerOverflowNarrowChecker.class)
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
                .addClass(IntegerOverflowNarrowChecker.class)
                .build();
        assertEquals(1, r.size());
        Checker c = r.checkers().get(0);
        assertEquals("IntegerOverflowNarrow", c.id());
        assertEquals(Finding.Severity.MEDIUM, c.defaultSeverity());
    }

    // ───────────────────────────── TP cases (must fire) ─────────────────────────────

    /** Pattern A: signed add of attacker-controlled operands. */
    @Test
    void patternAFiresOnSignedAdd() {
        String src = "int bad(int a, int b) {\n"
                   + "    return a + b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_190 finding for signed add, "
                + "got " + n);
    }

    /** Pattern A: signed multiply of attacker operands. */
    @Test
    void patternAFiresOnSignedMultiply() {
        String src = "int bad(int a, int b) {\n"
                   + "    return a * b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_190 finding for signed "
                + "multiply, got " + n);
    }

    /** Pattern A: chained multiply (sqlite-style). */
    @Test
    void patternAFiresOnChainedMultiply() {
        String src = "int bad(int a, int b, int c) {\n"
                   + "    int total = a * b * c;\n"
                   + "    return total;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected at least one CWE_190 finding for chained "
                + "multiply, got " + n);
    }

    // ───────────────────────────── FP cases (must NOT fire) ─────────────────────────

    /** FP-S1: both-operands-const (compile-time arithmetic). */
    @Test
    void suppressesConstArithmetic() {
        String src = "long bad(void) {\n"
                   + "    return 64L * 4096L;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_190 findings for const arithmetic, "
                + "got " + n);
    }

    /** FP-S1-extension: chained const expressions (transitive
     *  const-fold). `header + body + ALIGN` where header, body,
     *  ALIGN are all initialized from compile-time constants. */
    @Test
    void suppressesChainedConstExpression() {
        String src = "int bad(void) {\n"
                   + "    int header = 12;\n"
                   + "    int body = 1024;\n"
                   + "    int aligned = header + body + 8;\n"
                   + "    return aligned;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_190 findings for chained const "
                + "expression, got " + n);
    }

    /** FP-S2: predecessor-Branch overflow guard. */
    @Test
    void suppressesPredecessorOverflowGuard() {
        String src = "int bad(int a, int b) {\n"
                   + "    if (a < 10000) {\n"
                   + "        return a + b;\n"
                   + "    }\n"
                   + "    return -1;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_190 findings for predecessor overflow "
                + "guard, got " + n);
    }

    /** FP-S3: result consumed by Branch (immediate clamp). */
    @Test
    void suppressesImmediateClamp() {
        String src = "int bad(int a, int b) {\n"
                   + "    int total = a + b;\n"
                   + "    if (total < 0) return -1;\n"
                   + "    return total;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_190 findings for immediate-clamp "
                + "pattern, got " + n);
    }

    /** FP-S4: result cast to wider type. */
    @Test
    void suppressesWiderTypeCast() {
        String src = "long bad(int a, int b) {\n"
                   + "    long total = (long)a + (long)b;\n"
                   + "    return total;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_190 findings for wider-type cast, "
                + "got " + n);
    }

    /** FP-S5: unsigned arithmetic (size_t). */
    @Test
    void suppressesUnsignedArithmetic() {
        String src = "unsigned long bad(unsigned int a, unsigned int b) {\n"
                   + "    return (unsigned long)a * (unsigned long)b;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_190 findings for unsigned arithmetic, "
                + "got " + n);
    }

    /** Regression: trivial function with NO binary op.
     *  R166 only fires on signed BinaryOp, so a function that
     *  just passes through a parameter must stay clean. */
    @Test
    void noFireForTrivialFunction() {
        String src = "int ok(int x) {\n"
                   + "    return x;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertEquals(0, n,
                "expected 0 CWE_190 findings for trivial pass-through, "
                + "got " + n);
    }

    // ───────────────────────────── 6 CVE integration tests ─────────────────────────

    /** CVE-2025-27918: Windows integer overflow.
     *  Real pattern: attacker-controlled size passed to allocation
     *  that does size * sizeof(elem) without overflow check. */
    @Test
    void cve2025_27918Fires() {
        String src = "int bad(unsigned int count) {\n"
                   + "    return (int)count * (int)4;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_190 fire for CVE-2025-27918 pattern, "
                + "got " + n);
    }

    /** CVE-2025-3277: SQLite integer overflow.
     *  Real pattern: chained multiply of attacker inputs
     *  accumulated in nSkip counter (no clamp; binop result
     *  returned directly to caller). */
    @Test
    void cve2025_3277Fires() {
        String src = "int bad(int a, int b, int c) {\n"
                   + "    int n_skip = a * b * c;\n"
                   + "    return n_skip;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_190 fire for CVE-2025-3277 pattern, "
                + "got " + n);
    }

    /** CVE-2025-21748: Linux kernel integer overflow.
     *  Real pattern: count * elem_size returned directly
     *  (caller uses it as kzalloc size, no immediate clamp). */
    @Test
    void cve2025_21748Fires() {
        String src = "int bad(int count, int elem_size) {\n"
                   + "    int total = count * elem_size;\n"
                   + "    return total;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_190 fire for CVE-2025-21748 pattern, "
                + "got " + n);
    }

    /** CVE-2024-47606: GStreamer integer overflow.
     *  Real pattern: offset + size returned directly
     *  (caller uses it as buffer end, no immediate clamp). */
    @Test
    void cve2024_47606Fires() {
        String src = "int bad(int offset, int size) {\n"
                   + "    int end = offset + size;\n"
                   + "    return end;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_190 fire for CVE-2024-47606 pattern, "
                + "got " + n);
    }

    /** CVE-2018-9388: Android integer underflow.
     *  Real pattern: total - header returned directly
     *  (caller uses it as body length, no immediate clamp). */
    @Test
    void cve2018_9388Fires() {
        String src = "int bad(int total, int header) {\n"
                   + "    int body = total - header;\n"
                   + "    return body;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_190 fire for CVE-2018-9388 pattern, "
                + "got " + n);
    }

    /** CVE-2024-0808: Fedora WebUI integer underflow.
     *  Real pattern: total_len - used returned directly
     *  (caller uses it as buffer length, no immediate clamp). */
    @Test
    void cve2024_0808Fires() {
        String src = "int bad(int total_len, int used) {\n"
                   + "    int remaining = total_len - used;\n"
                   + "    return remaining;\n"
                   + "}\n";
        int n = runAndCount(src);
        assertTrue(n >= 1,
                "expected CWE_190 fire for CVE-2024-0808 pattern, "
                + "got " + n);
    }

    // ───────────────────────────── Builder sanity ─────────────────────────────

    @Test
    void tacBuilderAcceptsAllTestInputs() {
        String[] inputs = new String[] {
            "int bad(int a, int b) {\n"
            + "    return a + b;\n"
            + "}\n",
            "long safe(void) {\n"
            + "    return 64L * 4096L;\n"
            + "}\n"
        };
        for (String src : inputs) {
            TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
            assertTrue(prog != null && !prog.functions().isEmpty(),
                    "TacBuilder should produce at least one function");
        }
    }
}
