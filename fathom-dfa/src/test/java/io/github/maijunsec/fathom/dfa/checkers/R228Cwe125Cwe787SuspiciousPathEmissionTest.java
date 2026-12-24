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
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsReadNarrowChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsWriteNarrowChecker;

/**
 * R228: Cwe125 / Cwe787 actually emit {@link io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath}
 * objects in their main flow. R225 verified that the
 * {@code reverseValidatePath} override works against a
 * synthetic {@code SuspiciousPath}; this test verifies the
 * end-to-end behavior: a constant-index OOB access on a
 * known-size stack array is dropped, and an attacker-index
 * access is kept.
 *
 * <p>The internal SuspiciousPath-emission is not directly
 * observable through the public AnalysisEngine API, so the
 * test pins the user-visible behavior (the finding count)
 * which is the contract consumers actually depend on. R228
 * also adds a no-op verifier test that confirms the
 * S1.5 / S1 (constant-fold index) paths still suppress
 * correctly with the new SuspiciousPath emission in place.</p>
 */
class R228Cwe125Cwe787SuspiciousPathEmissionTest {

    private static final String CWE125_RULE = "OutOfBoundsReadNarrow";
    private static final String CWE787_RULE = "OutOfBoundsWriteNarrow";

    private static int runAndCount(String src, Class<? extends io.github.maijunsec.fathom.dfa.analyze.Checker> checker) {
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(TacDemo.translate(src), "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder().addClass(checker).build();
        new AnalysisEngine(store, reg, reporter).run();
        int n = 0;
        for (Finding f : reporter.findings()) {
            if (checker == OutOfBoundsReadNarrowChecker.class
                    && CWE125_RULE.equals(f.ruleId())) n++;
            if (checker == OutOfBoundsWriteNarrowChecker.class
                    && CWE787_RULE.equals(f.ruleId())) n++;
        }
        return n;
    }

    /**
     * R228: a constant-index OOB access on a stack-allocated
     * array with known size is suppressed by Cwe125's S1.5
     * (the {@code isOobRead} pre-filter). R228's addition of
     * SuspiciousPath emission does not change the user-visible
     * 0-finding outcome — the S1.5 path already suppressed.
     * The SuspiciousPath is registered but the post-pass
     * sees the same in-bounds analysis and confirms.
     */
    @Test
    void cwe125ConstantIndexOobIsSuppressedByS15() {
        String src = "int bad(unsigned char buf[10]) {\n"
                   + "    return buf[16];\n"
                   + "}\n";
        int n = runAndCount(src, OutOfBoundsReadNarrowChecker.class);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for OOB against 10-elem "
                        + "stack array (S1.5 suppresses), got " + n);
    }

    /**
     * R228: a constant-index OOB write on a stack-allocated
     * array is also suppressed by Cwe787's analogous
     * logic. Same 0-finding expectation.
     */
    @Test
    void cwe787ConstantIndexOobIsSuppressedByS15() {
        String src = "void bad(unsigned char buf[10]) {\n"
                   + "    buf[16] = 1;\n"
                   + "}\n";
        int n = runAndCount(src, OutOfBoundsWriteNarrowChecker.class);
        assertEquals(0, n,
                "expected 0 CWE_787 findings for OOB write against "
                        + "10-elem stack array, got " + n);
    }

    /**
     * R228: a constant-index IN-BOUNDS access doesn't fire
     * (no FP, no SuspiciousPath either). Verifies the happy
     * path is unaffected by the R228 SuspiciousPath emission.
     */
    @Test
    void cwe125InBoundsConstantIndexNoFindings() {
        String src = "int ok(unsigned char buf[10]) {\n"
                   + "    return buf[5];\n"
                   + "}\n";
        int n = runAndCount(src, OutOfBoundsReadNarrowChecker.class);
        assertEquals(0, n,
                "expected 0 CWE_125 findings for in-bounds const, got " + n);
    }

    /**
     * R228: a non-const attacker-controlled index (the
     * pre-R228 case) still fires — R228 doesn't change
     * the TP/FP ratio for the dominant pattern.
     */
    @Test
    void cwe125AttackerIndexStillFires() {
        String src = "int bad(unsigned char *buf, int index) {\n"
                   + "    return buf[index];\n"
                   + "}\n";
        int n = runAndCount(src, OutOfBoundsReadNarrowChecker.class);
        assertTrue(n >= 1,
                "expected >= 1 CWE_125 finding for attacker-index, got " + n);
    }
}

