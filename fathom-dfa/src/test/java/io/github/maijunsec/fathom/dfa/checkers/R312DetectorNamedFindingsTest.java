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
/*
 * R312: a finding names the DETECTOR that found it.
 *
 * The engine used to keep a table of its own that mapped a checker's id to a
 * weakness token ("OutOfBounds" -> "fathom:CWE-121").  That table was a second
 * copy of knowledge the rule registry already holds, and it was wrong in the
 * way a copy is wrong: a checker the table did not know fell back to a token
 * that named no rule at all ("fathom:PATH"), and a checker it knew was pinned
 * to one weakness even when several rules covered that weakness.
 *
 * The finding now names its detector, and the one place that knows which rule
 * stands for which detector (the scan runner's RuleAttribution) resolves it.
 *
 * The cases below use only APIs that exist at HEAD, so the old engine can be
 * asked the same question - and must answer it differently.
 */
package io.github.maijunsec.fathom.dfa.checkers;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

class R312DetectorNamedFindingsTest {

    /** The detector's id - the name a finding carries after R312. */
    private static final String DETECTOR = "OutOfBounds";

    /**
     * An out-of-bounds read: a 50-byte buffer indexed with a bound of 99.
     * The path solver reports it as a path finding.
     */
    private static final String OOB_PROGRAM = """
            void bad() {
                char data[50];
                char dest[100];
                int destLen = (int)strlen(dest);
                for (int i = 0; i < destLen; i++) {
                    dest[i] = data[i];
                }
            }
            """;

    private static List<Finding> runOob() {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(OOB_PROGRAM)), "test.c");
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder()
                .addClass(io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker.class)
                .build();
        new AnalysisEngine(store, reg, reporter).run();
        return reporter.findings();
    }

    /**
     * The pin: a path finding names the detector that produced it.
     *
     * <p>Old side: the finding says "fathom:CWE-121" - a weakness name, and
     * one that several rules could be behind.  New side: it says
     * "OutOfBounds" - the detector, which is the fact only the analysis can
     * state.</p>
     */
    @Test
    void pathFindingNamesItsDetector() {
        List<Finding> findings = runOob();
        boolean sawPath = findings.stream()
                .anyMatch(f -> f.kind() == Finding.Kind.SUSPICIOUS_PATH
                        && DETECTOR.equals(f.ruleId()));
        assertTrue(sawPath,
                "a path finding must name the detector that produced it ("
                        + DETECTOR + "), got: " + ruleIdsOf(findings));
    }

    /**
     * The pin: no finding carries a weakness token any more.
     *
     * <p>The engine's table is gone, so nothing in this run can name a
     * weakness where it should name a detector.  The weakness lives on the
     * rule behind the detector - that is where the scan runner reads it
     * from.</p>
     */
    @Test
    void noFindingCarriesAWeaknessToken() {
        List<Finding> findings = runOob();
        boolean sawToken = findings.stream()
                .anyMatch(f -> f.ruleId() != null
                        && f.ruleId().startsWith("fathom:CWE-"));
        assertFalse(sawToken,
                "a finding must not name a weakness where it can name its "
                        + "detector, got: " + ruleIdsOf(findings));
    }

    /**
     * The name on the finding is the checker's own name, taken from the
     * checker instance rather than from a string written here - so a
     * rename of the detector breaks this case instead of silently
     * making it vacuous.
     */
    @Test
    void theFindingNamesTheCheckersOwnId() {
        io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker checker =
                new io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker();
        List<Finding> findings = runOob();
        assertTrue(findings.stream()
                        .anyMatch(f -> checker.id().equals(f.ruleId())),
                "the finding must carry the checker's own id ("
                        + checker.id() + "), got: " + ruleIdsOf(findings));
    }

    private static String ruleIdsOf(List<Finding> findings) {
        return findings.stream()
                .map(f -> f.kind() + ":" + f.ruleId() + ":" + f.producerId())
                .reduce((a, b) -> a + ", " + b)
                .orElse("<none>");
    }
}
