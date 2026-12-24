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
package io.github.maijunsec.fathom.dfa.minicases;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import io.github.maijunsec.fathom.reporter.Finding;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The small-case suite.
 *
 * <p>Every case is one parse and one engine run, so the whole suite
 * takes seconds. That is what makes it usable as a gate: a rule that
 * starts misbehaving shows up as one red line with a name, not as a
 * number that moved somewhere in a corpus report.</p>
 *
 * <p>The suite prints a one-line summary of how many cases are in which
 * state. The counts of the two "not what the rule intends" states are
 * the interesting part: they are the gaps that are known, as opposed to
 * the ones nobody looked for.</p>
 */
class MiniCaseSuiteTest {

    /** The cases, one per rule snippet. */
    static Stream<MiniCase> cases() {
        return MiniCases.all().stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    @DisplayName("a small case has the verdict the suite pins down")
    void theCaseHasThePinnedVerdict(MiniCase c) {
        List<Finding> findings;
        try {
            findings = MiniCases.run(c);
        } catch (RuntimeException e) {
            throw new AssertionError("case " + c.id() + " threw " + e, e);
        }
        assertEquals(c.expectedFindings(), findings.size(),
                "case " + c.id() + " (" + c.rule() + ") expected "
                        + c.expectedFindings() + " finding(s) but got "
                        + findings.size() + ": " + messages(findings));
        if (c.messageContains() != null) {
            List<Finding> hit = MiniCases.matching(findings, c.messageContains());
            assertTrue(!hit.isEmpty(),
                    "case " + c.id() + " (" + c.rule() + ") expected a message "
                            + "carrying \"" + c.messageContains()
                            + "\" but got: " + messages(findings));
        }
        if (c.expectedFunction() != null) {
            boolean onIt = findings.stream().anyMatch(f ->
                    f.function() != null
                            && c.expectedFunction().equals(f.function().name()));
            assertTrue(onIt,
                    "case " + c.id() + " (" + c.rule() + ") expected a finding on "
                            + "function " + c.expectedFunction() + " but got: "
                            + functions(findings));
        }
    }

    @Test
    @DisplayName("the suite is whole: no duplicate ids, no rule left out")
    void theSuiteIsWhole() {
        List<MiniCase> all = MiniCases.all();
        Set<String> ids = new HashSet<>();
        for (MiniCase c : all) {
            assertTrue(ids.add(c.id()),
                    "duplicate case id: " + c.id());
        }
        // Several rules are covered by more than one checker, so the
        // rule names repeat; what has to hold is that every rule has a
        // reporting shape and a quiet shape.
        Map<String, Integer> perRule = new LinkedHashMap<>();
        for (MiniCase c : all) {
            perRule.merge(c.rule(), 1, Integer::sum);
        }
        for (Map.Entry<String, Integer> e : perRule.entrySet()) {
            assertTrue(e.getValue() >= 2,
                    "rule " + e.getKey() + " has only " + e.getValue()
                            + " case(s); every rule needs a reporting shape "
                            + "and a quiet shape");
        }
        assertTrue(perRule.size() >= 30,
                "expected at least 30 rules in the suite, got " + perRule.size());
        assertTrue(all.size() >= 76,
                "expected at least 76 cases in the suite, got " + all.size());
    }

    @Test
    @DisplayName("the summary tells how many gaps and false positives are open")
    void theSummaryIsPrinted() {
        List<MiniCase> all = MiniCases.all();
        int gaps = 0;
        int falsePositives = 0;
        for (MiniCase c : all) {
            switch (c.verdict()) {
                case KNOWN_GAP -> gaps++;
                case KNOWN_FALSE_POSITIVE -> falsePositives++;
                case AS_EXPECTED -> { }
            }
        }
        System.out.println("MiniCaseSuite: " + all.size() + " cases, "
                + (all.size() - gaps - falsePositives) + " as-expected, "
                + gaps + " known-gaps, " + falsePositives + " known-false-positives");
        // One line per case, in a shape a script can read.  The four
        // numbers above are the summary a human reads; the lines below
        // are the inventory a gate compares.  The difference matters:
        // the numbers cannot tell "the suite grew" apart from "a case
        // got worse", and the inventory can.
        for (MiniCase c : all) {
            System.out.println("MiniCaseCase: " + c.id() + " " + c.verdict()
                    + " " + c.expectedFindings());
        }
        for (MiniCase c : all) {
            if (c.verdict() != MiniCase.Verdict.AS_EXPECTED) {
                System.out.println("  " + c.verdict() + " " + c.id()
                        + " (" + c.rule() + ")");
            }
        }
        assertTrue(gaps > 0, "the suite is supposed to carry the open gaps");
    }

    private static String messages(List<Finding> findings) {
        if (findings.isEmpty()) return "<none>";
        StringBuilder sb = new StringBuilder();
        for (Finding f : findings) {
            if (sb.length() > 0) sb.append(" | ");
            sb.append(f.message());
        }
        return sb.toString();
    }

    /** The functions the findings sit on, for a failure message. */
    private static String functions(List<Finding> findings) {
        if (findings.isEmpty()) return "<none>";
        StringBuilder sb = new StringBuilder();
        for (Finding f : findings) {
            if (sb.length() > 0) sb.append(" | ");
            sb.append(f.function() == null ? "?" : f.function().name());
        }
        return sb.toString();
    }
}
