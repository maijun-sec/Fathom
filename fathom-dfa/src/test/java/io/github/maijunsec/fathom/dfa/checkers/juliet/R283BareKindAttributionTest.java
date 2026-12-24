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
package io.github.maijunsec.fathom.dfa.checkers.juliet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R283 gate: the Juliet runner's attribution of a finding that lands on
 * a bare helper.
 *
 * <p>The Juliet C++ families that put their functions in a namespace
 * name them without the CWE prefix: the entry point is {@code bad} and
 * the helper that carries the sink is {@code badSink}. The "68" flow
 * variant splits the two across two translation units - the writer of
 * the global lives in one file, the reader and the sink in the other -
 * so the finding lands on the helper in the second file.</p>
 *
 * <p>Before R283 the runner's name expansion only reached the
 * CWE-prefixed spellings ({@code ..._68b_badSink}), so the bare
 * {@code badSink} had nowhere to land: the engine had been detecting
 * the flow all along and the bucket still counted as a miss. The
 * C-style spelling of the very same flow variant, whose helper carries
 * the prefix, was credited all along - the two spellings of one
 * variant were treated differently.</p>
 *
 * <p>Two rules are pinned here:</p>
 * <ul>
 *   <li>a bare entry point stands for its helper forms;</li>
 *   <li>a helper is still not a verdict - nothing promotes
 *       {@code badSink} to {@code bad}.</li>
 * </ul>
 */
@DisplayName("R283: Juliet runner attribution of a bare helper")
class R283BareKindAttributionTest {

    /** A runner with the base class's defaults. */
    private static AbstractJulietTestRunner runner() {
        return new AbstractJulietTestRunner() {
            @Override protected String cweSlug() { return "unused"; }
            @Override protected Pattern funcNameRegex() {
                return Pattern.compile("unused");
            }
            @Override protected CheckerRegistry registry() {
                return DefaultCheckerRegistry.all();
            }
        };
    }

    // ────────────── the expansion ──────────────

    @Test
    @DisplayName("a bare bad stands for its helper forms")
    void bareBadStandsForItsHelpers() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("bad");
        assertTrue(names.contains("bad"), "the entry point itself: " + names);
        assertTrue(names.contains("badSink"), "the sink helper: " + names);
        assertTrue(names.contains("badVaSink"), "the varargs helper: " + names);
        assertTrue(names.contains("badSource"), "the source helper: " + names);
        assertTrue(names.contains("badFunction"), "the function helper: " + names);
        assertTrue(names.contains("badGlobal"), "the global helper: " + names);
    }

    @Test
    @DisplayName("a bare good stands for its helper forms")
    void bareGoodStandsForItsHelpers() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("good");
        assertTrue(names.contains("good"), "the entry point itself: " + names);
        assertTrue(names.contains("goodSink"), "the sink helper: " + names);
    }

    @Test
    @DisplayName("a bare goodG2B stands for its helper forms")
    void bareGoodG2BStandsForItsHelpers() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("goodG2B");
        assertTrue(names.contains("goodG2B"), "the entry point itself: " + names);
        assertTrue(names.contains("goodG2BSink"), "the sink helper: " + names);
    }

    @Test
    @DisplayName("the two kinds never bleed into each other")
    void theKindsDoNotBleed() {
        Set<String> bad = AbstractJulietTestRunner.expandFamilyNames("bad");
        for (String n : bad) {
            assertFalse(n.startsWith("good"),
                    "the bad expansion must not contain a good name: " + n);
        }
        Set<String> good = AbstractJulietTestRunner.expandFamilyNames("goodG2B");
        for (String n : good) {
            assertFalse(n.startsWith("bad"),
                    "the good expansion must not contain a bad name: " + n);
        }
    }

    @Test
    @DisplayName("a helper is not promoted to a verdict")
    void helperIsNotPromotedToAVerdict() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("badSink");
        assertEquals(Set.of("badSink"), names,
                "a helper name must not expand into the verdict it belongs to");
    }

    @Test
    @DisplayName("the CWE-prefixed expansion still reaches the split helper")
    void prefixedExpansionStillReachesTheSplitHelper() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames(
                "CWE36_Absolute_Path_Traversal__char_connect_socket_fopen_68_bad");
        assertTrue(names.contains(
                        "CWE36_Absolute_Path_Traversal__char_connect_socket_fopen_68b_badSink"),
                "the b-split helper: " + names);
    }

    @Test
    @DisplayName("the CWE-prefixed expansion still reaches the short tail")
    void prefixedExpansionStillReachesTheShortTail() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames(
                "CWE78_OS_Command_Injection__char_connect_socket_execl_68b_badSink");
        assertTrue(names.contains("badSink"), "the short tail: " + names);
    }

    // ────────────── the attribution ──────────────

    /**
     * A finding on the helper of a bucket whose verdict is the bare
     * {@code bad} counts as the bucket's bad.
     */
    @Test
    @DisplayName("a finding on the bare helper is attributed to the bare bad")
    void findingOnTheHelperIsAttributed() {
        int[] counts = countOne("badSink", "bad", List.of("goodG2B"));
        assertEquals(1, counts[TP], "the bucket's bad is found: " + java.util.Arrays.toString(counts));
        assertEquals(0, counts[FN], "the bucket's bad is not missed: " + java.util.Arrays.toString(counts));
    }

    /**
     * The same finding, with the bucket's verdict spelled the C way -
     * the attribution must not depend on the spelling.
     */
    @Test
    @DisplayName("the C-style spelling is attributed the same way")
    void findingOnThePrefixedHelperIsAttributed() {
        int[] counts = countOne(
                "CWE78_OS_Command_Injection__char_connect_socket_execl_68b_badSink",
                "CWE78_OS_Command_Injection__char_connect_socket_execl_68_bad",
                List.of("CWE78_OS_Command_Injection__char_connect_socket_execl_68_good"));
        assertEquals(1, counts[TP], "the bucket's bad is found: " + java.util.Arrays.toString(counts));
        assertEquals(0, counts[FN], "the bucket's bad is not missed: " + java.util.Arrays.toString(counts));
    }

    /**
     * A finding on the good side's helper is a false positive - and it
     * has to be counted as one, not dropped.
     */
    @Test
    @DisplayName("a finding on the good helper is counted as a false positive")
    void findingOnTheGoodHelperIsAFalsePositive() {
        int[] counts = countOne("goodG2BSink", "bad", List.of("goodG2B"));
        assertEquals(0, counts[TP], "the bucket's bad is not found: " + java.util.Arrays.toString(counts));
        assertEquals(1, counts[FP], "the good side is flagged: " + java.util.Arrays.toString(counts));
        assertEquals(0, counts[TN], "the good side is not clean: " + java.util.Arrays.toString(counts));
    }

    /** The index of the true positives in {@code countFile}'s result. */
    private static final int TP = 1;
    /** The index of the false positives in {@code countFile}'s result. */
    private static final int FP = 2;
    /** The index of the false negatives in {@code countFile}'s result. */
    private static final int FN = 3;
    /** The index of the true negatives in {@code countFile}'s result. */
    private static final int TN = 4;

    /**
     * Run the runner's per-file attribution over a reporter that holds
     * exactly one finding on the given function.
     *
     * @return {parseFail, tp, fp, fn, tn}
     */
    private static int[] countOne(String findingFunction,
                                  String bad,
                                  List<String> goods) {
        FindingReporter reporter = new FindingReporter();
        reporter.report(new Finding(Finding.Kind.TAINT_FLOW,
                Finding.Severity.HIGH,
                "Tainted value flows into system",
                new TacFunction(findingFunction, TacType.UNKNOWN, List.of()),
                null, null, null, "fathom:CWE-668"));
        List<String[]> failures = new ArrayList<>();
        List<String[]> fpDetails = new ArrayList<>();
        return runner().countFile("mini.cpp", "mini", bad, goods, List.of(),
                reporter, Path.of("mini.cpp"), failures, fpDetails, new java.util.HashMap<>());
    }
}
