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
 * R292 gate: the Juliet runner's attribution of a finding that lands on a
 * <em>split</em> helper.
 *
 * <p>A Juliet family that hands its data over in several source files
 * splits the chain into {@code _a} .. {@code _e} parts.  The {@code _a}
 * part holds the entry point ({@code bad}); the parts after it hold the
 * helpers, and the helper carries the marker on its name:
 * {@code badSink_b}, {@code badSink_c}, ...</p>
 *
 * <p>Before R292 the name expansion of a bare entry point reached
 * {@code badSink} but not {@code badSink_c}, so a finding the engine had
 * produced on the split helper matched nothing: the bucket counted as a
 * miss even though the defect had been detected.  The Juliet CWE-762
 * flows 52 / 53 / 54 are of that shape and their findings were all
 * unattributed.</p>
 *
 * <p>Four rules are pinned here:</p>
 * <ul>
 *   <li>the split markers reach the expansion;</li>
 *   <li>the {@code _a} marker does not - the {@code _a} part is the
 *       entry point's own file, and no Juliet source declares a short
 *       helper with that marker;</li>
 *   <li>the two kinds never bleed into each other;</li>
 *   <li>a finding on the good side's split helper is counted as a
 *       false positive, not dropped.</li>
 * </ul>
 */
@DisplayName("R292: Juliet runner attribution of a split helper")
class R292SplitMarkerAttributionTest {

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
    @DisplayName("a bare bad reaches its split helpers")
    void bareBadReachesItsSplitHelpers() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("bad");
        for (String marker : new String[]{"_b", "_c", "_d", "_e"}) {
            assertTrue(names.contains("badSink" + marker),
                    "the split sink helper " + marker + ": " + names);
        }
    }

    @Test
    @DisplayName("the split markers cover every helper suffix")
    void splitMarkersCoverEveryHelperSuffix() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("bad");
        for (String suffix : new String[]{"Sink", "VaSink", "ListSink",
                "Source", "Helper", "Function", "Global"}) {
            assertTrue(names.contains("bad" + suffix + "_c"),
                    "the split form of bad" + suffix + ": " + names);
        }
    }

    @Test
    @DisplayName("the _a marker is not a split marker")
    void theAMarkerIsNotASplitMarker() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("bad");
        assertFalse(names.contains("badSink_a"),
                "the _a part holds the entry point, no source declares a "
                + "short helper with that marker: " + names);
    }

    @Test
    @DisplayName("a bare goodG2B reaches its own split helpers only")
    void bareGoodG2BReachesItsOwnSplitHelpers() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("goodG2B");
        assertTrue(names.contains("goodG2BSink_c"),
                "the split sink helper of the good side: " + names);
        for (String n : names) {
            assertFalse(n.startsWith("bad"),
                    "the good expansion must not contain a bad name: " + n);
        }
    }

    @Test
    @DisplayName("a helper is still not promoted to a verdict")
    void helperIsNotPromotedToAVerdict() {
        Set<String> names = AbstractJulietTestRunner.expandFamilyNames("badSink");
        assertEquals(Set.of("badSink"), names,
                "a helper name must not expand into the verdict it belongs to");
    }

    // ────────────── the attribution ──────────────

    @Test
    @DisplayName("a finding on the split helper is attributed to the bare bad")
    void findingOnTheSplitHelperIsAttributed() {
        int[] counts = countOne("badSink_c", "bad", List.of("goodG2B", "goodB2G"));
        assertEquals(1, counts[TP], "the bucket's bad is found: "
                + java.util.Arrays.toString(counts));
        assertEquals(0, counts[FN], "the bucket's bad is not missed: "
                + java.util.Arrays.toString(counts));
    }

    @Test
    @DisplayName("a finding on the good split helper is a false positive")
    void findingOnTheGoodSplitHelperIsAFalsePositive() {
        int[] counts = countOne("goodG2BSink_c", "bad", List.of("goodG2B", "goodB2G"));
        assertEquals(0, counts[TP], "the bucket's bad is not found: "
                + java.util.Arrays.toString(counts));
        assertEquals(1, counts[FP], "the good side is flagged: "
                + java.util.Arrays.toString(counts));
        assertEquals(0, counts[TN], "the good side is not clean: "
                + java.util.Arrays.toString(counts));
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
                reporter, Path.of("mini.cpp"), failures, fpDetails,
                new java.util.HashMap<>());
    }
}
