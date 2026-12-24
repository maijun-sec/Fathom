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
 * R298 gate: the Juliet runner's attribution of a finding that lands on a
 * <em>member function</em> of a C++ class.
 *
 * <p>The Juliet families that hand their data to a class split the test
 * case over several files: the entry point ({@code bad}) is in one, and
 * the class's methods are in others, defined with the class's name in
 * front of them:</p>
 *
 * <pre>
 *   void CWE590_..._81_bad::action(char * data) const { delete [] data; }
 * </pre>
 *
 * <p>The TAC builder keeps the <em>plain</em> name of a function, so the
 * engine's finding carries {@code action} - and the good class's method
 * carries the very same plain name, so the plain name says nothing about
 * which side the finding belongs to.  The bucket's names are built from
 * the class's name ({@code CWE590_..._81_bad}), and the qualified name
 * carries exactly that.</p>
 *
 * <p>Before R298 the finding matched nothing: the bucket counted as a
 * miss even though the engine had found the defect.  The Juliet
 * CWE-762 / CWE-590 flows 81-84 are of that shape.</p>
 *
 * <p>Five rules are pinned here:</p>
 * <ul>
 *   <li>a finding on the bad class's member is attributed to the bad
 *       side;</li>
 *   <li>a finding on the good class's member is a false positive, not
 *       dropped;</li>
 *   <li>a member of a <em>different</em> bucket is neither;</li>
 *   <li>the separator matters - a class whose name merely starts the
 *       same does not claim the member;</li>
 *   <li>a finding with a plain name is still attributed the way it
 *       always was.</li>
 * </ul>
 */
@DisplayName("R298: Juliet runner attribution of a class member")
class R298MemberAttributionTest {

    /** The canonical bad name of a class-flow bucket. */
    private static final String BAD =
            "CWE590_Free_Memory_Not_on_Heap__delete_array_char_declare_81_bad";
    /** The canonical good name of the same bucket. */
    private static final String GOOD =
            "CWE590_Free_Memory_Not_on_Heap__delete_array_char_declare_81_goodG2B";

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

    // ────────────── the qualified match ──────────────

    @Test
    @DisplayName("a member of the bad class belongs to the bad side")
    void memberOfTheBadClassBelongsToTheBadSide() {
        Set<String> bad = AbstractJulietTestRunner.expandFamilyNames(BAD);
        assertTrue(AbstractJulietTestRunner.qualifiedMatches(bad, BAD + "::action"),
                "the bad class's member: " + bad);
    }

    @Test
    @DisplayName("a member of the good class belongs to the good side only")
    void memberOfTheGoodClassBelongsToTheGoodSideOnly() {
        Set<String> bad = AbstractJulietTestRunner.expandFamilyNames(BAD);
        Set<String> good = AbstractJulietTestRunner.expandFamilyNames(GOOD);
        assertFalse(AbstractJulietTestRunner.qualifiedMatches(bad, GOOD + "::action"),
                "the good class's member must not match the bad side");
        assertTrue(AbstractJulietTestRunner.qualifiedMatches(good, GOOD + "::action"),
                "the good class's member: " + good);
    }

    @Test
    @DisplayName("a member of another bucket belongs to neither")
    void memberOfAnotherBucketBelongsToNeither() {
        Set<String> bad = AbstractJulietTestRunner.expandFamilyNames(BAD);
        Set<String> good = AbstractJulietTestRunner.expandFamilyNames(GOOD);
        String other =
                "CWE590_Free_Memory_Not_on_Heap__delete_array_char_declare_82_bad";
        assertFalse(AbstractJulietTestRunner.qualifiedMatches(bad, other + "::action"));
        assertFalse(AbstractJulietTestRunner.qualifiedMatches(good, other + "::action"));
    }

    @Test
    @DisplayName("the separator matters")
    void theSeparatorMatters() {
        Set<String> bad = AbstractJulietTestRunner.expandFamilyNames(BAD);
        assertFalse(AbstractJulietTestRunner.qualifiedMatches(bad, BAD + "ness::action"),
                "a class whose name merely starts the same must not claim the member");
        assertFalse(AbstractJulietTestRunner.qualifiedMatches(bad, BAD + "::"),
                "a qualified name without a member is not a member");
        assertFalse(AbstractJulietTestRunner.qualifiedMatches(bad, ""),
                "an empty qualified name matches nothing");
        assertFalse(AbstractJulietTestRunner.qualifiedMatches(bad, null),
                "a missing qualified name matches nothing");
    }

    // ────────────── the attribution ──────────────

    @Test
    @DisplayName("a finding on the bad class's member is attributed to the bad")
    void findingOnTheBadMemberIsAttributed() {
        int[] counts = countOne("action", BAD + "::action");
        assertEquals(1, counts[TP], "the bucket's bad is found: "
                + java.util.Arrays.toString(counts));
        assertEquals(0, counts[FN], "the bucket's bad is not missed: "
                + java.util.Arrays.toString(counts));
    }

    @Test
    @DisplayName("a finding on the good class's member is a false positive")
    void findingOnTheGoodMemberIsAFalsePositive() {
        int[] counts = countOne("action", GOOD + "::action");
        assertEquals(0, counts[TP], "the bucket's bad is not found: "
                + java.util.Arrays.toString(counts));
        assertEquals(1, counts[FP], "the good side is flagged: "
                + java.util.Arrays.toString(counts));
        assertEquals(0, counts[TN], "the good side is not clean: "
                + java.util.Arrays.toString(counts));
    }

    @Test
    @DisplayName("a finding with a plain name is still attributed")
    void findingWithAPlainNameIsStillAttributed() {
        // The bucket's name expansion carries the plain tail of the
        // canonical name ("bad"), so a finding on the plain name of the
        // entry point is still attributed the way it always was.
        int[] counts = countOne("bad", "bad");
        assertEquals(1, counts[TP], "a plain-name finding is still a true positive: "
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
     * @param plainName     the plain name the finding carries
     * @param qualifiedName the qualified name the finding carries
     * @return {parseFail, tp, fp, fn, tn}
     */
    private static int[] countOne(String plainName, String qualifiedName) {
        FindingReporter reporter = new FindingReporter();
        reporter.report(new Finding(Finding.Kind.SUSPICIOUS_PATH,
                Finding.Severity.HIGH,
                "delete/delete[] called on non-heap pointer: data",
                new TacFunction(plainName, qualifiedName,
                        TacType.UNKNOWN, List.of()),
                null, null, null, "fathom:CWE-590"));
        List<String[]> failures = new ArrayList<>();
        List<String[]> fpDetails = new ArrayList<>();
        return runner().countFile("mini.cpp", "mini", BAD, List.of(GOOD), List.of(),
                reporter, Path.of("mini.cpp"), failures, fpDetails,
                new java.util.HashMap<>());
    }
}
