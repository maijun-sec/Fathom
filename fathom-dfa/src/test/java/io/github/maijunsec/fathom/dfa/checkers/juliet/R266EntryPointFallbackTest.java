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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.checkers.juliet.AbstractJulietTestRunner.EntryNames;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R266 gate: the Juliet runner's short-name fallback.
 *
 * <p>The Juliet C++ families that hand the data to a virtual method (the
 * "81" / "82" flow variants) declare their entry points under short
 * names only ({@code bad}, {@code goodG2B}, ...) inside the family
 * namespace. Before R266 the multi-file bucket path had no fallback for
 * them, so the whole family was counted as Unscored and never entered
 * the metrics.</p>
 *
 * <p>Two rules are pinned here:</p>
 * <ul>
 *   <li>the fallback only fires when <em>no</em> file in the bucket
 *       carries a CWE-prefixed name;</li>
 *   <li>only entry points are used - a Juliet helper such as
 *       {@code badVaSink} is not a verdict.</li>
 * </ul>
 */
@DisplayName("R266: Juliet runner entry-point fallback")
class R266EntryPointFallbackTest {

    private static List<String> list(String... items) {
        return List.of(items);
    }

    @Test
    @DisplayName("a bucket without CWE-prefixed names falls back to the short names")
    void fallsBackWhenBucketHasNoPrefixedName() {
        EntryNames names = AbstractJulietTestRunner.canonicalEntryNames(
                false,
                List.of(),
                list("bad", "goodG2B", "goodB2G", "good"));
        assertEquals("bad", names.bad());
        assertEquals(list("goodG2B", "goodB2G", "good"), names.goods());
    }

    @Test
    @DisplayName("a bucket that has a CWE-prefixed name is left alone")
    void doesNotFallBackWhenBucketHasPrefixedName() {
        EntryNames names = AbstractJulietTestRunner.canonicalEntryNames(
                true,
                List.of(),
                list("bad", "goodG2B", "good"));
        assertNull(names.bad());
        assertTrue(names.goods().isEmpty());
    }

    @Test
    @DisplayName("a file that has a CWE-prefixed name is left alone")
    void doesNotFallBackWhenFileHasPrefixedName() {
        EntryNames names = AbstractJulietTestRunner.canonicalEntryNames(
                false,
                list("CWE134_Uncontrolled_Format_String__fprintf_01_bad"),
                list("bad", "good"));
        assertNull(names.bad());
        assertTrue(names.goods().isEmpty());
    }

    @Test
    @DisplayName("Juliet helpers are not entry points")
    void helpersAreNotEntryPoints() {
        EntryNames names = AbstractJulietTestRunner.canonicalEntryNames(
                false,
                List.of(),
                list("badVaSink", "goodG2BVaSink", "goodB2GVaSink",
                     "badSink", "goodG2BSink", "badSource",
                     "goodG2BSink_d", "goodB2G1_vasink"));
        // Only the helpers are present, so there is no entry point at all:
        // the bucket must stay unscored rather than score a helper.
        assertNull(names.bad());
        assertTrue(names.goods().isEmpty());
    }

    @Test
    @DisplayName("the helper is skipped but the entry point next to it is used")
    void helperIsSkippedEntryPointIsUsed() {
        EntryNames names = AbstractJulietTestRunner.canonicalEntryNames(
                false,
                List.of(),
                list("badVaSink", "bad", "goodG2BVaSink", "goodG2B"));
        assertEquals("bad", names.bad());
        assertEquals(list("goodG2B"), names.goods());
    }

    @Test
    @DisplayName("numbered good variants are entry points too")
    void numberedVariantsAreEntryPoints() {
        EntryNames names = AbstractJulietTestRunner.canonicalEntryNames(
                false,
                List.of(),
                list("bad", "good", "good1", "good2",
                     "goodG2B", "goodG2B1", "goodG2B2",
                     "goodB2G", "goodB2G1", "goodB2G2"));
        assertEquals("bad", names.bad());
        assertEquals(
                list("good", "good1", "good2",
                     "goodG2B", "goodG2B1", "goodG2B2",
                     "goodB2G", "goodB2G1", "goodB2G2"),
                names.goods());
    }

    @Test
    @DisplayName("no short names at all leaves the bucket unscored")
    void noShortNamesLeavesBucketUnscored() {
        EntryNames names = AbstractJulietTestRunner.canonicalEntryNames(
                false, List.of(), List.of());
        assertNull(names.bad());
        assertTrue(names.goods().isEmpty());
    }
}
