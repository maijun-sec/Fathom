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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.Checker;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.memory.DoubleFreeChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.NullPtrDereferenceChecker;
import io.github.maijunsec.fathom.dfa.checkers.memory.OutOfBoundsChecker;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R314: the four gaps and two false positives the R313 matrix wrote down.
 *
 * <p>Each case below is one of the six shapes, and each case uses only
 * APIs that exist at HEAD, so the old engine can be asked the same
 * question - and must answer it differently.  The quiet half of every
 * pair is a case of its own: a checker that fires on everything passes
 * the reporting half and is wrong about the whole matrix.</p>
 */
class R314MemoryAndNullTest {

    // ─── CWE-415: the release reaches one level below the parameter ───

    /** The helper releases what the caller's pointer points at. */
    private static final String DF_POINTS_TO = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            extern void r314_release(void **holder);
            void r314_df_points_to(void) {
                void *block = malloc(64);
                r314_release(&block);
                free(block);
            }
            """;

    /** The helper itself: it releases what the parameter points at. */
    private static final String DF_POINTS_TO_CALLEE = """
            extern void free(void *pointer);
            void r314_release(void **holder) {
                free(*holder);
            }
            """;

    /** The same shape with only one release. */
    private static final String DF_POINTS_TO_ONCE = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            extern void r314_release(void **holder);
            void r314_df_points_to(void) {
                void *block = malloc(64);
                r314_release(&block);
            }
            """;

    // ─── CWE-415: a file-scope object has one release state ──────────

    /** Two translation units, one global, released in both. */
    private static final String DF_XFILE_A = """
            extern void *r314_block;
            extern void free(void *pointer);
            void r314_df_xfile(void) {
                free(r314_block);
            }
            """;

    private static final String DF_XFILE_B = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void *r314_block;
            void r314_alloc(void) {
                r314_block = malloc(64);
                free(r314_block);
            }
            """;

    /** The quiet half: the second unit only clears the global. */
    private static final String DF_XFILE_B_QUIET = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void *r314_block;
            void r314_alloc(void) {
                r314_block = malloc(64);
                free(r314_block);
            }
            """;

    private static final String DF_XFILE_A_QUIET = """
            extern void *r314_block;
            void r314_df_xfile(void) {
                if (r314_block != 0) {
                    r314_block = 0;
                }
            }
            """;

    // ─── CWE-415: two releases in branches that never both run ───────

    /** The quiet half is the same shape: one branch releases. */
    private static final String DF_EXCLUSIVE = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            extern int r314_flag(void);
            void r314_df_exclusive(void) {
                void *block = malloc(64);
                if (r314_flag()) {
                    free(block);
                } else {
                    free(block);
                }
            }
            """;

    /** The same shape with a second release on one path. */
    private static final String DF_SAME_BRANCH = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            extern int r314_flag(void);
            void r314_df_exclusive(void) {
                void *block = malloc(64);
                if (r314_flag()) {
                    free(block);
                    free(block);
                } else {
                    free(block);
                }
            }
            """;

    // ─── CWE-119: a negative length is a huge length ─────────────────

    /** A signed length that is negative. */
    private static final String NEGATIVE_LENGTH = """
            extern void *memcpy(void *d, const void *s, unsigned long n);
            void r314_neg_len(void) {
                char payload[16];
                int length = -2;
                memcpy(payload, "0123456789abcdef", length);
            }
            """;

    /** The quiet half: the same copy with a length that fits. */
    private static final String NEGATIVE_LENGTH_FITS = """
            extern void *memcpy(void *d, const void *s, unsigned long n);
            void r314_neg_len(void) {
                char payload[16];
                int length = 2;
                memcpy(payload, "0123456789abcdef", length);
            }
            """;

    // ─── CWE-476: a load through a parameter is not a null deref ──────

    /** A plain load through a parameter: correct code. */
    private static final String LOAD_THROUGH_PARAM = """
            void r314_load_param(char *p) {
                char c = *p;
            }
            """;

    /** The quiet half: the same load, guarded by a null check. */
    private static final String LOAD_THROUGH_PARAM_GUARDED = """
            void r314_load_param(char *p) {
                if (p != 0) {
                    char c = *p;
                }
            }
            """;

    /** The null travels through the address of a caller's variable. */
    private static final String NULL_POINTS_TO_A = """
            extern void r314_touch(char **holder);
            void r314_null_points_to(void) {
                char *cursor = 0;
                r314_touch(&cursor);
            }
            """;

    /** The quiet half: the caller's variable points at a live buffer. */
    private static final String NULL_POINTS_TO_A_QUIET = """
            extern void r314_touch(char **holder);
            void r314_null_points_to(void) {
                char buffer[8];
                char *cursor = buffer;
                r314_touch(&cursor);
            }
            """;

    private static final String NULL_POINTS_TO_B = """
            void r314_touch(char **holder) {
                **holder = 'x';
            }
            """;

    // ─── the runner ──────────────────────────────────────────────────

    private static List<Finding> run(Class<? extends Checker> checker, String... sources) {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        for (int i = 0; i < sources.length; i++) {
            store.register(new TacBuilder().build(TacDemo.parse(sources[i])),
                    "r314_" + i + ".c");
        }
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder().addClass(checker).build();
        new AnalysisEngine(store, reg, reporter).run();
        return reporter.findings();
    }

    // ─── the pins ────────────────────────────────────────────────────

    /**
     * The helper releases what the caller's pointer points at, and the
     * caller releases the same object again.
     *
     * <p>Old side: silent.  The summary of "which parameters does the
     * callee release" only knew the parameter itself, and the release
     * reaches one level below it - and the caller handed over the
     * ADDRESS of its variable, which the old caller side did not
     * recognise as an argument at all.</p>
     */
    @Test
    void aReleaseThroughTheCallersPointerIsSeen() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, DF_POINTS_TO, DF_POINTS_TO_CALLEE);
        assertEquals(1, findings.size(),
                "the second release of the object must be reported, got: "
                        + messagesOf(findings));
    }

    /** The quiet half: one release is not a double free. */
    @Test
    void oneReleaseThroughTheCallersPointerIsSilent() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, DF_POINTS_TO_ONCE, DF_POINTS_TO_CALLEE);
        assertEquals(0, findings.size(),
                "one release must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The same global released in two translation units.
     *
     * <p>Old side: silent.  The release state was one set per
     * function, and each function's set said "released once".</p>
     */
    @Test
    void aGlobalReleasedInTwoUnitsIsSeen() {
        List<Finding> findings = run(DoubleFreeChecker.class, DF_XFILE_A, DF_XFILE_B);
        assertEquals(1, findings.size(),
                "the second release of the global must be reported, got: "
                        + messagesOf(findings));
    }

    /** The quiet half: a global that is only cleared is not released. */
    @Test
    void aGlobalOnlyClearedIsSilent() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, DF_XFILE_A_QUIET, DF_XFILE_B_QUIET);
        assertEquals(0, findings.size(),
                "clearing a global must not be reported, got: " + messagesOf(findings));
    }

    /**
     * Two releases in the two arms of an if/else.
     *
     * <p>Old side: reported.  The checker compared the two release
     * sites and never asked whether both of them can run.</p>
     */
    @Test
    void twoReleasesInExclusiveBranchesAreSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class, DF_EXCLUSIVE);
        assertEquals(0, findings.size(),
                "only one arm ever runs, so this is not a double free, got: "
                        + messagesOf(findings));
    }

    /**
     * The same shape with a second release on one arm: now it is a
     * double free, and the branch sensitivity must not hide it.
     */
    @Test
    void twoReleasesOnOneArmAreSeen() {
        List<Finding> findings = run(DoubleFreeChecker.class, DF_SAME_BRANCH);
        assertEquals(1, findings.size(),
                "two releases on the same arm must be reported, got: "
                        + messagesOf(findings));
    }

    /**
     * A negative length handed to a copy.
     *
     * <p>Old side: silent.  The length was read as a signed number, and
     * a negative number of bytes is not a number of bytes - while the
     * language converts it to the unsigned type the parameter has.</p>
     */
    @Test
    void aNegativeLengthIsAHugeLength() {
        List<Finding> findings = run(OutOfBoundsChecker.class, NEGATIVE_LENGTH);
        assertEquals(1, findings.size(),
                "a negative length must be reported as the huge one it is, got: "
                        + messagesOf(findings));
    }

    /** The quiet half: a length that fits is not a finding. */
    @Test
    void aLengthThatFitsIsSilent() {
        List<Finding> findings = run(OutOfBoundsChecker.class, NEGATIVE_LENGTH_FITS);
        assertEquals(0, findings.size(),
                "a copy that fits must not be reported, got: " + messagesOf(findings));
    }

    /**
     * A plain load through a parameter.
     *
     * <p>Old side: reported.  The address variable of the load had no
     * definition in the function - and a parameter never has one, its
     * value comes from the caller - so the checker took the
     * "conservative" branch and called every load through a parameter a
     * null dereference.</p>
     */
    @Test
    void aLoadThroughAParameterIsNotANullDereference() {
        List<Finding> findings = run(NullPtrDereferenceChecker.class, LOAD_THROUGH_PARAM);
        assertEquals(0, findings.size(),
                "a load through a parameter must not be reported, got: "
                        + messagesOf(findings));
    }

    /** The quiet half: the same load behind a null check. */
    @Test
    void aGuardedLoadThroughAParameterIsSilent() {
        List<Finding> findings =
                run(NullPtrDereferenceChecker.class, LOAD_THROUGH_PARAM_GUARDED);
        assertEquals(0, findings.size(),
                "a guarded load must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The null travels through the address of a caller's variable.
     *
     * <p>The caller hands over {@code &cursor} and {@code cursor} is
     * null, so the value the callee reads out of its parameter is
     * null - and the callee's own dereference of that value is the
     * defect.</p>
     */
    @Test
    void aNullBehindTheCallersPointerIsSeen() {
        List<Finding> findings =
                run(NullPtrDereferenceChecker.class, NULL_POINTS_TO_A, NULL_POINTS_TO_B);
        assertEquals(1, findings.size(),
                "the null behind the caller's pointer must be reported, got: "
                        + messagesOf(findings));
    }

    /** The quiet half: the caller's variable points at a live buffer. */
    @Test
    void aLiveBufferBehindTheCallersPointerIsSilent() {
        List<Finding> findings = run(NullPtrDereferenceChecker.class,
                NULL_POINTS_TO_A_QUIET, NULL_POINTS_TO_B);
        assertEquals(0, findings.size(),
                "a live buffer must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The finding sits on the function that dereferences the null.
     */
    @Test
    void theFindingSitsOnTheFunctionThatDereferencesTheNull() {
        List<Finding> findings =
                run(NullPtrDereferenceChecker.class, NULL_POINTS_TO_A, NULL_POINTS_TO_B);
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r314_touch".equals(f.function().name())),
                "the finding must sit on the function that dereferences the null, got: "
                        + functionsOf(findings));
    }

    private static String messagesOf(List<Finding> findings) {
        return findings.stream()
                .map(f -> f.kind() + ":" + f.message())
                .reduce((a, b) -> a + ", " + b)
                .orElse("<none>");
    }

    private static String functionsOf(List<Finding> findings) {
        return findings.stream()
                .map(f -> f.function() == null ? "?" : f.function().name())
                .reduce((a, b) -> a + ", " + b)
                .orElse("<none>");
    }
}
