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
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R315: the cross-TU release order of a file-scope object.
 *
 * <p>R314 made the release state of a file-scope object program-wide,
 * and that made two releases of one global visible however far apart
 * they sit.  What it could not say is <em>which</em> of the two
 * releases is the second one: the table was filled in the order the
 * analysis happened to visit the functions, and that order is not the
 * program's order.  So the finding could land on the first release of
 * a pair, and a pair of releases of two <em>different</em> objects was
 * reported as a double free.</p>
 *
 * <p>Every case below is one of the shapes the order decides, and every
 * case uses only APIs that exist at HEAD, so the old engine can be
 * asked the same question - and must answer it differently.  The quiet
 * half of every pair is a case of its own: a checker that fires on
 * everything passes the reporting half and is wrong about the whole
 * matrix.</p>
 */
class R315CrossTuReleaseTest {

    // ─── two translation units, one file-scope object ────────────────

    /** One unit releases the object the global holds on entry. */
    private static final String XFILE_INHERITED = """
            extern void *r315_block;
            extern void free(void *pointer);
            void r315_release_inherited(void) {
                free(r315_block);
            }
            """;

    /** The other unit allocates a block of its own and releases it. */
    private static final String XFILE_FRESH = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void *r315_block;
            void r315_alloc_fresh(void) {
                r315_block = malloc(64);
                free(r315_block);
            }
            """;

    /** The quiet half: the other unit allocates a block of its own too. */
    private static final String XFILE_FRESH_ONLY = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void *r315_block;
            void r315_alloc_fresh(void) {
                r315_block = malloc(64);
                free(r315_block);
            }
            """;

    /** The second unit allocates a block of its own as well. */
    private static final String XFILE_FRESH_ONLY_2 = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            extern void *r315_block;
            void r315_alloc_fresh2(void) {
                r315_block = malloc(64);
                free(r315_block);
            }
            """;

    // ─── the caller and the callee ───────────────────────────────────

    /** The caller releases first and then calls the helper. */
    private static final String CALLER_FIRST = """
            extern void free(void *pointer);
            void *r315_block;
            extern void r315_release(void);
            void r315_caller(void) {
                free(r315_block);
                r315_release();
            }
            """;

    /** The caller calls the helper first and then releases. */
    private static final String CALLER_LAST = """
            extern void free(void *pointer);
            void *r315_block;
            extern void r315_release(void);
            void r315_caller(void) {
                r315_release();
                free(r315_block);
            }
            """;

    /** The helper releases the object the global holds on entry. */
    private static final String HELPER_RELEASES = """
            extern void free(void *pointer);
            extern void *r315_block;
            void r315_release(void) {
                free(r315_block);
            }
            """;

    /** The quiet half: the helper does not release anything. */
    private static final String HELPER_QUIET = """
            extern void *r315_block;
            void r315_release(void) {
                r315_block = 0;
            }
            """;

    // ─── two helpers, one common caller ──────────────────────────────

    /** The driver calls the two helpers one after the other. */
    private static final String DRIVER_SEQUENTIAL = """
            extern void free(void *pointer);
            extern int r315_flag(void);
            void *r315_block;
            extern void r315_left(void);
            extern void r315_right(void);
            void r315_driver(void) {
                if (r315_flag()) {
                    r315_left();
                } else {
                    r315_right();
                }
            }
            """;

    /** The driver calls the two helpers one after the other. */
    private static final String DRIVER_IN_ORDER = """
            extern void free(void *pointer);
            void *r315_block;
            extern void r315_left(void);
            extern void r315_right(void);
            void r315_driver(void) {
                r315_left();
                r315_right();
            }
            """;

    /** Both helpers release the object the global holds on entry. */
    private static final String TWO_HELPERS = """
            extern void free(void *pointer);
            extern void *r315_block;
            void r315_left(void) {
                free(r315_block);
            }
            void r315_right(void) {
                free(r315_block);
            }
            """;

    /** The quiet half: only the left helper releases. */
    private static final String ONE_HELPER = """
            extern void free(void *pointer);
            extern void *r315_block;
            void r315_left(void) {
                free(r315_block);
            }
            """;

    // ─── the release gives back NULL ─────────────────────────────────

    /** The global is set to NULL between the two releases. */
    private static final String GLOBAL_NULLED = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void *r315_block;
            void r315_nulled(void) {
                r315_block = malloc(64);
                free(r315_block);
                r315_block = 0;
                free(r315_block);
            }
            """;

    /** The quiet half: the variable is released once. */
    private static final String GLOBAL_ONCE = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void *r315_block;
            void r315_nulled(void) {
                r315_block = malloc(64);
                free(r315_block);
            }
            """;

    /** The same shape with a local variable. */
    private static final String LOCAL_NULLED = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void r315_local_nulled(void) {
                void *block = malloc(64);
                free(block);
                block = 0;
                free(block);
            }
            """;

    /** The quiet half: the local is released once. */
    private static final String LOCAL_ONCE = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void r315_local_nulled(void) {
                void *block = malloc(64);
                free(block);
            }
            """;

    /** The global is released twice, and nothing sets it to NULL. */
    private static final String GLOBAL_TWICE = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void *r315_block;
            void r315_twice(void) {
                r315_block = malloc(64);
                free(r315_block);
                free(r315_block);
            }
            """;

    /** The same shape with a local variable. */
    private static final String LOCAL_TWICE = """
            extern void *malloc(unsigned long n);
            extern void free(void *pointer);
            void r315_local_twice(void) {
                void *block = malloc(64);
                free(block);
                free(block);
            }
            """;

    // ─── the runner ──────────────────────────────────────────────────

    private static List<Finding> run(Class<? extends Checker> checker, String... sources) {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        for (int i = 0; i < sources.length; i++) {
            store.register(new TacBuilder().build(TacDemo.parse(sources[i])),
                    "r315_" + i + ".c");
        }
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder().addClass(checker).build();
        new AnalysisEngine(store, reg, reporter).run();
        return reporter.findings();
    }

    // ─── the pins ────────────────────────────────────────────────────

    /**
     * The release of the object the global holds on entry is the
     * second one: the other function released a block it allocated
     * itself, and that is a different object.
     *
     * <p>Old side: the finding sat on the other function - the one
     * that allocated its own block, which can never be the second
     * release of the pair.</p>
     */
    @Test
    void theInheritedReleaseIsTheSecondOne() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, XFILE_INHERITED, XFILE_FRESH);
        assertEquals(1, findings.size(),
                "the second release of the global must be reported, got: "
                        + messagesOf(findings));
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r315_release_inherited".equals(f.function().name())),
                "the finding must sit on the release of the inherited object, got: "
                        + functionsOf(findings));
    }

    /**
     * Two releases of two blocks the functions allocated themselves:
     * two different objects, and releasing both is not a double free.
     *
     * <p>Old side: reported.</p>
     */
    @Test
    void twoFreshReleasesAreSilent() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, XFILE_FRESH_ONLY, XFILE_FRESH_ONLY_2);
        assertEquals(0, findings.size(),
                "two different objects are not a double free, got: "
                        + messagesOf(findings));
    }

    /**
     * The caller releases first and then calls the helper that
     * releases again: the helper's release happens during the call,
     * so it is the second one.
     */
    @Test
    void theHelpersReleaseIsTheSecondOne() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, CALLER_FIRST, HELPER_RELEASES);
        assertEquals(1, findings.size(),
                "the second release of the global must be reported, got: "
                        + messagesOf(findings));
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r315_release".equals(f.function().name())),
                "the finding must sit on the helper's release, got: "
                        + functionsOf(findings));
    }

    /**
     * The other way round: the helper releases first and the caller's
     * own release comes after the call.
     *
     * <p>Old side: the finding sat on the helper - on the FIRST
     * release of the pair.</p>
     */
    @Test
    void theCallersReleaseIsTheSecondOne() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, CALLER_LAST, HELPER_RELEASES);
        assertEquals(1, findings.size(),
                "the second release of the global must be reported, got: "
                        + messagesOf(findings));
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r315_caller".equals(f.function().name())),
                "the finding must sit on the caller's release, got: "
                        + functionsOf(findings));
    }

    /**
     * The quiet half of the cell above: the helper does not release
     * anything.
     */
    @Test
    void aHelperThatReleasesNothingIsSilent() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, CALLER_LAST, HELPER_QUIET);
        assertEquals(0, findings.size(),
                "one release must not be reported, got: " + messagesOf(findings));
    }

    /**
     * Two helpers, one common caller, and the caller calls them one
     * after the other: the second one carries the finding.
     */
    @Test
    void theSecondHelperCarriesTheFinding() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, DRIVER_IN_ORDER, TWO_HELPERS);
        assertEquals(1, findings.size(),
                "the second release of the global must be reported, got: "
                        + messagesOf(findings));
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r315_right".equals(f.function().name())),
                "the finding must sit on the second helper's release, got: "
                        + functionsOf(findings));
    }

    /**
     * The same two helpers, but the caller picks one of them: only one
     * of the two releases ever happens.
     *
     * <p>Old side: reported.</p>
     */
    @Test
    void twoReleasesInExclusiveCallersAreSilent() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, DRIVER_SEQUENTIAL, TWO_HELPERS);
        assertEquals(0, findings.size(),
                "only one arm ever runs, so this is not a double free, got: "
                        + messagesOf(findings));
    }

    /**
     * The quiet half of the cell above: only one helper releases.
     */
    @Test
    void oneHelperThatReleasesIsSilent() {
        List<Finding> findings =
                run(DoubleFreeChecker.class, DRIVER_IN_ORDER, ONE_HELPER);
        assertEquals(0, findings.size(),
                "one release must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The global is set to NULL between the two releases, so the
     * second one gives back NULL - and releasing NULL is a no-op.
     *
     * <p>Old side: reported.</p>
     */
    @Test
    void aGlobalSetToNullBetweenTheReleasesIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class, GLOBAL_NULLED);
        assertEquals(0, findings.size(),
                "releasing NULL is not a double free, got: " + messagesOf(findings));
    }

    /**
     * The quiet half of the cell above: the global is released once.
     */
    @Test
    void aGlobalReleasedOnceIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class, GLOBAL_ONCE);
        assertEquals(0, findings.size(),
                "one release must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The same shape with a local variable: the rule is about the
     * object the release gives back, not about file-scope objects.
     *
     * <p>Old side: reported.</p>
     */
    @Test
    void aLocalSetToNullBetweenTheReleasesIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class, LOCAL_NULLED);
        assertEquals(0, findings.size(),
                "releasing NULL is not a double free, got: " + messagesOf(findings));
    }

    /**
     * The quiet half of the cell above: the local is released once.
     */
    @Test
    void aLocalReleasedOnceIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class, LOCAL_ONCE);
        assertEquals(0, findings.size(),
                "one release must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The neighbour of the cell above: the global is released twice
     * and nothing sets it to NULL, and that IS a double free.
     *
     * <p>This is the half that says the silence above is a decision
     * and not a blindness: the same shape without the NULL reports.</p>
     */
    @Test
    void aGlobalReleasedTwiceIsSeen() {
        List<Finding> findings = run(DoubleFreeChecker.class, GLOBAL_TWICE);
        assertEquals(1, findings.size(),
                "the second release of the global must be reported, got: "
                        + messagesOf(findings));
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r315_twice".equals(f.function().name())),
                "the finding must sit on the second release, got: "
                        + functionsOf(findings));
    }

    /**
     * The same shape with a local variable.
     */
    @Test
    void aLocalReleasedTwiceIsSeen() {
        List<Finding> findings = run(DoubleFreeChecker.class, LOCAL_TWICE);
        assertEquals(1, findings.size(),
                "the second release of the local must be reported, got: "
                        + messagesOf(findings));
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
