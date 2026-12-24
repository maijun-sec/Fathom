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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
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
 * R316: the order of two releases whose functions have no common
 * caller.
 *
 * <p>R315 decided the order of two releases when one function calls
 * both.  The program does not have to be shaped that way: the two
 * release functions may be reached through two chains that meet
 * further up, and the place where they meet is what says which of the
 * two releases happens first.  Before R316 the order of such a pair
 * was undecided, and the finding landed on whichever of the two the
 * tie-break picked - the alphabetical order of their names, which is
 * not the order of the program.</p>
 *
 * <p>The same distance brings a second shape: the two chains may sit
 * in the two arms of a branch, and then only one of the two releases
 * ever happens.  Before R316 the engine reported that as a double
 * free, because the two chains were too far apart for the branch to
 * be seen.</p>
 *
 * <p>Every case below uses only APIs that exist at HEAD, so the old
 * engine can be asked the same question - and must answer it
 * differently.</p>
 */
class R316CrossLevelReleaseTest {

    // ─── the two chains ──────────────────────────────────────────────

    /**
     * The driver calls the two helpers one after the other.
     *
     * <p>The names of the two release functions are chosen so that the
     * alphabetical order and the order of the program disagree: the
     * release that happens first sorts last.</p>
     */
    private static final String DRIVER_SEQUENTIAL = """
            extern void free(void *pointer);
            extern void *r316_block;
            extern void r316_mid_left(void);
            extern void r316_mid_right(void);
            void r316_driver(void) {
                r316_mid_left();
                r316_mid_right();
            }
            """;

    /** The driver picks one of the two helpers: only one ever runs. */
    private static final String DRIVER_EXCLUSIVE = """
            extern void free(void *pointer);
            extern int r316_flag(void);
            extern void *r316_block;
            extern void r316_mid_left(void);
            extern void r316_mid_right(void);
            void r316_driver(void) {
                if (r316_flag()) {
                    r316_mid_left();
                } else {
                    r316_mid_right();
                }
            }
            """;

    /**
     * The left chain: the helper calls the release function that runs
     * first.
     */
    private static final String LEFT_CHAIN = """
            extern void free(void *pointer);
            extern void *r316_block;
            extern void r316_zzz_runs_first(void);
            void r316_mid_left(void) {
                r316_zzz_runs_first();
            }
            void r316_zzz_runs_first(void) {
                free(r316_block);
            }
            """;

    /** The right chain: the helper calls the release function that runs second. */
    private static final String RIGHT_CHAIN = """
            extern void free(void *pointer);
            extern void *r316_block;
            extern void r316_aaa_runs_second(void);
            void r316_mid_right(void) {
                r316_aaa_runs_second();
            }
            void r316_aaa_runs_second(void) {
                free(r316_block);
            }
            """;

    /** The quiet half: only the left chain releases anything. */
    private static final String LEFT_CHAIN_ONLY = """
            extern void free(void *pointer);
            extern void *r316_block;
            extern void r316_zzz_runs_first(void);
            void r316_mid_left(void) {
                r316_zzz_runs_first();
            }
            void r316_zzz_runs_first(void) {
                free(r316_block);
            }
            """;

    /** The quiet half: the right chain does not release anything. */
    private static final String RIGHT_CHAIN_QUIET = """
            extern void free(void *pointer);
            extern void *r316_block;
            extern void r316_aaa_runs_second(void);
            void r316_mid_right(void) {
                r316_aaa_runs_second();
            }
            void r316_aaa_runs_second(void) {
                r316_block = 0;
            }
            """;

    // ─── the runner ──────────────────────────────────────────────────

    private static List<Finding> run(Class<? extends Checker> checker, String... sources) {
        GlobalTACStore store = new InMemoryGlobalTACStore();
        for (int i = 0; i < sources.length; i++) {
            store.register(new TacBuilder().build(TacDemo.parse(sources[i])),
                    "r316_" + i + ".c");
        }
        FindingReporter reporter = new FindingReporter();
        CheckerRegistry reg = CheckerRegistry.builder().addClass(checker).build();
        new AnalysisEngine(store, reg, reporter).run();
        return reporter.findings();
    }

    // ─── the pins ────────────────────────────────────────────────────

    /**
     * The two release functions are reached through two chains that
     * meet in the driver, and the driver calls them one after the
     * other: the second chain's release is the second one.
     *
     * <p>Old side: the finding sat on {@code r316_zzz_runs_first} -
     * the release that happens FIRST, picked because its name sorts
     * last.</p>
     */
    @Test
    void theSecondChainCarriesTheFinding() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                DRIVER_SEQUENTIAL, LEFT_CHAIN, RIGHT_CHAIN);
        assertEquals(1, findings.size(),
                "the second release of the global must be reported, got: "
                        + messagesOf(findings));
        assertTrue(findings.stream().anyMatch(f -> f.function() != null
                        && "r316_aaa_runs_second".equals(f.function().name())),
                "the finding must sit on the release that happens second, got: "
                        + functionsOf(findings));
    }

    /**
     * The same two chains, but the driver puts them in the two arms of
     * a branch: only one of the two releases ever happens.
     *
     * <p>Old side: reported - a double free the program cannot
     * make.</p>
     */
    @Test
    void twoReleasesInExclusiveChainsAreSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                DRIVER_EXCLUSIVE, LEFT_CHAIN, RIGHT_CHAIN);
        assertEquals(0, findings.size(),
                "only one arm ever runs, so this is not a double free, got: "
                        + messagesOf(findings));
    }

    /**
     * The quiet half of the cell above: only the left chain releases.
     */
    @Test
    void oneChainThatReleasesIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                DRIVER_SEQUENTIAL, LEFT_CHAIN_ONLY, RIGHT_CHAIN_QUIET);
        assertEquals(0, findings.size(),
                "one release must not be reported, got: " + messagesOf(findings));
    }

    /**
     * The quiet half of the first cell: the right chain does not
     * release anything, so the left chain's release is the only one.
     */
    @Test
    void oneReleaseInTwoChainsIsSilent() {
        List<Finding> findings = run(DoubleFreeChecker.class,
                DRIVER_SEQUENTIAL, LEFT_CHAIN, RIGHT_CHAIN_QUIET);
        assertEquals(0, findings.size(),
                "one release must not be reported, got: " + messagesOf(findings));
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
