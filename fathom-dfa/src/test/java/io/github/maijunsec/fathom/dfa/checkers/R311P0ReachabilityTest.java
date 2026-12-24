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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.rule.RuleDef;
import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

/**
 * R311: the P0 capabilities are reachable from a scan.
 *
 * <p>The vendor-gap's definition of "done" for the P0 items is a measurement
 * with an <b>old-side comparison</b>: the new side has to report what it
 * should, and the old side has to fail on the same use. This file is the
 * part of that comparison that can be written as a test, and it is
 * deliberately written against <b>APIs that exist at HEAD</b> - it names no
 * new class - so that the same file compiles and runs on the old side. On
 * HEAD it fails; on the new side it passes. A test that referenced the new
 * checker class would not compile on the old side, and a test that cannot
 * compile cannot fail, which would leave the comparison unproven.</p>
 *
 * <ul>
 *   <li><b>CWE-674</b>: the checker has existed since R156 and the Juliet
 *       driver exercised it, but it had no rule - and a checker with no rule
 *       is never instantiated by the scan entry point. The rule is what
 *       makes the capability reachable. The shape cases pin the
 *       "hard cap" recognition the vendor-gap asks for: a base case alone
 *       is not enough, a cap on the depth is what bounds the recursion.</li>
 *   <li><b>CWE-242</b>: a dangerous-function finding used to report no rule
 *       id at all, so the engine's kind backstop named it
 *       {@code "fathom:PATH"} - "some path was suspicious". The finding has
 *       to name the weakness it is, so that CWE-242 and CWE-676 can be
 *       counted apart instead of merged.</li>
 *   <li><b>CWE-833</b>: the lock-order check has to be reachable from the
 *       default registry, and it has to fire on the AB-BA shape.</li>
 * </ul>
 */
public class R311P0ReachabilityTest {

    /** Run the given registry over one source and return the findings. */
    private static List<Finding> run(CheckerRegistry registry, String src)
            throws Exception {
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        FindingReporter reporter = new FindingReporter();
        new AnalysisEngine(store, registry, reporter).run();
        return reporter.findings();
    }

    /** The findings that carry the given rule id. */
    private static List<Finding> withRuleId(List<Finding> findings, String ruleId) {
        return findings.stream()
                .filter(f -> ruleId.equals(f.ruleId()))
                .toList();
    }

    // ── CWE-674: the rule exists, and the capability is reachable ─────────

    @Test
    void unboundedRecursionHasARule() {
        RuleRegistry rules = RuleRegistry.withBuiltinDefaults();
        RuleDef def = rules.rules().stream()
                .filter(d -> "UNBOUNDED_RECURSION".equals(d.id().name()))
                .findFirst()
                .orElse(null);
        assertNotNull(def,
                "the uncontrolled-recursion checker needs a rule, or the scan "
                + "entry point never instantiates it; the rules are "
                + rules.rules().stream().map(d -> d.id().name()).sorted().toList());
        assertEquals("io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker",
                def.javaClass());
        assertTrue(def.cwe().contains("cwe-674"),
                "the rule is about CWE-674; got " + def.cwe());
    }

    @Test
    void unboundedRecursionWithoutACapIsReported() throws Exception {
        // The Juliet shape: the base case stops the recursion at zero, so
        // the depth is whatever the caller passed in.
        String src = """
                #include <stdio.h>

                static void helperBad(unsigned level)
                {
                    if (level == 0)
                    {
                        return;
                    }
                    helperBad(level - 1);
                }

                void bad_entry(void)
                {
                    helperBad(4294967295u);
                }
                """;
        List<Finding> findings = withRuleId(run(
                DefaultCheckerRegistry.of(
                        io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker.class),
                src), "fathom:CWE-674");
        assertEquals(1, findings.size(),
                "a self-recursive function with no cap on the depth is "
                + "uncontrolled recursion; got " + findings);
    }

    @Test
    void unboundedRecursionWithAHardCapIsSilent() throws Exception {
        // The control group: the same shape with a cap on the depth. The
        // cap is what bounds the recursion, so the function is safe no
        // matter how large the entry value is.
        String src = """
                #include <stdio.h>

                #define MAX_RECURSION 10

                static void helperGood(unsigned level)
                {
                    if (level > MAX_RECURSION)
                    {
                        return;
                    }
                    if (level == 0)
                    {
                        return;
                    }
                    helperGood(level - 1);
                }

                void good_entry(void)
                {
                    helperGood(4294967295u);
                }
                """;
        List<Finding> findings = withRuleId(run(
                DefaultCheckerRegistry.of(
                        io.github.maijunsec.fathom.dfa.checkers.quality.UnboundedRecursionChecker.class),
                src), "fathom:CWE-674");
        assertEquals(0, findings.size(),
                "a capped recursion is bounded; got " + findings);
    }

    // ── CWE-242: the finding names the weakness it is ────────────────────

    @Test
    void dangerousFunctionFindingNamesItsWeakness() throws Exception {
        String src = """
                #include <stdio.h>

                void read_line(void)
                {
                    char dest[10];
                    char *result;
                    result = gets(dest);
                    if (result == NULL)
                    {
                        return;
                    }
                    dest[9] = '\\0';
                    printf("%s", dest);
                }
                """;
        List<Finding> findings = run(
                DefaultCheckerRegistry.of(
                        io.github.maijunsec.fathom.dfa.checkers.platform.DangerousFunctionChecker.class),
                src);
        List<Finding> named = withRuleId(findings, "fathom:CWE-242");
        assertEquals(1, named.size(),
                "the inherently dangerous function has to name CWE-242, so "
                + "that CWE-242 and CWE-676 can be counted apart; got "
                + findings);
        assertFalse(withRuleId(findings, "fathom:PATH").stream().findAny().isPresent(),
                "no finding may fall back to the kind backstop's 'fathom:PATH'");
    }

    // ── CWE-833: the lock-order check is reachable and fires ─────────────

    @Test
    void lockOrderIsReachableFromTheDefaultRegistry() throws Exception {
        String src = """
                #include <pthread.h>

                pthread_mutex_t g_cache_lock;
                pthread_mutex_t g_index_lock;

                static void store_entry(int key)
                {
                    (void)key;
                }

                static void cache_insert(int key)
                {
                    pthread_mutex_lock(&g_cache_lock);
                    pthread_mutex_lock(&g_index_lock);
                    store_entry(key);
                    pthread_mutex_unlock(&g_index_lock);
                    pthread_mutex_unlock(&g_cache_lock);
                }

                static void index_insert(int key)
                {
                    pthread_mutex_lock(&g_index_lock);
                    pthread_mutex_lock(&g_cache_lock);
                    store_entry(key);
                    pthread_mutex_unlock(&g_cache_lock);
                    pthread_mutex_unlock(&g_index_lock);
                }
                """;
        List<Finding> findings = withRuleId(
                run(DefaultCheckerRegistry.all(), src), "LOCK_ORDER");
        assertEquals(1, findings.size(),
                "two functions that take the same two locks in opposite "
                + "orders are a potential AB-BA deadlock; got " + findings);
    }
}
