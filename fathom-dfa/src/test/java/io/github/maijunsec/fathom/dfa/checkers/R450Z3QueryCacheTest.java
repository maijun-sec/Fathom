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

import java.io.IOException;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker;
import io.github.maijunsec.fathom.dfa.checkers.juliet.AbstractJulietTestRunner;
import io.github.maijunsec.fathom.dfa.checkers.juliet.JulietSupport;

/**
 * R450 (2026-08-10) — Z3 query result cache by structural
 * signature.
 *
 * <p>Sanity test that runs the CWE-191 corpus once and
 * asserts the R450 cache is populated afterwards. The
 * cache is a pure perf refactor — same formula, same
 * result — so the existing CWE-191 metric tests in
 * {@link JulietTestRunnerCwe191} continue to gate the
 * correctness. This test only verifies the cache is
 * being filled.</p>
 *
 * <p>The actual A/B comparison (cache on vs cache off) is
 * done manually via {@code -Dr450.cache=false} on the
 * command line; the JUnit harness always runs with the
 * cache enabled so the test pool is warmed for subsequent
 * runs in the same JVM.</p>
 */
public class R450Z3QueryCacheTest extends AbstractJulietTestRunner {

    @Override
    protected String cweSlug() { return "CWE191_Integer_Underflow"; }

    @Override
    protected java.util.regex.Pattern funcNameRegex() {
        return java.util.regex.Pattern.compile(
                "(CWE191_Integer_Underflow__[A-Za-z0-9_]+?)_(bad|good\\w*)\\(");
    }

    @Override
    protected CheckerRegistry registry() {
        return DefaultCheckerRegistry.integerOverflowOnly();
    }

    @Override
    protected List<String> includePaths() {
        return JulietSupport.julietIncludePaths();
    }

    /**
     * Override the inherited @Test to add a cache-size
     * assertion. The inherited test runs the CWE-191
     * corpus and prints per-family TP/FP counts; we
     * additionally verify that the R450 cache is
     * populated (i.e. the cache key computation and the
     * putIfAbsent at the end of doUnderflowQuery are
     * both reachable from the engine path).
     */
    @Override
    @org.junit.jupiter.api.Test
    public void runJulietCwe() throws IOException {
        // Clear the cache so the assertion at the end
        // measures the CWE-191 corpus's own contributions
        // (independent of any earlier test that may have
        // populated the cache with overlapping keys).
        IntegerOverflowChecker.r450ClearCache();
        super.runJulietCwe();
        int size = IntegerOverflowChecker.r450CacheSize();
        // Juliet CWE-191 has thousands of distinct
        // underflow BinaryOp signatures (different
        // sources, ops, def chain values). After a full
        // CWE-191 run the cache should hold at least a
        // few hundred entries. A lower bound of 200 is
        // conservative — empirically we've seen 4000+
        // for CWE-191.
        if (size < 200) {
            throw new AssertionError("R450 cache under-populated after CWE-191 run: "
                    + size + " entries (expected >= 200). The cache key may be "
                    + "too fine-grained or the putIfAbsent may not be reachable.");
        }
        System.out.println("[R450] Cache size after CWE-191 run: " + size);
    }
}
