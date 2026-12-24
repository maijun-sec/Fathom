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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathCondition;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathConditionTaintTransfer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintValue;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;

/**
 * R459 phase 2 step 2c (2026-08-14): tests for
 * {@link TaintPathSensitiveChecker}. The
 * production twin of the path-sensitive taint
 * checker, layered on top of the
 * R460-23 cross-fn path-insensitive analysis.
 *
 * <p>Phase 2 step 2c ships the production wiring
 * (default-ON, DefaultCheckerRegistry + RuleRegistry
 * registration); the actual path-sensitive
 * findings emission is R459 phase 3.</p>
 */
public class TaintPathSensitiveCheckerTest {

    @Test
    void checkerIsRegistered() {
        TaintPathSensitiveChecker c =
                new TaintPathSensitiveChecker();
        assertNotNull(c);
        assertEquals("TaintPathSensitive", c.id());
    }

    @Test
    void defaultRegistryIncludesR459Taint() {
        // R459 phase 2 step 2c: shadow twin is
        // registered in
        // DefaultCheckerRegistry.all() alongside
        // the R460-23 production checker. Both
        // run in parallel during the
        // 0-FP validation phase.
        CheckerRegistry r = DefaultCheckerRegistry.all();
        boolean hasR459 = false;
        boolean hasR460 = false;
        for (var c : r.checkers()) {
            if (c instanceof TaintPathSensitiveChecker) {
                hasR459 = true;
            }
            if (c instanceof TaintProductionChecker) {
                hasR460 = true;
            }
        }
        assertTrue(hasR459,
                "DefaultCheckerRegistry.all() should include "
                        + "TaintPathSensitiveChecker (R459 phase 2 step 2c)");
        assertTrue(hasR460,
                "DefaultCheckerRegistry.all() should still include "
                        + "TaintProductionChecker for cross-fn baseline");
    }

    @Test
    void pathSensitiveFamiliesIncludes606And400() {
        // R459 phase 2 step 2c: the opt-in
        // families are CWE-606 (unchecked
        // input for loop condition) and
        // CWE-400 (uncontrolled resource
        // consumption).
        assertTrue(TaintPathSensitiveChecker
                .PATH_SENSITIVE_FAMILIES.contains("cwe-606"));
        assertTrue(TaintPathSensitiveChecker
                .PATH_SENSITIVE_FAMILIES.contains("cwe-400"));
    }

    @Test
    void taintPathFactReturnsTrueWhenAnyFactTainted() {
        // R459-3 (2026-08-14): the path-sensitive
        // sink-reachability check. A sink is
        // reachable on TAINTED data iff at least
        // one path-fact has TAINTED taint.
        io.github.maijunsec.fathom.dfa.analyze.dataflow
                .PathConditionTaintTransfer t =
                new io.github.maijunsec.fathom.dfa.analyze.dataflow
                        .PathConditionTaintTransfer();
        // Empty set → not reachable.
        assertEquals(false,
                t.isSinkReachableWithTaintedPathFact(
                        java.util.Set.of()));
        // All CLEAN path-facts → not reachable.
        java.util.Set<io.github.maijunsec.fathom.dfa.analyze.dataflow
                .PathConditionTaintTransfer.PathFact> clean =
                java.util.Set.of(
                        new io.github.maijunsec.fathom.dfa.analyze.dataflow
                                .PathConditionTaintTransfer.PathFact(
                                io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .TaintValue.CLEAN,
                                io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .PathCondition.Range.unbounded()),
                        new io.github.maijunsec.fathom.dfa.analyze.dataflow
                                .PathConditionTaintTransfer.PathFact(
                                io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .TaintValue.CLEAN,
                                new io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .PathCondition.Range(0, 5)));
        assertEquals(false,
                t.isSinkReachableWithTaintedPathFact(clean));
        // One TAINTED path-fact → reachable.
        java.util.Set<io.github.maijunsec.fathom.dfa.analyze.dataflow
                .PathConditionTaintTransfer.PathFact> tainted =
                java.util.Set.of(
                        new io.github.maijunsec.fathom.dfa.analyze.dataflow
                                .PathConditionTaintTransfer.PathFact(
                                io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .TaintValue.CLEAN,
                                io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .PathCondition.Range.unbounded()),
                        new io.github.maijunsec.fathom.dfa.analyze.dataflow
                                .PathConditionTaintTransfer.PathFact(
                                io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .TaintValue.tainted(null),
                                new io.github.maijunsec.fathom.dfa.analyze.dataflow
                                        .PathCondition.Range(0, 5)));
        assertTrue(t.isSinkReachableWithTaintedPathFact(tainted));
    }
}
