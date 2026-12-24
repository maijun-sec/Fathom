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
package io.github.maijunsec.fathom.dfa.context;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;
import io.github.maijunsec.fathom.dfa.analyze.pointer.PointsToEngine;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * R260: three engine-level defects that made advertised capabilities
 * inert. Each test names the defect it pins.
 */
public class R260EngineCapabilityTest {

    // ── 1. AccessPath: a root without fields must keep its root ──────

    @Test
    @DisplayName("R260-1: AccessPath.of(root) keeps the root instead of collapsing to EMPTY")
    void accessPathKeepsRootWithoutFields() {
        // Defect: of(root, emptyFields) returned the global EMPTY path,
        // so every root variable shared one key and field sensitivity
        // could not tell two objects apart.
        AccessPath p = AccessPath.of("p");
        AccessPath q = AccessPath.of("q");

        assertEquals("p", p.rootName(), "a root-only path must keep its root");
        assertEquals(0, p.depth());
        assertNotEquals(AccessPath.EMPTY, p,
                "a rooted path must not be the global empty path");
        assertNotEquals(p, q,
                "two different roots must be two different paths");
        // A field appended to a rooted path keeps the root.
        assertEquals("p.x", p.append("x", 4).toString());
        // EMPTY stays the "no root at all" sentinel.
        assertEquals("", AccessPath.EMPTY.rootName());
    }

    // ── 2. PointsToEngine: the key must carry the SSA version ────────

    @Test
    @DisplayName("R260-2: points-to keys distinguish two SSA definitions of one variable")
    void pointsToDistinguishesSsaVersions() {
        // Defect: the points-to table was keyed by the bare variable
        // name, so p_0 and p_1 shared one allocation set and a
        // reassigned pointer looked like it still pointed at the first
        // allocation.
        String src = """
                #include <stdlib.h>
                int test() {
                    char *p = (char *) malloc(10);
                    p = (char *) malloc(20);
                    return 0;
                }
                """;
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "/test/points_to_ssa.c");

        // collect the targets of the two allocation calls
        List<TacOperand.TacVar> allocTargets = new ArrayList<>();
        for (TacFunction fn : prog.functions()) {
            for (TacBasicBlock block : fn.blocks()) {
                for (TacInstruction ins : block.instructions()) {
                    if (ins instanceof TacInstruction.Call call
                            && call.target() instanceof TacOperand.TacVar dst) {
                        allocTargets.add(dst);
                    }
                }
            }
        }
        assertTrue(allocTargets.size() >= 2,
                "expected two allocation calls, got " + allocTargets.size());

        TacOperand.TacVar first = allocTargets.get(0);
        TacOperand.TacVar second = allocTargets.get(1);
        assertNotEquals(first.version(), second.version(),
                "the two definitions must be distinct SSA versions");

        PointsToEngine pts = new PointsToEngine(store);
        // R303: a variable's points-to set belongs to the function that
        // holds it, so the query names the scope it is read from.
        io.github.maijunsec.fathom.dfa.store.GlobalFunctionId fid =
                store.allFunctionIds().stream()
                        .filter(id -> "test".equals(id.symbol()))
                        .findFirst().orElseThrow();
        List<AbstractLoc> setFirst = new ArrayList<>(pts.pointsToSet(fid, first));
        List<AbstractLoc> setSecond = new ArrayList<>(pts.pointsToSet(fid, second));

        assertFalse(setFirst.isEmpty(),
                "the first definition must still point at its allocation");
        assertFalse(setSecond.isEmpty(),
                "the second definition must point at its own allocation");
        assertFalse(setFirst.containsAll(setSecond)
                        && setSecond.containsAll(setFirst),
                "two different definitions must not share one allocation set: "
                        + setFirst + " vs " + setSecond);
    }

    // ── 3. Context-sensitive summaries must not be empty ─────────────

    @Test
    @DisplayName("R260-3: a passthrough function's summary records return-from-param")
    void summaryBuilderRecordsReturnFromParam() {
        String src = """
                int *pass(int *p) {
                    return p;
                }
                """;
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = prog.functions().stream()
                .filter(f -> "pass".equals(f.name()))
                .findFirst()
                .orElse(null);
        assertNotNull(fn, "the function must be in the program");

        FunctionSummary summary = SummaryBuilder.build(fn);
        assertNotNull(summary);
        boolean found = false;
        for (FunctionSummary.Rule r : summary.rules()) {
            if ("return".equals(r.output)
                    && r.inputs.contains("param_0")
                    && "return-from-param".equals(r.origin)) {
                found = true;
            }
        }
        assertTrue(found,
                "expected a return-from-param rule for param 0, got " + summary);
    }

    @Test
    @DisplayName("R260-3c: a constant return produces no rule")
    void summaryOfConstantReturnHasNoRule() {
        String src = """
                int zero(void) {
                    return 0;
                }
                """;
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = prog.functions().stream()
                .filter(f -> "zero".equals(f.name()))
                .findFirst()
                .orElse(null);
        assertNotNull(fn);
        FunctionSummary summary = SummaryBuilder.build(fn);
        assertTrue(summary.rules().isEmpty(),
                "a constant return derives from no parameter and no call: "
                        + summary);
    }

    @Test
    @DisplayName("R260-3d: returning a call result produces a return-from-call rule")
    void summaryOfCallResultHasReturnFromCallRule() {
        String src = """
                int helper(int x) {
                    return x + 1;
                }
                int caller(int y) {
                    return helper(y);
                }
                """;
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        TacFunction fn = prog.functions().stream()
                .filter(f -> "caller".equals(f.name()))
                .findFirst()
                .orElse(null);
        assertNotNull(fn);
        FunctionSummary summary = SummaryBuilder.build(fn);
        boolean found = false;
        for (FunctionSummary.Rule r : summary.rules()) {
            if ("return".equals(r.output) && "return-from-call".equals(r.origin)) {
                found = true;
            }
        }
        assertTrue(found,
                "expected a return-from-call rule, got " + summary);
    }

    @Test
    @DisplayName("R260-3b: the context analyzer hands out non-empty summaries")
    void contextAnalyzerProducesNonEmptySummaries() {
        // Defect: every instance used to get an EMPTY summary, so the
        // summary queries always answered "no" and raising k changed
        // nothing but the instance count.
        String src = """
                int *pass(int *p) {
                    return p;
                }
                int *caller(int *q) {
                    return pass(q);
                }
                """;
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "/test/summary_non_empty.c");

        io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph base =
                new io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder(store).build();
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                base, AnalysisConfig.builder().k(1).build());
        ContextSensitiveAnalyzer analyzer = new ContextSensitiveAnalyzer(cscg);
        analyzer.run();

        boolean anyNonEmpty = false;
        for (ContextSensitiveCallGraph.Instance inst : cscg.allInstances()) {
            FunctionSummary s = analyzer.summaryFor(inst.function(), inst.context());
            assertNotNull(s, "every instance must have a summary");
            if (!s.rules().isEmpty()) {
                anyNonEmpty = true;
            }
        }
        assertTrue(anyNonEmpty,
                "the analyzer must produce at least one non-empty summary");
    }
}
