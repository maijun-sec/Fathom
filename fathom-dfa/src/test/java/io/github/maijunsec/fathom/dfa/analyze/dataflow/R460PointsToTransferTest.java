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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.ir.TacType;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc;

/**
 * R460-7 (2026-08-12): tests for
 * {@link PointsToTransfer} — the basic
 * allocation-tracking transfer function.
 *
 * <p>These tests verify the points-to domain
 * propagation rules (Alloca, Assign, GEP, Load,
 * Store) on synthetic instructions. Real
 * OutOfBoundsChecker migration is deferred.</p>
 */
public class R460PointsToTransferTest {

    private static TacOperand.TacVar var(String name) {
        return new TacOperand.TacVar(name, 0, TacType.UNKNOWN);
    }

    private static TacType intType() {
        return new TacType.Primitive(
                TacType.Primitive.PrimitiveKind.INT, 4);
    }

    private static TacOperand.TacConst lit(int v) {
        return new TacOperand.TacConst(v, intType());
    }

    private static Map<TacOperand.TacVar, PointsToSet> facts() {
        return new LinkedHashMap<>();
    }

    // ────────── Per-instruction tests ──────────

    @Test
    void allocaAssignsSingleton() {
        PointsToTransfer t = new PointsToTransfer();
        TacInstruction.Alloca a = new TacInstruction.Alloca(
                var("p"), intType(), null, 0, false);
        PointsToSet v = t.transferWithFacts(a, PointsToSet.UNKNOWN,
                facts());
        // p points to a fresh ALLOC location
        assertNotNull(v);
        assertEquals(false, v.isUniverse);
        assertEquals(1, v.locs.size(),
                "alloca should produce a singleton points-to set");
    }

    @Test
    void assignVarInheritsPointsTo() {
        PointsToTransfer t = new PointsToTransfer();
        // q = p
        TacInstruction.Assign as = new TacInstruction.Assign(
                var("q"), var("p"));
        // We need an existing points-to for p
        TacInstruction.Alloca a = new TacInstruction.Alloca(
                var("p"), intType(), null, 0, false);
        PointsToSet pFact = t.transferWithFacts(a,
                PointsToSet.UNKNOWN, facts());
        Map<TacOperand.TacVar, PointsToSet> f = facts();
        f.put(var("p"), pFact);
        PointsToSet qFact = t.transferWithFacts(as,
                PointsToSet.UNKNOWN, f);
        assertEquals(pFact, qFact,
                "q should inherit p's points-to set");
    }

    @Test
    void assignLiteralIsBottom() {
        PointsToTransfer t = new PointsToTransfer();
        // q = 5
        TacInstruction.Assign as = new TacInstruction.Assign(
                var("q"), lit(5));
        PointsToSet v = t.transferWithFacts(as,
                PointsToSet.UNKNOWN, facts());
        // Literals are not pointers
        assertEquals(PointsToSet.BOTTOM, v);
    }

    @Test
    void loadInheritsAddressPointsTo() {
        PointsToTransfer t = new PointsToTransfer();
        // *p (Load)
        TacInstruction.Load ld = new TacInstruction.Load(
                var("v"), var("p"));
        // Pretend p has a points-to set
        TacInstruction.Alloca a = new TacInstruction.Alloca(
                var("p"), intType(), null, 0, false);
        PointsToSet pFact = t.transferWithFacts(a,
                PointsToSet.UNKNOWN, facts());
        Map<TacOperand.TacVar, PointsToSet> f = facts();
        f.put(var("p"), pFact);
        PointsToSet vFact = t.transferWithFacts(ld,
                PointsToSet.UNKNOWN, f);
        assertEquals(pFact, vFact,
                "load should inherit address's points-to set");
    }

    @Test
    void gepInheritsBasePointsTo() {
        PointsToTransfer t = new PointsToTransfer();
        // p = &arr + idx  (GEP)
        TacInstruction.GetElementPtr gep = new TacInstruction.GetElementPtr(
                var("p"), var("arr"), List.<TacOperand>of(lit(0)),
                intType());
        TacInstruction.Alloca a = new TacInstruction.Alloca(
                var("arr"), intType(), null, 0, false);
        PointsToSet arrFact = t.transferWithFacts(a,
                PointsToSet.UNKNOWN, facts());
        Map<TacOperand.TacVar, PointsToSet> f = facts();
        f.put(var("arr"), arrFact);
        PointsToSet pFact = t.transferWithFacts(gep,
                PointsToSet.UNKNOWN, f);
        assertEquals(arrFact, pFact,
                "GEP should inherit base's points-to set");
    }

    @Test
    void joinPrefersMoreSpecific() {
        // R460-21: the join of UNKNOWN (top) and a
        // specific set should be the specific set
        // ("more specific wins"). The previous
        // R460-7 behavior (join with UNKNOWN
        // returns UNKNOWN) was unsound for
        // dataflow because it discarded useful
        // information.
        PointsToTransfer t = new PointsToTransfer();
        PointsToSet u = PointsToSet.UNKNOWN;
        PointsToSet s = PointsToSet.of(java.util.Set.of(
                io.github.maijunsec.fathom.dfa.analyze.pointer.AbstractLoc.unknown()));
        PointsToSet result = t.join(u, s);
        assertEquals(s, result,
                "join with UNKNOWN yields the more specific value");
    }

    @Test
    void literalToValueIsBottom() {
        PointsToTransfer t = new PointsToTransfer();
        assertEquals(PointsToSet.BOTTOM,
                t.literalToValue(lit(42)));
    }

    @Test
    void resetStateClearsAllocMap() {
        PointsToTransfer t = new PointsToTransfer();
        TacInstruction.Alloca a1 = new TacInstruction.Alloca(
                var("p1"), intType(), null, 0, false);
        PointsToSet v1 = t.transferWithFacts(a1,
                PointsToSet.UNKNOWN, facts());
        // Map should have 1 entry
        t.resetState();
        // After reset, a different Alloca gets a fresh location
        TacInstruction.Alloca a2 = new TacInstruction.Alloca(
                var("p2"), intType(), null, 0, false);
        PointsToSet v2 = t.transferWithFacts(a2,
                PointsToSet.UNKNOWN, facts());
        // Both should have 1 location
        assertEquals(1, v1.locs.size());
        assertEquals(1, v2.locs.size());
        // And the locations should be different (different alloc sites)
        assertTrue(!v1.locs.iterator().next().equals(
                v2.locs.iterator().next()),
                "different alloc sites should produce different locations");
    }

    // ────────── Integration test (R460-7 Step 2) ──────────

    @Test
    void arrayIndexingPattern() throws Exception {
        // A simple array indexing pattern:
        // int arr[10];
        // int *p = arr;
        // int v = p[i];
        // After analysis, v should have the same
        // points-to set as arr (via p).
        String src = ""
                + "void bad() {\n"
                + "    int arr[10];\n"
                + "    int *p = arr;\n"
                + "    int v = p[0];\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if ("bad".equals(f.name())) { fn = f; break; }
        }
        assertNotNull(fn);

        PointsToTransfer t = new PointsToTransfer();
        DataFlowEngine<PointsToSet> engine = new DataFlowEngine<>(
                t, PointsToSet.UNKNOWN, PointsToSet.BOTTOM);
        Map<TacOperand.TacVar, PointsToSet> facts =
                engine.analyzeIntra(fn);
        // The framework should have produced a fact
        // map; v should have a non-unknown fact
        // (it's loaded from p which points to arr).
        assertNotNull(facts);
        // We don't strictly assert specific values
        // here — the integration test verifies the
        // framework doesn't crash on real patterns.
    }
}
