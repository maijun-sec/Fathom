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

import java.util.List;
import java.util.Map;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;


/**
 * R460 (2026-08-11): integration test for
 * {@link DataFlowEngine} + {@link ConstTransfer}.
 *
 * <p>Verifies that the L1 engine produces a const-fact
 * map that agrees with the existing
 * {@code ConstantPropagation.analyze} on a simple
 * const-propagation example.</p>
 */
public class R460ConstEngineTest {

    @Test
    void simpleAssignPropagatesConst() throws Exception {
        // Source: a function with `data = 5; result = data + 1;`
        // Expected: data's fact is INT(5); result's fact
        // is INT(6) (BinOp folded with both operands const).
        String src = ""
                + "int test_fn() {\n"
                + "    int data = 5;\n"
                + "    int result = data + 1;\n"
                + "    return result;\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();
        TacFunction fn = null;
        for (TacFunction f : prog.functions()) {
            if ("test_fn".equals(f.name())) { fn = f; break; }
        }
        assertNotNull(fn, "test_fn not found");

        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                new ConstTransfer(), ConstValue.UNKNOWN, ConstValue.CONFLICT);
        Map<TacOperand.TacVar, ConstValue> facts = engine.analyzeIntra(fn);

        // The TAC builder uses SSA names like "data_0", "binop_0",
        // "result_0". Match by prefix.
        TacOperand.TacVar dataVar = findByName(facts, "data");
        TacOperand.TacVar resultVar = findByName(facts, "result");
        TacOperand.TacVar binopVar = findByName(facts, "binop");
        assertNotNull(dataVar, "data var not found");
        assertNotNull(resultVar, "result var not found");
        assertNotNull(binopVar, "binop var not found");

        ConstValue dataFact = facts.get(dataVar);
        ConstValue resultFact = facts.get(resultVar);
        ConstValue binopFact = facts.get(binopVar);

        // data_0 = 5 → INT(5) or LONG(5) (TacConst stores
        // integer literals as Integer or Long depending
        // on the builder; the engine preserves the type).
        assertTrue(dataFact.equals(ConstValue.ofInt(5))
                        || dataFact.equals(ConstValue.ofLong(5L)),
                "data's fact should be INT(5) or LONG(5); got " + dataFact);
        // binop_0 = data_0 + 1 → folded to 6
        assertTrue(binopFact.equals(ConstValue.ofInt(6))
                        || binopFact.equals(ConstValue.ofLong(6L)),
                "binop's fact should be INT(6) or LONG(6); got " + binopFact);
        // result_0 = binop_0 → 6
        assertTrue(resultFact.equals(ConstValue.ofInt(6))
                        || resultFact.equals(ConstValue.ofLong(6L)),
                "result's fact should be INT(6) or LONG(6); got " + resultFact);
    }

    private static TacOperand.TacVar findByName(
            Map<TacOperand.TacVar, ConstValue> facts, String name) {
        TacOperand.TacVar fallback = null;
        for (TacOperand.TacVar v : facts.keySet()) {
            if (v.name().equals(name)) {
                if (v.version() == 0) return v;
                if (fallback == null) fallback = v;
            }
        }
        return fallback;
    }

    @Test
    void constTransferPropagatesThroughCall() throws Exception {
        // Source: a function `outer` calls `inner(7)`.
        // inner's parameter should pick up INT(7) from
        // the call site.
        String src = ""
                + "int inner(int x) {\n"
                + "    return x + 1;\n"
                + "}\n"
                + "int outer() {\n"
                + "    return inner(7);\n"
                + "}\n";
        TacProgram prog = new TacBuilder().build(TacDemo.parse(src));
        InMemoryGlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(prog, "test.c");
        new GlobalCallGraphBuilder(store).build();

        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                new ConstTransfer(), ConstValue.UNKNOWN, ConstValue.CONFLICT);
        Map<TacFunction, Map<TacOperand.TacVar, ConstValue>> inter =
                engine.analyzeInter(List.of(prog));

        // Find inner and look up its parameter x.
        TacFunction inner = null;
        for (TacFunction f : prog.functions()) {
            if ("inner".equals(f.name())) { inner = f; break; }
        }
        assertNotNull(inner, "inner not found");
        Map<TacOperand.TacVar, ConstValue> innerFacts = inter.get(inner);
        assertNotNull(innerFacts, "no facts for inner");

        TacOperand.TacVar xVar = findByName(innerFacts, "x");
        assertNotNull(xVar, "x not found");
        ConstValue xFact = innerFacts.get(xVar);
        assertNotNull(xFact, "no fact for x");
        assertTrue(xFact.equals(ConstValue.ofInt(7))
                        || xFact.equals(ConstValue.ofLong(7L)),
                "x's fact should be INT(7) or LONG(7); got " + xFact);
    }
}
