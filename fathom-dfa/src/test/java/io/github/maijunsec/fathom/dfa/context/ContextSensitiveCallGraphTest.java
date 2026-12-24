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

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

class ContextSensitiveCallGraphTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        return s;
    }

    private static GlobalCallGraph base(String src) {
        return new GlobalCallGraphBuilder(storeOf(src)).build();
    }

    @Test
    void contextInsensitiveOneInstancePerFunction() {
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int c() { return a(); }\n"  // c also calls a
              + "int main() { return b() + c(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.DEFAULT);
        assertEquals(4, cscg.instanceCount());
        // entry
        assertEquals(1, cscg.entryInstances().size());
        // verify every instance's context is EMPTY
        for (ContextSensitiveCallGraph.Instance inst : cscg.allInstances()) {
            assertEquals(ContextKey.EMPTY, inst.context(),
                    "at k=0 every context should be EMPTY, but " + inst.label()
                            + " is " + inst.context());
        }
    }

    @Test
    void oneCFAClonesCalleePerCaller() {
        // main -> b -> a; main -> c -> a
        // under 1-CFA a should have two instances: a@ctx[b] and a@ctx[c]
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int c() { return a(); }\n"
              + "int main() { return b() + c(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.builder().k(1).build());
        // functions: main, b, c, a. a has 2 instances, total 1+1+1+2 = 5
        assertEquals(5, cscg.instanceCount());
        // verify a has two instances
        GlobalFunctionId aId = new GlobalFunctionId("file:test.c", "a");
        List<ContextSensitiveCallGraph.Instance> aInsts =
                new ArrayList<>(cscg.instancesOf(aId));
        assertEquals(2, aInsts.size());
        // one is a@ctx[b], the other a@ctx[c]
        boolean hasB = false, hasC = false;
        for (ContextSensitiveCallGraph.Instance inst : aInsts) {
            GlobalFunctionId last = inst.context().lastCaller();
            assertNotNull(last, "a's context must have a caller");
            if (last.symbol().equals("b")) hasB = true;
            if (last.symbol().equals("c")) hasC = true;
        }
        assertTrue(hasB, "there should be an a instance whose context is b");
        assertTrue(hasC, "there should be an a instance whose context is c");
    }

    @Test
    void twoCFACapturesTwoLevelCallString() {
        // main -> b -> a; main -> c -> a
        // 2-CFA: a's instance contexts are [main,b] and [main,c]
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int c() { return a(); }\n"
              + "int main() { return b() + c(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.builder().k(2).build());
        GlobalFunctionId aId = new GlobalFunctionId("file:test.c", "a");
        List<ContextSensitiveCallGraph.Instance> aInsts =
                new ArrayList<>(cscg.instancesOf(aId));
        assertEquals(2, aInsts.size());
        for (ContextSensitiveCallGraph.Instance inst : aInsts) {
            assertEquals(2, inst.context().depth(),
                    "under 2-CFA, a's context depth should be 2: " + inst.context());
        }
    }

    @Test
    void entryInstanceIsOne() {
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int main() { return a(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.builder().k(1).build());
        assertEquals(1, cscg.entryInstances().size());
        assertEquals("main", cscg.entryInstances().get(0).function().symbol());
    }

    @Test
    void callEdgesPreserveContext() {
        // main -> a -> b
        // 1-CFA: main@a@ctx[main] -> b@ctx[a]
        GlobalCallGraph g = base(
                "int b() { return 0; }\n"
              + "int a() { return b(); }\n"
              + "int main() { return a(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.builder().k(1).build());
        GlobalFunctionId main = new GlobalFunctionId("file:test.c", "main");
        GlobalFunctionId a = new GlobalFunctionId("file:test.c", "a");
        ContextSensitiveCallGraph.Instance mainInst =
                new ContextSensitiveCallGraph.Instance(main, ContextKey.EMPTY);
        List<ContextSensitiveCallGraph.CallEdge> outs = cscg.outEdges(mainInst);
        assertEquals(1, outs.size());
        // main's outgoing edge goes to a@ctx[main] (because main is the caller)
        assertEquals("a", outs.get(0).callee().function().symbol());
        assertEquals(main, outs.get(0).callee().context().lastCaller());
    }

    @Test
    void diamondCallDoesNotShareContext() {
        // main -> b, main -> c, b -> a, c -> a
        // 1-CFA: a should have two distinct instances
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int c() { return a(); }\n"
              + "int main() { return b() + c(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.builder().k(1).build());
        GlobalFunctionId a = new GlobalFunctionId("file:test.c", "a");
        assertEquals(2, cscg.instancesOf(a).size());
    }
}
