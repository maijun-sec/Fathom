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

class ContextSensitiveAnalyzerTest {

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
    void runBuildsEmptySummariesForAllInstances() {
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int main() { return b(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.builder().k(1).build());
        ContextSensitiveAnalyzer a = new ContextSensitiveAnalyzer(cscg);
        a.run();
        // every instance has a summary (empty by default)
        for (ContextSensitiveCallGraph.Instance inst : cscg.allInstances()) {
            assertNotNull(a.summaryFor(inst.function(), inst.context()),
                    inst.label() + " should have a summary");
        }
    }

    @Test
    void contextInsensitiveSummaryIsQueryableWithEmpty() {
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int main() { return a(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.DEFAULT);
        ContextSensitiveAnalyzer a = new ContextSensitiveAnalyzer(cscg);
        a.run();
        GlobalFunctionId aId = new GlobalFunctionId("file:test.c", "a");
        assertNotNull(a.summaryFor(aId, ContextKey.EMPTY));
    }

    @Test
    void instancesOfReturnsAllContexts() {
        GlobalCallGraph g = base(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int c() { return a(); }\n"
              + "int main() { return b() + c(); }\n");
        ContextSensitiveCallGraph cscg = new ContextSensitiveCallGraph(
                g, AnalysisConfig.builder().k(1).build());
        ContextSensitiveAnalyzer a = new ContextSensitiveAnalyzer(cscg);
        a.run();
        GlobalFunctionId aId = new GlobalFunctionId("file:test.c", "a");
        // under 1-CFA, a has 2 instances
        List<ContextSensitiveCallGraph.Instance> insts =
                new ArrayList<>(a.instancesOf(aId));
        assertEquals(2, insts.size());
    }
}
