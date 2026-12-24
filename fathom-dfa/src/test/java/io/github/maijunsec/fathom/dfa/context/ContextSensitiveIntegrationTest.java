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

import io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter;
import org.junit.jupiter.api.Test;
import io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine;
import io.github.maijunsec.fathom.dfa.analyze.CheckerRegistry;
import io.github.maijunsec.fathom.dfa.checkers.DefaultCheckerRegistry;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R29 integration test: verify that AnalysisEngine + AnalysisConfig +
 * ContextSensitiveAnalyzer works in real checker scenarios and is visible
 * to checkers.
 */
class ContextSensitiveIntegrationTest {

    private static GlobalTACStore storeOf(String src) {
        InMemoryGlobalTACStore s = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        s.register(p, "test.c");
        return s;
    }

    @Test
    void engineWithContextInsensitiveConfigRuns() {
        GlobalTACStore store = storeOf(
                "int a() { return 0; }\n"
              + "int main() { return a(); }\n");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.DEFAULT);
        assertEquals(0, engine.analysisConfig().k());
        FindingReporter reporter = engine.run();
        // should not throw
        assertNotNull(reporter);
        // no context analyzer (k=0)
        assertNull(engine.contextAnalyzer());
    }

    @Test
    void engineWithK1BuildsContextAnalyzer() {
        GlobalTACStore store = storeOf(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int main() { return b(); }\n");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(1).build());
        engine.run();
        ContextSensitiveAnalyzer a = engine.contextAnalyzer();
        assertNotNull(a, "at k=1 the context analyzer should be created");
        assertEquals(1, a.graph().config().k());
        // at least main/b/a, three instances
        assertTrue(a.graph().instanceCount() >= 3);
    }

    @Test
    void engineWithK2BuildsContextAnalyzer() {
        GlobalTACStore store = storeOf(
                "int a() { return 0; }\n"
              + "int b() { return a(); }\n"
              + "int main() { return b(); }\n");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(2).build());
        engine.run();
        assertNotNull(engine.contextAnalyzer());
        assertEquals(2, engine.contextAnalyzer().graph().config().k());
    }

    @Test
    void checkerContextExposesConfigAndAnalyzer() {
        GlobalTACStore store = storeOf(
                "int a() { return 0; }\n"
              + "int main() { return a(); }\n");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(1).build());
        engine.run();
        // Checkers registered through the registry should be able to access
        // the context. Simple verification: after engine start, the context's
        // analysisConfig should be available.
        // (Actual checker-internal access is out of scope for this test.)
        assertEquals(1, engine.analysisConfig().k());
        assertNotNull(engine.contextAnalyzer());
    }

    @Test
    void contextInsensitiveConfigHasNoContextAnalyzer() {
        // default config k=0, context analyzer is not created
        GlobalTACStore store = storeOf("int main() { return 0; }");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg);
        engine.run();
        assertNull(engine.contextAnalyzer(),
                "at k=0 the context analyzer should not be created");
    }

    @Test
    void runMultipleTimesIsStable() {
        GlobalTACStore store = storeOf(
                "int a() { return 0; }\n"
              + "int main() { return a(); }\n");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisConfig cfg = AnalysisConfig.builder().k(1).build();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                cfg);
        // run twice, both should not throw
        FindingReporter r1 = engine.run();
        FindingReporter r2 = engine.run();
        assertNotNull(r1);
        assertNotNull(r2);
    }
}
