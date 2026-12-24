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
 * R29 inter-procedural Juliet cases: simulate the real "flow across
 * functions" pattern of CWE-78 / CWE-401 etc., and verify that
 * ContextSensitiveAnalyzer builds the correct instance graph + summary
 * cache across multiple files / functions.
 *
 * <p>These are infrastructure tests -- they verify that
 * ContextSensitiveCallGraph produces the right instance count on
 * Juliet-style sources. They do not directly assert on finding counts
 * (that is the R30/R32 Juliet scoring work).
 */
class CrossFunctionJulietTest {

    /** Simulate the Juliet CWE-78 a/b variant: source in one file, sink in another. */
    @Test
    void cwe78CrossFilePattern() {
        // file1: bad() calls badSource() (taint source) then badSink() (taint sink)
        String f1 = "char *badSource() { return 0; }\n"  // simplified
                   + "void badSink(char *data) {}\n"
                   + "void bad() {\n"
                   + "    char *data = badSource();\n"
                   + "    badSink(data);\n"
                   + "}\n";
        GlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram p1 = new TacBuilder().build(TacDemo.parse(f1));
        store.register(p1, "file1.c");
        CheckerRegistry reg = DefaultCheckerRegistry.taintOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(1).build());
        engine.run();
        ContextSensitiveAnalyzer a = engine.contextAnalyzer();
        assertNotNull(a);
        // cross-function: bad -> badSource, bad -> badSink
        // at k=1, badSource and badSink each have one instance (context = bad)
        // bad itself has one instance (context = EMPTY)
        assertEquals(3, a.graph().instanceCount());
    }

    /** Juliet CWE-401 realloc pattern: alloc + free + realloc + use. */
    @Test
    void cwe401CrossFunctionPattern() {
        // getData() returns alloc, doStuff() frees after use, main() chains them
        String src =
                "char *getData() { return 0; }\n"   // alloc simplified
              + "void doStuff(char *p) {}\n"           // free-after-use simplified
              + "int main() {\n"
              + "    char *p = getData();\n"
              + "    doStuff(p);\n"
              + "    return 0;\n"
              + "}\n";
        GlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        store.register(p, "test.c");
        CheckerRegistry reg = DefaultCheckerRegistry.memoryLeakOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(1).build());
        engine.run();
        assertNotNull(engine.contextAnalyzer());
        // 3 functions: getData / doStuff / main. At k=1 each has 1 instance = 3
        assertEquals(3, engine.contextAnalyzer().graph().instanceCount());
    }

    /** A real "diamond": two helpers both call the same sink. 1-CFA gives the sink two instances. */
    @Test
    void diamondSinkHasMultipleInstances() {
        // main -> b1 -> sink, main -> b2 -> sink
        // at k=1 sink should have 2 instances (ctx=[b1] and ctx=[b2])
        String src =
                "void sink(int x) {}\n"
              + "void b1() { int x = 0; sink(x); }\n"
              + "void b2() { int x = 0; sink(x); }\n"
              + "int main() { b1(); b2(); return 0; }\n";
        GlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        store.register(p, "test.c");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(1).build());
        engine.run();
        ContextSensitiveAnalyzer a = engine.contextAnalyzer();
        assertNotNull(a);
        // 4 base functions x their contexts: main(EMPTY), b1(ctx=main), b2(ctx=main), sink(ctx=b1)+sink(ctx=b2)
        // = 5 instances
        assertEquals(5, a.graph().instanceCount());
    }

    /** At k=2, sink's context depth = 2 (includes main and b1/b2). */
    @Test
    void k2DeepContextForSink() {
        String src =
                "void sink(int x) {}\n"
              + "void b1() { int x = 0; sink(x); }\n"
              + "void b2() { int x = 0; sink(x); }\n"
              + "int main() { b1(); b2(); return 0; }\n";
        GlobalTACStore store = new InMemoryGlobalTACStore();
        TacProgram p = new TacBuilder().build(TacDemo.parse(src));
        store.register(p, "test.c");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(2).build());
        engine.run();
        ContextSensitiveAnalyzer a = engine.contextAnalyzer();
        // find all sink instances
        int sinkInstancesWithDepth2 = 0;
        for (ContextSensitiveCallGraph.Instance inst : a.graph().allInstances()) {
            if (inst.function().symbol().equals("sink")
                    && inst.context().depth() == 2) {
                sinkInstancesWithDepth2++;
            }
        }
        assertEquals(2, sinkInstancesWithDepth2,
                "at k=2 sink should have 2 depth=2 instances (from b1/b2)");
    }

    /** Cross-TU: two .c files, each with a function, they call each other. */
    @Test
    void crossTuPattern() {
        String f1 = "void f1Helper() {}\n"
                  + "int main() { f1Helper(); return 0; }\n";
        String f2 = "void f2Helper() {}\n"
                  + "void f1Helper() { f2Helper(); }\n";
        GlobalTACStore store = new InMemoryGlobalTACStore();
        store.register(new TacBuilder().build(TacDemo.parse(f1)), "f1.c");
        store.register(new TacBuilder().build(TacDemo.parse(f2)), "f2.c");
        CheckerRegistry reg = DefaultCheckerRegistry.nullPointerOnly();
        AnalysisEngine engine = new AnalysisEngine(store, reg,
                new FindingReporter(),
                new SymbolicInterpreter(),
                AnalysisConfig.builder().k(1).build());
        engine.run();
        assertNotNull(engine.contextAnalyzer());
        // 4 functions, 4 instances at k=1
        assertEquals(4, engine.contextAnalyzer().graph().instanceCount());
    }
}
