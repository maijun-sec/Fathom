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
package io.github.maijunsec.fathom.dfa.analyze;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraph;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.GlobalTACStore;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * R171b: verify the per-instruction {@link DfaState} and per-function
 * {@link DfaFunctionState} internal collections are thread-safe under
 * the BB-level parallel dispatch added in R171b.
 *
 * <p>Pre-R171b the engine was strictly sequential, so plain
 * {@link java.util.LinkedHashMap} / {@link java.util.ArrayList} were
 * fine. Post-R171b, multiple checkers may concurrently call
 * {@link DfaState#annotate}, {@link DfaState#addSuspiciousPath}, or
 * {@link DfaFunctionState#stateFor} on the same state object. The first
 * R171b zlib run showed the un-synchronized collections lost 100+ updates
 * per second and threw CME from {@code initState}; these tests pin the
 * fix.</p>
 */
class R171bConcurrentDfaStateTest {

    private static TacFunction parseFn(String src) {
        GlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(src)), "test.c");
        GlobalCallGraph cg = new GlobalCallGraphBuilder(s).build();
        GlobalFunctionId id = s.allFunctionIds().iterator().next();
        return s.function(id).orElseThrow();
    }

    /** Build a DfaFunctionState mirroring what DfaStateTest does. */
    private static DfaFunctionState makeFs(TacFunction fn) {
        GlobalTACStore s = new InMemoryGlobalTACStore();
        s.register(new TacBuilder().build(TacDemo.parse(
                "int main() { return 0; }" + System.lineSeparator())), "test.c");
        return new DfaFunctionState(
                fn, s, new GlobalCallGraphBuilder(s).build(),
                new GlobalFunctionId("file:test.c", "main"),
                new CheckerContext(s, new GlobalCallGraphBuilder(s).build(),
                        new FindingReporter()));
    }

    /** A fact kind we can use across the thread-safety tests. Built once. */
    private static final FactKind TAINTSRC =
            FactKind.builder("R171b-TaintSrc").build();

    @Test
    void dfaState_annotate_isThreadSafe_noCME() throws Exception {
        TacFunction fn = parseFn("int main() { return 0; }" + System.lineSeparator());
        TacInstruction ins = fn.block("entry").instructions().get(0);
        DfaFunctionState fs = makeFs(fn);
        DfaState state = fs.stateFor(ins);

        int workers = 8;
        int iters = 500;
        AtomicInteger errors = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(workers);
        try {
            for (int w = 0; w < workers; w++) {
                final int wid = w;
                pool.submit(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < iters; i++) {
                            state.annotate(TAINTSRC, (long) (wid * 1_000_000 + i));
                        }
                    } catch (Throwable t) {
                        errors.incrementAndGet();
                        t.printStackTrace();
                    } finally {
                        done.countDown();
                    }
                });
            }
            start.countDown();
            assertTrue(done.await(30, TimeUnit.SECONDS), "workers did not finish");
        } finally {
            pool.shutdownNow();
        }
        assertEquals(0, errors.get(), "no exception expected in concurrent annotate()");
        // We added workers * iters annotations; the inner Set must hold them all.
        Set<DataflowFact> all = state.getAnnotations(TAINTSRC);
        assertEquals(workers * iters, all.size(),
                "every annotation must be retained \u2014 no lost updates");
    }

    @Test
    void dfaState_addSuspiciousPath_isThreadSafe_noCME() throws Exception {
        TacFunction fn = parseFn("int main() { return 0; }" + System.lineSeparator());
        TacInstruction ins = fn.block("entry").instructions().get(0);
        DfaFunctionState fs = makeFs(fn);
        DfaState state = fs.stateFor(ins);

        // Build one SuspiciousPath upfront and let all workers share the
        // same reference; we're testing thread-safety of the underlying
        // List, not the path contents.
        Checker noop = NoopChecker.INSTANCE;
        SuspiciousPath path = new SuspiciousPath(
                noop, TAINTSRC, TAINTSRC, "src",
                null, List.of(), null, SuspiciousPath.PathFlags.NONE, List.of());

        int workers = 8;
        int iters = 200;
        AtomicInteger errors = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(workers);
        try {
            for (int w = 0; w < workers; w++) {
                pool.submit(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < iters; i++) {
                            state.addSuspiciousPath(path);
                        }
                    } catch (Throwable t) {
                        errors.incrementAndGet();
                        t.printStackTrace();
                    } finally {
                        done.countDown();
                    }
                });
            }
            start.countDown();
            assertTrue(done.await(30, TimeUnit.SECONDS), "workers did not finish");
        } finally {
            pool.shutdownNow();
        }
        assertEquals(0, errors.get(),
                "no exception expected in concurrent addSuspiciousPath()");
        // The function-level list must also see all paths.
        assertEquals(workers * iters, fs.suspiciousPaths().size(),
                "every suspiciousPath must propagate to functionState");
        // And the per-instruction view must see all of them too.
        assertEquals(workers * iters, state.suspiciousPaths().size(),
                "every suspiciousPath must be visible on DfaState.suspiciousPaths()");
    }

    @Test
    void dfaFunctionState_stateFor_isThreadSafe_noCME() throws Exception {
        // Use a function with many instructions so distinct workers may
        // collide on the same key.
        TacFunction fn = parseFn(
                "int main() {\n"
              + "    int a = 1, b = 2, c = 3, d = 4, e = 5, f = 6, g = 7, h = 8;\n"
              + "    return a + b + c + d + e + f + g + h;\n"
              + "}\n");
        DfaFunctionState fs = makeFs(fn);
        // Materialize the DfaState for every instruction so the per-insn
        // maps all exist before we hammer the function-level stateFor().
        List<TacInstruction> insns = new java.util.ArrayList<>();
        for (var blk : fn.blocks()) {
            insns.addAll(blk.instructions());
        }
        for (TacInstruction ins : insns) {
            fs.stateFor(ins);
        }

        int workers = 8;
        int iters = 200;
        AtomicInteger errors = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(workers);
        try {
            for (int w = 0; w < workers; w++) {
                pool.submit(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < iters; i++) {
                            for (TacInstruction ins : insns) {
                                DfaState s = fs.stateFor(ins);
                                assertNotNull(s);
                            }
                        }
                    } catch (Throwable t) {
                        errors.incrementAndGet();
                        t.printStackTrace();
                    } finally {
                        done.countDown();
                    }
                });
            }
            start.countDown();
            assertTrue(done.await(30, TimeUnit.SECONDS), "workers did not finish");
        } finally {
            pool.shutdownNow();
        }
        assertEquals(0, errors.get(), "no exception expected in concurrent stateFor()");
        // Every instruction must have exactly one DfaState — no
        // computeIfAbsent races created duplicates.
        Set<DfaState> seen = new HashSet<>();
        for (TacInstruction ins : insns) {
            seen.add(fs.stateFor(ins));
        }
        assertEquals(insns.size(), seen.size(),
                "every instruction must yield exactly one DfaState (no race in computeIfAbsent)");
    }
}
