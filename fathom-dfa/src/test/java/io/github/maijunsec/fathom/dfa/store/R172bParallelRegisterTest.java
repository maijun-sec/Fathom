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
package io.github.maijunsec.fathom.dfa.store;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import io.github.maijunsec.fathom.tac.TacDemo;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;

/**
 * R172b: parallel {@link InMemoryGlobalTACStore#register} must not
 * throw {@link java.util.ConcurrentModificationException}. Pre-R172b
 * the three internal collections ({@code byFunctionId}, {@code tus},
 * {@code callGraph}) were {@link java.util.LinkedHashMap} /
 * {@link java.util.ArrayList} — concurrent {@code put}/{@code add}
 * would trip CME in either the iterator or the map resize path.
 *
 * <p>The Fathom-scan TAC build pool calls
 * {@link InMemoryGlobalTACStore#register} from N worker threads
 * (configurable via {@code --parallel N} / {@code --dfa-parallel N}).
 * Without the R172b fix, two concurrent {@code register} calls on
 * the same store (with overlapping TUs) would surface as
 * {@code tac-stage errors: 2 (first: java.util.ConcurrentModificationException)}
 * and silently lose 2-3 TUs (and 15-20 derived findings).</p>
 */
class R172bParallelRegisterTest {

    private static TacProgram parse(String src) {
        return new TacBuilder().build(TacDemo.parse(src));
    }

    /**
     * 8 workers register 50 different TUs concurrently. Pre-R172b this
     * would trip CME inside the {@code LinkedHashMap} resize. Post-R172b
     * all 50 TUs land in the store and the call graph is consistent.
     */
    @Test
    void register_concurrentFromEightThreads_doesNotThrowCME() throws Exception {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            int n = 50;
            int workers = 8;
            ExecutorService pool = Executors.newFixedThreadPool(workers, r -> {
                Thread t = new Thread(r, "r172b-tac-" + System.nanoTime());
                t.setDaemon(true);
                return t;
            });
            CountDownLatch start = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(n);
            AtomicInteger errors = new AtomicInteger();
            try {
                for (int i = 0; i < n; i++) {
                    final int idx = i;
                    pool.submit(() -> {
                        try {
                            start.await();
                            String src = "int f_" + idx + "(int x) { return x + " + idx + "; }" + System.lineSeparator();
                            s.register(parse(src), "file_" + idx + ".c");
                        } catch (Throwable t) {
                            errors.incrementAndGet();
                            t.printStackTrace();
                        } finally {
                            done.countDown();
                        }
                    });
                }
                start.countDown();   // release all workers simultaneously
                assertTrue(done.await(30, TimeUnit.SECONDS),
                        "all " + n + " register() calls must complete within 30s");
            } finally {
                pool.shutdownNow();
            }

            assertEquals(0, errors.get(),
                    "no worker should throw — pre-R172b this was CME");
            // Every TU is unique (different function bodies, different files),
            // so all 50 should land in the store.
            assertEquals(n, s.allFunctionIds().size());
            assertEquals(n, s.allTUs().size());
        }
    }

    /**
     * Same content hash registered from 8 different files concurrently.
     * Pre-R172b this races on the {@code LinkedHashMap} that backs
     * {@code contentHashToId} AND the byFunctionId map. Post-R172b the
     * {@code computeIfAbsent} on the {@link java.util.concurrent.ConcurrentHashMap}
     * canonicalises the id atomically and the byFunctionId write happens
     * on the same map (no race).
     */
    @Test
    void register_concurrentDeduplication_doesNotThrowCME() throws Exception {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            int n = 30;
            int workers = 8;
            String sameBody = "int dup() { return 42; }" + System.lineSeparator();
            ExecutorService pool = Executors.newFixedThreadPool(workers, r -> {
                Thread t = new Thread(r, "r172b-dedup");
                t.setDaemon(true);
                return t;
            });
            CountDownLatch start = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(n);
            AtomicInteger errors = new AtomicInteger();
            try {
                for (int i = 0; i < n; i++) {
                    final int idx = i;
                    pool.submit(() -> {
                        try {
                            start.await();
                            s.register(parse(sameBody), "file_" + idx + ".c");
                        } catch (Throwable t) {
                            errors.incrementAndGet();
                            t.printStackTrace();
                        } finally {
                            done.countDown();
                        }
                    });
                }
                start.countDown();
                assertTrue(done.await(30, TimeUnit.SECONDS));
            } finally {
                pool.shutdownNow();
            }

            assertEquals(0, errors.get());
            // All n TUs share the same body, so only 1 distinct function id
            // should land in the store. (Dedup is hash-based, see
            // contentHashToId.)
            assertEquals(1, s.allFunctionIds().size());
            assertEquals(n, s.allTUs().size(),
                    "all n TUs are registered even if they dedup to one function id");
        }
    }

    /**
     * Mixed concurrent register() + allFunctionIds() reader. The
     * reader iterates the keySet, which is a live view of the
     * {@code byFunctionId} map. Pre-R172b the iterator on a
     * {@code LinkedHashMap} would throw CME if the underlying map
     * was resized during iteration. Post-R172b the
     * {@link java.util.concurrent.ConcurrentHashMap} iterator is
     * weakly consistent — never throws, may or may not see the
     * most recent additions.
     */
    @Test
    void register_concurrentWithReader_doesNotThrowCME() throws Exception {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            int writers = 8;
            int totalWrites = 200;
            int readerIters = 50;
            ExecutorService pool = Executors.newFixedThreadPool(writers + 1, r -> {
                Thread t = new Thread(r, "r172b-mixed");
                t.setDaemon(true);
                return t;
            });
            CountDownLatch start = new CountDownLatch(1);
            // R619: the latch has to count *every* submitted task, not
            // the number of workers. This method submits totalWrites
            // (200) writer tasks plus one reader task, but the latch
            // was sized writers + 1 (9). done.await() therefore
            // returned after only 9 tasks, the finally block called
            // pool.shutdownNow() and interrupted the ~192 tasks that
            // were still queued - those workers then died with
            // InterruptedException, which the catch-all turned into
            // errors == 1.
            //
            // That is why this method failed 2 of 5 exclusive runs
            // while the other three (whose latch counts match their
            // loop) never did. It also means the test was not
            // exercising what it claims: the reader never ran against
            // the full write set, so the concurrent-read race in
            // InMemoryGlobalTACStore#allTUs was never reached either.
            CountDownLatch done = new CountDownLatch(totalWrites + 1);
            AtomicInteger errors = new AtomicInteger();
            try {
                for (int i = 0; i < totalWrites; i++) {
                    final int idx = i;
                    pool.submit(() -> {
                        try {
                            start.await();
                            String src = "int w_" + idx + "(int x) { return x; }" + System.lineSeparator();
                            s.register(parse(src), "w_" + idx + ".c");
                        } catch (Throwable t) {
                            errors.incrementAndGet();
                        } finally {
                            done.countDown();
                        }
                    });
                }
                // A single reader that hammers allFunctionIds() while
                // writers add. Pre-R172b: CME. Post-R172b: succeeds.
                pool.submit(() -> {
                    try {
                        start.await();
                        for (int k = 0; k < readerIters; k++) {
                            // Don't assert size — weakly consistent iterator
                            // means we may or may not see all writers.
                            for (var id : s.allFunctionIds()) {
                                assertNotNull(id);
                            }
                            for (var tu : s.allTUs()) {
                                assertNotNull(tu);
                            }
                        }
                    } catch (Throwable t) {
                        errors.incrementAndGet();
                        t.printStackTrace();
                    } finally {
                        done.countDown();
                    }
                });
                start.countDown();
                assertTrue(done.await(60, TimeUnit.SECONDS));
            } finally {
                pool.shutdownNow();
            }
            assertEquals(0, errors.get());
        }
    }

    /**
     * Verify the call graph merge is atomic per key: parallel
     * register() of functions that call each other must produce a
     * call graph with no lost edges and no CME.
     *
     * <p>This is a smoke test for the R172b CHM migration — we
     * assert the structural invariants (no error, n functions in
     * the call graph, at least one function with a non-empty
     * callee set so we know the merge actually fired) but do not
     * assert per-edge shape: the IR's call instruction can be
     * either a Call with a TacConst callee or a Call with a TacVar
     * callee depending on lowering, and the TacType$Struct.equals
     * fix in R172a can change the dedup pattern for some
     * functions. The merge atomicity invariant is what matters
     * here.</p>
     */
    @Test
    void register_concurrentCallGraphMerge_isConsistent() throws Exception {
        try (InMemoryGlobalTACStore s = new InMemoryGlobalTACStore()) {
            int n = 20;
            // Each TU declares a unique function that calls the next one.
            // The full chain is: f0 → f1 → f2 → ... → f_{n-1}.
            // Each TU is registered by a different worker; the call
            // graph must contain all n entries, and at least one of
            // them must have a non-empty callee set.
            ExecutorService pool = Executors.newFixedThreadPool(n, r -> {
                Thread t = new Thread(r, "r172b-cg");
                t.setDaemon(true);
                return t;
            });
            CountDownLatch start = new CountDownLatch(1);
            CountDownLatch done = new CountDownLatch(n);
            AtomicInteger errors = new AtomicInteger();
            try {
                for (int i = 0; i < n; i++) {
                    final int idx = i;
                    String src;
                    if (idx < n - 1) {
                        src = "int f_" + (idx + 1) + "() { return 0; }\n"
                            + "int f_" + idx + "() { return f_" + (idx + 1) + "(); }\n";
                    } else {
                        src = "int f_" + idx + "() { return 0; }\n";
                    }
                    pool.submit(() -> {
                        try {
                            start.await();
                            s.register(parse(src), "chain.c");
                        } catch (Throwable t) {
                            errors.incrementAndGet();
                        } finally {
                            done.countDown();
                        }
                    });
                }
                start.countDown();
                assertTrue(done.await(30, TimeUnit.SECONDS));
            } finally {
                pool.shutdownNow();
            }

            assertEquals(0, errors.get());
            // call graph should have n functions (one per declared f_i)
            var cg = s.callGraph();
            assertEquals(n, cg.size());
            // At least one caller must have a non-empty callee set so we
            // know the merge actually recorded call edges. Pre-R172b
            // a CME inside the LinkedHashMap could silently drop the
            // merge entirely.
            long nonEmptyCount = cg.values().stream()
                    .filter(succs -> !succs.isEmpty())
                    .count();
            assertTrue(nonEmptyCount > 0,
                    "at least one function should have a non-empty callee set, "
                            + "but all " + n + " are empty: " + cg);
        }
    }
}
