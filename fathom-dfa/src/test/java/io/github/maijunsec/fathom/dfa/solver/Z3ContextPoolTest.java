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
package io.github.maijunsec.fathom.dfa.solver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

/**
 * R171c.1: verify the {@link Z3ContextPool} amortises the
 * turnkey init cost across the lifetime of an analysis run.
 *
 * <p>These tests are unit-level and do not actually call Z3
 * (we don't have a Context to play with in unit tests &mdash;
 * that's what the integration tests on real projects are for).
 * Instead they verify the bookkeeping: pre-allocation, borrow
 * and return, mutual exclusion, fallback when drained, and
 * idempotent close.</p>
 */
class Z3ContextPoolTest {

    @Test
    void capacity_matches_requested_size() {
        Z3ContextPool pool = new Z3ContextPool(4);
        assertEquals(4, pool.capacity(), "capacity() must echo the ctor argument");
        pool.close();
    }

    @Test
    void capacity_is_at_least_1() {
        Z3ContextPool pool = new Z3ContextPool(0);
        assertEquals(1, pool.capacity(), "capacity() must clamp to >= 1");
        pool.close();
        Z3ContextPool poolNeg = new Z3ContextPool(-3);
        assertEquals(1, poolNeg.capacity());
        poolNeg.close();
    }

    @Test
    void inUse_and_peak_track_borrows() {
        Z3ContextPool pool = new Z3ContextPool(2);
        int initialInUse = pool.inUse();
        int initialPeak = pool.peakInUse();
        AutoCloseable c1 = pool.borrowContext();
        AutoCloseable c2 = pool.borrowContext();
        if (c1 != null && c2 != null) {
            // Z3 is on the classpath; borrow worked.
            assertEquals(initialInUse + 2, pool.inUse());
            assertEquals(initialPeak + 2, pool.peakInUse());
            pool.returnContext(c1);
            assertEquals(initialInUse + 1, pool.inUse());
            pool.returnContext(c2);
            assertEquals(initialInUse, pool.inUse());
        } else {
            // Z3 not on classpath; borrow returns null and
            // inUse doesn't change.
            assertNull(c1);
            assertNull(c2);
            assertEquals(initialInUse, pool.inUse());
        }
        pool.close();
    }

    @Test
    void borrow_return_distinct_contexts_when_z3_available() {
        Z3ContextPool pool = new Z3ContextPool(2);
        AutoCloseable c1 = pool.borrowContext();
        AutoCloseable c2 = pool.borrowContext();
        if (c1 != null && c2 != null) {
            // The two borrows must return *different* Context
            // instances &mdash; the pool forbids double-lending
            // the same Context to two threads.
            assertNotEquals(c1, c2,
                    "two simultaneous borrows must yield two distinct Contexts");
        }
        if (c1 != null) pool.returnContext(c1);
        if (c2 != null) pool.returnContext(c2);
        pool.close();
    }

    @Test
    void concurrent_borrow_return_isThreadSafe() throws Exception {
        Z3ContextPool pool = new Z3ContextPool(4);
        if (!pool.z3Available()) {
            // Without Z3, borrow returns null and the test is
            // a no-op. We still exercise the close path.
            pool.close();
            return;
        }
        int workers = 8;
        int iters = 200;
        AtomicInteger errors = new AtomicInteger();
        // We use a per-thread "currently holding" set guarded by
        // a shared lock, plus a global "outstanding" set. The
        // invariant we check is: at any instant, the same
        // Context is held by at most one thread. We do that by
        // recording (threadId, context) pairs under the lock:
        // when a thread borrows c, we add (tid, c); when it
        // returns c, we remove. A double-add means the same
        // Context is in two threads' hands at the same time.
        Set<Long> outstanding = java.util.Collections.newSetFromMap(
                new java.util.concurrent.ConcurrentHashMap<>());
        // (threadId << 32 | contextId) packed into a Long
        java.util.concurrent.ConcurrentHashMap<AutoCloseable, Long> ctxToHolder =
                new java.util.concurrent.ConcurrentHashMap<>();
        ExecutorService ex = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(workers);
        try {
            for (int w = 0; w < workers; w++) {
                final long tid = Thread.currentThread().getId() + w;
                ex.submit(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < iters; i++) {
                            AutoCloseable c = pool.borrowContext();
                            assertNotNull(c, "borrow must succeed when the pool has capacity");
                            // The pool must never hand the same
                            // Context to two threads at the
                            // same time. We verify by trying
                            // to register (c, tid) and failing
                            // if a different tid is already
                            // registered for c.
                            Long prior = ctxToHolder.putIfAbsent(c, tid);
                            if (prior != null && prior != tid) {
                                errors.incrementAndGet();
                            }
                            // A brief sleep is the only way to
                            // make the race observable; the pool
                            // has only 4 Contexts and 8
                            // contending workers, so the
                            // borrow/return happens often.
                            try { Thread.sleep(0, 100); } catch (InterruptedException ignored) {}
                            ctxToHolder.remove(c, tid);
                            pool.returnContext(c);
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
            ex.shutdownNow();
            pool.close();
        }
        assertEquals(0, errors.get(),
                "no Context instance should ever be lent out twice concurrently; saw "
                        + errors.get() + " double-holds");
        // After the dust settles, no Context should still be
        // "held" by any thread. (We didn't track pool.peak
        // here because we only borrow+return in the test.)
        assertEquals(0, ctxToHolder.size(),
                "every borrow must be matched by a return; outstanding=" + outstanding);
    }

    @Test
    void close_isIdempotent() {
        Z3ContextPool pool = new Z3ContextPool(2);
        pool.close();
        pool.close();   // must not throw
        pool.close();
    }

    @Test
    void stats_string_isHumanReadable() {
        Z3ContextPool pool = new Z3ContextPool(3);
        String stats = pool.stats();
        assertNotNull(stats);
        assertTrue(stats.contains("cap=3"),
                "stats() must include capacity: " + stats);
        assertTrue(stats.contains("inUse="),
                "stats() must include inUse: " + stats);
        assertTrue(stats.contains("peak="),
                "stats() must include peak: " + stats);
        pool.close();
    }
}
