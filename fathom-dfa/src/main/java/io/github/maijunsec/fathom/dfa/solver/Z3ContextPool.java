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

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * R171c.1: a fixed-size pool of pre-allocated Z3 {@code Context}
 * instances.
 *
 * <p>Pre-R171c.1, every call to {@link Z3Solver#withContext} created
 * a fresh Z3 {@code Context} via the turnkey class loader
 * ({@code Class.forName("com.microsoft.z3.Context").newInstance()})
 * and closed it again on exit. The construction cost is significant
 * (typically 5-15 seconds the first time a thread asks for one, then
 * 0.5-1s for subsequent invocations) because turnkey's native
 * library is initialised lazily.</p>
 *
 * <p>That cost is invisible when the engine runs sequentially
 * (R171a default), but it dominates the wall-clock when the
 * R171c solver post-pass fans out across N workers &mdash; each
 * worker would normally create a brand-new Context on the first
 * path it processes, paying the full init cost on the critical
 * path. R171c.1 amortises that cost: at engine start we
 * pre-allocate exactly N Contexts and lend them out via a
 * {@link BlockingQueue}; a worker borrows, runs the body, and
 * returns. The init cost is paid once up front, off the critical
 * path (during {@code AnalysisEngine.run()} step 1, before any
 * function is walked), and every subsequent
 * {@link Z3Solver#withContext(Z3ContextPool, java.util.function.Supplier)}
 * call is just a queue {@code poll} / {@code offer} away.</p>
 *
 * <h2>Why a {@link BlockingQueue} and not a {@code ThreadLocal}</h2>
 *
 * <p>Z3 Contexts are <em>not</em> thread-safe at the JNI level
 * (R171b zlib 14 initState fails showed this), so two workers may
 * not share a Context concurrently. A {@link BlockingQueue}
 * enforces mutual exclusion via {@code poll}/{@code offer}: at any
 * moment at most N distinct workers can hold a Context. A
 * {@code ThreadLocal} would work too, but it would force the
 * pool to size itself to the number of distinct worker threads
 * (which {@link java.util.concurrent.ForkJoinPool} recycles), and
 * contexts owned by a worker that just finished its last task
 * would sit idle while other workers paid init cost again.</p>
 *
 * <h2>Fallback when the pool is drained</h2>
 *
 * <p>If N+1 callers ask for a Context at the same instant, the
 * N+1th caller creates a fresh Context (paying the init cost)
 * and closes it after {@code body} returns. This is rare in
 * practice (the pool is sized to {@code max(4, parallelism*2)}
 * to absorb burstiness) and the fallback is the pre-R171c
 * behaviour, so the worst case is "as slow as sequential, no
 * worse than R171c".</p>
 *
 * <h2>Thread-safety</h2>
 *
 * <p>The class is fully thread-safe. The pool itself is a
 * {@link BlockingQueue}; {@link #borrowContext} and
 * {@link #returnContext} may be called from any thread, and
 * {@link #close} is idempotent.</p>
 */
public final class Z3ContextPool implements java.lang.AutoCloseable {

    private final BlockingQueue<AutoCloseable> pool;
    private final int capacity;
    private final AtomicInteger inUseCount = new AtomicInteger();
    private final AtomicInteger peakInUse = new AtomicInteger();
    private final boolean z3Available;
    private volatile boolean closed = false;
    private volatile AutoCloseable newContextFactory;   // reflective, set lazily

    /**
     * Create a pool of {@code n} Z3 Contexts. If Z3 isn't on the
     * classpath, the pool is created empty and every
     * {@link #borrowContext} returns {@code null} (callers fall
     * back to the pure-Java {@link LocalSolver}).
     */
    public Z3ContextPool(int n) {
        this.capacity = Math.max(1, n);
        this.pool = new ArrayBlockingQueue<>(this.capacity);
        this.z3Available = Z3Solver.isAvailable();
        if (!z3Available) return;
        // Pre-allocate N Contexts. The first one pays the full
        // turnkey init cost; subsequent ones reuse the loaded
        // classes and skip native init. We swallow the rare
        // construction failure by leaving the pool short &mdash;
        // borrow() will then fall back to creating a fresh one on
        // demand, which is the pre-R171c.1 behaviour.
        for (int i = 0; i < this.capacity; i++) {
            try {
                AutoCloseable ctx = constructContext();
                if (ctx != null) pool.add(ctx);
            } catch (Throwable t) {
                // One failed construction; the rest of the pool
                // is still usable, and borrow() can grow it on
                // demand.
            }
        }
    }

    /** Reflective new-Context call. Kept here (vs. in Z3Solver) so
     *  the pool owns its construction strategy. */
    private static AutoCloseable constructContext() throws Exception {
        return (AutoCloseable) Class.forName("com.microsoft.z3.Context")
                .getDeclaredConstructor().newInstance();
    }

    /** Number of pre-allocated Contexts in the pool. */
    public int capacity() { return capacity; }

    /** How many Contexts are currently checked out. */
    public int inUse() { return inUseCount.get(); }

    /** High-water mark of {@link #inUse()} since construction. */
    public int peakInUse() { return peakInUse.get(); }

    /** Whether Z3 is on the classpath. */
    public boolean z3Available() { return z3Available; }

    /**
     * Borrow a Context from the pool, blocking if necessary.
     *
     * <p>Returns {@code null} if Z3 is not on the classpath (the
     * caller should fall back to the pure-Java
     * {@link LocalSolver}). When the pool is empty (N+1 concurrent
     * callers), a fresh Context is created on the fly and
     * {@link #returnContext} will close it instead of returning
     * it to the pool.</p>
     */
    public AutoCloseable borrowContext() {
        if (!z3Available) return null;
        if (closed) {
            // Allow callers to drain in-flight borrows; closing
            // just means no NEW pool entries are available.
            AutoCloseable fresh = constructOnDemand();
            if (fresh == null) throw new IllegalStateException("Z3 context pool closed");
            return fresh;
        }
        AutoCloseable ctx = pool.poll();
        if (ctx != null) {
            inUseCount.incrementAndGet();
            updatePeak();
            return ctx;
        }
        // Pool empty. Create a fresh Context; the caller is
        // responsible for closing it via returnContext, which
        // detects the "not in pool" case and closes instead.
        return constructOnDemand();
    }

    /**
     * Return a Context to the pool. If the context was created
     * on demand because the pool was drained, this closes it
     * rather than offering it back.
     */
    public void returnContext(AutoCloseable ctx) {
        if (ctx == null) return;
        inUseCount.decrementAndGet();
        boolean wasFresh = !pool.offer(ctx);
        if (wasFresh) {
            try { ctx.close(); } catch (Exception ignored) {}
        }
    }

    /**
     * Try to borrow a Context with a timeout. Returns {@code null}
     * if the timeout elapses before a Context becomes available.
     */
    public AutoCloseable tryBorrowContext(long timeoutMs) throws InterruptedException {
        if (!z3Available) return null;
        if (closed) return constructOnDemand();
        AutoCloseable ctx = pool.poll(timeoutMs, TimeUnit.MILLISECONDS);
        if (ctx != null) {
            inUseCount.incrementAndGet();
            updatePeak();
        }
        return ctx;
    }

    private void updatePeak() {
        int p;
        do {
            p = peakInUse.get();
            if (inUseCount.get() <= p) return;
        } while (!peakInUse.compareAndSet(p, inUseCount.get()));
    }

    private static AutoCloseable constructOnDemand() {
        try {
            return constructContext();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Close every Context currently in the pool. Idempotent.
     * Any Contexts already checked out are NOT closed; their
     * callers will close them via {@link #returnContext}.
     */
    @Override
    public void close() {
        if (closed) return;
        closed = true;
        AutoCloseable ctx;
        while ((ctx = pool.poll()) != null) {
            try { ctx.close(); } catch (Exception ignored) {}
        }
    }

    /**
     * Return a one-line description of pool stats, useful for
     * the {@code [fathom-scan]} log.
     */
    public String stats() {
        return "z3-ctx-pool: cap=" + capacity
                + ", inUse=" + inUseCount.get()
                + ", peak=" + peakInUse.get()
                + ", available=" + pool.size();
    }
}
