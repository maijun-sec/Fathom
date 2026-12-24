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
package io.github.maijunsec.fathom.clang.sidecar;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.github.maijunsec.fathom.clang.ast.AstTranslationUnit;

/**
 * A pool of resident Clang sidecar processes.
 *
 * <p>libclang serialises every parse inside one process, so the only
 * way to use more than one core for parsing is to use more than one
 * process.  The pool keeps N workers alive and hands each parse to
 * whichever worker is free; the TAC building that follows runs on the
 * calling thread, so parsing and TAC building overlap.</p>
 *
 * <p>A pool with {@code size == 1} is a plain serial mode and is what
 * the tests use.</p>
 */
public final class ClangSidecarPool implements AutoCloseable {

    private final BlockingQueue<ClangSidecar> idle;
    private final List<ClangSidecar> all;
    private final AtomicInteger inFlight = new AtomicInteger();
    private volatile boolean closed;

    private ClangSidecarPool(List<ClangSidecar> workers) {
        this.all = List.copyOf(workers);
        this.idle = new ArrayBlockingQueue<>(Math.max(1, workers.size()), true, workers);
    }

    /**
     * Start a pool of {@code size} sidecars.
     *
     * @param size number of worker processes; values below 1 are clamped to 1
     */
    public static ClangSidecarPool start(int size, Path python, Path workerScript) {
        int n = Math.max(1, size);
        List<ClangSidecar> workers = new ArrayList<>(n);
        try {
            for (int i = 0; i < n; i++) {
                workers.add(ClangSidecar.start(python, workerScript));
            }
        } catch (RuntimeException ex) {
            for (ClangSidecar w : workers) {
                w.close();
            }
            throw ex;
        }
        return new ClangSidecarPool(workers);
    }

    /** Start a pool with the discovered Python interpreter. */
    public static ClangSidecarPool start(int size) {
        return start(size, ClangPython.require(), ClangSidecar.materializeWorker());
    }

    /** Number of worker processes in this pool. */
    public int size() {
        return all.size();
    }

    /**
     * Parse one translation unit, using a free worker.
     *
     * <p>The worker is returned to the pool even when the parse throws,
     * so one bad file cannot shrink the pool.</p>
     */
    public AstTranslationUnit parse(ClangRequest request) {
        if (closed) {
            throw new ClangSidecarException("the Clang sidecar pool is closed");
        }
        ClangSidecar worker;
        try {
            worker = idle.poll(5, TimeUnit.MINUTES);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new ClangSidecarException("interrupted while waiting for a Clang sidecar", ex);
        }
        if (worker == null) {
            throw new ClangSidecarException("no Clang sidecar became available within 5 minutes");
        }
        inFlight.incrementAndGet();
        try {
            return worker.parse(request);
        } finally {
            inFlight.decrementAndGet();
            if (!closed) {
                idle.offer(worker);
            } else {
                worker.close();
            }
        }
    }

    /** Number of parses currently running. */
    public int inFlight() {
        return inFlight.get();
    }

    @Override
    public void close() {
        closed = true;
        for (ClangSidecar w : all) {
            w.close();
        }
        idle.clear();
    }
}
