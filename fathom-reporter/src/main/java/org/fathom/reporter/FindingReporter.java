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
package org.fathom.reporter;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Collects {@link Finding}s produced by one or more
 * verification scans. Concurrency-safe: producers may
 * register findings from multiple threads; consumers
 * see a stable snapshot.
 *
 * <p>Lives in {@code fathom-reporter} so that analysis
 * engines and consumers agree on a single canonical
 * collection type.</p>
 */
public final class FindingReporter {

    private final List<Finding> findings = new CopyOnWriteArrayList<>();
    private final List<Consumer<Finding>> listeners = new CopyOnWriteArrayList<>();

    /** Record one finding. */
    public void report(Finding f) { findings.add(f); }

    /** Stream the findings currently collected. */
    public List<Finding> findings() { return List.copyOf(findings); }

    /** Number of findings recorded so far. */
    public int size() { return findings.size(); }

    /** Subscribe a consumer; every new finding triggers it. */
    public void onFinding(Consumer<Finding> listener) { listeners.add(listener); }

    /** Convenience: report + fire all listeners. */
    public void reportAndNotify(Finding f) {
        report(f);
        for (Consumer<Finding> l : listeners) l.accept(f);
    }

    /** Drop all findings. */
    public void clear() { findings.clear(); }
}
