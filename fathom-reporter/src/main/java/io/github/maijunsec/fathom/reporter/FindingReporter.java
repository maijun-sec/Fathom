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
package io.github.maijunsec.fathom.reporter;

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

    /**
     * R308: the id of the checker that is reporting right now, per
     * thread.
     *
     * <p>A finding that carries no rule id says nothing about who
     * produced it, and the engine's fallback then names it after the
     * finding's <em>kind</em> - a coarser thing than the rule. The
     * engine sets this around every checker call, so a finding
     * without a rule id still says which checker produced it, and the
     * scan runner can map that checker to the rule behind it.</p>
     *
     * <p>Thread-local on purpose: the engine may dispatch several
     * checkers in parallel, and each of them reports into the same
     * reporter. A field would race; a thread-local cannot, because a
     * task runs one checker at a time.</p>
     *
     * <p>R309: the context carries two ids. The <em>detector</em> id
     * names the checker, and it is what says which analysis produced
     * the finding. The <em>rule</em> id is what a finding without a
     * rule id is named after, and a checker may state its own - which
     * is a rule-level name and not the checker's own id. Keeping the
     * two apart is what lets the runner map a finding to the rule
     * that owns the <em>detector</em> even when the finding carries a
     * rule-level id of its own.</p>
     */
    private static final ThreadLocal<Producer> PRODUCER = new ThreadLocal<>();

    /**
     * R309: who is reporting, and under which name.
     *
     * @param detectorId the id of the checker that is reporting
     * @param ruleId     the id a finding without a rule id is named
     *                   after
     */
    public record Producer(String detectorId, String ruleId) {}

    /**
     * R308: run {@code body} with {@code producerId} as the id of
     * the checker that reports into any reporter on this thread.
     *
     * <p>A finding that already carries a rule id keeps it: the
     * checker that set it knew better than this context does.</p>
     */
    public static void withProducer(String producerId, Runnable body) {
        withProducer(producerId, producerId, body);
    }

    /**
     * R309: run {@code body} with {@code detectorId} as the id of
     * the checker that reports into any reporter on this thread, and
     * {@code ruleId} as the id a finding without a rule id is named
     * after.
     *
     * @param detectorId the id of the checker that is reporting
     * @param ruleId     the id a finding without a rule id takes
     */
    public static void withProducer(String detectorId, String ruleId,
                                    Runnable body) {
        Producer prev = PRODUCER.get();
        PRODUCER.set(new Producer(detectorId, ruleId));
        try {
            body.run();
        } finally {
            if (prev == null) {
                PRODUCER.remove();
            } else {
                PRODUCER.set(prev);
            }
        }
    }

    /** R308: the id of the checker reporting on this thread, if any. */
    public static String currentProducer() {
        Producer p = PRODUCER.get();
        return p == null ? null : p.detectorId();
    }

    /**
     * R308: record one finding.
     *
     * <p>R308: a finding without a rule id takes the id of the
     * checker that is reporting, so it names the rule that produced
     * it instead of falling back to the kind. R309: every finding
     * also takes the id of the detector that produced it, so the
     * runner can tell which rule owns the detector even when the
     * finding carries a rule-level id of its own.</p>
     */
    public void report(Finding f) {
        Producer p = PRODUCER.get();
        if (p == null) {
            findings.add(f);
            return;
        }
        Finding out = f;
        if (out.ruleId() == null) out = out.withRuleId(p.ruleId());
        if (out.producerId() == null) out = out.withProducerId(p.detectorId());
        findings.add(out);
    }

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
