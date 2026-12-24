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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import org.junit.jupiter.api.Test;

/**
 * R308: the reporter knows who is reporting.
 *
 * <p>The engine may dispatch several checkers in parallel and they all
 * report into the same reporter, so the producer is a thread-local: a
 * task runs one checker at a time, and two threads never share one.</p>
 *
 * <p>This gate uses the reporter's own API, which is new in this
 * round - it therefore lives in a file of its own, so that the
 * behaviour gate beside it can still be compiled against the old
 * engine.</p>
 */
class R308ProducerContextTest {

    @Test
    void aFindingWithoutARuleIdTakesTheProducersId() {
        FindingReporter reporter = new FindingReporter();
        FindingReporter.withProducer("SomeChecker", () ->
                reporter.report(finding(null)));
        assertEquals(1, reporter.findings().size());
        assertEquals("SomeChecker", reporter.findings().get(0).ruleId(),
                "a finding without a rule id must take the producer's id");
    }

    @Test
    void aFindingWithARuleIdKeepsIt() {
        FindingReporter reporter = new FindingReporter();
        FindingReporter.withProducer("SomeChecker", () ->
                reporter.report(finding("TheRuleTheCheckerChose")));
        assertEquals("TheRuleTheCheckerChose",
                reporter.findings().get(0).ruleId(),
                "the checker that set a rule id knew better than the "
                        + "producer context does");
    }

    @Test
    void aFindingReportedOutsideAProducerKeepsNoRuleId() {
        FindingReporter reporter = new FindingReporter();
        reporter.report(finding(null));
        assertNull(reporter.findings().get(0).ruleId(),
                "without a producer there is nothing to name the finding");
    }

    @Test
    void theProducerIsRestoredAfterTheCall() {
        FindingReporter reporter = new FindingReporter();
        FindingReporter.withProducer("Outer", () -> {
            FindingReporter.withProducer("Inner", () ->
                    reporter.report(finding(null)));
            reporter.report(finding(null));
        });
        assertEquals("Inner", reporter.findings().get(0).ruleId());
        assertEquals("Outer", reporter.findings().get(1).ruleId(),
                "the producer of the enclosing call must be back");
    }

    @Test
    void theProducerIsPerThread() throws Exception {
        FindingReporter reporter = new FindingReporter();
        CountDownLatch inside = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<String> otherThread = new AtomicReference<>();
        Thread t = new Thread(() -> FindingReporter.withProducer("Other", () -> {
            otherThread.set(FindingReporter.currentProducer());
            inside.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }));
        t.start();
        assertTrue(inside.await(5, TimeUnit.SECONDS),
                "the other thread must reach the producer context");
        FindingReporter.withProducer("This", () ->
                reporter.report(finding(null)));
        release.countDown();
        t.join(5000);
        assertEquals("Other", otherThread.get());
        assertEquals("This", reporter.findings().get(0).ruleId(),
                "a thread must not see another thread's producer");
    }

    private static Finding finding(String ruleId) {
        return new Finding(Finding.Kind.SUSPICIOUS_PATH,
                Finding.Severity.MEDIUM, "a finding", null, null, null, null,
                ruleId);
    }
}
