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
package io.github.maijunsec.fathom.dfa.checkers.integer;

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.ConstOverflowTransfer;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R460-10 (2026-08-12): shadow checker that reads
 * {@link ConstOverflowTransfer.OverflowFact}
 * records and reports findings.
 *
 * <p>This checker is <em>shadow-only</em> — it
 * reports findings to a separate reporter (not
 * the production pipeline) for comparison with
 * the legacy {@code IntegerOverflowChecker}.
 * Production metric is unchanged.</p>
 *
 * <h3>Usage</h3>
 *
 * <pre>
 *   ConstOverflowTransfer t = new ConstOverflowTransfer();
 *   DataFlowEngine&lt;ConstValue&gt; engine = new DataFlowEngine&lt;&gt;(
 *           t, ConstValue.UNKNOWN, ConstValue.CONFLICT);
 *   engine.analyzeIntra(fn);
 *   IntegerOverflowShadowChecker shadow =
 *           new IntegerOverflowShadowChecker(t, reporter);
 *   shadow.checkFunction(fn, fs);
 * </pre>
 *
 * <h3>What it does</h3>
 *
 * <p>For each {@link ConstOverflowTransfer.OverflowFact}
 * recorded by the transfer, the checker emits a
 * finding with severity {@code HIGH} and a
 * descriptive message. The rule ID is
 * {@code "bu-0100-integer-overflow-shadow"} (a
 * different ID from the production checker to
 * make shadow findings easy to filter).</p>
 */
public class IntegerOverflowShadowChecker {

    private final ConstOverflowTransfer transfer;
    private final FindingReporter reporter;
    private final String ruleIdOverflow = "IntegerOverflowOverflowShadow";
    private final String ruleIdUnderflow = "IntegerOverflowUnderflowShadow";

    public IntegerOverflowShadowChecker(
            ConstOverflowTransfer transfer,
            FindingReporter reporter) {
        this.transfer = transfer;
        this.reporter = reporter;
    }

    /** Check a function: report all overflow facts
     *  collected by the transfer as findings. */
    public void checkFunction(TacFunction fn,
                               DfaFunctionState fs) {
        if (transfer == null || reporter == null) return;
        List<Finding> findings = new ArrayList<>();
        for (ConstOverflowTransfer.OverflowFact fact :
                transfer.getOverflowFacts()) {
            String ruleId = "overflow".equals(fact.kind)
                    ? ruleIdOverflow : ruleIdUnderflow;
            Finding f = new Finding(
                    Finding.Kind.BUFFER_OVERFLOW,
                    Finding.Severity.HIGH,
                    "R460 shadow: " + fact.kind
                            + " at " + fact.instruction,
                    fn, fact.instruction, null, null, ruleId);
            findings.add(f);
        }
        for (Finding f : findings) {
            reporter.report(f);
        }
    }

    /** Get the count of overflow facts reported. */
    public int getOverflowCount() {
        if (transfer == null) return 0;
        int n = 0;
        for (ConstOverflowTransfer.OverflowFact f :
                transfer.getOverflowFacts()) {
            if ("overflow".equals(f.kind)) n++;
        }
        return n;
    }

    /** Get the count of underflow facts reported. */
    public int getUnderflowCount() {
        if (transfer == null) return 0;
        int n = 0;
        for (ConstOverflowTransfer.OverflowFact f :
                transfer.getOverflowFacts()) {
            if ("underflow".equals(f.kind)) n++;
        }
        return n;
    }
}
