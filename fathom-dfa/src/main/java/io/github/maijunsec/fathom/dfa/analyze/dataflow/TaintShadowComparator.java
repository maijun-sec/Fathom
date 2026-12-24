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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460-4b (2026-08-11): shadow-mode comparator for
 * taint-flow analysis.
 *
 * <p>Compares the legacy {@code TaintChecker}'s
 * findings (passed in as a list of "expected tainted
 * sink calls") against the new R460 framework's
 * {@link TaintFlowTransfer} propagation.</p>
 *
 * <h3>Shadow mode principle</h3>
 *
 * <p>The legacy TaintChecker is left in production
 * (it still reports findings). The new framework is
 * run in parallel as a "shadow" — its verdicts are
 * recorded for comparison but don't affect production
 * output. If the shadow agrees with the legacy
 * checker on N out of M findings, the framework is
 * equivalent for those N. The remaining M-N are
 * either regressions (legacy says tainted, new says
 * clean) or potential new findings (new says tainted,
 * legacy didn't claim).</p>
 *
 * <h3>Usage</h3>
 *
 * <pre>
 *   DataFlowEngine&lt;TaintValue&gt; engine = new DataFlowEngine&lt;&gt;(
 *           new TaintFlowTransfer(), TaintValue.TOP, TaintValue.BOTTOM);
 *   Map&lt;TacOperand.TacVar, TaintValue&gt; paramInit = ...;
 *   Map&lt;TacOperand.TacVar, TaintValue&gt; facts =
 *           engine.analyzeIntra(fn, paramInit);
 *   TaintShadowComparator comp = new TaintShadowComparator();
 *   TaintShadowComparator.Report r = comp.compare(
 *           fn, facts, expectedTaintedSinks);
 * </pre>
 *
 * <h3>Why a comparator, not a checker</h3>
 *
 * <p>The shadow mode is read-only. The comparator never
 * produces findings — it only validates that the new
 * framework's verdicts match the legacy. The legacy
 * {@code TaintChecker} continues to report findings
 * unchanged. Once the comparator shows 100% agreement
 * (modulo known semantic gaps), the framework can
 * replace the legacy checker.</p>
 */
public class TaintShadowComparator {

    /**
     * One row in the shadow comparison: the sink call
     * instruction, the expected tainted arg position,
     * and the new framework's verdict.
     */
    public static class Row {
        public final TacInstruction.Call sinkCall;
        public final int expectedArgPos;
        public final String expectedArgName;
        public final TaintValue newVerdict;
        public final boolean oldSaidTainted;
        public final boolean newSaidTainted;
        public final Verdict verdict;

        public Row(TacInstruction.Call sinkCall, int expectedArgPos,
                   String expectedArgName, TaintValue newVerdict,
                   boolean oldSaidTainted) {
            this.sinkCall = sinkCall;
            this.expectedArgPos = expectedArgPos;
            this.expectedArgName = expectedArgName;
            this.newVerdict = newVerdict;
            this.oldSaidTainted = oldSaidTainted;
            this.newSaidTainted = newVerdict != null
                    && newVerdict.isTainted();
            this.verdict = computeVerdict(oldSaidTainted, this.newSaidTainted);
        }

        private static Verdict computeVerdict(boolean oldT, boolean newT) {
            if (oldT && newT) return Verdict.AGREE;
            if (oldT && !newT) return Verdict.REGRESSION;
            if (!oldT && newT) return Verdict.NEW_FINDING;
            return Verdict.AGREE_CLEAN;
        }
    }

    public enum Verdict {
        /** Both old and new say tainted. */
        AGREE,
        /** Both say clean. */
        AGREE_CLEAN,
        /** Old said tainted, new says clean — possible
         *  framework gap. */
        REGRESSION,
        /** Old said clean, new says tainted — possible
         *  new finding (could be real new TP or FP). */
        NEW_FINDING
    }

    public static class Report {
        public final List<Row> rows;
        public final int agreeCount;
        public final int agreeCleanCount;
        public final int regressionCount;
        public final int newFindingCount;
        public final boolean equivalent;

        public Report(List<Row> rows) {
            this.rows = rows;
            int a = 0, ac = 0, r = 0, nf = 0;
            for (Row row : rows) {
                switch (row.verdict) {
                    case AGREE: a++; break;
                    case AGREE_CLEAN: ac++; break;
                    case REGRESSION: r++; break;
                    case NEW_FINDING: nf++; break;
                }
            }
            this.agreeCount = a;
            this.agreeCleanCount = ac;
            this.regressionCount = r;
            this.newFindingCount = nf;
            // "Equivalent" means no regressions. New
            // findings are noted but don't block
            // equivalent status (they may be real
            // improvements).
            this.equivalent = (r == 0);
        }

        @Override
        public String toString() {
            return String.format(
                    "ShadowReport{rows=%d, agree=%d, agreeClean=%d, "
                            + "regression=%d, newFinding=%d, equivalent=%s}",
                    rows.size(), agreeCount, agreeCleanCount,
                    regressionCount, newFindingCount, equivalent);
        }
    }

    /**
     * Specification of one expected (legacy) tainted sink
     * finding: which call instruction, which arg position
     * is the tainted arg.
     */
    public static class ExpectedSink {
        public final TacInstruction.Call call;
        public final int argPos;
        public ExpectedSink(TacInstruction.Call call, int argPos) {
            this.call = call;
            this.argPos = argPos;
        }
    }

    /**
     * Run the shadow comparison. For each expected sink,
     * look up the new framework's fact on the arg and
     * compute the verdict.
     */
    public Report compare(TacFunction fn,
                          Map<TacOperand.TacVar, TaintValue> newFacts,
                          List<ExpectedSink> expectedSinks) {
        List<Row> rows = new ArrayList<>();
        if (expectedSinks == null) return new Report(rows);
        for (ExpectedSink es : expectedSinks) {
            if (es.call == null) continue;
            TacOperand arg = null;
            if (es.argPos >= 0
                    && es.argPos < es.call.arguments().size()) {
                arg = es.call.arguments().get(es.argPos);
            }
            String argName = null;
            TaintValue v = null;
            if (arg instanceof TacOperand.TacVar tv) {
                argName = tv.name();
                v = newFacts.get(tv);
                if (v == null) {
                    // Name-only fallback
                    for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                            newFacts.entrySet()) {
                        if (Objects.equals(e.getKey().name(),
                                tv.name())) {
                            v = e.getValue();
                            break;
                        }
                    }
                }
            }
            rows.add(new Row(es.call, es.argPos, argName, v, true));
        }
        return new Report(rows);
    }
}
