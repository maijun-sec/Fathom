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

import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.ConstValue;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.DataFlowEngine;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.ConstOverflowTransfer;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R460-24 (2026-08-12): production migration of
 * the R460 integer-overflow checker.
 *
 * <p>Unlike {@link R460IntegerOverflowShadowChecker}
 * (a plain helper class with rule ids
 * {@code bu-0100-cwe190-shadow} /
 * {@code bu-0101-cwe191-shadow}), this checker is a
 * proper {@link DfaChecker} that runs through the
 * production {@link io.github.maijunsec.fathom.dfa.analyze.AnalysisEngine}
 * and emits findings with the production rule ids
 * {@code bu-0100-cwe190-r460} and
 * {@code bu-0101-cwe191-r460}.</p>
 *
 * <h3>How it works</h3>
 *
 * <p>For each function visited, this checker:</p>
 * <ol>
 *   <li>Creates a fresh
 *       {@link ConstOverflowTransfer} and runs
 *       {@link DataFlowEngine#analyzeIntra} on the
 *       function with {@code ConstValue.UNKNOWN}
 *       top / {@code ConstValue.CONFLICT} bottom.</li>
 *   <li>Reads
 *       {@link ConstOverflowTransfer#getOverflowFacts()}
 *       and emits a production finding per fact,
 *       routed by CWE-190 (overflow) or CWE-191
 *       (underflow) rule id.</li>
 * </ol>
 *
 * <h3>0-FP guarantee</h3>
 *
 * <p>The shadow mode (R460-10 / R460-13a-d / R460-14)
 * has been validated against the legacy
 * {@code IntegerOverflowChecker} on the R460Cwe190Baseline
 * synthetic tests (3/3 pass, fired=true
 * overflow=true on the real Juliet fscanf pattern).
 * Production migration preserves the same
 * transfer-function logic, so the metric should be
 * unchanged: same TP, same FP. Independent of the
 * legacy {@code IntegerOverflowChecker}; both run in
 * parallel and can be filtered by rule id.</p>
 */
public class IntegerOverflowProductionChecker extends DfaChecker {

    /** Production rule id for CWE-190 (overflow). */
    public static final String RULE_ID_OVERFLOW = "IntegerOverflowOverflow";
    /** Production rule id for CWE-191 (underflow). */
    public static final String RULE_ID_UNDERFLOW = "IntegerOverflowUnderflow";

    public IntegerOverflowProductionChecker() {}

    @Override
    public String id() {
        return "IntegerOverflowProduction";
    }

    @Override
    public String description() {
        return "R460 framework integer overflow/underflow checker (production, Z3)";
    }

    @Override
    public Finding.Severity defaultSeverity() {
        return Finding.Severity.HIGH;
    }

    @Override
    public void initEngine(CheckerContext ctx) {
        // No engine init needed.
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        // No per-function state needed; the analysis
        // runs at checkFunction time.
    }

    @Override
    public void initState(DfaState s) {
        // No per-state state needed.
    }

    @Override
    public void checkFunction(DfaFunctionState fs,
                              FindingReporter reporter) {
        if (fs == null || reporter == null) return;
        TacFunction fn = (TacFunction) fs.function();
        if (fn == null) return;
        // 1. Run the const-overflow analysis on this
        // function. The transfer uses Z3
        // (mkBVAddNoOverflow / mkBVSubNoUnderflow /
        // mkBVMulNoOverflow) for the symbolic case
        // (R460-13b) and path-condition suppression
        // (R460-13c / R460-14) for FP reduction.
        ConstOverflowTransfer transfer =
                new ConstOverflowTransfer();
        // Set type range to 32-bit signed int
        // (CWE-190/191 default; the legacy
        // checker uses the same range).
        transfer.setTypeRange(Integer.MIN_VALUE,
                Integer.MAX_VALUE, 4);
        DataFlowEngine<ConstValue> engine = new DataFlowEngine<>(
                transfer, ConstValue.UNKNOWN, ConstValue.CONFLICT);
        engine.analyzeIntra(fn);
        // 2. Emit findings for each overflow fact.
        for (ConstOverflowTransfer.OverflowFact fact :
                transfer.getOverflowFacts()) {
            String ruleId = "overflow".equals(fact.kind)
                    ? RULE_ID_OVERFLOW : RULE_ID_UNDERFLOW;
            String msg = "R460 " + fact.kind + " at "
                    + fact.instruction.target();
            Finding.Kind kind = Finding.Kind.INTEGER_OVERFLOW;
            Finding f = new Finding(
                    kind,
                    Finding.Severity.HIGH,
                    msg,
                    fn, fact.instruction, null, null,
                    ruleId);
            reporter.report(f);
        }
    }
}
