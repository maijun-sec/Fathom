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
package io.github.maijunsec.fathom.dfa.checkers.taint;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.Fact;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintCrossFunctionAnalyzer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintFlowTransfer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintShadowComparator;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintSourceScanner;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.TaintValue;
import io.github.maijunsec.fathom.dfa.cg.GlobalCallGraphBuilder;
import io.github.maijunsec.fathom.dfa.store.InMemoryGlobalTACStore;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;
import io.github.maijunsec.fathom.tac.translate.TacBuilder;
import io.github.maijunsec.fathom.dfa.analyze.SinkFamilyRegistry;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.DataFlowEngine;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R460-11 (2026-08-12): DfaChecker that uses the R460
 * framework to detect taint flows.
 *
 * <p>This is a <em>shadow</em> checker — it does not
 * replace the legacy {@code TaintChecker}. It runs
 * alongside the legacy checker (when registered),
 * using the Cooddy-style
 * {@link TaintCrossFunctionAnalyzer} + {@link TaintFlowTransfer}
 * + {@link TaintSourceScanner} to detect taint flows.
 * Findings are emitted with a different rule id
 * ({@code "TaintShadow"}) so they can be
 * filtered out of the production pipeline.</p>
 *
 * <h3>Conservative mode</h3>
 *
 * <p>By default, this checker is <em>off</em> — it
 * must be explicitly registered to run. The
 * production {@code TaintChecker} continues to
 * emit findings unchanged. This means the
 * production Juliet metric is preserved while
 * the R460 framework's findings are available for
 * comparison.</p>
 *
 * <h3>How it works</h3>
 *
 * <ol>
 *   <li>{@link #initEngine} — initialize the R460
 *       source scanner from the default
 *       {@code SinkFamilyRegistry}.</li>
 *   <li>{@link #checkFunction} — run
 *       {@link TaintCrossFunctionAnalyzer} on the
 *       function. For each sink call (per the
 *       legacy {@code taint.sinks} family), check
 *       if the call's arg is tainted per the
 *       framework. If so, emit a shadow finding.</li>
 * </ol>
 */
public class TaintShadowChecker extends DfaChecker {

    private Set<String> sourceFamily;
    private Set<String> sinkFamily;
    private TaintFlowTransfer taintTransfer;

    public TaintShadowChecker() {
        taintTransfer = new TaintFlowTransfer();
    }

    @Override
    public String id() {
        return "TaintShadow";
    }

    @Override
    public String description() {
        return "R460 framework shadow taint checker (conservative)";
    }

    @Override
    public Finding.Severity defaultSeverity() {
        return Finding.Severity.HIGH;
    }

    @Override
    public void initEngine(CheckerContext ctx) {
        if (ctx == null) return;
        sourceFamily = TaintSourceScanner.defaultSources();
        sinkFamily = SinkFamilyRegistry.defaults()
                .family("taint.sinks");
    }

    @Override
    public void initFunction(DfaFunctionState fs) {
        // No per-function state needed; the analyzer
        // builds the per-function facts.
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
        // For shadow mode, we don't have the full
        // program set here. Run the analyzer on
        // just this function (intra-fn mode).
        Map<TacOperand.TacVar, TaintValue> sourceInit =
                TaintSourceScanner.scan(fn, sourceFamily);
        io.github.maijunsec.fathom.dfa.analyze.dataflow.DataFlowEngine<TaintValue>
                engine = new io.github.maijunsec.fathom.dfa.analyze.dataflow.DataFlowEngine<>(
                        taintTransfer, TaintValue.TOP, TaintValue.BOTTOM);
        Map<TacOperand.TacVar, TaintValue> facts =
                engine.analyzeIntra(fn, sourceInit);
        // Walk the function's calls; if any is a sink
        // and has a tainted arg, emit a shadow finding.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                if (!(call.function() instanceof TacOperand.TacVar tv)) {
                    continue;
                }
                String calleeName = bareCalleeName(tv.name());
                if (calleeName == null || sinkFamily == null) continue;
                if (!sinkFamily.contains(calleeName)) continue;
                // Found a sink. Check each arg.
                for (int i = 0; i < call.arguments().size(); i++) {
                    TacOperand arg = call.arguments().get(i);
                    if (!(arg instanceof TacOperand.TacVar argVar)) continue;
                    TaintValue v = facts.get(argVar);
                    if (v == null) {
                        // Name-only fallback
                        for (Map.Entry<TacOperand.TacVar, TaintValue> e :
                                facts.entrySet()) {
                            if (e.getKey().name().equals(argVar.name())) {
                                v = e.getValue();
                                break;
                            }
                        }
                    }
                    if (v != null && v.isTainted()) {
                        Finding f = new Finding(
                                Finding.Kind.TAINT_FLOW,
                                Finding.Severity.HIGH,
                                "R460 shadow: taint at "
                                        + calleeName + " arg " + i
                                        + " (var " + argVar.name() + ")",
                                fn, ins, null, null,
                                "TaintShadow");
                        reporter.report(f);
                    }
                }
            }
        }
    }

    private static String bareCalleeName(String n) {
        if (n == null) return null;
        int i = n.length() - 1;
        while (i >= 0 && Character.isDigit(n.charAt(i))) i--;
        String base = n.substring(0, i + 1);
        if (base.endsWith("_")) {
            base = base.substring(0, base.length() - 1);
        }
        return base;
    }
}
