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
package io.github.maijunsec.fathom.dfa.context;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import io.github.maijunsec.fathom.dfa.cg.CallSite;
import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;
import io.github.maijunsec.fathom.tac.ir.TacFunction;

/**
 * R29: runs "bottom-up summary" analysis on top of
 * {@link ContextSensitiveCallGraph}.
 *
 * <p>Driver algorithm (standard IFDS-style bottom-up):
 * <ol>
 *   <li>Start from leaf instances (RPO), compute a
 *       {@link FunctionSummary} for each instance.</li>
 *   <li>For each call site inside an instance: the caller's param taint
 *       combined with the callee's return summary yields the caller's
 *       taint flow at that call site.</li>
 *   <li>Summaries are cached by {@code (function, context) -> FunctionSummary}
 *       for reuse by later instances.</li>
 * </ol>
 *
 * <p>This is R29's orchestration layer. Checkers (TaintChecker, ...)
 * query summaries via {@link #summaryFor(GlobalFunctionId, ContextKey)},
 * then consume them inside their own intra-procedural analysis.
 */
public final class ContextSensitiveAnalyzer {

    private final ContextSensitiveCallGraph cscg;
    /** (function, context) -> summary. context=EMPTY matches the baseline. */
    private final Map<ContextSensitiveCallGraph.Instance, FunctionSummary> summaries =
            new LinkedHashMap<>();
    /** (function) -> instance list (used for dedup / reporting). */
    private final Map<GlobalFunctionId, List<ContextSensitiveCallGraph.Instance>>
            instancesByFunction = new LinkedHashMap<>();

    public ContextSensitiveAnalyzer(ContextSensitiveCallGraph cscg) {
        this.cscg = Objects.requireNonNull(cscg, "cscg");
    }

    public ContextSensitiveCallGraph graph() { return cscg; }

    public FunctionSummary summaryFor(GlobalFunctionId f, ContextKey ctx) {
        ContextSensitiveCallGraph.Instance key =
                new ContextSensitiveCallGraph.Instance(f, ctx == null ? ContextKey.EMPTY : ctx);
        return summaries.get(key);
    }

    public List<ContextSensitiveCallGraph.Instance> instancesOf(GlobalFunctionId f) {
        return instancesByFunction.getOrDefault(f, List.of());
    }

    /**
     * Run one bottom-up summary composition. For every instance, invokes
     * {@link SummaryBuilder#build} based on its outgoing call sites,
     * producing a summary that is then cached.
     *
     * <p>This class does not do intra-procedural analysis itself -- it
     * only handles the "scheduling": checkers query summaries via
     * {@link #summaryFor} and decide themselves how to consume them. This
     * preserves all R28 checker logic, only inserting summary queries at
     * inter-procedural boundaries.
     */
    public void run() {
        // R260: the summary is a property of the function body, not
        // of the call chain, so it is computed once per function and
        // shared by that function's instances. Before R260 every
        // instance got an EMPTY summary, which made every summary
        // query answer "no" and left k-CFA with no observable effect.
        Map<GlobalFunctionId, FunctionSummary> byFunction = new LinkedHashMap<>();
        for (ContextSensitiveCallGraph.Instance inst : cscg.allInstances()) {
            // record: under which contexts does each function have an instance?
            instancesByFunction.computeIfAbsent(inst.function(), k -> new ArrayList<>())
                    .add(inst);
            FunctionSummary sum = byFunction.computeIfAbsent(inst.function(), id -> {
                TacFunction body = cscg.baseGraph().store()
                        .function(id).orElse(null);
                return SummaryBuilder.build(body);
            });
            summaries.putIfAbsent(inst, sum);
        }
    }

    /** Inter-procedural taint-flow query: at a call site, does the caller pick
     *  up the callee's return flow? */
    public boolean flowsThroughCall(CallSite callSite, ContextKey callerCtx, int paramIdx) {
        GlobalFunctionId callee = callSite.callee();
        ContextKey calleeCtx = callerCtx.push(callSite.caller(), cscg.config().k());
        FunctionSummary calleeSum = summaryFor(callee, calleeCtx);
        if (calleeSum == null) return false;
        // simplified: the callee summary contains return-from-param[paramIdx] -> return param taint
        for (FunctionSummary.Rule r : calleeSum.rulesWithOrigin("return-from-param")) {
            if (r.output.equals("return") && r.inputs.contains("param_" + paramIdx)) {
                return true;
            }
        }
        return false;
    }
}
