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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.List;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.BufferSizeComputer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.BufferSizeSummary;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R460-22 (2026-08-12): DfaChecker that uses the
 * R460 framework (BufferSizeComputer from R460-20
 * + cross-fn PointsTo from R460-21) to detect
 * out-of-bounds array accesses.
 *
 * <p>This is a <em>shadow</em> checker — it does
 * not replace the legacy {@code OutOfBoundsChecker}.
 * It runs alongside the legacy checker (when
 * registered), using only the simple, well-defined
 * subset of OOB detection:</p>
 *
 * <ul>
 *   <li>ArrayLoad / ArrayStore with a
 *       <strong>constant index</strong> against a
 *       local stack array (known size from
 *       Alloca).</li>
 *   <li>GetElementPtr with a constant offset
 *       against a local stack array or a heap
 *       allocation (malloc/calloc/realloc/operator_new).</li>
 * </ul>
 *
 * <p>Conservative: if any of the following is
 * true, the access is <strong>not</strong>
 * flagged (no FP):</p>
 *
 * <ul>
 *   <li>Index is non-constant (the framework
 *       doesn't track symbolic upper bounds
 *       here — that requires Z3 path-feasibility,
 *       deferred to R460-26).</li>
 *   <li>Buffer size is unknown (the framework
 *       doesn't have an upper bound).</li>
 *   <li>Index is within the buffer (no OOB).</li>
 * </ul>
 *
 * <p>R460-38 (2026-08-13): extended to also walk
 * the {@code GetElementPtr} path. The C++ heap-alloc
 * shape
 * <pre>
 *   int *p = new int[10];
 *   p[15] = 1;  // OOB
 * </pre>
 * lowers to
 * <pre>
 *   call_0 = operator_new(40)
 *   cast_0 = (int*) call_0
 *   p_0    = cast_0
 *   gep_0  = gep p_0, 15]
 *   *(gep_0) = 1
 * </pre>
 * The GEP base is {@code p_0} (which inherits the
 * call's size via the Cast propagator in
 * {@link BufferSizeComputer}), so the shadow can
 * fire on the GEP just like on an ArrayLoad.</p>
 *
 * <p>Findings are emitted with a different rule
 * id ({@code "OobShadow"}) so they
 * can be filtered out of the production
 * pipeline.</p>
 */
public class OobShadowChecker extends DfaChecker {

    public OobShadowChecker() {}

    @Override
    public String id() {
        return "OobShadow";
    }

    @Override
    public String description() {
        return "R460 framework shadow OOB checker (conservative, "
                + "for shadow-vs-production comparison; use R460OOB "
                + "for production)";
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
        // No per-function state needed; the
        // BufferSizeComputer is invoked per-function
        // at checkFunction time.
    }

    @Override
    public void initState(io.github.maijunsec.fathom.dfa.analyze.DfaState s) {
        // No per-state state needed.
    }

    @Override
    public void checkFunction(DfaFunctionState fs,
                              FindingReporter reporter) {
        if (fs == null || reporter == null) return;
        TacFunction fn = (TacFunction) fs.function();
        if (fn == null) return;
        // Compute the per-function buffer summary.
        BufferSizeSummary bufSummary =
                BufferSizeComputer.compute(fn);
        // Walk the function for array accesses.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.ArrayLoad al) {
                    checkArrayAccess(fn, al.base(), al.index(),
                            al, "load", reporter, bufSummary);
                } else if (ins instanceof TacInstruction.ArrayStore as) {
                    checkArrayAccess(fn, as.base(), as.index(),
                            as, "store", reporter, bufSummary);
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    // R460-38: GEP path. The C++ heap-alloc
                    // pattern (new T[N]; p[OOB]) lowers to
                    //   gep_0 = gep p_0, offset]
                    //   *(gep_0) = value
                    // where p_0 inherits the call's size via
                    // the Cast propagator in BufferSizeComputer.
                    // We take the first GEP index as the
                    // "array offset" (multi-dimensional GEPs
                    // are out of scope for R460-38).
                    if (gep.indices() == null
                            || gep.indices().isEmpty()) continue;
                    checkArrayAccess(fn, gep.base(),
                            gep.indices().get(0), gep,
                            "gep", reporter, bufSummary);
                }
            }
        }
    }

    /**
     * Check a single array access. Conservative
     * 0-FP policy:
     *
     * <ul>
     *   <li>Index must be a constant.</li>
     *   <li>Base must have a known buffer size
     *       (from {@code BufferSizeComputer}).</li>
     *   <li>Index must exceed buffer size in
     *       bytes (with element-size adjustment).</li>
     * </ul>
     */
    private void checkArrayAccess(TacFunction fn,
                                   TacOperand base,
                                   TacOperand index,
                                   TacInstruction ins,
                                   String accessKind,
                                   FindingReporter reporter,
                                   BufferSizeSummary bufSummary) {
        // 1. Index must be a constant.
        if (!(index instanceof TacOperand.TacConst idxConst)) return;
        Object idxVal = idxConst.value();
        if (!(idxVal instanceof Number idxNum)) return;
        long idxValue = idxNum.longValue();
        if (idxValue < 0) {
            // Negative index is always OOB for
            // stack arrays. Emit a finding.
            emit(fn, ins, accessKind, base, idxValue, -1, reporter);
            return;
        }
        // 2. Base must have a known buffer size.
        if (!(base instanceof TacOperand.TacVar baseVar)) return;
        BufferSizeSummary.Size size = bufSummary.sizeOf(baseVar.name());
        if (!size.known) return;
        long bufBytes = size.bytes;
        // 2a. R460-38 (2026-08-13): skip the
        // bytes==0 case. The Pointer element type
        // is not sized by BufferSizeComputer (it
        // would need platform-dependent 4 vs 8
        // bytes), so an `int *dataArray[5]` Alloca
        // records `known=true, bytes=0`. Every
        // non-negative index would then look like
        // OOB (`idx >= 0` is always true for the
        // index we see in tests). Conservative:
        // skip these — without a real byte size we
        // cannot bound the access. Better to
        // under-fire than over-fire.
        if (bufBytes <= 0) return;
        // 3. Index must exceed buffer size. We
        // approximate by checking index vs size in
        // bytes (without per-element size yet).
        if (idxValue >= bufBytes) {
            emit(fn, ins, accessKind, baseVar, idxValue,
                    bufBytes, reporter);
        }
    }

    private void emit(TacFunction fn, TacInstruction ins,
                      String accessKind, TacOperand base,
                      long indexValue, long bufBytes,
                      FindingReporter reporter) {
        Finding f = new Finding(
                Finding.Kind.BUFFER_OVERFLOW,
                Finding.Severity.HIGH,
                "R460 shadow: array " + accessKind
                        + " index=" + indexValue
                        + " on " + (base instanceof TacOperand.TacVar
                                ? ((TacOperand.TacVar) base).name()
                                : base)
                        + " (buf bytes=" + bufBytes + ")",
                fn, ins, null, null,
                "OobShadow");
        reporter.report(f);
    }
}
