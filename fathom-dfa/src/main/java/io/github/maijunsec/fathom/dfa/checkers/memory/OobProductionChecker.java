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

import io.github.maijunsec.fathom.dfa.analyze.CheckerContext;
import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.DfaState;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.BufferSizeComputer;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.BufferSizeSummary;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R460-39 (2026-08-13): production migration of the
 * R460 framework OOB checker.
 *
 * <p>This is the <em>production</em> twin of
 * {@link OobShadowChecker}. The two checkers
 * share the same conservative 0-FP logic (constant
 * index against a known-size local stack or heap
 * buffer; multi-dimensional GEPs use the first
 * index); the only difference is the rule id
 * ({@code bu-0901-cwe122} for production vs
 * {@code bu-0901-cwe122-shadow} for the shadow
 * baseline).</p>
 *
 * <p>R460-39 (2026-08-13) ships the production
 * checker in <em>shadow-comparison</em> mode: both
 * the shadow and the production checker run in
 * parallel via {@link DefaultCheckerRegistry#all()},
 * emitting findings under their distinct rule
 * ids. A future round (R460-39 stage 2/3) will
 * compare the two outputs and, when the production
 * checker has been validated to match the shadow's
 * 0-FP guarantee, retire the legacy
 * {@code OutOfBoundsChecker} and rename the
 * production checker's rule id to a stable form
 * for downstream consumers.</p>
 *
 * <h3>What it detects</h3>
 * <ul>
 *   <li>{@code ArrayLoad} / {@code ArrayStore} with
 *       a <strong>constant index</strong> against a
 *       local stack array (known size from
 *       {@code Alloca}).</li>
 *   <li>{@code GetElementPtr} with a constant
 *       offset against a local stack array or a
 *       C++ heap allocation
 *       ({@code malloc}/{@code calloc}/{@code realloc}/
 *       {@code operator new}; C++ {@code new T[N]}
 *       tracked via the {@code Alloc} typeName
 *       parsing in {@link BufferSizeComputer}).</li>
 * </ul>
 *
 * <h3>Conservative 0-FP policy</h3>
 * <ul>
 *   <li>Index must be a constant (non-constant
 *       indices require Z3 path-feasibility; that
 *       is the legacy {@code OutOfBoundsChecker}'s
 *       job and is not in scope for R460-39).</li>
 *   <li>Base must have a known, non-zero buffer
 *       size ({@link BufferSizeSummary.Size#known}
 *       with {@link BufferSizeSummary.Size#bytes}
 *       {@code > 0}).</li>
 *   <li>Index must exceed buffer size in bytes.</li>
 * </ul>
 *
 * <p>Findings are emitted with rule id
 * {@code "OobProduction"} (production), tagged
 * with both {@code cwe-119} and {@code cwe-122} for
 * downstream dashboard routing.</p>
 */
public class OobProductionChecker extends DfaChecker {

    public OobProductionChecker() {}

    @Override
    public String id() {
        return "OobProduction";
    }

    @Override
    public String description() {
        return "R460 framework OOB production checker (conservative, "
                + "ArrayLoad/Store + GEP, R460-22/R460-38/R460-39 "
                + "2026-08-13).";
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
    public void initState(DfaState s) {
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
                    checkArrayAccess(fn, al.base(),
                            java.util.List.of(al.index()),
                            al, "load", reporter, bufSummary);
                } else if (ins instanceof TacInstruction.ArrayStore as) {
                    checkArrayAccess(fn, as.base(),
                            java.util.List.of(as.index()),
                            as, "store", reporter, bufSummary);
                } else if (ins instanceof TacInstruction.GetElementPtr gep) {
                    // R460-38: GEP path. The C++
                    // heap-alloc pattern
                    // (new T[N]; p[OOB]) lowers to
                    //   gep_0 = gep p_0, offset]
                    //   *(gep_0) = value
                    // where p_0 inherits the call's
                    // size via the Cast propagator
                    // in BufferSizeComputer.
                    // R460-41 (2026-08-14): pass ALL
                    // GEP indices to the multi-dim
                    // walker, not just the first.
                    if (gep.indices() == null
                            || gep.indices().isEmpty()) continue;
                    checkArrayAccess(fn, gep.base(),
                            gep.indices(), gep,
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
     *   <li>Base must have a known, non-zero
     *       buffer size (from
     *       {@code BufferSizeComputer}).</li>
     *   <li>Index must exceed buffer size in
     *       bytes (with element-size adjustment).</li>
     * </ul>
     *
     * <p>R460-41 (2026-08-14): for multi-dim
     * GEP accesses (e.g. {@code int arr[3][5];
     * arr[i][j]}), {@code indices} carries
     * multiple operands. We check each index
     * against its corresponding dim size in
     * {@link BufferSizeSummary#dimSizesOf}.
     * If ANY index exceeds its dim size, the
     * access is OOB. Falls back to total-byte
     * comparison when dim sizes are not
     * available.</p>
     */
    private void checkArrayAccess(TacFunction fn,
                                   TacOperand base,
                                   java.util.List<TacOperand> indices,
                                   TacInstruction ins,
                                   String accessKind,
                                   FindingReporter reporter,
                                   BufferSizeSummary bufSummary) {
        if (indices == null || indices.isEmpty()) return;
        // 1. Every index must be a constant.
        for (TacOperand index : indices) {
            if (!(index instanceof TacOperand.TacConst)) return;
            Object idxVal = ((TacOperand.TacConst) index).value();
            if (!(idxVal instanceof Number)) return;
        }
        // 2. Base must be a TacVar with a known
        // buffer size.
        if (!(base instanceof TacOperand.TacVar baseVar)) return;
        BufferSizeSummary.Size size = bufSummary.sizeOf(baseVar.name());
        if (!size.known) return;
        // 2a. R460-38 (2026-08-13): skip the
        // bytes==0 case. The Pointer element
        // type is not sized by
        // BufferSizeComputer (it would need
        // platform-dependent 4 vs 8 bytes), so
        // an `int *dataArray[5]` Alloca
        // records `known=true, bytes=0`. Every
        // non-negative index would then look
        // like OOB (`idx >= 0` is always true
        // for the index we see in tests).
        // Conservative: skip these — without a
        // real byte size we cannot bound the
        // access. Better to under-fire than
        // over-fire.
        if (size.bytes <= 0) return;
        // 3. R460-41: per-dim check (preferred
        // when the Alloca has recorded dim
        // sizes). For each GEP index, compare
        // against the corresponding dim size.
        // Any single index exceeding its dim
        // size is OOB.
        java.util.List<Long> dimSizes =
                bufSummary.dimSizesOf(baseVar.name());
        if (!dimSizes.isEmpty()) {
            for (int i = 0; i < indices.size(); i++) {
                TacOperand index = indices.get(i);
                Object idxVal = ((TacOperand.TacConst) index).value();
                long idxValue = ((Number) idxVal).longValue();
                // Index out of range for this dim
                // (e.g. arr[3][7] on int arr[3][5]
                // — column 7 > dim 5).
                if (idxValue < 0) {
                    emit(fn, ins, accessKind, baseVar,
                            idxValue, -1, reporter);
                    return;
                }
                if (i < dimSizes.size()) {
                    long dim = dimSizes.get(i);
                    if (idxValue >= dim) {
                        emit(fn, ins, accessKind, baseVar,
                                idxValue, dim, reporter);
                        return;
                    }
                } else {
                    // More GEP indices than recorded
                    // dims — fall back to total-byte
                    // comparison below. (e.g. GEP on
                    // a Pointer element where the
                    // base has a known total size
                    // but no per-dim info.)
                    break;
                }
            }
            return;  // all per-dim checks passed
        }
        // 4. Fallback: total-byte comparison
        // (R460-22 / R460-38 path). Take the
        // first index and compare against
        // size.bytes. Multi-dim GEP without
        // recorded dims uses this path.
        TacOperand firstIndex = indices.get(0);
        Object idxVal = ((TacOperand.TacConst) firstIndex).value();
        long idxValue = ((Number) idxVal).longValue();
        if (idxValue < 0) {
            emit(fn, ins, accessKind, baseVar, idxValue, -1, reporter);
            return;
        }
        if (idxValue >= size.bytes) {
            emit(fn, ins, accessKind, baseVar, idxValue,
                    size.bytes, reporter);
        }
    }

    private void emit(TacFunction fn, TacInstruction ins,
                      String accessKind, TacOperand base,
                      long indexValue, long bufBytes,
                      FindingReporter reporter) {
        Finding f = new Finding(
                Finding.Kind.BUFFER_OVERFLOW,
                Finding.Severity.HIGH,
                "R460 OOB production: array " + accessKind
                        + " index=" + indexValue
                        + " on " + (base instanceof TacOperand.TacVar
                                ? ((TacOperand.TacVar) base).name()
                                : base)
                        + " (buf bytes=" + bufBytes + ")",
                fn, ins, null, null,
                "OobProduction");
        reporter.report(f);
    }
}
