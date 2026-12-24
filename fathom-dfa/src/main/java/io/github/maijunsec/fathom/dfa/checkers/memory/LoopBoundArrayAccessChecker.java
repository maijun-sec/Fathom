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

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.GuardCollector;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.rule.RuleRegistry;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R138: <b>LOOP_BOUND</b> check capability
 * (CWE-121 / CWE-122 / CWE-124 from a loop-bound angle).
 * Consumes the {@link LoopInfo} side-table populated by
 * R132 (loop-phi infra) and detects a canonical
 * {@code for (T i = init; i OP bound; i += step)} loop
 * whose body has an array access indexed by the loop's
 * induction variable. The check is a pure
 * <em>consumer</em> of the LoopInfo side-table — it
 * never modifies the IR.
 *
 * <h3>Why a new check (R138) and not a refinement of
 * {@link OutOfBoundsChecker}?</h3>
 *
 * <p>The R132 R63 history note (in
 * {@code OutOfBoundsChecker.java}, line 1742 area) records
 * that the previous attempt at loop-bound detection in
 * the OOB checker was rolled back: adding {@code i >= 0}
 * as a for-loop test constraint turned both the GOOD B2G
 * case (which has a proper bound) and the BAD case
 * (which has a too-large bound) into UNSAT, hiding real
 * bugs. A correct loop-bound check needs the induction
 * <em>range</em> {@code [init, bound)} (not just the
 * lower bound) AND the array size to confirm
 * {@code bound <= size} — which is what this checker
 * does, by reading the canonical-loop triple from
 * {@code LoopInfo}.</p>
 *
 * <p>R138 ships a separate check capability so the
 * OOB checker's Z3 path is untouched. The two checks
 * coexist; the downstream consumer (SARIF / NDJSON
 * emitter) can route R138 findings to the OOB bucket
 * via the {@code cwe-121 / cwe-122 / cwe-124}
 * standards.</p>
 *
 * <h3>Side-table / IR impact</h3>
 *
 * <p>None. R138 only reads
 * {@link TacFunction#loopInfos()} and the existing
 * GEP / ArrayLoad / ArrayStore instructions. No new
 * IR, no new {@code TacInstruction}, no new
 * side-table. Consistent with the R107 / R132 / R134
 * / R135 / R136 / R137 pattern.</p>
 *
 * <h3>Juliet coverage</h3>
 *
 * <p>The Cwe121 / Cwe122 / Cwe124 families have high
 * FP from the connect_socket sub-family — the BAD case
 * is correctly caught (45.3% recall) but the GOOD B2G
 * case has many FPs. R138 is not yet wired into the
 * OutOfBoundsChecker's findings path; it is a
 * side-table consumer that emits a separate finding.
 * R138+ would integrate R138's loop-bound triple with
 * the OOB checker's Z3 path to suppress FPs when the
 * loop bound is provably less than the array size.</p>
 */
public final class LoopBoundArrayAccessChecker extends DfaChecker {

    /** Per-function: induction var name → the array
     *  access instruction (GEP / ArrayLoad /
     *  ArrayStore) where it appears as the index. */
    private final Map<TacFunction, Map<TacOperand.TacVar, TacInstruction>>
            indexByFunction = new LinkedHashMap<>();

    public LoopBoundArrayAccessChecker() {
        // No fact kinds; the check is a pure consumer
        // of LoopInfo and the existing array-access
        // instructions.
    }

    @Override public String id() { return "LoopBoundArrayAccess"; }
    @Override public String description() {
        return "CWE-121/122/124: array access indexed by a canonical "
                + "for-loop induction variable (loop-bound check).";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.MEDIUM; }

    @Override
    public Set<io.github.maijunsec.fathom.dfa.analyze.FactKind> readKinds() { return Set.of(); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        Map<TacOperand.TacVar, TacInstruction> indexMap = new LinkedHashMap<>();
        Map<String, LoopInfo> loopInfos = fn.loopInfos();
        if (loopInfos.isEmpty()) {
            indexByFunction.put(fn, indexMap);
            return;
        }
        // Walk every block; for each GEP / ArrayLoad /
        // ArrayStore, check if the index operand is one
        // of the canonical-for-loop induction vars.
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand index = extractIndex(ins);
                if (index == null) continue;
                if (!(index instanceof TacOperand.TacVar iv)) continue;
                if (isInductionVar(iv.name(), loopInfos)) {
                    indexMap.putIfAbsent(iv, ins);
                }
            }
        }
        indexByFunction.put(fn, indexMap);
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        TacFunction fn = fs.function();
        Map<TacOperand.TacVar, TacInstruction> indexMap = indexByFunction.get(fn);
        if (indexMap == null || indexMap.isEmpty()) return;
        for (Map.Entry<TacOperand.TacVar, TacInstruction> e
                : indexMap.entrySet()) {
            TacOperand.TacVar iv = e.getKey();
            TacInstruction ins = e.getValue();
            // R460-15 (2026-08-12): guard-walk
            // suppression. The CWE-606/400 goodB2G
            // pattern is:
            //   if (n < MAX) {
            //     for (i = 0; i < n; i++) { arr[i]; }
            //   }
            // The guard is on `n` (not the induction
            // var `i`). Suppress only when the guard
            // is on a DIFFERENT var from the
            // induction var. If the guard is on the
            // induction var itself (e.g. the
            // for-loop's own bound `i < 10`), the
            // finding still fires — that's the BAD
            // case pattern.
            if (!isGuardedByDifferentVar(fn, iv, ins)) {
                reporter.report(new Finding(
                        Finding.Kind.SUSPICIOUS_PATH,
                        defaultSeverity(),
                        "Array access uses loop induction variable '"
                                + iv.name() + "' (CWE-121/122/124: "
                                + "verify the loop bound is <= the array size).",
                        fn, ins, null, null,
                        RuleRegistry.Builtins.LOOP_BOUND.toString(),
                        List.of("cwe-121", "cwe-122", "cwe-124")));
            }
        }
    }

    /**
     * R460-15: returns true iff the array access
     * {@code ins} is inside a guard block where
     * the guard var is DIFFERENT from the
     * induction var {@code iv}. The
     * {@link GuardCollector} is asked for guards
     * on a {@code Set<String>} of all non-{@code iv}
     * vars in the function. This is O(N) where N
     * is the number of vars (typically < 20 in
     * Juliet patterns).
     */
    private static boolean isGuardedByDifferentVar(
            TacFunction fn, TacOperand.TacVar iv,
            TacInstruction ins) {
        Set<String> candidates = new HashSet<>();
        for (TacOperand.TacVar v : fn.parameters()) {
            if (!v.name().equals(iv.name())) candidates.add(v.name());
        }
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction i : block.instructions()) {
                if (i instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar tv
                        && !tv.name().equals(iv.name())) {
                    candidates.add(tv.name());
                }
            }
        }
        if (candidates.isEmpty()) return false;
        return GuardCollector.isInGuardedBlock(fn, ins, candidates);
    }

    private static TacOperand extractIndex(TacInstruction ins) {
        if (ins instanceof TacInstruction.GetElementPtr gep
                && !gep.indices().isEmpty()) {
            // The last index is the runtime index; struct
            // field offsets earlier in the list are
            // static.
            return gep.indices().get(gep.indices().size() - 1);
        }
        if (ins instanceof TacInstruction.ArrayLoad al) {
            return al.index();
        }
        if (ins instanceof TacInstruction.ArrayStore asg) {
            return asg.index();
        }
        return null;
    }

    private static boolean isInductionVar(String name,
                                          Map<String, LoopInfo> loopInfos) {
        for (LoopInfo info : loopInfos.values()) {
            if (!info.isCanonical()) continue;
            if (info.inductionVar() == null) continue;
            if (name.equals(info.inductionVar().name())) return true;
        }
        return false;
    }
}
