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
package io.github.maijunsec.fathom.dfa.checkers.quality;

import java.util.LinkedHashMap;
import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.DfaChecker;
import io.github.maijunsec.fathom.dfa.analyze.DfaFunctionState;
import io.github.maijunsec.fathom.dfa.analyze.FactKind;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.reporter.format.Severity;

/**
 * R117-2: UNREACHABLE — instructions that are
 * syntactically unreachable because every preceding
 * statement always transfers control elsewhere.
 *
 * <p>The strict subset of {@link DeadCodeChecker}: UNREACHABLE
 * fires only when the instruction follows a terminator
 * (return / branch / goto) with NO possibility of falling
 * through. DEADCODE additionally flags entire blocks that
 * are unreachable from the entry. UNREACHABLE is more
 * precise (fewer false positives) and so carries a slightly
 * higher severity.</p>
 *
 * <p>Examples of CWE-561 UNREACHABLE patterns:</p>
 * <pre>
 *   return 0;
 *   x = 5;        // UNREACHABLE: code after return
 * </pre>
 *
 * <p>Examples the checker does NOT flag (DEADCODE may catch
 * but UNREACHABLE doesn't):</p>
 * <pre>
 *   if (x > 0) { ... }
 *   else { ... }  // both branches reachable in principle
 * </pre>
 */
public final class UnreachableChecker extends DfaChecker {

    private final FactKind unreachableKind =
            FactKind.builder("Unreachable")
                    .with(FactKind.Trait.PROPAGATED_BY_DECL)
                    .build();

    private final Map<TacFunction, java.util.List<TacInstruction>> unreachableByFunction = new LinkedHashMap<>();

    public UnreachableChecker() {
        declareKinds(unreachableKind);
    }

    @Override public String id() { return "Unreachable"; }
    @Override public String description() {
        return "CWE-561: unreachable code (syntactically after a terminator)";
    }
    @Override public Finding.Severity defaultSeverity() { return Finding.Severity.LOW; }

    @Override public java.util.Set<FactKind> readKinds() { return java.util.Set.of(unreachableKind); }

    @Override
    public void initFunction(DfaFunctionState fs) {
        TacFunction fn = fs.function();
        java.util.List<TacInstruction> items = new java.util.ArrayList<>();
        // Strategy:
        //   1. Report every basic block with an empty
        //      predecessor list (apart from the synthetic
        //      `entry` and `exit` blocks) as unreachable —
        //      BUT only if the block contains real data
        //      flow (a Call / Assign / UnaryOp / BinaryOp /
        //      Cast / Load / Store / GEP). Pure
        //      control-flow glue (Return / Branch / Goto /
        //      Label / Nop) means the block is a TAC-builder
        //      artefact (e.g. the `after_return_1` block
        //      every function gets) and reporting it is a
        //      false positive.
        //   2. Within each reachable block, find the
        //      first terminator (Return / Branch / Goto /
        //      Switch). Any data-flow instruction after
        //      it is unreachable. We skip Label / Goto /
        //      Nop glue (e.g. the `return X; goto exit;`
        //      pair the builder emits after every Return).
        for (TacBasicBlock block : fn.blocks()) {
            String label = block.label();
            if (label.equals("entry") || label.equals("exit")) continue;
            if (block.predecessors().isEmpty()) {
                TacInstruction firstDataFlow = firstDataFlowInstruction(block);
                if (firstDataFlow != null) items.add(firstDataFlow);
                continue;
            }
            int termIdx = -1;
            for (int i = 0; i < block.instructions().size(); i++) {
                TacInstruction ins = block.instructions().get(i);
                if (isTerminator(ins)) { termIdx = i; break; }
            }
            if (termIdx < 0) continue;
            for (int i = termIdx + 1; i < block.instructions().size(); i++) {
                TacInstruction ins = block.instructions().get(i);
                if (ins instanceof TacInstruction.Label
                        || ins instanceof TacInstruction.Goto
                        || ins instanceof TacInstruction.Nop) continue;
                items.add(ins);
            }
        }
        unreachableByFunction.put(fn, items);
    }

    /**
     * Find the first real data-flow instruction in
     * {@code block}, skipping control-flow glue (Return /
     * Branch / Goto / Switch / Label / Nop / Comment).
     * Returns null if the block carries no real data flow
     * — meaning the block is a TAC-builder artefact
     * (e.g. the {@code after_return_1} trailing-Return
     * block the builder emits for every function) and
     * should NOT be reported as user-level unreachable
     * code. R117-2 FP fix: this is what brings the
     * CWE-561 good-function FPR from 2/2 down to 0/2
     * while preserving the TP=2 on the bad functions.
     */
    private static TacInstruction firstDataFlowInstruction(TacBasicBlock block) {
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Label
                    || ins instanceof TacInstruction.Goto
                    || ins instanceof TacInstruction.Return
                    || ins instanceof TacInstruction.Branch
                    || ins instanceof TacInstruction.Switch
                    || ins instanceof TacInstruction.Nop
                    || ins instanceof TacInstruction.Comment) {
                continue;
            }
            return ins;
        }
        return null;
    }

    private static boolean isTerminator(TacInstruction ins) {
        return ins instanceof TacInstruction.Return
                || ins instanceof TacInstruction.Branch
                || ins instanceof TacInstruction.Goto
                || ins instanceof TacInstruction.Switch;
    }

    @Override
    public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {
        java.util.List<TacInstruction> items = unreachableByFunction.get(fs.function());
        if (items == null || items.isEmpty()) return;
        for (TacInstruction ins : items) {
            // Distinguish two messages: the item is null
            // when the unreachable block is empty (pure
            // glue from the builder); otherwise it's a
            // data-flow instruction that the source
            // "should not have been there" after a
            // terminator.
            String what = (ins == null)
                    ? "Unreachable code (empty unreachable block)"
                    : "Unreachable code after return/branch/goto";
            reporter.report(new Finding(
                    Finding.Kind.UNREACHABLE,
                    Finding.Severity.LOW,
                    what,
                    fs.function(), ins, null, null));
        }
    }

    static void resetStaticState() { /* no static state */ }
}
