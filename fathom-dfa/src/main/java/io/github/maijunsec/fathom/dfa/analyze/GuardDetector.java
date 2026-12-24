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

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * Detects whether a given block is dominated by a guard that prevents a
 * value from taking on a "bad" value (e.g. 0 for a division, or an extreme
 * value for an integer overflow). TaintChecker (the {@code if (data < INT_MAX)}
 * form in CWE-78/134 B2G) and DivideByZeroChecker
 * (the {@code if (data != 0)} or {@code if (fabs(data) > epsilon)}
 * forms in CWE-369 B2G) both reach for this.
 *
 * <h2>What counts as a guard</h2>
 *
 * <p>A guard is a {@link TacInstruction.Branch} whose condition is a
 * {@link TacInstruction.BinaryOp} comparing a variable against a constant
 * with a "non-zero / in range" relational operator
 * ({@code NE}, {@code GT}, {@code GE}, {@code LT}, {@code LE}, as well as the
 * postfix {@code ==}/{@code !=} forms). The "safe" branch is the one where
 * the comparison is true; the "unsafe" branch is the false one. The caller
 * decides which side is which by passing in the label of the block it wants
 * to check (a guard returns true when the block lies on the safe side).</p>
 *
 * <p>The traversal is conservative: if a guard cannot be classified (e.g.
 * it's a compound comparison, or the condition contains an indirect call),
 * the result is "no guard", and the caller will report a finding. This is
 * sound — a missed guard causes a false positive, which is better than
 * over-classification causing a false negative.</p>
 */
public final class GuardDetector {

    private GuardDetector() {}

    /**
     * Walk back from {@code block} to the entry; if any predecessor block
     * ends in a Branch that guards {@code block} from {@code guardedVar}
     * taking on a "bad" value, return true. The {@code block} label is the
     * label of the block to check (i.e. the block containing the sink).
     */
    public static boolean isInGuardedBlock(TacFunction fn,
                                          TacBasicBlock block,
                                          String guardedVar) {
        java.util.Set<TacBasicBlock> visited = new java.util.HashSet<>();
        java.util.Deque<TacBasicBlock> worklist = new java.util.ArrayDeque<>();
        worklist.push(block);
        while (!worklist.isEmpty()) {
            TacBasicBlock cur = worklist.poll();
            if (cur == null || !visited.add(cur)) continue;
            for (String predLabel : cur.predecessors()) {
                TacBasicBlock pred = fn.block(predLabel);
                if (pred == null || !visited.add(pred)) continue;
                worklist.push(pred);
                if (branchIsGuard(pred, guardedVar, cur.label())) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Checks whether {@code pred} ends in a {@link TacInstruction.Branch}
     * whose condition is a {@link TacInstruction.BinaryOp} that guards
     * {@code guardedVar} from taking a bad value, and whose true successor
     * is {@code safeLabel} (i.e. the branch places the safe side on the
     * true path).
     *
     * <p>What counts as a "bad value" depends on the operator: {@code NE}
     * (data != 0), {@code GE} (data >= 0), {@code GT} (data > 0),
     * {@code LE} (data <= N), {@code LT} (data < N) all mark the true
     * branch as the variable's "safe side". The caller is responsible for
     * using an operator that matches the safety predicate of interest
     * (DBZ uses NE / GT).</p>
     *
     * <p>{@code guardedVar} can appear either directly as an operand of
     * the BinaryOp ({@code if (data != 0)}), or as the first-level
     * function-transform of an operand ({@code if (fabs(data) > 0.000001)}
     * — the TAC builder lowers the condition to
     * {@code binop = fabs(data) > 0.000001}, and we look one level into the
     * {@code fabs} call's argument list). One level of indirection is
     * enough for the Juliet CWE-369 {@code fabs} pattern; deeper
     * indirection is not supported and falls through to the "no guard"
     * default (sound — a missed guard causes a false positive, which is
     * better than mis-classification causing a false negative).</p>
     */
    public static boolean branchIsGuard(TacBasicBlock pred,
                                        String guardedVar,
                                        String safeLabel) {
        TacInstruction term = null;
        for (TacInstruction ins : pred.instructions()) {
            if (ins instanceof TacInstruction.Branch
                    || ins instanceof TacInstruction.Goto
                    || ins instanceof TacInstruction.Return) {
                term = ins;
            }
        }
        if (!(term instanceof TacInstruction.Branch b)) return false;
        if (!b.trueLabel().equals(safeLabel)) return false;
        // Find a BinaryOp in this block whose left/right operand
        // references guardedVar (directly or via one level of Call argument).
        TacInstruction.BinaryOp cond = null;
        for (TacInstruction ins : pred.instructions()) {
            if (!(ins instanceof TacInstruction.BinaryOp bo)) continue;
            if (operandReferencesVar(bo.left(), guardedVar, pred)
                    || operandReferencesVar(bo.right(), guardedVar, pred)) {
                cond = bo;
                break;
            }
        }
        if (cond == null) return false;
        io.github.maijunsec.fathom.tac.ir.BinaryOperator op = cond.op();
        return op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LE
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.GT
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.GE
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.NE
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.EQ;
    }

    /**
     * R25: does {@code op} reference {@code guardedVar}? The direct case is
     * {@code op instanceof TacVar && op.name() == guardedVar}. The indirect
     * case is {@code op instanceof TacVar} and the var is the target of some
     * {@link TacInstruction.Call} in this block, and the first argument of
     * that call is {@code guardedVar} (the {@code fabs(data)} pattern). One
     * level only.
     */
    private static boolean operandReferencesVar(TacOperand op,
                                                String guardedVar,
                                                TacBasicBlock block) {
        if (!(op instanceof TacOperand.TacVar v)) return false;
        if (v.name().equals(guardedVar)
                || v.name().startsWith(guardedVar + "_")) {
            return true;
        }
        // One level: the var is the target of some Call in this block, and
        // the call's first argument is guardedVar.
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Call c
                    && c.target() instanceof TacOperand.TacVar ct
                    && ct.name().equals(v.name())
                    && !c.arguments().isEmpty()
                    && c.arguments().get(0) instanceof TacOperand.TacVar a0
                    && (a0.name().equals(guardedVar)
                        || a0.name().startsWith(guardedVar + "_"))) {
                return true;
            }
        }
        return false;
    }
}
