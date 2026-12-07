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
package org.fathom.dfa.checkers;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

/**
 * Per-function summary: "the SSA variable names known to be in state S at
 * the entry of each basic block".
 *
 * <p>Originally inlined in {@code NullPtrDereferenceChecker} v1.1.1;
 * v3 moved it here so every checker that needs path-sensitive
 * "X is not in state Y" reasoning can share one well-tested
 * implementation. The algorithm is a two-pass forward dataflow
 * analysis on the CFG: at every merge, the safe sets of the
 * predecessors are joined, then any Branch whose true or false
 * label targets the block contributes its guard condition.</p>
 *
 * <h2>How the safe-set is built</h2>
 *
 * <p>For each basic block B, the summary is built via two forward
 * passes over the CFG:</p>
 *
 * <ol>
 *   <li>Start from the union of the safe sets of all B's predecessors.</li>
 *   <li>For every basic block in the function whose terminator is a
 *       {@code Branch} targeting B (via either {@code trueLabel} or
 *       {@code falseLabel}), add the non-null variables implied by the
 *       branch condition.</li>
 * </ol>
 *
 * <p>The branch-condition pass deliberately walks <em>all</em> blocks
 * (not just the ones B's {@code successors()}-reported predecessors),
 * because the TAC builder often inserts intermediate merge blocks
 * between a Branch and its false target (e.g. {@code after_return_3}).
 * Those merge blocks are listed by {@code successors()} as predecessors
 * of the false target, but the null check lives on the Branch's parent
 * block, not on the merge block.</p>
 *
 * <h2>Predicate recognizer</h2>
 *
 * <p>The current {@link #extractNonNullFromCheck} accepts:</p>
 *
 * <ul>
 *   <li>{@code Branch(BinaryOp(NE, p, 0), T, F)} -- p is non-null on the
 *       T side; nothing on the F side.</li>
 *   <li>{@code Branch(BinaryOp(EQ, p, 0), T, F)} -- the mirror case.</li>
 * </ul>
 *
 * <p>More complex predicates (e.g. the bitwise {@code &} used by the
 * Juliet {@code binary_if} family) are deliberately <em>not</em> treated
 * as null-guard short-circuits: in C they do not short-circuit, so when
 * the LHS is null the RHS is still evaluated.</p>
 */
public final class SafeVarAnalysis {

    private SafeVarAnalysis() {}

    /**
     * Build a per-block "safe variables" map for {@code fn}. The returned
     * map is a defensive copy; callers mutating the sets do not affect
     * other callers.
     */
    public static Map<String, Set<String>> computeSafeByBlock(TacFunction fn) {
        Objects.requireNonNull(fn, "fn");
        Map<String, Set<String>> safe = new HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            safe.put(block.label(), new HashSet<>());
        }

        Map<String, List<TacBasicBlock>> predMap = new HashMap<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (String succ : block.successors()) {
                predMap.computeIfAbsent(succ, k -> new ArrayList<>()).add(block);
            }
        }

        for (TacBasicBlock block : fn.blocks()) {
            Set<String> newSafe = new HashSet<>();
            for (TacBasicBlock pred : predMap.getOrDefault(block.label(), List.of())) {
                newSafe.addAll(safe.getOrDefault(pred.label(), Set.of()));
            }
            for (TacBasicBlock pred : fn.blocks()) {
                if (pred.label().equals(block.label())) continue;
                TacInstruction term = findTerminator(pred);
                if (term instanceof TacInstruction.Branch br) {
                    Set<String> nn = null;
                    if (Objects.equals(br.trueLabel(), block.label())) {
                        nn = extractNonNullFromCheck(fn, br.condition(), true);
                    } else if (Objects.equals(br.falseLabel(), block.label())) {
                        nn = extractNonNullFromCheck(fn, br.condition(), false);
                    }
                    if (nn != null) newSafe.addAll(nn);
                }
            }
            safe.put(block.label(), newSafe);
        }
        return safe;
    }

    /**
     * If {@code cond} is a recognised null-check against a single
     * variable, return the set of variable names guaranteed non-null on
     * the requested side. Returns null if it is not a recognised
     * null-check pattern.
     */
    public static Set<String> extractNonNullFromCheck(TacFunction fn, TacOperand cond, boolean onTrue) {
        TacInstruction.BinaryOp bo = resolveBinaryOp(fn, cond);
        if (bo == null) return null;
        TacOperand lhs = bo.left();
        TacOperand rhs = bo.right();
        if (!isNullLiteral(rhs)) {
            if (isNullLiteral(lhs)) {
                TacOperand tmp = lhs; lhs = rhs; rhs = tmp;
            } else {
                return null;
            }
        }
        if (!(lhs instanceof TacOperand.TacVar v)) return null;
        switch (bo.op()) {
            case NE: return onTrue ? Set.of(v.name()) : null;
            case EQ: return onTrue ? null : Set.of(v.name());
            default: return null;
        }
    }

    /** Find the terminator instruction of {@code block}: Branch, Goto, or Return. */
    public static TacInstruction findTerminator(TacBasicBlock block) {
        Objects.requireNonNull(block, "block");
        for (TacInstruction ins : block.instructions()) {
            if (ins instanceof TacInstruction.Branch
                    || ins instanceof TacInstruction.Goto
                    || ins instanceof TacInstruction.Return) {
                return ins;
            }
        }
        return null;
    }

    /**
     * Find the single BinaryOp that produces the value of {@code cond}.
     * Returns null if the operand is not a TacVar, or its def is not a
     * BinaryOp.
     */
    public static TacInstruction.BinaryOp resolveBinaryOp(TacFunction fn, TacOperand cond) {
        if (fn == null || !(cond instanceof TacOperand.TacVar v)) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return bo;
                }
            }
        }
        return null;
    }

    /**
     * Whether this operand is the literal "zero" -- C's convention for a
     * null pointer.
     */
    public static boolean isNullLiteral(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return false;
        Object v = c.value();
        return (v instanceof Long l && l == 0L)
                || (v instanceof Integer i && i == 0);
    }

    /**
     * R31: locate the unique def instruction of a {@link TacOperand.TacVar}
     * by walking every block/instruction in {@code fn} and matching the SSA
     * target name and version. Returns the first matching instruction
     * (Assign / UnaryOp / BinaryOp / GetElementPtr / Call / Invoke / Cast),
     * or null if not found.
     *
     * <p>Originally a private helper inside {@code NullPtrDereferenceChecker}
     * v2.4; R31 lifted it here so {@link NullSourceDetector} (and any future
     * checker that needs single-hop def-use resolution) can share one
     * well-tested implementation.</p>
     */
    public static TacInstruction findSingleDef(TacFunction fn, TacOperand.TacVar v) {
        Objects.requireNonNull(fn, "fn");
        Objects.requireNonNull(v, "v");
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign) {
                    TacOperand t = ((TacInstruction.Assign) ins).target();
                    if (t instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) t;
                } else if (ins instanceof TacInstruction.UnaryOp) {
                    TacOperand t = ((TacInstruction.UnaryOp) ins).target();
                    if (t instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) t;
                } else if (ins instanceof TacInstruction.BinaryOp) {
                    TacOperand t = ((TacInstruction.BinaryOp) ins).target();
                    if (t instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) t;
                } else if (ins instanceof TacInstruction.GetElementPtr) {
                    TacOperand t = ((TacInstruction.GetElementPtr) ins).target();
                    if (t instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) t;
                } else if (ins instanceof TacInstruction.Call) {
                    TacOperand t = ((TacInstruction.Call) ins).target();
                    if (t instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) t;
                } else if (ins instanceof TacInstruction.Invoke) {
                    TacOperand t = ((TacInstruction.Invoke) ins).target();
                    if (t instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) t;
                } else if (ins instanceof TacInstruction.Cast) {
                    TacOperand t = ((TacInstruction.Cast) ins).target();
                    if (t instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) t;
                }
                if (dst != null
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    return ins;
                }
            }
        }
        return null;
    }
}
