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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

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
        if (!isNullLiteral(fn, rhs)) {
            if (isNullLiteral(fn, lhs)) {
                TacOperand tmp = lhs; lhs = rhs; rhs = tmp;
            } else {
                return null;
            }
        }
        if (!(lhs instanceof TacOperand.TacVar v)) return null;
        // R326: the fact is about the VALUE the check compared, so the
        // set holds the versioned name.  A re-binding gives the same
        // base name a new value, and the fact does not travel with the
        // name.
        switch (bo.op()) {
            case NE: return onTrue ? Set.of(v.toString()) : null;
            case EQ: return onTrue ? null : Set.of(v.toString());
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
        return isZeroConstant(c);
    }

    /**
     * Whether the constant is the numeric zero - C's null pointer.
     */
    private static boolean isZeroConstant(TacOperand.TacConst c) {
        Object v = c.value();
        return (v instanceof Long l && l == 0L)
                || (v instanceof Integer i && i == 0);
    }

    /**
     * R326: whether the operand IS the null pointer - the constant zero,
     * or a copy or a cast of it.
     *
     * <p>C spells the null pointer in three ways, and the TAC records
     * all three differently:</p>
     *
     * <ul>
     *   <li>{@code p == 0} - the operand is a {@code TacConst} holding
     *       zero;</li>
     *   <li>{@code p == NULL} - {@code NULL} is a macro, it expands to
     *       {@code ((void *)0)}, and the TAC keeps the cast: the operand
     *       is a <b>variable</b> whose definition is a cast of the
     *       constant zero;</li>
     *   <li>{@code p == null} - an identifier the program never
     *       defines; the name says what it is.</li>
     * </ul>
     *
     * <p>The reader that knew only the first spelling made the same
     * check invisible when it was spelled the way C spells it - and a
     * program that HAS the guard was reported as a null
     * dereference.</p>
     *
     * <p>This is the ONE reader for the shape.  The value side of the
     * question ("is this value null?") has its own reader -
     * {@link NullSourceDetector} - and the two must not drift apart:
     * a guard has to see the same null the value side sees.</p>
     *
     * @param fn the function the operand lives in, or null
     * @param op the operand
     * @return whether the operand is the null pointer
     */
    public static boolean isNullLiteral(TacFunction fn, TacOperand op) {
        return isNullLiteral(fn, op, 0);
    }

    /**
     * How far the copy chain may be walked.  A def chain is finite, but
     * a bound keeps the reader from walking a cycle.
     */
    private static final int MAX_NULL_LITERAL_DEPTH = 8;

    /** The recursive half of {@link #isNullLiteral(TacFunction, TacOperand)}. */
    private static boolean isNullLiteral(TacFunction fn, TacOperand op, int depth) {
        if (op instanceof TacOperand.TacConst c) {
            return isZeroConstant(c);
        }
        if (op instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            if ("NULL".equals(n) || "null".equals(n)) return true;
            if (fn == null || depth >= MAX_NULL_LITERAL_DEPTH) return false;
            TacInstruction def = findSingleDef(fn, tv);
            if (def instanceof TacInstruction.Cast ca) {
                return isNullLiteral(fn, ca.source(), depth + 1);
            }
            if (def instanceof TacInstruction.Assign asg) {
                return isNullLiteral(fn, asg.source(), depth + 1);
            }
        }
        return false;
    }

    /**
     * R329: whether the operand IS the null pointer CONSTANT - the
     * spellings C gives the null pointer in a comparison.
     *
     * <p>This is deliberately NARROWER than
     * {@link #isNullLiteral(TacFunction, TacOperand)}.  The wide reader
     * answers "does this value happen to be null?", and it follows the
     * copy chain - so a variable that was assigned NULL answers yes.
     * A comparison needs the other question: "is this side of the
     * comparison the constant the programmer wrote?".  When both sides
     * answer the wide question - {@code p == NULL} where {@code p}
     * itself holds NULL - only the narrow one can say which side is
     * the constant.</p>
     *
     * <p>The spellings:</p>
     *
     * <ul>
     *   <li>{@code 0} - a {@code TacConst} holding zero;</li>
     *   <li>{@code (void *)0} - a variable whose definition is a cast of
     *       the constant zero.  This is what the {@code NULL} macro
     *       expands to, and the TAC keeps the cast;</li>
     *   <li>{@code NULL} / {@code null} - a name the program never
     *       defines.</li>
     * </ul>
     *
     * <p>A variable that was ASSIGNED the null pointer is not a
     * constant - it is a value - and this reader says no about it.</p>
     *
     * @param fn the function the operand lives in, or null
     * @param op the operand
     * @return whether the operand is the null pointer constant
     */
    public static boolean isNullConstant(TacFunction fn, TacOperand op) {
        if (op instanceof TacOperand.TacConst c) {
            return isZeroConstant(c);
        }
        if (op instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            if ("NULL".equals(n) || "null".equals(n)) return true;
            if (fn == null) return false;
            TacInstruction def = findSingleDef(fn, tv);
            if (def instanceof TacInstruction.Cast ca) {
                return ca.source() instanceof TacOperand.TacConst c
                        && isZeroConstant(c);
            }
            return false;
        }
        return false;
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
