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
package io.github.maijunsec.fathom.tac.translate;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacProgram;

/**
 * R269: fold a branch whose condition reads a file-scope constant.
 *
 * <p>A C file-scope object with a constant initializer has one value for
 * the whole program (for a {@code const} object by the language; for a
 * plain one by the convention the Juliet corpus states explicitly:
 * <em>"The variables below are not defined as const, but are never
 * assigned any other value, so a tool should be able to identify that
 * reads of these will always return their initialized values."</em>).
 * A branch on such an object therefore has exactly one reachable arm:</p>
 *
 * <pre>
 *   static int staticFalse = 0;
 *   ...
 *   if (staticFalse) {          // never runs
 *       printLine("Benign");
 *   } else {
 *       data = dataBuffer;       // the only live assignment
 *   }
 *   strcpy(dest, data);          // reads the merged value
 * </pre>
 *
 * <p>Without the fold the condition stays a variable in the TAC, so
 * <em>nothing</em> downstream can tell that the first arm is dead: the
 * merge block's Phi keeps the dead arm's incoming edge, the merged
 * pointer has two candidate values, and every consumer that has to
 * resolve the merged value has to give up. That is what turned the
 * Juliet {@code goodG2B} variants of the "05".."15" flow variants into
 * false positives once the TAC started emitting the merge Phi.</p>
 *
 * <p>The rule mirrors the one the analysis layer already applies
 * ({@code ConstantPropagation.GlobalConstants}): a global qualifies
 * when it has a literal initializer, is not volatile, and the function
 * that reads it does not define the name itself (a local definition
 * shadows the global). Folding the condition in the TAC keeps every
 * consumer on one answer - the TAC's literal condition is the single
 * source of truth for "this arm never runs".</p>
 */
public final class ConstantBranchFolder {

    private ConstantBranchFolder() {}

    /**
     * Fold every branch of {@code program} whose condition reads a
     * file-scope constant.
     *
     * @return the number of branches that were folded
     */
    public static int fold(TacProgram program) {
        if (program == null) return 0;
        Set<String> assigned = assignedNames(program);
        Map<String, Object> constants = constantGlobals(program, assigned);
        if (constants.isEmpty()) return 0;
        int folded = 0;
        for (TacFunction fn : program.functions()) {
            if (fn == null) continue;
            Set<String> shadowed = definedNames(fn);
            folded += foldFunction(fn, constants, shadowed);
        }
        return folded;
    }

    /**
     * The names that are assigned somewhere in {@code program}.
     *
     * <p>A file-scope variable that is assigned is not a constant: the
     * value it is read with depends on how the program got there. The
     * Juliet corpus states the opposite convention for its own
     * constants ("never assigned any other value"), so this set is what
     * separates a real constant from a variable that merely starts out
     * with a literal value.</p>
     *
     * <p>A file-scope variable's own initializer does not appear here:
     * the TAC builder emits no instruction for it (there is no block to
     * emit into at file scope), so only a write inside a function
     * shows up here.</p>
     */
    private static Set<String> assignedNames(TacProgram program) {
        Set<String> out = new HashSet<>();
        for (TacFunction fn : program.functions()) {
            if (fn == null) continue;
            for (TacBasicBlock b : fn.blocks()) {
                if (b == null) continue;
                for (TacInstruction ins : b.instructions()) {
                    TacOperand.TacVar t = definedVar(ins);
                    if (t != null) out.add(t.name());
                }
            }
        }
        return out;
    }

    /**
     * The file-scope constants of {@code program}, by name: the globals
     * whose initializer is a literal, which are not volatile, and which
     * are never assigned.
     */
    private static Map<String, Object> constantGlobals(TacProgram program,
                                                        Set<String> assigned) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (TacProgram.GlobalVariable g : program.globals()) {
            if (g == null || g.name() == null) continue;
            if (g.isVolatile()) continue;
            if (assigned != null && assigned.contains(g.name())) continue;
            if (!(g.initializer() instanceof TacOperand.TacConst c)) continue;
            Object value = c.value();
            if (!(value instanceof Number) && !(value instanceof Boolean)
                    && !(value instanceof Character)) {
                continue;
            }
            out.put(g.name(), value);
        }
        return out;
    }

    /**
     * The names {@code fn} defines itself. A global with the same name
     * is shadowed by the local definition, so the global's value must
     * not decide a branch in that function.
     */
    private static Set<String> definedNames(TacFunction fn) {
        Set<String> names = new HashSet<>();
        for (TacBasicBlock b : fn.blocks()) {
            if (b == null) continue;
            for (TacInstruction ins : b.instructions()) {
                TacOperand.TacVar t = definedVar(ins);
                if (t != null) names.add(t.name());
            }
        }
        return names;
    }

    /** The variable {@code ins} defines, or null. */
    private static TacOperand.TacVar definedVar(TacInstruction ins) {
        TacOperand op = null;
        if (ins instanceof TacInstruction.Assign a) {
            op = a.target();
        } else if (ins instanceof TacInstruction.BinaryOp b) {
            op = b.target();
        } else if (ins instanceof TacInstruction.UnaryOp u) {
            op = u.target();
        } else if (ins instanceof TacInstruction.Cast c) {
            op = c.target();
        } else if (ins instanceof TacInstruction.Call c) {
            op = c.target();
        } else if (ins instanceof TacInstruction.Invoke c) {
            op = c.target();
        } else if (ins instanceof TacInstruction.Alloca a) {
            op = a.target();
        } else if (ins instanceof TacInstruction.Phi p) {
            op = p.target();
        } else if (ins instanceof TacInstruction.GetElementPtr g) {
            op = g.target();
        } else if (ins instanceof TacInstruction.Load l) {
            op = l.target();
        } else if (ins instanceof TacInstruction.InsertValue iv) {
            op = iv.target();
        } else if (ins instanceof TacInstruction.ExtractValue ev) {
            op = ev.target();
        }
        return op instanceof TacOperand.TacVar tv ? tv : null;
    }

    /** Fold the branches of one function. */
    private static int foldFunction(TacFunction fn, Map<String, Object> constants,
                                    Set<String> shadowed) {
        int folded = 0;
        for (TacBasicBlock b : fn.blocks()) {
            if (b == null) continue;
            List<TacInstruction> insns = b.instructions();
            List<TacInstruction> out = new ArrayList<>(insns.size());
            boolean changed = false;
            for (TacInstruction ins : insns) {
                if (ins instanceof TacInstruction.Branch br
                        && br.condition() instanceof TacOperand.TacVar v) {
                    Object value = constants.get(v.name());
                    if (value != null && !shadowed.contains(v.name())) {
                        out.add(new TacInstruction.Branch(
                                new TacOperand.TacConst(value, v.type()),
                                br.trueLabel(), br.falseLabel()));
                        changed = true;
                        folded++;
                        continue;
                    }
                    // R269: the condition may be the RESULT of a comparison
                    // whose operands are constant: `if (staticFive == 5)`.
                    // The comparison is a runtime BinaryOp in the TAC, so
                    // the branch condition is a variable and the dead arm
                    // stays live - the value the dead arm writes then
                    // reaches the merge and destroys it.
                    Boolean comparison = foldComparisonCondition(fn, v, constants,
                            shadowed);
                    if (comparison != null) {
                        out.add(new TacInstruction.Branch(
                                new TacOperand.TacConst(comparison ? 1L : 0L,
                                        v.type()),
                                br.trueLabel(), br.falseLabel()));
                        changed = true;
                        folded++;
                        continue;
                    }
                }
                out.add(ins);
            }
            if (changed) b.replaceInstructions(out);
        }
        return folded;
    }

    /**
     * R269: the value of a branch condition that is the result of a
     * comparison of two constants, or {@code null} when the condition
     * is not such a comparison.
     *
     * <p>An operand counts as a constant when it is a literal, or when
     * it reads a file-scope constant that this function does not shadow.
     * The comparison is only folded when both operands are non-negative
     * integers: then the result cannot depend on the signedness the
     * integer promotion would give the operands.</p>
     */
    private static Boolean foldComparisonCondition(TacFunction fn,
                                                    TacOperand.TacVar cond,
                                                    Map<String, Object> constants,
                                                    Set<String> shadowed) {
        TacInstruction.BinaryOp bo = definingComparison(fn, cond);
        if (bo == null) return null;
        if (!isComparison(bo.op())) return null;
        Long left = literalValue(bo.left(), constants, shadowed);
        Long right = literalValue(bo.right(), constants, shadowed);
        if (left == null || right == null) return null;
        if (left < 0 || right < 0) return null;
        return switch (bo.op()) {
            case EQ -> left == right;
            case NE -> left != right;
            case LT -> left <  right;
            case LE -> left <= right;
            case GT -> left >  right;
            case GE -> left >= right;
            default -> null;
        };
    }

    /**
     * The comparison that defines {@code cond}, or {@code null}.
     *
     * <p>The definition is the BinaryOp whose target is the condition
     * variable. It is looked up in the whole function, because the
     * comparison may sit in an earlier block than the branch that uses
     * its result.</p>
     */
    private static TacInstruction.BinaryOp definingComparison(TacFunction fn,
                                                               TacOperand.TacVar cond) {
        for (TacBasicBlock b : fn.blocks()) {
            if (b == null) continue;
            for (TacInstruction ins : b.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar t
                        && t.name().equals(cond.name())
                        && t.version() == cond.version()) {
                    return bo;
                }
            }
        }
        return null;
    }

    /** The integer value of an operand, or {@code null}. */
    private static Long literalValue(TacOperand op, Map<String, Object> constants,
                                     Set<String> shadowed) {
        if (op instanceof TacOperand.TacConst c) {
            Object raw = c.value();
            if (raw instanceof Number n) return n.longValue();
            if (raw instanceof Character ch) return (long) ch.charValue();
            return null;
        }
        if (op instanceof TacOperand.TacVar v) {
            if (shadowed.contains(v.name())) return null;
            Object raw = constants.get(v.name());
            if (raw instanceof Number n) return n.longValue();
            if (raw instanceof Character ch) return (long) ch.charValue();
        }
        return null;
    }

    /** The comparison operators (not the logical ones). */
    private static boolean isComparison(BinaryOperator op) {
        if (op == null) return false;
        return op == BinaryOperator.EQ || op == BinaryOperator.NE
                || op == BinaryOperator.LT || op == BinaryOperator.LE
                || op == BinaryOperator.GT || op == BinaryOperator.GE;
    }
}
