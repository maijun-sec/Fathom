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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R34: shared CFG guard collector for Z3 path-aware FP suppression.
 *
 * <p>Walks the CFG backwards from a sink instruction and collects, for every
 * SSA variable in a target set, the {@link SuspiciousPath.PathCondition}
 * constraints along the way. The result is fed to Z3 (via
 * {@code TacToZ3.translatePathCondition}) as the constraint set when solving
 * "hypotheses" (e.g. data + 1 overflow). UNSAT under the collected guards
 * means "this path through the Branch is safe — don't report".</p>
 *
 * <p>This merges what used to be two private methods in
 * {@code OutOfBoundsChecker} and {@code NullPtrDereferenceChecker}. All
 * checkers that need Z3 path-aware verification share this helper:
 * IntegerOverflowChecker, DivideByZeroChecker, OutOfBoundsChecker,
 * NullPtrDereferenceChecker.</p>
 *
 * <h2>What counts as a guard</h2>
 *
 * <p>A {@link TacInstruction.Branch} whose condition is a
 * {@link TacInstruction.BinaryOp} that compares a target SSA variable against
 * some {@link TacOperand.TacConst} with a relational operator
 * ({@code EQ}/{@code NE}/{@code LT}/{@code LE}/{@code GT}/{@code GE}). The
 * "safe side" of the branch is determined by which successor (true/false)
 * ultimately reaches the sink block (i.e. lies in the sink block's CFG
 * reachable set). When the safe side is the false path, the comparison is
 * flipped so that the resulting {@link Condition.Operation} correctly
 * reflects the relation that "is true on the path to the sink".</p>
 *
 * <p>The traversal is conservative: a guard that cannot be classified (e.g.
 * it compares against another SSA variable rather than a constant) is
 * silently skipped. This is sound — a missed guard causes a false positive,
 * which is better than over-classification causing a false negative.</p>
 */
public final class GuardCollector {

    private GuardCollector() {}

    /**
     * Collects the {@link SuspiciousPath.PathCondition}s that constrain any
     * variable in {@code guardedVarNames}, along every path from the function
     * entry to {@code sink}.
     *
     * <p>The {@code guardedVarNames} set is treated with "base-name matching"
     * — i.e. it also matches {@code data}, {@code data_0}, {@code data_1} ...
     * as well as the bare name.</p>
     *
     * <p>Off by default; {@code skipDeadSideOfConstBranch} is opted into by
     * each checker as needed, because turning it on makes Cwe122 / Cwe680 /
     * Cwe590 lose all findings (an R38b regression) — buffer/overflow
     * checkers' sink traversal seems to need to see the pre-state of
     * dead-branch paths. DivideByZeroChecker opts in because the Cwe-369
     * Juliet goodB2G family is the canonical user of this rule, and DBZ's
     * SAT queries are the main consumer.</p>
     */
    public static List<SuspiciousPath.PathCondition> collectFor(
            TacFunction fn, TacInstruction sink, Set<String> guardedVarNames) {
        return collectFor(fn, sink, guardedVarNames, false);
    }

    /**
     * R39: optional dead const-branch skipping variant. When
     * {@code skipDeadSideOfConstBranch} is true, the walk treats a "predecessor
     * reached only via the dead side of a const-branch" as unreachable and
     * skips it. The skip is one-sided — if a block is reached both through a
     * dead edge and a live one, it is still walked. (The all-dead case is
     * exactly the classic
     * {@code if (0) { ... } else { data = 7; }} Cwe-369 goodB2G pattern,
     * where the else side is the only live predecessor of the merge block.)
     */
    public static List<SuspiciousPath.PathCondition> collectFor(
            TacFunction fn, TacInstruction sink, Set<String> guardedVarNames,
            boolean skipDeadSideOfConstBranch) {
        if (fn == null || sink == null || guardedVarNames == null
                || guardedVarNames.isEmpty()) {
            return List.of();
        }
        // Expand the name set to include SSA-versioned identifiers — in whatever
        // form the variable appears in an instruction's def/use.
        Set<String> indexNames = new HashSet<>();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && a.source() instanceof TacOperand.TacVar src) {
                    for (String name : guardedVarNames) {
                        if (dst.name().equals(name)) {
                            indexNames.add(name + "_" + dst.version());
                            indexNames.add(src.name() + "_" + src.version());
                        }
                    }
                }
            }
        }
        // Also add the bare names, for variables that haven't been SSA'd yet.
        indexNames.addAll(guardedVarNames);

        TacBasicBlock sinkBlock = findBlockOf(fn, sink);
        if (sinkBlock == null) return List.of();

        List<SuspiciousPath.PathCondition> conds = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        Deque<TacBasicBlock> worklist = new ArrayDeque<>();
        worklist.push(sinkBlock);
        visited.add(sinkBlock.label());
        while (!worklist.isEmpty()) {
            TacBasicBlock block = worklist.pop();
            for (String predLabel : block.predecessors()) {
                if (!visited.add(predLabel)) continue;
                TacBasicBlock pred = findBlockByLabel(fn, predLabel);
                if (pred == null) continue;
                // R38 / R39: optional dead const-branch skipping.
                // Off by default — see collectFor's Javadoc, which has
                // the regression case that degraded Cwe122 / Cwe680 / Cwe590,
                // so we use opt-in. Only DivideByZeroChecker enables it;
                // buffer / overflow checkers do not.
                if (skipDeadSideOfConstBranch
                        && isReachedOnlyThroughDeadConstBranch(fn, pred, sinkBlock)) {
                    continue;
                }
                worklist.push(pred);
                extractBranchCondition(fn, findTerminator(pred),
                        sinkBlock, indexNames, conds);
            }
        }
        // Fallback: scan every Branch whose target is the sink block, even if the
        // predecessor edge is missing (the TAC builder can drop the edge for
        // `if (cond) stmt;` with no else).
        for (TacBasicBlock block : fn.blocks()) {
            if (visited.contains(block.label())) continue;
            extractBranchCondition(fn, findTerminator(block),
                    sinkBlock, indexNames, conds);
        }
        return conds;
    }

    /**
     * Single-variable convenience overload (the common case of walking guards
     * per variable).
     */
    public static List<SuspiciousPath.PathCondition> collectFor(
            TacFunction fn, TacInstruction sink, TacOperand.TacVar guardedVar) {
        if (guardedVar == null) return List.of();
        return collectFor(fn, sink, Set.of(guardedVar.name()));
    }

    /**
     * Single-variable convenience overload by name (used when the SSA version
     * is not yet known, e.g. chasing the name of one side of a BinaryOp).
     */
    public static List<SuspiciousPath.PathCondition> collectFor(
            TacFunction fn, TacInstruction sink, String guardedVarName) {
        if (guardedVarName == null) return List.of();
        return collectFor(fn, sink, Set.of(guardedVarName));
    }

    // ──────────────────────── R606-B: simple guard-walk API ────────────────────────

    /**
     * R606-B (2026-08-11): returns true if {@code sink} is transitively inside
     * a {@code if (var op CONST)} branch (or {@code if (CONST op var)})
     * that constrains the SSA variable named {@code targetVarName}.
     *
     * <p>Used to suppress over-fires on Juliet CWE-606 / CWE-400 GOOD cases
     * where the source code guards the for-loop with
     * {@code if (n < MAX_LOOP) { for (i = 0; i < n; i++) { ... } }}.</p>
     *
     * <p>Walk semantics: from the sink block, walk backwards through the
     * predecessor chain. Stop when the function entry is reached (returns
     * false). At each Branch encountered, check if its condition is a
     * binary comparison {@code (targetVarName) <op> CONST} or
     * {@code CONST <op> (targetVarName)} — if yes, return true.</p>
     *
     * <p>Conservative: any guard that can't be classified (e.g. compares
     * against another SSA variable) is silently skipped. A missed guard
     * means a false positive (the checker still fires), which is safer
     * than over-classification causing a false negative.</p>
     */
    public static boolean isInGuardedBlock(
            TacFunction fn, TacInstruction sink, String targetVarName) {
        if (fn == null || sink == null || targetVarName == null) return false;
        return isInGuardedBlock(fn, sink, Set.of(targetVarName));
    }

    /**
     * R606-B: multi-variable overload. Returns true if the sink is in a
     * {@code if (any-of(names) op CONST)} branch.
     */
    public static boolean isInGuardedBlock(
            TacFunction fn, TacInstruction sink, Set<String> targetVarNames) {
        if (fn == null || sink == null || targetVarNames == null
                || targetVarNames.isEmpty()) return false;
        TacBasicBlock sinkBlock = findBlockOf(fn, sink);
        if (sinkBlock == null) return false;
        Set<String> visited = new HashSet<>();
        Deque<TacBasicBlock> worklist = new ArrayDeque<>();
        worklist.push(sinkBlock);
        visited.add(sinkBlock.label());
        while (!worklist.isEmpty()) {
            TacBasicBlock block = worklist.pop();
            for (String predLabel : block.predecessors()) {
                if (!visited.add(predLabel)) continue;
                TacBasicBlock pred = findBlockByLabel(fn, predLabel);
                if (pred == null) continue;
                if (branchGuardsAnyVar(fn, pred, targetVarNames)) {
                    return true;
                }
                worklist.push(pred);
            }
        }
        return false;
    }

    /**
     * R460-17 (2026-08-12): multi-path guard
     * collection. Walks every path from the function
     * entry to {@code sink} and collects the
     * {@link SuspiciousPath.PathCondition}s
     * constraining the target var on every path.
     *
     * <p>Unlike {@link #isInGuardedBlock} (which
     * returns true on the first guard found), this
     * API returns the full set of path conditions
     * that constrain the var across all paths.</p>
     *
     * <p>Use case: a checker that wants to verify
     * "on EVERY path, var is bounded" (strong
     * guard) instead of "on SOME path, var is
     * bounded" (weak guard). The CWE-606/400
     * goodB2G pattern is the canonical use case:
     * the GOOD case has a {@code if (n < MAX)}
     * guard on EVERY path from entry to the
     * for-loop bound check.</p>
     *
     * <p>Algorithm: BFS from the function entry
     * block to the sink block, collecting the
     * union of branch conditions along every
     * path. Returns an empty list if no path
     * from entry to sink has a const-branch
     * guard on the target var.</p>
     */
    public static List<SuspiciousPath.PathCondition> collectAllGuards(
            TacFunction fn, TacInstruction sink, String targetVarName) {
        if (fn == null || sink == null || targetVarName == null) {
            return List.of();
        }
        TacBasicBlock sinkBlock = findBlockOf(fn, sink);
        if (sinkBlock == null) return List.of();
        // Find the function entry (the block with
        // no predecessors).
        TacBasicBlock entry = null;
        for (TacBasicBlock b : fn.blocks()) {
            if (b.predecessors().isEmpty()) { entry = b; break; }
        }
        if (entry == null) return List.of();
        // BFS from entry, collecting guards on
        // every visited block.
        List<SuspiciousPath.PathCondition> all = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        Deque<TacBasicBlock> worklist = new ArrayDeque<>();
        worklist.push(entry);
        visited.add(entry.label());
        Set<String> seen = new HashSet<>();
        while (!worklist.isEmpty()) {
            TacBasicBlock block = worklist.pop();
            // Collect guards from this block's terminator.
            TacInstruction term = findTerminator(block);
            if (term instanceof TacInstruction.Branch br) {
                TacOperand condOp = br.condition();
                TacInstruction.BinaryOp bo = null;
                if (condOp instanceof TacOperand.TacVar cv) {
                    bo = findBinaryOpByTarget(fn, cv);
                }
                if (bo != null) {
                    SuspiciousPath.PathCondition pc =
                            extractGuardCondition(bo,
                                    targetVarName, br);
                    if (pc != null) {
                        String key = pc.lhs().name() + " "
                                + pc.op() + " " + pc.rhs();
                        if (seen.add(key)) {
                            all.add(pc);
                        }
                    }
                }
            }
            // BFS forward. Stop at sinkBlock (don't
            // walk past the sink).
            for (TacBasicBlock succ : successorsOf(fn, block)) {
                if (succ.label().equals(sinkBlock.label())) {
                    // Don't add successors past sink
                    continue;
                }
                if (visited.add(succ.label())) {
                    worklist.push(succ);
                }
            }
        }
        return all;
    }

    /**
     * R460-17: extract a {@link SuspiciousPath.PathCondition}
     * from a BinaryOp branch if it constrains the
     * target var.
     */
    private static SuspiciousPath.PathCondition extractGuardCondition(
            TacInstruction.BinaryOp bo,
            String targetVarName,
            TacInstruction.Branch br) {
        if (bo == null) return null;
        TacOperand.TacVar lhs = null;
        TacOperand rhsOp = null;
        if (bo.left() instanceof TacOperand.TacVar lv
                && targetVarName.equals(lv.name())) {
            lhs = lv;
            rhsOp = bo.right();
        } else if (bo.right() instanceof TacOperand.TacVar rv
                && targetVarName.equals(rv.name())) {
            lhs = rv;
            rhsOp = bo.left();
        }
        if (lhs == null) return null;
        if (!isRhsNumericConst(rhsOp)) return null;
        long rhs = extractNumericRhs(bo);
        if (rhs == Long.MIN_VALUE) return null;
        // For a forward BFS, the branch
        // condition is the actual relationship
        // (no need to negate).
        Condition.Operation op = mapOp(bo.op());
        if (op == null) return null;
        return new SuspiciousPath.PathCondition(lhs, op, rhs);
    }

    /**
     * R460-17: map TAC {@link io.github.maijunsec.fathom.tac.ir.BinaryOperator}
     * to {@link Condition.Operation}.
     */
    private static Condition.Operation mapOp(
            io.github.maijunsec.fathom.tac.ir.BinaryOperator op) {
        if (op == null) return null;
        switch (op) {
            case EQ: return Condition.Operation.EQ;
            case NE: return Condition.Operation.NEQ;
            case LT: return Condition.Operation.LT;
            case LE: return Condition.Operation.LE;
            case GT: return Condition.Operation.GT;
            case GE: return Condition.Operation.GE;
            default: return null;
        }
    }

    /**
     * R460-17: forward successors of a block.
     */
    private static List<TacBasicBlock> successorsOf(
            TacFunction fn, TacBasicBlock block) {
        List<TacBasicBlock> out = new ArrayList<>();
        TacInstruction term = findTerminator(block);
        if (term instanceof TacInstruction.Goto g) {
            TacBasicBlock target = findBlockByLabel(fn, g.target());
            if (target != null) out.add(target);
        } else if (term instanceof TacInstruction.Branch br) {
            TacBasicBlock t = findBlockByLabel(fn, br.trueLabel());
            TacBasicBlock f = findBlockByLabel(fn, br.falseLabel());
            if (t != null) out.add(t);
            if (f != null) out.add(f);
        }
        return out;
    }

    /**
     * R606-B: returns true if {@code pred}'s terminator is a Branch whose
     * condition compares one of the {@code targetVarNames} against a
     * constant with a relational operator. Both
     * {@code if (var op C)} and {@code if (C op var)} are recognised.
     *
     * <p><b>R611:</b> only a <em>relational</em> comparison counts as a
     * guard here.  The consumer of this predicate is the loop-bound rule,
     * whose guard is a <em>bound</em> check — {@code if (n &lt; MAX) { for
     * (i = 0; i &lt; n; i++) ... }} (R460-15).  An equality comparison
     * ({@code data == NULL}, {@code x == 0}) is a null / equality check,
     * not a bound check, and treating it as one silently suppressed the
     * loop-bound finding on the whole Juliet CWE-416 family.</p>
     *
     * <p>It also made the rule's verdict depend on <em>how a frontend
     * spelled the null constant</em>: the CDT backend leaves {@code NULL}
     * as an unresolved identifier, so {@code data == NULL} compares
     * against a variable and never counted as a guard, while the Clang
     * backend resolves {@code NULL} to {@code 0}, where it did count.  A
     * rule must not change its verdict because one frontend resolved a
     * macro and the other did not.</p>
     */
    private static boolean branchGuardsAnyVar(
            TacFunction fn, TacBasicBlock pred, Set<String> targetVarNames) {
        TacInstruction term = findTerminator(pred);
        if (!(term instanceof TacInstruction.Branch br)) return false;
        TacOperand condOp = br.condition();
        TacInstruction.BinaryOp bo = null;
        if (condOp instanceof TacOperand.TacVar cv) {
            bo = findBinaryOpByTarget(fn, cv);
        }
        if (bo == null) return false;
        if (!isBoundComparison(bo.op())) return false;
        // Check both sides of the BinaryOp against targetVarNames,
        // matching by bare name (without SSA version) — the B-step
        // guard pattern is structural: `if (n < MAX_LOOP)` is matched
        // even when n has multiple SSA versions inside the body.
        if (bo.left() instanceof TacOperand.TacVar lv
                && targetVarNames.contains(lv.name())) {
            return isRhsNumericConst(bo.right());
        }
        if (bo.right() instanceof TacOperand.TacVar rv
                && targetVarNames.contains(rv.name())) {
            return isRhsNumericConst(bo.left());
        }
        // Also check SSA-versioned: `n_0` matches `n` via base-name fallback.
        if (bo.left() instanceof TacOperand.TacVar lv2
                && targetVarNames.contains(lv2.name() + "_" + lv2.version())) {
            return isRhsNumericConst(bo.right());
        }
        if (bo.right() instanceof TacOperand.TacVar rv2
                && targetVarNames.contains(rv2.name() + "_" + rv2.version())) {
            return isRhsNumericConst(bo.left());
        }
        return false;
    }

    private static boolean isRhsNumericConst(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return false;
        Object v = c.value();
        return v instanceof Integer || v instanceof Long
                || v instanceof Short || v instanceof Byte
                || v instanceof Character;
    }

    /**
     * R611: true for the operators that express a <em>bound</em> — a
     * range check such as {@code n &lt; MAX} — and false for the equality
     * operators, which express an equality / null check instead.
     */
    private static boolean isBoundComparison(io.github.maijunsec.fathom.tac.ir.BinaryOperator op) {
        if (op == null) return false;
        return op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LT
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.LE
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.GT
                || op == io.github.maijunsec.fathom.tac.ir.BinaryOperator.GE;
    }

    // ──────────────────────── Internal implementation ────────────────────────

    /**
     * R38: returns true if every edge from {@code pred}'s predecessors into
     * {@code pred} comes from a const-false / const-true branch terminator
     * (i.e. the entire block is unreachable at runtime). The walk should
     * skip {@code pred} in this case — otherwise the SAT query would try to
     * find overflows / division by zero on a path the program never takes,
     * leading to either FPs or missed suppressions.
     *
     * <p>The Juliet CWE-369 goodB2G family uses
     * {@code if (0) { printLine(0); } else { data = 7; }}
     * to express "the divisor is always 7". The engine sees two branches in
     * the IR: the outer if's Branch lives in {@code pred}'s predecessor (i.e.
     * the function entry block) and the condition is {@code TacConst(0)}.
     * {@code pred} itself is the dead-branch body, ending in a plain Goto,
     * not a Branch — so we look at the terminator of {@code pred}'s
     * predecessors, not of {@code pred} itself.</p>
     */
    private static boolean isReachedOnlyThroughDeadConstBranch(
            TacFunction fn, TacBasicBlock pred, TacBasicBlock sink) {
        if (pred == null) return false;
        java.util.List<String> predPreds = pred.predecessors();
        if (predPreds.isEmpty()) return false;
        // Every predecessor of `pred` must be a const-branch and
        // `pred` must lie on the dead side.
        for (String ppLabel : predPreds) {
            TacBasicBlock pp = findBlockByLabel(fn, ppLabel);
            if (pp == null) continue;
            if (!isDeadSideOfConstBranch(pp, pred.label())) {
                return false;
            }
        }
        return true;
    }

    /**
     * R38 helper: returns true if {@code srcBlock}'s terminator is a
     * {@link TacInstruction.Branch} with a constant condition, and
     * {@code targetLabel} lies on the dead side.
     */
    private static boolean isDeadSideOfConstBranch(
            TacBasicBlock srcBlock, String targetLabel) {
        if (srcBlock == null || targetLabel == null) return false;
        TacInstruction term = findTerminator(srcBlock);
        if (!(term instanceof TacInstruction.Branch br)) return false;
        if (!(br.condition() instanceof TacOperand.TacConst c)) return false;
        Object v = c.value();
        long n;
        if (v instanceof Long l)      n = l;
        else if (v instanceof Integer i) n = i.longValue();
        else if (v instanceof Short s)  n = s.longValue();
        else if (v instanceof Byte b)   n = b.longValue();
        else if (v instanceof Character ch) n = ch.charValue();
        else return false;
        if (n == 0) {
            // then-branch is the dead side
            return br.trueLabel().equals(targetLabel);
        }
        if (n == 1) {
            // else-branch is the dead side
            return br.falseLabel().equals(targetLabel);
        }
        return false;
    }

    private static TacInstruction findTerminator(TacBasicBlock block) {
        if (block == null) return null;
        for (int i = block.instructions().size() - 1; i >= 0; i--) {
            TacInstruction ins = block.instructions().get(i);
            if (ins instanceof TacInstruction.Branch
                    || ins instanceof TacInstruction.Goto
                    || ins instanceof TacInstruction.Return
                    || ins instanceof TacInstruction.Switch) {
                return ins;
            }
        }
        return null;
    }

    private static TacBasicBlock findBlockOf(TacFunction fn, TacInstruction target) {
        if (fn == null || target == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                if (ins == target) return b;
            }
        }
        return null;
    }

    private static TacBasicBlock findBlockByLabel(TacFunction fn, String label) {
        if (fn == null || label == null) return null;
        for (TacBasicBlock b : fn.blocks()) {
            if (label.equals(b.label())) return b;
        }
        return null;
    }

    private static void extractBranchCondition(
            TacFunction fn,
            TacInstruction term,
            TacBasicBlock sinkBlock,
            Set<String> guardedNames,
            List<SuspiciousPath.PathCondition> out) {
        if (!(term instanceof TacInstruction.Branch br)) return;
        String trueL = br.trueLabel();
        String falseL = br.falseLabel();
        boolean trueHits = isAncestorOf(fn, trueL, sinkBlock);
        boolean falseHits = isAncestorOf(fn, falseL, sinkBlock);
        if (!trueHits && !falseHits) return;
        boolean takeTrue = trueHits;
        TacOperand condOp = br.condition();
        TacInstruction.BinaryOp bo = null;
        if (condOp instanceof TacOperand.TacVar cv) {
            bo = findBinaryOpByTarget(fn, cv);
            if (bo == null) {
                // R269: the condition is often a merge of the
                // comparisons of an && / || chain rather than a
                // comparison itself. Without unwrapping the merge
                // the collector never sees the guard, and a value
                // the program bounds looks unbounded.
                bo = findComparisonBehind(fn, condOp, guardedNames, 0);
            }
        }
        if (bo == null) return;
        if (!isVarComparison(bo, guardedNames)) return;
        long rhs = extractNumericRhs(bo);
        if (rhs == Long.MIN_VALUE) return; // RHS is not a constant
        TacOperand.TacVar lhs = pickVarSide(bo, guardedNames);
        if (lhs == null) return;
        Condition.Operation op = negateIfNeeded(bo.op(), !takeTrue);
        if (op == null) return;
        out.add(new SuspiciousPath.PathCondition(lhs, op, rhs));
    }

    /**
     * R269: the comparison a condition operand stands for.
     *
     * <p>The TAC builder lowers {@code if (a && b)} into a chain of
     * comparisons whose boolean results are merged by a Phi, so a
     * Branch condition is frequently a merge rather than a comparison.
     * The merge is unwrapped here: the live incoming edges are
     * followed, the {@code x != 0} wrapper the builder puts around a
     * comparison result is peeled off, and the comparison the
     * programmer wrote is returned.</p>
     *
     * <p>Only the incoming edges control flow can actually take are
     * followed: an arm behind a constant branch condition never runs
     * and carries no condition.</p>
     */
    private static TacInstruction.BinaryOp findComparisonBehind(
            TacFunction fn, TacOperand op, Set<String> names, int depth) {
        if (depth > 8) return null;
        if (!(op instanceof TacOperand.TacVar cv)) return null;
        TacInstruction def = findDefByTarget(fn, cv);
        if (def instanceof TacInstruction.Phi ph) {
            for (TacInstruction.Phi.Incoming inc : liveIncomingOf(fn, ph)) {
                TacInstruction.BinaryOp bo =
                        findComparisonBehind(fn, inc.source(), names, depth + 1);
                if (bo != null) return bo;
            }
            return null;
        }
        if (!(def instanceof TacInstruction.BinaryOp bo)) return null;
        if (isBoundComparison(bo.op()) && isVarComparison(bo, names)) return bo;
        // `x != 0` wraps the comparison the programmer wrote.
        if (bo.op() == io.github.maijunsec.fathom.tac.ir.BinaryOperator.NE
                && bo.right() instanceof TacOperand.TacConst c
                && c.value() instanceof Number n && n.longValue() == 0L
                && bo.left() instanceof TacOperand.TacVar lv) {
            return findComparisonBehind(fn, lv, names, depth + 1);
        }
        return null;
    }

    /**
     * R269: the live incoming edges of a merge Phi.
     */
    private static List<TacInstruction.Phi.Incoming> liveIncomingOf(
            TacFunction fn, TacInstruction.Phi ph) {
        if (fn == null) return ph.incoming();
        return CfgLiveness.of(fn).liveIncoming(ph);
    }

    /**
     * R269: the instruction that defines {@code v}, or null.
     */
    private static TacInstruction findDefByTarget(TacFunction fn,
                                                   TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar dst = null;
                if (ins instanceof TacInstruction.Assign) {
                    TacOperand tgt = ((TacInstruction.Assign) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.BinaryOp) {
                    TacOperand tgt = ((TacInstruction.BinaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Phi) {
                    TacOperand tgt = ((TacInstruction.Phi) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.Cast) {
                    TacOperand tgt = ((TacInstruction.Cast) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
                } else if (ins instanceof TacInstruction.UnaryOp) {
                    TacOperand tgt = ((TacInstruction.UnaryOp) ins).target();
                    if (tgt instanceof TacOperand.TacVar) dst = (TacOperand.TacVar) tgt;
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

    /** Returns true when {@code label} equals the sink block or any block that
     *  can reach the sink block via the CFG. */
    private static boolean isAncestorOf(TacFunction fn, String label,
                                        TacBasicBlock sinkBlock) {
        if (label == null || sinkBlock == null) return false;
        if (label.equals(sinkBlock.label())) return true;
        Set<String> visited = new HashSet<>();
        Deque<TacBasicBlock> wl = new ArrayDeque<>();
        wl.push(sinkBlock);
        visited.add(sinkBlock.label());
        while (!wl.isEmpty()) {
            TacBasicBlock b = wl.pop();
            for (String p : b.predecessors()) {
                if (!visited.add(p)) continue;
                if (label.equals(p)) return true;
                TacBasicBlock pb = findBlockByLabel(fn, p);
                if (pb != null) wl.push(pb);
                if (visited.size() > fn.blockCount() + 4) return false;
            }
        }
        return false;
    }

    private static boolean isVarComparison(TacInstruction.BinaryOp bo,
                                           Set<String> names) {
        return pickVarSide(bo, names) != null;
    }

    private static TacOperand.TacVar pickVarSide(TacInstruction.BinaryOp bo,
                                                 Set<String> names) {
        if (bo.left() instanceof TacOperand.TacVar lv
                && names.contains(lv.name() + "_" + lv.version())) {
            return lv;
        }
        if (bo.right() instanceof TacOperand.TacVar rv
                && names.contains(rv.name() + "_" + rv.version())) {
            return rv;
        }
        // Fallback: match by bare name (without SSA version)
        if (bo.left() instanceof TacOperand.TacVar lv
                && names.contains(lv.name())) {
            return lv;
        }
        if (bo.right() instanceof TacOperand.TacVar rv
                && names.contains(rv.name())) {
            return rv;
        }
        return null;
    }

    private static long extractNumericRhs(TacInstruction.BinaryOp bo) {
        TacOperand other = null;
        if (bo.left() instanceof TacOperand.TacVar) {
            other = bo.right();
        } else if (bo.right() instanceof TacOperand.TacVar) {
            other = bo.left();
        }
        if (other instanceof TacOperand.TacConst c) {
            Object v = c.value();
            if (v instanceof Integer i) return i.longValue();
            if (v instanceof Long l) return l;
            if (v instanceof Short s) return s.longValue();
            if (v instanceof Byte b) return b.longValue();
            if (v instanceof Character ch) return ch.charValue();
        }
        return Long.MIN_VALUE;
    }

    private static TacInstruction.BinaryOp findBinaryOpByTarget(
            TacFunction fn, TacOperand.TacVar v) {
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.BinaryOp bo
                        && bo.target() instanceof TacOperand.TacVar tgt
                        && tgt.name().equals(v.name())
                        && tgt.version() == v.version()) {
                    return bo;
                }
            }
        }
        return null;
    }

    /** When the safe side of a Branch is the false edge, flip the comparison so
     *  the resulting Operation reflects the relation that "is true on the path
     *  to the sink". */
    private static Condition.Operation negateIfNeeded(
            io.github.maijunsec.fathom.tac.ir.BinaryOperator op, boolean flip) {
        if (!flip) {
            return switch (op) {
                case EQ -> Condition.Operation.EQ;
                case NE -> Condition.Operation.NEQ;
                case LT -> Condition.Operation.LT;
                case LE -> Condition.Operation.LE;
                case GT -> Condition.Operation.GT;
                case GE -> Condition.Operation.GE;
                default -> null;
            };
        }
        return switch (op) {
            case EQ -> Condition.Operation.NEQ;
            case NE -> Condition.Operation.EQ;
            case LT -> Condition.Operation.GE;
            case LE -> Condition.Operation.GT;
            case GT -> Condition.Operation.LE;
            case GE -> Condition.Operation.LT;
            default -> null;
        };
    }
}
