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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R386: the side of a branch on which the value was never acquired.
 *
 * <p>A release that only happens under a test of the value it releases
 * does not leave a leak behind on the other side of that test: the
 * other side is the side on which the acquisition failed.</p>
 *
 * <pre>
 *   fd = open("data.txt", 0);
 *   if (fd &gt;= 0) { close(fd); }     // the release is under a test
 *                                   // of the value it releases
 *   // on the other side the acquisition never produced a file, so
 *   // nothing was leaked there
 * </pre>
 *
 * <p>The reader answers "which block is the other side of such a
 * test?".  A branch qualifies when</p>
 *
 * <ul>
 *   <li>its condition stands for a comparison that mentions the value
 *       (the comparison itself is read by {@link BranchComparisons} -
 *       this class does not read comparisons of its own), and</li>
 *   <li>exactly one of its two sides can reach a release of the value.
 *       The side that cannot is the side on which the value was never
 *       acquired; when both sides can reach a release, or neither can,
 *       the branch says nothing about the value and no side is
 *       reported.</li>
 * </ul>
 *
 * <p>The comparison is matched by BASE NAME, because that is the name
 * space the leak checker reasons in: a release of {@code data_4} and a
 * test of {@code data_2} are the same value for the checker.</p>
 *
 * <p>An incomplete CFG cannot answer the question - the reachability
 * walk would answer "both sides reach" for every branch - so nothing is
 * reported there, and the caller stays as it was.</p>
 */
public final class GuardedRelease {

    private GuardedRelease() { }

    /**
     * The blocks that lie on the side of a branch on which the value
     * was never acquired.
     *
     * @param fn             the function
     * @param valueBaseName  the base name of the value
     * @param releaseBlocks  the blocks that release the value
     * @return the blocks on the unacquired side; empty when no branch
     *         tells the two sides apart
     */
    public static Set<String> unacquiredBlocks(TacFunction fn,
                                                String valueBaseName,
                                                Set<String> releaseBlocks) {
        Set<String> out = new LinkedHashSet<>();
        if (fn == null || valueBaseName == null
                || releaseBlocks == null || releaseBlocks.isEmpty()) {
            return out;
        }
        CfgLiveness cfg = CfgLiveness.of(fn);
        if (!cfg.cfgClosed()) return out;
        for (TacBasicBlock block : fn.blocks()) {
            if (block == null) continue;
            TacInstruction term = CfgLiveness.terminatorOf(block);
            if (!(term instanceof TacInstruction.Branch br)) continue;
            if (!testsValue(fn, br, valueBaseName)) continue;
            String trueLabel = br.trueLabel();
            String falseLabel = br.falseLabel();
            boolean trueReaches = reachesAny(cfg, trueLabel, releaseBlocks);
            boolean falseReaches = reachesAny(cfg, falseLabel, releaseBlocks);
            if (trueReaches == falseReaches) continue;
            out.add(trueReaches ? falseLabel : trueLabel);
        }
        return out;
    }

    /**
     * Whether the branch's condition stands for a comparison that
     * mentions the value.
     *
     * @param fn            the function
     * @param br            the branch
     * @param valueBaseName the base name of the value
     * @return whether the branch tests the value
     */
    public static boolean testsValue(TacFunction fn,
                                     TacInstruction.Branch br,
                                     String valueBaseName) {
        if (fn == null || br == null || valueBaseName == null) return false;
        for (TacInstruction.BinaryOp bo : comparisonsBehind(fn, br.condition())) {
            if (mentions(bo.left(), valueBaseName)
                    || mentions(bo.right(), valueBaseName)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The comparisons the condition stands for.
     *
     * <p>The condition is read at both polarities and the results are
     * unioned: a short-circuit merge carries the truth of the right
     * operand on one edge and a constant on the other, so the
     * comparison only shows up at one of the two polarities.  The
     * reader of the shape is {@link BranchComparisons} - this class
     * does not read comparisons of its own.</p>
     *
     * @param fn  the function
     * @param cond the branch's condition
     * @return the comparisons
     */
    private static List<TacInstruction.BinaryOp> comparisonsBehind(
            TacFunction fn, TacOperand cond) {
        List<TacInstruction.BinaryOp> out = new ArrayList<>();
        for (BranchComparisons.Comparison c
                : BranchComparisons.behind(fn, cond, true)) {
            out.add(c.comparison());
        }
        for (BranchComparisons.Comparison c
                : BranchComparisons.behind(fn, cond, false)) {
            out.add(c.comparison());
        }
        return out;
    }

    /**
     * Whether the operand names the value.
     *
     * @param op            the operand
     * @param valueBaseName the base name of the value
     * @return whether the operand is the value
     */
    private static boolean mentions(TacOperand op, String valueBaseName) {
        return op instanceof TacOperand.TacVar v
                && valueBaseName.equals(v.name());
    }

    /**
     * Whether the block can reach one of the release blocks.
     *
     * @param cfg           the CFG
     * @param from          the block the walk starts at
     * @param releaseBlocks the blocks that release the value
     * @return whether a release is reachable
     */
    private static boolean reachesAny(CfgLiveness cfg, String from,
                                      Set<String> releaseBlocks) {
        if (from == null) return false;
        Set<String> reachable = cfg.reachableFrom(from);
        for (String target : releaseBlocks) {
            if (reachable.contains(target)) return true;
        }
        return false;
    }
}
