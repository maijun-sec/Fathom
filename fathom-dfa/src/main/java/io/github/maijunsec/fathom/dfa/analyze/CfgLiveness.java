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
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.LoopInfo;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R269: CFG liveness under constant branch conditions.
 *
 * <p>A branch whose condition is a literal constant leaves exactly one
 * of its two outgoing edges unreachable. The Juliet corpus is full of
 * that shape &mdash; a {@code static const int} global that the TAC
 * builder materialises as a literal, or a helper that always returns
 * 0 or 1:</p>
 *
 * <pre>
 *   data = 0;
 *   if (STATIC_CONST_FALSE) {        // never runs
 *       printLine("Benign");
 *   } else {
 *       data = -2;                   // the only live assignment
 *   }
 *   result = data - 1;               // reads the merged value
 * </pre>
 *
 * <p>Once the TAC materialises the constant condition, the arm that
 * never runs is statically known to be dead, and every consumer of the
 * CFG has to agree on that:</p>
 *
 * <ul>
 *   <li>the sparse constant propagation must not join the dead arm's
 *       value into the merge (otherwise the merged value is unknown);</li>
 *   <li>the Z3 model of a merge Phi must not offer the dead arm's
 *       value as a candidate (otherwise Z3 may pick it and answer
 *       SAT for a query whose real answer is UNSAT);</li>
 *   <li>a cross-block "is there a call between the definition and the
 *       use?" walk must not enter the dead arm (a call in an arm that
 *       never runs cannot have written anything).</li>
 * </ul>
 *
 * <p>All three used to be answered differently &mdash; and the
 * disagreement is what turned the Juliet {@code goodG2B} variants into
 * false positives once the TAC started emitting the merge Phi. This
 * class is the single answer they now share.</p>
 *
 * <p><b>Scope.</b> Only a <em>literal</em> branch condition counts.
 * A condition that is a call result (e.g. {@code staticReturnsFalse()})
 * is not folded here: deciding it needs the call graph, which this
 * class deliberately does not depend on. An unknown condition leaves
 * both edges live, which is the conservative answer.</p>
 */
public final class CfgLiveness {

    private final TacFunction function;
    private final Map<String, TacBasicBlock> blocksByLabel = new LinkedHashMap<>();

    /**
     * R383: an IDENTITY map, not a {@link LinkedHashMap}.  The
     * instruction records compare by value, so two equal instructions -
     * two {@code delete p} in the two arms of a branch - share a key
     * and the later one overwrites the earlier one's block.  Two
     * releases that sit in different blocks then look like they sit in
     * the same one, and the mutual-exclusion test cannot see that only
     * one of them runs: the control-flow family of CWE-415 reported a
     * double free on its GOOD side (the two arms of one branch) and
     * stayed silent on its BAD side.
     */
    private final Map<TacInstruction, String> blockOfInstruction =
            new java.util.IdentityHashMap<>();

    /** Lazily computed: the blocks reachable from the function entry. */
    private Set<String> reachableLabels;

    /**
     * R389: the lazily computed trip counts of this function's loops.
     * They do not depend on the walk, so they are computed once.
     */
    private LoopTripCount tripCounts;

    public CfgLiveness(TacFunction function) {
        this.function = function;
        if (function == null) return;
        for (TacBasicBlock b : function.blocks()) {
            if (b == null) continue;
            blocksByLabel.put(b.label(), b);
            for (TacInstruction ins : b.instructions()) {
                blockOfInstruction.put(ins, b.label());
            }
        }
    }

    /** Convenience factory. */
    public static CfgLiveness of(TacFunction function) {
        return new CfgLiveness(function);
    }

    /**
     * The blocks reachable from the function entry, following only the
     * edges a constant-condition branch leaves open.
     *
     * <p>When the CFG is not closed &mdash; some block falls through to a
     * successor the CFG does not record &mdash; the walk cannot answer
     * the question, and every block is reported as reachable. That is
     * the conservative answer: a block we cannot prove dead is live,
     * so no value is dropped from a merge and no true positive is
     * lost. The alternative (pruning on an incomplete CFG) silently
     * pinned merged variables to the wrong value.</p>
     */
    public Set<String> reachableLabels() {
        if (reachableLabels != null) return reachableLabels;
        Set<String> reach = new LinkedHashSet<>();
        List<TacBasicBlock> blocks = function == null ? List.of() : function.blocks();
        if (!blocks.isEmpty()) {
            if (!cfgClosed()) {
                // The CFG does not say where some block goes, so we
                // cannot tell which blocks are unreachable.
                for (TacBasicBlock b : blocks) {
                    if (b != null) reach.add(b.label());
                }
                reachableLabels = reach;
                return reach;
            }
            String entry = blocks.get(0).label();
            reach.add(entry);
            Deque<String> work = new ArrayDeque<>();
            work.add(entry);
            while (!work.isEmpty()) {
                String label = work.poll();
                TacBasicBlock block = blocksByLabel.get(label);
                if (block == null) continue;
                for (String succ : liveSuccessors(block)) {
                    if (reach.add(succ)) work.add(succ);
                }
            }
        }
        reachableLabels = reach;
        return reach;
    }

    /**
     * Whether the CFG says where every block goes.
     *
     * <p>A block that ends the function (a {@code Return} or a
     * {@code Resume}) legitimately has no successor. A block that ends
     * with anything else and still has no successor falls through to a
     * successor the CFG does not record &mdash; the reachability walk
     * would then stop early and call everything beyond it
     * unreachable.</p>
     */
    public boolean cfgClosed() {
        for (TacBasicBlock b : blocksByLabel.values()) {
            if (b.successors().size() > 0) continue;
            if (b.instructions().isEmpty()) continue;
            TacInstruction term = terminatorOf(b);
            if (term instanceof TacInstruction.Return
                    || term instanceof TacInstruction.Resume) {
                continue;
            }
            return false;
        }
        return true;
    }

    /**
     * The successors of {@code block} that control flow can still take.
     *
     * <p>A branch with a literal condition has one unreachable arm;
     * every other terminator leaves all of its edges open. A switch
     * with a literal selector keeps only the arm its value selects
     * and the default arm. A block whose terminator is not a branch
     * (a switch, for instance) keeps all of its recorded successors
     * &mdash; dropping them would make the switch's targets look
     * unreachable.</p>
     */
    public List<String> liveSuccessors(TacBasicBlock block) {
        if (block == null) return List.of();
        TacInstruction term = terminatorOf(block);
        if (term instanceof TacInstruction.Branch br) {
            TacOperand c = br.condition();
            if (c instanceof TacOperand.TacConst k) {
                Object raw = k.value();
                long n = 0;
                if (raw instanceof Number num) n = num.longValue();
                else if (raw instanceof Character ch) n = ch.charValue();
                else if (raw instanceof Boolean b) n = b ? 1 : 0;
                else n = 1;
                String live = (n != 0) ? br.trueLabel() : br.falseLabel();
                return live == null ? List.of() : List.of(live);
            }
            List<String> both = new java.util.ArrayList<>(2);
            if (br.trueLabel() != null) both.add(br.trueLabel());
            if (br.falseLabel() != null) both.add(br.falseLabel());
            return both;
        }
        if (term instanceof TacInstruction.Switch sw) {
            // R269: a switch on a literal selects exactly one arm.
            // The Juliet corpus uses that shape for the "switch(5)"
            // flow variants, where the arm the value does not select
            // never runs - and the value that arm carries must not
            // reach the merge.
            Long selected = literalValue(sw.condition());
            if (selected == null) return block.successors();
            List<String> live = new java.util.ArrayList<>(2);
            boolean matched = false;
            for (TacInstruction.Case c : sw.cases()) {
                if (c.value() == selected && c.label() != null) {
                    live.add(c.label());
                    matched = true;
                }
            }
            // The default arm runs only when no case matches. When a
            // case does match and falls through, the reachability
            // walk finds the default through that fall-through edge.
            if (!matched && sw.defaultLabel() != null) live.add(sw.defaultLabel());
            return live;
        }
        if (term instanceof TacInstruction.Goto g) {
            return g.target() == null ? List.of() : List.of(g.target());
        }
        // Everything else (switch, return, ...) keeps its edges.
        return block.successors();
    }

    /**
     * The integer value of a literal operand, or null when the operand
     * is not a literal integer.
     */
    private static Long literalValue(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return null;
        Object raw = c.value();
        if (raw instanceof Number num) return num.longValue();
        if (raw instanceof Character ch) return (long) ch.charValue();
        return null;
    }

    /**
     * Whether the edge from {@code predLabel} into {@code mergeLabel}
     * can be taken.
     *
     * <p>An incoming edge whose source block is unreachable &mdash; because
     * a branch with a constant condition never goes there &mdash; carries
     * no value. Counting it would merge two different values and lose
     * the value the live arm leaves behind.</p>
     */
    public boolean isLiveIncoming(String predLabel, String mergeLabel) {
        if (predLabel == null) return true;
        if (!reachableLabels().contains(predLabel)) return false;
        if (mergeLabel == null) return true;
        TacBasicBlock pb = blocksByLabel.get(predLabel);
        if (pb == null) return true;
        for (String succ : liveSuccessors(pb)) {
            if (mergeLabel.equals(succ)) return true;
        }
        return false;
    }

    /**
     * The incoming edges of {@code phi} that can actually be taken.
     * Returns an empty list when every incoming edge is dead (the merge
     * itself is unreachable, so nothing is known about its value).
     */
    public List<TacInstruction.Phi.Incoming> liveIncoming(TacInstruction.Phi phi) {
        List<TacInstruction.Phi.Incoming> out = new java.util.ArrayList<>();
        if (phi == null) return out;
        String mergeLabel = blockOfInstruction.get(phi);
        for (TacInstruction.Phi.Incoming inc : phi.incoming()) {
            if (isLiveIncoming(inc.predecessorLabel(), mergeLabel)) {
                out.add(inc);
            }
        }
        return out;
    }

    /** The label of the block that holds {@code ins}, or null. */
    public String blockOf(TacInstruction ins) {
        return blockOfInstruction.get(ins);
    }

    /**
     * R314: the blocks control flow can reach from {@code label}.
     *
     * <p>The walk follows the same edges {@link #liveSuccessors} keeps,
     * so a branch with a literal condition still contributes only its
     * live arm.  When the CFG does not say where a block goes, the walk
     * cannot answer the question, and every block is reported as
     * reachable &mdash; the conservative answer, because a block nobody
     * can prove unreachable may still run.</p>
     */
    public Set<String> reachableFrom(String label) {
        Set<String> all = new LinkedHashSet<>();
        if (function == null || label == null) return all;
        if (!cfgClosed()) {
            for (TacBasicBlock b : blocksByLabel.values()) {
                if (b != null) all.add(b.label());
            }
            return all;
        }
        all.add(label);
        Deque<String> work = new ArrayDeque<>();
        work.add(label);
        while (!work.isEmpty()) {
            String cur = work.poll();
            TacBasicBlock block = blocksByLabel.get(cur);
            if (block == null) continue;
            for (String succ : liveSuccessors(block)) {
                if (all.add(succ)) work.add(succ);
            }
        }
        return all;
    }

    /**
     * R386: the blocks control flow can reach from a block WITHOUT
     * passing through one of the blocked blocks.
     *
     * <p>This is the question a leak asks: "is there a path from the
     * allocation to the exit that does not pass a free of the block".
     * The plain {@link #reachableFrom} cannot answer it - it walks
     * through the free as well.</p>
     *
     * <p>The block the walk starts at is part of the answer, unless it
     * is blocked itself: a free in the very block that holds the
     * allocation ends the question there, because every path through
     * that block frees the block.</p>
     *
     * <p><b>R389: a loop that runs at least once is a passage.</b>  A
     * canonical loop whose condition holds at its first evaluation runs
     * its body before it can be left, so the loop's exit is reachable
     * only THROUGH the body.  The CFG does not say that - it has an
     * edge from the header straight to the exit, the arm on which the
     * condition is false - and a walk that takes that edge reads a
     * path that skips the body.  When the body cannot be traversed
     * without passing a blocked block, the body always runs, so the
     * edge is dropped: the walk then finds no path to the exit, and
     * the question "can the block survive to the exit?" is answered
     * "no" - which is the truth for a program that releases the block
     * inside a loop that always runs.</p>
     *
     * <p>When the CFG does not say where some block goes, the walk
     * cannot answer the question and reports every block - the
     * conservative answer, because a block nobody can prove
     * unreachable may still run.</p>
     *
     * @param from    the block the walk starts at
     * @param blocked the blocks the walk must not pass
     * @return the blocks the walk reached
     */
    public Set<String> reachableAvoiding(String from, Set<String> blocked) {
        Set<String> all = new LinkedHashSet<>();
        if (function == null || from == null) return all;
        if (!cfgClosed()) {
            for (TacBasicBlock b : blocksByLabel.values()) {
                if (b != null) all.add(b.label());
            }
            return all;
        }
        Map<String, String> closedExits = closedLoopExits(blocked);
        Deque<String> work = new ArrayDeque<>();
        Set<String> seen = new LinkedHashSet<>();
        work.add(from);
        while (!work.isEmpty()) {
            String cur = work.poll();
            if (!seen.add(cur)) continue;
            if (blocked != null && blocked.contains(cur)) continue;
            all.add(cur);
            TacBasicBlock b = blocksByLabel.get(cur);
            if (b == null) continue;
            String closed = closedExits.get(cur);
            for (String succ : liveSuccessors(b)) {
                // R389: the edge that leaves a loop whose body always
                // runs is only taken AFTER the body ran, and the walk
                // cannot have got there without the body.
                if (closed != null && closed.equals(succ)) continue;
                work.add(succ);
            }
        }
        return all;
    }

    /**
     * R389: the edges that a loop which always runs does not offer.
     *
     * <p>The result maps a loop's header label to the label of the
     * successor that leaves the loop without running the body.  Only a
     * loop whose body cannot be traversed without passing a blocked
     * block is in the map: that loop always runs its body, so the edge
     * that skips it is not a path the program can take.</p>
     *
     * @param blocked the blocks the walk must not pass
     * @return the header label -&gt; the edge the walk may not take
     */
    private Map<String, String> closedLoopExits(Set<String> blocked) {
        Map<String, String> out = new LinkedHashMap<>();
        if (function == null) return out;
        Map<String, LoopInfo> infos = function.loopInfos();
        if (infos == null || infos.isEmpty()) return out;
        LoopTripCount trips = tripCounts();
        for (Map.Entry<String, LoopInfo> e : infos.entrySet()) {
            String header = e.getKey();
            LoopInfo info = e.getValue();
            if (info == null) continue;
            if (!trips.runsAtLeastOnce(header)) continue;
            String body = info.bodyLabel();
            String exit = info.exitLabel();
            if (body == null || exit == null || body.equals(exit)) continue;
            TacBasicBlock headerBlock = blocksByLabel.get(header);
            if (headerBlock == null) continue;
            // The edge has to be one the header really offers.
            if (!liveSuccessors(headerBlock).contains(exit)) continue;
            if (bodyTraversable(header, body, info.stepLabel(), blocked)) continue;
            out.put(header, exit);
        }
        return out;
    }

    /**
     * R389: whether the loop's body can be walked from its entry to the
     * block that ends the iteration, without passing a blocked block.
     *
     * <p>A body that cannot be walked that way always runs: every path
     * through it passes a blocked block, and the blocked blocks are the
     * ones the walk may not pass either.  The two questions agree by
     * construction, so the walk and this test never disagree about
     * whether the loop can be left without the blocked block.</p>
     *
     * @param header  the loop's header label
     * @param body    the loop's body label
     * @param step    the label of the block that ends the iteration
     * @param blocked the blocks the walk must not pass
     * @return true when the body can be walked through
     */
    private boolean bodyTraversable(String header, String body, String step,
                                    Set<String> blocked) {
        if (body == null || step == null) return true;
        if (!blocksByLabel.containsKey(body)) return true;
        // The block that ends the iteration is not in the CFG: the
        // question cannot be answered, and the conservative answer keeps
        // the edge.
        if (!blocksByLabel.containsKey(step)) return true;
        Deque<String> work = new ArrayDeque<>();
        Set<String> seen = new LinkedHashSet<>();
        work.add(body);
        while (!work.isEmpty()) {
            String cur = work.poll();
            if (!seen.add(cur)) continue;
            if (blocked != null && blocked.contains(cur)) continue;
            if (cur.equals(step)) return true;
            // The header starts the next iteration: it is not part of
            // this one, and walking through it would let the walk find
            // the step block through the loop's own back edge.
            if (cur.equals(header)) continue;
            TacBasicBlock b = blocksByLabel.get(cur);
            if (b == null) continue;
            for (String succ : liveSuccessors(b)) {
                work.add(succ);
            }
        }
        return false;
    }

    /**
     * R389: the trip counts of this function's loops, computed once.
     */
    private LoopTripCount tripCounts() {
        if (tripCounts == null) {
            tripCounts = LoopTripCount.of(function);
        }
        return tripCounts;
    }

    /**
     * R314: whether control flow can go from one block to another.
     *
     * <p>An unknown answer is a "yes": the question decides whether a
     * report is suppressed, and a suppression that rests on an
     * incomplete CFG would hide a real defect.</p>
     */
    public boolean canReach(String from, String to) {
        if (from == null || to == null) return true;
        if (from.equals(to)) return true;
        return reachableFrom(from).contains(to);
    }

    /**
     * R314: whether two blocks can never both run.
     *
     * <p>Two blocks are mutually exclusive when neither can reach the
     * other: the control flow leaves the first and never comes back to
     * the second.  That is the shape of an {@code if}/{@code else} -
     * one arm runs, the other does not - and a checker that reports on
     * both arms reports a defect that cannot happen.</p>
     */
    public boolean mutuallyExclusive(String a, String b) {
        if (a == null || b == null) return false;
        if (a.equals(b)) return false;
        if (!cfgClosed()) return false;
        return !canReach(a, b) && !canReach(b, a);
    }

    /** The block with the given label, or null. */
    public TacBasicBlock blockByLabel(String label) {
        return label == null ? null : blocksByLabel.get(label);
    }

    /** The instruction that ends a block. */
    public static TacInstruction terminatorOf(TacBasicBlock block) {
        if (block == null) return null;
        List<TacInstruction> insns = block.instructions();
        for (int i = insns.size() - 1; i >= 0; i--) {
            TacInstruction ins = insns.get(i);
            if (ins instanceof TacInstruction.Nop
                    || ins instanceof TacInstruction.Comment) {
                continue;
            }
            return ins;
        }
        return null;
    }
}
