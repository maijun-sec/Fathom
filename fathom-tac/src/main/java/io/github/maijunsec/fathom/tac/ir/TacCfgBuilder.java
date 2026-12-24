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
package io.github.maijunsec.fathom.tac.ir;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Builds a {@link TacCfg} from a {@link TacFunction}.
 *
 * <p>Usage:</p>
 * <pre>
 *     TacCfg cfg = TacCfgBuilder.build(function);
 *     for (TacCfg.CfgEdge e : cfg.successors("entry")) { … }
 * </pre>
 *
 * <h2>How blocks are classified</h2>
 * <p>For every block the builder looks at its terminator (last instruction)
 * and decides outgoing edges:</p>
 * <ul>
 *   <li>{@link TacInstruction.Goto}     → NORMAL edge(s) to target label(s).</li>
 *   <li>{@link TacInstruction.Branch}   → NORMAL edge to true-label and NORMAL
 *       edge to false-label. The "kind" of an edge may carry an index that
 *       marks which branch arm produced it (0 = true, 1 = false).</li>
 *   <li>{@link TacInstruction.Switch}   → NORMAL edges, one per case arm, plus
 *       a NORMAL edge to the default label.</li>
 *   <li>{@link TacInstruction.Return}   → RETURN edge to the synthetic exit.</li>
 *   <li>{@link TacInstruction.Resume}   → RETURN edge to the synthetic exit.</li>
 *   <li>{@link TacInstruction.Invoke}   → NORMAL edge to {@code normalLabel}
 *       and UNWIND edge to {@code unwindLabel}.</li>
 *   <li>{@link TacInstruction.LandingPad} → NORMAL edges, one per catch
 *       clause.</li>
 *   <li>no terminator                   → NORMAL fall-through to the next
 *       block in {@link TacFunction#blocks()} order.</li>
 * </ul>
 *
 * <p>The synthetic exit label is {@link TacFunction#EXIT_LABEL} if that
 * label exists in the function; otherwise it is a fresh label
 * {@code __tac_exit__}.</p>
 */
public final class TacCfgBuilder {

    /** Reusable per-build scratch state. {@link #build} is reentrant. */
    private static final class Scratch {
        final List<TacCfg.CfgBlock> blocks = new ArrayList<>();
        final List<TacCfg.CfgEdge>  edges  = new ArrayList<>();
        final Set<String> added = new HashSet<>();
        int sourceIndex = 0;
        Scratch reset() { blocks.clear(); edges.clear(); added.clear(); sourceIndex = 0; return this; }
    }

    private TacCfgBuilder() {}

    /** Build the CFG for {@code fn}. The result is independent of the function. */
    public static TacCfg build(TacFunction fn) {
        Objects.requireNonNull(fn, "fn");
        Scratch s = new Scratch();
        try {
            return buildInto(fn, s);
        } finally {
            s.reset();
        }
    }

    private static TacCfg buildInto(TacFunction fn, Scratch s) {
        // 1) Snapshot every block, in declaration order. Insertion order
        //    determines fall-through targets.
        for (TacBasicBlock block : fn.blocks()) {
            if (s.added.add(block.label())) {
                s.blocks.add(new TacCfg.CfgBlock(block.label(), block.instructions()));
            }
        }

        // 2) Walk every block and emit typed edges for its terminator.
        String nextLabel = null;
        List<TacBasicBlock> ordered = fn.blocks();
        TacCfg.CfgBlock[] blocks = s.blocks.toArray(new TacCfg.CfgBlock[0]);
        for (int i = 0; i < blocks.length; i++) {
            TacCfg.CfgBlock b = blocks[i];
            // fall-through: next block in declaration order, if any
            if (i + 1 < blocks.length) nextLabel = blocks[i + 1].label();
            else                            nextLabel = null;
            classifyAndEmit(b, ordered, nextLabel, fn, s);
        }

        // 3) Ensure the synthetic exit block exists.
        String exitLabel = pickExitLabel(fn, s);
        if (s.added.add(exitLabel)) {
            s.blocks.add(new TacCfg.CfgBlock(exitLabel, List.of()));
        }

        return new TacCfg(fn.blocks().get(0).label(), exitLabel, s.blocks, s.edges);
    }

    private static void classifyAndEmit(TacCfg.CfgBlock b,
                                       List<TacBasicBlock> ordered,
                                       String fallthrough,
                                       TacFunction fn,
                                       Scratch s) {
        List<TacInstruction> ins = b.instructions();
        if (ins.isEmpty()) {
            emitFallthrough(b.label(), fallthrough, s);
            return;
        }
        TacInstruction last = ins.get(ins.size() - 1);
        // Strip any trailing Comments — they don't change control flow.
        while (last instanceof TacInstruction.Comment) {
            int idx = ins.size() - 1;
            if (idx <= 0) { emitFallthrough(b.label(), fallthrough, s); return; }
            last = ins.get(idx - 1);
        }

        if (last instanceof TacInstruction.Goto g) {
            s.edges.add(new TacCfg.CfgEdge(b.label(), g.target(), TacCfg.EdgeKind.NORMAL, 0));
            return;
        }
        if (last instanceof TacInstruction.Branch br) {
            s.edges.add(new TacCfg.CfgEdge(b.label(), br.trueLabel(),  TacCfg.EdgeKind.NORMAL, 0));
            s.edges.add(new TacCfg.CfgEdge(b.label(), br.falseLabel(), TacCfg.EdgeKind.NORMAL, 1));
            return;
        }
        if (last instanceof TacInstruction.Switch sw) {
            int idx = 0;
            for (TacInstruction.Case c : sw.cases()) {
                s.edges.add(new TacCfg.CfgEdge(b.label(), c.label(), TacCfg.EdgeKind.NORMAL, idx++));
            }
            s.edges.add(new TacCfg.CfgEdge(b.label(), sw.defaultLabel(), TacCfg.EdgeKind.NORMAL, idx));
            return;
        }
        if (last instanceof TacInstruction.Invoke iv) {
            s.edges.add(new TacCfg.CfgEdge(b.label(), iv.normalLabel(), TacCfg.EdgeKind.NORMAL,  0));
            s.edges.add(new TacCfg.CfgEdge(b.label(), iv.unwindLabel(), TacCfg.EdgeKind.UNWIND, 0));
            return;
        }
        if (last instanceof TacInstruction.LandingPad lp) {
            int idx = 0;
            for (TacInstruction.CatchClause cc : lp.clauses()) {
                s.edges.add(new TacCfg.CfgEdge(b.label(), cc.handlerLabel(), TacCfg.EdgeKind.NORMAL, idx++));
            }
            return;
        }
        if (last instanceof TacInstruction.Return || last instanceof TacInstruction.Resume) {
            s.edges.add(new TacCfg.CfgEdge(b.label(), pickExitLabel(fn, s), TacCfg.EdgeKind.RETURN, 0));
            return;
        }
        // Unknown terminator (or no terminator) — fall through to the next block.
        emitFallthrough(b.label(), fallthrough, s);
    }

    private static void emitFallthrough(String from, String to, Scratch s) {
        if (to != null && !to.equals(from)) {
            s.edges.add(new TacCfg.CfgEdge(from, to, TacCfg.EdgeKind.NORMAL, 0));
        }
    }

    /**
     * Use {@link TacFunction#EXIT_LABEL} if it exists in the function; else
     * introduce a synthetic {@code __tac_exit__} label and add a block for it.
     */
    private static String pickExitLabel(TacFunction fn, Scratch s) {
        if (fn.hasBlock(TacFunction.EXIT_LABEL)) return TacFunction.EXIT_LABEL;
        return "__tac_exit__";
    }
}