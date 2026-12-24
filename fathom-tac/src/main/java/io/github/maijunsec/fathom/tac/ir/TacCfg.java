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
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable control-flow graph of a single {@link TacFunction}.
 *
 * <p>Built from a {@link TacFunction} via {@link TacCfgBuilder#build(TacFunction)}.
 * The CFG augments the basic blocks with typed edges so that downstream
 * data-flow analyses (reaching-defs, live-vars, dominators, …) can
 * distinguish normal fall-through from unwind edges, return edges, and
 * phantom edges introduced by structured control flow.</p>
 *
 * <h2>Edge classification</h2>
 * <ul>
 *   <li>{@link EdgeKind#NORMAL} — unconditional {@code goto}, switch arm,
 *       branch taken, or fall-through when the predecessor is unterminated.</li>
 *   <li>{@link EdgeKind#UNWIND} — exception edge from a {@link TacInstruction.Invoke}
 *       to a {@link TacInstruction.LandingPad}.</li>
 *   <li>{@link EdgeKind#RETURN} — synthetic edge from any block ending in
 *       {@link TacInstruction.Return} (or {@link TacInstruction.Resume}) to
 *       the exit node.</li>
 * </ul>
 *
 * <h2>Synthetic exit</h2>
 * <p>The CFG has a single synthetic exit node {@link #exitLabel()} which
 * represents the function's return. Every {@link TacInstruction.Return}
 * produces an edge from its block to the exit. The exit has no outgoing
 * edges and is omitted from the live traversal order.</p>
 *
 * <p>The CFG does not own the original {@link TacFunction} — it stores
 * snapshots of block labels and instructions so it can outlive a rebuild
 * of the function.</p>
 */
public final class TacCfg {

    /** Kind of CFG edge. */
    public enum EdgeKind { NORMAL, UNWIND, RETURN }

    /** One directed edge in the CFG. */
    public record CfgEdge(String from, String to, EdgeKind kind, int sourceIndex) {
        public CfgEdge {
            Objects.requireNonNull(from, "from");
            Objects.requireNonNull(to, "to");
            Objects.requireNonNull(kind, "kind");
            if (sourceIndex < 0) throw new IllegalArgumentException("sourceIndex");
        }

        @Override public String toString() {
            return from + " --" + kind.name().toLowerCase() + "--> " + to
                    + (sourceIndex == 0 ? "" : "  [" + sourceIndex + "]");
        }
    }

    /** Snapshot of one basic block's instructions. */
    public record CfgBlock(String label, List<TacInstruction> instructions) {
        public CfgBlock {
            Objects.requireNonNull(label, "label");
            instructions = List.copyOf(instructions);
        }
    }

    private final String entryLabel;
    private final String exitLabel;
    private final List<CfgBlock> blocks;          // pre-order: entry, then rest
    private final List<CfgEdge>  edges;           // all edges (in, out, return, unwind)
    private final Map<String, Integer> index;     // label -> index in blocks()
    private final Map<String, List<CfgEdge>> outgoing; // label -> outgoing edges
    private final Map<String, List<CfgEdge>> incoming; // label -> incoming edges

    TacCfg(String entryLabel, String exitLabel,
           List<CfgBlock> blocks, List<CfgEdge> edges) {
        this.entryLabel = Objects.requireNonNull(entryLabel, "entryLabel");
        this.exitLabel  = Objects.requireNonNull(exitLabel,  "exitLabel");
        this.blocks  = List.copyOf(blocks);
        this.edges   = List.copyOf(edges);

        Map<String, Integer> idx = new LinkedHashMap<>();
        for (int i = 0; i < blocks.size(); i++) idx.put(blocks.get(i).label(), i);
        this.index = Collections.unmodifiableMap(idx);

        Map<String, List<CfgEdge>> out = new LinkedHashMap<>();
        Map<String, List<CfgEdge>> in  = new LinkedHashMap<>();
        for (CfgEdge e : edges) {
            out.computeIfAbsent(e.from(), k -> new ArrayList<>()).add(e);
            in .computeIfAbsent(e.to(),   k -> new ArrayList<>()).add(e);
        }
        Map<String, List<CfgEdge>> outImm = new LinkedHashMap<>();
        out.forEach((k, v) -> outImm.put(k, List.copyOf(v)));
        Map<String, List<CfgEdge>> inImm  = new LinkedHashMap<>();
        in .forEach((k, v) -> inImm .put(k, List.copyOf(v)));
        this.outgoing = Collections.unmodifiableMap(outImm);
        this.incoming = Collections.unmodifiableMap(inImm);
    }

    public String entryLabel() { return entryLabel; }
    public String exitLabel()  { return exitLabel;  }

    /** Pre-order list of blocks (entry first, then insertion order). */
    public List<CfgBlock> blocks() { return blocks; }

    /** All edges (normal, unwind, return). */
    public List<CfgEdge> edges() { return edges; }

    /** Index of a block by label, or {@code -1} if not present. */
    public int indexOf(String label) {
        Integer i = index.get(label);
        return i == null ? -1 : i;
    }

    /** True if a block with {@code label} exists in the CFG. */
    public boolean hasBlock(String label) { return index.containsKey(label); }

    /** Outgoing edges from {@code label} (never null; empty list if no successors). */
    public List<CfgEdge> successors(String label) {
        List<CfgEdge> es = outgoing.get(label);
        return es == null ? List.of() : es;
    }

    /** Incoming edges to {@code label} (never null; empty list if no predecessors). */
    public List<CfgEdge> predecessors(String label) {
        List<CfgEdge> es = incoming.get(label);
        return es == null ? List.of() : es;
    }

    /** Successor labels filtered by edge kind. */
    public List<String> successorsByKind(String label, EdgeKind kind) {
        List<String> out = new ArrayList<>();
        for (CfgEdge e : successors(label)) if (e.kind() == kind) out.add(e.to());
        return List.copyOf(out);
    }

    /**
     * Reverse post-order traversal of the CFG, starting at {@link #entryLabel()}.
     * The exit node and any unreachable blocks are omitted.
     */
    public List<String> reversePostOrder() {
        List<String> order = new ArrayList<>();
        java.util.Deque<Frame> stack = new java.util.ArrayDeque<>();
        stack.push(new Frame(entryLabel()));
        java.util.Set<String> visited = new java.util.HashSet<>();
        while (!stack.isEmpty()) {
            Frame f = stack.peek();
            List<CfgEdge> succs = successors(f.label);
            if (f.child < succs.size()) {
                String next = succs.get(f.child).to();
                f.child++;
                if (next.equals(exitLabel)) continue;
                if (visited.add(next)) stack.push(new Frame(next));
            } else {
                stack.pop();
                order.add(f.label);
            }
        }
        Collections.reverse(order);
        return List.copyOf(order);
    }

    /** Blocks unreachable from the entry. */
    public List<String> unreachable() {
        java.util.Set<String> reachable = new java.util.HashSet<>();
        java.util.Deque<String> work = new java.util.ArrayDeque<>();
        work.push(entryLabel());
        reachable.add(entryLabel());
        while (!work.isEmpty()) {
            String b = work.pop();
            for (CfgEdge e : successors(b)) {
                if (reachable.add(e.to())) work.push(e.to());
            }
        }
        List<String> dead = new ArrayList<>();
        for (CfgBlock b : blocks) if (!reachable.contains(b.label())) dead.add(b.label());
        return List.copyOf(dead);
    }

    @Override
    public String toString() {
        return "TacCfg(" + blocks.size() + " blocks, " + edges.size() + " edges, "
                + "entry=" + entryLabel + ", exit=" + exitLabel + ")";
    }

    /** Mutable frame used by the iterative RPO walk. */
    private static final class Frame {
        final String label;
        int child;
        Frame(String label) { this.label = label; }
    }
}