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

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * A straight-line sequence of {@link TacInstruction}s terminated by a single
 * control-transfer instruction (or fall-through into another block).
 */
public final class TacBasicBlock implements Serializable {

    /**
     * Pinned to the value Java derives for the current class shape,
     * so existing caches keep loading and later field additions do
     * not invalidate them.
     */
    private static final long serialVersionUID = -6188452370072756706L;

    private final String label;
    private final List<TacInstruction> instructions;
    private final List<String> successors;
    private final List<String> predecessors;

    public TacBasicBlock(String label) {
        this(label, List.of());
    }

    public TacBasicBlock(String label, List<TacInstruction> seed) {
        if (label == null || label.isBlank()) {
            throw new IllegalArgumentException("label must be non-blank");
        }
        this.label = label;
        this.instructions = new ArrayList<>(seed);
        this.successors = new ArrayList<>();
        this.predecessors = new ArrayList<>();
    }

    public String label() { return label; }

    public List<TacInstruction> instructions() {
        return Collections.unmodifiableList(instructions);
    }

    public List<String> successors() {
        return Collections.unmodifiableList(successors);
    }

    public List<String> predecessors() {
        return Collections.unmodifiableList(predecessors);
    }

    public void addSuccessor(String successor) {
        if (!successors.contains(successor)) successors.add(successor);
    }

    public void addPredecessor(String predecessor) {
        if (!predecessors.contains(predecessor)) predecessors.add(predecessor);
    }

    public void appendInstruction(TacInstruction ins) { instructions.add(ins); }

    /**
     * Replace the instruction list with a new sequence. Used by the
     * {@code Mem2Reg} pass after SSA promotion. The list is defensively
     * copied so callers can't mutate the block after the splice.
     */
    public void replaceInstructions(List<TacInstruction> newInstructions) {
        instructions.clear();
        instructions.addAll(newInstructions);
    }

    public boolean isTerminated() {
        if (instructions.isEmpty()) return false;
        TacInstruction last = instructions.get(instructions.size() - 1);
        return last instanceof TacInstruction.Goto
                || last instanceof TacInstruction.Return
                || last instanceof TacInstruction.Resume;
    }

    public Set<String> successorSet() {
        return new LinkedHashSet<>(successors);
    }

    @Override
    public String toString() {
        return "Block(" + label + ", " + instructions.size() + " ins, succ="
                + successors + ")";
    }
}