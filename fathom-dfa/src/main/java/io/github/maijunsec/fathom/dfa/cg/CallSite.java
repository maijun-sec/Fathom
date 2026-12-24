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
package io.github.maijunsec.fathom.dfa.cg;

import java.util.List;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;

import io.github.maijunsec.fathom.dfa.store.GlobalFunctionId;

/**
 * An observed call site in the program.
 *
 * <p>Each {@link TacInstruction.Call} /
 * {@link TacInstruction.Invoke} /
 * {@link TacInstruction.VariadicCall} in the IR reduces to exactly one
 * {@code CallSite} after {@link GlobalCallGraphBuilder} walks the store.
 * Two call sites from the same caller to the same callee are kept as
 * separate records, so a caller can attribute findings to the actual
 * instruction (e.g. for source-location reporting).</p>
 *
 * <h2>R261: the callee and the candidate set</h2>
 *
 * <p>A call instruction has exactly one <em>selected</em> callee
 * ({@link #callee()}) but it may have several <em>possible</em> ones.
 * The classic case is a virtual call: the IR names the method
 * statically, and the definition that actually runs depends on the
 * dynamic type of the receiver, which the TAC does not resolve. A
 * function-pointer call has the same shape.</p>
 *
 * <p>Before R261 the record had room for one callee only, so a
 * candidate set could not be represented at all: a class-hierarchy
 * dispatch, a reachability-driven dispatch and a points-to-driven
 * dispatch all had nowhere to put their result. {@link #candidates()}
 * is that missing slot. It always contains {@link #callee()} and may
 * contain more; the graph's <em>edges</em> still follow the selected
 * callee, so nothing about the existing traversal changes unless a
 * consumer asks for the candidate set explicitly.</p>
 *
 * <p>{@code CallSite} is an immutable value; the builder is the sole
 * constructor.</p>
 */
public record CallSite(
        GlobalFunctionId caller,
        GlobalFunctionId callee,
        List<GlobalFunctionId> candidates,
        TacInstruction callInstruction,
        Kind kind) {

    /** Whether the callee is statically named or recovered from a
     *  function-pointer operand. */
    public enum Kind {
        /** Direct call: the callee operand is a {@code TacConst}
         *  (e.g. {@code call f}). The namespace of the {@code callee}
         *  id is {@code "inline"}. */
        DIRECT,
        /** Indirect call: the callee operand is a {@code TacVar}
         *  (function pointer / dynamic dispatch). The namespace of
         *  the {@code callee} id is {@code "indirect"}; a refinement
         *  pass may add a parallel {@code DIRECT} edge after
         *  resolution. */
        INDIRECT,
        /** R87B: a known standard library call. The callee id is
         *  omitted from the closed-graph node set so the dataflow
         *  worklist doesn't waste time analysing printf / fopen /
         *  malloc bodies we have no source for. The graph still
         *  records the edge so consumers can tell a sink call
         *  happened at a particular instruction. */
        LIBRARY
    }

    /**
     * A call site with a single possible callee. The candidate set is
     * then exactly the callee, which is what every non-polymorphic
     * call site needs.
     */
    public CallSite(GlobalFunctionId caller,
                    GlobalFunctionId callee,
                    TacInstruction callInstruction,
                    Kind kind) {
        this(caller, callee, List.of(callee), callInstruction, kind);
    }

    public CallSite {
        Objects.requireNonNull(caller, "caller");
        Objects.requireNonNull(callee, "callee");
        Objects.requireNonNull(kind, "kind");
        candidates = List.copyOf(Objects.requireNonNull(candidates, "candidates"));
        if (candidates.isEmpty()) {
            throw new IllegalArgumentException("candidates must not be empty");
        }
        if (!candidates.contains(callee)) {
            throw new IllegalArgumentException(
                    "the selected callee must be one of the candidates: "
                            + callee);
        }
        // Synthetic call sites (e.g. those injected by the test
        // driver to model an external harness calling the TU-internal
        // `bad`/`good` entry points) have no underlying IR
        // instruction; the {@code callInstruction} field is null in
        // that case. We tolerate null here, but real
        // Call/Invoke/VariadicCall sites must still be non-null.
        if (callInstruction != null
                && !(callInstruction instanceof TacInstruction.Call
                || callInstruction instanceof TacInstruction.Invoke
                || callInstruction instanceof TacInstruction.VariadicCall)) {
            throw new IllegalArgumentException(
                    "callInstruction must be Call/Invoke/VariadicCall, got "
                            + callInstruction.getClass().getSimpleName());
        }
    }
}
