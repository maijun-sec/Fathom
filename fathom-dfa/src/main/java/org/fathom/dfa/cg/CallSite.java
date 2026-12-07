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
package org.fathom.dfa.cg;

import java.util.Objects;

import org.fathom.tac.ir.TacInstruction;

import org.fathom.dfa.store.GlobalFunctionId;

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
 * <p>{@code CallSite} is an immutable value; the builder is the sole
 * constructor.</p>
 */
public record CallSite(
        GlobalFunctionId caller,
        GlobalFunctionId callee,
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

    public CallSite {
        Objects.requireNonNull(caller, "caller");
        Objects.requireNonNull(callee, "callee");
        Objects.requireNonNull(kind, "kind");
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
