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
package io.github.maijunsec.fathom.dfa.analyze.dataflow;

import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacFunction;

/**
 * R460 (2026-08-11): taint source provenance.
 *
 * <p>Records <em>where</em> a taint came from. Used by
 * checkers to:</p>
 * <ul>
 *   <li>construct the user-facing report (which source
 *       library call tainted the value)</li>
 *   <li>rank findings (untrusted input from network
 *       is more severe than untrusted input from a
 *       same-process pipe)</li>
 *   <li>de-duplicate (the same taint source should
 *       produce only one finding per sink)</li>
 * </ul>
 *
 * <p>Two-part key: which function the source is in, plus
 * the local var / instruction pointer. The IR's SSA version
 * is included to distinguish {@code data_0 = recv()} from
 * {@code data_1 = recv()}.</p>
 */
public record TaintSource(
        String functionName,
        String varName,
        int varVersion,
        String sourceCallee,    // e.g. "recv", "fscanf", "getenv"
        int instructionIndex    // position in function's IR
) {
    public TaintSource {
        Objects.requireNonNull(functionName, "functionName");
        Objects.requireNonNull(varName, "varName");
        Objects.requireNonNull(sourceCallee, "sourceCallee");
    }

    /** Short string for the toString of {@link TaintValue}. */
    @Override
    public String toString() {
        return functionName + ":" + varName + "_" + varVersion
                + "<-" + sourceCallee;
    }

    public static TaintSource from(
            TacFunction fn, io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar var,
            String callee, int insnIdx) {
        return new TaintSource(
                fn.name(), var.name(), var.version(), callee, insnIdx);
    }
}
