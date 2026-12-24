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

import java.util.Map;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R460 (2026-08-11): optional refinement of
 * {@link TransferFunction} for domains that need
 * access to the per-variable fact map to fold
 * expressions.
 *
 * <p>The basic {@code transferInstruction} hook only
 * sees the instruction, not the operand facts. A
 * {@code RefinedTransfer} can implement
 * {@link #transferWithFacts} to look up operand
 * facts and do smarter transfer (e.g. const-fold a
 * BinaryOp when both operands are known consts).</p>
 *
 * <p>Default implementation: just returns the
 * already-computed out-fact unchanged.</p>
 *
 * @param <V> the lattice value type
 */
public interface RefinedTransfer<V> extends TransferFunction<V> {

    /**
     * Refine the out-fact using the current fact map.
     *
     * <p>The {@code outFact} is the default
     * {@code transferInstruction(ins, top)} result;
     * this method can override it (e.g. for BinaryOp,
     * if both operands are const, fold the operation).</p>
     *
     * <p>Default: return {@code outFact} unchanged.</p>
     */
    default V transferWithFacts(TacInstruction ins, V outFact,
                                Map<TacOperand.TacVar, V> facts) {
        return outFact;
    }
}
