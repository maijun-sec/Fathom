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

import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R386: the constant a function hands back.
 *
 * <p>The answer is the value every <em>reachable</em> return hands
 * back, and only when they all agree.  Two things make the answer
 * useful:</p>
 *
 * <ul>
 *   <li>a return that carries no value says nothing.  The translator
 *       emits one after a return statement - in the block that
 *       statement sealed - and that block is not reachable, so it is
 *       not evidence of anything.  Without this, the Juliet helper
 *       {@code static int staticReturnsFalse() { return 0; }} would
 *       look like a function that returns "0 and something
 *       unknown";</li>
 *   <li>two returns that disagree say nothing either, and so does a
 *       return of a value that is not a constant.</li>
 * </ul>
 *
 * <p>This is the one reader of the shape.  The cross-function
 * constant propagation keeps a per-function return value of its own,
 * but it joins EVERY return of the function - including the
 * unreachable one - so it cannot answer the question this class
 * answers.</p>
 */
public final class ConstantReturnValues {

    private ConstantReturnValues() { }

    /**
     * The constant the function hands back.
     *
     * @param fn the function
     * @return the constant, or null when the function does not hand
     *         back one constant
     */
    public static Long constantReturnValue(TacFunction fn) {
        if (fn == null) return null;
        Set<String> live = CfgLiveness.of(fn).reachableLabels();
        Long value = null;
        boolean sawReturn = false;
        for (TacBasicBlock block : fn.blocks()) {
            if (block == null) continue;
            if (!live.contains(block.label())) continue;
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Return r)) continue;
                sawReturn = true;
                Long v = numericValue(r.value());
                if (v == null) return null;
                if (value == null) {
                    value = v;
                } else if (!value.equals(v)) {
                    return null;
                }
            }
        }
        if (!sawReturn) return null;
        return value;
    }

    /**
     * The number a literal operand carries.
     *
     * @param op the operand
     * @return the number, or null when the operand is not a number
     */
    private static Long numericValue(TacOperand op) {
        if (!(op instanceof TacOperand.TacConst c)) return null;
        Object raw = c.value();
        if (raw instanceof Number n) return n.longValue();
        if (raw instanceof Boolean b) return b ? 1L : 0L;
        if (raw instanceof Character ch) return (long) ch.charValue();
        return null;
    }
}
