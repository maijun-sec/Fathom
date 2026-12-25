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
package io.github.maijunsec.fathom.dfa.analyze.pointer;

import java.util.Map;

import io.github.maijunsec.fathom.dfa.analyze.ParamReads;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R440: the variable a base name has at a point in a function.
 *
 * <p>An address operand names the object it reaches through by its
 * <em>base name</em> only - the IR's address constant carries no SSA
 * version - so a reader that wants to ask "which pointer does this
 * address reach through?" has to find the version that name has at
 * that point.  The answer is the last definition of that name that
 * appears before the point.</p>
 *
 * <p><b>Why the version matters.</b>  The released set is keyed by the
 * SSA identity - the name <em>and</em> the version - because a name
 * alone is ambiguous: a pointer that was released and then given a
 * new value is a live pointer, and a reader that answered "released"
 * for it would report a defect that is not there.  Resolving the
 * address to the version that is live at the use keeps the address
 * shaped use and the variable shaped use on the same footing.</p>
 *
 * <p><b>Why the answer is a may-answer.</b>  The walk is in program
 * order, not in dominance order, so a definition that does not reach
 * the point can be the answer.  That is the safe direction: the reader
 * hands the caller a variable, and the caller asks whether that
 * variable was released - a variable that was never released is
 * simply not in the released set, so a wrong answer costs a finding,
 * never invents one.</p>
 */
public final class LiveVariable {

    /** The function the names live in. */
    private final TacFunction fn;

    /** The instruction's position in the function, in program order. */
    private final Map<TacInstruction, Integer> insnIdx;

    private LiveVariable(TacFunction fn, Map<TacInstruction, Integer> insnIdx) {
        this.fn = fn;
        this.insnIdx = insnIdx;
    }

    /**
     * Build the reader for {@code fn}.
     *
     * @param fn      the function
     * @param insnIdx the position of every instruction, in program order
     * @return the reader
     */
    public static LiveVariable of(TacFunction fn,
                                  Map<TacInstruction, Integer> insnIdx) {
        return new LiveVariable(fn, insnIdx);
    }

    /**
     * The variable the name has at {@code use}: the last definition of
     * that name that appears before it, or null when the name has no
     * definition before that point.
     *
     * @param baseName the name the address carried
     * @param use      the instruction that uses the address
     * @return the variable, or null
     */
    public TacOperand.TacVar at(String baseName, TacInstruction use) {
        if (fn == null || baseName == null || use == null) return null;
        if (insnIdx == null) return null;
        Integer useIdx = insnIdx.get(use);
        if (useIdx == null) return null;
        TacOperand.TacVar best = null;
        int bestIdx = -1;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                Integer idx = insnIdx.get(ins);
                if (idx == null || idx >= useIdx) continue;
                TacOperand.TacVar tv = definedBy(ins);
                if (tv == null || !tv.name().equals(baseName)) continue;
                if (idx > bestIdx) {
                    bestIdx = idx;
                    best = tv;
                }
            }
        }
        return best;
    }

    /**
     * The variable an instruction defines, or null.
     *
     * <p>The shared reader {@link ParamReads#targetOf} answers this for
     * the instruction kinds that produce a value, but not for the
     * merge: a merge defines a new version of the name, and that
     * version is the one that is live after the merge.  Adding the
     * merge to the shared reader would change what five other
     * checkers read - that is a change of its own - so the merge is
     * handled here, in the one reader that needs it.</p>
     */
    private static TacOperand.TacVar definedBy(TacInstruction ins) {
        if (ins instanceof TacInstruction.Phi phi
                && phi.target() instanceof TacOperand.TacVar pt) {
            return pt;
        }
        TacOperand target = ParamReads.targetOf(ins);
        return target instanceof TacOperand.TacVar tv ? tv : null;
    }
}
