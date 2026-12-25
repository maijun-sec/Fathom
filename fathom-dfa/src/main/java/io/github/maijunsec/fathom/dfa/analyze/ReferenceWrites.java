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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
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

import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

/**
 * R447: does a function write THROUGH one of its reference parameters?
 *
 * <p>A C++ reference parameter is the caller's object, not the callee's:
 * an assignment to it lands in the caller's variable.  So a caller that
 * hands a local to such a callee cannot say what the local holds
 * afterwards - the callee's statement about itself is the fact that
 * decides it.</p>
 *
 * <p>This is the <b>callee's statement about itself</b>.  Its counterpart
 * is the caller's statement at one call site - "at this call, my
 * argument is the callee's first parameter" - and the two are kept
 * apart on purpose: the callee's facts are a property of the callee, and
 * one caller's facts must never overwrite them (the same discipline
 * {@link ParameterWriteSizes} follows).</p>
 *
 * <p>Only a <b>reference</b> parameter can be written through.  A
 * by-value parameter is the callee's own copy: an assignment to it
 * changes nothing for the caller, and a caller that treats such a write
 * as an initialisation of its own variable would silence a real
 * finding.</p>
 *
 * <p>The reader is a property of the program, not of a rule, so it lives
 * here in the framework layer: the uninitialised-read checker asks it
 * the question, and it does not know what a "finding" is.</p>
 */
public final class ReferenceWrites {

    private ReferenceWrites() { }

    /**
     * Does {@code fn} write through the reference parameter at
     * {@code index}?
     *
     * @param fn    the callee
     * @param index the formal parameter's position
     * @return true when the callee writes through that parameter
     */
    public static boolean writesThrough(TacFunction fn, int index) {
        if (fn == null || index < 0) return false;
        List<TacOperand.TacVar> params = fn.parameters();
        if (index >= params.size()) return false;
        TacOperand.TacVar p = params.get(index);
        if (p == null) return false;
        if (!(p.type() instanceof TacType.Reference)) return false;
        return writesParameter(fn, p);
    }

    /**
     * Does {@code fn} write to the object its reference parameter
     * {@code p} names?
     *
     * <p>The write shows up as an assignment to a LATER version of the
     * parameter's name: the assignment mints a new SSA version of the
     * variable it writes, and the parameter is the version before it.
     * A version that a <em>declaration</em> introduced is a different
     * variable that happens to carry the same name (the R388 shadowing
     * fact), and a write to it does not go through the reference.</p>
     */
    private static boolean writesParameter(TacFunction fn,
                                           TacOperand.TacVar p) {
        String base = p.name();
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand target = targetOf(ins);
                if (target instanceof TacOperand.TacVar tv) {
                    if (!tv.name().equals(base)) continue;
                    if (tv.version() == p.version()) continue;
                    if (fn.isShadowing(tv)) continue;
                    return true;
                }
                // A store into the parameter's own cell writes through
                // it as well.
                if (ins instanceof TacInstruction.Store st
                        && st.address() instanceof TacOperand.TacVar av
                        && av.name().equals(base)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The variable an instruction defines, if it defines one. */
    private static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Phi p) return p.target();
        if (ins instanceof TacInstruction.LoopPhi lp) return lp.target();
        if (ins instanceof TacInstruction.BinaryOp b) return b.target();
        if (ins instanceof TacInstruction.UnaryOp u) return u.target();
        if (ins instanceof TacInstruction.Load l) return l.target();
        return null;
    }
}
