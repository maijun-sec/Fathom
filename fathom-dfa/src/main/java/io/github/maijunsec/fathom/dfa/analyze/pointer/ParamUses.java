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

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.ParamReads;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R441: the parameters whose value the function reads OUT and USES.
 *
 * <p>A caller that hands over the <em>address</em> of its own pointer
 * variable ({@code badSink(&data)}) does not hand over the pointer: it
 * hands over a <em>slot</em>, and the callee reads the pointer out of
 * that slot.  The slot is a place of its own - it survives whatever
 * happens to the block the pointer named - so reading the slot is not
 * by itself a defect; the defect is the <em>use</em> of what the slot
 * holds.</p>
 *
 * <p>That makes the question a question about the <em>callee</em>: does
 * this function read a value out of its parameter and then USE it?  A
 * callee that reads the slot and stops there ({@code char *d = *p;})
 * never touches the block, and a caller that hands over a released
 * pointer to such a callee has not committed a defect.  The two are
 * told apart by the use, and the use is what this reader answers.</p>
 *
 * <p>The reader is a property of the callee's own body - it needs no
 * call graph and no fixpoint - so a caller can ask it about a callee
 * it has already resolved.</p>
 */
public final class ParamUses {

    private ParamUses() { }

    /**
     * The indices of the parameters whose read-out value the function
     * USES.
     *
     * <p>A value is <em>read out</em> of a parameter when it sits one
     * dereference below it ({@code *p}), and it is <em>used</em> when
     * the instruction that touches memory takes it: a load or a store
     * through it, a pointer arithmetic on it, or a call that receives
     * it.  A plain copy is not a use - the copy is how the value gets
     * from the slot into a variable, and it touches nothing.</p>
     *
     * @param fn the function
     * @return the parameter indices
     */
    public static Set<Integer> usedReadParams(TacFunction fn) {
        Set<Integer> out = new LinkedHashSet<>();
        if (fn == null) return out;
        Map<String, TacInstruction> producers = ParamReads.producerMap(fn);
        ParamReads reads = ParamReads.of(fn, producers);
        // The variables that hold a value read out of a parameter, and
        // the parameter they came out of.
        Map<String, Integer> readOut = new LinkedHashMap<>();
        for (Map.Entry<String, ParamReads.Read> e : reads.reads().entrySet()) {
            ParamReads.Read r = e.getValue();
            if (r == null || !r.path().isDeref()) continue;
            readOut.put(e.getKey(), r.paramIndex());
        }
        if (readOut.isEmpty()) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                for (TacOperand op : memoryOperands(ins)) {
                    if (!(op instanceof TacOperand.TacVar tv)) continue;
                    Integer pi = readOut.get(tv.toString());
                    if (pi != null) out.add(pi);
                }
            }
        }
        return out;
    }

    /**
     * The operands through which an instruction touches memory.
     *
     * <p>These are the places where a value stops being a value and
     * starts being an access: a load or a store through it, a pointer
     * arithmetic on it, a member or element read of it, or a call that
     * receives it.  A copy is not one of them.</p>
     */
    private static List<TacOperand> memoryOperands(TacInstruction ins) {
        if (ins instanceof TacInstruction.Load ld) {
            return List.of(ld.address());
        }
        if (ins instanceof TacInstruction.Store st) {
            return List.of(st.address());
        }
        if (ins instanceof TacInstruction.GetElementPtr gep) {
            return List.of(gep.base());
        }
        if (ins instanceof TacInstruction.ArrayLoad al) {
            return List.of(al.base());
        }
        if (ins instanceof TacInstruction.ArrayStore as) {
            return List.of(as.base());
        }
        if (ins instanceof TacInstruction.ExtractValue ev) {
            return List.of(ev.aggregate());
        }
        if (ins instanceof TacInstruction.Call c) {
            return c.arguments();
        }
        if (ins instanceof TacInstruction.Invoke v) {
            return v.arguments();
        }
        if (ins instanceof TacInstruction.VariadicCall v) {
            return v.fixedArgs();
        }
        return List.of();
    }
}
