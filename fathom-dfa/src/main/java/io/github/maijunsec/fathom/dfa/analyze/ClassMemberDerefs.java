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

import java.util.ArrayList;
import java.util.List;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R399: the class members a function reads or writes THROUGH.
 *
 * <p>A member of a class is not a local variable: the front end gives
 * the variable that carries it a <em>class-field key</em>
 * ({@code Class.field}), and two variables with one key are one
 * member.  This reader answers "which members does this function
 * dereference", and it answers it in the member's own vocabulary - the
 * key - so the two sides of a member (the constructor that writes it
 * and the destructor that reads it) can be matched.</p>
 *
 * <h3>The three shapes</h3>
 *
 * <ul>
 *   <li><b>A read or a write through the member</b> - {@code data[0] = 5;}
 *       lowers to a {@code GetElementPtr} on the member followed by a
 *       store through the result.  The member is the BASE of the step,
 *       so the reader walks the step back to the member.</li>
 *   <li><b>The member handed to a call that dereferences it</b> -
 *       {@code strcpy(data, "...");} has no dereference instruction in
 *       the IR at all: the pointer is handed over by value.  The
 *       catalogue of the library calls
 *       ({@link DerefArguments}) is what says which argument a call
 *       dereferences.</li>
 *   <li><b>The member handed to a call that does NOT dereference it</b>
 *       - {@code free(data);} is not a dereference: freeing a null
 *       pointer is defined.  The catalogue says so, and this reader
 *       believes the catalogue.</li>
 * </ul>
 */
public final class ClassMemberDerefs {

    /**
     * A dereference of a class member.
     *
     * @param key    the member's class-field key
     * @param member the variable that carries the member
     * @param at     the instruction that dereferences it
     * @param block  the block the dereference happens in - the block is
     *               what says whether the dereference is guarded
     */
    public record Deref(String key, TacOperand.TacVar member,
                         TacInstruction at, TacBasicBlock block) { }

    private ClassMemberDerefs() { }

    /**
     * The class members the function dereferences.
     *
     * @param fn the function
     * @return the dereferences, in the order they appear
     */
    public static List<Deref> of(TacFunction fn) {
        List<Deref> out = new ArrayList<>();
        if (fn == null) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Load ld) {
                    addMember(fn, ld.address(), ins, block, out);
                } else if (ins instanceof TacInstruction.Store st) {
                    addMember(fn, st.address(), ins, block, out);
                } else if (ins instanceof TacInstruction.Call c) {
                    int index = 0;
                    for (TacOperand arg : c.arguments()) {
                        if (DerefArguments.dereferences(calleeNameOf(c), index)) {
                            addMember(fn, arg, ins, block, out);
                        }
                        index++;
                    }
                }
            }
        }
        return out;
    }

    /**
     * The member an operand reaches, if it is a member.
     *
     * <p>The operand is walked back through the steps that address
     * memory below it: {@code data[0]} is a step on the member
     * {@code data}, and the member - not the step - is what the
     * finding is about.</p>
     */
    private static void addMember(TacFunction fn, TacOperand operand,
                                  TacInstruction at, TacBasicBlock block,
                                  List<Deref> out) {
        TacOperand.TacVar member = memberBehind(fn, operand);
        if (member == null) return;
        String key = fn.classFieldKey(member);
        if (key == null || key.isEmpty()) return;
        out.add(new Deref(key, member, at, block));
    }

    /**
     * The variable the operand is derived from, through the steps that
     * address memory below a pointer.
     */
    private static TacOperand.TacVar memberBehind(TacFunction fn,
                                                   TacOperand operand) {
        TacOperand current = operand;
        // A bounded walk: the step chain is finite, and the bound
        // keeps a cyclic IR from spinning here.
        for (int depth = 0; depth < 8; depth++) {
            if (!(current instanceof TacOperand.TacVar tv)) return null;
            TacInstruction def = SafeVarAnalysis.findSingleDef(fn, tv);
            if (!(def instanceof TacInstruction.GetElementPtr gep)) return tv;
            current = gep.base();
        }
        return null;
    }

    /**
     * The callee's name, as the catalogue spells it - the base name,
     * without the SSA suffix the IR appends.
     */
    private static String calleeNameOf(TacInstruction.Call c) {
        TacOperand callee = c.function();
        if (callee instanceof TacOperand.TacConst cn) {
            return cn.value() instanceof String s ? s : null;
        }
        if (callee instanceof TacOperand.TacVar tv) return tv.name();
        return null;
    }
}
