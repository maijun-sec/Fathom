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

import io.github.maijunsec.fathom.tac.ir.BinaryOperator;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

import io.github.maijunsec.fathom.dfa.analyze.SafeVarAnalysis;

/**
 * R334: the pointer an address goes THROUGH.
 *
 * <p>An element read lowers to a step plus a load:</p>
 *
 * <pre>
 *   gep_0 = gep data_0, 0
 *   load_0 = *(gep_0)
 * </pre>
 *
 * <p>The load's address is the step's RESULT; the pointer the program
 * checked - and the pointer the read goes through - is the step's
 * BASE.  A checker that asks about the address alone loses the check
 * and reports a read the program guards.</p>
 *
 * <p>Two shapes sink differently and both have to be followed:</p>
 *
 * <ul>
 *   <li>{@code data[0]} lowers to a {@link TacInstruction.GetElementPtr};</li>
 *   <li>{@code *(data + 1)} lowers to a {@link TacInstruction.BinaryOp}
 *       with {@link BinaryOperator#PLUS} - the pointer arithmetic form,
 *       which does not even look like an address.</li>
 * </ul>
 *
 * <p>This reader answers ONE question - "which pointer does this
 * address go through" - and the callers ask their own question about
 * it.  That is deliberate: the narrow CWE-476 checker asks "is this
 * pointer known to be NON-null", the wide one asks "is this ADDRESS
 * null".  The two questions are not the same ({@code data + 1} is
 * built from a null pointer, yet the address it names is not null),
 * so only the reader is shared.</p>
 */
public final class AddressBases {

    /** Guards against a self-referential producer chain. */
    private static final int MAX_DEPTH = 8;

    private AddressBases() { }

    /**
     * The pointer the read through {@code addr} goes through.
     *
     * <p>Returns {@code addr} itself when it is not built from a
     * pointer - a variable that is a pointer in its own right.</p>
     *
     * @param fn   the function the address lives in
     * @param addr the address the read names
     * @return the pointer the read goes through
     */
    public static TacOperand pointerThrough(TacFunction fn, TacOperand addr) {
        TacOperand current = addr;
        for (int depth = 0; depth < MAX_DEPTH; depth++) {
            if (!(current instanceof TacOperand.TacVar v)) {
                return current;
            }
            TacInstruction def = SafeVarAnalysis.findSingleDef(fn, v);
            TacOperand next = null;
            if (def instanceof TacInstruction.GetElementPtr gep) {
                next = gep.base();
            } else if (def instanceof TacInstruction.BinaryOp bo
                    && bo.op() == BinaryOperator.PLUS
                    && bo.left() instanceof TacOperand.TacVar left
                    && left.type() instanceof TacType.Pointer) {
                next = left;
            }
            if (next == null) {
                return current;
            }
            current = next;
        }
        return current;
    }

    /**
     * Is this base an OBJECT rather than a pointer?
     *
     * <p>The address of an element of an object is inside the object,
     * so it cannot be null.  A local array is the shape that shows it:
     * {@code char arr[4]; arr[0]} reads memory that belongs to the
     * function - and so does a member of an array inside a struct.</p>
     */
    public static boolean isObjectBase(TacOperand base) {
        if (!(base instanceof TacOperand.TacVar v)) return false;
        TacType t = v.type();
        return t instanceof TacType.Array || t instanceof TacType.Struct;
    }
}
