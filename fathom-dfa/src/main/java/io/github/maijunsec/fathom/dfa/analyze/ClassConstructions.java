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
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R399: where an object of a class is built.
 *
 * <p><b>Why the vocabulary lives here.</b> A C++ object comes into being
 * in one of two ways, and the IR lowers them differently:</p>
 *
 * <ul>
 *   <li>the <b>stack shape</b> - {@code C obj(arg);} - is a
 *       {@link TacInstruction.Call} whose callee is the class name;</li>
 *   <li>the <b>heap shape</b> - {@code C *obj = new C(arg);} - is a
 *       {@link TacInstruction.Alloc} that carries the class name in its
 *       {@code typeName} and the constructor's arguments in its
 *       {@code ctorArgs}.  There is no separate constructor call in
 *       that shape.</li>
 * </ul>
 *
 * <p>An analysis that knew only the first shape found nothing on the
 * second, and the two readings live in one place so both callers use
 * them.</p>
 *
 * <p><b>What is NOT a construction.</b> A call through a member is not
 * one: the object already exists, and the call only runs a method on
 * it.  The IR tells the two apart - the member call carries a
 * receiver, the construction does not - so the receiver is what the
 * reader asks about first.</p>
 *
 * <p>The class names are the caller's to supply: a name is only a
 * construction when the program really declares a constructor of that
 * class (see {@code MemberDispatch} for the class vocabulary).</p>
 */
public final class ClassConstructions {

    /**
     * A construction: the class whose object is built, the instruction
     * that builds it, and the arguments the constructor receives.
     *
     * @param className the class of the object
     * @param at        the instruction that builds it
     * @param arguments the arguments the constructor receives
     */
    public record Construction(String className, TacInstruction at,
                               List<TacOperand> arguments) { }

    private ClassConstructions() { }

    /**
     * The constructions in one function.
     *
     * @param fn         the function
     * @param classNames the classes the program declares a constructor
     *                   of; a name outside this set is never a
     *                   construction
     * @return the constructions, in the order they appear
     */
    public static List<Construction> of(TacFunction fn, Set<String> classNames) {
        List<Construction> out = new ArrayList<>();
        if (fn == null || classNames == null || classNames.isEmpty()) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Call c) {
                    // A call through a member is not a construction.
                    if (c.receiver() != null) continue;
                    String name = classNameOfCallee(c);
                    if (name == null || !classNames.contains(name)) continue;
                    out.add(new Construction(name, c, c.arguments()));
                } else if (ins instanceof TacInstruction.Alloc al) {
                    String name = al.typeName();
                    if (name == null || !classNames.contains(name)) continue;
                    out.add(new Construction(name, al, al.ctorArgs()));
                }
            }
        }
        return out;
    }

    /**
     * The class a constructor call names.
     *
     * <p>The R88A-1 lowering keeps the name as a string constant; the
     * older lowering keeps it in a variable whose name is the class
     * name with an SSA suffix.</p>
     */
    private static String classNameOfCallee(TacInstruction.Call c) {
        TacOperand callee = c.function();
        if (callee instanceof TacOperand.TacConst cn) {
            return cn.value() instanceof String s ? s : null;
        }
        if (callee instanceof TacOperand.TacVar tv) {
            return stripSsaSuffix(tv.name());
        }
        return null;
    }

    /**
     * The name without its SSA suffix - {@code calloc_0} is
     * {@code calloc}.
     */
    private static String stripSsaSuffix(String name) {
        if (name == null) return null;
        int idx = name.lastIndexOf('_');
        if (idx <= 0 || idx + 1 >= name.length()) return name;
        String tail = name.substring(idx + 1);
        for (int i = 0; i < tail.length(); i++) {
            if (!Character.isDigit(tail.charAt(i))) return name;
        }
        return name.substring(0, idx);
    }
}
