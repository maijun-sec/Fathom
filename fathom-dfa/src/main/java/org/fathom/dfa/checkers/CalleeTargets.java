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
package org.fathom.dfa.checkers;

import java.util.HashSet;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

/**
 * R294: the target of a call, when the call does not name it directly.
 *
 * <p>Two shapes need this, and both are common in the Juliet corpus:</p>
 *
 * <ul>
 *   <li>a <b>direct</b> call names its target - the callee operand is
 *       the function's name, either as a string constant or as the
 *       variable that carries the name;</li>
 *   <li>a call through a <b>function pointer</b> names a variable, and
 *       the variable's value is the name of the function it points at.
 *       The C/C++ front end keeps that value as a string constant
 *       ({@code void (*fp)(char *) = badSink;} lowers to
 *       {@code fp = "badSink"}), so the target can be read off the IR
 *       instead of guessed.</li>
 * </ul>
 *
 * <p>R44 introduced the walk for the memory-leak checker, which needed
 * it to see that a helper reached through a function pointer releases
 * the buffer it was handed.  R294 moved the resolution here so that the
 * allocator checker can use the same one: a call through a function
 * pointer is just as invisible to the cross-function allocator view as
 * any other call, and the Juliet CWE-762 flows 44 and 65 are exactly
 * that shape.</p>
 */
public final class CalleeTargets {

    private CalleeTargets() {}

    /**
     * The names of the functions a call may go to.
     *
     * <p>Path A - a direct call (the callee is a string constant): a
     * single-element set with the literal callee name.</p>
     *
     * <p>Path B - a function pointer (the callee is a variable): walk
     * the Assign chain looking for {@code funcPtr = <function-name>}.
     * The source of the Assign is a string constant when the C source
     * is {@code void (*funcPtr)(int) = someFunc;} or
     * {@code funcPtr = someFunc;}.  Up to four hops are followed, so a
     * rename chain like {@code funcPtr = tmp; tmp = someFunc;} resolves
     * as well.</p>
     *
     * <p>When the chain resolves to nothing, the immediate callee name
     * (the variable with its SSA suffix stripped) is the answer: it
     * matches the behaviour from before the walk existed, and it covers
     * the function pointers whose target the IR does not bind (a
     * function pointer parameter, or a struct field).</p>
     *
     * @param c the call
     * @param fn the function the call sits in
     * @return the names of the possible targets; empty when the callee
     *     is neither a constant nor a variable
     */
    public static Set<String> resolveCalleeNames(TacInstruction.Call c,
                                                 TacFunction fn) {
        Set<String> out = new HashSet<>();
        TacOperand callee = c.function();
        if (callee == null) return out;
        if (callee instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            out.add(s);
            return out;
        }
        if (callee instanceof TacOperand.TacVar tv) {
            Set<String> visited = new HashSet<>();
            walkCalleeAssigns(fn, tv, 4, visited, out);
            if (out.isEmpty()) {
                out.add(operandName(callee));
            }
        }
        return out;
    }

    /**
     * Follow the Assign chain of a function-pointer variable to the
     * function name it holds.
     *
     * <p>The chain is followed to a bounded depth, and a variable is
     * visited once, so a cycle cannot make the walk spin.</p>
     */
    private static void walkCalleeAssigns(
            TacFunction fn, TacOperand.TacVar v, int depth,
            Set<String> visited,
            Set<String> out) {
        if (depth <= 0) return;
        String key = v.name() + "#" + v.version();
        if (!visited.add(key)) return;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (ins instanceof TacInstruction.Assign a
                        && a.target() instanceof TacOperand.TacVar dst
                        && dst.name().equals(v.name())
                        && dst.version() == v.version()) {
                    TacOperand src = a.source();
                    if (src instanceof TacOperand.TacConst cn
                            && cn.value() instanceof String s) {
                        out.add(s);
                    } else if (src instanceof TacOperand.TacVar srcVar) {
                        walkCalleeAssigns(fn, srcVar, depth - 1, visited, out);
                    }
                }
            }
        }
    }

    /**
     * The name a callee operand carries.
     *
     * <p>A string constant carries the name as it is.  A variable
     * carries it in its own name, with the SSA version as a numeric
     * suffix; the suffix is stripped so that the name can be compared
     * with the function's own name.</p>
     *
     * @param calleeOp the callee operand
     * @return the name, or {@code null} when the operand carries none
     */
    public static String operandName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) return s;
        if (calleeOp instanceof TacOperand.TacVar tv) {
            int idx = tv.name().lastIndexOf('_');
            if (idx > 0) {
                String tail = tv.name().substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return tv.name().substring(0, idx);
                }
            }
            return tv.name();
        }
        return null;
    }
}
