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
package org.fathom.dfa.analyze;

import java.util.ArrayList;
import java.util.List;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;
import org.fathom.tac.ir.TacType;

/**
 * R408: the calls of a definition that carry one of its own formal
 * parameters.
 *
 * <p>A function pointer that arrives as a <b>formal parameter</b> is the
 * one shape a callee cannot speak about.  The callee holds the pointer
 * and calls through it, but it does not know which function the pointer
 * holds - only the caller does.  So the fact "the pointer I hand over
 * is dereferenced" cannot be a summary of the callee; it belongs to the
 * call site that binds the pointer.</p>
 *
 * <p>This reader is the half of that fact the callee CAN state: the
 * <b>hops</b> of its body.  A hop is one call, together with</p>
 *
 * <ul>
 *   <li>the formal parameter the call goes <b>through</b> - the function
 *       pointer - or -1 when the call names its target;</li>
 *   <li>the name of the function the call names, when it names one;</li>
 *   <li>per argument position, the formal parameter of this definition
 *       the argument is (or -1 when the argument is something else).</li>
 * </ul>
 *
 * <p>With the hops in hand a caller can say: "my parameter 0 is a
 * function pointer; the call through it hands my parameter 1 to the
 * target at position 0; so if the target dereferences position 0, the
 * value I pass as parameter 1 is dereferenced too."  The target itself
 * is read from the caller's own argument, which is what makes the
 * verdict domain-sensitive: two callers of one helper that bind the
 * pointer to different functions get different verdicts.</p>
 *
 * <p>The reader is shared: the null-pointer checker and the allocator
 * checker both need "which parameter rides on this call", and two
 * readers of one shape drift apart.</p>
 */
public final class FunctionPointerForwarding {

    private FunctionPointerForwarding() { }

    /**
     * One call of a definition, with the definition's own formal
     * parameters that ride on it.
     *
     * @param calleeParam  the index of the formal parameter the call goes
     *                     <b>through</b> - the function pointer - or -1
     *                     when the call names its target
     * @param calleeName   the name of the function the call names, or
     *                     null when the call goes through a parameter
     * @param sourceParams per argument position: the index of the
     *                     definition's own formal parameter the argument
     *                     is, or -1 when the argument is something else
     */
    public record Hop(int calleeParam, String calleeName,
                      List<Integer> sourceParams) { }

    /**
     * Whether a formal parameter is a FUNCTION POINTER.
     *
     * <p>The type is the fact that carries the chain.  A definition that
     * only HANDS the pointer on to another function does not call
     * through it itself, so "the body calls through it" cannot say that
     * the parameter is a function pointer - but the type can: a
     * parameter of type {@code void (*)(int *)} is one, and the
     * definition that receives it as its own parameter 0 knows it.</p>
     *
     * @param param the formal parameter
     * @return whether the parameter is a pointer to a function
     */
    public static boolean isFunctionPointer(TacOperand.TacVar param) {
        if (param == null) return false;
        TacType type = param.type();
        if (type instanceof TacType.Pointer p
                && p.pointee() instanceof TacType.Function) {
            return true;
        }
        return false;
    }

    /**
     * The formal parameter a call goes through, or -1.
     *
     * <p>The callee operand of a call through a function pointer names a
     * variable, and the variable is either the formal parameter itself
     * or a local that was assigned it - {@code void (*g)(int *) = fp;}
     * makes {@code g} hold the same pointer, and a call through {@code g}
     * goes through the same parameter.  The assignment chain is followed
     * to a bounded depth.</p>
     *
     * @param fn     the function the call sits in
     * @param callee the callee operand of the call
     * @return the index of the formal parameter, or -1
     */
    public static int calleeParamIndex(TacFunction fn, TacOperand callee) {
        if (fn == null || !(callee instanceof TacOperand.TacVar v)) return -1;
        List<TacOperand.TacVar> params = fn.parameters();
        if (params == null || params.isEmpty()) return -1;
        int direct = ParameterTargets.parameterIndex(v, params);
        if (direct >= 0) return direct;
        return throughLocal(fn, v, params, 0);
    }

    /**
     * The calls of a definition that carry one of its own formal
     * parameters.
     *
     * <p>A call that carries no formal parameter cannot extend anything
     * the definition says about its parameters, so it is not a hop.</p>
     *
     * @param fn the definition to read
     * @return the hops, in the order the body has them
     */
    public static List<Hop> hopsOf(TacFunction fn) {
        List<Hop> out = new ArrayList<>();
        if (fn == null) return out;
        List<TacOperand.TacVar> params = fn.parameters();
        if (params == null || params.isEmpty()) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                List<TacOperand> args = call.arguments();
                if (args == null || args.isEmpty()) continue;
                List<Integer> sourceParams = new ArrayList<>();
                boolean carries = false;
                for (TacOperand arg : args) {
                    int idx = ParameterTargets.parameterIndex(arg, params);
                    sourceParams.add(idx);
                    if (idx >= 0) carries = true;
                }
                if (!carries) continue;
                int calleeParam = calleeParamIndex(fn, call.function());
                String calleeName = calleeParam < 0
                        ? CalleeTargets.operandName(call.function())
                        : null;
                out.add(new Hop(calleeParam, calleeName,
                        List.copyOf(sourceParams)));
            }
        }
        return out;
    }

    /**
     * The formal parameter a local was assigned, or -1.
     *
     * <p>Only the assignments that copy the pointer itself are followed;
     * a call through a local that holds something else is not a hop of
     * the parameter.</p>
     */
    private static int throughLocal(TacFunction fn, TacOperand.TacVar v,
                                    List<TacOperand.TacVar> params, int depth) {
        if (depth > 4) return -1;
        TacInstruction def = ParameterTargets.definitionOf(fn, v);
        TacOperand src = null;
        if (def instanceof TacInstruction.Assign a) {
            src = a.source();
        } else if (def instanceof TacInstruction.Cast c) {
            src = c.source();
        }
        if (!(src instanceof TacOperand.TacVar sv)) return -1;
        int idx = ParameterTargets.parameterIndex(sv, params);
        if (idx >= 0) return idx;
        return throughLocal(fn, sv, params, depth + 1);
    }
}
