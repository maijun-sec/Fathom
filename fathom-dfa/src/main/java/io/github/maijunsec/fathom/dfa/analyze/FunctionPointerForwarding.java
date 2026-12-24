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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;
import io.github.maijunsec.fathom.tac.ir.TacType;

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
     * @param result       the variable the call's <b>result</b> is put in,
     *                     or null when the result is not used.  The
     *                     result of a call through a function pointer may
     *                     be null, and the definition that dereferences
     *                     it cannot say so - only the caller that binds
     *                     the pointer knows the target.
     */
    public record Hop(int calleeParam, String calleeName,
                      List<Integer> sourceParams,
                      TacOperand.TacVar result) { }

    /**
     * The facts about the program that the walk over a TRAVELLING result
     * needs.
     *
     * <p>The reader does not own the program - the checker does - so the
     * two tables the walk reads are handed in: the definitions of a
     * function by its leaf name, and the variables known non-null per
     * block of a definition.  Handing them in keeps the reader free of
     * the checker's state, and it keeps ONE reader for the shape "does
     * this value reach a dereference".</p>
     */
    public interface Facts {

        /**
         * The definitions of a function of the program.
         *
         * @param name the leaf name of the function
         * @return the definitions, empty when the program has none
         */
        List<TacFunction> definitionsOf(String name);

        /**
         * The variables known non-null per block of a definition.
         *
         * @param fn the definition
         * @return the safe set per block label; empty when there is none
         */
        Map<String, Set<String>> safeBlocksOf(TacFunction fn);
    }

    /**
     * A call a value is handed to.
     *
     * @param calleeName the leaf name of the callee
     * @param argIndex   the position of the argument the value is at -
     *                   the <b>place</b> the value arrives at
     * @param block      the label of the block the call sits in
     */
    public record HandOn(String calleeName, int argIndex, String block) { }

    /** How many hops of a travelling result are followed. */
    private static final int MAX_RESULT_HOPS = 8;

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
     * The calls of a definition that say something about its formal
     * parameters.
     *
     * <p>Two kinds of call qualify: one that <b>carries</b> a formal
     * parameter (the call extends what the definition says about it),
     * and one that goes <b>through</b> a formal parameter (the call is
     * made through a function pointer the definition holds).  A call
     * that does neither says nothing about the definition's
     * parameters.</p>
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
                List<Integer> sourceParams = new ArrayList<>();
                boolean carries = false;
                if (args != null) {
                    for (TacOperand arg : args) {
                        int idx = ParameterTargets.parameterIndex(arg, params);
                        sourceParams.add(idx);
                        if (idx >= 0) carries = true;
                    }
                }
                int calleeParam = calleeParamIndex(fn, call.function());
                if (!carries && calleeParam < 0) continue;
                String calleeName = calleeParam < 0
                        ? CalleeTargets.operandName(call.function())
                        : null;
                TacOperand.TacVar result =
                        call.target() instanceof TacOperand.TacVar tv ? tv : null;
                out.add(new Hop(calleeParam, calleeName,
                        List.copyOf(sourceParams), result));
            }
        }
        return out;
    }

    /**
     * Whether the definition dereferences the <b>result</b> of the call
     * it makes through one of its formal parameters.
     *
     * <p>The result of a call through a function pointer may be null -
     * the target decides - and the definition that dereferences it
     * cannot say so, because it does not know the target.  The caller
     * that binds the pointer knows.  So the two statements meet at the
     * call site, and this is the callee's half: "I dereference the
     * result of the call through my parameter".</p>
     *
     * <p>A copy of the result carries the result: {@code p = get();}
     * puts the returned pointer in {@code p}, and {@code *p} reads
     * through it.  The copy chain is followed to a bounded depth.</p>
     *
     * <p><b>A guarded dereference does not count.</b>  A definition
     * that checks the result before it reads it is not harmed by a null
     * result, so it has nothing to say - the same rule the null-unsafe
     * parameter summary follows (R328).</p>
     *
     * @param fn          the definition to read
     * @param calleeParam the index of the formal parameter the call goes
     *                     through
     * @param safeBlocks  the variables known non-null per block of the
     *                     definition; may be null when the caller has no
     *                     safe set
     * @return whether the result is dereferenced
     */
    public static boolean dereferencesResultOf(TacFunction fn, int calleeParam,
                                               Map<String, Set<String>> safeBlocks) {
        if (fn == null) return false;
        for (Hop hop : hopsOf(fn)) {
            if (hop.calleeParam() != calleeParam) continue;
            if (hop.result() == null) continue;
            if (isDereferenced(fn, hop.result(), safeBlocks)) return true;
        }
        return false;
    }

    /**
     * Whether the definition <b>returns</b> the result of the call it makes
     * through one of its formal parameters.
     *
     * <p>The callee does not read the result - it hands it back.  Whether
     * that result is null is the <b>target's</b> business, and the target
     * is the caller's: the callee holds the pointer but does not know
     * which function it holds.  So the callee can only say "my return
     * value IS the result of the call through my parameter", and the
     * caller says the rest.</p>
     *
     * <p>A copy of the result is still the result: {@code return p;} where
     * {@code p = get();} returns it.</p>
     *
     * @param fn          the definition to read
     * @param calleeParam the index of the formal parameter the call goes
     *                    through
     * @return whether the definition returns the result
     */
    public static boolean returnsResultOfParam(TacFunction fn, int calleeParam) {
        if (fn == null) return false;
        for (Hop hop : hopsOf(fn)) {
            if (hop.calleeParam() != calleeParam) continue;
            if (hop.result() == null) continue;
            Set<String> values = new LinkedHashSet<>();
            collectCopies(fn, hop.result(), values, 0);
            if (returnsOneOf(fn, values)) return true;
        }
        return false;
    }

    /**
     * Whether the definition returns one of the values.
     */
    private static boolean returnsOneOf(TacFunction fn, Set<String> values) {
        if (fn == null || values == null || values.isEmpty()) return false;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Return ret)) continue;
                TacOperand value = ret.value();
                if (!(value instanceof TacOperand.TacVar tv)) continue;
                if (values.contains(tv.toString())) return true;
            }
        }
        return false;
    }

    /**
     * Whether the RESULT of the call through one of the definition's
     * formal parameters reaches a dereference - in the definition itself,
     * or in a function it hands the result on to.
     *
     * <p>R409 answered this for the definition's own body.  The result
     * may <b>travel</b>: the definition hands it to another function and
     * that function reads it.  Then the definition does not read the
     * result at all, so "the result reaches a dereference" is not a
     * statement about its own instructions either - it is a statement
     * about the function it hands the result to.</p>
     *
     * <p>The place the result arrives at is the callee's own formal
     * parameter, so the walk carries that index.  A chain that forgets
     * where it is stops after one hop.</p>
     *
     * <p>The walk is bounded and breaks on a cycle.</p>
     *
     * @param def         the definition to read
     * @param calleeParam the index of the formal parameter the call goes
     *                    through
     * @param facts       the program's definitions and safe sets
     * @return whether the result reaches a dereference
     */
    public static boolean resultReachesDereference(TacFunction def,
                                                   int calleeParam, Facts facts) {
        if (def == null || facts == null) return false;
        // The result is read in the definition itself - R409's shape.
        if (dereferencesResultOf(def, calleeParam, facts.safeBlocksOf(def))) {
            return true;
        }
        for (Hop hop : hopsOf(def)) {
            if (hop.calleeParam() != calleeParam) continue;
            if (hop.result() == null) continue;
            Set<String> values = new LinkedHashSet<>();
            collectCopies(def, hop.result(), values, 0);
            for (HandOn hand : handOnsOf(def, values)) {
                if (guardedIn(def, hand, values, facts)) continue;
                for (TacFunction next : facts.definitionsOf(hand.calleeName())) {
                    if (reachesParam(next, hand.argIndex(), facts, 1,
                            new LinkedHashSet<>())) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /**
     * Whether the value that arrives as one of the definition's formal
     * parameters reaches a dereference.
     *
     * <p>This is one link of the chain: the value is the definition's own
     * parameter, and the definition may read it, or hand it on to a
     * function that reads it.</p>
     */
    private static boolean reachesParam(TacFunction def, int paramIndex,
                                        Facts facts, int depth,
                                        Set<String> visiting) {
        if (def == null || facts == null) return false;
        if (depth > MAX_RESULT_HOPS) return false;
        List<TacOperand.TacVar> params = def.parameters();
        if (params == null || paramIndex < 0 || paramIndex >= params.size()) {
            return false;
        }
        String key = def.name() + "#" + paramIndex;
        if (!visiting.add(key)) return false;
        Set<String> values = new LinkedHashSet<>();
        collectCopies(def, params.get(paramIndex), values, 0);
        if (isDereferencedIn(def, values, facts.safeBlocksOf(def))) return true;
        for (HandOn hand : handOnsOf(def, values)) {
            if (guardedIn(def, hand, values, facts)) continue;
            for (TacFunction next : facts.definitionsOf(hand.calleeName())) {
                if (reachesParam(next, hand.argIndex(), facts, depth + 1,
                        visiting)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * The calls of a definition that one of the values is handed to.
     *
     * <p>The argument position is the PLACE the value arrives at: it is
     * the callee's own formal parameter at that position.</p>
     */
    private static List<HandOn> handOnsOf(TacFunction fn, Set<String> values) {
        List<HandOn> out = new ArrayList<>();
        if (fn == null || values == null || values.isEmpty()) return out;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Call call)) continue;
                List<TacOperand> args = call.arguments();
                if (args == null) continue;
                String calleeName = CalleeTargets.operandName(call.function());
                if (calleeName == null || calleeName.isBlank()) continue;
                for (int i = 0; i < args.size(); i++) {
                    if (!(args.get(i) instanceof TacOperand.TacVar tv)) continue;
                    if (!values.contains(tv.toString())) continue;
                    out.add(new HandOn(calleeName, i, block.label()));
                }
            }
        }
        return out;
    }

    /**
     * Whether the definition checks the value before it hands it on.
     *
     * <p>A value that is known non-null at the call is not a null value,
     * so whatever the callee does with it is safe.</p>
     */
    private static boolean guardedIn(TacFunction fn, HandOn hand,
                                     Set<String> values, Facts facts) {
        Map<String, Set<String>> safeBlocks = facts.safeBlocksOf(fn);
        if (safeBlocks == null) return false;
        return guarded(values, safeBlocks.get(hand.block()));
    }

    /**
     * Whether a value is read through - the value itself, or a copy of
     * it - without a guard in front of it.
     */
    private static boolean isDereferenced(TacFunction fn,
                                          TacOperand.TacVar result,
                                          Map<String, Set<String>> safeBlocks) {
        Set<String> values = new LinkedHashSet<>();
        collectCopies(fn, result, values, 0);
        return isDereferencedIn(fn, values, safeBlocks);
    }

    /**
     * Whether one of the values is read through, without a guard in front
     * of it.
     *
     * @param fn         the definition the values live in
     * @param values     the names of the variables that hold the value
     * @param safeBlocks the variables known non-null per block
     * @return whether the value is read through
     */
    private static boolean isDereferencedIn(TacFunction fn, Set<String> values,
                                            Map<String, Set<String>> safeBlocks) {
        for (TacBasicBlock block : fn.blocks()) {
            Set<String> safeHere = safeBlocks == null
                    ? null : safeBlocks.get(block.label());
            for (TacInstruction ins : block.instructions()) {
                TacOperand addr = null;
                if (ins instanceof TacInstruction.Load ld) {
                    addr = ld.address();
                } else if (ins instanceof TacInstruction.Store st) {
                    addr = st.address();
                } else if (ins instanceof TacInstruction.GetElementPtr g) {
                    // An element address is one step below the pointer,
                    // so the pointer is read through to reach it.
                    addr = g.base();
                } else if (ins instanceof TacInstruction.ExtractValue ev) {
                    addr = ev.aggregate();
                }
                if (!(addr instanceof TacOperand.TacVar tv)) continue;
                if (!values.contains(tv.toString())) continue;
                // The definition checks the result before it reads it -
                // then a null result is harmless and there is nothing
                // to say.  The check may sit on any of the copies.
                if (guarded(values, safeHere)) continue;
                return true;
            }
        }
        return false;
    }

    /**
     * Whether one of the values is known non-null in the block.
     */
    private static boolean guarded(Set<String> values, Set<String> safeHere) {
        if (safeHere == null) return false;
        for (String v : values) {
            if (safeHere.contains(v)) return true;
        }
        return false;
    }

    /**
     * The variables that hold the value of one variable - the variable
     * itself and the copies made of it.
     */
    private static void collectCopies(TacFunction fn, TacOperand.TacVar v,
                                       Set<String> out, int depth) {
        if (depth > 4) return;
        if (!out.add(v.toString())) return;
        for (TacBasicBlock block : fn.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand dst = null;
                TacOperand src = null;
                if (ins instanceof TacInstruction.Assign a) {
                    dst = a.target();
                    src = a.source();
                } else if (ins instanceof TacInstruction.Cast c) {
                    dst = c.target();
                    src = c.source();
                }
                if (!(dst instanceof TacOperand.TacVar dv)
                        || !(src instanceof TacOperand.TacVar sv)) continue;
                if (!sv.toString().equals(v.toString())) continue;
                collectCopies(fn, dv, out, depth + 1);
            }
        }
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
