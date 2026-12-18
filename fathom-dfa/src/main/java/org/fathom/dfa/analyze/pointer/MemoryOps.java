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
package org.fathom.dfa.analyze.pointer;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.fathom.tac.ir.TacBasicBlock;
import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

/**
 * R315: the one reader of the memory operations of the IR.
 *
 * <p>The release side of the memory checkers used to answer the
 * "is this a release, and of what" question in four places, each
 * with its own copy of the name matching.  Two readers of one shape
 * drift apart, and the drift shows up as a flow that is silent on one
 * side and reported on the other, so the readers live here now and
 * the checkers delegate.</p>
 *
 * <p>What the readers answer:</p>
 * <ul>
 *   <li>{@link #calleeName} - the name of a call's callee.  The IR
 *       names a call target {@code "free_0"} and tells the calls of
 *       one function apart by the trailing number, so the reader
 *       strips it.</li>
 *   <li>{@link #isFreeCall} / {@link #isAllocCall} - whether a call
 *       releases memory or produces an allocation.</li>
 *   <li>{@link #freeOperandOf} - the variable a release releases.</li>
 *   <li>{@link #freedParamsOf} - which parameters of a callee it
 *       releases, and at which level.  The level is the R314
 *       distinction: a callee that releases its parameter releases
 *       <em>the parameter</em>, and a callee that releases
 *       {@code *param} releases <em>what the parameter points at</em>,
 *       one level deeper, and the caller is the one that owns the
 *       object.</li>
 *   <li>{@link #definingInstruction} / {@link #isAllocationSource} -
 *       which instruction produced a value, and whether that value
 *       came from an allocation.</li>
 * </ul>
 *
 * <p>The allocation matcher is the case-sensitive prefix match the
 * double-free checker has always used.  The leak checker's matcher
 * also folds case and strips leading underscores, and the two are
 * deliberately <em>not</em> merged here: merging them would change
 * what each checker reports, and that is a round of its own.</p>
 */
public final class MemoryOps {

    /** The calls that release memory. */
    public static final Set<String> FREE_CALLS = Set.of(
            "free", "free_0", "_free",
            "delete", "operator delete", "operator delete[]");

    /**
     * The level of a parameter a callee releases.
     */
    public enum Level {
        /** The callee releases the parameter itself. */
        DIRECT,
        /** The callee releases what the parameter points at. */
        DEREF
    }

    private MemoryOps() {}

    /**
     * The name of a call's callee.
     *
     * <p>The IR names every call target "call" and tells the calls of
     * one function apart by a trailing number, so the number is
     * stripped: the callee of {@code malloc_0(64)} is
     * {@code "malloc"}.  A name that does not end in a number is
     * returned unchanged.</p>
     */
    public static String calleeName(TacOperand calleeOp) {
        if (calleeOp instanceof TacOperand.TacConst cn) {
            return cn.value() instanceof String s ? s : null;
        }
        if (calleeOp instanceof TacOperand.TacVar tv) {
            String name = tv.name();
            int idx = name.lastIndexOf('_');
            if (idx > 0) {
                String tail = name.substring(idx + 1);
                if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                    return name.substring(0, idx);
                }
            }
            return name;
        }
        return null;
    }

    /**
     * Whether a call releases memory.
     */
    public static boolean isFreeCall(TacInstruction.Call c) {
        return isFreeCall(c, FREE_CALLS);
    }

    /**
     * Whether a call releases memory, judged by the given names.
     *
     * <p>A name matches when it is one of the names or when it starts
     * with one of them followed by an underscore - the IR's own
     * numbering of the calls.</p>
     */
    public static boolean isFreeCall(TacInstruction.Call c, Set<String> free) {
        String name = calleeName(c.function());
        if (name == null) return false;
        for (String f : free) {
            if (name.equals(f) || name.startsWith(f + "_")) return true;
        }
        return false;
    }

    /**
     * Whether a call produces an allocation.
     */
    public static boolean isAllocCall(TacInstruction.Call c, Set<String> alloc) {
        String name = calleeName(c.function());
        if (name == null) return false;
        for (String prefix : alloc) if (name.startsWith(prefix)) return true;
        return false;
    }

    /**
     * The variable a release releases, or null when the instruction is
     * not a release.
     *
     * <p>The TAC builder lowers C {@code free(p)} as a call whose
     * callee name is the literal "free" (or "free_0"), and C++
     * {@code delete p} as a {@link TacInstruction.Free}.  Both are
     * releases of their argument.</p>
     */
    public static TacOperand.TacVar freeOperandOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Free f
                && f.operand() instanceof TacOperand.TacVar v) {
            return v;
        }
        if (ins instanceof TacInstruction.Call c
                && isFreeCall(c)
                && !c.arguments().isEmpty()
                && c.arguments().get(0) instanceof TacOperand.TacVar cv) {
            return cv;
        }
        return null;
    }

    /**
     * The parameters a callee releases, and at which level.
     *
     * <p>The key is the parameter's <em>index</em>, not its name: the
     * callee's parameter name and the caller's variable name are
     * unrelated, and matching them by name was the accident that made
     * the old summary work at all.</p>
     *
     * <p>Which parameter a dereferenced value comes from is decided by
     * the loads of the body: a callee that releases {@code *holder}
     * releases what {@code holder} points at, so the release reaches
     * one level below the parameter.</p>
     */
    public static Map<Integer, Level> freedParamsOf(TacFunction callee) {
        Map<Integer, Level> freed = new LinkedHashMap<>();
        List<TacOperand.TacVar> params = callee.parameters();
        if (params == null || params.isEmpty()) return freed;
        Map<String, Integer> derefOfParam = new java.util.HashMap<>();
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                if (!(ins instanceof TacInstruction.Load ld)) continue;
                if (!(ld.target() instanceof TacOperand.TacVar tv)) continue;
                if (!(ld.address() instanceof TacOperand.TacVar av)) continue;
                Integer pi = paramIndex(params, av);
                if (pi != null) derefOfParam.putIfAbsent(tv.name(), pi);
            }
        }
        for (TacBasicBlock block : callee.blocks()) {
            for (TacInstruction ins : block.instructions()) {
                TacOperand.TacVar v = freeOperandOf(ins);
                if (v == null) continue;
                Integer pi = paramIndex(params, v);
                if (pi != null) {
                    freed.putIfAbsent(pi, Level.DIRECT);
                    continue;
                }
                Integer dpi = derefOfParam.get(v.name());
                if (dpi != null) freed.putIfAbsent(dpi, Level.DEREF);
            }
        }
        return freed;
    }

    /**
     * The index of the parameter a variable is, or null when it is not
     * a parameter.
     *
     * <p>The SSA identity is the comparison - the name and the version
     * - because the TAC names every call target "call" and tells them
     * apart by version.</p>
     */
    public static Integer paramIndex(List<TacOperand.TacVar> params,
            TacOperand.TacVar v) {
        for (int i = 0; i < params.size(); i++) {
            TacOperand.TacVar p = params.get(i);
            if (p.name().equals(v.name()) && p.version() == v.version()) {
                return i;
            }
        }
        return null;
    }

    /**
     * The argument list of a call-like instruction.  A
     * {@code VariadicCall} keeps its fixed arguments and its variadic
     * arguments apart; only the fixed ones map to parameters.
     */
    public static List<TacOperand> argumentsOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Call c) return c.arguments();
        if (ins instanceof TacInstruction.Invoke v) return v.arguments();
        if (ins instanceof TacInstruction.VariadicCall v) return v.fixedArgs();
        return List.of();
    }

    /**
     * The variable an instruction defines, or null.
     */
    public static TacOperand targetOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.target();
        if (ins instanceof TacInstruction.Cast c) return c.target();
        if (ins instanceof TacInstruction.Call c) return c.target();
        return null;
    }

    /**
     * The value an instruction stores, or null.
     */
    public static TacOperand sourceOf(TacInstruction ins) {
        if (ins instanceof TacInstruction.Assign a) return a.source();
        if (ins instanceof TacInstruction.Cast c) return c.source();
        return null;
    }

    /**
     * The instruction that defines a variable, or null when there is
     * none or when there is more than one.
     *
     * <p>The lookup compares the <em>SSA identity</em> - the name and
     * the version - and not the name alone.  The TAC names every call
     * target "call" and tells them apart by version, so a lookup by
     * name is ambiguous: four instructions are called "call", and the
     * definition of the third one is not found at all.</p>
     */
    public static TacInstruction definingInstruction(TacFunction fn,
            TacOperand.TacVar v) {
        if (fn == null || v == null) return null;
        TacInstruction found = null;
        for (TacBasicBlock b : fn.blocks()) {
            for (TacInstruction ins : b.instructions()) {
                TacOperand target = targetOf(ins);
                if (!(target instanceof TacOperand.TacVar tv)) continue;
                if (!tv.name().equals(v.name()) || tv.version() != v.version()) {
                    continue;
                }
                if (found != null) return null;   // ambiguous
                found = ins;
            }
        }
        return found;
    }

    /**
     * Whether the value an operand holds came from an allocation.
     *
     * <p>The assignment's source may be the allocation's result
     * directly ({@code p = malloc(n)}) or one cast away - {@code p =
     * (char *)malloc(n)} lowers to a call, a cast and an assignment,
     * so the assignment's source is the cast.</p>
     */
    public static boolean isAllocationSource(TacFunction fn, TacOperand source,
            Set<String> alloc) {
        if (!(source instanceof TacOperand.TacVar srcVar)) return false;
        TacInstruction def = definingInstruction(fn, srcVar);
        if (def instanceof TacInstruction.Call call
                && isAllocCall(call, alloc)) {
            return true;
        }
        if (def instanceof TacInstruction.Cast ca
                && ca.source() instanceof TacOperand.TacVar v2) {
            TacInstruction def2 = definingInstruction(fn, v2);
            if (def2 instanceof TacInstruction.Call call2
                    && isAllocCall(call2, alloc)) {
                return true;
            }
        }
        return false;
    }
}
