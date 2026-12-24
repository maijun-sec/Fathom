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

import java.util.HashSet;
import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R31: common null-source detection helper. The "is this operand null?"
 * decision is shared by NullPtrDereferenceChecker / UseAfterFreeChecker /
 * MemoryLeakChecker (and other checkers), and lives here.
 *
 * <p>Decision rules (priority order):
 * <ol>
 *   <li>Literal 0/NULL -> yes</li>
 *   <li>Global const named "NULL" / "null" -> yes (Juliet pattern)</li>
 *   <li>Assigned from a 0 / NULL / null literal -> yes</li>
 *   <li>Cast to a null literal -> yes</li>
 *   <li>Assigned from a call that may return NULL (malloc / calloc /
 *       fopen / ...) -&gt; yes</li>
 *   <li>Otherwise -&gt; no</li>
 * </ol>
 *
 * <p>R397: the list used to say the opposite for an allocation call.  A
 * failed {@code malloc} hands back NULL, so the value IS a null source -
 * and that is the reading the code has always had, and the one the
 * Juliet CWE-690 family needs ("NULL dereference from the return
 * value").  The two families that answer the question are the heap
 * allocators and the calls that open a stream; {@link #mayReturnNull}
 * reads both.</p>
 *
 * <p>Use {@link #newDetector(TacFunction)} to create a per-function detector
 * instance (with a visited set to prevent recursion cycles).
 */
public final class NullSourceDetector {

    /** Common entry point: is the operand possibly a null source? */
    public static boolean isNullSource(TacOperand op, TacFunction fn) {
        return newDetector(fn).isNullSource(op);
    }

    /** Create a per-function detector instance (with cycle detection). */
    public static NullSourceDetector newDetector(TacFunction fn) {
        return new NullSourceDetector(fn);
    }

    private final TacFunction fn;
    private final Set<String> visiting = new HashSet<>();

    private NullSourceDetector(TacFunction fn) {
        this.fn = fn;
    }

    /**
     * v2.1: visited-set prevents def-use cycles. Without this guard, rename
     * cycles like {@code data_N = data_N} would blow the recursion stack.
     */
    public boolean isNullSource(TacOperand op) {
        if (SafeVarAnalysis.isNullLiteral(op)) return true;
        if (op instanceof TacOperand.TacVar tv) {
            String n = tv.name();
            if ("NULL".equals(n) || "null".equals(n)) return true;
            String key = n + "_" + tv.version();
            if (!visiting.add(key)) return false; // cycle -> conservative null
            try {
                TacInstruction def = findSingleDef(tv);
                if (def instanceof TacInstruction.Assign asg) {
                    return isNullSource(asg.source());
                }
                if (def instanceof TacInstruction.Cast ca) {
                    return isNullSource(ca.source());
                }
                if (def instanceof TacInstruction.Call c) {
                    // R397: the value of a call that MAY RETURN NULL is
                    // a null source.  `malloc` hands back NULL when it
                    // fails, and so does `fopen` - the two live in two
                    // families and the ONE reader of the question is
                    // {@link #mayReturnNull}.
                    return mayReturnNull(calleeNameOf(c));
                }
                if (def instanceof TacInstruction.Invoke iv) {
                    return mayReturnNull(calleeNameOf(iv));
                }
            } finally {
                visiting.remove(key);
            }
        }
        return false;
    }

    /**
     * v2.4: is the call/invoke a known alloc entry point? The
     * name-prefix matching rule is shared with {@code isCalleeReturningNull}.
     *
     * <p>R31: the allowlist is now provided uniformly by
     * {@link SinkFamilyRegistry#family(String) SinkFamilyRegistry.family("alloc")},
     * so every checker sees the same alloc list. The previous
     * private copy of the same logic in {@code NullPtrDereferenceChecker}
     * has been deprecated.</p>
     */
    public static boolean isAllocationCallee(TacInstruction callOrInvoke) {
        String name = calleeNameOf(callOrInvoke);
        if (name == null || name.isEmpty()) return false;
        // prefix-tolerant: TAC builder often appends an SSA suffix to the
        // callee name (e.g. "malloc_0"), while the registry stores the
        // bare name (e.g. "malloc").
        for (String prefix : SinkFamilyRegistry.defaults().family("alloc")) {
            if (name.startsWith(prefix)) return true;
        }
        return false;
    }

    public static boolean isAllocationCalleeName(String name) {
        if (name == null || name.isEmpty()) return false;
        for (String prefix : SinkFamilyRegistry.defaults().family("alloc")) {
            if (name.startsWith(prefix)) return true;
        }
        return false;
    }

    /**
     * R397: the family that names the calls whose result may be NULL.
     *
     * <p>It is the engine's answer to "which calls can hand back a null?" -
     * and the answer is not the same question as "which calls allocate?".
     * A heap allocator can hand back NULL when it fails, and so can a
     * stream opener, and the two facts live in two families.</p>
     */
    public static final String NULL_RET_FAMILY = "null.ret";

    /**
     * R397: may the call to {@code calleeName} hand back a NULL?
     *
     * <p>Two families answer it: the heap allocators (a failed
     * {@code malloc} returns NULL) and the calls that open a stream (a
     * failed {@code fopen} returns NULL).  The calls that report failure
     * with a sentinel - {@code open} and {@code socket} return -1,
     * {@code CreateFile} returns INVALID_HANDLE_VALUE - are not here: a
     * sentinel is not a NULL, and treating it as one is a different
     * (wrong) claim.</p>
     *
     * <p>The ONE reader of that question.  The null checkers ask it from
     * two sides - "is this value a null source?" and "may this call
     * return null?" - and both sides have to agree, or a defect is
     * reported twice or not at all.</p>
     *
     * <p>The match is prefix-tolerant, because the TAC builder appends
     * an SSA suffix to the callee name ("fopen_0").</p>
     *
     * @param calleeName the callee's name, as the IR spells it
     * @return whether the call may return NULL
     */
    public static boolean mayReturnNull(String calleeName) {
        if (calleeName == null || calleeName.isEmpty()) return false;
        if (isAllocationCalleeName(calleeName)) return true;
        for (String prefix
                : SinkFamilyRegistry.defaults().family(NULL_RET_FAMILY)) {
            if (calleeName.startsWith(prefix)) return true;
        }
        return false;
    }

    /**
     * Find the single def of a var (one hop on the def-use chain). R31: this
     * may be replaced with a shared def-use chain utility later.
     */
    private TacInstruction findSingleDef(TacOperand.TacVar tv) {
        // R31 v1: reuse NullPtrDereferenceChecker.findSingleDef behavior
        // via shared SafeVarAnalysis.findSingleDef (already exists)
        return SafeVarAnalysis.findSingleDef(fn, tv);
    }

    private static String calleeNameOf(TacInstruction callOrInvoke) {
        TacOperand calleeOp;
        if (callOrInvoke instanceof TacInstruction.Call c) {
            calleeOp = c.function();
        } else if (callOrInvoke instanceof TacInstruction.Invoke iv) {
            calleeOp = iv.function();
        } else {
            return null;
        }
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
