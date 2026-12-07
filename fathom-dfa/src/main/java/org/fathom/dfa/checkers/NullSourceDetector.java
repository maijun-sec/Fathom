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

import org.fathom.tac.ir.TacFunction;
import org.fathom.tac.ir.TacInstruction;
import org.fathom.tac.ir.TacOperand;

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
 *   <li>Assigned from an allocation call (malloc / calloc / new, ...) -> no</li>
 *   <li>Otherwise -> no</li>
 * </ol>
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
                    return isAllocationCallee(c);
                }
                if (def instanceof TacInstruction.Invoke iv) {
                    return isAllocationCallee(iv);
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
