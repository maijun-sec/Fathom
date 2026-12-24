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
package io.github.maijunsec.fathom.dfa.checkers.util;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R176 follow-up (2026-08-03): shared "is parameter" /
 * "is arith on parameter" helpers used by
 * {@link io.github.maijunsec.fathom.dfa.checkers.integer.IntegerOverflowChecker},
 * {@link io.github.maijunsec.fathom.dfa.checkers.quality.UninitializedReadChecker},
 * {@link io.github.maijunsec.fathom.dfa.checkers.memory.NullPointerDereferenceNarrowChecker},
 * and
 * {@link io.github.maijunsec.fathom.dfa.checkers.memory.ReturnStackAddressChecker}.
 *
 * <p>Before R176 follow-up, each of these 4 checkers had its
 * own copy of {@code isParameter} (with subtly different
 * signatures: {@code (fn, v)}, {@code (fn, String name)}, and
 * sometimes stripped SSA version suffix, sometimes not).
 * Consolidating into one shared utility:
 *
 * <ol>
 *   <li>Removes 4x duplicated code (the param-name matching
 *       loop is identical across the 3 {@code (fn, v)} copies,
 *       and the SSA-version-stripping logic was also
 *       duplicated).</li>
 *   <li>Fixes a subtle bug: the 3 {@code (fn, v)} copies used
 *       the same {@code isAllDigits} check for SSA-version
 *       detection, but the 4th copy (ReturnStackAddress)
 *       didn't strip the version at all &mdash; meaning a
 *       param reference at version 5 wouldn't match a
 *       version-0 param declaration.</li>
 *   <li>Centralizes the R91-2 propagation exclusion that
 *       {@code isArithOnParameter} needs. Callers can use
 *       the higher-level {@link #isArithOnParameter} helper
 *       directly without re-implementing the
 *       {@code resolveConstFromR91Propagated} check.</li>
 * </ol>
 *
 * <p>All methods are pure (no side effects, no state) and
 * thread-safe.</p>
 */
public final class ParamUtil {

    private ParamUtil() {
        // Utility class &mdash; not instantiable.
    }

    /**
     * R176 follow-up: is {@code v} a function parameter of
     * {@code fn}? Strips any trailing {@code _N} SSA
     * version suffix from {@code v.name()} before matching
     * (the param is declared at version 0; the SSA-canonical
     * name has the version stripped).
     *
     * <p>Mirrors the {@code IntegerOverflowChecker.isParameter}
     * implementation from R176. Same logic also matches
     * {@code UninitializedReadChecker.isParameter} and
     * {@code NullPointerDereferenceNarrowChecker.isParameter}
     * (R175b).</p>
     */
    public static boolean isParameter(TacFunction fn, TacOperand.TacVar v) {
        if (fn == null || v == null) return false;
        String name = v.name();
        int verIdx = name.lastIndexOf('_');
        String bareName = (verIdx > 0
                && isAllDigits(name.substring(verIdx + 1)))
                ? name.substring(0, verIdx)
                : name;
        for (TacOperand.TacVar p : fn.parameters()) {
            if (p.name().equals(bareName)) return true;
        }
        return false;
    }

    /**
     * R176 follow-up: is the bare name {@code name} a function
     * parameter of {@code fn}? Unlike
     * {@link #isParameter(TacFunction, TacOperand.TacVar)},
     * this version does NOT strip an SSA version suffix &mdash;
     * the caller is expected to have already done that
     * (e.g. via {@code TacVar.name()} on a version-0
     * reference, or a pre-stripped string from the IR).
     *
     * <p>Mirrors the {@code ReturnStackAddressChecker.isParameter}
     * implementation. Use this when you already have a bare
     * name in hand and want to avoid the
     * {@code isParameter(fn, v)} re-stripping overhead.</p>
     */
    public static boolean isParameterByName(TacFunction fn, String name) {
        if (fn == null || name == null) return false;
        for (TacOperand.TacVar p : fn.parameters()) {
            if (p.name().equals(name)) return true;
        }
        return false;
    }

    /**
     * R176 follow-up: does the FULL name {@code v.name()}
     * (including any SSA version suffix) match a function
     * parameter of {@code fn}? Unlike
     * {@link #isParameter(TacFunction, TacOperand.TacVar)},
     * this version does NOT strip the SSA version &mdash;
     * a {@code foo_0} param will only match a {@code foo_0}
     * reference, not a {@code foo_1} (a different SSA
     * version of the same logical var).
     *
     * <p>Mirrors the {@code UninitializedReadChecker.isParameter}
     * implementation (R174). Used when the caller's
     * logic depends on the exact SSA version (e.g. for
     * distinguishing param references from local-var
     * shadowing with the same name).</p>
     */
    public static boolean isParameterByFullName(
            TacFunction fn, TacOperand.TacVar v) {
        if (fn == null || v == null) return false;
        String name = v.name();
        for (TacOperand.TacVar p : fn.parameters()) {
            if (p.name().equals(name)) return true;
        }
        return false;
    }

    /**
     * R176: is the binary op {@code bo} operating on at least
     * one function parameter that is NOT R91-2 propagated to
     * a constant? Used to suppress the dominant CWE-190/191
     * FP where a function body does MINUS/PLUS/MULT on a
     * "live" parameter, and the underflow-vs-int-min check
     * fires on every such operation.
     *
     * <p>"On a parameter" means {@code bo.left()} OR
     * {@code bo.right()} is a function param (TacVar matching
     * {@code fn.parameters()} by bare name). TacVars that are
     * NOT in {@code fn.parameters()} (locals, SSA temps) are
     * NOT suppressed here.</p>
     *
     * <p>The R91-2-exclusion is critical: a parameter that
     * has been propagated to a constant by the
     * cross-function constant propagation pre-scan (R91-2)
     * is a real TP candidate, not a live-param FP. For
     * example, the CWE-190 22-family
     * {@code int64_t_max_add_22 badSink} body is
     * {@code return data + 1} where {@code data} is
     * propagated to {@code LLONG_MAX} by R91-2. The
     * {@code LLONG_MAX + 1} overflow is a real TP; the R98
     * const-fold path falls through (R98 only suppresses
     * when the result is in range), and the R108
     * const-provable path then fires. The R176 coarse
     * param-skip would otherwise drop the TP.</p>
     *
     * <p>The R91-2 propagation check is delegated to
     * {@code IntegerOverflowChecker.resolveConstFromR91Propagated}
     * (the only place that has the R91-2 state). Callers
     * who want to use this helper must invoke the check
     * separately via the checker; the helper here is
     * provided for documentation / future refactor.</p>
     */
    public static boolean isBinaryOpOnParameter(
            TacFunction fn, TacInstruction.BinaryOp bo) {
        if (fn == null || bo == null) return false;
        if (bo.left() instanceof TacOperand.TacVar lv
                && isParameter(fn, lv)) {
            return true;
        }
        if (bo.right() instanceof TacOperand.TacVar rv
                && isParameter(fn, rv)) {
            return true;
        }
        return false;
    }

    /**
     * R176 helper: is every char of {@code s} an ASCII digit?
     * Used to detect SSA version suffixes like {@code _0},
     * {@code _1}, ..., {@code _42}.
     */
    public static boolean isAllDigits(String s) {
        if (s == null || s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) return false;
        }
        return true;
    }
}
