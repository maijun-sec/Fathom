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
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package io.github.maijunsec.fathom.dfa.analyze;

import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * R424: a call that returns the LENGTH of a string - the one reader of
 * that shape.
 *
 * <p>Two analyses need to know "which string does this call measure":
 * the copy-size view (the size of a copy written as {@code strlen(src)}
 * is the length of {@code src}) and the path-condition view (the right
 * hand side of {@code i < destLen} is {@code strlen(dest)}).  Both used
 * to read the shape on their own, and they answered the same question
 * with two different rules - one of them dead, because it read the
 * callee's name without the shape the IR actually carries.</p>
 *
 * <p>The SHAPE lives here, once: a call is a length call when its
 * callee's name ends in {@code strlen} (narrow) or {@code wcslen}
 * (wide), and the string it measures is its first argument.</p>
 *
 * <p>What each caller does with that string is a different question and
 * stays with the caller: the copy-size view asks what THIS function
 * knows about the string (the local fold), the path-condition view asks
 * what the CALLER's context says about it (the summary).  Two views of
 * one shape are two questions - two readers answering the SAME question
 * would be two verdicts.</p>
 */
public final class LengthCalls {

    /** Not a length call. */
    public static final int NONE = 0;

    /** {@code strlen(x)} - the length of a narrow string. */
    public static final int NARROW = 1;

    /** {@code wcslen(x)} - the length of a wide string. */
    public static final int WIDE = 2;

    private LengthCalls() { }

    /**
     * The kind of length call this instruction makes.
     *
     * @param call the call
     * @return {@link #NARROW}, {@link #WIDE}, or {@link #NONE}
     */
    public static int kindOf(TacInstruction.Call call) {
        String name = calleeName(call);
        if (name == null) return NONE;
        if (name.endsWith("wcslen")) return WIDE;
        if (name.endsWith("strlen")) return NARROW;
        return NONE;
    }

    /**
     * The string a length call measures.
     *
     * @param call the call
     * @param wide true for the wide length, false for the narrow one
     * @return the measured string, or {@code null} when the call is not a
     *         length call of that width
     */
    public static TacOperand measuredString(TacInstruction.Call call,
                                             boolean wide) {
        int kind = kindOf(call);
        if (kind == NONE) return null;
        if (wide != (kind == WIDE)) return null;
        if (call.arguments().isEmpty()) return null;
        return call.arguments().get(0);
    }

    /**
     * The callee's name, without the decorations the IR puts on it.
     *
     * <p>The IR names a callee as a variable ({@code strlen}), and a
     * name that comes from a string may carry a leading underscore or a
     * trailing version number.  Both decorations are dropped here, so
     * every reader of a callee's name reads the same spelling.</p>
     *
     * @param call the call
     * @return the callee's name, or {@code null} when the call does not
     *         name one
     */
    public static String calleeName(TacInstruction.Call call) {
        if (call == null) return null;
        TacOperand callee = call.function();
        if (callee instanceof TacOperand.TacConst cn
                && cn.value() instanceof String s) {
            return normalize(s);
        }
        if (callee instanceof TacOperand.TacVar tv) {
            return normalize(tv.name());
        }
        return null;
    }

    /**
     * Drop the decorations a callee's name can carry.
     *
     * @param raw the name as the IR spells it
     * @return the bare name
     */
    private static String normalize(String raw) {
        String s = raw;
        if (s.startsWith("_")) s = s.substring(1);
        int idx = s.lastIndexOf('_');
        if (idx > 0) {
            String tail = s.substring(idx + 1);
            if (!tail.isEmpty() && tail.chars().allMatch(Character::isDigit)) {
                s = s.substring(0, idx);
            }
        }
        return s;
    }
}
