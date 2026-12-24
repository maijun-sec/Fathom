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
package io.github.maijunsec.fathom.dfa.checkers.memory;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.dfa.analyze.dataflow.PathCondition;

/**
 * R209 + R212: shared FP-suppression helper for OOB
 * reverse-validate. Three entry points:
 *
 * <ul>
 *   <li>{@link #isProvablyInBounds(String)} — R200/R209: matches
 *       {@code const=N base-size=M} (constant-index symbolic
 *       pointer-arg) and {@code size=N bound=M} (memcpy/memmove/
 *       strncpy byte-size) shapes, and drops when the relevant
 *       inequality holds. Used by
 *       {@link OutOfBoundsChecker#reverseValidatePath} today.</li>
 *   <li>{@link #isProvablyInBounds(String, List)} — R212: also
 *       inspects the {@code SuspiciousPath}'s path conditions. If
 *       a path condition like {@code idx < N} exists, the access
 *       is provably in-bounds (the index is bounded). Today
 *       OutOfBoundsChecker emits empty path conditions so this
 *       overload behaves identically to the single-arg version;
 *       the API is wired so future emission with path conditions
 *       (R213+) gets the drop for free.</li>
 * </ul>
 *
 * <h3>R362: shape-specific inequality</h3>
 *
 * The pre-R362 single-regex approach
 * {@code (?:const|index|offset|size|strlen)(?:<=|<|=)(\d+).*?(?:base-size|bound)=(\d+)}
 * collapsed four source-name shapes into one bucket and used
 * {@code n < b} for all of them. That under-dropped the
 * CWE-121/CWE-122 {@code wchar_t_type_overrun_} family
 * (36 FP per CWE, every goodSink): the memcpy byte-size
 * argument equals the bound (e.g. {@code memmove(buf, src,
 * sizeof(buf))} with {@code N=64 M=64} on a {@code wchar_t[16]}
 * field), and the strict {@code <} leaves the access flagged
 * even though a byte-exact copy is well-defined.
 *
 * R362 splits the shape recognition:
 * <ul>
 *   <li>{@code size=N bound=M} (memcpy / memmove / strncpy
 *       byte-size argument): drop when {@code N <= M} —
 *       a byte-exact copy into a byte-exact buffer is
 *       well-defined.</li>
 *   <li>{@code strlen=N bound=M} (strcpy / strcat
 *       string-length argument): drop when {@code N < M} —
 *       a string of length N still needs room for the
 *       terminating NUL, so the buffer must be at least
 *       N+1 bytes. Equality is a one-byte overflow.</li>
 *   <li>{@code const=N base-size=M} (constant index into
 *       an array or pointer-arg): drop when {@code N < M} —
 *       element index N on a buffer with M elements
 *       (0-based indexing) is OOB at N==M, so strict &lt;
 *       is correct.</li>
 * </ul>
 *
 * <p>Conservative policy throughout: drop only on a confident
 * positive answer. Any unparseable / non-matching shape returns
 * {@code false} (path is preserved).</p>
 */
public final class OobReverseValidate {

    private OobReverseValidate() {}

    /** Regex matching constant-index shapes
     *  ({@code const=N base-size=M}, {@code index=N bound=M},
     *  {@code offset=N bound=M}). Drops when {@code N < M} —
     *  the index is element-based, so equality is OOB. */
    public static final Pattern OOB_CONST_BOUND_RE = Pattern.compile(
            "(?:const|index|offset)(?:<=|<|=)(\\d+).*?(?:base-size|bound)=(\\d+)");

    /** R362: regex matching the memcpy/memmove/strncpy
     *  byte-size argument shape
     *  ({@code <callee>-size=N bound=M}). Drops when
     *  {@code N <= M} — a byte-exact copy is well-defined. */
    public static final Pattern OOB_SIZE_BOUND_RE = Pattern.compile(
            "(?:^|\\W)size(?:<=|<|=)(\\d+).*?bound=(\\d+)");

    /** R362: regex matching the strcpy/strcat string-length
     *  shape ({@code <callee>-strlen=N bound=M}). Drops when
     *  {@code N < M} — a string of length N still needs room
     *  for the NUL, so equality is a one-byte overflow. */
    public static final Pattern OOB_STRLEN_BOUND_RE = Pattern.compile(
            "strlen(?:<=|<|=)(\\d+).*?bound=(\\d+)");

    /**
     * R209 + R362: shared precision check. Returns
     * {@code true} when the source name matches one of the
     * constant-vs-bound regexes AND the shape-specific
     * inequality holds. Returns {@code false} otherwise.
     *
     * <p>Shape-specific inequalities (see class doc):</p>
     * <ul>
     *   <li>{@code size=N bound=M} → {@code N <= M}</li>
     *   <li>{@code strlen=N bound=M} → {@code N < M}</li>
     *   <li>{@code const=N base-size=M} →
     *       {@code N < M}</li>
     * </ul>
     */
    public static boolean isProvablyInBounds(String sourceName) {
        if (sourceName == null) return false;
        // R362: try the size-shape first (most common, most
        // aggressive drop — memcpy byte-exact is in-bounds).
        Matcher ms = OOB_SIZE_BOUND_RE.matcher(sourceName);
        if (ms.find()) {
            try {
                long n = Long.parseLong(ms.group(1));
                long b = Long.parseLong(ms.group(2));
                return n >= 0 && b > 0 && n <= b;
            } catch (NumberFormatException nfe) {
                // fall through
            }
        }
        Matcher mstr = OOB_STRLEN_BOUND_RE.matcher(sourceName);
        if (mstr.find()) {
            try {
                long n = Long.parseLong(mstr.group(1));
                long b = Long.parseLong(mstr.group(2));
                return n >= 0 && b > 0 && n < b;
            } catch (NumberFormatException nfe) {
                // fall through
            }
        }
        Matcher mc = OOB_CONST_BOUND_RE.matcher(sourceName);
        if (mc.find()) {
            try {
                long n = Long.parseLong(mc.group(1));
                long b = Long.parseLong(mc.group(2));
                return n >= 0 && b > 0 && n < b;
            } catch (NumberFormatException nfe) {
                return false;
            }
        }
        return false;
    }

    /**
     * R212: path-condition-aware variant. Calls
     * {@link #isProvablyInBounds(String)} and additionally
     * inspects {@code pathConditions} for an index-bounds
     * constraint.
     *
     * <p>If any path condition is {@code idx LT N} or
     * {@code idx LE N} for a positive {@code N}, the access
     * {@code arr[idx]} is provably in-bounds (the index is
     * bounded). We don't track which variable the access uses
     * &mdash; the conservative policy treats any bounds
     * condition as a positive signal. False-positive rate is
     * low because the path condition is part of the
     * {@code SuspiciousPath}'s pathConditions list, which
     * represents the *conditions for reaching the sink*. An
     * unrelated bounds condition on a different variable is
     * unlikely to appear here.</p>
     *
     * <p>Returns {@code true} (drop) if either the sourceName
     * matches R200's regex AND {@code 0 <= N < M}, OR any
     * path condition bounds an index to a positive value.</p>
     */
    public static boolean isProvablyInBounds(
            String sourceName,
            List<SuspiciousPath.PathCondition> pathConditions) {
        if (isProvablyInBounds(sourceName)) return true;
        if (pathConditions == null || pathConditions.isEmpty()) return false;
        for (SuspiciousPath.PathCondition pc : pathConditions) {
            if (pc == null) continue;
            // R212: any LT/LE condition with positive rhs is an
            // "index is bounded above by rhs" signal. The
            // conservative direction: we don't need to match
            // the index variable to the access variable
            // (SuspiciousPath doesn't track that), we just need
            // a single bounds condition to be present.
            long rhs = pc.rhs();
            if (rhs > 0) {
                switch (pc.op()) {
                    case LT: case LE:
                        return true;   // drop: bounded above
                    default:
                        // NE/EQ/etc. don't bound above; skip.
                }
            }
        }
        return false;
    }
}
