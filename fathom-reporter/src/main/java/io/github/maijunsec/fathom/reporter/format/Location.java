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
package io.github.maijunsec.fathom.reporter.format;

/**
 * A single location within a {@link ReportIssue}.
 *
 * <p>Each issue has exactly one {@code issueLocation} ("where
 * to fix", typically of type {@link #Type#PRIMARY} or
 * {@link #Type#SINK}). Data-flow issues add zero or more
 * additional locations inside {@link DataFlow} entries,
 * describing the path from an untrusted source to the bug
 * point.</p>
 *
 * <p>The {@code type} field is a free-form string (the
 * {@link Type} constants cover the four common cases), so the
 * report format stays independent of any particular analyzer
 * vocabulary while still being machine-parseable.</p>
 */
public record Location(
        String message,
        String filePath,
        TextRange textRange,
        String type) {

    /**
     * Standard location types. The set is open -- custom
     * analyzers may pass other strings (e.g.
     * {@code "callback"}, {@code "taint_sink"}), and
     * consumers should treat unknown values as opaque.
     */
    public static final class Type {
        private Type() {}

        /** The primary bug point. Required, exactly one per
         *  issue ({@code issueLocation}). */
        public static final String PRIMARY = "primary";
        /** Where data enters the system (e.g. a network read
         *  or external input). The first entry of a data-flow
         *  trace. */
        public static final String SOURCE = "source";
        /** Where data is consumed and the bug surfaces (e.g.
         *  a dereference, a system call, a logging statement).
         *  The primary bug point is usually also a sink. */
        public static final String SINK = "sink";
        /** A function call that propagates data. */
        public static final String FUNCTION_CALL = "function_call";
        /** An intermediate propagation point that neither
         *  introduces nor consumes data, but mutates or
         *  forwards it. */
        public static final String PASSTHROUGH = "passthrough";
    }

    /** Compact factory: primary bug point. */
    public static Location primary(String message, String filePath,
                                   TextRange range) {
        return new Location(message, filePath, range, Type.PRIMARY);
    }

    /** Compact factory: data-flow source. */
    public static Location source(String message, String filePath,
                                  TextRange range) {
        return new Location(message, filePath, range, Type.SOURCE);
    }

    /** Compact factory: data-flow sink (often co-located with the
     *  primary bug point). */
    public static Location sink(String message, String filePath,
                                TextRange range) {
        return new Location(message, filePath, range, Type.SINK);
    }

    /** Compact factory: function-call propagation point. */
    public static Location functionCall(String message, String filePath,
                                        TextRange range) {
        return new Location(message, filePath, range, Type.FUNCTION_CALL);
    }

    /** Compact factory: passthrough (intermediate) point. */
    public static Location passthrough(String message, String filePath,
                                       TextRange range) {
        return new Location(message, filePath, range, Type.PASSTHROUGH);
    }
}
