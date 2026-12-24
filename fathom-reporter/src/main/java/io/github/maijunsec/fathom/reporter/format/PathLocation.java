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

import java.util.List;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * A single step on a data-flow path from a source to a
 * sink. Carries everything the {@link
 * io.github.maijunsec.fathom.reporter.format.DataFlow} emitter needs:
 *
 * <ul>
 *   <li>the {@link TacInstruction} that introduced or
 *       consumed the value at this step (so the reporter
 *       can include the source text via
 *       {@link io.github.maijunsec.fathom.tac.ir.SourceMap});</li>
 *   <li>the enclosing {@link TacFunction}, so cross-function
 *       flows can be rendered with the callee name
 *       prefixed;</li>
 *   <li>an optional {@link TacOperand.TacVar} that's the
 *       "value being tracked" at this step &mdash; useful
 *       for the "passthrough" steps where the binop's
 *       LHS / RHS is the same SSA variable as the previous
 *       step;</li>
 *   <li>the {@link Kind} (source / sink / passthrough /
 *       function_call), mirroring the SARIF
 *       {@code threadFlowLocation.role} taxonomy;</li>
 *   <li>an optional human-readable message (e.g. "argument
 *       0 to printf").</li>
 * </ul>
 *
 * <p>The order of {@link PathLocation} entries in a
 * {@link io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath} defines the
 * order of the data flow: index 0 is the source, the last
 * index is the sink. Indices in between are passthrough /
 * function-call sites.</p>
 */
public record PathLocation(
        TacFunction function,
        TacInstruction instruction,
        TacOperand.TacVar trackedVar,
        Kind kind,
        String message) {

    public enum Kind {
        /** Where untrusted data enters the system. */
        SOURCE,
        /** Where the bug surfaces (deref, system call,
         *  log statement, etc.). */
        SINK,
        /** An intermediate step that neither introduces nor
         *  consumes data but mutates / forwards it. */
        PASSTHROUGH,
        /** A function call that propagates data; the
         *  callee name is the function's name. */
        FUNCTION_CALL
    }

    public PathLocation {
        Objects.requireNonNull(kind, "kind");
        if (message == null) message = "";
    }

    /** Convenience: a source step. */
    public static PathLocation source(TacFunction fn, TacInstruction ins,
                                     TacOperand.TacVar var, String msg) {
        return new PathLocation(fn, ins, var, Kind.SOURCE, msg);
    }

    /** Convenience: a sink step. */
    public static PathLocation sink(TacFunction fn, TacInstruction ins,
                                   TacOperand.TacVar var, String msg) {
        return new PathLocation(fn, ins, var, Kind.SINK, msg);
    }

    /** Convenience: a passthrough step (intermediate). */
    public static PathLocation passthrough(TacFunction fn, TacInstruction ins,
                                          TacOperand.TacVar var, String msg) {
        return new PathLocation(fn, ins, var, Kind.PASSTHROUGH, msg);
    }

    /** Convenience: a function-call step. */
    public static PathLocation call(TacFunction fn, TacInstruction ins,
                                    TacOperand.TacVar var, String msg) {
        return new PathLocation(fn, ins, var, Kind.FUNCTION_CALL, msg);
    }

    /** Defensive validator: at least one source and one
     *  sink. */
    public static void validate(List<PathLocation> path) {
        Objects.requireNonNull(path, "path");
        if (path.isEmpty()) {
            throw new IllegalArgumentException("path is empty");
        }
        boolean hasSource = false, hasSink = false;
        for (PathLocation l : path) {
            if (l.kind() == Kind.SOURCE) hasSource = true;
            if (l.kind() == Kind.SINK)   hasSink   = true;
        }
        if (!hasSource || !hasSink) {
            throw new IllegalArgumentException(
                    "PathLocation list must contain at least one SOURCE and one SINK, got "
                            + path);
        }
    }
}
