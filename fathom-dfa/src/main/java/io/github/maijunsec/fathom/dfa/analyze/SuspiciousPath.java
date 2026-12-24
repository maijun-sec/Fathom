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

import java.util.List;
import java.util.Objects;

import io.github.maijunsec.fathom.reporter.format.PathLocation;
import io.github.maijunsec.fathom.tac.ir.TacOperand;

/**
 * A path query produced by a checker: a checker says "I'm worried
 * that a value of {@code sourceKind} might reach a sink tagged with
 * {@code sinkKind}"; the engine hands the path to the solver, which
 * returns SAT (bug confirmed) or UNSAT (no such path exists).
 *
 * <p>Phase 1: this is a passive value type. Phase 3 adds the
 * {@code SourceExecInfo} / {@code SinkExecInfo} inner types used by the
 * solver hooks.</p>
 *
 * <p>v2.5: the path is now a first-class, path-sensitive form. A checker
 * carries the SSA variable dereferenced at the sink, and the list of path
 * conditions collected by walking the CFG from the sink block back to the
 * function entry. The solver combines the NPD hypothesis ("sinkVar is null")
 * with the path conditions to determine whether the dereference is reachable.
 * An empty path-conditions list falls back to the original ANY-path behavior.
 * The old {@code sinkCondition} field is retained for callers that haven't
 * collected path conditions yet.</p>
 *
 * <p>R113: {@link #locations} carries the explicit source-to-sink
 * path (the "where" of the data flow) consumed by the reporter
 * to render {@code codeFlow} blocks. The legacy
 * {@link #sinkVar} / {@link #pathConditions} are kept for the
 * solver; the new {@link #locations} is for the user-facing
 * output. Checkers that don't track a path explicitly can leave
 * {@code locations} null; the reporter will fall back to a
 * one-step SINK location.</p>
 */
public record SuspiciousPath(
        Checker checker,
        FactKind sinkKind,
        FactKind sourceKind,
        String sourceName,
        TacOperand.TacVar sinkVar,
        List<PathCondition> pathConditions,
        Condition sinkCondition,
        PathFlags flags,
        List<PathLocation> locations) {

    public SuspiciousPath {
        Objects.requireNonNull(checker, "checker");
        Objects.requireNonNull(sinkKind, "sinkKind");
        Objects.requireNonNull(sourceKind, "sourceKind");
        // v2.5: sourceName may be null (meaning "any name").
        // sinkVar / pathConditions may be null to support legacy callers;
        // an empty list is treated as "no constraints" (falls back to ANY semantics).
        // flags may be null. R113: locations may be null for checkers
        // that don't track a path explicitly.
        if (sinkCondition == null) sinkCondition = Condition.ANY;
        if (pathConditions == null) pathConditions = List.of();
        if (flags == null)         flags         = PathFlags.NONE;
        if (locations == null)     locations     = List.of();
        else                       locations     = List.copyOf(locations);
    }

    /** Back-compat ctor (R113): original 8-arg signature
     *  defaults {@code locations} to empty list. */
    public SuspiciousPath(Checker checker,
                          FactKind sinkKind,
                          FactKind sourceKind,
                          String sourceName,
                          TacOperand.TacVar sinkVar,
                          List<PathCondition> pathConditions,
                          Condition sinkCondition,
                          PathFlags flags) {
        this(checker, sinkKind, sourceKind, sourceName, sinkVar,
                pathConditions, sinkCondition, flags, List.of());
    }

    /** Bit flags that control how the solver handles this path. */
    public enum PathFlags {
        NONE,
        /** The source may appear in source order after the sink. */
        SINK_CAN_BE_BEFORE_SOURCE,
        /** The source comes from a system library (low confidence). */
        SOURCE_IS_SYSTEM
    }

    // ──────────────────── Nested solver-info types (Phase 3 placeholders) ────────────────────

    /** Source-side information passed to {@link Checker#onSourceExecuted}. */
    public static class SourceExecInfo {
        // Populated by the solver; Phase 3
    }

    /** Sink-side information passed to {@link Checker#onSinkExecuted}. */
    public static class SinkExecInfo extends SourceExecInfo {
        // Populated by the solver; Phase 3
    }

    /**
     * v2.5: a single equality / inequality constraint that the solver combines
     * with the NPD hypothesis; propagates along the def-use chain.
     */
    public record PathCondition(
            TacOperand.TacVar lhs,
            Condition.Operation op,
            long rhs) {
        public PathCondition {
            Objects.requireNonNull(lhs, "lhs");
            Objects.requireNonNull(op, "op");
        }
    }
}
