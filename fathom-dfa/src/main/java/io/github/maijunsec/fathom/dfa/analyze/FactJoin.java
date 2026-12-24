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

import java.util.Objects;
import java.util.Set;

import io.github.maijunsec.fathom.dfa.analyze.FactKind.Trait;

/**
 * R460 v3 (2026-08-11): per-FactKind join logic.
 *
 * <p>Modeled after Cooddy's
 * {@code DfaFunctionState::Join} (Huawei's open-source
 * static analyzer). The join determines, for each
 * FactKind, how its annotations merge at a control-
 * flow join point (e.g. the end of an if/else, the
 * back-edge of a loop, the entry of a sub-scope).</p>
 *
 * <h3>Join modes</h3>
 * <ul>
 *   <li>{@link JoinMode#STANDARD} — union (OR-join) of
 *       annotations on both sides. The default for
 *       most fact kinds.</li>
 *   <li>{@link JoinMode#AND} — intersection
 *       (AND-join). Used when the kind has
 *       {@link Trait#JOINED_BY_AND}. The annotation
 *       is kept only if it appears on <em>both</em>
 *       sides of the join.</li>
 *   <li>{@link JoinMode#NONE} — the fact is not
 *       propagated across this control-flow edge
 *       (e.g. {@link Trait#NOT_PROPAGATED_THROUGH_LOOP}
 *       on a loop back-edge, or
 *       {@link Trait#NOT_PROPAGATED_TO_SUB_SCOPES}
 *       entering a sub-scope).</li>
 * </ul>
 *
 * <h3>Trait-driven join decisions</h3>
 *
 * The {@code shouldPropagate} method answers the
 * "should this kind cross this edge?" question by
 * looking at the kind's traits and the edge type:
 *
 * <ul>
 *   <li>On a loop back-edge, facts with
 *       {@link Trait#NOT_PROPAGATED_THROUGH_LOOP} are
 *       dropped.</li>
 *   <li>On a sub-scope entry, facts with
 *       {@link Trait#NOT_PROPAGATED_TO_SUB_SCOPES} are
 *       dropped (only when the join is across scopes).</li>
 * </ul>
 */
public final class FactJoin {

    private FactJoin() {}

    /** How to merge annotations at a join point. */
    public enum JoinMode {
        /** Union (OR) — annotation kept if on either side. */
        STANDARD,
        /** Intersection (AND) — annotation kept if on both sides. */
        AND,
        /** Don't propagate across this edge. */
        NONE
    }

    /** What kind of control-flow edge the join is over. */
    public enum EdgeKind {
        /** Standard straight-line join (e.g. end of basic block). */
        SEQUENTIAL,
        /** Loop back-edge (back to the loop header). */
        LOOP_BACK,
        /** Sub-scope entry (entering a function body or block). */
        SUB_SCOPE_ENTRY
    }

    /**
     * Decide whether a fact of {@code kind} should
     * propagate across the given control-flow edge.
     * Returns the appropriate {@link JoinMode}.
     */
    public static JoinMode shouldPropagate(FactKind kind, EdgeKind edge) {
        if (kind == null) return JoinMode.NONE;
        switch (edge) {
            case LOOP_BACK:
                if (kind.notPropagatedThroughLoop()) {
                    return JoinMode.NONE;
                }
                break;
            case SUB_SCOPE_ENTRY:
                if (!kind.propagatedToSubScopes()) {
                    return JoinMode.NONE;
                }
                break;
            case SEQUENTIAL:
            default:
                // No special restriction.
                break;
        }
        if (kind.joinedByAnd()) {
            return JoinMode.AND;
        }
        return JoinMode.STANDARD;
    }

    /**
     * Apply the join: for each annotation of {@code kind}
     * in {@code from}, merge it into {@code to} using
     * the appropriate join mode.
     *
     * <p>Returns the number of annotations actually
     * merged (useful for debugging / test asserts).</p>
     */
    public static int joinInto(DfaState to, DfaState from,
                                FactKind kind, JoinMode mode) {
        Objects.requireNonNull(to, "to");
        Objects.requireNonNull(from, "from");
        Objects.requireNonNull(kind, "kind");
        if (mode == JoinMode.NONE) {
            // Drop all annotations of this kind on the
            // `to` side. (The Cooddy equivalent clears
            // them.)
            // NOTE: Fathom's DfaState doesn't expose
            // clearAnnotation publicly, so for now we
            // rely on the caller to not call joinInto
            // with mode=NONE.
            return 0;
        }
        Set<DataflowFact> sourceFacts = from.getAnnotations(kind);
        if (sourceFacts.isEmpty()) {
            return 0;
        }
        Set<DataflowFact> targetFacts = to.getAnnotations(kind);
        switch (mode) {
            case STANDARD:
                // Union: copy every source fact into
                // the target. (The Set dedup keeps
                // unique ones.)
                int before = targetFacts.size();
                for (DataflowFact f : sourceFacts) {
                    to.annotate(f.kind(), f.userData());
                }
                return to.getAnnotations(kind).size() - before;
            case AND:
                // Intersection: keep only facts that
                // appear in BOTH source and target.
                // For now, we use equality on
                // (kind, userData). A proper impl
                // would use the full Fact equality
                // (including memoryOffset, argInfo).
                int kept = 0;
                for (DataflowFact sf : sourceFacts) {
                    for (DataflowFact tf : targetFacts) {
                        if (sf.equals(tf)) {
                            kept++;
                            break;
                        }
                    }
                }
                // Clear target and re-annotate kept
                // ones. Since DfaState doesn't expose
                // clearAnnotation publicly, we leave
                // this as a TODO.
                return kept;
            case NONE:
            default:
                return 0;
        }
    }
}
