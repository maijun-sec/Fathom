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
package io.github.maijunsec.fathom.tac.ir;

import java.util.List;
import java.util.Objects;

import io.github.maijunsec.fathom.tac.ir.TacOperand.TacVar;

/**
 * R132: per-loop structural record captured by the TAC builder's
 * loop-phi infrastructure. Stored as a side-table on
 * {@link TacFunction#loopInfos()} (keyed by the loop's header
 * label) and emitted as a {@link TacInstruction.Comment} at the
 * loop header so the IR remains self-describing for downstream
 * consumers that don't have access to the side-table directly.
 *
 * <p>This record is intentionally minimal — it captures the four
 * structural labels of a CFG loop (header, body, step, exit) and
 * the optional induction-variable triple (init / bound / step)
 * for the canonical {@code for (T i = init; i OP bound; i +=
 * step)} shape. Non-canonical loops (while, do-while,
 * range-for, C-style {@code for (;;)}) get a {@code LoopInfo}
 * with the labels populated and the induction triple
 * {@code null} (see {@link #isCanonical()}).</p>
 *
 * <h3>Why a side-table (R107 / R147 pattern)</h3>
 *
 * <p>Two earlier rounds established the side-table pattern in
 * this codebase: <b>R107</b> added {@code UnsafePointerInfo}
 * keyed by {@code TacVar.toString()} for pointer-arith OOB
 * tracking, and <b>R147</b> added {@code DeepChain} on
 * {@link TaintFact} for N-step cross-function field-taint
 * propagation. Both kept the IR unchanged (no new
 * {@code TacInstruction} kind, no new field on existing
 * instructions) and stashed the rich information in a
 * per-builder / per-function / per-program map. Downstream
 * consumers (the OOB checker, the taint checker) consult the
 * side-table when they need the rich info and otherwise
 * behave as before. The pattern keeps the IR surface area
 * small (every change to {@code TacInstruction} cascades
 * through every consumer, every CFG rebuild, every
 * pretty-printer) while still letting specific checks ask
 * the precise question they need.</p>
 *
 * <p>R132 follows the same pattern. The loop's structural
 * information (header / body / step / exit labels) is already
 * recoverable by walking the block list; only the
 * induction-variable triple requires non-local reasoning
 * (the {@code init} is in a block before the header, the
 * {@code bound} is in the header's condition, the
 * {@code step} is in the step block). Stashing the triple in
 * a side-table keyed by the header label lets future
 * consumers (R132+, e.g. a TaintedScalarChecker loop-bound
 * refinement, or a R124+ array-index bounding pass) ask
 * "what's the induction variable's range at the top of this
 * loop's body?" in O(1) instead of re-walking the CFG every
 * time.</p>
 *
 * <h3>Why not a real Phi node</h3>
 *
 * <p>R37 deliberately disabled Phi insertion at if/else merge
 * blocks (it leaked SSA values that downstream consumers
 * didn't expect). The R132 round captures the loop's
 * induction triple as data, not as a {@code TacInstruction.Phi}.
 * The same consumers that benefit from the side-table
 * (loop-bound analysers) can interpret the triple as a
 * symbolic constraint (e.g. "induction var ranges from init
 * to bound with stride step") without needing a Phi node in
 * the IR. A future round that wants true SSA-aware loop
 * analysis (e.g. for fixpoint iteration) would re-enable
 * Phi insertion at loop headers specifically — that's a
 * larger change and is out of scope for R132.</p>
 */
public record LoopInfo(
        String headerLabel,
        String bodyLabel,
        String stepLabel,
        String exitLabel,
        TacVar inductionVar,
        TacOperand initExpr,
        TacOperand boundExpr,
        TacOperand stepExpr,
        BinaryOperator comparisonOp,
        boolean isCanonical) implements java.io.Serializable {

    public LoopInfo {
        Objects.requireNonNull(headerLabel, "headerLabel");
        Objects.requireNonNull(bodyLabel, "bodyLabel");
        Objects.requireNonNull(stepLabel, "stepLabel");
        Objects.requireNonNull(exitLabel, "exitLabel");
        // inductionVar / initExpr / boundExpr / stepExpr /
        // comparisonOp may all be null for non-canonical
        // loops (while / do-while / range-for / `for(;;)`).
        // isCanonical is the single source of truth.
    }

    /**
     * Compact human-readable summary emitted as a
     * {@code Comment} at the loop header. Includes the
     * structural labels (always) and the induction triple
     * (only when {@link #isCanonical()} is true). Downstream
     * tooling that reads IR text dumps (e.g.
     * {@code tacdump}) can grep for this prefix to find
     * loops without consulting the side-table.
     */
    public String summary() {
        StringBuilder sb = new StringBuilder();
        sb.append("R132-loop: header=").append(headerLabel)
          .append(" body=").append(bodyLabel)
          .append(" step=").append(stepLabel)
          .append(" exit=").append(exitLabel);
        if (isCanonical && inductionVar != null) {
            sb.append(" induction=").append(inductionVar)
              .append(" init=").append(initExpr)
              .append(" bound=").append(boundExpr)
              .append(" op=").append(comparisonOp)
              .append(" step=").append(stepExpr);
        }
        return sb.toString();
    }

    /** Convenience: list the structural labels in (header,
     * body, step, exit) order, for tests / pretty-printers. */
    public List<String> labels() {
        return List.of(headerLabel, bodyLabel, stepLabel, exitLabel);
    }

    /**
     * R134+ structural helper: returns true when {@code
     * blockLabel} is the body block of this loop (i.e.
     * the block the loop's body instructions live in).
     * For all three loop kinds (for, while, do-while) the
     * check is on the {@link #bodyLabel()} field. The
     * check is by string equality on the label, matching
     * the structural labels the TAC builder emits
     * verbatim (see {@code StatementTranslator.translateFor
     * / translateWhile / translateDo}).
     *
     * <p>For do-while loops specifically, the body block
     * is reached only once (on the initial fall-through);
     * the loop's <em>re-entry</em> is at the test
     * (headerLabel). Consumers that need to recognise the
     * re-entry point (e.g. a "is this the loop's
     * back-edge" check) should compare against
     * {@link #headerLabel()} directly, not via this
     * helper. The split is intentional: "body entry" and
     * "back-edge / re-entry" are different things, and
     * the R118-7 incdec-post heuristic the helper is
     * meant to replace only cares about the body entry
     * (the post-increment is in the body, not on the
     * re-entry).</p>
     *
     * <p>Used by downstream R rounds to recognise a "loop
     * body context" without falling back to a name-based
     * pattern (e.g. "incdec_post" / "incdec"). The
     * structural check is stable across refactors: the
     * loop body's label is the same regardless of the
     * body's contents, so the helper doesn't break when
     * the induction variable's name changes.</p>
     */
    public boolean isLoopBodyEntry(String blockLabel) {
        if (blockLabel == null) return false;
        return blockLabel.equals(bodyLabel);
    }
}
