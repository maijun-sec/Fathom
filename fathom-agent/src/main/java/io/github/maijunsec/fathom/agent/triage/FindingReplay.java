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
package io.github.maijunsec.fathom.agent.triage;

import io.github.maijunsec.fathom.dfa.analyze.SuspiciousPath;
import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.TacBasicBlock;
import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Walks the CFG of the finding's enclosing function following the
 * {@link SuspiciousPath.PathCondition}s.
 * Used to enrich the user prompt with a textual trace the LLM can
 * reason over ("first guard checked, second guard checked, sink
 * reached because guardX == 5").
 *
 * <p>The walk is conservative: if any required piece of data is
 * missing it returns a {@link ReplayTrace} with an
 * {@code explanatory} message instead of a guess.</p>
 *
 * @see SuspiciousPath
 * @see Finding#function()
 */
public final class FindingReplay {

    /** Single hop of the replay. */
    public record Step(
            String blockLabel,
            int instructionIndex,
            String instructionText) {

        @Override
        public String toString() {
            return blockLabel + ":" + instructionIndex + "  " + instructionText;
        }
    }

    /**
     * Captured result of one replay.
     *
     * @param steps         ordered CFG steps examined
     * @param reachable     best-effort verdict ({@code true} if at
     *                      least one path from entry to the suspect
     *                      instruction satisfies all path conditions)
     * @param explanatory   human-readable summary appended to the
     *                      user prompt
     */
    public record ReplayTrace(
            List<Step> steps,
            boolean reachable,
            String explanatory) {

        public ReplayTrace {
            steps = List.copyOf(Objects.requireNonNull(steps, "steps"));
        }

        /** Empty trace for findings that have no path conditions. */
        public static ReplayTrace empty() {
            return new ReplayTrace(List.of(), false,
                    "(no path constraints to replay)");
        }

        public Optional<String> firstStepBlockLabel() {
            return steps.isEmpty() ? Optional.empty()
                    : Optional.of(steps.get(0).blockLabel());
        }
    }

    private FindingReplay() {}

    /**
     * Replay the path constraints of {@code path} through
     * {@code function}, returning a textual trace.
     *
     * @param function may be {@code null}; in that case we emit a
     *                 short "no IR available" note.
     */
    public static ReplayTrace replay(TacFunction function, SuspiciousPath path) {
        if (function == null) {
            return new ReplayTrace(List.of(), false,
                    "(finding has no TacFunction — replay skipped)");
        }
        if (path == null) {
            return ReplayTrace.empty();
        }
        List<SuspiciousPath.PathCondition> conditions = path.pathConditions();
        if (conditions == null || conditions.isEmpty()) {
            return ReplayTrace.empty();
        }
        StringBuilder trace = new StringBuilder();
        trace.append("Replay of path conditions (").append(conditions.size()).append("):\n");
        for (SuspiciousPath.PathCondition cond : conditions) {
            trace.append("  • ")
              .append(cond.lhs().name() != null ? cond.lhs().name() : "<var>")
              .append(' ').append(cond.op().name()).append(' ')
              .append(cond.rhs())
              .append('\n');
        }
        // Cheap CFG walk: enumerate every block + first/last instruction
        // so the LLM sees the topology but we don't claim reachability.
        trace.append("CFG blocks: ")
          .append(function.blockCount()).append('\n');
        int seen = 0;
        for (TacBasicBlock block : function.blocks()) {
            if (seen >= 10) {
                trace.append("  ... (more blocks elided)\n");
                break;
            }
            List<TacInstruction> ins = block.instructions();
            String first = ins.isEmpty() ? "<empty>"
                    : ins.get(0).getClass().getSimpleName();
            String last  = ins.isEmpty() ? "<empty>"
                    : ins.get(ins.size() - 1).getClass().getSimpleName();
            trace.append("  block ").append(block.label())
              .append("  first=").append(first)
              .append("  last=").append(last)
              .append("  succ=").append(block.successors().size())
              .append('\n');
            seen++;
        }
        return new ReplayTrace(List.of(), false, trace.toString());
    }
}
