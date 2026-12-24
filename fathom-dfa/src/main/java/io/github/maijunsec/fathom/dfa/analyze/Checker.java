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

import java.util.Set;

import io.github.maijunsec.fathom.tac.ir.TacFunction;
import io.github.maijunsec.fathom.tac.ir.TacInstruction;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * A checker for one class of problem, attached to the TAC IR + fact engine.
 *
 * <h2>Lifecycle</h2>
 *
 * <p>For every translation unit, the engine runs the following pipeline. Each
 * method has an empty default implementation; subclasses override as needed.</p>
 *
 * <ol>
 *   <li>{@link #initEngine(CheckerContext)} — engine-level, runs once per engine,
 *       after every checker is constructed. Typically used to register
 *       {@link FactKind}s.</li>
 *   <li>For each function in the entry set (RPO from main):
 *     <ol>
 *       <li>{@link #initFunction(DfaFunctionState)} — function-level, called
 *           once per function before any instruction is touched.</li>
 *       <li>For each instruction in def-use order:
 *         <ol>
 *           <li>{@link #initState(DfaState)}</li>
 *           <li>{@link #checkState(DfaState, FindingReporter)}</li>
 *           <li>{@link #exitState(DfaState)}</li>
 *         </ol>
 *       </li>
 *       <li>{@link #checkTerminator(TacInstruction, DfaFunctionState, FindingReporter)} —
 *           called for the terminator instruction of each block (Branch, Return, etc.).</li>
 *       <li>{@link #checkFunction(DfaFunctionState, FindingReporter)} —
 *           function-level, called once after every instruction has been walked.</li>
 *     </ol>
 *   </li>
 *   <li>{@link #onSourceExecuted(SuspiciousPath.SourceExecInfo)} /
 *       {@link #onSinkExecuted(SuspiciousPath.SinkExecInfo)} —
 *       solver hooks for suspicious paths.</li>
 *   <li>{@link #onReportProblem(Finding)} — final filter before a finding is
 *       emitted; returning {@code false} suppresses it.</li>
 * </ol>
 */
public interface Checker {

    /** Stable identifier, used in findings, profiles, and CLI flags. */
    String id();

    /** Human-readable description, shown in reports. */
    String description();

    /** Default severity for findings produced by this checker. */
    Finding.Severity defaultSeverity();

    /**
     * The rule id the findings of this checker carry in the report.
     *
     * <p>The engine attributes a finding to a rule on its own: it
     * knows the built-in checkers by name, and it falls back to the
     * finding's kind when it does not. A checker outside that table
     * needs to state its own id, or its findings end up under the
     * fallback - which names the weakness, not the rule.</p>
     *
     * <p>Returning {@code null} (the default) keeps the engine's own
     * attribution.</p>
     */
    default String findingRuleId() { return null; }

    /**
     * The id of the detector this checker implements.
     *
     * <p>{@link #id()} names the RULE - what the finding is called in
     * the report. The detector is the analysis behind the rule, and
     * the two come apart when a rule stands for a built-in rule: a
     * MISRA section reported by the built-in use-after-free detector
     * is a different rule, with a different id, and it is still the
     * same detector.</p>
     *
     * <p>The analyses that dispatch on the detector - the
     * reverse-validate refinement, which asks "is this path one of
     * mine?" - have to see the rule and the built-in rule as one. A
     * checker that recognises its own paths by the rule id alone
     * cannot see the rule that stands for it: the path is dropped as
     * "not mine" and the refinement never runs.</p>
     *
     * <p>The default is the rule id, which is right for every checker
     * that is its own detector. A checker that inherits a detector's
     * implementation overrides this with the detector's id, so the
     * inherited behaviour applies to it too.</p>
     */
    default String detectorId() { return id(); }

    /** Kinds registered / produced by this checker. */
    Set<FactKind> declaredKinds();

    /** Kinds this checker queries (read-only). Used for engine statistics. */
    default Set<FactKind> readKinds() { return Set.of(); }

    // ─────────────── Engine-level lifecycle ───────────────

    /** Runs once after construction. Typically used to register fact kinds. */
    default void initEngine(CheckerContext ctx) {}

    // ─────────────── Function-level lifecycle ───────────────

    /** Function-level, called once before any instruction is touched. */
    default void initFunction(DfaFunctionState fs) {}

    /** Function-level, called once after every instruction has been walked. */
    default void checkFunction(DfaFunctionState fs, FindingReporter reporter) {}

    /**
     * R188c: reverse-validate post-pass hook. Called by the
     * engine after the forward DFA finishes and before the Z3
     * solver post-pass. The engine supplies the originating
     * {@link SuspiciousPath} and the {@link TacFunction} that
     * produced it; the checker returns {@code true} to keep
     * the path (default) or {@code false} to drop it.
     *
     * <p>Checkers that emit unconfirmed forward paths (e.g.
     * NPD / OOB / UAF) can override this to do a cheap
     * checker-specific reverse walk (def-use chain to a
     * "definitely null" / "definitely out-of-bounds" / etc.
     * source) and drop paths the reverse walk cannot confirm.
     * The default implementation always returns {@code true} so
     * existing checker behaviour is preserved exactly.</p>
     *
     * <p>Conservative: a checker that throws an exception or
     * cannot locate the sink instruction must return
     * {@code true} so the path is preserved (the existing
     * pre-R188c behaviour). The reverse-validate post-pass is
     * an opt-in win, never a source of new false negatives.</p>
     */
    default boolean reverseValidatePath(SuspiciousPath path,
                                        TacFunction function) {
        return true;   // default: keep everything (no behaviour change)
    }

    /** Called for the terminator instruction of each block (Branch, Return, Switch). */
    default void checkTerminator(TacInstruction terminator,
                                 DfaFunctionState fs,
                                 FindingReporter reporter) {}

    // ─────────────── Instruction-level lifecycle ───────────────

    /** Annotates the expression before propagation. */
    default void initState(DfaState s) {}

    /** Inspects the state and produces findings. */
    default void checkState(DfaState s, FindingReporter reporter) {}

    /** Propagates annotations up the AST / to the parent state. */
    default void exitState(DfaState s) {}

    /** Called for declaration-like instructions (var-decl, param-decl, etc.). */
    default void checkDeclaration(DfaState s, FindingReporter reporter) {}

    /** Called for global variable initializers. */
    default void checkGlobalVar(DfaState s, FindingReporter reporter) {}

    // ─────────────── Solver hooks ───────────────

    /** Called when the solver executes a "source" instruction. */
    default boolean onSourceExecuted(SuspiciousPath.SourceExecInfo info) { return true; }

    /** Called when the solver executes a "sink" instruction. */
    default boolean onSinkExecuted(SuspiciousPath.SinkExecInfo info) { return true; }

    /** Final filter before a finding is emitted. */
    default boolean onReportProblem(Finding f) { return true; }

    /**
     * R5: called once per engine run, after every function in the entry set has
     * gone through {@link #initFunction} / {@link #checkFunction}. Checkers use
     * this hook to flush deferred work that depends on complete cross-function
     * summaries (e.g. transitive sink exposure — the RPO order reaches main first
     * and the leaf sink helpers later). Default implementation is empty.
     */
    default void postPass(FindingReporter reporter) {}
}
