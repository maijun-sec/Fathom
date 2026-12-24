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

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * R90-1: a no-op checker that exists only to satisfy the
 * {@link SuspiciousPath} constructor's non-null
 * {@code checker} / {@code sinkKind} / {@code sourceKind}
 * requirement. The reverse taint walker is checker-agnostic
 * and produces {@link ReversePath} for its callers, but the
 * underlying {@link io.github.maijunsec.fathom.dfa.solver.SymbolicInterpreter}
 * consumes {@link SuspiciousPath}; this checker is the
 * minimum stand-in that lets the walker feed the interpreter
 * without pretending to be a real analysis.
 *
 * <p>The checker's {@code id()} is a sentinel value; callers
 * that wrap a {@link ReversePath} into a real
 * {@code SuspiciousPath} should replace these stand-in
 * fields before reporting a finding.</p>
 */
final class NoopChecker implements Checker {

    static final NoopChecker INSTANCE = new NoopChecker();

    /** A non-null fact kind the walker can use for both
     *  {@code sinkKind} and {@code sourceKind} slots. The kind
     *  has no traits and no owner, so it does not interfere
     *  with engine propagation. */
    static final FactKind NOOP_KIND =
            FactKind.builder("__reverse_taint_noop__").build();

    private NoopChecker() {}

    @Override
    public String id() { return "__noop__"; }

    @Override
    public String description() { return "R90-1 internal stand-in"; }

    @Override
    public Finding.Severity defaultSeverity() { return Finding.Severity.INFO; }

    @Override
    public Set<FactKind> declaredKinds() { return Set.of(NOOP_KIND); }

    @Override
    public boolean onSourceExecuted(SuspiciousPath.SourceExecInfo info) {
        return true;
    }

    @Override
    public boolean onSinkExecuted(SuspiciousPath.SinkExecInfo info) {
        return true;
    }

    @Override
    public boolean onReportProblem(Finding f) { return false; }

    // Engine-level lifecycle hooks are no-ops; SymbolicInterpreter
    // never calls them because the walker invokes checkPath()
    // directly, not through the engine pipeline.
    @Override public void initEngine(CheckerContext ctx) {}
    @Override public void initFunction(DfaFunctionState fs) {}
    @Override public void checkFunction(DfaFunctionState fs, FindingReporter reporter) {}
    @Override public void checkTerminator(io.github.maijunsec.fathom.tac.ir.TacInstruction terminator,
                                         DfaFunctionState fs, FindingReporter reporter) {}
    @Override public void initState(DfaState s) {}
    @Override public void checkState(DfaState s, FindingReporter reporter) {}
    @Override public void exitState(DfaState s) {}
    @Override public void checkDeclaration(DfaState s, FindingReporter reporter) {}
    @Override public void checkGlobalVar(DfaState s, FindingReporter reporter) {}
    @Override public void postPass(FindingReporter reporter) {}
}
