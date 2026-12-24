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

import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.reporter.FindingReporter;

/**
 * Base class for default {@link Checker} implementations. {@code abstract}
 * here carries its Java meaning (you cannot {@code new} it directly; the
 * abstract methods must be implemented first) -- but every lifecycle
 * hook still has an empty default implementation, so subclasses only
 * need to override the parts they care about.
 *
 * <p>Subclasses must provide {@link #id()}, {@link #description()},
 * {@link #defaultSeverity()}, and (typically) call {@code declareKinds} from
 * their constructor to register the checker's fact kinds.</p>
 */
public abstract class DfaChecker implements Checker {

    private final Set<FactKind> myDeclaredKinds = new HashSet<>();

    @Override
    public abstract String id();

    @Override
    public abstract String description();

    @Override
    public abstract Finding.Severity defaultSeverity();

    @Override
    public final Set<FactKind> declaredKinds() {
        return Set.copyOf(myDeclaredKinds);
    }

    /**
     * Register one or more fact kinds. Call from the subclass constructor
     * (so the kind objects exist before {@link #initEngine(CheckerContext)} runs).
     */
    protected final void declareKinds(FactKind... kinds) {
        for (FactKind k : kinds) myDeclaredKinds.add(k);
    }

    protected final void declareKinds(Collection<FactKind> kinds) {
        myDeclaredKinds.addAll(kinds);
    }

    /** Convenience: report a finding with our default severity and checker id. */
    protected final void report(FindingReporter reporter,
                                Finding f) {
        reporter.report(f);
    }
}
