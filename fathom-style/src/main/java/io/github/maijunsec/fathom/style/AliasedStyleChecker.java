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
package io.github.maijunsec.fathom.style;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.style.ast.AstChecker;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Runs another rule under a different rule id.
 *
 * <p>The rule's own source never names a standard: the mapping from a
 * content-derived id to the standards it belongs to lives in an external
 * configuration file. This decorator exists for the case where the same
 * check has to be reported under two ids - for example when a deployment
 * wants the MISRA section id rather than the content id.</p>
 *
 * <p>It is a decorator, not a rule: it has no no-argument constructor, so
 * the registry's classpath scan skips it.</p>
 */
public final class AliasedStyleChecker implements AstChecker {

    private final AstChecker delegate;
    private final String ruleId;
    private final String ruleName;

    public AliasedStyleChecker(AstChecker delegate, String ruleId, String ruleName) {
        this.delegate = delegate;
        this.ruleId = ruleId;
        this.ruleName = ruleName;
    }

    /** The rule this decorator wraps. */
    public AstChecker delegate() { return delegate; }

    @Override public String name() { return delegate.name(); }
    @Override public String ruleId() { return ruleId; }
    @Override public String ruleName() { return ruleName; }
    @Override public Finding.Severity severity() { return delegate.severity(); }
    @Override public boolean enabled() { return delegate.enabled(); }

    @Override
    public Set<Class<? extends IASTNode>> nodeTypes() {
        return delegate.nodeTypes();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        delegate.visit(node, ctx);
    }

    @Override
    public void init(StyleContext ctx) {
        delegate.init(ctx);
    }

    @Override
    public void finish(StyleContext ctx) {
        delegate.finish(ctx);
    }

    @Override
    public java.util.List<String> standards() {
        // Order preserving and duplicate free: a rule that names the same
        // standard twice still reports it once.
        return Collections.unmodifiableList(new java.util.ArrayList<>(
                new LinkedHashSet<>(delegate.standards())));
    }
}
