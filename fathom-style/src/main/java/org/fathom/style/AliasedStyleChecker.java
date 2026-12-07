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
package org.fathom.style;

import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.fathom.reporter.FindingReporter;

/**
 * A {@link StyleChecker} wrapper that exposes a different
 * rule id and rule name than the delegate. The check itself
 * is forwarded to the delegate; only the {@link #ruleId()}
 * and {@link #ruleName()} are replaced.
 *
 * <p>This is the standard mechanism for re-using a
 * content-derived rule under a standards-derived id.
 * The {@code org.fathom.style.misra.MisraCpp2023StyleRuleSet}
 * constructs one {@code AliasedStyleChecker} per semantic
 * rule, with the {@code ruleId} loaded from the standards
 * mapping config (see {@code org.fathom.rules.RuleIdMapper}).</p>
 *
 * <h2>Example</h2>
 *
 * <pre>
 *   StyleChecker semantic = new OctalConstantChecker();
 *   // semantic.ruleId() == "octal-constant"
 *
 *   StyleChecker aliased = new AliasedStyleChecker(
 *           semantic, "MisraCpp_5_13_3", "MISRA Rule 5.13.3");
 *   // aliased.ruleId() == "MisraCpp_5_13_3"
 *   // aliased.check(tu, reporter) delegates to semantic
 * </pre>
 */
public final class AliasedStyleChecker extends StyleChecker {

    private final StyleChecker delegate;

    /**
     * @param delegate the underlying checker that does the
     *                 actual AST scan. Must not be null.
     * @param aliasedId the new (aliased) rule id. Will be
     *                  returned by {@link #ruleId()}.
     * @param aliasedName the new (aliased) human-readable
     *                    name. Will be returned by
     *                    {@link #ruleName()}.
     */
    public AliasedStyleChecker(StyleChecker delegate,
                                String aliasedId,
                                String aliasedName) {
        super(aliasedId, aliasedName);
        if (delegate == null) {
            throw new IllegalArgumentException("delegate is null");
        }
        this.delegate = delegate;
    }

    /** The underlying semantic checker. */
    public StyleChecker delegate() { return delegate; }

    @Override
    public void check(IASTTranslationUnit tu, FindingReporter reporter) {
        delegate.check(tu, reporter);
    }
}
