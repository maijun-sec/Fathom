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
 * Contract for a single AST-only style check.
 *
 * <p>Each implementation is responsible for one CWE rule
 * (or a small family of closely related ones). The check
 * inspects an {@link IASTTranslationUnit} and pushes zero or
 * more findings into the shared {@link FindingReporter}.</p>
 *
 * <p>Implementations are stateless and thread-safe: the same
 * instance can be reused across many translation units. They
 * are intended to be loaded once and dispatched by
 * {@link StyleCheckRunner}.</p>
 */
public abstract class StyleChecker {

    private final String ruleId;
    private final String ruleName;

    protected StyleChecker(String ruleId, String ruleName) {
        if (ruleId == null || ruleId.isBlank()) {
            throw new IllegalArgumentException("ruleId is required");
        }
        if (ruleName == null || ruleName.isBlank()) {
            throw new IllegalArgumentException("ruleName is required");
        }
        this.ruleId = ruleId;
        this.ruleName = ruleName;
    }

    /** Stable, machine-parseable rule id (e.g. {@code "fathom:CWE-676"}). */
    public final String ruleId() { return ruleId; }

    /** Human-readable rule name (e.g. {@code "Dangerous function"}). */
    public final String ruleName() { return ruleName; }

    /**
     * Inspect {@code tu} and emit findings through
     * {@code reporter}. Implementations are encouraged to
     * filter at the AST-node level (skip irrelevant
     * subtrees) rather than walking the whole tree.
     */
    public abstract void check(IASTTranslationUnit tu,
                               FindingReporter reporter);
}
