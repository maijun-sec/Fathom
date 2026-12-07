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

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTFileLocation;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;
import org.fathom.reporter.Finding;
import org.fathom.reporter.FindingReporter;
import org.fathom.tac.ir.SourceLocation;

/**
 * Base class for hand-written AST-only style checks.
 *
 * <p>This class is <em>generic</em> — it doesn't know or
 * care about MISRA, CWE, AUTOSAR, or any other standard.
 * Each concrete subclass describes what it checks
 * (e.g. {@code OctalConstantChecker}, {@code NoRecursionChecker})
 * and exposes a stable, content-derived rule id (e.g.
 * {@code "octal-constant"}). The mapping from a content-derived
 * id to a standards-derived id (e.g. {@code "octal-constant"
 * -> "MisraCpp_5_13_3"}) lives in an external configuration
 * file (see {@code org.fathom.rules.RuleIdMapper}).</p>
 *
 * <h2>Rule id convention</h2>
 *
 * <p>The {@code ruleId} passed to the superclass constructor
 * is a stable, content-derived string. The convention used
 * throughout the project is:</p>
 *
 * <ul>
 *   <li>Lowercase, dash-separated (kebab-case), e.g.
 *       {@code "octal-constant"}, {@code "no-recursion"}.</li>
 *   <li>Stable across versions — changing the id is a
 *       breaking change for downstream consumers.</li>
 *   <li>Independent of any standards classification. The
 *       rule "octal-constant" can be mapped to MISRA 5.13.3,
 *       CWE-758, AUTOSAR M2-13-1, or nothing at all, without
 *       the checker's source code being touched.</li>
 * </ul>
 *
 * <h2>Aliasing</h2>
 *
 * <p>The class-level {@code ruleId} is the canonical id.
 * The {@link AliasedStyleChecker} wrapper can override it
 * (for example, the
 * {@code org.fathom.style.misra.MisraCpp2023StyleRuleSet}
 * wraps each semantic checker with the MISRA section id
 * loaded from the standards config). The underlying
 * semantic checker is unaware of the alias.</p>
 */
public abstract class AbstractStyleCheck extends StyleChecker {

    /** Default severity for "Required" rules. */
    public static final Finding.Severity REQUIRED =
            Finding.Severity.MEDIUM;
    /** Default severity for "Mandatory" rules. */
    public static final Finding.Severity MANDATORY =
            Finding.Severity.HIGH;
    /** Default severity for "Advisory" rules. */
    public static final Finding.Severity ADVISORY =
            Finding.Severity.LOW;

    protected AbstractStyleCheck(String ruleId, String ruleName) {
        super(ruleId, ruleName);
    }

    /** Default style-check entry point. Subclasses
     *  override {@link #checkImpl(IASTTranslationUnit, FindingReporter)}
     *  to provide the actual check. */
    @Override
    public final void check(IASTTranslationUnit tu, FindingReporter reporter) {
        checkImpl(tu, reporter);
    }

    /** Implement the rule's AST scan. Subclasses push
     *  findings into {@code reporter} via
     *  {@link #flag(FindingReporter, IASTNode, String)}. */
    protected abstract void checkImpl(IASTTranslationUnit tu,
                                      FindingReporter reporter);

    /** Report a finding for the supplied AST node. The
     *  message is left as-is — the standards mapping is
     *  applied later by the rule set's enrichment step. */
    protected void flag(FindingReporter reporter,
                        IASTNode node,
                        String message) {
        reporter.report(new Finding(
                Finding.Kind.STYLE_RULE,
                Finding.Severity.MEDIUM,
                message,
                /* function */ null,
                /* atInstruction */ null,
                locationOf(node),
                /* counterexample */ null,
                ruleId()));
    }

    /** Same as {@link #flag(FindingReporter, IASTNode, String)}
     *  but with an explicit severity. */
    protected void flag(FindingReporter reporter,
                        IASTNode node,
                        Finding.Severity severity,
                        String message) {
        reporter.report(new Finding(
                Finding.Kind.STYLE_RULE,
                severity,
                message,
                /* function */ null,
                /* atInstruction */ null,
                locationOf(node),
                /* counterexample */ null,
                ruleId()));
    }

    /** Convenience helper: derive a {@link SourceLocation}
     *  from an {@link IASTNode}'s file location. Returns
     *  {@code null} when the node has no source range. */
    protected static SourceLocation locationOf(IASTNode node) {
        if (node == null) return null;
        IASTFileLocation loc = node.getFileLocation();
        if (loc == null) return null;
        int sl = loc.getStartingLineNumber();
        int el = loc.getEndingLineNumber();
        if (sl < 1) return null;
        if (el < sl) el = sl;
        String file = loc.getFileName();
        if (file == null) file = "<unknown>";
        return new SourceLocation.Builder(file, sl, 1)
                .end(el, 2)
                .build();
    }

    /** Accept {@code visitor} over the whole translation
     *  unit. Convenience wrapper. */
    protected static void visit(IASTTranslationUnit tu, ASTVisitor visitor) {
        tu.accept(visitor);
    }
}
