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
package io.github.maijunsec.fathom.style.ast;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.reporter.Finding;
import io.github.maijunsec.fathom.tac.ir.SourceLocation;

/**
 * Base class for AST-only rule implementations.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstChecker.java}
 * plus the finding-emission helpers that in Plumb live on
 * {@code StyleContext#report}.</p>
 *
 * <p>A subclass names its rule id, its rule name, its severity and the CDT
 * node interfaces it cares about; it then implements {@link #visit}. The
 * base class supplies the {@link #flag} helpers that turn a node into a
 * finding.</p>
 *
 * <h2>Rule id convention</h2>
 * <p>Rule ids are content-derived, lowercase and dash-separated
 * ({@code "octal-constant"}). They are stable across versions and carry no
 * standards classification: the mapping from a content id to a standards
 * id (MISRA section, CWE, ...) lives in an external configuration file and
 * is applied by the rule set's enrichment step, so a rule's source never
 * has to change when a new standard is mapped onto it.</p>
 */
public abstract class AbstractAstChecker implements AstChecker {

    /** Severity for a "Required" rule. */
    public static final Finding.Severity REQUIRED = Finding.Severity.MEDIUM;
    /** Severity for a "Mandatory" rule. */
    public static final Finding.Severity MANDATORY = Finding.Severity.HIGH;
    /** Severity for an "Advisory" rule. */
    public static final Finding.Severity ADVISORY = Finding.Severity.LOW;

    private final String ruleId;
    private final String ruleName;
    private final Finding.Severity severity;
    private final Set<Class<? extends IASTNode>> nodeTypes;

    protected AbstractAstChecker(String ruleId,
                                 String ruleName,
                                 Finding.Severity severity,
                                 Class<? extends IASTNode>... nodeTypes) {
        if (ruleId == null || ruleId.isBlank()) {
            throw new IllegalArgumentException("ruleId is required");
        }
        if (ruleName == null || ruleName.isBlank()) {
            throw new IllegalArgumentException("ruleName is required");
        }
        this.ruleId = ruleId;
        this.ruleName = ruleName;
        this.severity = severity == null ? REQUIRED : severity;
        Set<Class<? extends IASTNode>> types = new LinkedHashSet<>();
        if (nodeTypes != null) {
            types.addAll(Arrays.asList(nodeTypes));
        }
        this.nodeTypes = Collections.unmodifiableSet(types);
    }

    @Override public final String ruleId() { return ruleId; }
    @Override public final String ruleName() { return ruleName; }
    @Override public final Finding.Severity severity() { return severity; }
    @Override public final Set<Class<? extends IASTNode>> nodeTypes() { return nodeTypes; }

    /**
     * The checker's name in logs and timing reports.
     *
     * <p>Defaults to the rule name, which is what a reader of a finding
     * wants; a rule with a different preference can override it.</p>
     */
    @Override public String name() { return ruleName; }

    /** The finding kind used for AST rule findings. */
    protected Finding.Kind kind() { return Finding.Kind.STYLE_RULE; }

    /** Record a finding for the given node. */
    protected void flag(StyleContext ctx, IASTNode node, String message) {
        flag(ctx, node, severity(), message);
    }

    /** Record a finding for the given node with an explicit severity. */
    protected void flag(StyleContext ctx, IASTNode node,
                        Finding.Severity sev, String message) {
        if (ctx == null || node == null) return;
        ctx.report(new Finding(
                kind(),
                sev == null ? severity() : sev,
                message,
                /* function */ null,
                /* atInstruction */ null,
                StyleContext.locationOf(node),
                /* counterexample */ null,
                ruleId));
    }

    /**
     * Record a finding at an explicit location.
     *
     * <p>A rule that reports a construct the AST gives no node of its own -
     * the place a nested comment opens, the line a comment splice hides -
     * builds the location itself and hands it over here.</p>
     *
     * <p><b>Ported from</b> Plumb's {@code StyleContext#report(int line, int col, ...)},
     * which takes the position directly instead of a node. The position is a
     * {@link SourceLocation} here, because that is the type Fathom's reporter
     * carries; that substitution is the whole of the port at this boundary.</p>
     */
    protected void flag(StyleContext ctx, SourceLocation location, String message) {
        flag(ctx, location, severity(), message);
    }

    /** Record a finding at an explicit location with an explicit severity. */
    protected void flag(StyleContext ctx, SourceLocation location,
                        Finding.Severity sev, String message) {
        if (ctx == null || location == null) return;
        ctx.report(new Finding(
                kind(),
                sev == null ? severity() : sev,
                message,
                /* function */ null,
                /* atInstruction */ null,
                location,
                /* counterexample */ null,
                ruleId));
    }

    /**
     * The standards this rule belongs to.
     *
     * <p>The default is empty. The rule set's enrichment step replaces it
     * with the standards resolved from the external mapping when the rule id
     * is mapped there, so a checker rarely overrides this.</p>
     */
    @Override public List<String> standards() { return List.of(); }
}
