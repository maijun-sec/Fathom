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

import java.util.List;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.reporter.Finding;

/**
 * A single-pass AST checker.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstChecker.java}.
 * The Plumb original dispatches on the <em>concrete JavaParser node class</em>:
 * every checker overrides one {@code visit} method per node type it cares
 * about, and {@link AstDispatcher} builds a class -&gt; checkers table by
 * reflecting over those overrides.</p>
 *
 * <p>Eclipse CDT's concrete node classes ({@code CPPASTLiteralExpression} and
 * friends) are package-private, so a checker cannot name them in a method
 * signature. The dispatch axis is therefore the set of <em>public CDT
 * interfaces</em> a checker declares interest in: the same "dispatch on the
 * node's type" semantics, one level up the type hierarchy.</p>
 *
 * <h2>Contract</h2>
 * <ul>
 *   <li>{@link #nodeTypes()} names the CDT interfaces this checker wants to be
 *       called for. The dispatcher resolves each visited node against the
 *       concrete class <em>and</em> every interface that class implements, so
 *       declaring {@code IASTLiteralExpression.class} also matches a node whose
 *       concrete class implements it.</li>
 *   <li>{@link #visit(IASTNode, StyleContext)} is called once per matching
 *       node. It must not walk the tree itself - the dispatcher owns the
 *       traversal.</li>
 *   <li>Implementations are stateless and thread-safe: one instance is
 *       reused across every translation unit.</li>
 * </ul>
 */
public interface AstChecker {

    /** Human-readable name; used in logs and timing reports. */
    String name();

    /** Stable, content-derived rule id (e.g. {@code "octal-constant"}). */
    String ruleId();

    /** Human-readable rule name (e.g. {@code "octal constant"}). */
    String ruleName();

    /** The severity findings from this checker carry. */
    Finding.Severity severity();

    /**
     * The CDT node interfaces this checker wants to be called for.
     *
     * <p>An empty set means "never called"; a checker that wants every node
     * declares {@code IASTNode.class}.</p>
     */
    Set<Class<? extends IASTNode>> nodeTypes();

    /**
     * Called once per node whose type matches {@link #nodeTypes()}.
     *
     * <p>The node is the concrete CDT node; narrow it with {@code instanceof}
     * inside the body when the declared interface is broader than the check
     * needs.</p>
     */
    void visit(IASTNode node, StyleContext ctx);

    /**
     * Whether this checker takes part in a run.
     *
     * <p>Default is {@code true}. A rule that is not implemented yet, or that
     * is only informative, can declare {@code false} and stay registered
     * without producing findings - the registry still lists it, so the
     * inventory and the registry do not drift apart.</p>
     */
    default boolean enabled() { return true; }

    /** Called once before the walk. Default no-op. */
    default void init(StyleContext ctx) {}

    /** Called once after the walk. Default no-op. */
    default void finish(StyleContext ctx) {}

    /**
     * The standards this rule belongs to (e.g. {@code "cwe-758"},
     * {@code "misra-cpp-2023:5.13.3"}). Returned in canonical textual form.
     *
     * <p>Default is empty; the rule set's enrichment step fills the list in
     * from the standards registry when the rule id is mapped there.</p>
     */
    default List<String> standards() { return List.of(); }
}
