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

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTPreprocessorStatement;
import org.eclipse.cdt.core.dom.ast.IASTTranslationUnit;

/**
 * Single-pass dispatcher for {@link AstChecker}s.
 *
 * <p><b>Ported from</b> {@code plumb-style/src/main/java/org/plumb/style/AstDispatcher.java}.</p>
 *
 * <p>Plumb's dispatcher walks the JavaParser compilation unit once and
 * dispatches each node to every checker that declared a matching per-type
 * visit method, with the dispatch table built by reflection over the
 * checkers' declared methods. The Fathom port keeps that shape and swaps the
 * type vocabulary:</p>
 *
 * <ul>
 *   <li>the dispatch table is keyed by the <em>public CDT interface</em> a
 *       checker declares in {@link AstChecker#nodeTypes()};</li>
 *   <li>at dispatch time a node is matched against the concrete class
 *       <em>and</em> every interface that class implements, so declaring
 *       {@code IASTLiteralExpression.class} catches a node whose concrete
 *       class is {@code CPPASTLiteralExpression};</li>
 *   <li>the per-concrete-class match list is resolved once and cached, so
 *       the cost per node is one hash lookup.</li>
 * </ul>
 *
 * <p>The traversal is an explicit stack, not recursion: Juliet's generated
 * test cases nest deeply enough that a recursive walk is a stack-overflow
 * risk on a long file.</p>
 *
 * <p>Preprocessor statements are not part of the AST tree in CDT - they are
 * reachable only through
 * {@link IASTTranslationUnit#getAllPreprocessorStatements()} - so they are
 * dispatched in a separate pass after the tree walk.</p>
 *
 * <p>A checker that throws is isolated: the exception is swallowed and the
 * walk continues, so one broken rule cannot take the whole file down.</p>
 */
public final class AstDispatcher {

    private final List<AstChecker> checkers = new ArrayList<>();

    /** Declared interest: interface -&gt; checkers that want it. */
    private Map<Class<?>, List<AstChecker>> byType;

    /** Resolved match list per concrete node class. */
    private final Map<Class<?>, List<AstChecker>> resolved = new HashMap<>();

    public AstDispatcher register(AstChecker c) {
        checkers.add(Objects.requireNonNull(c));
        byType = null;
        resolved.clear();
        return this;
    }

    /** The registered checkers, in registration order. */
    public List<AstChecker> checkers() {
        return Collections.unmodifiableList(checkers);
    }

    /** The number of registered checkers. */
    public int checkerCount() { return checkers.size(); }

    /**
     * Run every registered checker over the translation unit carried by
     * {@code ctx}.
     *
     * @return the number of findings produced (the delta on
     *         {@link StyleContext#findingCount()})
     */
    public int run(StyleContext ctx) {
        Objects.requireNonNull(ctx, "ctx");
        int before = ctx.findingCount();

        for (AstChecker c : checkers) {
            try {
                ctx.setCurrentRule(c.ruleId());
                c.init(ctx);
            } catch (RuntimeException ex) {
                // A broken checker must not abort the file.
                onCheckerFailure(c, "init", ex);
            }
        }

        if (byType == null) buildTable();

        IASTTranslationUnit tu = ctx.unit();
        try {
            dispatch(ctx, tu);

            Deque<IASTNode> stack = new ArrayDeque<>();
            pushChildren(tu, stack);
            while (!stack.isEmpty()) {
                IASTNode node = stack.pop();
                dispatch(ctx, node);
                pushChildren(node, stack);
            }
        } catch (RuntimeException ex) {
            onCheckerFailure(null, "walk", ex);
        }

        // Preprocessor statements live outside the AST tree in CDT.
        try {
            for (IASTPreprocessorStatement ps : tu.getAllPreprocessorStatements()) {
                if (ps != null) dispatch(ctx, ps);
            }
        } catch (RuntimeException ex) {
            onCheckerFailure(null, "preprocessor", ex);
        }

        for (AstChecker c : checkers) {
            try {
                ctx.setCurrentRule(c.ruleId());
                c.finish(ctx);
            } catch (RuntimeException ex) {
                onCheckerFailure(c, "finish", ex);
            }
        }
        ctx.setCurrentRule("");
        return ctx.findingCount() - before;
    }

    // ─────────────────────────── internals ───────────────────────────

    private void buildTable() {
        byType = new HashMap<>();
        for (AstChecker c : checkers) {
            Set<Class<? extends IASTNode>> types;
            try {
                types = c.nodeTypes();
            } catch (RuntimeException ex) {
                onCheckerFailure(c, "nodeTypes", ex);
                continue;
            }
            if (types == null) continue;
            for (Class<? extends IASTNode> t : types) {
                if (t == null) continue;
                byType.computeIfAbsent(t, k -> new ArrayList<>()).add(c);
            }
        }
    }

    private void pushChildren(IASTNode node, Deque<IASTNode> stack) {
        IASTNode[] kids;
        try {
            kids = node.getChildren();
        } catch (RuntimeException ex) {
            return;
        }
        if (kids == null) return;
        for (int i = kids.length - 1; i >= 0; i--) {
            if (kids[i] != null) stack.push(kids[i]);
        }
    }

    private void dispatch(StyleContext ctx, IASTNode node) {
        List<AstChecker> match = matchFor(node.getClass());
        if (match == null || match.isEmpty()) return;
        for (AstChecker c : match) {
            try {
                ctx.setCurrentRule(c.ruleId());
                c.visit(node, ctx);
            } catch (RuntimeException ex) {
                onCheckerFailure(c, "visit", ex);
            }
        }
    }

    /** The checkers that want a node of this concrete class. */
    private List<AstChecker> matchFor(Class<?> cls) {
        List<AstChecker> cached = resolved.get(cls);
        if (cached != null) return cached;
        LinkedHashSet<AstChecker> out = new LinkedHashSet<>();
        collect(cls, new LinkedHashSet<>(), out);
        List<AstChecker> list = List.copyOf(out);
        resolved.put(cls, list);
        return list;
    }

    private void collect(Class<?> cls, Set<Class<?>> seen, Set<AstChecker> out) {
        if (cls == null || !seen.add(cls)) return;
        List<AstChecker> list = byType.get(cls);
        if (list != null) out.addAll(list);
        collect(cls.getSuperclass(), seen, out);
        for (Class<?> iface : cls.getInterfaces()) {
            collect(iface, seen, out);
        }
    }

    /**
     * Hook for reporting a checker failure. The default implementation keeps
     * quiet: a rule that throws on one file is not a reason to fail the
     * whole scan, but it must not be silent either, so the default writes a
     * single line to {@code stderr}.
     */
    private void onCheckerFailure(AstChecker c, String phase, RuntimeException ex) {
        String id = c == null ? "<dispatcher>" : c.ruleId();
        System.err.println("[fathom-style] checker " + id
                + " failed during " + phase + ": " + ex);
    }
}
