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
package io.github.maijunsec.fathom.style.checks;

import java.util.ArrayList;
import java.util.List;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "no-recursion".
 *
 * <p>Detects: a function that calls itself, either directly or through a
 * two-function cycle whose members are both defined in the same translation
 * unit.</p>
 *
 * <p>Covers MISRA C++:2023 rule 8.2.10 (Required): a function shall not call
 * itself.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>The rule is deliberately syntactic. Direct recursion is decided from the
 * call sites inside the function's own body. Mutual recursion is only
 * reported when the two functions are defined in this translation unit and
 * each one calls the other; longer cycles need a call graph, which belongs to
 * the data-flow layer of the engine rather than to this AST-only layer.</p>
 *
 * <p>Calls through a function pointer, a virtual dispatch or a qualified
 * name are not resolved and are therefore not reported.</p>
 */
public final class NoRecursionChecker extends AbstractStyleCheck {

    /** The function definitions of the translation unit, in source order. */
    private List<IASTFunctionDefinition> definitions = List.of();

    public NoRecursionChecker() {
        super("no-recursion", "function calls itself (recursion)",
                REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void init(StyleContext ctx) {
        List<IASTFunctionDefinition> found = new ArrayList<>();
        ctx.unit().accept(new ASTVisitor() {
            {
                shouldVisitDeclarations = true;
            }
            @Override
            public int visit(IASTDeclaration decl) {
                if (decl instanceof IASTFunctionDefinition fn) found.add(fn);
                return super.visit(decl);
            }
        });
        definitions = List.copyOf(found);
    }

    @Override
    public void finish(StyleContext ctx) {
        definitions = List.of();
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        String name = functionName(fn);
        if (name == null || name.isEmpty()) return;

        // Direct recursion: the function calls itself.
        IASTNode selfCall = firstCallTo(fn.getBody(), name);
        if (selfCall != null) {
            flag(ctx, selfCall, "function '" + name + "' calls itself (recursion)");
            return;
        }

        // Mutual recursion: this function calls a function defined later in
        // the unit, and that function calls back. The finding is placed on the
        // call that closes the cycle.
        int index = indexOf(fn);
        for (int i = index + 1; i < definitions.size(); i++) {
            IASTFunctionDefinition other = definitions.get(i);
            String otherName = functionName(other);
            if (otherName == null || otherName.equals(name)) continue;
            if (firstCallTo(fn.getBody(), otherName) == null) continue;
            IASTNode back = firstCallTo(other.getBody(), name);
            if (back != null) {
                flag(ctx, back, "function '" + name + "' and '" + otherName
                        + "' call each other (recursion)");
                return;
            }
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** The name of a function definition, or {@code null}. */
    private static String functionName(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null) return null;
        IASTName name = fn.getDeclarator().getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }

    /** The position of a definition in the source-ordered list. */
    private int indexOf(IASTFunctionDefinition fn) {
        for (int i = 0; i < definitions.size(); i++) {
            if (definitions.get(i) == fn) return i;
        }
        return -1;
    }

    /**
     * The first call inside {@code body} whose callee is {@code name},
     * or {@code null} when there is none.
     */
    private static IASTNode firstCallTo(IASTNode body, String name) {
        if (body == null) return null;
        final IASTNode[] found = { null };
        body.accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression expr) {
                if (found[0] != null) return PROCESS_SKIP;
                if (expr instanceof IASTFunctionCallExpression call
                        && name.equals(calleeName(call))) {
                    found[0] = call;
                    return PROCESS_SKIP;
                }
                return super.visit(expr);
            }
        });
        return found[0];
    }

    /**
     * The name a call resolves to, or {@code null} when the callee is not a
     * plain (unqualified) function name.
     */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression fnExpr = call.getFunctionNameExpression();
        if (!(fnExpr instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null || name.isQualified()) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }
}
