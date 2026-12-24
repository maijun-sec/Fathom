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

import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPConstructor;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "throw-from-ctor".
 *
 * <p>Detects: a throw inside a constructor.</p>
 *
 * <p>An object that is not fully constructed is not usable, and a
 * constructor that throws leaves the caller with nothing to refer to. The
 * members that were constructed before the throw are released, so a
 * constructor that throws half way through has to undo what it did, and
 * the caller cannot tell how far it got.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue lists the call and the function definition as the node
 * types. CDT has no node for a throw statement: a throw is a unary
 * expression whose operator is {@code op_throw}, so the call node type
 * does not exist and the rule is dispatched on the unary expression. A
 * throw is reported when the function that encloses it is a constructor.</p>
 */
public final class ThrowFromCtorChecker extends AbstractStyleCheck {

    public ThrowFromCtorChecker() {
        super("throw-from-ctor", "throw inside a constructor",
                REQUIRED, IASTUnaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTUnaryExpression expr)) return;
        if (expr.getOperator() != IASTUnaryExpression.op_throw) return;
        IASTFunctionDefinition fn = enclosingFunction(expr);
        if (fn == null) return;
        if (!isConstructor(fn)) return;
        flag(ctx, expr, "throw inside a constructor");
    }

    /** Whether a function definition is a constructor. */
    private static boolean isConstructor(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) return false;
        IASTName name = fn.getDeclarator().getName();
        try {
            if (name.resolveBinding() instanceof ICPPConstructor) return true;
        } catch (RuntimeException ex) {
            // fall through to the syntactic test
        }
        String className = enclosingClassName(fn);
        String raw = name.getRawSignature();
        return className != null && raw != null && className.equals(raw.trim());
    }

    /** The simple name of the class a function definition is a member of. */
    private static String enclosingClassName(IASTFunctionDefinition fn) {
        for (IASTNode cur = fn.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTCompositeTypeSpecifier spec) {
                IASTName name = spec.getName();
                if (name == null) return null;
                String raw = name.getRawSignature();
                return raw == null || raw.trim().isEmpty() ? null : raw.trim();
            }
        }
        return null;
    }
    /** The function definition a node is inside, or {@code null}. */
    private static IASTFunctionDefinition enclosingFunction(IASTNode node) {
        IASTNode enclosing = StyleContext.enclosingFunction(node);
        return enclosing instanceof IASTFunctionDefinition definition ? definition : null;
    }
}
