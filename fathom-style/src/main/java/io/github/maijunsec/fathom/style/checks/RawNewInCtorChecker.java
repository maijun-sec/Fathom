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
import org.eclipse.cdt.core.dom.ast.cpp.ICPPConstructor;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "raw-new-in-ctor".
 *
 * <p>Detects: an allocation inside a constructor.</p>
 *
 * <p>A constructor that allocates raw memory owns it from that moment on,
 * so it has to release it again - and it has to release it when the
 * constructor itself throws, which is exactly what happens when a later
 * member initialiser fails. The memory then belongs to nobody.</p>
 *
 * <h2>Predicate</h2>
 * <p>The catalogue lists the allocation and the function definition as the
 * node types; the rule is dispatched on the allocation and inspects the
 * constructor that encloses it. Every allocation is a raw allocation: the
 * pointer it returns is owned by nothing but the code that stores it.</p>
 */
public final class RawNewInCtorChecker extends AbstractStyleCheck {

    public RawNewInCtorChecker() {
        super("raw-new-in-ctor", "raw new inside a constructor",
                REQUIRED, ICPPASTNewExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof ICPPASTNewExpression alloc)) return;
        IASTFunctionDefinition fn = enclosingFunction(alloc);
        if (fn == null) return;
        if (!isConstructor(fn)) return;
        flag(ctx, alloc, "raw new inside a constructor");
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
