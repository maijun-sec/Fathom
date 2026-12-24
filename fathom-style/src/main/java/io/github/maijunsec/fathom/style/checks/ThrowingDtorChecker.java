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

import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTOperatorName;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "throwing-dtor".
 *
 * <p>Detects: a destructor whose body throws.</p>
 *
 * <p>A destructor usually runs while the stack is being unwound, and an
 * exception that leaves a destructor during an unwind ends the program. A
 * destructor that is declared {@code noexcept} and throws ends the program
 * even when it is called on its own, because the exception cannot leave the
 * function.</p>
 *
 * <p>The destructor has to release what the constructor acquired, so the
 * release cannot fail: the work that can fail belongs in a function the
 * caller calls explicitly, before the object is destroyed.</p>
 *
 * <p>This is the shape MISRA C++:2023 rule 18.5.1 asks for: a
 * {@code noexcept} function shall not throw.</p>
 */
public final class ThrowingDtorChecker extends AbstractStyleCheck {

    public ThrowingDtorChecker() {
        super("throwing-dtor", "destructor that can throw",
              ADVISORY, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        String name = functionName(fn);
        if (name == null || !name.startsWith("~")) return;
        IASTStatement body = fn.getBody();
        if (body == null) return;
        if (!containsThrow(body)) return;
        flag(ctx, fn, "destructor can throw");
    }

    /** Whether the subtree holds a throw expression. */
    private static boolean containsThrow(IASTNode node) {
        for (IASTNode child : node.getChildren()) {
            if (child instanceof IASTUnaryExpression unary
                    && unary.getOperator() == IASTUnaryExpression.op_throw) {
                return true;
            }
            if (containsThrow(child)) return true;
        }
        return false;
    }

    /** The name of a function, without the class qualifier. */
    private static String functionName(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null) return null;
        ICPPASTOperatorName op = findOperatorName(fn.getDeclarator());
        if (op != null) {
            char[] chars = op.toCharArray();
            return chars == null ? "" : new String(chars);
        }
        IASTName name = fn.getDeclarator().getName();
        if (name == null) return null;
        char[] chars = name.toCharArray();
        if (chars == null) return null;
        String text = new String(chars);
        int colon = text.lastIndexOf("::");
        return colon < 0 ? text : text.substring(colon + 2);
    }

    /** The operator name of a declarator, when it has one. */
    private static ICPPASTOperatorName findOperatorName(IASTNode node) {
        for (IASTNode child : node.getChildren()) {
            if (child instanceof ICPPASTOperatorName op) return op;
            ICPPASTOperatorName nested = findOperatorName(child);
            if (nested != null) return nested;
        }
        return null;
    }
}
