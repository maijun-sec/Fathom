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

import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTNewExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "mismatched-management".
 *
 * <p>Detects: a raw allocation whose ownership leaves the function as a
 * raw pointer.</p>
 *
 * <p>Covers MISRA C++:2023 rule 21.6.2 (Required).</p>
 *
 * <p>When a function returns a raw pointer, the caller has to know that
 * it has to release the memory, and the compiler cannot check that it
 * does. The allocation is then managed by a convention rather than by
 * the type system, and the convention is forgotten.</p>
 *
 * <p>The predicate: a {@code new} expression that is the value of a
 * {@code return}, in a function whose return type is a raw pointer - a
 * declarator that carries a pointer operator. A function that returns a
 * smart pointer is not reported, and neither is a balanced
 * {@code new}/{@code delete} pair inside the function.</p>
 */
public final class MismatchedManagementChecker extends AbstractStyleCheck {

    public MismatchedManagementChecker() {
        super("mismatched-management", "raw allocation returned as a raw pointer",
              REQUIRED, IASTReturnStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTReturnStatement statement)) return;
        IASTExpression value = statement.getReturnValue();
        if (!(value instanceof ICPPASTNewExpression)) return;
        IASTNode enclosing = StyleContext.enclosingFunction(statement);
        if (!(enclosing instanceof IASTFunctionDefinition function)) return;
        IASTDeclarator declarator = function.getDeclarator();
        if (declarator == null) return;
        if (!isRawPointer(declarator)) return;
        flag(ctx, statement, "raw allocation returned as a raw pointer: "
                + StyleContext.textOf(value));
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the declarator returns a raw pointer. */
    private static boolean isRawPointer(IASTDeclarator declarator) {
        for (IASTDeclarator current = declarator; current != null;
                current = current.getNestedDeclarator()) {
            if (current.getPointerOperators() != null
                    && current.getPointerOperators().length > 0) {
                return true;
            }
        }
        return false;
    }
}
