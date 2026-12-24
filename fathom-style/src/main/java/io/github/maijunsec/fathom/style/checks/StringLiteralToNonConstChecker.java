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

import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTInitializerExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTSimpleDeclaration;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "string-literal-to-non-const".
 *
 * <p>Detects: a string literal assigned to a pointer that is not
 * const-qualified.</p>
 *
 * <p>A string literal names an object that must not be modified, so the
 * type of a string literal is const. Handing it to a pointer that may write
 * through it lets the program change the literal, which lives in memory
 * that is shared by every use of the same literal.</p>
 *
 * <p>A pointer to a const character - {@code const char *p = "abc";} - is
 * the correct form and is not reported, and neither is a character array
 * initialized from a literal.</p>
 */
public final class StringLiteralToNonConstChecker extends AbstractStyleCheck {

    public StringLiteralToNonConstChecker() {
        super("string-literal-to-non-const", "string literal assigned to a non-const pointer",
              REQUIRED, IASTEqualsInitializer.class, IASTSimpleDeclaration.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer initializer) {
            IASTInitializerClause clause = initializer.getInitializerClause();
            if (!isStringLiteral(clause)) return;
            IASTDeclarator declarator = enclosingDeclarator(node);
            if (declarator == null) return;
            if (declarator.getPointerOperators().length == 0) return;
            IASTDeclSpecifier spec = specifierOf(declarator);
            if (spec != null && spec.isConst()) return;
            flag(ctx, node, "string literal assigned to a non-const pointer");
            return;
        }
        if (node instanceof IASTSimpleDeclaration) {
            // The declaration owns its initializer, and the initializer
            // branch reports the assignment, so a declaration is reported
            // once.
            return;
        }
    }

    /** Whether the clause is a string literal. */
    private static boolean isStringLiteral(IASTInitializerClause clause) {
        IASTLiteralExpression literal = literalOf(clause);
        return literal != null
                && literal.getKind() == IASTLiteralExpression.lk_string_literal;
    }

    /** The literal of an initializer clause, or {@code null}. */
    private static IASTLiteralExpression literalOf(IASTInitializerClause clause) {
        if (clause instanceof IASTLiteralExpression literal) return literal;
        if (clause instanceof IASTInitializerExpression expression) {
            if (expression.getExpression() instanceof IASTLiteralExpression literal) {
                return literal;
            }
        }
        return null;
    }

    /** The type specifier of the declaration the declarator belongs to. */
    private static IASTDeclSpecifier specifierOf(IASTDeclarator declarator) {
        for (IASTNode cur = declarator.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTSimpleDeclaration decl) return decl.getDeclSpecifier();
        }
        return null;
    }

    /** The declarator the node belongs to. */
    private static IASTDeclarator enclosingDeclarator(IASTNode node) {
        for (IASTNode cur = node.getParent(); cur != null; cur = cur.getParent()) {
            if (cur instanceof IASTDeclarator declarator) return declarator;
        }
        return null;
    }
}
