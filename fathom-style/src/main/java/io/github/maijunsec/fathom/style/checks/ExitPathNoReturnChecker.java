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

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTBreakStatement;
import org.eclipse.cdt.core.dom.ast.IASTCaseStatement;
import org.eclipse.cdt.core.dom.ast.IASTCompositeTypeSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTCompoundStatement;
import org.eclipse.cdt.core.dom.ast.IASTDefaultStatement;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIfStatement;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IASTStatement;
import org.eclipse.cdt.core.dom.ast.IASTSwitchStatement;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTWhileStatement;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "exit-path-no-return".
 *
 * <p>Detects: a function with a non-void return type that can reach the end
 * of its body without returning a value.</p>
 *
 * <p>Covers MISRA C++:2023 rule 9.6.5 (Required): a non-void function shall
 * return a value on every path.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>The check is a syntactic walk over the statements that can end the
 * function: a return statement, an if/else whose two branches return, a
 * switch whose cases all return and that has a default, and a loop that
 * never ends. Everything else - a loop that may end, a {@code goto}, a
 * {@code try} block - is treated as a path that reaches the end of the
 * function.</p>
 */
public final class ExitPathNoReturnChecker extends AbstractStyleCheck {

    public ExitPathNoReturnChecker() {
        super("exit-path-no-return", "path leaves a non-void function without a return",
                REQUIRED, IASTFunctionDefinition.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionDefinition fn)) return;
        if (isVoid(fn)) return;
        IASTStatement body = fn.getBody();
        if (body == null) return;
        if (alwaysReturns(body)) return;
        flag(ctx, fn, "a path through the function reaches its end without a return");
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether a function returns nothing. */
    private static boolean isVoid(IASTFunctionDefinition fn) {
        if (isConstructorOrDestructor(fn)) return true;
        if (fn.getDeclSpecifier() == null) return false;
        String raw = fn.getDeclSpecifier().getRawSignature();
        if (raw == null || !"void".equals(raw.trim())) return false;
        // "void *" is a pointer, not a void return.
        return fn.getDeclarator() == null
                || fn.getDeclarator().getPointerOperators().length == 0;
    }

    /**
     * Whether a function definition is a constructor or a destructor. Such a
     * function has no return type at all.
     */
    private static boolean isConstructorOrDestructor(IASTFunctionDefinition fn) {
        if (fn.getDeclarator() == null || fn.getDeclarator().getName() == null) return false;
        String name = fn.getDeclarator().getName().getRawSignature();
        if (name == null || name.isEmpty()) return false;
        int scope = name.lastIndexOf("::");
        if (scope >= 0) {
            String qualifier = name.substring(0, scope);
            String simple = name.substring(scope + 2);
            return simple.equals(qualifier) || simple.startsWith("~");
        }
        if (name.startsWith("~")) return true;
        for (IASTNode cur = fn.getParent(); cur != null; cur = cur.getParent()) {
            if (!(cur instanceof IASTCompositeTypeSpecifier composite)) continue;
            IASTName typeName = composite.getName();
            if (typeName == null) return false;
            String raw = typeName.getRawSignature();
            return raw != null && raw.equals(name);
        }
        return false;
    }

    /** Whether every path through a statement returns from the function. */
    private static boolean alwaysReturns(IASTNode node) {
        if (node == null) return false;
        if (node instanceof IASTReturnStatement) return true;
        if (node instanceof IASTCompoundStatement cs) {
            IASTStatement[] statements = cs.getStatements();
            if (statements.length == 0) return false;
            return alwaysReturns(statements[statements.length - 1]);
        }
        if (node instanceof IASTIfStatement ifs) {
            return ifs.getThenClause() != null && ifs.getElseClause() != null
                    && alwaysReturns(ifs.getThenClause())
                    && alwaysReturns(ifs.getElseClause());
        }
        if (node instanceof IASTSwitchStatement sw) {
            return switchAlwaysReturns(sw.getBody());
        }
        if (node instanceof IASTExpressionStatement es) {
            return isThrow(es);
        }
        if (node instanceof IASTWhileStatement ws) {
            return isAlwaysTrue(ws.getCondition()) && !hasBreak(ws.getBody());
        }
        return false;
    }

    /**
     * Whether every case of a switch returns and the switch has a default,
     * so that no path leaves the switch.
     */
    private static boolean switchAlwaysReturns(IASTNode body) {
        if (!(body instanceof IASTCompoundStatement cs)) return false;
        boolean hasDefault = false;
        boolean groupReturns = false;
        boolean inGroup = false;
        for (IASTNode child : cs.getChildren()) {
            if (child instanceof IASTCaseStatement || child instanceof IASTDefaultStatement) {
                if (inGroup && !groupReturns) return false;
                inGroup = true;
                groupReturns = false;
                if (child instanceof IASTDefaultStatement) hasDefault = true;
                continue;
            }
            if (!inGroup) return false;      // a statement outside every case
            groupReturns = groupReturns || alwaysReturns(child);
        }
        if (inGroup && !groupReturns) return false;
        return hasDefault;
    }

    /** Whether an expression statement throws. */
    private static boolean isThrow(IASTExpressionStatement stmt) {
        IASTExpression expr = stmt.getExpression();
        if (!(expr instanceof IASTUnaryExpression un)) return false;
        return un.getOperator() == IASTUnaryExpression.op_throw;
    }

    /** Whether a condition is the constant {@code true}. */
    private static boolean isAlwaysTrue(IASTExpression condition) {
        if (!(condition instanceof IASTLiteralExpression lit)) return false;
        String raw = lit.getRawSignature();
        return raw != null && "true".equals(raw.trim());
    }

    /** Whether a statement contains a break. */
    private static boolean hasBreak(IASTNode node) {
        if (node == null) return false;
        final boolean[] found = { false };
        node.accept(new ASTVisitor() {
            {
                shouldVisitStatements = true;
            }
            @Override
            public int visit(IASTStatement statement) {
                if (statement instanceof IASTBreakStatement) {
                    found[0] = true;
                    return PROCESS_SKIP;
                }
                return super.visit(statement);
            }
        });
        return found[0];
    }
}
