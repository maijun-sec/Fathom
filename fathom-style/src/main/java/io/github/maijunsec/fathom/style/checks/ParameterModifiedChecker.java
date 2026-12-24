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

import java.util.HashSet;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.ASTVisitor;
import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTParameterDeclaration;
import org.eclipse.cdt.core.dom.ast.IASTStandardFunctionDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "parameter-modified".
 *
 * <p>Detects: a parameter that the function body writes to - through an
 * assignment, a compound assignment, or an increment or decrement.</p>
 *
 * <p>A parameter that is written to is a hidden output: the caller keeps
 * using the value it passed in while the callee works on a different one.
 * The value the caller sees is then not the value the callee computed, and
 * neither side says so.</p>
 */
public final class ParameterModifiedChecker extends AbstractStyleCheck {

    public ParameterModifiedChecker() {
        super("parameter-modified", "parameter is modified in the function body",
                ADVISORY, IASTFunctionDefinition.class, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTBinaryExpression bin) {
            visitAssignment(bin, ctx);
            return;
        }
        if (node instanceof IASTFunctionDefinition fn) {
            visitIncrement(fn, ctx);
        }
    }

    /** An assignment whose left hand side is a parameter. */
    private void visitAssignment(IASTBinaryExpression bin, StyleContext ctx) {
        if (!isAssignment(bin.getOperator())) return;
        String name = assignedName(bin);
        if (name == null) return;
        IASTNode enclosing = StyleContext.enclosingFunction(bin);
        if (!(enclosing instanceof IASTFunctionDefinition fn)) return;
        if (!parameterNames(fn).contains(name)) return;
        flag(ctx, bin, "parameter '" + name + "' is modified in the function body");
    }

    /** An increment or decrement applied to a parameter. */
    private void visitIncrement(IASTFunctionDefinition fn, StyleContext ctx) {
        Set<String> names = parameterNames(fn);
        if (names.isEmpty()) return;
        fn.getBody().accept(new ASTVisitor() {
            {
                shouldVisitExpressions = true;
            }
            @Override
            public int visit(IASTExpression expr) {
                if (expr instanceof IASTUnaryExpression un && isIncrement(un.getOperator())) {
                    String name = operandName(un.getOperand());
                    if (name != null && names.contains(name)) {
                        flag(ctx, un, "parameter '" + name
                                + "' is modified in the function body");
                    }
                }
                return super.visit(expr);
            }
        });
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether an operator assigns to its left operand. */
    private static boolean isAssignment(int operator) {
        return operator == IASTBinaryExpression.op_assign
                || operator == IASTBinaryExpression.op_plusAssign
                || operator == IASTBinaryExpression.op_minusAssign
                || operator == IASTBinaryExpression.op_multiplyAssign
                || operator == IASTBinaryExpression.op_divideAssign
                || operator == IASTBinaryExpression.op_moduloAssign
                || operator == IASTBinaryExpression.op_shiftLeftAssign
                || operator == IASTBinaryExpression.op_shiftRightAssign
                || operator == IASTBinaryExpression.op_binaryAndAssign
                || operator == IASTBinaryExpression.op_binaryOrAssign
                || operator == IASTBinaryExpression.op_binaryXorAssign;
    }

    /** Whether an operator increments or decrements its operand. */
    private static boolean isIncrement(int operator) {
        return operator == IASTUnaryExpression.op_prefixIncr
                || operator == IASTUnaryExpression.op_prefixDecr
                || operator == IASTUnaryExpression.op_postFixIncr
                || operator == IASTUnaryExpression.op_postFixDecr;
    }

    /** The name an assignment writes to, or {@code null}. */
    private static String assignedName(IASTBinaryExpression bin) {
        IASTExpression left = bin.getOperand1();
        if (!(left instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }

    /** The name an expression refers to, or {@code null}. */
    private static String operandName(IASTExpression expr) {
        if (!(expr instanceof IASTIdExpression id)) return null;
        IASTName name = id.getName();
        if (name == null) return null;
        String raw = name.getRawSignature();
        return (raw == null || raw.isEmpty()) ? null : raw;
    }

    /** The names of the parameters of a function definition. */
    private static Set<String> parameterNames(IASTFunctionDefinition fn) {
        Set<String> names = new HashSet<>();
        if (fn.getDeclarator() instanceof IASTStandardFunctionDeclarator fd) {
            for (IASTParameterDeclaration param : fd.getParameters()) {
                if (param.getDeclarator() == null) continue;
                IASTName name = param.getDeclarator().getName();
                if (name == null) continue;
                String raw = name.getRawSignature();
                if (raw != null && !raw.isEmpty()) names.add(raw);
            }
        }
        return names;
    }
}
