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

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "throw-generic-exception".
 *
 * <p>Detects: a {@code throw} of a generic exception type.</p>
 *
 * <p>Throwing {@code std::exception} or one of the application's own
 * {@code *Exception} types carries no information: the caller cannot tell
 * what went wrong from the type alone, so it has to parse the message.</p>
 *
 * <h2>How the thrown type is read</h2>
 * <p>The thrown operand is usually a construction of the exception type, so
 * the type is taken from the callee of that construction
 * ({@code throw MyException();} throws {@code MyException}). When the
 * operand is a plain identifier, the identifier's name is used. The
 * expression type is only consulted when the operand is neither.</p>
 */
public final class ThrowGenericExceptionChecker extends AbstractStyleCheck {

    /** The standard generic exception types. */
    private static final Set<String> GENERIC_TYPES = Set.of(
            "std::exception", "exception",
            "std::bad_exception", "bad_exception");

    public ThrowGenericExceptionChecker() {
        super("throw-generic-exception", "throw of a generic exception type",
              ADVISORY, IASTUnaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTUnaryExpression unary)) return;
        if (unary.getOperator() != IASTUnaryExpression.op_throw) return;
        IASTExpression operand = unary.getOperand();
        if (operand == null) return;
        String type = thrownTypeName(operand);
        if (type == null || type.isEmpty()) return;
        if (!isGeneric(type)) return;
        flag(ctx, unary, "generic exception type thrown: " + type);
    }

    /** True for the standard generic types and for a name ending in Exception. */
    private static boolean isGeneric(String type) {
        if (GENERIC_TYPES.contains(type)) return true;
        return type.endsWith("Exception");
    }

    /** The name of the thrown type. */
    private static String thrownTypeName(IASTExpression operand) {
        if (operand instanceof IASTFunctionCallExpression call) {
            IASTExpression callee = call.getFunctionNameExpression();
            if (callee == null) return null;
            String name = callee.getRawSignature();
            if (name == null) return null;
            int scope = name.lastIndexOf("::");
            return scope < 0 ? name : name.substring(scope + 2);
        }
        if (operand instanceof IASTIdExpression id) {
            IASTName name = id.getName();
            return name == null ? null : name.getRawSignature();
        }
        return null;
    }
}
