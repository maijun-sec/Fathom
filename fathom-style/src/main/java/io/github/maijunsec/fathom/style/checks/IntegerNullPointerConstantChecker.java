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

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IFunction;
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IVariable;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPFunction;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "integer-null-pointer-constant".
 *
 * <p>Detects: an integer literal used as a null pointer constant.</p>
 *
 * <p>The integer literal zero is a null pointer constant, so it can be
 * assigned to a pointer. The spelling hides that the pointer is null:
 * {@code nullptr} says so directly. The rule reports the literal when it is
 * used where a pointer is expected.</p>
 */
public final class IntegerNullPointerConstantChecker extends AbstractStyleCheck {

    public IntegerNullPointerConstantChecker() {
        super("integer-null-pointer-constant", "integer literal used as a null pointer constant",
                REQUIRED, IASTExpression.class, IASTEqualsInitializer.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer init) {
            checkInitializer(init, ctx);
            return;
        }
        if (node instanceof IASTExpression expr) {
            checkExpression(expr, ctx);
        }
    }

    /** {@code int* p = 0;} */
    private void checkInitializer(IASTEqualsInitializer init, StyleContext ctx) {
        IASTInitializerClause clause = init.getInitializerClause();
        if (!(clause instanceof IASTExpression value)) return;
        if (!isZeroLiteral(value)) return;
        IType target = declaredType(init);
        if (target == null) return;
        if (!isPointer(target)) return;
        flag(ctx, value, "integer literal used as a null pointer constant");
    }

    /** {@code sink(0);} where the parameter is a pointer. */
    private void checkExpression(IASTExpression expr, StyleContext ctx) {
        if (!isZeroLiteral(expr)) return;
        IASTNode parent = expr.getParent();
        if (parent instanceof IASTEqualsInitializer) return;
        if (!(parent instanceof IASTFunctionCallExpression call)) return;
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return;
        int index = -1;
        for (int i = 0; i < args.length; i++) {
            if (args[i] == expr) {
                index = i;
                break;
            }
        }
        if (index < 0) return;
        IFunctionType functionType = calleeType(call);
        if (functionType == null) return;
        IType[] params = functionType.getParameterTypes();
        if (params == null || index >= params.length) return;
        if (!isPointer(params[index])) return;
        flag(ctx, expr, "integer literal used as a null pointer constant");
    }

    /** True for the integer literal zero. */
    private static boolean isZeroLiteral(IASTExpression expr) {
        if (!(expr instanceof IASTLiteralExpression literal)) return false;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return false;
        try {
            return "0".equals(new String(literal.getValue()).trim());
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /** The declared type of the object an initialiser belongs to. */
    private static IType declaredType(IASTEqualsInitializer init) {
        IASTNode parent = init.getParent();
        if (!(parent instanceof IASTDeclarator declarator)) return null;
        IASTName name = declarator.getName();
        if (name == null) return null;
        IBinding binding;
        try {
            binding = name.resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
        if (binding instanceof IVariable variable) return variable.getType();
        return null;
    }

    /** The resolved signature of the function a call refers to. */
    private static IFunctionType calleeType(IASTFunctionCallExpression call) {
        if (call instanceof ICPPASTFunctionCallExpression cpp) {
            ICPPFunction overload = cpp.getOverload();
            if (overload != null) {
                IType type = overload.getType();
                if (type instanceof IFunctionType functionType) return functionType;
            }
        }
        IASTExpression callee = call.getFunctionNameExpression();
        if (callee instanceof IASTIdExpression id && id.getName() != null) {
            IBinding binding;
            try {
                binding = id.getName().resolveBinding();
            } catch (RuntimeException ex) {
                return null;
            }
            if (binding instanceof IFunction function) {
                IType type = function.getType();
                if (type instanceof IFunctionType functionType) return functionType;
            }
        }
        return null;
    }

    private static boolean isPointer(IType type) {
        return resolve(type) instanceof IPointerType;
    }

    /** Strip typedefs so the underlying type can be classified. */
    private static IType resolve(IType type) {
        IType current = type;
        for (int i = 0; i < 8 && current instanceof ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) return current;
            current = next;
        }
        return current;
    }
}
