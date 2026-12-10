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
package org.fathom.style.checks;

import org.eclipse.cdt.core.dom.ast.IArrayType;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IFunction;
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IPointerType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPFunction;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "array-decay-in-arg".
 *
 * <p>Detects: an array passed to a function that takes a pointer.</p>
 *
 * <p>When an array is passed to a function whose parameter is a pointer, the
 * array decays: the callee receives the address of the first element and
 * nothing else. The size of the array is not passed, so the callee has to
 * know it by other means. The rule reports the argument.</p>
 */
public final class ArrayDecayInArgChecker extends AbstractStyleCheck {

    public ArrayDecayInArgChecker() {
        super("array-decay-in-arg", "array passed to a function that takes a pointer",
                REQUIRED, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTFunctionCallExpression call)) return;
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return;
        IFunctionType functionType = calleeType(call);
        if (functionType == null) return;
        IType[] params = functionType.getParameterTypes();
        if (params == null) return;
        for (int i = 0; i < args.length && i < params.length; i++) {
            if (!(args[i] instanceof IASTExpression value)) continue;
            if (!isArray(typeOf(value))) continue;
            if (!isPointer(params[i])) continue;
            flag(ctx, value, "array passed to a function that takes a pointer");
        }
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

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isArray(IType type) {
        return resolve(type) instanceof IArrayType;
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
