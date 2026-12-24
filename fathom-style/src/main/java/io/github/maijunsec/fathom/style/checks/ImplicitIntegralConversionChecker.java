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
import org.eclipse.cdt.core.dom.ast.IASTFunctionDefinition;
import org.eclipse.cdt.core.dom.ast.IASTIdExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTReturnStatement;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IFunction;
import org.eclipse.cdt.core.dom.ast.IFunctionType;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IVariable;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.cpp.ICPPFunction;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "implicit-integral".
 *
 * <p>Detects: an implicit integral conversion across the signedness
 * boundary.</p>
 *
 * <p>When a signed value is converted to an unsigned type - or the other way
 * round - the conversion is implicit and its effect depends on the value: a
 * negative number becomes a large positive one. The rule reports the
 * conversion wherever the target type is known: an initialiser, an
 * assignment, a function argument or a returned value.</p>
 */
public final class ImplicitIntegralConversionChecker extends AbstractStyleCheck {

    public ImplicitIntegralConversionChecker() {
        super("implicit-integral", "implicit integral conversion across the signedness boundary",
                REQUIRED, IASTExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpression expr)) return;
        if (expr instanceof IASTFunctionCallExpression) return;
        IType from = typeOf(expr);
        IType to = expectedType(expr);
        if (from == null || to == null) return;
        int fromSign = signedness(from);
        int toSign = signedness(to);
        if (fromSign == 0 || toSign == 0) return;
        if (fromSign == toSign) return;
        flag(ctx, expr, "implicit integral conversion across the signedness boundary");
    }

    // ─────────────────────── context resolution ───────────────────────

    /**
     * The type the expression is implicitly converted to, derived from the
     * context it appears in, or {@code null} when it cannot be determined.
     */
    private static IType expectedType(IASTExpression expr) {
        IASTNode parent = expr.getParent();
        if (parent instanceof IASTEqualsInitializer init) {
            return declaredType(init);
        }
        if (parent instanceof IASTBinaryExpression binary) {
            if (binary.getOperator() == IASTBinaryExpression.op_assign) {
                return typeOf(binary.getOperand1());
            }
            return null;
        }
        if (parent instanceof IASTFunctionCallExpression call) {
            int index = argumentIndex(call, expr);
            if (index < 0) return null;
            return parameterType(call, index);
        }
        if (parent instanceof IASTReturnStatement ret) {
            return returnType(ret);
        }
        return null;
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

    /** The declared return type of the function the return statement is in. */
    private static IType returnType(IASTReturnStatement ret) {
        IASTNode fn = StyleContext.enclosingFunction(ret);
        if (!(fn instanceof IASTFunctionDefinition definition)) return null;
        IASTDeclarator declarator = definition.getDeclarator();
        if (declarator == null || declarator.getName() == null) return null;
        IBinding binding;
        try {
            binding = declarator.getName().resolveBinding();
        } catch (RuntimeException ex) {
            return null;
        }
        if (!(binding instanceof IFunction function)) return null;
        IType type = function.getType();
        if (!(type instanceof IFunctionType functionType)) return null;
        return functionType.getReturnType();
    }

    /** The index of an expression in the argument list of a call, or -1. */
    private static int argumentIndex(IASTFunctionCallExpression call, IASTExpression expr) {
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return -1;
        for (int i = 0; i < args.length; i++) {
            if (args[i] == expr) return i;
        }
        return -1;
    }

    /** The declared type of the parameter at the given argument position. */
    private static IType parameterType(IASTFunctionCallExpression call, int index) {
        IFunctionType functionType = calleeType(call);
        if (functionType == null) return null;
        IType[] params = functionType.getParameterTypes();
        if (params == null || index < 0 || index >= params.length) return null;
        return params[index];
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

    // ─────────────────────── type helpers ───────────────────────

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    /**
     * The signedness of an integral type: -1 signed, 1 unsigned, 0 unknown
     * (a floating-point, a boolean, a plain character or an unresolved type).
     *
     * <p>The plain {@code int} carries no explicit signed modifier, so the
     * printed type decides: anything that says {@code unsigned} is unsigned,
     * the rest is signed.</p>
     */
    private static int signedness(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return 0;
        IBasicType.Kind kind = basic.getKind();
        if (kind == IBasicType.Kind.eBoolean) return 0;
        if (kind == IBasicType.Kind.eChar || kind == IBasicType.Kind.eChar8) return 0;
        if (basic.isUnsigned()) return 1;
        String name = printed(resolved);
        if (name != null && name.contains("unsigned")) return 1;
        return -1;
    }

    /** The printed form of a type, or {@code null} when it is unknown. */
    private static String printed(IType type) {
        if (type == null) return null;
        try {
            return type.toString();
        } catch (RuntimeException ex) {
            return null;
        }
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
