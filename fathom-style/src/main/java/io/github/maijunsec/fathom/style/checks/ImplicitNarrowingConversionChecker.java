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
 * Content-derived rule id: "implicit-narrowing".
 *
 * <p>Detects: an implicit narrowing conversion.</p>
 *
 * <p>A narrowing conversion is one that cannot represent every value of the
 * source type in the target type: a floating-point value becomes an integer,
 * or a wide integer becomes a narrow one. The rule reports it in the four
 * places where the language converts implicitly: an initialiser, an
 * assignment, a function argument and a returned value.</p>
 */
public final class ImplicitNarrowingConversionChecker extends AbstractStyleCheck {

    public ImplicitNarrowingConversionChecker() {
        super("implicit-narrowing", "implicit narrowing conversion",
                REQUIRED, IASTExpression.class, IASTEqualsInitializer.class,
                IASTReturnStatement.class, IASTFunctionCallExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer init) {
            checkInitializer(init, ctx);
            return;
        }
        if (node instanceof IASTReturnStatement ret) {
            checkReturn(ret, ctx);
            return;
        }
        if (node instanceof IASTFunctionCallExpression call) {
            checkArguments(call, ctx);
            return;
        }
        if (node instanceof IASTExpression expr) {
            checkAssignment(expr, ctx);
        }
    }

    /** {@code int i = wideValue;} */
    private void checkInitializer(IASTEqualsInitializer init, StyleContext ctx) {
        IASTInitializerClause clause = init.getInitializerClause();
        if (!(clause instanceof IASTExpression value)) return;
        IType target = declaredType(init);
        if (target == null) return;
        IType source = typeOf(value);
        if (source == null) return;
        if (!isNarrowing(source, target)) return;
        flag(ctx, init, "implicit narrowing conversion");
    }

    /** {@code return wideValue;} */
    private void checkReturn(IASTReturnStatement ret, StyleContext ctx) {
        IASTExpression value = ret.getReturnValue();
        if (value == null) return;
        IType target = returnType(ret);
        if (target == null) return;
        IType source = typeOf(value);
        if (source == null) return;
        if (!isNarrowing(source, target)) return;
        flag(ctx, ret, "implicit narrowing conversion");
    }

    /** {@code sink(wideValue);} */
    private void checkArguments(IASTFunctionCallExpression call, StyleContext ctx) {
        IASTInitializerClause[] args = call.getArguments();
        if (args == null) return;
        IFunctionType functionType = calleeType(call);
        if (functionType == null) return;
        IType[] params = functionType.getParameterTypes();
        if (params == null) return;
        for (int i = 0; i < args.length && i < params.length; i++) {
            if (!(args[i] instanceof IASTExpression value)) continue;
            IType source = typeOf(value);
            if (source == null) continue;
            if (!isNarrowing(source, params[i])) continue;
            flag(ctx, value, "implicit narrowing conversion");
        }
    }

    /** {@code narrow = wideValue;} */
    private void checkAssignment(IASTExpression expr, StyleContext ctx) {
        if (!(expr instanceof IASTBinaryExpression binary)) return;
        if (binary.getOperator() != IASTBinaryExpression.op_assign) return;
        IType source = typeOf(binary.getOperand2());
        IType target = typeOf(binary.getOperand1());
        if (source == null || target == null) return;
        if (!isNarrowing(source, target)) return;
        flag(ctx, expr, "implicit narrowing conversion");
    }

    // ─────────────────────── context resolution ───────────────────────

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
     * True when a value of the source type cannot be represented faithfully
     * in the target type.
     */
    private static boolean isNarrowing(IType source, IType target) {
        boolean sourceFloating = isFloating(source);
        boolean targetFloating = isFloating(target);
        boolean sourceIntegral = isIntegral(source);
        boolean targetIntegral = isIntegral(target);
        if (!sourceFloating && !sourceIntegral) return false;
        if (!targetFloating && !targetIntegral) return false;
        if (sourceFloating && targetIntegral) return true;
        int sourceRank = rank(source);
        int targetRank = rank(target);
        if (sourceRank < 0 || targetRank < 0) return false;
        return sourceRank > targetRank;
    }

    private static boolean isFloating(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128;
    }

    private static boolean isIntegral(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return false;
        IBasicType.Kind kind = basic.getKind();
        return kind == IBasicType.Kind.eInt
                || kind == IBasicType.Kind.eInt128
                || kind == IBasicType.Kind.eChar
                || kind == IBasicType.Kind.eChar8
                || kind == IBasicType.Kind.eWChar
                || kind == IBasicType.Kind.eChar16
                || kind == IBasicType.Kind.eChar32;
    }

    /** The width of a numeric type in bits, or -1 when it is unknown. */
    private static int rank(IType type) {
        IType resolved = resolve(type);
        if (!(resolved instanceof IBasicType basic)) return -1;
        IBasicType.Kind kind = basic.getKind();
        switch (kind) {
            case eBoolean:
                return 1;
            case eChar:
            case eChar8:
                return 8;
            case eChar16:
            case eWChar:
                return 16;
            case eChar32:
                return 32;
            case eFloat:
                return 32;
            case eDouble:
                return 64;
            case eFloat128:
                return 128;
            case eInt:
            case eInt128:
                if (basic.isLong() || basic.isLongLong()) return 64;
                if (basic.isShort()) return 16;
                return 32;
            default:
                return -1;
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
