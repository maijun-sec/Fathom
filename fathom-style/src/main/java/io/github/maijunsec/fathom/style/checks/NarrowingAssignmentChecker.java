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
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IVariable;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "narrowing-assignment".
 *
 * <p>Detects: a value of an expression assigned to an object of a narrower
 * type.</p>
 *
 * <p>The rule covers the two assignment forms: an initialiser
 * ({@code int i = wideValue;}) and an assignment expression
 * ({@code i = wideValue;}). A conversion is narrowing when the source type
 * is wider than the target type, or when a floating-point value becomes an
 * integer.</p>
 */
public final class NarrowingAssignmentChecker extends AbstractStyleCheck {

    public NarrowingAssignmentChecker() {
        super("narrowing-assignment", "value assigned to an object of a narrower type",
                REQUIRED, IASTEqualsInitializer.class, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (node instanceof IASTEqualsInitializer init) {
            checkInitializer(init, ctx);
            return;
        }
        if (node instanceof IASTBinaryExpression binary) {
            checkAssignment(binary, ctx);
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
        flag(ctx, init, "value assigned to an object of a narrower type");
    }

    /** {@code i = wideValue;} */
    private void checkAssignment(IASTBinaryExpression binary, StyleContext ctx) {
        if (binary.getOperator() != IASTBinaryExpression.op_assign) return;
        IType source = typeOf(binary.getOperand2());
        IType target = typeOf(binary.getOperand1());
        if (source == null || target == null) return;
        if (!isNarrowing(source, target)) return;
        flag(ctx, binary, "value assigned to an object of a narrower type");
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

    /**
     * True when a value of the source type cannot be represented faithfully
     * in the target type.
     */
    private static boolean isNarrowing(IType source, IType target) {
        boolean sourceFloating = isFloating(source);
        boolean sourceIntegral = isIntegral(source);
        boolean targetFloating = isFloating(target);
        boolean targetIntegral = isIntegral(target);
        if (!sourceFloating && !sourceIntegral) return false;
        if (!targetFloating && !targetIntegral) return false;
        if (sourceFloating && targetIntegral) return true;
        int sourceRank = rank(source);
        int targetRank = rank(target);
        if (sourceRank < 0 || targetRank < 0) return false;
        return sourceRank > targetRank;
    }

    private static IType typeOf(IASTExpression expr) {
        if (expr == null) return null;
        try {
            return expr.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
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
