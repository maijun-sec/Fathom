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
import org.eclipse.cdt.core.dom.ast.IASTConditionalExpression;
import org.eclipse.cdt.core.dom.ast.IASTDeclarator;
import org.eclipse.cdt.core.dom.ast.IASTEqualsInitializer;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTInitializerClause;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTUnaryExpression;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IBinding;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;
import org.eclipse.cdt.core.dom.ast.IVariable;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "wider-essential-type-assignment".
 *
 * <p>Detects: a composite expression assigned to an object of a wider
 * type.</p>
 *
 * <p>A composite expression - one built out of operators - produces a value
 * whose type is computed from its operands. When that value is initialised
 * into an object of a narrower type the conversion is silent, and the
 * expression that produced the value no longer describes the object it
 * initialises. The rule reports the mismatch; the plain narrowing of a
 * single value is covered by the {@code narrowing-assignment} rule.</p>
 */
public final class WiderEssentialTypeAssignmentChecker extends AbstractStyleCheck {

    public WiderEssentialTypeAssignmentChecker() {
        super("wider-essential-type-assignment",
                "composite expression assigned to an object of a wider type",
                REQUIRED, IASTEqualsInitializer.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTEqualsInitializer init)) return;
        IASTInitializerClause clause = init.getInitializerClause();
        if (!(clause instanceof IASTExpression value)) return;
        if (!isComposite(value)) return;
        IType target = declaredType(init);
        if (target == null) return;
        IType source = typeOf(value);
        if (source == null) return;
        if (!isWider(source, target)) return;
        flag(ctx, init, "composite expression assigned to an object of a wider type");
    }

    /** True when the expression is built out of operators. */
    private static boolean isComposite(IASTExpression value) {
        return value instanceof IASTBinaryExpression
                || value instanceof IASTUnaryExpression
                || value instanceof IASTConditionalExpression;
    }

    /**
     * True when the source type is wider than the target type: a wider
     * integral or floating-point type, or a floating-point value that
     * becomes an integer.
     */
    private static boolean isWider(IType source, IType target) {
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
