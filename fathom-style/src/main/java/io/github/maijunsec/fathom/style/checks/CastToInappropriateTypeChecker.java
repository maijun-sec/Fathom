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

import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IEnumeration;
import org.eclipse.cdt.core.dom.ast.IType;
import org.eclipse.cdt.core.dom.ast.ITypedef;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "cast-to-inappropriate-type".
 *
 * <p>Detects: a cast to an inappropriate essential type.</p>
 *
 * <p>The rule reports the casts that change the essential type of a value
 * without a matching interpretation:</p>
 *
 * <ul>
 *   <li>a floating-point value cast to an integer type, which truncates
 *       the value;</li>
 *   <li>an integer value cast to a floating-point type, which loses the
 *       exact value for large magnitudes;</li>
 *   <li>a value cast to a character type, which keeps only the low bits.</li>
 * </ul>
 *
 * <p>The character types are the plain {@code char}, the wide character
 * types and the fixed width character types; a value cast to any of them
 * keeps only the low bits it fits in.</p>
 */
public final class CastToInappropriateTypeChecker extends AbstractStyleCheck {

    public CastToInappropriateTypeChecker() {
        super("cast-to-inappropriate-type", "cast to an inappropriate essential type",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        IType from = operandType(cast);
        IType to = targetType(cast);
        if (from == null || to == null) return;
        boolean inappropriate = (isFloating(from) && isIntegral(to))
                || (isIntegral(from) && isFloating(to))
                || (isCharacter(to) && !isCharacter(from));
        if (!inappropriate) return;
        flag(ctx, cast, "cast to an inappropriate essential type");
    }

    private static IType operandType(IASTCastExpression cast) {
        IASTExpression operand = cast.getOperand();
        if (operand == null) return null;
        try {
            return operand.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static IType targetType(IASTCastExpression cast) {
        try {
            return cast.getExpressionType();
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static boolean isFloating(IType type) {
        IBasicType basic = basicOf(type);
        return basic != null && isFloatingKind(basic.getKind());
    }

    /**
     * Whether the type holds an integer value.
     *
     * <p>The kind of a basic type does not carry the width or the signedness:
     * an {@code int}, a {@code short}, a {@code long} and an
     * {@code unsigned long} all share one kind. The basic type carries the
     * width and the signedness in its own properties, so a type is judged
     * by the value it holds and not by the name of its kind: an integer type
     * of any width and any signedness holds an integer value, a character
     * type holds one as well, and an enumerated type holds the value of the
     * integer type it is built on.</p>
     */
    private static boolean isIntegral(IType type) {
        IType resolved = resolve(type);
        if (resolved instanceof IEnumeration) return true;
        IBasicType basic = basicOf(resolved);
        if (basic == null) return false;
        IBasicType.Kind kind = basic.getKind();
        if (kind == IBasicType.Kind.eBoolean
                || kind == IBasicType.Kind.eVoid
                || kind == IBasicType.Kind.eNullPtr
                || kind == IBasicType.Kind.eUnspecified) {
            return false;
        }
        return !isFloatingKind(kind);
    }

    /** Whether the type is a character type. */
    private static boolean isCharacter(IType type) {
        IBasicType basic = basicOf(type);
        return basic != null && isCharacterKind(basic.getKind());
    }

    /** The kinds that name a floating point type. */
    private static boolean isFloatingKind(IBasicType.Kind kind) {
        return kind == IBasicType.Kind.eFloat
                || kind == IBasicType.Kind.eDouble
                || kind == IBasicType.Kind.eFloat128
                || kind == IBasicType.Kind.eDecimal32
                || kind == IBasicType.Kind.eDecimal64
                || kind == IBasicType.Kind.eDecimal128;
    }

    /** The kinds that name a character type. */
    private static boolean isCharacterKind(IBasicType.Kind kind) {
        return kind == IBasicType.Kind.eChar
                || kind == IBasicType.Kind.eChar8
                || kind == IBasicType.Kind.eChar16
                || kind == IBasicType.Kind.eChar32
                || kind == IBasicType.Kind.eWChar;
    }

    /** The basic type behind a type, with the typedefs stripped off. */
    private static IBasicType basicOf(IType type) {
        IType resolved = resolve(type);
        return resolved instanceof IBasicType basic ? basic : null;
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
