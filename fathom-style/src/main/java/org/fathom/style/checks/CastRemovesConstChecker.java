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

import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IType;

import org.fathom.style.AbstractStyleCheck;
import org.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "cast-removes-const".
 *
 * <p>Detects: a cast that removes a const or volatile qualifier.</p>
 *
 * <p>The rule covers every cast form, not only {@code const_cast}: a C-style
 * or a {@code reinterpret_cast} that drops a qualifier takes away a guarantee
 * just as effectively. The operand must be qualified and the target type must
 * not be, otherwise nothing is removed.</p>
 */
public final class CastRemovesConstChecker extends AbstractStyleCheck {

    public CastRemovesConstChecker() {
        super("cast-removes-const", "cast removes a const or volatile qualifier",
                REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        IType from = operandType(cast);
        IType to = targetType(cast);
        if (from == null || to == null) return;
        if (isVoid(to)) return;
        if (!isQualified(from)) return;
        if (isQualified(to)) return;
        flag(ctx, cast, "cast removes a const or volatile qualifier");
    }

    /**
     * A cast to {@code void} throws the value away, so it does not hand the
     * program a mutable copy of anything and is not reported.
     */
    private static boolean isVoid(IType type) {
        IType resolved = type;
        for (int i = 0; i < 8 && resolved instanceof org.eclipse.cdt.core.dom.ast.ITypedef typedef; i++) {
            IType next = typedef.getType();
            if (next == null) break;
            resolved = next;
        }
        if (!(resolved instanceof org.eclipse.cdt.core.dom.ast.IBasicType basic)) return false;
        return basic.getKind() == org.eclipse.cdt.core.dom.ast.IBasicType.Kind.eVoid;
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

    /** True when the printed type carries a {@code const} or {@code volatile} qualifier. */
    private static boolean isQualified(IType type) {
        String text = printed(type);
        if (text == null) return false;
        return text.contains("const") || text.contains("volatile");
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
}
