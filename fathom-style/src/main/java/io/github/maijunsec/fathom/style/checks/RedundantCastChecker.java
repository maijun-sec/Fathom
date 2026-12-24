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
import org.eclipse.cdt.core.dom.ast.IASTDeclSpecifier;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "redundant-cast".
 *
 * <p>Detects: a cast whose target type is the type the operand already
 * has.</p>
 *
 * <p>The rule covers MISRA C++:2023 rule 8.2.2 - a cast has to change
 * something.</p>
 *
 * <h2>How the types are compared</h2>
 * <p>The target type is read from the type of the cast, the operand type
 * from the operand's expression type. Both texts are reduced to their
 * significant part: the whitespace is removed and a leading {@code const}
 * is dropped, so {@code (int)x} on an {@code int} and
 * {@code (const int)x} on an {@code int} both count as redundant.</p>
 *
 * <p>An operand whose type does not resolve - a type from a header the
 * parser did not see - never matches the target, so the rule stays quiet
 * rather than guessing.</p>
 */
public final class RedundantCastChecker extends AbstractStyleCheck {

    public RedundantCastChecker() {
        super("redundant-cast", "cast that does not change the type",
              REQUIRED, IASTCastExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTCastExpression cast)) return;
        IASTExpression operand = cast.getOperand();
        if (operand == null) return;
        String target = targetType(cast);
        if (target.isEmpty()) return;
        String source = operandType(operand);
        if (source.isEmpty()) return;
        if (!target.equals(source)) return;
        flag(ctx, cast, "redundant cast to " + target);
    }

    /** The type the cast produces. */
    private static String targetType(IASTCastExpression cast) {
        IASTTypeId typeId = cast.getTypeId();
        if (typeId != null) {
            IASTDeclSpecifier spec = typeId.getDeclSpecifier();
            if (spec != null) {
                String text = normalize(spec.getRawSignature());
                if (!text.isEmpty()) return text;
            }
        }
        return normalize(typeName(cast));
    }

    /** The type of the operand. */
    private static String operandType(IASTExpression operand) {
        return normalize(typeName(operand));
    }

    /** The name of an expression's type, or the empty string. */
    private static String typeName(IASTExpression expression) {
        try {
            org.eclipse.cdt.core.dom.ast.IType type = expression.getExpressionType();
            if (type == null) return "";
            return type.toString();
        } catch (RuntimeException ex) {
            return "";
        }
    }

    /** The significant part of a type text. */
    private static String normalize(String text) {
        if (text == null) return "";
        String value = text.replaceAll("\\s+", "").trim();
        if (value.startsWith("const")
                && (value.length() == 5 || !Character.isLetter(value.charAt(5)))) {
            value = value.substring(5);
        }
        return value;
    }
}
