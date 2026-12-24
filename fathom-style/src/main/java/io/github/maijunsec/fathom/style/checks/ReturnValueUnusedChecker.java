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

import org.eclipse.cdt.core.dom.ast.IBasicType;
import org.eclipse.cdt.core.dom.ast.IASTCastExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpressionStatement;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;
import org.eclipse.cdt.core.dom.ast.IASTTypeId;
import org.eclipse.cdt.core.dom.ast.IType;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "return-value-unused".
 *
 * <p>Detects: a call whose result is thrown away - the call stands alone as
 * an expression statement although the callee returns a value.</p>
 *
 * <p>Covers MISRA C++:2023 rule 0.1.2 (Required): the value returned by a
 * function shall be used.</p>
 *
 * <h2>Scope</h2>
 *
 * <p>A call whose return type cannot be resolved - because the callee comes
 * from an included header that the parser does not read - is reported as
 * well: the result is discarded, and nothing in the source says that this
 * was intended. An explicit cast to {@code void} documents the intent and
 * is therefore accepted; a call to a function that returns {@code void}
 * needs no cast and is accepted too.</p>
 */
public final class ReturnValueUnusedChecker extends AbstractStyleCheck {

    public ReturnValueUnusedChecker() {
        super("return-value-unused", "return value of a call is discarded",
                REQUIRED, IASTExpressionStatement.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTExpressionStatement stmt)) return;
        IASTExpression expr = stmt.getExpression();
        if (expr == null) return;
        if (isCastToVoid(expr)) return;
        if (!(expr instanceof IASTFunctionCallExpression call)) return;
        if (returnsVoid(call)) return;
        flag(ctx, stmt, "the return value of the call is discarded");
    }

    /**
     * Whether an expression is an explicit cast to {@code void}, which is the
     * documented way of discarding a result on purpose.
     */
    private static boolean isCastToVoid(IASTExpression expr) {
        if (!(expr instanceof IASTCastExpression cast)) return false;
        IASTTypeId typeId = cast.getTypeId();
        if (typeId == null || typeId.getDeclSpecifier() == null) return false;
        String raw = typeId.getDeclSpecifier().getRawSignature();
        return raw != null && "void".equals(raw.trim());
    }

    /**
     * Whether the callee is known to return {@code void}. A callee whose
     * return type is unknown is not treated as void: the result is still
     * discarded.
     */
    private static boolean returnsVoid(IASTFunctionCallExpression call) {
        IType type = call.getExpressionType();
        if (!(type instanceof IBasicType basic)) return false;
        try {
            return basic.getType() == IBasicType.t_void;
        } catch (org.eclipse.cdt.core.dom.ast.DOMException ex) {
            return false;
        }
    }
}
