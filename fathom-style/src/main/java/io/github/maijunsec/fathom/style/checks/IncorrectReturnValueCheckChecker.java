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

import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "incorrect-return-check".
 *
 * <p>Detects: the result of a call that reports an error as {@code -1}
 * compared for equality against {@code 0}.</p>
 *
 * <p>The routines in the table - {@code write}, {@code close}, {@code unlink},
 * {@code chdir}, {@code ftruncate} and the {@code pthread} locking calls -
 * report a failure as {@code -1}, so the comparison never holds and the
 * failure is handled as if it were a success. The routines of the other
 * convention - {@code fopen}, {@code fclose}, {@code popen}, {@code opendir}
 * - report a failure as a null pointer, and comparing them against zero is
 * correct, so they are not reported.</p>
 *
 * <p>The finding is reported on the comparison.</p>
 */
public final class IncorrectReturnValueCheckChecker extends AbstractStyleCheck {

    /** The routines whose failure is reported as -1. */
    private static final Set<String> NEGATIVE_SENTINEL = Set.of(
            "write", "close", "unlink", "chdir", "ftruncate",
            "pthread_mutex_lock", "pthread_mutex_unlock",
            "pthread_rwlock_rdlock", "pthread_rwlock_wrlock",
            "pthread_rwlock_unlock");

    public IncorrectReturnValueCheckChecker() {
        super("incorrect-return-check", "return value checked against the wrong sentinel",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (binary.getOperator() != IASTBinaryExpression.op_equals) return;
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if (isZero(right) && isNegativeSentinelCall(left)) {
            flag(ctx, binary, "result of " + calleeName(left)
                    + "() compared against 0: the routine reports a failure as -1");
            return;
        }
        if (isZero(left) && isNegativeSentinelCall(right)) {
            flag(ctx, binary, "result of " + calleeName(right)
                    + "() compared against 0: the routine reports a failure as -1");
        }
    }

    /** The name of the routine a call expression calls. */
    private static String calleeName(IASTExpression expression) {
        return LibraryRuleSupport.calleeSimpleName((IASTFunctionCallExpression) expression);
    }

    /** True when the expression is the integer literal zero. */
    private static boolean isZero(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        if (literal.getKind() != IASTLiteralExpression.lk_integer_constant) return false;
        String raw = literal.getRawSignature();
        return raw != null && "0".equals(raw.trim());
    }

    /** True when the expression is a call to a routine that reports -1 on failure. */
    private static boolean isNegativeSentinelCall(IASTExpression expression) {
        if (!(expression instanceof IASTFunctionCallExpression call)) return false;
        return LibraryRuleSupport.callsAny(call, NEGATIVE_SENTINEL);
    }
}
