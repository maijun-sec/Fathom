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

import java.util.Locale;
import java.util.Set;

import org.eclipse.cdt.core.dom.ast.IASTBinaryExpression;
import org.eclipse.cdt.core.dom.ast.IASTExpression;
import org.eclipse.cdt.core.dom.ast.IASTFieldReference;
import org.eclipse.cdt.core.dom.ast.IASTFunctionCallExpression;
import org.eclipse.cdt.core.dom.ast.IASTLiteralExpression;
import org.eclipse.cdt.core.dom.ast.IASTName;
import org.eclipse.cdt.core.dom.ast.IASTNode;

import io.github.maijunsec.fathom.style.AbstractStyleCheck;
import io.github.maijunsec.fathom.style.ast.StyleContext;

/**
 * Content-derived rule id: "logic-time-bomb".
 *
 * <p>Detects: a comparison of a time value against a constant.</p>
 *
 * <p>A program that compares the current time against a fixed date takes
 * one branch until that date and the other branch afterwards, and nothing
 * in the source says why. The code reads like a business rule, passes
 * review, and changes behaviour on a day nobody remembers.</p>
 *
 * <p>The predicate: a comparison whose one side is a call to a time
 * function - {@code time}, {@code clock}, {@code difftime},
 * {@code mktime}, {@code localtime}, {@code gmtime}, {@code ctime} - and
 * whose other side is an integer literal; or whose one side reads a
 * calendar field of a broken-down time ({@code tm_year},
 * {@code tm_mon}, {@code tm_mday}) and whose other side is an integer
 * literal.</p>
 */
public final class LogicTimeBombChecker extends AbstractStyleCheck {

    /** The functions that produce a time value. */
    private static final Set<String> TIME_FUNCTIONS = Set.of(
            "time", "clock", "difftime", "mktime", "localtime", "gmtime", "ctime");

    /** The calendar fields that carry a date. */
    private static final Set<String> DATE_FIELDS = Set.of(
            "tm_year", "tm_mon", "tm_mday", "tm_yday", "tm_wday");

    public LogicTimeBombChecker() {
        super("logic-time-bomb", "time value compared against a constant",
              REQUIRED, IASTBinaryExpression.class);
    }

    @Override
    public void visit(IASTNode node, StyleContext ctx) {
        if (!(node instanceof IASTBinaryExpression binary)) return;
        if (!isComparison(binary.getOperator())) return;
        IASTExpression left = binary.getOperand1();
        IASTExpression right = binary.getOperand2();
        if ((isTimeValue(left) && isIntegerLiteral(right))
                || (isTimeValue(right) && isIntegerLiteral(left))) {
            flag(ctx, binary, "time value compared against a constant: "
                    + StyleContext.textOf(binary));
        }
    }

    // ─────────────────────────── helpers ───────────────────────────

    /** Whether the operator is a comparison. */
    private static boolean isComparison(int operator) {
        return operator == IASTBinaryExpression.op_equals
                || operator == IASTBinaryExpression.op_notequals
                || operator == IASTBinaryExpression.op_lessThan
                || operator == IASTBinaryExpression.op_greaterThan
                || operator == IASTBinaryExpression.op_lessEqual
                || operator == IASTBinaryExpression.op_greaterEqual;
    }

    /** Whether the expression is a time value. */
    private static boolean isTimeValue(IASTExpression expression) {
        if (expression instanceof IASTFunctionCallExpression call) {
            String name = calleeName(call);
            if (name.isEmpty()) return false;
            return TIME_FUNCTIONS.contains(name.toLowerCase(Locale.ROOT));
        }
        if (expression instanceof IASTFieldReference reference) {
            IASTName field = reference.getFieldName();
            if (field == null) return false;
            String raw = field.getRawSignature();
            if (raw == null) return false;
            return DATE_FIELDS.contains(raw.toLowerCase(Locale.ROOT));
        }
        return false;
    }

    /** Whether the expression is an integer literal. */
    private static boolean isIntegerLiteral(IASTExpression expression) {
        if (!(expression instanceof IASTLiteralExpression literal)) return false;
        return literal.getKind() == IASTLiteralExpression.lk_integer_constant;
    }

    /** The name a call is written with, without the qualifier. */
    private static String calleeName(IASTFunctionCallExpression call) {
        IASTExpression function = call.getFunctionNameExpression();
        if (function == null) return "";
        String raw = function.getRawSignature();
        if (raw == null) return "";
        raw = raw.trim();
        int scope = raw.lastIndexOf("::");
        return scope < 0 ? raw : raw.substring(scope + 2);
    }
}
